import { createLogger } from '../../utils/logger.js';
import { redactUrlUserinfo, scrubDiagnostic, scrubDiagnosticTail } from './scrub-diagnostic.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';
import { readdirSync, existsSync } from 'fs';
import { NPX_OFFLINE } from './knip.js';
import { homedir, tmpdir } from 'os';
import { join } from 'path';
import { execArgv, execArgvTolerant, execShell, testFile, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('playwright', command, options);
const logger = createLogger('scanner-playwright');

/** Directories Playwright looks in for its downloaded browsers. */
export function playwrightBrowserRoots(): string[] {
  const roots = [process.env.PLAYWRIGHT_BROWSERS_PATH, join(homedir(), '.cache', 'ms-playwright')];
  return roots.filter((r): r is string => typeof r === 'string' && r.length > 0);
}

/**
 * The first Playwright-managed browser install found under `roots`, or null.
 * Exported for the adapter test.
 *
 * Why a probe: the scanner image is Alpine (musl). Playwright's browser builds
 * are glibc, and `playwright install --with-deps` needs apt-get, so the image
 * deliberately ships NO Playwright browser. Without this probe every
 * `npx playwright test` failed at `browserType.launch` and the run read as a
 * clean, covered result with 0 findings.
 */
export function findPlaywrightBrowser(roots: string[] = playwrightBrowserRoots()): string | null {
  for (const root of roots) {
    let entries: string[];
    try { entries = readdirSync(root); } catch { continue; }
    const hit = entries.find((e) => /^(chromium|chromium_headless_shell|firefox|webkit)-\d+$/.test(e));
    if (hit) return join(root, hit);
  }
  return null;
}

/** Output that means the browser could not be started at all. */
export const BROWSER_LAUNCH_FAILURE = /Executable doesn't exist|browserType\.launch:|Failed to launch (the )?browser/;

/**
 * The Playwright test runner the image pins (backend/scanner-tools lockfile,
 * @playwright/test). Called by absolute path: `npx playwright` from
 * /scan-target ignores PATH and fetches an UNPINNED playwright from the
 * registry (offline: EAI_AGAIN; online: a version skewed from @playwright/test,
 * "No tests found"), and both used to read as covered with 0 findings.
 */
export const PLAYWRIGHT_BIN = '/opt/scanner-tools/node_modules/.bin/playwright';

/**
 * Classify a Playwright run whose output shows the tests did NOT run. Returns
 * the gap fields, or null when the run produced real results. Exported for
 * the adapter test.
 */
export function playwrightRunGap(raw: string): Pick<ScannerResult, 'skipReason' | 'skipHint'> | null {
  const launch = raw.match(BROWSER_LAUNCH_FAILURE);
  if (launch) {
    const said = scrubDiagnostic(raw.slice(launch.index ?? 0).split(/\\n|\n/)[0], 200);
    return { skipReason: 'tool_not_installed', skipHint: `${NO_BROWSER_HINT} Playwright said: ${said}` };
  }
  const start = raw.indexOf('{');
  let report: { errors?: Array<{ message?: string }>; stats?: Record<string, number> } | null = null;
  if (start >= 0) {
    try { report = JSON.parse(raw.slice(start, raw.lastIndexOf('}') + 1)); } catch { report = null; }
  }
  if (!report) {
    if (NPX_OFFLINE.test(raw)) {
      return { skipReason: 'tool_unavailable_offline',
        skipHint: `Playwright needed the package registry and it was unreachable, so the browser tests did NOT run. Output: ${scrubDiagnosticTail(raw.trim(), 300)}` };
    }
    return { skipReason: 'analysis_incomplete',
      skipHint: `Playwright produced no JSON report, so the browser tests did NOT run. Output: ${scrubDiagnosticTail(raw.trim(), 300) || '(none)'}` };
  }
  const errs = (report.errors ?? []).map((e) => String(e?.message ?? '')).filter(Boolean);
  const st = report.stats ?? {};
  // Skipped tests did not run: an all-skipped suite verified nothing.
  const total = ['expected', 'unexpected', 'flaky'].reduce((n, k) => n + (Number(st[k]) || 0), 0);
  const skipped = Number(st.skipped) || 0;
  if (errs.length > 0 || total === 0) {
    return { skipReason: 'analysis_incomplete',
      skipHint: `Playwright ran ${total} test(s)`
        + (skipped ? ` (${skipped} skipped)` : '')
        + (errs.length ? ` and reported ${errs.length} top-level error(s): ${scrubDiagnostic(errs[0].split('\n')[0], 200)}` : '')
        + '. The suite did not run as written, so its result is unknown, not clean.' };
  }
  return null;
}

/** An http(s) URL, normalised, or null. Exported for the injection test. */
export function parseHttpUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

/**
 * The smoke script. CONSTANT: the URL arrives as process.argv[1], never as
 * source text. Prints exactly one JSON line.
 */
export const SMOKE_SCRIPT = `
const { chromium } = require('playwright');
(async () => {
  const url = process.argv[1];
  let browser;
  try {
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
  } catch (e) {
    console.log(JSON.stringify({ launchError: String(e && e.message || e).split('\\n')[0] }));
    return;
  }
  const page = await browser.newPage();
  const consoleErrors = [];
  page.on('console', (msg) => { if (msg.type() === 'error') consoleErrors.push(msg.text()); });
  let response;
  try {
    response = await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
  } catch (e) {
    console.log(JSON.stringify({ error: e.message, consoleErrors }));
    await browser.close();
    return;
  }
  const status = response ? response.status() : 0;
  const headers = response ? response.headers() : {};
  console.log(JSON.stringify({ status, headers, consoleErrors, title: await page.title() }));
  await browser.close();
})();
`;

const NO_BROWSER_HINT =
  'No usable Playwright browser in this scanner image (Playwright\'s browser builds need glibc; '
  + 'the image is Alpine/musl), so the browser tests were NOT run. Run them in CI on a glibc image.';

interface PlaywrightTestResult {
  config: any;
  suites: PlaywrightSuite[];
  errors: PlaywrightError[];
  stats: {
    startTime: string;
    duration: number;
    expected: number;
    unexpected: number;
    flaky: number;
    skipped: number;
  };
}

interface PlaywrightSuite {
  title: string;
  file: string;
  specs: PlaywrightSpec[];
  /** describe() blocks nest suites. */
  suites?: PlaywrightSuite[];
}

/**
 * Every suite, nested describe() blocks included, in document order.
 * Exported for the adapter test.
 */
export function flattenSuites(suites: PlaywrightSuite[] = []): PlaywrightSuite[] {
  return suites.flatMap((x) => [x, ...flattenSuites(x.suites ?? [])]);
}

interface PlaywrightSpec {
  title: string;
  ok: boolean;
  /**
   * Playwright's JSON reporter: a test's `status` is 'expected' | 'unexpected' |
   * 'flaky' | 'skipped'; each attempt in `results` has 'passed' | 'failed' |
   * 'timedOut' | 'skipped' | 'interrupted'. The old check compared the TEST
   * status with 'failed', which never occurs there, so a suite with a real
   * failing test read as clean.
   */
  tests: Array<{
    title?: string;
    status: string;
    duration?: number;
    errors?: PlaywrightError[];
    results?: Array<{ status: string; duration?: number; error?: PlaywrightError; errors?: PlaywrightError[] }>;
  }>;
}

interface PlaywrightError {
  message: string;
  stack?: string;
  location?: {
    file: string;
    line: number;
    column: number;
  };
}

/**
 * The Playwright JSON report in `text` (the run's tee'd output, read back), or
 * null: empty, not JSON, or not an object with a `suites` array or a `stats`
 * object. The JSON is taken from the first `{` to the last `}`, as
 * playwrightRunGap reads the same text: the output is tee'd with `2>&1`, so
 * what the repository's global setup prints, and Node's warnings, come before
 * the report (measured with @playwright/test 1.63.0), and `JSON.parse` of the
 * whole text failed.
 */
function playwrightReport(text: string): PlaywrightTestResult | null {
  const start = text.indexOf('{');
  if (start < 0) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(text.slice(start, text.lastIndexOf('}') + 1)); } catch { return null; }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const r = parsed as Partial<PlaywrightTestResult>;
  const hasStats = r.stats !== null && typeof r.stats === 'object' && !Array.isArray(r.stats);
  return Array.isArray(r.suites) || hasStats ? (r as PlaywrightTestResult) : null;
}

export async function runPlaywright(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for playwright config file
    const configCheck = testFile('/scan-target/playwright.config.ts') || testFile('/scan-target/playwright.config.js') ? 'exists' : 'missing';
    const hasConfig = configCheck.trim() === 'exists';

    // Check for Playwright test files
    const { stdout: testCheck } = await execArgvTolerant('playwright', 'find',
      ['/scan-target', '-name', '*.spec.ts', '-o', '-name', '*.spec.js', '-o', '-name', '*.test.ts'], { maxLines: 5 });
    const hasTests = !!testCheck.trim();

    const targetUrl = jobData.targetUrl;

    // Skip if no config, no tests, and no targetUrl for smoke tests
    if (!hasConfig && !hasTests && !targetUrl) {
      logger.info('No Playwright config, test files, or target URL found');
      return {
        scanner: 'playwright',
        success: true,
        skipped: true,
        skipReason: 'no_test_config',
        skipHint: 'Add a playwright.config.ts or set Application URL for smoke tests',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // The browser probe runs BEFORE every Playwright path, the smoke path
    // included: the smoke test also drives a Playwright browser, and without
    // one it used to report covered plus a fabricated missing-headers finding.
    // Loud skip: no Playwright browser in this image, so the target's browser
    // tests cannot run. Never let that read as a passing suite.
    if (!findPlaywrightBrowser()) {
      return {
        scanner: 'playwright',
        success: true,
        skipped: true,
        skipReason: 'tool_not_installed',
        skipHint: NO_BROWSER_HINT,
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // The pinned runner must exist too (see PLAYWRIGHT_BIN).
    if (!existsSync(PLAYWRIGHT_BIN)) {
      return {
        scanner: 'playwright',
        success: true,
        skipped: true,
        skipReason: 'tool_not_installed',
        skipHint: `The pinned Playwright runner (${PLAYWRIGHT_BIN}) is missing from this image, so the browser tests were NOT run.`,
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // If we have a targetUrl but no config/tests, run smoke tests
    if (!hasConfig && !hasTests && targetUrl) {
      return await runSmokeTests(targetUrl, startTime);
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('playwright', startTime);
    if (notOptedIn) return notOptedIn;

    const outputFile = claimRepoCodeScratch('playwright', join(tmpdir(), `playwright-results-${Date.now()}.json`));

    // Run Playwright tests with JSON reporter
    const { stdout, stderr } = await execAsync(
      `cd /scan-target && ${PLAYWRIGHT_BIN} test --reporter=json 2>&1 | tee ${outputFile} || true`,
      { maxBuffer: 50 * 1024 * 1024, timeout: 300000 }
    );

    // Did the run actually execute tests? Never covered/0 when it did not.
    const notRun = playwrightRunGap(`${stdout}\n${stderr ?? ''}`);
    if (notRun) {
      logger.warn({ skipReason: notRun.skipReason }, 'Playwright did not run the tests');
      return {
        scanner: 'playwright', success: true, skipped: true, ...notRun,
        findings: [], duration: Date.now() - startTime, rawOutput: stdout.slice(0, 5000),
      };
    }

    // Read the report back through the same exec path that wrote it. This was
    // `cat ... 2>/dev/null || echo "{}"`: a missing or unreadable report became
    // `{}`, which was skipped, and the run returned success with 0 findings.
    let jsonOutput = '';
    let readError = '';
    try {
      ({ stdout: jsonOutput } = await execAsync(`cat ${outputFile}`));
    } catch (e) {
      const err = e as { stderr?: string; message?: string };
      readError = (err.stderr || err.message || '').trim();
    }
    const result = playwrightReport(jsonOutput);
    if (!result) {
      const why = readError ? `reading it failed: ${scrubDiagnostic(readError.split('\n')[0], 200)}`
        : jsonOutput.trim() ? 'it is not a Playwright JSON report (no suites or stats)' : 'it is empty';
      logger.error({ readFailed: Boolean(readError), bytes: jsonOutput.length }, 'Playwright report could not be read back');
      return {
        scanner: 'playwright',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `Playwright produced no readable JSON report (${why}), so whether the browser tests pass is unknown, not clean.`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    // Check for failed tests
    for (const suite of flattenSuites(result.suites || [])) {
      for (const spec of suite.specs || []) {
        for (const test of spec.tests || []) {
          const bad = (test.results ?? []).find((r) => r.status === 'failed' || r.status === 'timedOut');
          if (test.status === 'unexpected' || bad) {
            const timedOut = bad?.status === 'timedOut';
            const err = bad?.errors?.[0] ?? bad?.error ?? test.errors?.[0];
            const severity: Severity = timedOut ? 'medium' : 'high';

            findings.push({
              ruleId: 'PLAYWRIGHT-FAIL',
              severity,
              title: `Playwright: ${timedOut ? 'Test Timeout' : 'Test Failed'} - ${spec.title}`,
              description: err?.message || `Test "${spec.title}" ${bad?.status ?? test.status}`,
              filePath: suite.file?.replace('/scan-target/', '') || '',
              lineNumber: err?.location?.line || null,
              columnNumber: err?.location?.column || null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A04:2021-Insecure Design',
              fixAvailable: false,
              fixDescription: 'Review and fix the failing browser test',
              metadata: {
                suite: suite.title,
                spec: spec.title,
                status: test.status,
                duration: test.duration,
              },
            });
          }
        }
      }
    }

    // Check for high flakiness
    const stats = result.stats;
    if (stats && stats.flaky > 0) {
      const flakyRate = stats.flaky / (stats.expected + stats.unexpected + stats.flaky);
      if (flakyRate > 0.1) {
        findings.push({
          ruleId: 'PLAYWRIGHT-FLAKY',
          severity: 'low',
          title: 'Playwright: High Test Flakiness',
          description: `${stats.flaky} tests are flaky (${(flakyRate * 100).toFixed(1)}% flaky rate)`,
          filePath: null,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: false,
          fixDescription: 'Investigate and fix flaky tests for reliable CI/CD',
          metadata: {
            expected: stats.expected,
            unexpected: stats.unexpected,
            flaky: stats.flaky,
            skipped: stats.skipped,
          },
        });
      }
    }

    logger.info({ findingsCount: findings.length }, 'Playwright browser tests completed');

    return {
      scanner: 'playwright',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
    };
  } catch (error) {
    logger.error({ error }, 'Playwright browser tests failed');
    return {
      scanner: 'playwright',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

/**
 * Run smoke tests against a targetUrl when no Playwright config/tests exist.
 * Checks: page loads (HTTP 2xx), console errors, basic security headers.
 */
export async function runSmokeTests(targetUrl: string, startTime: number): Promise<ScannerResult> {
  const findings: NormalizedFinding[] = [];

  try {
    // The URL never reaches a shell: it is validated, then passed to node as an
    // argv element of execFile (no `sh -c`, no interpolation into the script).
    // `page.goto('${targetUrl}')` inside `node -e "..."` run by
    // exec() let a target URL run commands in the scanner container.
    const url = parseHttpUrl(targetUrl);
    if (!url) {
      return {
        scanner: 'playwright', success: false, findings: [], duration: Date.now() - startTime,
        error: 'The configured target URL is not a valid http(s) URL, so the smoke test was NOT run.',
      };
    }

    let stdout = '';
    let runError = '';
    try {
      ({ stdout } = await execArgv('playwright', 'node', ['-e', SMOKE_SCRIPT, url], {
        maxBuffer: 10 * 1024 * 1024, timeout: 60000,
      }));
    } catch (e) {
      const err = e as { stdout?: string; stderr?: string; message?: string };
      stdout = err.stdout ?? '';
      runError = `${err.stderr ?? ''}\n${err.message ?? ''}`;
    }

    // A failed run is a loud gap, never an empty "success" (it used to fall
    // back to '{}', which then produced a fabricated missing-headers finding).
    let result: { status?: number; headers?: Record<string, string>; consoleErrors?: string[]; error?: string; launchError?: string } | null = null;
    try { result = JSON.parse(stdout.trim()); } catch { result = null; }
    const launchText = `${result?.launchError ?? ''}\n${runError}`;
    if (result?.launchError || BROWSER_LAUNCH_FAILURE.test(launchText) || !result) {
      const launch = Boolean(result?.launchError) || BROWSER_LAUNCH_FAILURE.test(launchText);
      return {
        scanner: 'playwright', success: true, skipped: true,
        skipReason: launch ? 'tool_not_installed' : 'analysis_incomplete',
        skipHint: launch
          ? `${NO_BROWSER_HINT} Playwright said: ${scrubDiagnostic(launchText.trim().split('\n')[0], 200)}`
          : `The Playwright smoke test produced no result, so the target was NOT checked. Output: ${scrubDiagnosticTail((runError || stdout).trim(), 300) || '(none)'}`,
        findings: [], duration: Date.now() - startTime, rawOutput: stdout.slice(0, 2000),
      };
    }

    // Header and status findings need a real HTTP response. `{}`, or a status
    // of 0 with empty headers, is no response at all, and every header would
    // read as "missing".
    const status = typeof result.status === 'number' && Number.isFinite(result.status) ? result.status : 0;
    if (!result.error && status <= 0) {
      return {
        scanner: 'playwright', success: true, skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `The Playwright smoke test returned no HTTP response (status ${status}), so the target's headers were NOT checked. Output: ${scrubDiagnosticTail(stdout.trim(), 300) || '(none)'}`,
        findings: [], duration: Date.now() - startTime, rawOutput: stdout.slice(0, 2000),
      };
    }

    if (result.error) {
      findings.push({
        ruleId: 'PLAYWRIGHT-SMOKE-LOAD',
        severity: 'high',
        title: 'Playwright Smoke: Page Failed to Load',
        description: `Could not load ${targetUrl}: ${result.error}`,
        filePath: redactUrlUserinfo(targetUrl),
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: false,
        fixDescription: 'Ensure the application URL is reachable and returns a valid response',
        metadata: { targetUrl, error: result.error },
      });
    } else {
      // Check HTTP status
      if (result.status && result.status >= 400) {
        findings.push({
          ruleId: 'PLAYWRIGHT-SMOKE-STATUS',
          severity: result.status >= 500 ? 'high' : 'medium',
          title: `Playwright Smoke: HTTP ${result.status}`,
          description: `${targetUrl} returned HTTP ${result.status}`,
          filePath: redactUrlUserinfo(targetUrl),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: 'Investigate the HTTP error status returned by the application',
          metadata: { targetUrl, status: result.status },
        });
      }

      // Check console errors
      if (result.consoleErrors && result.consoleErrors.length > 0) {
        findings.push({
          ruleId: 'PLAYWRIGHT-SMOKE-CONSOLE',
          severity: 'low',
          title: `Playwright Smoke: ${result.consoleErrors.length} Console Error(s)`,
          description: `Browser console errors detected on ${targetUrl}`,
          filePath: redactUrlUserinfo(targetUrl),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: 'Review and fix browser console errors',
          metadata: {
            targetUrl,
            consoleErrors: result.consoleErrors.slice(0, 10),
            totalErrors: result.consoleErrors.length,
          },
        });
      }

      // Check security headers
      const headers = result.headers || {};
      const missingHeaders: string[] = [];
      if (!headers['x-frame-options'] && !headers['content-security-policy']) missingHeaders.push('X-Frame-Options / CSP frame-ancestors');
      if (!headers['x-content-type-options']) missingHeaders.push('X-Content-Type-Options');
      if (!headers['strict-transport-security']) missingHeaders.push('Strict-Transport-Security');

      if (missingHeaders.length > 0) {
        findings.push({
          ruleId: 'PLAYWRIGHT-SMOKE-HEADERS',
          severity: 'medium',
          title: 'Playwright Smoke: Missing Security Headers',
          description: `Missing security headers on ${targetUrl}: ${missingHeaders.join(', ')}`,
          filePath: redactUrlUserinfo(targetUrl),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A05:2021-Security Misconfiguration',
          fixAvailable: true,
          fixDescription: `Add missing security headers: ${missingHeaders.join(', ')}`,
          metadata: { targetUrl, missingHeaders },
        });
      }
    }

    logger.info({ findingsCount: findings.length, targetUrl }, 'Playwright smoke tests completed');

    return {
      scanner: 'playwright',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
    };
  } catch (error) {
    logger.error({ error, targetUrl }, 'Playwright smoke tests failed');
    return {
      scanner: 'playwright',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
