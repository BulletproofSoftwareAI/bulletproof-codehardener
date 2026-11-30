import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { writeFile } from 'fs/promises';
import { execShell, rejectedInputResult, testFile, validateHttpUrl, type ShellExecOptions } from './argv-exec.js';
import { moveAsidePlanted, withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { existsSync as reportExists, readFileSync as readReport } from 'fs';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('backstop', command, options);
const logger = createLogger('scanner-backstop');

interface BackstopScenarioResult {
  pair?: {
    label?: string;
    url?: string;
    viewportLabel?: string;
    /** Set when the browser could not load the page; BackstopJS still marks such a pair "pass". */
    engineErrorMsg?: string;
    /** Set when the pair could not be compared (e.g. "Reference file not found …"). */
    error?: string;
    diff?: {
      isSameDimensions?: boolean;
      dimensionDifference?: { width: number; height: number };
      misMatchPercentage?: string;
    };
    diffImage?: string;
  };
  status?: string;
}

/** The system Chromium in the scanner-extended image. BackstopJS's bundled puppeteer looks for its own Chrome build, which the image does not ship, so every run failed with "Could not find Chrome". */
const SYSTEM_CHROMIUM = '/usr/bin/chromium';

function backstopExecEnv(): NodeJS.ProcessEnv | undefined {
  if (process.env.PUPPETEER_EXECUTABLE_PATH || !reportExists(SYSTEM_CHROMIUM)) return undefined;
  return { PUPPETEER_EXECUTABLE_PATH: SYSTEM_CHROMIUM };
}

const NETWORK_ERROR = /net::ERR_|ECONNREFUSED|ERR_CONNECTION|ENOTFOUND|EAI_AGAIN/;

/**
 * Turn a BackstopJS JSON report into a result. A pair counts as compared only
 * when the browser loaded the page and a numeric mismatch was computed:
 * BackstopJS marks a pair whose page never loaded (`engineErrorMsg`) as "pass",
 * so the status alone is not evidence of a comparison.
 */
export function backstopResultFromReport(content: string, startTime: number): ScannerResult {
  const base = { scanner: 'backstop', duration: Date.now() - startTime };
  let report: { tests?: unknown } | null = null;
  try { report = JSON.parse(content); } catch { report = null; }
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    return { ...base, success: false, findings: [], error: 'BackstopJS report is not a JSON object, so no comparison was made', rawOutput: content.slice(0, 2000) };
  }
  const tests = Array.isArray(report.tests) ? (report.tests as BackstopScenarioResult[]) : [];
  if (tests.length === 0) {
    return { ...base, success: false, findings: [], error: 'BackstopJS report lists no scenarios, so no screenshots were compared', rawOutput: content.slice(0, 2000) };
  }

  const findings: NormalizedFinding[] = [];
  const notCompared: string[] = [];
  let compared = 0;
  for (const test of tests) {
    const pair = test?.pair;
    const label = pair?.label || 'unnamed scenario';
    const why = pair?.engineErrorMsg || pair?.error;
    const mismatch = parseFloat(pair?.diff?.misMatchPercentage ?? '');
    if (!pair || why || !Number.isFinite(mismatch)) {
      notCompared.push(`${label}${pair?.viewportLabel ? ` (${pair.viewportLabel})` : ''}: ${why ? scrubDiagnostic(why, 300) : 'no mismatch was computed'}`);
      continue;
    }
    compared++;
    if (test.status !== 'fail') continue;
    let severity: Severity = 'info';
    if (mismatch > 10) severity = 'high';
    else if (mismatch > 5) severity = 'medium';
    else if (mismatch > 1) severity = 'low';
    findings.push({
      ruleId: 'BACKSTOP-VISUAL-DIFF',
      severity,
      title: `BackstopJS: Visual Regression - ${label}${pair.viewportLabel ? ` (${pair.viewportLabel})` : ''}`,
      description: `Visual difference of ${mismatch}% detected for "${label}"${pair.url ? ` at ${pair.url}` : ''}`,
      filePath: pair.diffImage?.replace('/scan-target/', '') || null,
      lineNumber: null,
      columnNumber: null,
      codeSnippet: null,
      cweId: null,
      owaspCategory: null,
      fixAvailable: false,
      fixDescription: 'Review visual differences and update reference images if intentional',
      metadata: {
        label,
        url: pair.url ?? null,
        viewport: pair.viewportLabel ?? null,
        misMatchPercentage: mismatch,
        isSameDimensions: pair.diff?.isSameDimensions ?? null,
        dimensionDifference: pair.diff?.dimensionDifference ?? null,
      },
    });
  }

  const evidence = {
    checksPerformed: ['Screenshot capture per scenario and viewport', 'Pixel comparison against the reference images'],
    scanScope: `${compared} of ${tests.length} scenario/viewport pair(s) compared`,
  };
  if (compared === 0) {
    if (notCompared.every((n) => NETWORK_ERROR.test(n))) {
      return {
        ...base, success: true, skipped: true, skipReason: 'target_unreachable', findings: [],
        skipHint: `BackstopJS could not load any page (${notCompared[0]}), so no screenshots were compared.`,
      };
    }
    return { ...base, success: false, findings: [], error: `BackstopJS compared no screenshots: ${notCompared.slice(0, 3).join('; ')}`, rawOutput: content.slice(0, 2000) };
  }
  if (notCompared.length > 0) {
    return {
      ...base, success: true, skipped: true, skipReason: 'analysis_incomplete', findings, evidence,
      skipHint: `BackstopJS compared ${compared} of ${tests.length} pair(s); ${notCompared.length} were NOT compared: ${notCompared.slice(0, 3).join('; ')}`,
    };
  }
  return { ...base, success: true, findings, rawOutput: content, evidence };
}

export async function runBackstop(jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed /tmp path
  // survived across scans, so a run whose tool wrote nothing read the previous
  // scan's report.
  return withScanTempDir('backstop', (reportDir) => runBackstopIn(jobData, claimRepoCodeScratch('backstop', reportDir)));
}

async function runBackstopIn(jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();

  try {
    // Check for BackstopJS config
    const configCheck = testFile('/scan-target/backstop.json') ? 'exists' : 'missing';
    const hasConfig = configCheck.trim() === 'exists';
    const targetUrl = jobData.targetUrl;

    if (!hasConfig && !targetUrl) {
      logger.info('No BackstopJS configuration or target URL found');
      return {
        scanner: 'backstop',
        success: true,
        skipped: true,
        skipReason: 'no_test_config',
        skipHint: 'Add a backstop.json or set Application URL to enable visual regression testing',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('backstop', startTime);
    if (notInImage) return notInImage;
    const execEnv = backstopExecEnv();

    // If no config but we have a targetUrl, generate a minimal config for baseline capture
    if (!hasConfig && targetUrl) {
      const urlCheck = validateHttpUrl(targetUrl);
      if (!urlCheck.ok) return rejectedInputResult('backstop', urlCheck.error, startTime);
      const minimalConfig = JSON.stringify({
        id: 'codehardener-baseline',
        viewports: [
          { label: 'desktop', width: 1920, height: 1080 },
          { label: 'tablet', width: 768, height: 1024 },
          { label: 'mobile', width: 375, height: 812 },
        ],
        scenarios: [
          {
            label: 'Homepage',
            url: targetUrl,
            delay: 2000,
            misMatchThreshold: 0.1,
          },
        ],
        paths: {
          bitmaps_reference: `${reportDir}/data/bitmaps_reference`,
          bitmaps_test: `${reportDir}/data/bitmaps_test`,
          engine_scripts: `${reportDir}/data/engine_scripts`,
          html_report: `${reportDir}/data/html_report`,
          json_report: `${reportDir}/data/json_report`,
        },
        engine: 'puppeteer',
        engineOptions: { args: ['--no-sandbox'] },
        report: ['json'],
      });

      // Written with fs, not `echo '…' > file`: the config embeds the
      // user-supplied targetUrl and must never pass through a shell.
      await writeFile(`${reportDir}/backstop-auto.json`, `${minimalConfig}\n`);

      // Reference run first (creates baseline), then test run
      await execAsync(
        `backstop reference --config=${reportDir}/backstop-auto.json 2>/dev/null || true`,
        { maxBuffer: 50 * 1024 * 1024, timeout: 300000, env: execEnv }
      );
      await execAsync(
        `backstop test --config=${reportDir}/backstop-auto.json 2>/dev/null || true`,
        { maxBuffer: 50 * 1024 * 1024, timeout: 300000, env: execEnv }
      );

      // Both runs end in `|| true`: only the test run's own report shows they ran.
      if (!reportExists(`${reportDir}/data/json_report/jsonReport.json`)) {
        return {
          scanner: 'backstop',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: 'BackstopJS wrote no report for the target URL, so no screenshots were compared',
        };
      }
      // The reference and test runs both end in `|| true`, and an existing
      // report is not evidence either: BackstopJS writes one, with every pair
      // "pass", when the page never loaded. The report's own pairs decide.
      const autoResult = backstopResultFromReport(readReport(`${reportDir}/data/json_report/jsonReport.json`, 'utf-8'), startTime);
      logger.info({ targetUrl, findingsCount: autoResult.findings.length, skipReason: autoResult.skipReason }, 'BackstopJS auto-config run completed');
      return autoResult;
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('backstop', startTime);
    if (notOptedIn) return notOptedIn;

    // The report is written inside the repo, which could commit one: move any
    // existing report aside first, so what is read below is this run's.
    const reportPath = '/scan-target/backstop_data/json_report/jsonReport.json';
    moveAsidePlanted(reportPath);

    // Run BackstopJS test with existing config
    await execAsync(
      `cd /scan-target && backstop test --config=backstop.json 2>/dev/null || true`,
      { maxBuffer: 50 * 1024 * 1024, timeout: 300000, env: execEnv }
    );

    // Check for report. `cat || echo "{}"` turned a run that wrote nothing into
    // an empty, clean report.
    if (!reportExists(reportPath)) {
      return {
        scanner: 'backstop',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `BackstopJS wrote no report at ${reportPath.replace('/scan-target/', '')} (a custom paths.json_report is not read), so no comparison was made`,
      };
    }
    const result = backstopResultFromReport(readReport(reportPath, 'utf-8'), startTime);
    logger.info({ findingsCount: result.findings.length, skipReason: result.skipReason }, 'BackstopJS visual regression test completed');
    return result;
  } catch (error) {
    logger.error({ error }, 'BackstopJS visual regression test failed');
    return {
      scanner: 'backstop',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
