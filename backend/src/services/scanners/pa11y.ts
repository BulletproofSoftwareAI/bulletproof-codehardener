import { randomUUID } from 'crypto';
import { existsSync } from 'fs';
import { readFile, writeFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import { runTool } from './run-tool.js';
import { redactUrlUserinfo, scrubDiagnostic } from './scrub-diagnostic.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';

const logger = createLogger('scanner-pa11y');

const SCAN_TARGET = '/scan-target';

/** Candidate pa11y-ci config files, in the order pa11y-ci itself resolves them. */
const PA11YCI_CONFIGS = ['.pa11yci', '.pa11yci.json'];

interface Pa11yIssue {
  code: string;
  type: 'error' | 'warning' | 'notice';
  typeCode: number;
  message: string;
  context: string;
  selector: string;
  runner: string;
  runnerExtras: Record<string, any>;
}

interface Pa11yResult {
  documentTitle: string;
  pageUrl: string;
  issues: Pa11yIssue[];
}

function mapSeverity(type: string): Severity {
  const map: Record<string, Severity> = {
    'error': 'high',
    'warning': 'medium',
    'notice': 'low',
  };
  return map[type] || 'info';
}

/**
 * The Chromium launch configuration pa11y needs in this container.
 *
 * ── The cause is the SANDBOX, not the executable path ───────────────────────
 * The original diagnosis was an unset `PUPPETEER_EXECUTABLE_PATH`. Setting it
 * does NOT fix the failure. Measured, the real cause is the Chromium sandbox:
 *
 *   Failed to move to new namespace: ... failed: errno = Operation not permitted
 *   FATAL: zygote_host_impl_linux.cc:207
 *
 * The container runs unprivileged with no `CapAdd` and default seccomp, so the
 * zygote cannot enter a new namespace. `--no-sandbox` is required.
 * `--disable-dev-shm-usage` goes with it because the default 64 MB `/dev/shm`
 * crashes the renderer on any substantial page.
 *
 * The executable path is pinned as well (overridable) because pa11y's bundled
 * Puppeteer Chromium is not what this image ships.
 */
function chromeLaunchConfig(): { executablePath: string; args: string[] } {
  return {
    executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/chromium',
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  };
}

/** Locate the project's pa11y-ci config, if it has one. */
function findPa11yCiConfig(): string | null {
  for (const name of PA11YCI_CONFIGS) {
    const path = join(SCAN_TARGET, name);
    if (existsSync(path)) return path;
  }
  return null;
}

/**
 * Normalise one pa11y-ci result entry into an issue list.
 *
 * pa11y-ci writes `results: { "<url>": [ ...issues ] }` — the value is the ARRAY
 * itself. Reading only `data.issues` yields `undefined` for that shape and
 * silently produces zero findings from a run that found some, which is the same
 * class of silent emptiness this requirement exists to remove. Both shapes are
 * accepted so the pa11y-ci branch actually reports what it found.
 */
function issuesOf(data: unknown): Pa11yIssue[] {
  if (Array.isArray(data)) return data as Pa11yIssue[];
  if (data && typeof data === 'object') {
    const issues = (data as { issues?: unknown }).issues;
    if (Array.isArray(issues)) return issues as Pa11yIssue[];
  }
  return [];
}

/**
 * A pa11y-ci PAGE-LOAD FAILURE rather than an accessibility issue.
 *
 * pa11y-ci stores the thrown Error for a page it could not load, and the json
 * reporter serialises it to `{message}` alone. A real issue always carries both
 * `code` and `type`, so the absence of BOTH — with a `message` present — is the
 * discriminator. Requiring both absent keeps this narrow: a future pa11y record
 * that gained a `message` but kept its `code` is still treated as an issue.
 */
function isLoadError(issue: Pa11yIssue): boolean {
  const raw = issue as unknown as Record<string, unknown>;
  return typeof raw.message === 'string'
    && raw.code === undefined
    && raw.type === undefined;
}

/**
 * An accessibility issue is a finding only when pa11y says which check failed
 * (`code`) and what it found (`message`). pa11y 9.1.1 and pa11y-ci 4.1.1 write
 * both on every issue. Anything else (`{}`, a record with only a `type`) is not
 * something pa11y found and never becomes "Pa11y: Accessibility Issue".
 */
export function isRealPa11yIssue(issue: unknown): boolean {
  if (!issue || typeof issue !== 'object') return false;
  const raw = issue as Record<string, unknown>;
  return typeof raw.code === 'string' && raw.code.trim() !== ''
    && typeof raw.message === 'string' && raw.message.trim() !== '';
}

/** A pa11y-ci per-URL value it really writes: an issue array (or `{issues: [...]}`). */
function isIssueList(data: unknown): boolean {
  if (Array.isArray(data)) return true;
  return !!data && typeof data === 'object' && Array.isArray((data as { issues?: unknown }).issues);
}

export async function runPa11y(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const targetUrl = jobData.targetUrl;

  const ciConfigPath = targetUrl ? null : findPa11yCiConfig();

  if (!targetUrl && !ciConfigPath) {
    logger.info('No target URL or pa11y config found');
    return {
      scanner: 'pa11y',
      success: true,
      skipped: true,
      skipReason: 'no_target_url',
      skipHint: 'Add Application URL in Project Settings to enable accessibility scanning',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  // pa11y / pa11y-ci ship only in the opt-in scanner-extended image: name that
  // as the reason (a loud `tool_not_installed` skip) rather than surfacing it as
  // an `exec_error` failure from runTool below.
  const notInImage = extendedImageGate('pa11y', startTime);
  if (notInImage) return notInImage;

  // Scan-scoped temp files. `/tmp` is shared by concurrent scans, so the names
  // carry a UUID rather than only a timestamp.
  const runId = `${Date.now()}-${randomUUID()}`;
  const configPath = claimRepoCodeScratch('pa11y', join(tmpdir(), `pa11y-config-${runId}.json`));
  const outputFile = claimRepoCodeScratch('pa11y', join(tmpdir(), `pa11y-results-${runId}.json`));

  try {
    let results: Pa11yResult[] = [];
    let rawOutput: string;
    // Pages whose pa11y-ci entry is not an issue list (`{}`, `null`).
    const unreadablePages: string[] = [];

    if (targetUrl) {
      // ── Single-URL branch ────────────────────────────────────────────────
      // Was: `pa11y "${url}" --reporter json --standard WCAG2AA 2>/dev/null || echo "[]"`.
      // `2>/dev/null` destroyed the launcher's diagnostic and `|| echo "[]"`
      // substituted a syntactically valid EMPTY RESULT SET on crash, so the
      // parser downstream saw a clean scan rather than a dead browser. That
      // fabrication is the precise defect; it is not replaced by a different
      // fabrication here.
      await writeFile(configPath, JSON.stringify({ chromeLaunchConfig: chromeLaunchConfig() }), 'utf-8');

      const run = await runTool('pa11y',
        'pa11y',
        [targetUrl, '--reporter', 'json', '--standard', 'WCAG2AA', '--config', configPath],
        {
          maxBuffer: 50 * 1024 * 1024,
          timeout: 120000,
          // pa11y exits 2 when it FINDS issues. That is the tolerance the old
          // `|| true` was reaching for — declared here, where "found issues" and
          // "crashed" stay distinguishable, instead of in a shell operator that
          // erases both.
          findingsExitCodes: [2],
          // ── ADV-G1: declare stdout as the findings channel ────────────────
          // Without these two, a declared exit 2 — pa11y ASSERTING it found
          // issues — with empty or issue-less stdout reached `runTool`'s `clean`
          // arm, and the `if (run.stdout.trim() !== '')` below then skipped
          // parsing and returned success with zero findings. This was the ONLY
          // undefended site of that defect: `axe-core`, `zap` and the `pa11y-ci`
          // branch below all read a report FILE afterwards and fail on an absent
          // or empty one, but this branch's findings never leave stdout.
          //
          // MEASURED (spec rev-7 §, in-container): clean page → exit 0, stdout
          // `[]`, 2 B; H37 violation → exit 2, 290 B. pa11y therefore always
          // emits a frame, and exit 2 has never once been observed empty — so
          // neither declaration can fail a run that legitimately found nothing.
          alwaysEmitsOutput: true,
          // THROWS on an unrecognised shape rather than returning 0. The first
          // version ended `?? 0`, which meant a well-formed but foreign payload
          // — `{"error":"browser execution context destroyed"}`, `null`, a bare
          // number — counted as zero issues and, on exit 0, classified `clean`.
          // That is the silent-zero this module exists to remove, reintroduced
          // inside its own fix. `RunToolOptions.parse` is documented to THROW to
          // declare output unreadable; doing so yields `unparseable_output`.
          parse: (out) => {
            const parsed: unknown = JSON.parse(out);
            if (Array.isArray(parsed)) return parsed.length;
            const issues = (parsed as Pa11yResult | null)?.issues;
            if (Array.isArray(issues)) return issues.length;
            throw new Error(
              'pa11y JSON reporter returned an unrecognised shape: '
              + (parsed === null ? 'null' : typeof parsed),
            );
          },
        },
      );

      if (!run.success) {
        logger.error({ failureReason: run.failureReason, error: run.error }, 'Pa11y accessibility test failed');
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: run.stdout || run.stderr,
          error: run.error,
        };
      }

      // REAL bytes. Never `[]`, never `{}`, never a placeholder.
      rawOutput = run.stdout;

      if (run.stdout.trim() !== '') {
        let parsed: unknown;
        try {
          parsed = JSON.parse(run.stdout);
        } catch (error) {
          return {
            scanner: 'pa11y',
            success: false,
            findings: [],
            duration: Date.now() - startTime,
            rawOutput,
            error:
              `pa11y exited ${run.code} but its JSON reporter output could not be parsed: `
              + `${error instanceof Error ? error.message : String(error)}. `
              + `stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
          };
        }
        results = Array.isArray(parsed)
          ? [{ pageUrl: targetUrl, documentTitle: '', issues: parsed as Pa11yIssue[] }]
          : [parsed as Pa11yResult];
      }
    } else {
      // ── pa11y-ci branch: a TWO-STAGE pipeline, classified at each stage ───
      // Converting only the single-URL branch would leave any project carrying a
      // `.pa11yci` file scanning exactly as blind as before, while an acceptance
      // test using the single-URL path passed.

      // The same chromeLaunchConfig fix applies here, but pa11y-ci's `--config`
      // is the WHOLE config — passing a fresh one would drop the project's own
      // `urls` list and scan nothing. The project's config is read and MERGED,
      // so its URLs survive and its defaults gain the launch options.
      const projectConfigPath = ciConfigPath as string;
      let projectConfig: Record<string, unknown>;
      try {
        projectConfig = JSON.parse(await readFile(projectConfigPath, 'utf-8')) as Record<string, unknown>;
      } catch (error) {
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error:
            `pa11y-ci config ${projectConfigPath} could not be read as JSON: `
            + `${scrubDiagnostic(error instanceof Error ? error.message : String(error))}`,
        };
      }
      // ── A config that resolves to NO URL assessed nothing ──────────────────
      // `findPa11yCiConfig()` only checks that a `.pa11yci` file EXISTS, never
      // that it names a URL, so a config resolving to zero pages reaches here by
      // the ordinary path. Left unguarded, pa11y-ci exits 0 printing
      // `{"total":0,…,"results":{}}`; `{}` is a truthy object, so the envelope
      // check passes, the reduce returns 0 and the scan reads as CLEAN having
      // assessed no page. Caught before the run so the operator is told "nothing
      // to scan" rather than the untrue "output could not be read".
      //
      // THE INVARIANT, which is `pa11yCi(urls.concat(config.urls || []), …)` in
      // pa11y-ci's bin entry point — cited by expression rather than line number,
      // because the line moves on every release and a stale citation is worse
      // than none:
      //   * every FALSY value collapses via `||`  -> zero pages
      //   * a non-array is wrapped by `[].concat` -> a bare string, or a bare
      //     `{url: …}` object, is a VALID one-page config
      //   * `[]` is truthy but still yields length 0
      // So normalise the same way and skip only when nothing resolves. Matching
      // this by TYPE rather than by truthiness is what makes the guard wrong in
      // both directions, and it has been wrong in both: too narrow on the array
      // side skipped a real one-page config, too narrow on the falsy side let
      // `""`/`0`/`false` through to a clean scan of nothing. Each direction is
      // pinned by its own test in scanner-exec-blindness.test.ts; the history is
      // in the commit log, not here.
      const rawUrls = projectConfig.urls;
      const configuredUrls = rawUrls
        ? (Array.isArray(rawUrls) ? rawUrls : [rawUrls])
        : [];
      if (configuredUrls.length === 0) {
        logger.warn({ projectConfigPath }, 'Pa11y-ci config names no URLs — nothing to assess');
        return {
          scanner: 'pa11y',
          success: true,
          skipped: true,
          skipReason: 'no_target_url',
          skipHint:
            `${projectConfigPath} contains no \`urls\` entries, so pa11y-ci would assess no page. `
            + 'Add the URLs to scan, or set an Application URL on the project.',
          findings: [],
          duration: Date.now() - startTime,
        };
      }

      // The repository's .pa11yci is passed to pa11y-ci as its config, and
      // pa11y and pa11y-ci load the `runners` and `reporters` it names with
      // require(): an absolute path to a file in the repository runs that file.
      // So this branch runs repository code: only with the operator opt-in.
      const notOptedIn = repoCodeGate('pa11y', startTime);
      if (notOptedIn) return notOptedIn;

      const defaults = (projectConfig.defaults && typeof projectConfig.defaults === 'object')
        ? projectConfig.defaults as Record<string, unknown>
        : {};
      // `urls` is written back NORMALISED so the gate above and the run below
      // cannot disagree. Passing the raw value on made the check and the scan
      // apply two different rules, which is what let a config pass the gate and
      // still resolve to zero pages downstream.
      await writeFile(
        configPath,
        JSON.stringify({
          ...projectConfig,
          urls: configuredUrls,
          defaults: { ...defaults, chromeLaunchConfig: chromeLaunchConfig() },
        }),
        'utf-8',
      );

      // Stage 1 — THE RUN. Was:
      //   `cd /scan-target && pa11y-ci --reporter json > ${outputFile} 2>/dev/null || true`
      // stdout was redirected to a file, so the EXIT CODE was the only signal
      // this stage had, and `|| true` destroyed it outright. It now keeps its
      // own classifier outcome.
      //
      // The report is captured here and written to `outputFile` rather than
      // shell-redirected, because `execFile` runs no shell. The two-stage shape
      // is preserved deliberately: stage 2 remains a real file read with its own
      // distinct outcomes, and the on-disk artefact still exists.
      const run = await runTool('pa11y',
        'pa11y-ci',
        ['--reporter', 'json', '--config', configPath],
        {
          maxBuffer: 50 * 1024 * 1024,
          timeout: 300000,
          cwd: SCAN_TARGET,
          // pa11y-ci's real exit contract — MEASURED in-container
          // (docker exec codehardener-scanner-1, pa11y-ci@4.1.1,
          // /usr/local/lib/node_modules/pa11y-ci/bin/pa11y-ci.js:101-112):
          //   exit 2 — errors >= threshold: FINDINGS (report already on stdout)
          //   exit 0 — under threshold: CLEAN
          //   exit 1 — caught exception (`.catch` handler): CRASH
          // Do not re-derive or change this without re-verifying in-container.
          // A config-level failure also surfaces as a crash, which is why stage
          // 2's parse is what ultimately separates them: an unreadable report is
          // a failure regardless of the code that accompanied it.
          findingsExitCodes: [2],
          // ── ADV-G1 at the SIBLING site (gate (e) re-review) ────────────────
          // The original commit excluded this branch on the grounds that it
          // "reads a report FILE afterwards and fails on an absent or empty
          // one". That reasoning was WRONG: `:296` below writes `run.stdout`
          // INTO that file, so stdout is this branch's findings channel too, and
          // the stage-2 read defends ABSENT and EMPTY — not a well-formed
          // envelope missing `results`. pa11y-ci exit 2 (asserting errors >=
          // threshold) plus such an envelope left `results` undefined at :358,
          // `results` stayed `[]`, and the scan returned success with zero
          // findings — ADV-G1 alive at the one site the commit reasoned about.
          //
          // Declaring `parse` alone (NOT `alwaysEmitsOutput`) is deliberate: it
          // makes exit 2 + empty stdout a `contradictory_exit`, while exit 0 +
          // empty stdout still returns 0 here and flows to stage 2 unchanged, so
          // the two-stage "no report was produced" path keeps its own message.
          parse: (out) => {
            if (out.trim() === '') return 0; // stage 2's file read is authoritative here
            const parsed: unknown = JSON.parse(out);
            const results = (parsed as { results?: unknown } | null)?.results;
            if (!results || typeof results !== 'object') {
              throw new Error(
                'pa11y-ci JSON reporter returned no `results` envelope: '
                + (parsed === null ? 'null' : typeof parsed),
              );
            }
            return Object.values(results as Record<string, unknown>)
              .reduce<number>((total, entry) => total + issuesOf(entry).length, 0);
          },
        },
      );

      if (!run.success) {
        // Stage 2 must NEVER run as though stage 1 succeeded. An absent report
        // after a failed run is a CONSEQUENCE, not a finding.
        logger.error({ failureReason: run.failureReason, error: run.error }, 'Pa11y-ci run failed');
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: run.stdout || run.stderr,
          error: run.error,
        };
      }

      // The artefact is written ONLY when the run actually produced a report.
      // `execFile` runs no shell, so pa11y-ci's stdout is captured here rather
      // than shell-redirected — but a run that printed nothing must leave NO
      // file, so that "no report was produced" stays distinguishable from "an
      // empty report was produced". Creating the file unconditionally would
      // collapse the first case into the second, which is the same collapse
      // `|| echo "{}"` performed one step later.
      if (run.stdout !== '') {
        await writeFile(outputFile, run.stdout, 'utf-8');
      }

      // Stage 2 — THE READ. Was:
      //   `const { stdout } = await execAsync(\`cat ${outputFile} 2>/dev/null || echo "{}"\`)`
      //   `rawOutput = stdout;`
      // A file read wearing a shell command, whose three outcomes were collapsed
      // into "clean" by fabricating a well-formed 2-byte `{}` — which then went
      // STRAIGHT INTO `rawOutput`, the value the non-vacuity gate reads. 2 bytes
      // passes any byte-count gate, so the crash was invisible end to end.
      // The three outcomes are now distinct.
      let report: string;
      try {
        report = await readFile(outputFile, 'utf-8');
      } catch (error) {
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          // REAL bytes from the run, so the frame at the gate is diagnostic text
          // rather than a fabricated `{}`.
          rawOutput: run.stdout || run.stderr,
          error:
            `pa11y-ci produced no readable report at ${outputFile}, so no page was assessed: `
            + `${error instanceof Error ? error.message : String(error)}. `
            + `stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
        };
      }

      rawOutput = report;

      if (report.trim() === '') {
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput,
          error:
            `pa11y-ci wrote a zero-length report to ${outputFile}. An empty report is not a clean `
            + `accessibility run. stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
        };
      }

      let ciResult: { results?: Record<string, unknown> };
      try {
        ciResult = JSON.parse(report) as { results?: Record<string, unknown> };
      } catch (error) {
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput,
          error:
            `pa11y-ci wrote ${report.length} bytes to ${outputFile} that could not be parsed as `
            + `JSON (a truncated report reads exactly like this): `
            + `${scrubDiagnostic(error instanceof Error ? error.message : String(error))}`,
        };
      }

      if (ciResult.results) {
        results = Object.entries(ciResult.results).map(([url, data]) => ({
          pageUrl: url,
          documentTitle: '',
          issues: issuesOf(data),
        }));
        for (const [url, data] of Object.entries(ciResult.results)) {
          if (!isIssueList(data)) unreadablePages.push(url);
        }
      }

      // pa11y-ci writes one `results` key per configured URL, an empty array for
      // a clean page (`{"total":2,"passes":2,"errors":0,"results":{"<url>":[]}}`,
      // pa11y-ci 4.1.1). The config named at least one URL (checked above), so a
      // report with no page in it assessed nothing.
      if (results.length === 0) {
        return {
          scanner: 'pa11y',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput,
          error:
            `pa11y-ci was configured with ${configuredUrls.length} URL(s) but its report lists no page, `
            + 'so no page was assessed.',
        };
      }
    }

    // A page whose entries are all neither an issue nor a load error (`[{}]`),
    // or whose pa11y-ci entry is not an issue list, is output pa11y does not
    // write. Its page was not shown to be assessed, so the run is not clean.
    for (const page of results) {
      const issues = page.issues || [];
      if (issues.length > 0 && issues.every((i) => !isRealPa11yIssue(i) && !isLoadError(i))) {
        unreadablePages.push(page.pageUrl);
      }
    }
    if (unreadablePages.length > 0) {
      // Scrubbed where it is built: page URLs come from pa11y's report and can carry
      // `https://user:pass@host` userinfo, which this error would otherwise ship.
      const shown = scrubDiagnostic(unreadablePages.slice(0, 5).join(', '));
      return {
        scanner: 'pa11y',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput,
        error:
          `pa11y returned entries that are neither accessibility issues nor page-load errors for `
          + `${unreadablePages.length} page(s) (${shown}${unreadablePages.length > 5 ? ', …' : ''}), `
          + 'so those pages were not shown to be assessed.',
      };
    }

    // ── An unreachable page is a coverage gap, not an accessibility verdict ────
    // pa11y-ci does not only emit issues: for a page it cannot load it stores the
    // Error OBJECT itself (lib/pa11y-ci.js:132) and the json reporter serialises
    // it to `{message}` — no `code`, no `type`. MEASURED: a run against an
    // unreachable URL exits 2 with `{"<url>":[{"message":"net::ERR_UNSAFE_PORT …"}]}`.
    // Those entries are NOT findings. Before this, the parse counted them as one
    // issue each (so the contradictory-exit gate stayed quiet), then the mapper
    // read `issue.code` — undefined — into `getWCAGTitle`, `code.split('.')` threw,
    // and the outer catch reported an internal crash. Neither outcome tells the
    // operator the truth, which is that nothing was assessed. When EVERY entry is
    // a load error the target was never reached: this is the pa11y twin of
    // nuclei's ADV-G4 `target_unreachable` skip, and it is priced as the same
    // coverage gap rather than read as a clean accessibility scan.
    // Decided PER PAGE, never over the flattened issue corpus. Flattening cannot
    // see a page that loaded and was CLEAN, because such a page contributes zero
    // entries — so `allIssues.every(isLoadError)` was true whenever ONE page was
    // unreachable and every other page was clean, and a whole multi-page
    // assessment was discarded as `target_unreachable`. MEASURED through this
    // module: 9 clean pages + 1 unreachable returned
    // `skipped:true, skipReason:'target_unreachable'` with a hint claiming
    // pa11y-ci "could not load any of the 10 target pages" — false for nine of
    // them. A page votes on its own evidence: it is unreachable when it produced
    // entries, at least one is a load error, and none is a real issue.
    const isUnreachablePage = (page: Pa11yResult): boolean => {
      const issues = page.issues || [];
      return issues.some(isLoadError) && !issues.some(isRealPa11yIssue);
    };
    const unreachablePages = results.filter(isUnreachablePage);
    const assessedPages = results.length - unreachablePages.length;

    // Skip ONLY when nothing was assessed. If even one page loaded, the scan holds
    // real evidence and must report it; the unreached pages are surfaced as
    // partial coverage below rather than thrown away with the rest.
    if (unreachablePages.length > 0 && assessedPages === 0) {
      const firstIssue = (unreachablePages[0].issues || [])[0] as unknown as { message?: string } | undefined;
      // Puppeteer prose naming the URL: scrubbed where it is read, for the skipHint below as well as the log.
      const firstMessage = scrubDiagnostic(firstIssue?.message ?? 'unknown error', 500);
      logger.error(
        // `firstMessage` is Puppeteer prose naming the URL; scrubbed here because the
        // logger's URL serializer covers only the `targetUrl`/`loginUrl` keys.
        { targetUrl: targetUrl ?? null, pages: unreachablePages.length, firstMessage: scrubDiagnostic(firstMessage, 500) },
        'Pa11y: every page failed to load — zero findings is vacuous',
      );
      return {
        scanner: 'pa11y',
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint:
          `pa11y-ci could not load ${unreachablePages.length === 1 ? 'the target page' : `any of the ${unreachablePages.length} target pages`} `
          + `(${firstMessage}), so no page was assessed. Confirm the URL is running and reachable `
          + 'from the scanner container.',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    for (const result of results) {
      // Load errors are EXCLUDED from mapping, not merely tolerated by
      // `getWCAGTitle`'s undefined guard. A load error carries no `code`, so it
      // mapped to a finding with `ruleId: undefined` — which violates
      // `NormalizedFinding.ruleId: string` at runtime and persists as a NULL
      // `rule_id` — titled "Pa11y: Accessibility Issue" with
      // "Fix accessibility issue for selector: undefined". That is a FALSE
      // FINDING invented from a page that was never assessed, and it also
      // masked the gap: the page counted as scanned. The guard stays as defence
      // in depth for any other record that loses its code.
      for (const issue of (result.issues || []).filter((i) => !isLoadError(i) && isRealPa11yIssue(i))) {
        findings.push({
          ruleId: issue.code,
          severity: mapSeverity(issue.type),
          title: `Pa11y: ${getWCAGTitle(issue.code)}`,
          description: issue.message,
          // Userinfo stripped (gate (e) round 9): a DAST target reached as
          // `https://user:pass@host` must not write the credential into findings.
          filePath: redactUrlUserinfo(result.pageUrl),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Fix accessibility issue for selector: ${issue.selector}`,
          metadata: {
            wcagCode: issue.code,
            type: issue.type,
            context: issue.context,
            selector: issue.selector,
            runner: issue.runner,
            pageUrl: redactUrlUserinfo(result.pageUrl),
          },
        });
      }
    }

    // Summarize by type
    const errorCount = findings.filter(f => f.severity === 'high').length;
    const warningCount = findings.filter(f => f.severity === 'medium').length;

    if (errorCount > 10) {
      findings.push({
        ruleId: 'PA11Y-HIGH-ERRORS',
        severity: 'critical',
        title: 'Pa11y: Many Accessibility Errors',
        description: `Found ${errorCount} accessibility errors across scanned pages`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: false,
        fixDescription: 'Address accessibility errors to meet WCAG compliance',
        metadata: {
          errorCount,
          warningCount,
        },
      });
    }

    logger.info(
      { findingsCount: findings.length, assessedPages, unreachablePages: unreachablePages.length },
      'Pa11y accessibility test completed',
    );

    // PARTIAL COVERAGE IS STATED, not implied by silence. Reaching here with any
    // unreachable page means the scan holds real evidence AND a real gap: some
    // pages were assessed, some were never loaded. Without this the row reads as
    // a complete assessment of every configured page, which is the same
    // "unassessed presented as clean" class the whole increment exists to remove.
    // BOUNDED, and the cut is STATED (gate (e) round 8). A `.pa11yci` may name
    // arbitrarily many URLs, each up to browser URL limits, and this string is
    // persisted into the `scanners_executed` JSONB column, forwarded to the
    // dashboard and rendered into reports — the same unbounded-attacker-authored-
    // data hazard the codebase already bounds for `filesReadLog`, and that the
    // `error` cap in this very change cites. Silence about the cut is the thing
    // `filesReadLog`'s own invariant forbids, so the remainder is named.
    const MAX_LISTED_PAGES = 20;
    const listed = unreachablePages.slice(0, MAX_LISTED_PAGES).map((p) => p.pageUrl).join(', ');
    const elided = unreachablePages.length - MAX_LISTED_PAGES;
    const unreachedScope = unreachablePages.length > 0
      ? `${assessedPages} of ${results.length} page(s) assessed; ${unreachablePages.length} `
        + `could NOT be loaded and were not assessed: ${listed}`
        + (elided > 0 ? ` … and ${elided} more` : '')
      : null;

    return {
      scanner: 'pa11y',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput,
      ...(unreachedScope ? { evidence: { scanScope: unreachedScope } } : {}),
    };
  } catch (error) {
    logger.error({ error }, 'Pa11y accessibility test failed');
    return {
      scanner: 'pa11y',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  } finally {
    await rm(configPath, { force: true }).catch(() => {});
    await rm(outputFile, { force: true }).catch(() => {});
  }
}

function getWCAGTitle(code?: string): string {
  // `code` is optional because pa11y-ci does not only emit ISSUES. When a page
  // cannot be loaded it stores the Error OBJECT itself (lib/pa11y-ci.js:132) and
  // the json reporter serialises it to `{message}` — no `code`, no `type`. That
  // record reached here and `code.split('.')` threw, which the outer catch turned
  // into `success:false, "Cannot read properties of undefined (reading 'split')"`.
  // An unreachable accessibility target surfaced as an internal crash instead of
  // the `target_unreachable` skip its nuclei twin already produces (INC-4 backlog).
  if (!code) return 'Accessibility Issue';
  // Map common WCAG codes to readable titles
  const codeMap: Record<string, string> = {
    'WCAG2AA.Principle1.Guideline1_1.1_1_1.H37': 'Missing Image Alt Text',
    'WCAG2AA.Principle1.Guideline1_3.1_3_1.H44.NonExistent': 'Missing Form Label',
    'WCAG2AA.Principle1.Guideline1_4.1_4_3.G18': 'Insufficient Color Contrast',
    'WCAG2AA.Principle2.Guideline2_4.2_4_1.H64.1': 'Missing Frame Title',
    'WCAG2AA.Principle2.Guideline2_4.2_4_4.H77': 'Unclear Link Text',
    'WCAG2AA.Principle4.Guideline4_1.4_1_1.F77': 'Duplicate ID',
    'WCAG2AA.Principle4.Guideline4_1.4_1_2.H91': 'Missing ARIA Role',
  };

  return codeMap[code] || code.split('.').pop() || 'Accessibility Issue';
}
