import { randomUUID } from 'crypto';
import { existsSync, readdirSync } from 'fs';
import { readFile, writeFile, mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import { runTool } from './run-tool.js';
import { redactUrlUserinfo, scrubDiagnostic } from './scrub-diagnostic.js';
import { spawnInRunHome } from './tool-env.js';
import { ZAP_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';

/**
 * `shQuote` — DELETED, and the order of that deletion matters.
 *
 * It escaped values for interpolation into a `/bin/sh` command line, because
 * every scan here ran through `promisify(exec)`. It was safe to remove ONLY
 * because all twelve `execAsync` call sites in this file are gone: eleven are
 * now `execFile` (via `runTool`), which takes an argv array and starts no shell,
 * and the backgrounded daemon launch is now `spawn` + `detached`.
 *
 * If any future edit reintroduces a shell here, the quoting must come back WITH
 * it. Deleting a quoting helper while a shell call survives re-opens the
 * injection defect it was written to close — a project whose configured username
 * was `x$(id > /tmp/pwned)` used to execute that command on the scanner host
 * (CodeQL js/indirect-command-line-injection). Two of its six call sites were
 * plain assignments (`zFlags`, `contextFileArg`) that a grep for `shQuote` near
 * `execAsync` would not have found, and both still reached the shell by
 * interpolation.
 *
 * `zapConfigQuote` below is a DIFFERENT helper and survives unconditionally: it
 * escapes for ZAP's own `-config key="value"` re-parse, which no amount of
 * argv-passing removes.
 */

/**
 * Escape a value for embedding inside ZAP's own `-config key="value"` syntax.
 *
 * The whole `-z` string is re-parsed by ZAP: zap_common.add_zap_options() runs
 * `shlex.split(zap_options)` and appends every resulting token to ZAP's argv.
 * shlex is POSIX-quoting-aware, so inside a double-quoted word a backslash is
 * an escape character too — escaping only `"` left the backslash live. A
 * password of `x\" -config script.scriptsDir=/tmp/evil -newsession /tmp/pwned \`
 * became `x\\"` to shlex: a literal backslash followed by a *closing* quote, so
 * everything after it was parsed as standalone ZAP command-line arguments. The
 * shQuote() around the `-z` argument stops the shell seeing any of this, but not
 * ZAP's own re-parse. Escaping the backslash first closes that
 * (CodeQL js/incomplete-sanitization).
 */
function zapConfigQuote(value: string): string {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

const logger = createLogger('scanner-zap');

/** Directory the ZAP distribution is unpacked into. Overridable for tests. */
const ZAP_TOOLS_DIR = process.env.ZAP_TOOLS_DIR || '/app/tools';
/** The pattern named in the failure message, so the operator knows where we looked. */
const ZAP_GLOB = `${ZAP_TOOLS_DIR}/ZAP_*`;
const ZAP_PORT = 8090;

/**
 * Exit codes ZAP's python wrapper scripts use for "the scan ran and found
 * something", as opposed to "the scan broke".
 *
 * `zap-baseline.py` and its siblings exit 1 for at least one FAIL and 2 for
 * WARNs. 3 means the scan could not be run, and `timeout(1)` exits 124 when the
 * inner bound fires — neither is declared, so both stay failures.
 */
const ZAP_SCRIPT_FINDINGS_EXITS = [1, 2];

/**
 * Compare two `ZAP_x.y.z` version strings numerically, newest first.
 *
 * String ordering is wrong here in a way that bites exactly once and then looks
 * fine forever: `'ZAP_2.9.0' > 'ZAP_2.17.0'` lexically, so a lexical sort would
 * pick 2.9.0 over 2.17.0 the moment a second install appears.
 */
function compareVersionsDesc(a: string, b: string): number {
  const parse = (v: string) => v.split('.').map((part) => Number.parseInt(part, 10) || 0);
  const left = parse(a);
  const right = parse(b);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const diff = (right[i] ?? 0) - (left[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Resolve the ZAP installation that actually exists.
 *
 * ── Why this is not a constant ──────────────────────────────────────────────
 * `ZAP_HOME` was pinned to `/app/tools/ZAP_2.16.0`. The image ships
 * `/app/tools/ZAP_2.17.0` — the only match — so every path that interpolated
 * `${ZAP_HOME}` pointed at a directory that does not exist. Both fallbacks
 * re-used the same broken path, so the daemon fallback AND the quick fallback
 * failed identically, the last one terminated `; true`, and control reached a
 * `success: true` return. This scanner had never produced a finding.
 *
 * Returns `null` when nothing matches. The caller must then fail loudly and
 * MUST NOT proceed to the daemon or quick fallbacks — those cost ~60 s of dead
 * waiting before returning a falsely-successful result.
 *
 * Known accepted residual: a future ZAP bump changes the directory name, and
 * discovery follows it. Discovery is required only to resolve the install
 * actually present — it does not make the scanner version-agnostic in any
 * deeper sense.
 */
export function resolveZapHome(): { home: string; version: string } | null {
  let entries: string[];
  try {
    entries = readdirSync(ZAP_TOOLS_DIR, { withFileTypes: true })
      .filter((entry) => entry.isDirectory() && entry.name.startsWith('ZAP_'))
      .map((entry) => entry.name);
  } catch {
    return null;
  }

  if (entries.length === 0) return null;

  // Deterministic: highest version wins, and the comparison is numeric.
  const versions = entries
    .map((name) => ({ name, version: name.slice('ZAP_'.length) }))
    .sort((a, b) => compareVersionsDesc(a.version, b.version));

  const chosen = versions[0];
  return { home: join(ZAP_TOOLS_DIR, chosen.name), version: chosen.version };
}

interface ZAPAlert {
  pluginid: string;
  alertRef: string;
  alert: string;
  name: string;
  riskcode: string;
  confidence: string;
  riskdesc: string;
  desc: string;
  instances: Array<{
    uri: string;
    method: string;
    param?: string;
    attack?: string;
    evidence?: string;
  }>;
  count: string;
  solution: string;
  otherinfo?: string;
  reference?: string;
  cweid: string;
  wascid: string;
  sourceid: string;
}

interface ZAPSite {
  '@name': string;
  '@host': string;
  '@port': string;
  '@ssl': string;
  alerts: ZAPAlert[];
}

interface ZAPResult {
  '@version': string;
  '@generated': string;
  site: ZAPSite[];
}

function mapSeverity(riskcode: string): Severity {
  const map: Record<string, Severity> = {
    '3': 'critical',
    '2': 'high',
    '1': 'medium',
    '0': 'low',
  };
  return map[riskcode] || 'info';
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

/**
 * How many sites the report covers, and ZAP's own network-failure percentage.
 *
 * ZAP's JSON report lists every site it reached, with `"alerts": []` when it
 * found nothing; a run whose target never answered writes `"site":[]` and an
 * `insight.network.failure` statistic of `"100"` (both checked against the ZAP
 * 2.17.0 daemon). So an empty site list means nothing was scanned.
 */
export function zapReportCoverage(stdout: string): { sites: number; networkFailurePct: string | null } {
  const report = JSON.parse(stdout) as { site?: unknown; insights?: Array<{ key?: unknown; statistic?: unknown }> };
  const sites = Array.isArray(report.site) ? report.site.length : 0;
  const failure = (Array.isArray(report.insights) ? report.insights : [])
    .find((i) => i?.key === 'insight.network.failure');
  return { sites, networkFailurePct: failure && typeof failure.statistic === 'string' ? failure.statistic : null };
}

function parseAlerts(stdout: string): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];
  // The `stdout.trim() === '{}'` special case that used to sit here existed
  // solely to swallow the `{}` the report-read `catch` fabricated. That
  // fabrication is gone, so the special case would now silently return zero
  // findings for a genuine (if bizarre) `{}` report instead of letting the
  // non-vacuity gate see it. Removed with the thing it accommodated.
  if (!stdout.trim()) return findings;

  const result: ZAPResult = JSON.parse(stdout);

  for (const site of result.site || []) {
    for (const alert of site.alerts || []) {
      // An alert is a finding only when ZAP names the rule (pluginid) and the
      // alert; an instance only when it names the URI it was raised on.
      if (!isNonEmptyString(alert?.pluginid) || !isNonEmptyString(alert?.name)) continue;
      for (const instance of (alert.instances || []).filter((i) => isNonEmptyString(i?.uri))) {
        findings.push({
          ruleId: alert.pluginid,
          severity: mapSeverity(alert.riskcode),
          title: `ZAP: ${alert.name}`,
          description: alert.desc,
          filePath: redactUrlUserinfo(instance.uri),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: instance.attack
            ? `Attack: ${instance.attack}\nEvidence: ${instance.evidence || 'N/A'}`
            : null,
          cweId: alert.cweid ? `CWE-${alert.cweid}` : null,
          owaspCategory: getOWASPFromZAP(alert.cweid, alert.wascid),
          fixAvailable: true,
          fixDescription: alert.solution,
          metadata: {
            confidence: alert.confidence,
            method: instance.method,
            param: instance.param,
            attack: instance.attack,
            evidence: instance.evidence,
            reference: alert.reference,
            riskDescription: alert.riskdesc,
          },
        });
      }
    }
  }

  return findings;
}

/**
 * Turn a failed `runTool` invocation into a loud `ScannerResult`.
 *
 * The tool's stderr rides in `error`. That is the whole point: every one of
 * these call sites used to end `2>/dev/null; true`, which destroyed the
 * diagnostic and the exit code together and let the scan continue to a
 * `success: true` return.
 */
function zapRunFailure(
  run: { error?: string; failureReason?: string; stdout: string; stderr: string },
  scanMode: string,
  startTime: number,
): ScannerResult {
  logger.error({ scanMode, failureReason: run.failureReason, error: run.error }, 'ZAP scan failed');
  return {
    scanner: 'zap',
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    rawOutput: run.stdout || run.stderr,
    error: run.error,
  };
}

export async function runZAP(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const targetUrl = jobData.targetUrl || process.env.ZAP_TARGET_URL;
  // Declared out here so the finally block below can remove it on every path.
  let authContextDir: string | null = null;
  // Same reason, for the same finally block. The JSON report is written into the
  // shared `tmpdir()` under a `Date.now()` name and holds the scan's alerts —
  // target URLs, parameters, and ZAP's evidence strings for each. It was never
  // removed on any path, so every scan left one behind for the container's life.
  let reportFile: string | null = null;

  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No HTTP target URL available for ZAP DAST scan');
    return {
      scanner: 'zap',
      success: true,
      skipped: true,
      skipReason: 'no_target_url',
      skipHint: 'Add Application URL in Project Settings to enable DAST scanning',
      findings: [],
      duration: Date.now() - startTime,
      // No `rawOutput`: nothing ran, so there are no bytes to carry. The
      // sentence that used to sit here was a placeholder standing in for tool
      // output that never existed (D6).
    };
  }

  // Resolve BEFORE anything else runs. A missing install must fail here, not
  // after ~60 s of daemon dead-wait on a path that cannot work.
  const zap = resolveZapHome();
  if (!zap) {
    logger.error({ searched: ZAP_GLOB }, 'No ZAP installation found');
    return {
      scanner: 'zap',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error:
        `No ZAP installation matched ${ZAP_GLOB}. The DAST scan did not run, and its absence of `
        + 'findings says nothing about the target. Rebuild the scanner image or set ZAP_TOOLS_DIR.',
    };
  }
  const zapSh = join(zap.home, 'zap.sh');

  try {
    // `randomUUID`, not `Date.now()` alone — matching the precedent pa11y.ts:118
    // already sets ("/tmp is shared by concurrent scans, so the names carry a
    // UUID rather than only a timestamp"). Adding the unconditional `rm` below
    // changed the cost of a same-millisecond collision between two concurrent
    // ZAP scans from an overwrite into scan A DELETING the report scan B is
    // about to read, which surfaces as B's false "produced no readable report"
    // failure on a scan that ran fine.
    const outputFile = join(tmpdir(), `zap-report-${Date.now()}-${randomUUID()}.json`);
    reportFile = outputFile;
    let scanMode = 'baseline';
    const authConfig = jobData.authConfig;
    const hasAuth = !!(authConfig?.loginUrl && authConfig?.username && authConfig?.password);
    // REAL bytes from whichever invocation was last responsible for producing the
    // report. Used as `rawOutput` when the report itself is missing, so that path
    // carries a diagnostic rather than a fabricated frame.
    let lastRunOutput = '';

    // Check if zap-baseline.py exists (present in ZAP crossplatform package)
    const baselineScript = join(zap.home, 'zap-baseline.py');
    const fullScanScript = join(zap.home, 'zap-full-scan.py');
    const apiScanScript = join(zap.home, 'zap-api-scan.py');
    const hasBaseline = existsSync(baselineScript);
    const hasFullScan = existsSync(fullScanScript);
    const hasApiScan = existsSync(apiScanScript);

    // Build ZAP form-handler auth flags when auth config is available
    let authZFlags = '';
    if (hasAuth) {
      // These values sit inside ZAP's own -config "value" syntax, which ZAP
      // re-parses with shlex.split — see zapConfigQuote() for why the backslash
      // has to be escaped before the quote.
      const usernameField = zapConfigQuote(authConfig.usernameField);
      const passwordField = zapConfigQuote(authConfig.passwordField);
      const username = zapConfigQuote(authConfig.username);
      const password = zapConfigQuote(authConfig.password);
      authZFlags = [
        `-config formhandler.fields.field(0).fieldName="${usernameField}"`,
        `-config formhandler.fields.field(0).value="${username}"`,
        `-config formhandler.fields.field(0).enabled=true`,
        `-config formhandler.fields.field(1).fieldName="${passwordField}"`,
        `-config formhandler.fields.field(1).value="${password}"`,
        `-config formhandler.fields.field(1).enabled=true`,
      ].join(' ');
      logger.info({ loginUrl: authConfig.loginUrl }, 'ZAP: auth config provided, enabling form-handler auto-fill');
    }

    // Build the -z flags string (always includes api.disablekey, plus optional auth).
    // No shell quoting: this is ONE argv element handed to execFile, so the shell
    // never sees it. ZAP still re-parses it with `shlex.split`, which is what
    // `zapConfigQuote` above guards and why that helper is still applied.
    const zFlags = authZFlags
      ? `-config api.disablekey=true ${authZFlags}`
      : '-config api.disablekey=true';

    // When auth is configured, write a ZAP context XML for authenticated scanning
    let contextFileArgs: string[] = [];
    if (hasAuth) {
      const contextXml = buildZapAuthContext(authConfig, targetUrl);
      // This file contains the target's authentication configuration —
      // credentials included. `/tmp/zap-auth-context-<Date.now()>.context` is
      // guessable to the millisecond, so another local user could pre-create
      // the path as a symlink and capture them, or read the file once written.
      // mkdtemp gives a 0700 directory with a random suffix, created
      // atomically (CodeQL js/insecure-temporary-file).
      authContextDir = await mkdtemp(join(tmpdir(), 'zap-auth-'));
      const contextPath = join(authContextDir, 'auth.context');
      await writeFile(contextPath, contextXml, 'utf-8');
      contextFileArgs = ['-n', contextPath];
    }

    // Use user-configured spec, auto-detected spec, or env var
    const openApiSpec = jobData.openapiSpecPath
      || jobData.detectedSpecs?.openapi?.[0]
      || process.env.ZAP_OPENAPI_SPEC;

    // ── The inner `timeout 300` SURVIVES conversion, deliberately ───────────
    // Under execFile there is no shell, so `timeout 300 python3 …` becomes
    // execFile('timeout', ['300', 'python3', …]). That preserves the ordering
    // invariant `exec-timeouts.ts` exists to create:
    //
    //     inner timeout(1) (300 s)  <  ZAP_EXEC_TIMEOUT_MS (330 s)  <  SCANNER_TIMEOUT_MS (720 s)
    //
    // so an overrun reads as "this ZAP scan exceeded its budget" rather than as
    // an anonymous pipeline kill. Dropping the inner bound while keeping 330 s
    // would silently widen the worst case by 30 s AND remove the attributable
    // inner failure; if the inner bound ever goes, the outer must go with it.
    //
    // Every call site passes `timeout` and `maxBuffer` EXPLICITLY. Inheriting
    // `execFileNoThrow`'s 10 MB default would cut ZAP's output ceiling by 5×,
    // and a 22 KB report today says nothing about a full-scan report tomorrow.
    // These four are NOT anchored to SCANNER_EXEC_TIMEOUT_MS: 240 s would fire
    // BEFORE the inner 300 s and invert the first relation above.
    const heavyScanBounds = {
      maxBuffer: 50 * 1024 * 1024,
      timeout: ZAP_EXEC_TIMEOUT_MS,
      findingsExitCodes: ZAP_SCRIPT_FINDINGS_EXITS,
    };

    if (hasApiScan && openApiSpec) {
      // API scan mode — validates OpenAPI/Swagger spec endpoints
      scanMode = 'api-scan';
      logger.info({ targetUrl, spec: openApiSpec, authenticated: hasAuth }, 'Running ZAP API scan');
      const run = await runTool('zap',
        'timeout',
        ['300', 'python3', apiScanScript, '-t', targetUrl, '-f', 'openapi',
          '-J', outputFile, '-z', zFlags, ...contextFileArgs],
        heavyScanBounds,
      );
      lastRunOutput = run.stdout || run.stderr;
      if (!run.success) return zapRunFailure(run, scanMode, startTime);
    } else if (hasAuth && hasFullScan) {
      // Authenticated full scan — active + passive scanning with form auto-fill
      scanMode = 'full-authenticated';
      logger.info({ targetUrl }, 'Running ZAP full authenticated scan');
      const run = await runTool('zap',
        'timeout',
        ['300', 'python3', fullScanScript, '-t', targetUrl, '-J', outputFile,
          '-a', '-z', zFlags, ...contextFileArgs],
        heavyScanBounds,
      );
      lastRunOutput = run.stdout || run.stderr;
      if (!run.success) return zapRunFailure(run, scanMode, startTime);
    } else if (hasBaseline) {
      // Baseline scan — passive scanning + spider + optional ajax spider
      scanMode = hasAuth ? 'baseline-authenticated' : 'baseline';
      logger.info({ targetUrl, authenticated: hasAuth }, 'Running ZAP baseline scan');
      const run = await runTool('zap',
        'timeout',
        ['300', 'python3', baselineScript, '-t', targetUrl, '-J', outputFile,
          '-a', '-z', zFlags, ...contextFileArgs],
        heavyScanBounds,
      );
      lastRunOutput = run.stdout || run.stderr;
      if (!run.success) return zapRunFailure(run, scanMode, startTime);
    } else {
      // Fallback: use ZAP daemon mode with API for active + passive scanning
      scanMode = 'daemon-active';
      logger.info({ targetUrl }, 'Running ZAP active scan via daemon mode');

      // Start ZAP daemon.
      //
      // This was the one site with no `execFile` form: `void execAsync('… &')`
      // relied on SHELL BACKGROUNDING. `spawn` + `detached` is the equivalent
      // that starts no shell — the child is put in its own process group and
      // unref'd, so this function does not wait on it.
      //
      // The old `timeout: 30000` had no meaning for a backgrounded shell either;
      // the real bound on daemon startup is the readiness loop below (30 × 2 s).
      // A spawn failure used to vanish into `.catch(() => {})`; it is captured
      // here so the fallback can say WHY the daemon never came up.
      let daemonSpawnError: string | null = null;
      // Its own home (ZAP keeps its config and add-ons in ~/.ZAP) and the
      // allow-listed environment, as every tool gets; the home is deleted
      // when the daemon exits or cannot start (spawnInRunHome).
      const { child: daemon } = spawnInRunHome('zap',
        zapSh,
        ['-daemon', '-port', String(ZAP_PORT),
          '-config', 'api.disablekey=true',
          '-config', 'spider.maxDuration=2',
          '-config', 'scanner.maxScanDurationInMins=3'],
        { detached: true, stdio: 'ignore' },
      );
      daemon.on('error', (err) => { daemonSpawnError = err.message; });
      daemon.unref();

      // Wait for ZAP to start
      let zapReady = false;
      for (let i = 0; i < 30; i++) {
        const probe = await runTool('zap',
          'curl',
          ['-sf', `http://localhost:${ZAP_PORT}/JSON/core/view/version/`],
          { maxBuffer: 10 * 1024 * 1024, timeout: 3000 },
        );
        if (probe.success) {
          zapReady = true;
          break;
        }
        await new Promise(resolve => setTimeout(resolve, 2000));
      }

      if (!zapReady) {
        // Fall back to quick scan if daemon won't start
        scanMode = 'quick-fallback';
        logger.warn({ daemonSpawnError }, 'ZAP daemon failed to start, falling back to quick scan');
        const run = await runTool('zap',
          'timeout',
          ['300', zapSh, '-cmd', '-quickurl', targetUrl, '-quickout', outputFile,
            '-quickprogress', '-config', 'api.disablekey=true'],
          { maxBuffer: 50 * 1024 * 1024, timeout: ZAP_EXEC_TIMEOUT_MS },
        );
        lastRunOutput = run.stdout || run.stderr;
        if (!run.success) return zapRunFailure(run, scanMode, startTime);
      } else {
        try {
          // Spider the target
          logger.info('ZAP: Spidering target');
          await runTool('zap',
            'curl',
            ['-sf', `http://localhost:${ZAP_PORT}/JSON/spider/action/scan/?url=${encodeURIComponent(targetUrl)}&maxChildren=20&recurse=true`],
            { maxBuffer: 10 * 1024 * 1024, timeout: 10000 },
          );

          // Wait for spider to finish (max 60s)
          for (let i = 0; i < 30; i++) {
            const probe = await runTool('zap',
              'curl',
              ['-sf', `http://localhost:${ZAP_PORT}/JSON/spider/view/status/`],
              { maxBuffer: 10 * 1024 * 1024, timeout: 5000 },
            );
            // The old `|| echo '{"status":"100"}'` treated an unreachable daemon
            // as "spidering finished" and moved on. That behaviour is preserved —
            // waiting 60 s for a daemon that is gone helps nobody — but it is now
            // LOGGED rather than laundered through a shell substitution.
            if (!probe.success) {
              logger.warn({ error: probe.error }, 'ZAP: spider status probe failed, treating spider as finished');
              break;
            }
            if (JSON.parse(probe.stdout).status === '100') break;
            await new Promise(resolve => setTimeout(resolve, 2000));
          }

          // Run active scan
          logger.info('ZAP: Running active scan');
          await runTool('zap',
            'curl',
            ['-sf', `http://localhost:${ZAP_PORT}/JSON/ascan/action/scan/?url=${encodeURIComponent(targetUrl)}&recurse=true`],
            { maxBuffer: 10 * 1024 * 1024, timeout: 10000 },
          );

          // Wait for active scan (max 180s)
          for (let i = 0; i < 90; i++) {
            const probe = await runTool('zap',
              'curl',
              ['-sf', `http://localhost:${ZAP_PORT}/JSON/ascan/view/status/`],
              { maxBuffer: 10 * 1024 * 1024, timeout: 5000 },
            );
            if (!probe.success) {
              logger.warn({ error: probe.error }, 'ZAP: active-scan status probe failed, treating scan as finished');
              break;
            }
            if (JSON.parse(probe.stdout).status === '100') break;
            await new Promise(resolve => setTimeout(resolve, 2000));
          }

          // Export results. `-o` replaces the shell redirect; as before, almost
          // nothing reaches the buffer because curl writes straight to the file,
          // so the 50 MB ceiling here is NOT the protection for this path — the
          // report's real size limit is the filesystem, and the read below is
          // what guards it.
          const exported = await runTool('zap',
            'curl',
            ['-sf', '-o', outputFile, `http://localhost:${ZAP_PORT}/OTHER/core/other/jsonreport/`],
            { maxBuffer: 50 * 1024 * 1024, timeout: 10000 },
          );
          lastRunOutput = exported.stdout || exported.stderr;
          if (!exported.success) return zapRunFailure(exported, scanMode, startTime);
        } finally {
          // Shutdown ZAP daemon. Best-effort by design: the scan's result does
          // not depend on the daemon stopping cleanly, and `runTool` does not
          // throw, so a failure here cannot mask the scan's own outcome.
          const shutdown = await runTool('zap',
            'curl',
            ['-sf', `http://localhost:${ZAP_PORT}/JSON/core/action/shutdown/`],
            { maxBuffer: 10 * 1024 * 1024, timeout: 5000 },
          );
          if (!shutdown.success) {
            logger.warn({ error: shutdown.error }, 'ZAP: daemon shutdown request failed');
          }
        }
      }
    }

    // ── The report read: three distinct outcomes ───────────────────────────
    // Was `catch { stdout = '{}' }` — a fabricated 2-byte frame assigned
    // straight into `rawOutput`, structurally identical to `|| echo "{}"`. It
    // passed any byte-count check, `parseAlerts` had a matching `=== '{}'`
    // guard that skipped parsing, and the scan returned `success: true` with
    // zero findings. The crash was invisible end to end.
    let stdout: string;
    try {
      stdout = await readFile(outputFile, 'utf-8');
    } catch (error) {
      return {
        scanner: 'zap',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        // REAL bytes from the run that failed to produce a report.
        rawOutput: lastRunOutput,
        error:
          `ZAP (${scanMode}) produced no readable report at ${outputFile}, so the target was not `
          + `assessed: ${scrubDiagnostic(error instanceof Error ? error.message : String(error))}`,
      };
    }

    if (stdout.trim() === '') {
      return {
        scanner: 'zap',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
        error: `ZAP (${scanMode}) wrote a zero-length report to ${outputFile}. An empty report is not a clean scan.`,
      };
    }

    try {
      findings.push(...parseAlerts(stdout));
    } catch (error) {
      return {
        scanner: 'zap',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
        error:
          `ZAP (${scanMode}) wrote ${stdout.length} bytes to ${outputFile} that could not be parsed `
          + `as a report (a truncated report reads exactly like this): `
          + `${scrubDiagnostic(error instanceof Error ? error.message : String(error))}`,
      };
    }

    const coverage = zapReportCoverage(stdout);
    if (coverage.sites === 0) {
      const unreachable = coverage.networkFailurePct === '100';
      return {
        scanner: 'zap',
        success: true,
        skipped: true,
        skipReason: unreachable ? 'target_unreachable' : 'analysis_incomplete',
        skipHint: unreachable
          ? `ZAP (${scanMode}) could not reach ${redactUrlUserinfo(targetUrl)} (100% of its requests failed), so no site was scanned. `
            + 'Confirm the URL is running and reachable from the scanner container.'
          : `ZAP (${scanMode}) wrote a report for ${redactUrlUserinfo(targetUrl)} that lists no scanned site, so the target was not assessed.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
      };
    }

    logger.info({ findingsCount: findings.length, scanMode, authenticated: hasAuth }, 'ZAP scan completed');

    const baseChecks = scanMode === 'api-scan'
      ? ['OpenAPI endpoint validation', 'Passive security scanning', 'API-specific vulnerability detection', 'Authentication testing']
      : scanMode === 'daemon-active'
      ? ['Spider/crawl discovery', 'Active vulnerability scanning', 'Passive security scanning', 'SQL injection testing', 'XSS detection', 'CSRF testing', 'Path traversal testing']
      : scanMode.includes('full')
      ? ['Spider/crawl discovery', 'Active vulnerability scanning', 'Passive security scanning', 'SQL injection testing', 'XSS detection', 'CSRF testing', 'Path traversal testing', 'Alpha passive rules']
      : ['Passive security scanning', 'Spider/crawl discovery', 'Alpha passive rules', 'Security header analysis', 'Cookie security', 'Information disclosure'];
    if (hasAuth) {
      baseChecks.push('Form-based authentication auto-fill', 'Authenticated endpoint discovery');
    }

    return {
      scanner: 'zap',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        checksPerformed: baseChecks,
        scanScope: `DAST scan of ${targetUrl} using ${scanMode} mode`,
        // The FIFTH stale-version site. It survives fixing the other four
        // because it is a report string rather than a path, so a scan could
        // resolve ZAP 2.17.0 correctly and still attest to 2.16.0.
        configuration: `ZAP ${zap.version}, mode: ${scanMode}, target: ${targetUrl}${hasAuth ? ', authenticated via form handler' : ''}`,
        authenticationStatus: hasAuth ? 'authenticated' : 'unauthenticated',
      },
    };
  } catch (error) {
    logger.error({ error }, 'ZAP scan failed');
    return {
      scanner: 'zap',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  } finally {
    // The context file holds the target's credentials, so it must not outlive
    // the scan on either the success or the failure path.
    if (authContextDir) {
      await rm(authContextDir, { recursive: true, force: true }).catch(() => {});
    }
    // The report has already been read into `stdout` and returned as `rawOutput`
    // by the time this runs, so removing it loses nothing and stops the alert
    // detail for every scanned target accumulating in a world-readable tmpdir.
    if (reportFile) {
      await rm(reportFile, { force: true }).catch(() => {});
    }
  }
}

/** Build a ZAP context XML file for form-based authentication */
function buildZapAuthContext(
  auth: NonNullable<ScanJobData['authConfig']>,
  targetUrl: string,
): string {
  // Escape XML special characters in user-provided values
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const loginUrl = esc(auth.loginUrl);
  const usernameField = esc(auth.usernameField);
  const passwordField = esc(auth.passwordField);
  const username = esc(auth.username);
  const password = esc(auth.password);
  const successIndicator = esc(auth.successIndicator);
  // <incregexes> is a regex, so every metacharacter has to be escaped, not just
  // the dot. A hostname can legitimately carry `*`, `$`, `(`, `)` and — for IPv6
  // literals — the `[` `]` that would otherwise open a character class and make
  // the scope pattern silently match the wrong hosts or fail to compile
  // (CodeQL js/incomplete-sanitization).
  const targetHost = esc(new URL(targetUrl).hostname.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));

  return `<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<configuration>
  <context>
    <name>AuthContext</name>
    <desc>Auto-generated auth context for Code Hardener DAST scan</desc>
    <inscope>true</inscope>
    <incregexes>${targetHost}.*</incregexes>
    <tech><include>ALL</include></tech>
    <authentication>
      <type>2</type>
      <loggedin>${successIndicator}</loggedin>
      <form>
        <loginurl>${loginUrl}</loginurl>
        <loginbody>${usernameField}={%username%}&amp;${passwordField}={%password%}</loginbody>
      </form>
    </authentication>
    <users>
      <user>
        <name>scanner</name>
        <credentials>${usernameField}=${username}&amp;${passwordField}=${password}</credentials>
      </user>
    </users>
  </context>
</configuration>`;
}

function getOWASPFromZAP(cweid: string, wascid: string): string | null {
  // CWE-based mapping first (more specific)
  const cweToOWASP: Record<string, string> = {
    '79': 'A03:2021-Injection',    // XSS
    '89': 'A03:2021-Injection',    // SQL Injection
    '78': 'A03:2021-Injection',    // OS Command Injection
    '90': 'A03:2021-Injection',    // LDAP Injection
    '91': 'A03:2021-Injection',    // XML Injection
    '22': 'A01:2021-Broken Access Control',  // Path Traversal
    '352': 'A01:2021-Broken Access Control', // CSRF
    '601': 'A01:2021-Broken Access Control', // Open Redirect
    '200': 'A01:2021-Broken Access Control', // Information Exposure
    '614': 'A07:2021-Identification and Authentication Failures', // Cookie without Secure
    '311': 'A02:2021-Cryptographic Failures', // Missing encryption
    '319': 'A02:2021-Cryptographic Failures', // Cleartext transmission
    '327': 'A02:2021-Cryptographic Failures', // Broken crypto
    '16': 'A05:2021-Security Misconfiguration',   // Config
    '693': 'A05:2021-Security Misconfiguration',   // Protection mechanism failure
    '1021': 'A05:2021-Security Misconfiguration',  // Clickjacking
    '829': 'A08:2021-Software and Data Integrity Failures', // Untrusted functionality
  };

  if (cweid && cweToOWASP[cweid]) {
    return cweToOWASP[cweid];
  }

  // WASC-based fallback
  const wascToOWASP: Record<string, string> = {
    '8': 'A03:2021-Injection',
    '19': 'A03:2021-Injection',
    '31': 'A03:2021-Injection',
    '15': 'A01:2021-Broken Access Control',
    '13': 'A05:2021-Security Misconfiguration',
  };
  return wascToOWASP[wascid] || null;
}
