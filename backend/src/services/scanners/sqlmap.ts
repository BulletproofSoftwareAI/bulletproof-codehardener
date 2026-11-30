import { existsSync, readFileSync, readdirSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgvTolerant, rejectedInputResult, validateHttpUrl } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// No shell: targetUrl, loginUrl and the auth fields are attacker-influenced; each
// goes to sqlmap as one argv element.
const logger = createLogger('scanner-sqlmap');

const SCAN_TARGET = '/scan-target';
void SCAN_TARGET; // DAST scanner — uses targetUrl, not filesystem

export async function runSqlmap(jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('sqlmap', (reportDir) => runSqlmapIn(jobData, reportDir));
}

/**
 * Findings from one sqlmap run's console output.
 *
 * sqlmap prints `GET parameter 'id' is vulnerable. ...` BEFORE its summary block
 * (`Parameter: id (GET)` / `Type:` / `Payload:`), checked against sqlmap 1.10.9.
 * A finding needs a named parameter: one per Type/Payload pair in the summary,
 * and one for a parameter that sqlmap called vulnerable but never summarised.
 * A vulnerable line that names no parameter is not a finding, so nothing is
 * ever reported as parameter 'unknown'.
 */
export function parseSqlmapStdout(stdout: string, targetUrl: string): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];
  const vulnerableParams: string[] = [];
  let currentParameter: string | null = null;
  let currentType: string | null = null;
  let currentPayload: string | null = null;

  const push = (param: string, type: string | null, payload: string | null) => {
    findings.push({
      ruleId: 'SQLMAP-INJECTION',
      severity: 'critical',
      title: `SQL Injection: parameter '${param}' is injectable`,
      description: `sqlmap confirmed SQL injection vulnerability in parameter '${param}'.${type ? ` Type: ${type}.` : ''}${payload ? ` Payload: ${payload.slice(0, 200)}` : ''}`,
      filePath: null,
      lineNumber: null,
      columnNumber: null,
      codeSnippet: payload?.slice(0, 2000) ?? null,
      cweId: 'CWE-89',
      owaspCategory: 'A03:2021-Injection',
      fixAvailable: false,
      fixDescription: 'Use parameterized queries or prepared statements. Never concatenate user input into SQL strings. Validate and sanitize all input parameters.',
      metadata: {
        parameter: param,
        injectionType: type,
        payload,
        targetUrl,
      },
    });
  };

  for (const line of stdout.split('\n')) {
    // Detect injectable parameter lines
    const paramMatch = line.match(/Parameter:\s+(.+?)(?:\s+\(|$)/);
    if (paramMatch) {
      currentParameter = paramMatch[1].trim() || null;
    }

    // Detect injection type
    const typeMatch = line.match(/Type:\s+(.+)/);
    if (typeMatch) {
      currentType = typeMatch[1].trim();
    }

    // Detect payload
    const payloadMatch = line.match(/Payload:\s+(.+)/);
    if (payloadMatch) {
      currentPayload = payloadMatch[1].trim();
    }

    const vulnerableMatch = line.match(/parameter '([^']+)' is vulnerable/);
    if (vulnerableMatch && vulnerableMatch[1].trim()) {
      vulnerableParams.push(vulnerableMatch[1].trim());
    }

    // A complete Type/Payload pair under a named parameter
    if (currentParameter && currentType && currentPayload) {
      push(currentParameter, currentType, currentPayload);
      // Reset for next finding
      currentType = null;
      currentPayload = null;
    }
  }

  for (const param of new Set(vulnerableParams)) {
    const summarised = findings.some((f) => (f.metadata as Record<string, unknown>).parameter === param);
    if (!summarised) push(param, null, null);
  }

  return findings;
}

/**
 * What one sqlmap run did, from its console output. sqlmap exits 0 whether or
 * not it reached the target, so the adapter reads its log lines. Checked against
 * sqlmap 1.10.9 in the scanner image (`--network none`, loopback servers):
 *   closed port       `[CRITICAL] unable to connect to the target URL ('Connection refused')`
 *                     before any `searching for forms` line
 *   dies mid-scan     the same line after testing started, then
 *                     `there seems to be a continuous problem with connection to the target`
 *   no forms          `[CRITICAL] there were no forms found at the given target URL`
 *   clean form        `[ERROR] all tested parameters do not appear to be injectable`
 *   every run         ends with `[*] ending @ ...`
 * A `[CRITICAL]` line that announces a retry is not a failure on its own.
 */
export type SqlmapRunOutcome =
  | { kind: 'tested' }
  | { kind: 'unreachable'; line: string }
  | { kind: 'interrupted'; line: string }
  | { kind: 'no_forms' }
  | { kind: 'errored'; line: string };

const SQLMAP_CONNECTION = /connection to the target|unable to connect to the target URL|connection timed out to the target URL|connection reset to the target URL|unable to resolve host|host '[^']*' does not exist/i;
const SQLMAP_REACHED = /\[INFO\] (?:searching for forms|testing if the target URL content is stable|testing for SQL injection on|checking if the target is protected)/;
const SQLMAP_NO_FORMS = /\[CRITICAL\] there were no forms found at the given target URL/;

export function sqlmapRunOutcome(stdout: string): SqlmapRunOutcome {
  const lines = stdout.split('\n');
  const critical = lines.filter((l) => /\[CRITICAL\]/.test(l) && !/is going to retry/.test(l)).map((l) => l.trim());
  const connectionFailure = critical.find((l) => SQLMAP_CONNECTION.test(l))
    ?? lines.find((l) => /there seems to be a continuous problem with connection to the target/.test(l))?.trim();
  if (connectionFailure) {
    return SQLMAP_REACHED.test(stdout)
      ? { kind: 'interrupted', line: connectionFailure }
      : { kind: 'unreachable', line: connectionFailure };
  }
  if (critical.some((l) => SQLMAP_NO_FORMS.test(l))) return { kind: 'no_forms' };
  if (critical.length > 0) return { kind: 'errored', line: critical[0] };
  if (!/\[\*\] ending @/.test(stdout)) {
    const last = lines.map((l) => l.trim()).filter(Boolean).pop() ?? '(no output)';
    return { kind: 'errored', line: `sqlmap did not finish (last line: ${last.slice(0, 200)})` };
  }
  return { kind: 'tested' };
}

async function runSqlmapIn(jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  const targetUrl = jobData.targetUrl;
  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No target URL provided, skipping sqlmap injection scan');
    return {
      scanner: 'sqlmap',
      success: true,
      skipped: true,
      findings: [],
      duration: Date.now() - startTime,
      skipReason: 'no_target_url',
      skipHint: 'Add a target URL to enable SQL injection testing',
    };
  }

  const urlCheck = validateHttpUrl(targetUrl);
  if (!urlCheck.ok) return rejectedInputResult('sqlmap', urlCheck.error, startTime);

  const authConfig = jobData.authConfig;
  const hasAuth = !!(authConfig?.loginUrl && authConfig?.username && authConfig?.password);
  if (hasAuth) {
    const loginCheck = validateHttpUrl(authConfig?.loginUrl, 'authConfig.loginUrl');
    if (!loginCheck.ok) return rejectedInputResult('sqlmap', loginCheck.error, startTime);
  }

  try {
    // sqlmap with safe defaults: batch mode, forms discovery, moderate level/risk
    const commonArgs = ['--batch', '--forms', '--level', '2', '--risk', '1'];
    // One wall clock across both runs, as when they shared a single shell.
    const deadline = Date.now() + (hasAuth ? 300000 : 180000);
    const remaining = () => Math.max(1, deadline - Date.now());
    let stdout = '';
    const runOutputs: Array<{ label: string; stdout: string }> = [];

    if (hasAuth && authConfig) {
      // Add the login URL as an additional target for form-based injection testing
      // Use --data to supply POST body for login form
      const loginData = `${authConfig.usernameField}=${authConfig.username}&${authConfig.passwordField}=${authConfig.password}`;
      logger.info({ loginUrl: authConfig.loginUrl }, 'sqlmap: testing login form for SQL injection');
      // Run auth target first, then the main target
      const authRun = await execArgvTolerant('sqlmap',
        'sqlmap',
        ['-u', String(authConfig.loginUrl), `--data=${loginData}`, ...commonArgs, '--output-dir', `${reportDir}/auth`],
        { maxBuffer: 50 * 1024 * 1024, timeout: remaining() },
      );
      stdout += authRun.stdout;
      runOutputs.push({ label: 'login form', stdout: authRun.stdout });
    }

    const mainRun = await execArgvTolerant('sqlmap',
      'sqlmap',
      ['-u', targetUrl, ...commonArgs, '--output-dir', `${reportDir}/main`],
      { maxBuffer: 50 * 1024 * 1024, timeout: remaining() },
    );
    stdout += mainRun.stdout;
    runOutputs.push({ label: 'target URL', stdout: mainRun.stdout });

    // Each run's output is parsed on its own, so a parameter named in the login
    // run can never be carried into a finding for the main target.
    for (const run of runOutputs) findings.push(...parseSqlmapStdout(run.stdout, targetUrl));
    const outcomes = runOutputs.map((run) => ({ label: run.label, outcome: sqlmapRunOutcome(run.stdout) }));

    // Also check sqlmap log files for additional findings
    const sqlmapOutDir = `${reportDir}/main`;
    if (existsSync(sqlmapOutDir)) {
      try {
        const hostDirs = readdirSync(sqlmapOutDir);
        for (const hostDir of hostDirs) {
          const logPath = `${sqlmapOutDir}/${hostDir}/log`;
          if (existsSync(logPath)) {
            const logContent = readFileSync(logPath, 'utf-8');

            // Parse log for additional injectable parameters not caught above
            const logInjections = logContent.match(/Parameter:\s+.+\n.*Type:\s+.+/g) || [];
            for (const injection of logInjections) {
              const logParamMatch = injection.match(/Parameter:\s+(.+)/);
              const logTypeMatch = injection.match(/Type:\s+(.+)/);

              const param = logParamMatch?.[1]?.trim() || 'unknown';
              const type = logTypeMatch?.[1]?.trim() || 'unknown';

              // Avoid duplicates
              const isDuplicate = findings.some(
                (f) => (f.metadata as Record<string, unknown>)?.parameter === param &&
                       (f.metadata as Record<string, unknown>)?.injectionType === type
              );

              if (!isDuplicate) {
                findings.push({
                  ruleId: 'SQLMAP-INJECTION',
                  severity: 'critical',
                  title: `SQL Injection: parameter '${param}' is injectable (${type})`,
                  description: `sqlmap confirmed SQL injection in parameter '${param}'. Type: ${type}.`,
                  filePath: null,
                  lineNumber: null,
                  columnNumber: null,
                  codeSnippet: null,
                  cweId: 'CWE-89',
                  owaspCategory: 'A03:2021-Injection',
                  fixAvailable: false,
                  fixDescription: 'Use parameterized queries or prepared statements. Never concatenate user input into SQL strings.',
                  metadata: {
                    parameter: param,
                    injectionType: type,
                    payload: null,
                    targetUrl,
                    source: 'sqlmap-log',
                  },
                });
              }
            }
          }
        }
      } catch {
        // Log parsing is best-effort
      }
    }

    logger.info({ findingsCount: findings.length, outcomes: outcomes.map((o) => `${o.label}: ${o.outcome.kind}`) }, 'sqlmap scan completed');

    // sqlmap's own account of each run decides what the result means: a run
    // that never reached the target, lost it mid-scan, or found nothing to test
    // is not a clean run.
    const said = (o: { label: string; outcome: SqlmapRunOutcome }) => ('line' in o.outcome ? `${o.label}: ${scrubDiagnostic(o.outcome.line, 300)}` : o.label);
    const errored = outcomes.filter((o) => o.outcome.kind === 'errored');
    if (errored.length > 0) {
      return {
        scanner: 'sqlmap',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
        error: `sqlmap did not complete: ${errored.map(said).join('; ')}`,
      };
    }
    if (findings.length === 0 && outcomes.every((o) => o.outcome.kind === 'unreachable')) {
      return {
        scanner: 'sqlmap',
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint: `sqlmap could not reach the target, so nothing was tested for SQL injection. sqlmap said: ${outcomes.map(said).join('; ')}`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
      };
    }
    const notTested = outcomes.filter((o) => o.outcome.kind !== 'tested');
    if (notTested.length > 0) {
      const why = notTested.map((o) => (o.outcome.kind === 'no_forms'
        ? `${o.label}: sqlmap found no forms there, so no parameter was tested`
        : o.outcome.kind === 'unreachable'
          ? `${o.label}: sqlmap could not reach it (${said(o)})`
          : `${o.label}: sqlmap lost the target mid-scan (${said(o)})`));
      return {
        scanner: 'sqlmap',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `sqlmap did not test everything, so the result is incomplete. ${why.join('; ')}.`,
        findings,
        duration: Date.now() - startTime,
        rawOutput: stdout,
      };
    }

    return {
      scanner: 'sqlmap',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        checksPerformed: [
          'Boolean-based blind SQL injection',
          'Error-based SQL injection',
          'UNION query SQL injection',
          'Stacked queries injection',
          'Time-based blind SQL injection',
          'Form parameter discovery',
          ...(hasAuth ? ['Login form injection testing', 'POST parameter injection testing'] : []),
        ],
        scanScope: `SQL injection testing against ${targetUrl}${hasAuth ? ` and login form at ${authConfig.loginUrl}` : ''}`,
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: `sqlmap level 2 / risk 1 with form crawling${hasAuth ? ', login form POST data injection testing' : ''}`,
        authenticationStatus: hasAuth ? 'authenticated' : 'unauthenticated',
      },
    };
  } catch (error) {
    logger.error({ error }, 'sqlmap scan failed');
    return {
      scanner: 'sqlmap',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
