import { existsSync, readFileSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant, rejectedInputResult, validateHttpUrl } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// No shell: `targetUrl` is attacker-influenced and goes to dalfox as one argv element.
const logger = createLogger('scanner-dalfox');

const SCAN_TARGET = '/scan-target';
void SCAN_TARGET; // DAST scanner — uses targetUrl, not filesystem

/**
 * One entry of `findings` in dalfox 3's `--format json` report. Field names are
 * the ones dalfox 3.2.4 wrote in the scanner image (see dalfox.test.ts).
 */
interface DalfoxFinding {
  type: string;
  type_description?: string;
  detection_method?: string;
  confidence?: string;
  confidence_reason?: string;
  inject_type?: string;
  location?: string | null;
  method?: string;
  data?: string;
  param?: string;
  payload?: string;
  evidence?: string;
  cwe?: string;
  severity?: string;
  message_str?: string;
}

/** One entry of `meta.target_summary`: dalfox's own verdict for one target. */
interface DalfoxTargetSummary {
  target?: string;
  status?: string;
  findings_count?: number;
  error_code?: string;
}

interface DalfoxMeta {
  dalfox_version?: string;
  findings_count?: number;
  incomplete?: boolean;
  total_requests?: number;
  failed_requests?: number;
  target_summary?: DalfoxTargetSummary[];
}

type DalfoxKind = 'verified' | 'ast' | 'reflected' | 'informational' | 'potential';

/**
 * dalfox 3 writes `type` as one letter: `V` (the payload reached an executable
 * position: vulnerable), `A` (DOM-XSS found by static analysis of the page's
 * JavaScript), `R` (reflected, not shown to execute) or `I` (informational).
 */
function dalfoxKind(finding: Partial<DalfoxFinding>): DalfoxKind {
  const type = (finding.type || '').toLowerCase();
  if (type === 'v' || type === 'vulnerable' || type === 'verified') return 'verified';
  if (type === 'a' || type === 'ast') return 'ast';
  if (type === 'r' || type === 'reflected') return 'reflected';
  if (type === 'i' || type === 'informational') return 'informational';
  return 'potential';
}

const KIND_LABEL: Record<DalfoxKind, string> = {
  verified: 'Verified',
  ast: 'DOM-based',
  reflected: 'Reflected',
  informational: 'Informational',
  potential: 'Potential',
};

/**
 * dalfox's own `severity` (High / Medium / Low / Info) when it gives one; the
 * finding type otherwise. dalfox 3 rates V high, A medium and R/I info.
 */
function mapDalfoxSeverity(finding: DalfoxFinding): Severity {
  const severity = (finding.severity || '').toLowerCase();
  if (severity === 'critical' || severity === 'high' || severity === 'medium' || severity === 'low') return severity;
  if (severity === 'info' || severity === 'informational') return 'info';
  const kind = dalfoxKind(finding);
  if (kind === 'verified') return 'high';
  if (kind === 'ast' || kind === 'potential') return 'medium';
  return 'info';
}

const nonEmpty = (v: unknown): boolean => typeof v === 'string' && v.trim() !== '';

/**
 * A result entry is a finding only when dalfox said WHAT it found (`type`) and
 * WHERE (a parameter, a payload or a PoC URL in `data`). Exported for the
 * adapter test.
 */
export function isRealDalfoxEntry(entry: unknown): entry is DalfoxFinding {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  const e = entry as Partial<DalfoxFinding>;
  return nonEmpty(e.type) && (nonEmpty(e.param) || nonEmpty(e.payload) || nonEmpty(e.data));
}

export type DalfoxReport =
  | { ok: true; findings: unknown[]; meta: DalfoxMeta }
  | { ok: false; reason: string };

/**
 * Read dalfox 3's report: one JSON object `{ findings: [...], meta: {...} }`.
 * dalfox 2's top-level array (ending in `{}`) is refused: it carries none of the
 * run evidence the adapter needs. Exported for the adapter test.
 */
export function parseDalfoxReport(raw: string): DalfoxReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, reason: 'the report is not valid JSON' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'the report is not a dalfox 3 report object (an array is the dalfox 2 format)' };
  }
  const p = parsed as { findings?: unknown; meta?: unknown };
  if (!Array.isArray(p.findings)) return { ok: false, reason: 'the report has no `findings` array' };
  if (!p.meta || typeof p.meta !== 'object' || Array.isArray(p.meta)) return { ok: false, reason: 'the report has no `meta` object' };
  return { ok: true, findings: p.findings, meta: p.meta as DalfoxMeta };
}

/**
 * Did this run test the target? dalfox 3 says so itself, per target, in
 * `meta.target_summary[].status`: `findings` or `clean` (tested), `skipped` with
 * an `error_code` (not reached, e.g. CONNECTION_FAILED for a closed port), or
 * `incomplete`. Checked with dalfox 3.2.4 in Alpine against a clean page, a
 * reflecting page, a DOM-XSS page and a closed port. Exported for the adapter test.
 */
export function dalfoxRunEvidence(meta: DalfoxMeta):
  | { tested: true; reported: number; incomplete: boolean; summary: string }
  | { tested: false; unreachable: string | null; summary: string } {
  const targets = Array.isArray(meta.target_summary) ? meta.target_summary : [];
  const summary = targets.map((t) => `${t.target ?? '?'}: ${t.status ?? '?'}${t.error_code ? ` (${t.error_code})` : ''}`).join('; ');
  if (targets.length === 0) return { tested: false, unreachable: null, summary: '(no target_summary)' };
  const tested = targets.filter((t) => t.status === 'findings' || t.status === 'clean' || t.status === 'incomplete');
  if (tested.length === 0) {
    const skipped = targets.find((t) => t.status === 'skipped');
    return { tested: false, unreachable: skipped ? (skipped.error_code || 'skipped') : null, summary };
  }
  const reported = typeof meta.findings_count === 'number'
    ? meta.findings_count
    : tested.reduce((n, t) => n + (typeof t.findings_count === 'number' ? t.findings_count : 0), 0);
  const incomplete = meta.incomplete === true || targets.some((t) => t.status === 'incomplete' || t.status === 'skipped');
  return { tested: true, reported, incomplete, summary };
}

/**
 * dalfox's whole wall-clock budget. Kept under the pipeline's per-scanner
 * timeout (SCANNER_TIMEOUT_MS, 300000 in the example config).
 */
export const DALFOX_BUDGET_MS = 180000;

const CHECKS_PERFORMED = [
  'Reflected XSS detection',
  'DOM-based XSS static analysis (AST of the page JavaScript)',
  'Parameter discovery and mining',
  'Payload verification (marker in the parsed response)',
];

export async function runDalfox(jobData: ScanJobData): Promise<ScannerResult> {
  return runDalfoxWithBudget(jobData, { budgetMs: DALFOX_BUDGET_MS });
}

/** runDalfox with an explicit budget (the adapter test runs a real fake binary on a short one). */
export async function runDalfoxWithBudget(
  jobData: ScanJobData,
  budget: { budgetMs: number },
): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed /tmp path
  // survived across scans, so a run whose tool wrote nothing read the previous
  // scan's report.
  return withScanTempDir('dalfox', (reportDir) => runDalfoxIn(jobData, reportDir, budget));
}

async function runDalfoxIn(
  jobData: ScanJobData,
  reportDir: string,
  budget: { budgetMs: number },
): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  const targetUrl = jobData.targetUrl;
  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No target URL provided, skipping dalfox XSS scan');
    return {
      scanner: 'dalfox',
      success: true,
      skipped: true,
      findings: [],
      duration: Date.now() - startTime,
      skipReason: 'no_target_url',
      skipHint: 'Add a target URL to enable XSS vulnerability scanning with dalfox',
    };
  }

  const urlCheck = validateHttpUrl(targetUrl);
  if (!urlCheck.ok) return rejectedInputResult('dalfox', urlCheck.error, startTime);

  const outFile = `${reportDir}/out.json`;
  let run: { stdout: string; stderr: string };
  try {
    // dalfox 3 exits 0 (clean), 1 (findings) or 2 (error), so the run is
    // tolerant: the report's `meta` is what decides, not the exit status.
    run = await execArgvTolerant('dalfox',
      'dalfox',
      ['scan', targetUrl, '--no-color', '--format', 'json', '--output', outFile],
      { maxBuffer: 50 * 1024 * 1024, timeout: budget.budgetMs },
    );
  } catch (error) {
    logger.error({ error }, 'dalfox scan failed');
    return {
      scanner: 'dalfox',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: `dalfox did not finish within its ${budget.budgetMs}ms budget or could not start (${error instanceof Error ? scrubDiagnostic(error.message, 160) : 'unknown error'}), so the target was NOT tested`,
    };
  }

  const log = `${run.stderr}\n${run.stdout}`.trim();
  // dalfox 3 writes its report on every run that started, a closed port included,
  // so no file means it never ran.
  if (!existsSync(outFile)) {
    return {
      scanner: 'dalfox',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: `dalfox wrote no report, so the target was NOT tested. Last output: ${scrubDiagnostic(log.split('\n').slice(-3).join(' | '), 300) || '(none)'}`,
    };
  }

  const raw = readFileSync(outFile, 'utf-8').trim();
  const report = parseDalfoxReport(raw);
  if (!report.ok) {
    return {
      scanner: 'dalfox',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: `dalfox's report could not be read (${report.reason}), so the target was NOT shown to be tested`,
      rawOutput: raw.slice(0, 2000),
    };
  }

  const evidence = dalfoxRunEvidence(report.meta);
  if (!evidence.tested) {
    if (evidence.unreachable) {
      const line = log.split('\n').find((l) => /UNREACHABLE/.test(l));
      return {
        scanner: 'dalfox',
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint: `dalfox could not reach the target, so nothing was tested for XSS. dalfox said: ${scrubDiagnostic((line ?? evidence.summary).trim(), 300)}`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: raw.slice(0, 2000),
      };
    }
    return {
      scanner: 'dalfox',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: `dalfox's report does not say the target was tested (${scrubDiagnostic(evidence.summary, 200)}), so it was NOT shown to be tested`,
      rawOutput: raw.slice(0, 2000),
    };
  }

  for (const result of report.findings.filter(isRealDalfoxEntry).slice(0, 200)) {
    const severity = mapDalfoxSeverity(result);
    const kind = dalfoxKind(result);
    const isVerified = kind === 'verified';
    const label = KIND_LABEL[kind];

    findings.push({
      ruleId: 'DALFOX-XSS',
      severity,
      title: `${label} XSS: ${result.param || 'parameter not reported'}${result.inject_type ? ` via ${result.inject_type}` : ''}`,
      description: `${isVerified ? 'Confirmed' : label} Cross-Site Scripting (XSS) vulnerability detected${result.param ? ` in parameter '${result.param}'` : ''}. Method: ${result.method || 'GET'}.${result.inject_type ? ` Injection type: ${result.inject_type}.` : ''}${result.detection_method ? ` Detected by: ${result.detection_method}${result.confidence ? ` (confidence ${result.confidence})` : ''}.` : ''}${result.data ? ` PoC: ${result.data.slice(0, 500)}` : ''}`,
      filePath: null,
      lineNumber: null,
      columnNumber: null,
      codeSnippet: result.payload?.slice(0, 2000) ?? null,
      cweId: 'CWE-79',
      owaspCategory: 'A03:2021-Injection',
      fixAvailable: false,
      fixDescription: 'Sanitize and encode all user input before rendering in HTML context. Use Content-Security-Policy headers. Implement output encoding appropriate to the context (HTML, JavaScript, URL, CSS).',
      metadata: {
        type: result.type,
        injectType: result.inject_type,
        detectionMethod: result.detection_method,
        confidence: result.confidence,
        location: result.location ?? undefined,
        method: result.method,
        parameter: result.param,
        payload: result.payload,
        evidence: result.evidence,
        verified: isVerified,
        targetUrl,
      },
    });
  }

  const hasAuth = !!(jobData.authConfig?.loginUrl);
  if (hasAuth) {
    logger.info('dalfox: auth config available; dalfox does not support session-based authentication natively');
  }

  logger.info({ findingsCount: findings.length, issuesReported: evidence.reported }, 'dalfox scan completed');

  const version = report.meta.dalfox_version ? ` ${report.meta.dalfox_version}` : '';
  const configuration = `dalfox${version} default scan mode; dalfox reported ${evidence.reported} finding(s) (${evidence.summary})`;
  const resultEvidence: NonNullable<ScannerResult['evidence']> = {
    checksPerformed: CHECKS_PERFORMED,
    scanScope: `XSS vulnerability scanning against ${targetUrl}`,
    configuration,
    authenticationStatus: hasAuth ? 'auth-available-not-supported' : 'unauthenticated',
  };

  if (evidence.incomplete) {
    return {
      scanner: 'dalfox', success: true, skipped: true, skipReason: 'analysis_incomplete', findings,
      duration: Date.now() - startTime,
      skipHint: `dalfox marked the scan incomplete (${scrubDiagnostic(evidence.summary, 200)}), so not every check ran against the target.`,
      rawOutput: raw,
      evidence: resultEvidence,
    };
  }

  // dalfox's own finding count must match what was kept. A difference means
  // entries were dropped or unreadable: never report that as a complete run.
  if (findings.length !== evidence.reported) {
    return {
      scanner: 'dalfox', success: true, skipped: true, skipReason: 'analysis_incomplete', findings,
      duration: Date.now() - startTime,
      skipHint: `dalfox reported ${evidence.reported} finding(s) but ${findings.length} could be read from its JSON report, so the result is incomplete.`,
      rawOutput: raw,
      evidence: resultEvidence,
    };
  }

  return {
    scanner: 'dalfox',
    success: true,
    findings,
    duration: Date.now() - startTime,
    // The report, `meta` included: its target_summary is the evidence that the
    // scan ran to completion against the target.
    rawOutput: raw,
    evidence: {
      checksPerformed: CHECKS_PERFORMED,
      scanScope: resultEvidence.scanScope,
      filesAnalyzed: undefined,
      rulesEvaluated: undefined,
      configuration,
      authenticationStatus: resultEvidence.authenticationStatus,
    },
  };
}
