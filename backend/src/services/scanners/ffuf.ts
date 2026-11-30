import { existsSync, readFileSync } from 'fs';
// ffuf: Fast web fuzzer for directory/parameter discovery via DAST target URL
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant, rejectedInputResult, validateHttpUrl } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { leftOutByCap, leftOutCounted, leftOutList, withDefaultExclusion, type DefaultExclusion } from './left-out.js';
import { scrubDiagnostic, scrubDiagnosticTail } from './scrub-diagnostic.js';

// No shell: `targetUrl` is attacker-influenced and goes to ffuf as one argv element.
const logger = createLogger('scanner-ffuf');

const SCAN_TARGET = '/scan-target';
void SCAN_TARGET; // DAST scanner — uses targetUrl, not filesystem

interface FfufOutput {
  commandline: string;
  results: FfufResult[];
  config: Record<string, unknown>;
}

interface FfufResult {
  input: { FUZZ: string };
  position: number;
  status: number;
  length: number;
  words: number;
  lines: number;
  // ffuf 2.3.0 writes this key with a hyphen; `content_type` is kept for older output.
  'content-type'?: string;
  content_type?: string;
  redirectlocation: string;
  url: string;
  resultfile: string;
  host: string;
}

/**
 * A result is a discovered endpoint only when ffuf says which word it tried
 * (`input.FUZZ`) and what the server answered (a numeric HTTP status). An entry
 * missing either is not something ffuf found, so it is dropped rather than
 * reported as "/unknown (HTTP undefined)".
 */
export function isRealFfufResult(result: unknown): result is FfufResult {
  if (!result || typeof result !== 'object') return false;
  const r = result as { input?: { FUZZ?: unknown }; status?: unknown };
  const word = r.input?.FUZZ;
  return typeof word === 'string' && word.trim() !== ''
    && typeof r.status === 'number' && Number.isInteger(r.status) && r.status > 0;
}

/**
 * ffuf's own account of the run, from its stderr progress line
 * (`:: Progress: [N/M] :: Job [1/1] :: ... :: Errors: E ::`, redrawn as it goes;
 * the last one is the final count). ffuf exits 0 and writes its JSON whether or
 * not any request reached the target, so this line is the only adapter-level
 * evidence that requests were sent and answered. Captured from ffuf 2.3.0 in the
 * scanner image: a closed port ends `[4752/4752] ... Errors: 4752`, a target that
 * dies mid-scan `[4752/4752] ... Errors: 4559`, a reachable one `Errors: 0`.
 */
export interface FfufRunEvidence { sent: number; total: number; errors: number }
const FFUF_PROGRESS = /Progress: \[(\d+)\/(\d+)\][^\n\r]*?Errors: (\d+)/g;
export function ffufRunEvidence(stderr: string): FfufRunEvidence | null {
  let last: RegExpExecArray | null = null;
  for (const m of stderr.matchAll(FFUF_PROGRESS)) last = m as RegExpExecArray;
  if (!last) return null;
  return { sent: Number(last[1]), total: Number(last[2]), errors: Number(last[3]) };
}

/** The most ffuf results read from one run. */
export const FFUF_MAX_RESULTS = 200;

/**
 * A path that answered 401 or 403 exists but asks for credentials. It was dropped; it is now a
 * finding at its severity (info), set aside by this rule (in the scan's dismissed findings).
 */
export const FFUF_PROTECTED: DefaultExclusion = {
  rule: 'ffuf.protected-endpoints',
  why: 'a path that answers 401 or 403 asks for credentials: it exists, but nothing behind it was reached',
  source: 'the adapter: HTTP 401 and 403 map to severity info and are set aside (backend/src/services/scanners/ffuf.ts)',
};

function mapStatusToSeverity(status: number): { severity: Severity; category: string } {
  if (status >= 500) {
    return { severity: 'high', category: 'server-error' };
  }
  if (status === 200 || status === 201) {
    return { severity: 'medium', category: 'hidden-endpoint' };
  }
  if (status === 301 || status === 302) {
    return { severity: 'low', category: 'redirect' };
  }
  if (status === 401 || status === 403) {
    return { severity: 'info', category: 'protected-endpoint' };
  }
  return { severity: 'low', category: 'other' };
}

export async function runFfuf(jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('ffuf', (reportDir) => runFfufIn(jobData, reportDir));
}

async function runFfufIn(jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  const targetUrl = jobData.targetUrl;
  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No target URL provided, skipping ffuf directory scan');
    return {
      scanner: 'ffuf',
      success: true,
      skipped: true,
      findings: [],
      duration: Date.now() - startTime,
      skipReason: 'no_target_url',
      skipHint: 'Add a target URL to enable hidden endpoint discovery with ffuf',
    };
  }

  const urlCheck = validateHttpUrl(targetUrl);
  if (!urlCheck.ok) return rejectedInputResult('ffuf', urlCheck.error, startTime);

  try {
    // Ensure base URL ends without trailing slash for clean FUZZ insertion
    const baseUrl = targetUrl.replace(/\/+$/, '');

    // Run ffuf with a common wordlist, filtering 404s, limited threads and timeout
    const wordlist = existsSync('/app/tools/wordlists/common.txt')
      ? '/app/tools/wordlists/common.txt'
      : '/usr/share/wordlists/dirb/common.txt';

    // `-ac` (auto-calibration): ffuf first requests a few random paths and
    // filters responses that look like them, so a catch-all server answering
    // 200 for every path is not reported as 4,752 hidden endpoints, while a real
    // page of a different size still is (checked against a catch-all server in
    // the scanner image: 4752 results without -ac, only /admin with it).
    const run = await execArgvTolerant('ffuf',
      'ffuf',
      ['-u', `${baseUrl}/FUZZ`, '-w', wordlist, '-o', `${reportDir}/out.json`, '-of', 'json', '-fc', '404', '-t', '10', '-timeout', '10', '-ac'],
      { maxBuffer: 50 * 1024 * 1024, timeout: 120000 },
    );

    // ffuf writes its output file on every completed run, including a clean
    // one and an unreachable target (checked in the scanner-extended image,
    // 2026-10-29), so no file means ffuf never ran: loud, not 0 findings.
    if (!existsSync(`${reportDir}/out.json`)) {
      return {
        scanner: 'ffuf',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'ffuf wrote no output file, so the target was NOT tested',
      };
    }

    const evidence = ffufRunEvidence(run.stderr);
    if (!evidence || evidence.total === 0) {
      return {
        scanner: 'ffuf',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `ffuf printed no request count, so the run cannot be shown to have tested the target. ffuf said: ${scrubDiagnosticTail(run.stderr.replace(/\s+/g, ' ').trim(), 300) || '(nothing)'}`,
      };
    }
    if (evidence.errors >= evidence.sent) {
      return {
        scanner: 'ffuf',
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint: `ffuf sent ${evidence.sent} request(s) and every one failed (${evidence.errors} errors), so no path was tested.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: `ffuf progress: ${evidence.sent}/${evidence.total} requests, ${evidence.errors} errors`,
      };
    }

    let calibrated = false;
    /** Results ffuf reported (real ones), and how many were read (the first FFUF_MAX_RESULTS). */
    let reported = 0;
    let read = 0;
    const protectedPaths: string[] = [];
    // Parse results
    if (existsSync(`${reportDir}/out.json`)) {
      const raw = readFileSync(`${reportDir}/out.json`, 'utf-8');

      if (raw.trim()) {
        const output: FfufOutput = JSON.parse(raw);
        calibrated = (output.config as { matchers?: { IsCalibrated?: unknown } } | undefined)?.matchers?.IsCalibrated === true;

        const results = (output.results || []).filter(isRealFfufResult);
        reported = results.length;
        const kept = results.slice(0, FFUF_MAX_RESULTS);
        read = kept.length;
        for (const result of kept) {
          const { severity, category } = mapStatusToSeverity(result.status);
          const path = result.input.FUZZ;
          const contentType = result['content-type'] ?? result.content_type;

          let title: string;
          let description: string;

          if (category === 'protected-endpoint') {
            // Reported, set aside by FFUF_PROTECTED: was dropped here without a trace.
            protectedPaths.push(`/${path}`);
            title = `Protected endpoint discovered: /${path} (HTTP ${result.status})`;
            description = `ffuf found /${path} answering HTTP ${result.status}: the path exists and asks for credentials. Response: ${result.length} bytes.`;
          } else if (category === 'server-error') {
            title = `Server error on hidden path: /${path} (HTTP ${result.status})`;
            description = `ffuf discovered a path that returns a server error (HTTP ${result.status}). This may indicate an unhandled route, debug endpoint, or misconfigured handler.`;
          } else if (category === 'hidden-endpoint') {
            title = `Hidden endpoint discovered: /${path} (HTTP ${result.status})`;
            description = `ffuf discovered an accessible endpoint at /${path} that is not publicly documented. Response: ${result.length} bytes, ${result.words} words.${contentType ? ` Content-Type: ${contentType}.` : ''}`;
          } else {
            title = `Endpoint discovered: /${path} (HTTP ${result.status})`;
            description = `ffuf found /${path} responding with HTTP ${result.status}. ${result.redirectlocation ? `Redirects to: ${result.redirectlocation}` : ''}`;
          }

          const finding: NormalizedFinding = {
            ruleId: 'FFUF-HIDDEN-ENDPOINT',
            severity,
            title,
            description,
            filePath: null,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: category === 'server-error' ? 'CWE-200' : 'CWE-538',
            owaspCategory: 'A05:2021-Security Misconfiguration',
            fixAvailable: false,
            fixDescription: category === 'server-error'
              ? 'Investigate the server error. Ensure error handlers are in place and debug endpoints are disabled in production.'
              : 'Review whether this endpoint should be publicly accessible. Restrict access or remove if unnecessary.',
            metadata: {
              path: `/${path}`,
              statusCode: result.status,
              responseLength: result.length,
              responseWords: result.words,
              responseLines: result.lines,
              contentType: contentType ?? null,
              redirectLocation: result.redirectlocation || null,
              fullUrl: result.url,
              category,
            },
          };
          findings.push(category === 'protected-endpoint' ? withDefaultExclusion(finding, FFUF_PROTECTED) : finding);
        }
      }
    }

    const hasAuth = !!(jobData.authConfig?.loginUrl);
    if (hasAuth) {
      logger.info('ffuf: auth config available; ffuf runs unauthenticated directory discovery (no session support)');
    }

    logger.info({ findingsCount: findings.length, ...evidence, calibrated }, 'ffuf scan completed');

    const configuration = `ffuf with common wordlist, 10 threads, 10s timeout, 404 filter, auto-calibration (-ac${calibrated ? '' : ', which did NOT calibrate'}); ${evidence.sent}/${evidence.total} requests sent, ${evidence.errors} failed`;
    const checksPerformed = [
      'Directory and file brute-forcing',
      'Hidden endpoint discovery',
      'Server error detection on hidden paths',
      'Response analysis and categorization',
    ];
    // Some requests failed (the target went away or timed out mid-scan), or
    // not every word was sent, or ffuf could not calibrate (so a catch-all
    // server's responses were not filtered): the paths it did test are kept,
    // the run is not reported as complete.
    const incomplete = evidence.errors > 0 || evidence.sent < evidence.total
      ? `ffuf sent ${evidence.sent} of ${evidence.total} request(s) and ${evidence.errors} failed, so those paths were NOT tested.`
      : !calibrated
        ? 'ffuf did not auto-calibrate against the target, so catch-all responses were not filtered and the results cannot be read as a complete, filtered run.'
        : null;
    if (incomplete) {
      return {
        scanner: 'ffuf',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: incomplete,
        findings,
        duration: Date.now() - startTime,
        rawOutput: `ffuf progress: ${evidence.sent}/${evidence.total} requests, ${evidence.errors} errors`,
        evidence: { checksPerformed, scanScope: `Hidden endpoint discovery against ${targetUrl}`, configuration },
      };
    }

    const leftOut = leftOutList(
      leftOutByCap({
        rule: 'ffuf.result-cap',
        what: `ffuf results past the first ${FFUF_MAX_RESULTS}: ffuf reported ${reported} path(s), the first ${read} were read; the rest are in its report (rawOutput) but are not findings`,
        why: 'Bounds the findings one fuzzer adds to a scan.',
        source: `the adapter: FFUF_MAX_RESULTS (${FFUF_MAX_RESULTS}) in backend/src/services/scanners/ffuf.ts`,
      }, reported, read, 'results'),
      leftOutCounted({
        ...FFUF_PROTECTED,
        what: 'paths that answered HTTP 401 or 403, among the results read: reported in this scan\'s dismissed findings, marked with this rule',
      }, protectedPaths.length, 'findings', protectedPaths),
    );

    return {
      scanner: 'ffuf',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: existsSync(`${reportDir}/out.json`)
        ? readFileSync(`${reportDir}/out.json`, 'utf-8')
        : 'No output generated',
      evidence: {
        checksPerformed,
        scanScope: `Hidden endpoint discovery against ${targetUrl}: ${evidence.sent} paths requested`,
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration,
        authenticationStatus: hasAuth ? 'auth-available-not-supported' : 'unauthenticated',
        ...(leftOut ? { leftOut } : {}),
      },
    };
  } catch (error) {
    logger.error({ error }, 'ffuf scan failed');
    return {
      scanner: 'ffuf',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
