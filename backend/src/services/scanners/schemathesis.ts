import { readFile } from 'fs/promises';
import { existsSync, readFileSync, realpathSync } from 'fs';
import { load as loadYaml } from 'js-yaml';
import path from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgv, rejectedInputResult, validateHttpUrl, type ArgvExecError, type ArgvExecOutput } from './argv-exec.js';
import { confineToScanTarget } from './scan-target-path.js';
import { withScanTempDir } from './report-files.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-schemathesis');

const SCAN_TARGET = '/scan-target';
const MAX_EXAMPLES = 50;
/**
 * The most operations of one failing check that become findings. Measured 2026-11-15, schemathesis
 * 4.33.4 in the scanner image, a spec of 25 GET operations against a server that answers 500 to
 * everything: 3 failures (ST101, ST103, ST204), each naming all 25 operations.
 */
export const SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE = 20;

const SPEC_CANDIDATES = [
  'openapi.yaml', 'openapi.yml', 'openapi.json',
  'swagger.yaml', 'swagger.yml', 'swagger.json',
  'docs/openapi.yaml', 'docs/openapi.yml', 'docs/openapi.json',
  'docs/swagger.yaml', 'docs/swagger.yml', 'docs/swagger.json',
  'api/openapi.yaml', 'api/openapi.yml', 'api/openapi.json',
  'spec/openapi.yaml', 'spec/openapi.yml', 'spec/openapi.json',
];

/** One entry of the `failures` array in schemathesis 4.x's JSON run report. */
interface SchemathesisFailure {
  type?: string;
  code?: string;
  title?: string;
  severity?: string;
  count?: number;
  operations?: string[];
}

/** The fields of schemathesis 4.x's JSON run report (`--report json`) this adapter reads. */
export interface SchemathesisRunReport {
  schemathesis_version?: string;
  complete?: boolean;
  stop_reason?: string;
  operations?: { total?: number; selected?: number; tested?: number; errored?: number; skipped?: number };
  test_cases?: { generated?: number; with_failures?: number; unique_failures?: number; errored?: number };
  failures?: SchemathesisFailure[];
  errors?: Array<{ title?: string; count?: number }>;
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

/** A failure becomes findings only when it names its check code and at least one operation. */
export function isRealFailure(f: unknown): f is SchemathesisFailure & { code: string; operations: string[] } {
  if (!f || typeof f !== 'object' || Array.isArray(f)) return false;
  const e = f as SchemathesisFailure;
  return nonEmpty(e.code) && Array.isArray(e.operations) && e.operations.some(nonEmpty);
}

function failureSeverity(s: string | undefined): Severity {
  if (s === 'critical' || s === 'high') return 'high';
  if (s === 'low') return 'low';
  return 'medium';
}

function findSpecFile(): string | null {
  for (const candidate of SPEC_CANDIDATES) {
    if (existsSync(`${SCAN_TARGET}/${candidate}`)) {
      return candidate;
    }
  }
  return null;
}

/** The spec's own security-definition completeness (JSON specs only). */
function specSecurityCheck(specFile: string, specContent: string): { endpointCount: number; securedEndpoints: number; finding: NormalizedFinding | null } {
  let endpointCount = 0;
  let securedEndpoints = 0;
  try {
    if (specFile.endsWith('.json')) {
      const spec = JSON.parse(specContent);
      const paths = spec.paths || {};
      for (const pathObj of Object.values(paths) as any[]) {
        for (const method of ['get', 'post', 'put', 'patch', 'delete']) {
          if (pathObj[method]) {
            endpointCount++;
            if (pathObj[method].security || spec.security) securedEndpoints++;
          }
        }
      }
    }
  } catch { /* not JSON or malformed, skip endpoint counting */ }

  if (endpointCount === 0 || securedEndpoints >= endpointCount) return { endpointCount, securedEndpoints, finding: null };
  const unsecured = endpointCount - securedEndpoints;
  return {
    endpointCount, securedEndpoints,
    finding: {
      ruleId: 'API-SCHEMA-001',
      severity: 'high',
      title: `${unsecured} API endpoint(s) without security definitions`,
      description: `${unsecured} of ${endpointCount} endpoints in the OpenAPI spec lack security definitions. ` +
        'AI-generated APIs often omit authentication and authorization requirements. ' +
        'This creates a risk of unauthenticated access to sensitive operations.',
      filePath: specFile,
      lineNumber: null,
      columnNumber: null,
      codeSnippet: null,
      cweId: 'CWE-306',
      owaspCategory: 'A01:2021-Broken Access Control',
      fixAvailable: true,
      fixDescription: 'Add security definitions (e.g., bearerAuth, apiKey) to all API endpoints.',
      metadata: { totalEndpoints: endpointCount, securedEndpoints, unsecuredEndpoints: unsecured },
    },
  };
}

/**
 * The `$ref`s schemathesis would follow out of the scan target.
 *
 * schemathesis resolves every `$ref` of the spec it is given, and fetches a
 * remote one (`https://…`, `//host/…`) itself: a spec in the scanned
 * repository chose a host that the scanner then contacted from inside its
 * network (measured in an independent check: a TLS connection to the host a
 * remote `$ref` named). schemathesis has no option that stops it. So the spec,
 * and every local file it references (followed, at most 50 files), is parsed
 * first, and a `$ref` that names a URL, or a file whose real path is outside
 * the scan target, means schemathesis is not run at all (a loud
 * analysis_incomplete; the spec's own security check is kept). A spec this
 * cannot parse is not run either: what it references cannot be checked.
 */
export function refsLeavingTarget(specPath: string, specContent: string, root: string = SCAN_TARGET): { refused: string[]; unreadable: string | null } {
  const refused: string[] = [];
  // Only a file $ref needs the target's real path (a spec without one never touches the disk here).
  let realRoot: string | null = null;
  const inside = (p: string) => {
    try { realRoot ??= realpathSync(root); } catch { return false; }
    return p === realRoot || p.startsWith(`${realRoot}${path.sep}`);
  };
  const seen = new Set<string>();
  const queue: Array<{ file: string; text: string | null }> = [{ file: specPath, text: specContent }];
  while (queue.length && seen.size < 50) {
    const { file, text: given } = queue.shift()!;
    if (seen.has(file)) continue;
    seen.add(file);
    let doc: unknown;
    try {
      const text = given ?? readFileSync(file, 'utf8');
      doc = loadYaml(text);
    } catch (e) {
      return { refused, unreadable: `${path.relative(root, file) || file}: ${e instanceof Error ? scrubDiagnostic(e.message.split('\n')[0]) : 'unreadable'}` };
    }
    const refs: string[] = [];
    const walk = (v: unknown, depth: number) => {
      if (depth > 200 || v === null || typeof v !== 'object') return;
      if (Array.isArray(v)) { for (const x of v) walk(x, depth + 1); return; }
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (k === '$ref' && typeof x === 'string') refs.push(x);
        else walk(x, depth + 1);
      }
    };
    walk(doc, 0);
    for (const ref of refs) {
      const target = ref.split('#')[0];
      if (target === '') continue;
      if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('//')) { refused.push(ref); continue; }
      const abs = path.resolve(path.dirname(file), decodeURIComponent(target));
      const lexRoot = path.resolve(root);
      if (abs !== lexRoot && !abs.startsWith(`${lexRoot}${path.sep}`) && !inside(abs)) { refused.push(ref); continue; }
      let real: string;
      try { real = realpathSync(abs); } catch { continue; } // a missing file: schemathesis reports it
      if (!inside(real)) { refused.push(ref); continue; }
      queue.push({ file: real, text: null });
    }
  }
  if (queue.length) return { refused, unreadable: 'the spec references more than 50 files' };
  return { refused, unreadable: null };
}

/** The first `Error: …` line schemathesis printed (a rejected option, a schema it could not load). */
function cliError(out: ArgvExecOutput): string | null {
  const m = /^Error: (.+)$/m.exec(`${out.stdout}\n${out.stderr}`);
  return m ? scrubDiagnostic(m[1].trim()) : null;
}

/** Run schemathesis without a shell. A non-zero exit keeps its output (exit 1 = failures found); a missing binary is flagged; a kill rethrows. */
async function runSchemathesisCli(args: string[]): Promise<{ out: ArgvExecOutput; missing: boolean }> {
  try {
    return { out: await execArgv('schemathesis', 'schemathesis', args, { maxBuffer: 50 * 1024 * 1024, timeout: 180000 }), missing: false };
  } catch (error) {
    const e = error as ArgvExecError;
    if (e.killed === true || (e.signal !== undefined && e.signal !== null) || e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw e;
    return { out: { stdout: e.stdout ?? '', stderr: e.stderr ?? '' }, missing: e.code === 'ENOENT' };
  }
}

export async function runSchemathesis(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();

  try {
    // Use explicit spec path, pre-detected OpenAPI spec, or fall back to filesystem search
    const specFile = jobData.openapiSpecPath
      || jobData.detectedSpecs?.openapi?.[0]
      || findSpecFile();

    if (!specFile) {
      return {
        scanner: 'schemathesis',
        success: true,
        skipped: true,
        skipReason: 'no_api_spec',
        skipHint: 'Add an openapi.json/yaml or swagger.json/yaml to your project, or set openapiSpecPath on the project.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No OpenAPI/Swagger spec file found',
      };
    }

    // The spec must resolve inside the scan target (configured paths are free
    // text; a detected spec can be a committed symlink): `../../etc/passwd` used
    // to be read and "validated" as the project's API. Refused loudly instead.
    const confined = confineToScanTarget(specFile, SCAN_TARGET, 'API spec path');
    if (!confined.ok) return rejectedInputResult('schemathesis', confined.error, startTime);
    const specPath = confined.path;

    // Validate spec file is parseable
    let specContent: string;
    try {
      specContent = await readFile(specPath, 'utf-8');
      if (specContent.trim().length === 0) {
        // REQ-SB-SEC-073: this skip previously carried NO skipReason. A skip with
        // no reason is invisible to every skipReason aggregation and to the
        // Scanner Coverage UI — the operator sees "skipped" and cannot tell a
        // spec-less repo from a broken spec on disk. Both are gaps; only one is
        // the operator's to fix.
        return {
          scanner: 'schemathesis',
          success: true,
          skipped: true,
          skipReason: 'empty_api_spec',
          skipHint: `Found ${specFile} but it is empty. Populate it with a valid OpenAPI/Swagger document, or remove it so spec detection falls through to another candidate.`,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: 'Spec file is empty',
        };
      }
    } catch {
      // REQ-SB-SEC-073: likewise unattributable before this.
      return {
        scanner: 'schemathesis',
        success: true,
        skipped: true,
        skipReason: 'unreadable_api_spec',
        skipHint: `Found ${specFile} but could not read it. Check file permissions and that it is a regular file, not a dangling symlink.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: `Cannot read spec file: ${specFile}`,
      };
    }

    // The spec's security definitions are checked from the file itself, with or
    // without a target; that finding is kept on every path below.
    const security = specSecurityCheck(specFile, specContent);
    const specFindings = security.finding ? [security.finding] : [];

    // schemathesis 4.x tests a running API: a file schema without `--url` is
    // refused ("The `--url` option is required when specifying a schema via a
    // file"). The old argv (`--dry-run`, `--validate-schema`) is rejected by 4.x
    // outright, and that rejection was reported as a clean run.
    if (!jobData.targetUrl) {
      return {
        scanner: 'schemathesis', success: true, skipped: true, skipReason: 'no_target_url',
        skipHint: `schemathesis tests a running API and no target URL is configured, so ${specFile} was NOT fuzzed. Only its security definitions were checked. Set a target URL on the project to run it.`,
        findings: specFindings, duration: Date.now() - startTime,
      };
    }
    const urlCheck = validateHttpUrl(jobData.targetUrl);
    if (!urlCheck.ok) return rejectedInputResult('schemathesis', urlCheck.error, startTime);

    // No request leaves for a host the repository's spec names (refsLeavingTarget).
    const refs = refsLeavingTarget(specPath, specContent);
    if (refs.refused.length || refs.unreadable) {
      const why = refs.refused.length
        ? `it has ${refs.refused.length} $ref(s) that point outside the repository (${scrubDiagnostic(refs.refused.slice(0, 3).join(', '))}), which schemathesis would fetch or read`
        : `its $refs could not be checked (${refs.unreadable})`;
      return {
        scanner: 'schemathesis', success: true, skipped: true, skipReason: 'analysis_incomplete',
        skipHint: `${specFile} was NOT fuzzed: ${why}. Only its security definitions were checked.`,
        findings: specFindings, duration: Date.now() - startTime,
      };
    }

    return await withScanTempDir('schemathesis', (reportDir) =>
      runLive(jobData.targetUrl as string, specFile, specPath, reportDir, specFindings, security, startTime));
  } catch (error) {
    logger.error({ error }, 'Schemathesis scan failed');
    return {
      scanner: 'schemathesis',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

async function runLive(
  targetUrl: string, specFile: string, specPath: string, reportDir: string,
  specFindings: NormalizedFinding[], security: { endpointCount: number; securedEndpoints: number }, startTime: number,
): Promise<ScannerResult> {
  const reportPath = path.join(reportDir, 'run.json');
  // No shell: targetUrl and the spec path (project config / repo file name) are
  // attacker-influenced; each is one argv element.
  const { out, missing } = await runSchemathesisCli([
    'run', specPath, `--url=${targetUrl}`, `--max-examples=${MAX_EXAMPLES}`,
    '--report=json', `--report-json-path=${reportPath}`, '--no-color',
  ]);

  if (missing) {
    return {
      scanner: 'schemathesis', success: true, skipped: true, skipReason: 'tool_not_installed', findings: specFindings, duration: Date.now() - startTime,
      skipHint: 'schemathesis is not on PATH in this scanner image, so the API was NOT tested.',
    };
  }

  // The report file exists even for a refused invocation, so its content, not
  // its presence, is the evidence of a run.
  let report: SchemathesisRunReport | null = null;
  if (existsSync(reportPath)) {
    try { report = JSON.parse(await readFile(reportPath, 'utf-8')); } catch { report = null; }
  }
  const tested = num(report?.operations?.tested);
  const generated = num(report?.test_cases?.generated);
  const cliErr = cliError(out);

  if (!report || typeof report !== 'object' || report.complete !== true || tested === 0) {
    const errored = num(report?.operations?.errored);
    const networkError = (report?.errors ?? []).some((e) => /network error|connection/i.test(e?.title ?? ''))
      || /Connection refused|Failed to establish a new connection/i.test(out.stdout);
    if (report && tested === 0 && errored > 0 && networkError) {
      return {
        scanner: 'schemathesis', success: true, skipped: true, skipReason: 'target_unreachable', findings: specFindings, duration: Date.now() - startTime,
        skipHint: `schemathesis could not connect to ${targetUrl} (${errored} operation(s) errored, 0 tested), so the API was NOT tested.`,
      };
    }
    const why = cliErr ?? (report ? `the run report shows ${tested} operation(s) tested (complete: ${String(report.complete)})` : 'it wrote no readable run report');
    return {
      scanner: 'schemathesis', success: false, findings: specFindings, duration: Date.now() - startTime,
      error: `schemathesis did not test the API: ${why}`,
      rawOutput: out.stdout.slice(0, 2000),
    };
  }

  const findings: NormalizedFinding[] = [];
  const failures = (Array.isArray(report.failures) ? report.failures : []).filter(isRealFailure);
  /** Failing check x operation pairs schemathesis reported, and those that became findings. */
  let pairs = 0;
  let kept = 0;
  const cut: string[] = [];
  for (const f of failures) {
    const ops = f.operations.filter(nonEmpty);
    pairs += ops.length;
    if (ops.length > SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE) cut.push(`${f.code}: ${ops.length - SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE} of ${ops.length} operations`);
    for (const op of ops.slice(0, SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE)) {
      kept++;
      const label = nonEmpty(f.title) ? f.title : f.type ?? f.code;
      findings.push({
        ruleId: 'API-SCHEMA-001',
        severity: failureSeverity(f.severity),
        title: `API failure: ${op} — ${f.code} ${label}`,
        description: `Schemathesis found that ${op} fails check ${f.code} (${label}) under property-based testing. ` +
          (f.code === 'ST101'
            ? 'Server errors (5xx) indicate unhandled exceptions that may leak stack traces or internal details. '
            : 'Responses that break the API contract under generated input indicate validation or error-handling gaps. ') +
          `Reproduce with: schemathesis run ${specFile} --url <target> --include-name "${op}".`,
        filePath: specFile,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: f.code === 'ST101' ? 'CWE-390' : 'CWE-20',
        owaspCategory: 'A04:2021-Insecure Design',
        fixAvailable: true,
        fixDescription: `Fix ${op} so it satisfies ${f.code} (${label}).`,
        metadata: { check: f.code, checkType: f.type ?? null, operation: op, schemathesisSeverity: f.severity ?? null },
      });
    }
  }
  findings.push(...specFindings);

  logger.info({ specFile, tested, generated, failures: failures.length, findingsCount: findings.length }, 'Schemathesis scan completed');

  const operationsErrored = num(report.operations?.errored);
  return {
    scanner: 'schemathesis',
    success: true,
    findings,
    duration: Date.now() - startTime,
    rawOutput: JSON.stringify({ specFile, version: report.schemathesis_version ?? null, operations: report.operations, test_cases: report.test_cases, failures: failures.length }),
    evidence: {
      checksPerformed: [
        'Property-based API testing against the target (schemathesis checks)',
        'Server error detection (5xx responses)',
        'Response conformance to the OpenAPI spec',
        'Security definition completeness check',
      ],
      scanScope: `${specFile}: ${tested} of ${num(report.operations?.selected)} operation(s) tested with ${generated} generated test case(s)` +
        (operationsErrored > 0 ? `; ${operationsErrored} operation(s) errored and were NOT tested` : '') +
        `; ${security.endpointCount} endpoint(s) checked for security definitions`,
      filesAnalyzed: 1,
      rulesEvaluated: tested,
      configuration: `Max examples: ${MAX_EXAMPLES}, target: ${targetUrl}`,
      leftOut: leftOutList(leftOutByCap({
        rule: 'schemathesis.operations-per-failure-cap',
        what: `operations past the first ${SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE} of each failing check: schemathesis reported ${pairs} failing check x operation pair(s), ${kept} became findings (${cut.join('; ')}); the operations left out are not in the stored output`,
        why: 'Bounds the findings one failing check adds to a scan.',
        source: `the adapter: SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE (${SCHEMATHESIS_MAX_OPERATIONS_PER_FAILURE}) in backend/src/services/scanners/schemathesis.ts`,
      }, pairs, kept)),
    },
  };
}
