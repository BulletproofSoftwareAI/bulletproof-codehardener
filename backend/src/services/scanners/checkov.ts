import { existsSync, readFileSync } from 'fs';
import { load as loadYaml } from 'js-yaml';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted, withDefaultExclusion } from './left-out.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { extendedImageGate } from './extended-image.js';
import { execArgv, type ArgvExecError } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-checkov');

/** No requests to the Prisma Cloud platform (checkov 3.4: guidelines, policy metadata). */
export const CHECKOV_OFFLINE_FLAG = '--skip-download';
/** No PyPI "new version" check. */
export const CHECKOV_OFFLINE_ENV: Record<string, string> = { CKV_SKIP_PACKAGE_UPDATE_CHECK: 'true' };

/** The counts checkov prints for each framework (and, alone, when no framework matched a file). */
interface CheckovSummary {
  passed?: number;
  failed?: number;
  skipped?: number;
  parsing_errors?: number;
  resource_count?: number;
}

interface CheckovResult {
  summary?: CheckovSummary;
  check_type: string;
  results: {
    passed_checks: Array<any>;
    failed_checks: Array<{
      check_id: string;
      bc_check_id?: string;
      check_name: string;
      check_result: { result: string };
      file_path: string;
      file_line_range: [number, number];
      resource: string;
      guideline?: string;
      severity?: string;
    }>;
    skipped_checks: Array<any>;
  };
}

function mapSeverity(checkovSeverity?: string): Severity {
  if (!checkovSeverity) return 'medium';
  const map: Record<string, Severity> = {
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
    INFO: 'info',
  };
  return map[checkovSeverity.toUpperCase()] || 'medium';
}

const CHECKOV_FRAMEWORKS = 'terraform,cloudformation,kubernetes,dockerfile,helm,serverless,arm,bicep,ansible,github_actions,gitlab_ci,secrets';
const CHECKOV_MAX_BUFFER = 50 * 1024 * 1024;

/** The last line checkov wrote to stderr that says something (its usage error, or the last line of a traceback). */
function lastStderrLine(stderr: string): string {
  const lines = stderr.split('\n').map((l) => l.trim()).filter(Boolean);
  return scrubDiagnostic(lines[lines.length - 1] ?? '', 300);
}

const count = (n: unknown): number => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0);

const SCAN_TARGET = '/scan-target';
const SHIPPED_CONFIG = '/configs/.checkov.yaml';
/** The files the gate looks for: the kinds of infrastructure-as-code checkov has checks for. */
const IAC_CANDIDATE = /(?:^|\/)Dockerfile$|\.(?:tf|ya?ml|hcl)$/;

/**
 * Directories checkov leaves out on its own. Measured 2026-11-15, checkov 3.4.0 in the scanner image,
 * the same Terraform in main.tf of 20 directories, run without a config file: not checked in
 * node_modules/m/, sub/node_modules/ and .terraform/; checked everywhere else.
 */
export const CHECKOV_DEFAULT_SKIPPED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.terraform']);

/**
 * The `skip-path` regexes of the mounted config. checkov matches them against the path it reports
 * (`/` + the target-relative path). Measured 2026-11-15, checkov 3.4.0, the fixture above with the
 * shipped config: not checked in test/, sub/test/, tests/, __tests__/, spec/, fixtures/, mocks/,
 * build/, dist/, coverage/, vendor/; still checked in testing/, src/contest/, src/test-utils/ and
 * a/b/c/d/e/f/. Unreadable or absent: null.
 */
export function checkovSkipPaths(yamlText: string): RegExp[] | null {
  try {
    const list = (loadYaml(yamlText) as { 'skip-path'?: unknown } | null)?.['skip-path'];
    if (!Array.isArray(list)) return null;
    return list.filter((x): x is string => typeof x === 'string').map((x) => new RegExp(x));
  } catch {
    return null;
  }
}

const INLINE_SKIP = {
  rule: 'checkov.inline-skip',
  why: 'the repository\'s author marked the check as accepted with a `checkov:skip=<check>:<reason>` comment',
  source: 'checkov\'s own default: inline `checkov:skip` comments are honoured (checkov lists them as skipped checks)',
};

export async function runCheckov(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: are there IaC files checkov would read? From the one file walk, at any depth (the old
    // `find -maxdepth 4` missed deeper ones: deep/a/b/c/d/e/only.tf), leaving out what checkov
    // itself and the mounted config's skip-path leave out.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'checkov',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has infrastructure-as-code files is unknown. checkov was NOT run.',
      };
    }
    const configMounted = existsSync(SHIPPED_CONFIG);
    const shippedText = (() => { try { return configMounted ? readFileSync(SHIPPED_CONFIG, 'utf8') : null; } catch { return null; } })();
    const skipPaths = shippedText !== null ? checkovSkipPaths(shippedText) : null;
    const files = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, ''));
    const byDefault = (f: string) => hasDirSegmentIn(f, CHECKOV_DEFAULT_SKIPPED_DIRS);
    const bySkipPath = (f: string) => !!skipPaths && skipPaths.some((re) => re.test(`/${f}`));
    const iacAll = files.filter((f) => IAC_CANDIDATE.test(f));
    const iacRead = iacAll.filter((f) => !byDefault(f) && !bySkipPath(f));
    // A truncated walk that shows no IaC file proves nothing: checkov then decides.
    if (iacRead.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'checkov',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: iacAll.length > 0
          ? `The only IaC files (${iacAll.length}) are in directories checkov leaves out (node_modules/, .terraform/, or the skip-path of ${SHIPPED_CONFIG}: test/, tests/, build/, vendor/, ...), so there is nothing of this project for it to check`
          : 'No IaC files found (Terraform, YAML, Dockerfile) — Checkov requires infrastructure-as-code files',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No IaC files found in project',
      };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('checkov', startTime);
    if (notInImage) return notInImage;

    // checkov reads a .checkov.yaml from the directory it scans, and its
    // `external-checks-dir` makes checkov import Python files from the
    // repository (measured: a check module there ran). With such a file, this
    // run would execute repository code: only with the operator opt-in.
    if (existsSync('/scan-target/.checkov.yaml') || existsSync('/scan-target/.checkov.yml')) {
      const notOptedIn = repoCodeGate('checkov', startTime);
      if (notOptedIn) return notOptedIn;
    }

    // Run Checkov for IaC scanning. Offline: `--skip-download` stops the
    // Prisma Cloud platform requests (guidelines, policy metadata) and
    // CKV_SKIP_PACKAGE_UPDATE_CHECK its PyPI version check. An independent
    // check measured both from the scanner-extended image on a repository
    // with no checkov config: api0.prismacloud.io and pypi.org.
    // argv (no shell). checkov exits 0 (or 1 with failed checks) with its JSON
    // on stdout, and 2 with nothing on stdout when it rejects its command line
    // or its configuration file. Measured: the configuration file this product
    // ships named three options checkov 3.4.0 does not have, so EVERY run
    // exited 2 with an empty stdout, which was read here as "no findings".
    const configArgs = configMounted ? ['--config-file', SHIPPED_CONFIG] : [];
    const run = async (quiet: boolean): Promise<{ stdout: string; stderr: string; code: number }> => {
      const args = ['-d', '/scan-target', '--output', 'json', ...(quiet ? ['--quiet'] : []), ...configArgs, CHECKOV_OFFLINE_FLAG, '--framework', CHECKOV_FRAMEWORKS, '--compact'];
      try {
        const out = await execArgv('checkov', 'checkov', args, { maxBuffer: CHECKOV_MAX_BUFFER, timeout: SCANNER_EXEC_TIMEOUT_MS, env: CHECKOV_OFFLINE_ENV });
        return { ...out, code: 0 };
      } catch (error) {
        const e = error as ArgvExecError;
        // Only an exit code is an answer. A kill, a time bound, an overflow, a refused or missing tool is not.
        if (typeof e.code !== 'number' || e.killed === true || e.signal) throw error;
        return { stdout: e.stdout ?? '', stderr: e.stderr ?? '', code: e.code };
      }
    };
    // Without `--quiet` checkov lists the checks that passed, with their files:
    // that list is the evidence of what a clean run read. If it does not fit
    // the output bound, run again with `--quiet` (failed checks and counts only).
    let listsPassed = true;
    let ran: Awaited<ReturnType<typeof run>>;
    try {
      ran = await run(false);
    } catch (error) {
      if ((error as ArgvExecError).code !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw error;
      listsPassed = false;
      ran = await run(true);
    }
    const { stdout } = ran;

    let parsed: unknown;
    try { parsed = stdout.trim() ? JSON.parse(stdout) : undefined; } catch { parsed = undefined; }
    const frames = (Array.isArray(parsed) ? parsed : parsed === undefined ? [] : [parsed])
      .filter((f): f is Record<string, unknown> => f !== null && typeof f === 'object' && !Array.isArray(f));
    if (frames.length === 0) {
      const why = lastStderrLine(ran.stderr);
      logger.error({ exitCode: ran.code, stdoutBytes: stdout.length }, 'Checkov produced no report');
      return {
        scanner: 'checkov',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `checkov produced no report (exit code ${ran.code}), so the infrastructure-as-code files were NOT checked.`
          + (ran.code === 2 ? ' Exit code 2 means checkov rejected its command line or its configuration file' + (configArgs.length ? ' (/configs/.checkov.yaml)' : '') + '.' : '')
          + (why ? ` checkov said: ${why}` : ''),
      };
    }

    // A frame without `check_type` is checkov's bare summary: no framework matched a file.
    const checkovResults = frames.filter((f) => typeof f.check_type === 'string') as unknown as CheckovResult[];
    const toFinding = (result: CheckovResult, check: CheckovResult['results']['failed_checks'][number]): NormalizedFinding => ({
      ruleId: check.check_id,
      severity: mapSeverity(check.severity),
      title: check.check_name,
      description: `IaC misconfiguration detected in ${check.resource}. ${check.check_name}`,
      filePath: check.file_path,
      lineNumber: check.file_line_range?.[0] ?? null,
      columnNumber: null,
      codeSnippet: `Resource: ${check.resource}`,
      cweId: null,
      owaspCategory: 'A05:2021-Security Misconfiguration',
      fixAvailable: !!check.guideline,
      fixDescription: check.guideline || null,
      metadata: {
        checkType: result.check_type,
        bcCheckId: check.bc_check_id,
        lineRange: check.file_line_range,
      },
    });
    for (const result of checkovResults) {
      for (const check of result.results?.failed_checks ?? []) findings.push(toFinding(result, check));
    }
    // Checks an inline `checkov:skip` comment switched off: checkov lists them (`skipped_checks`, with
    // the comment's reason), so they are emitted, marked. Measured 2026-11-15, checkov 3.4.0: a bucket
    // with `# checkov:skip=CKV_AWS_18:access logs not needed` -> skipped_checks [CKV_AWS_18, /skipme.tf,
    // suppress_comment "access logs not needed"], summary skipped 1. With --quiet only the count is there.
    const inlineSkipped: string[] = [];
    for (const result of checkovResults) {
      for (const check of (result.results?.skipped_checks ?? []) as CheckovResult['results']['failed_checks']) {
        const f = toFinding(result, check);
        const reason = (check.check_result as { suppress_comment?: unknown } | undefined)?.suppress_comment;
        findings.push(withDefaultExclusion({ ...f, metadata: { ...f.metadata, ...(typeof reason === 'string' ? { suppressComment: reason } : {}) } }, INLINE_SKIP));
        inlineSkipped.push(String(check.file_path ?? '').replace(/^\//, ''));
      }
    }

    // Audit evidence. The counts come from each framework's summary (present
    // with and without `--quiet`); the files from the listed checks.
    const sum = (pick: (r: CheckovResult) => number) => checkovResults.reduce((n, r) => n + pick(r), 0);
    const passedChecks = sum((r) => count(r.summary?.passed) || (r.results?.passed_checks?.length ?? 0));
    const failedChecks = sum((r) => count(r.summary?.failed) || (r.results?.failed_checks?.length ?? 0));
    const skippedChecks = sum((r) => count(r.summary?.skipped) || (r.results?.skipped_checks?.length ?? 0));
    const totalChecks = passedChecks + failedChecks + skippedChecks;
    // checkov counts files it could not parse in each framework's
    // `summary.parsing_errors`; those were not analysed.
    const parsingErrors = sum((r) => count(r.summary?.parsing_errors));
    const frameworks = checkovResults.map(r => r.check_type).filter(Boolean);
    const uniqueFiles = new Set(checkovResults.flatMap(r =>
      [...(r.results?.passed_checks || []), ...(r.results?.failed_checks || [])].map(c => c.file_path)
    ));

    logger.info({ findingsCount: findings.length, totalChecks, passedChecks, exitCode: ran.code }, 'Checkov scan completed');

    if (totalChecks === 0 && parsingErrors === 0) {
      // It ran and evaluated nothing: the YAML/Dockerfile/HCL files found by the
      // gate above are not infrastructure-as-code it has a check for (a
      // mkdocs.yml, a lockfile, an OpenAPI document).
      return {
        scanner: 'checkov',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'checkov ran and evaluated no check: none of the project\'s YAML, Dockerfile or HCL files is infrastructure-as-code it recognises '
          + '(Terraform, CloudFormation, Kubernetes, Dockerfile, Helm, Serverless, ARM, Bicep, Ansible, GitHub Actions, GitLab CI), so there was nothing for it to check.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
      };
    }

    const incomplete = analysisIncomplete('checkov', parsingErrors, 'file(s) with parsing errors', null);

    const bound = listing.status === 'truncated' ? ' The file listing was cut at its limit, so the count is a lower bound.' : '';
    const leftOut: Array<LeftOutByDefault | null> = [
      leftOutFiles({
        rule: 'checkov.default-skipped-dirs',
        what: 'files under node_modules/ and .terraform/ at any depth are not checked. The count is of the files under .terraform/ in the scan\'s file listing; files under node_modules/ are NOT counted: the scan\'s file listing never enters dependency directories (node_modules/, vendor/, .venv/, venv/, __pycache__/, .tox/), tracked or not.' + bound,
        countKind: 'partial',
        why: 'installed dependencies and downloaded Terraform modules are not the project\'s own code',
        source: 'checkov\'s own default: directories it does not walk',
      }, files, byDefault),
      skipPaths ? leftOutFiles({
        rule: 'checkov.skip-path',
        what: `files whose path matches the config's skip-path (${skipPaths.map((r) => r.source).join(' ')}) are not checked, neither by the IaC checks nor by the secret scan of all files. Counted in the scan's file listing, which shows only the files git tracks under dist/, build/ and the other build directories, so the count is a lower bound for those; files under vendor/, node_modules/ and the other dependency directories are NOT counted: the listing never enters them.${bound}`,
        countKind: 'partial',
        why: 'tests, fixtures, mocks and build output hold deliberately insecure or generated configuration',
        source: 'scanner-configs/.checkov.yaml skip-path',
      }, files, (f) => !byDefault(f) && bySkipPath(f))
        : configMounted && shippedText === null ? leftOutUncounted({
          rule: 'checkov.skip-path',
          what: `files whose path matches the skip-path of ${SHIPPED_CONFIG} are not checked; not counted: the file could not be read`,
          why: 'tests, fixtures, mocks and build output hold deliberately insecure or generated configuration',
          source: 'scanner-configs/.checkov.yaml skip-path',
        }, 'files') : null,
      listsPassed
        ? leftOutCounted({ ...INLINE_SKIP, what: 'checks switched off by `checkov:skip` comments: reported in this scan\'s dismissed findings, marked with this rule' }, inlineSkipped.length, 'findings', inlineSkipped)
        : leftOutCounted({ ...INLINE_SKIP, what: 'checks switched off by `checkov:skip` comments; the full report exceeded the output bound, so they are counted from checkov\'s summary and not shown as findings' }, skippedChecks, 'findings'),
    ];

    return {
      scanner: 'checkov',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.length > 200_000 ? `${stdout.slice(0, 200_000)}\n... (${stdout.length - 200_000} more characters)` : stdout,
      evidence: {
        // With `--quiet` only the files of failed checks are listed: not a count of the files read.
        ...(listsPassed ? { filesAnalyzed: uniqueFiles.size } : {}),
        rulesEvaluated: totalChecks,
        checksPerformed: [
          'Terraform misconfigurations', 'CloudFormation template issues',
          'Kubernetes manifest hardening', 'Dockerfile best practices',
          'Helm chart security', 'GitHub Actions security',
          'GitLab CI security', 'Secrets in IaC files',
        ],
        scanScope: `IaC security analysis — ${listsPassed ? `${uniqueFiles.size} files` : 'files not listed (the full report exceeded the output bound; counts only)'}, ${totalChecks} checks (${passedChecks} passed, ${failedChecks} failed${skippedChecks ? `, ${skippedChecks} skipped` : ''}), frameworks: ${frameworks.join(', ') || 'auto-detected'}`,
        configuration: configArgs.length ? 'Custom .checkov.yaml' : 'Default rules across all supported frameworks',
        leftOut: leftOutList(...leftOut),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Checkov scan failed');
    return {
      scanner: 'checkov',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
