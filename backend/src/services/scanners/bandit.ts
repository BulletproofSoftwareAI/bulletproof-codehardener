import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import { cweToOwasp } from './cwe-owasp-map.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { reported, noReport, toolDidNotRun } from './tool-did-not-run.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutCounted, leftOutList, leftOutUncounted, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-bandit');

const SCAN_TARGET = '/scan-target';
/**
 * The directories the adapter tells bandit to leave out (`--exclude`), at the top of the target only.
 * Measured 2026-11-15, bandit 1.9.4 in the scanner image, the same issue in m.py of 16 directories:
 * not reported from node_modules/, .venv/, venv/, __pycache__/; reported from sub/node_modules/,
 * sub/venv/, a/b/c/d/e/ and .tox/, .eggs/, .hg/ (which bandit's own default --exclude list names:
 * the adapter's list replaces it).
 */
export const BANDIT_EXCLUDED_TOP_DIRS: readonly string[] = ['node_modules', '.venv', 'venv', '__pycache__'];
/** The files `bandit -r` analyses: `*.py` and `*.pyw`. */
const isPython = (p: string) => p.endsWith('.py') || p.endsWith('.pyw');
const underExcludedTop = (rel: string) => BANDIT_EXCLUDED_TOP_DIRS.some((d) => rel.startsWith(`${d}/`));

interface BanditIssue {
  filename: string;
  line_number: number;
  col_offset: number;
  test_id: string;
}
const issueKey = (i: BanditIssue) => `${i.filename}:${i.line_number}:${i.col_offset}:${i.test_id}`;

/**
 * A Python test file, for B101 (assert_used) only: a path with a directory named exactly `tests` or
 * `test` (at any depth), or a file named `test_*.py`, `*_test.py` or `conftest.py`. `rel` is
 * target-relative with forward slashes. Nothing else is one: `testing/`, `test_utils/`, `mytests/`,
 * `contest.py` and `tests.py` are not.
 */
export function isPythonTestFile(rel: string): boolean {
  const parts = rel.split('/');
  const base = parts[parts.length - 1];
  return parts.slice(0, -1).some((d) => d === 'tests' || d === 'test')
    || /^test_.+\.py$/.test(base) || /^.+_test\.py$/.test(base) || base === 'conftest.py';
}

/** B101 in test files (operator ruling 2026-11-29, "Tune all four"): reported, set aside. */
const B101_IN_TESTS = {
  rule: 'bandit.b101-test-files',
  why: '`assert` is how pytest tests check results; B101 warns that asserts are removed under `python -O`, which is a risk in shipped code, not in tests',
  source: 'the adapter (bandit.ts, isPythonTestFile): B101 results in tests/ or test/ directories, test_*.py, *_test.py and conftest.py',
};

const NOSEC = {
  rule: 'bandit.nosec',
  why: 'the repository\'s author marked the line `# nosec` (or `# nosec <test id>`) as accepted',
  source: 'bandit\'s own default: `# nosec` comments are honoured (counted by a second run with --ignore-nosec)',
};

interface BanditResult {
  results: Array<{
    code: string;
    col_offset: number;
    end_col_offset: number;
    filename: string;
    issue_confidence: string;
    issue_cwe: { id: number; link: string };
    issue_severity: string;
    issue_text: string;
    line_number: number;
    line_range: number[];
    more_info: string;
    test_id: string;
    test_name: string;
  }>;
  metrics: {
    _totals: {
      'SEVERITY.HIGH': number;
      'SEVERITY.MEDIUM': number;
      'SEVERITY.LOW': number;
    };
  };
}

function mapSeverity(banditSeverity: string): Severity {
  const map: Record<string, Severity> = {
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
  };
  return map[banditSeverity.toUpperCase()] || 'info';
}

export async function runBandit(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there Python source bandit would analyse? From the one file walk, at any depth (the old
    // `find -maxdepth 4` missed a project whose only .py files were deeper: a/b/c/d/e/m.py), leaving
    // out what bandit is told to leave out.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'bandit',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Python source is unknown. bandit was NOT run.',
      };
    }
    const rel = (p: string) => p.replace(`${SCAN_TARGET}/`, '');
    const pyAll = listing.paths.map(rel).filter(isPython);
    const pyFiles = pyAll.filter((p) => !underExcludedTop(p));
    // A truncated walk that shows no Python file proves nothing: bandit then decides.
    if (pyFiles.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'bandit',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: pyAll.length > 0
          ? `The only Python files (${pyAll.length}) are under ${BANDIT_EXCLUDED_TOP_DIRS.map((d) => `${d}/`).join(', ')}, which bandit is told to leave out — there is no Python source of this project to scan`
          : 'No .py files found — Bandit requires a Python project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Python files found in project',
      };
    }

    // Run Bandit on Python files with confidence/severity filtering and excludes
    const configArgs = existsSync('/configs/bandit.yaml') ? ['--configfile', '/configs/bandit.yaml'] : [];
    const banditArgs = ['-r', SCAN_TARGET, '-f', 'json', '--quiet', '-l', '-i', ...configArgs, '--exclude', BANDIT_EXCLUDED_TOP_DIRS.map((d) => `${SCAN_TARGET}/${d}`).join(',')];
    // bandit always prints its JSON report, `errors`/`metrics`/`results`, also when the code is clean
    // (measured 2026-11-15, bandit 1.9.4 in the scanner image: a clean file -> exit 0, 732 bytes). No
    // report means bandit did not run; it was reported as a clean scan.
    const run = await reported(execArgv('bandit', 'bandit', banditArgs,
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS },
    ));
    if (noReport(run)) {
      return toolDidNotRun('bandit', startTime, run, {
        tool: 'bandit', notChecked: `the ${pyFiles.length} Python file(s) found were`, printsWhenClean: 'a JSON report with an empty `results` list',
      });
    }
    const { stdout } = run;

    const toFinding = (issue: BanditResult['results'][number]): NormalizedFinding => {
      const cweId = issue.issue_cwe ? `CWE-${issue.issue_cwe.id}` : null;
      return {
        ruleId: issue.test_id,
        severity: mapSeverity(issue.issue_severity),
        title: `${issue.test_name}: ${issue.issue_text.slice(0, 80)}`,
        description: issue.issue_text,
        filePath: issue.filename.replace('/scan-target/', ''),
        lineNumber: issue.line_number,
        columnNumber: issue.col_offset,
        codeSnippet: issue.code,
        cweId,
        owaspCategory: cweToOwasp(cweId) || 'A03:2021-Injection',
        fixAvailable: true,
        fixDescription: `Review the code pattern flagged by ${issue.test_name}. See: ${issue.more_info}`,
        metadata: {
          confidence: issue.issue_confidence,
          testName: issue.test_name,
          lineRange: issue.line_range,
          moreInfo: issue.more_info,
        },
      };
    };

    let firstResults: BanditResult['results'] = [];
    const b101InTests: string[] = [];
    if (stdout.trim()) {
      const result: BanditResult = JSON.parse(stdout);
      firstResults = Array.isArray(result.results) ? result.results : [];
      for (const issue of firstResults) {
        const file = rel(issue.filename);
        if (issue.test_id === 'B101' && isPythonTestFile(file)) {
          b101InTests.push(file);
          findings.push(withDefaultExclusion(toFinding(issue), B101_IN_TESTS));
        } else {
          findings.push(toFinding(issue));
        }
      }
    }
    const b101Entry = leftOutCounted({
      ...B101_IN_TESTS,
      what: 'B101 (assert_used) results in test files (a tests/ or test/ directory, test_*.py, *_test.py, conftest.py): reported in this scan\'s dismissed findings, marked with this rule. B101 elsewhere is open',
    }, b101InTests.length, 'findings', b101InTests);

    // `# nosec`: a second run with --ignore-nosec reports what the comments set aside. Measured
    // 2026-11-15, bandit 1.9.4: a file with `# nosec` and `# nosec B602` on two shell=True calls ->
    // 35 results, metrics nosec 2, skipped_tests 1; with --ignore-nosec 38, nosec 0.
    let nosecEntry;
    try {
      const { stdout: all } = await execArgvTolerant('bandit', 'bandit', [...banditArgs, '--ignore-nosec'],
        { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS },
      );
      const parsed = JSON.parse(all) as Partial<BanditResult>;
      if (!Array.isArray(parsed.results)) throw new Error('no results in the report');
      const seen = new Set(firstResults.map(issueKey));
      const setAside = parsed.results.filter((i) => !seen.has(issueKey(i)));
      for (const issue of setAside) findings.push(withDefaultExclusion(toFinding(issue), NOSEC));
      nosecEntry = leftOutCounted({
        ...NOSEC,
        what: 'issues on lines with a `# nosec` comment: reported in this scan\'s dismissed findings, marked with this rule',
      }, setAside.length, 'findings', setAside.map((i) => i.filename.replace(`${SCAN_TARGET}/`, '')));
    } catch (e) {
      nosecEntry = leftOutUncounted({
        ...NOSEC,
        what: `issues on lines with a \`# nosec\` comment; not counted in this scan: the run with --ignore-nosec failed (${(e instanceof Error ? e.message : String(e)).slice(0, 200)})`,
      }, 'findings');
    }
    // The files in them are not counted: the scan's file listing never enters dependency directories,
    // so a count taken from it was always 0 (measured 2026-11-15: a git checkout with node_modules/ and
    // vendor/ files committed lists none of them). The directories present are counted instead.
    const presentTop = BANDIT_EXCLUDED_TOP_DIRS.filter((d) => existsSync(`${SCAN_TARGET}/${d}`));
    const excludedEntry = leftOutCounted({
      rule: 'bandit.exclude-dirs',
      what: `Python files under ${BANDIT_EXCLUDED_TOP_DIRS.map((d) => `${d}/`).join(', ')} at the top of the target are not analysed (the same names deeper are). The count is of those directories present in the target; the files in them are NOT counted: the scan's file listing never enters dependency directories (node_modules/, vendor/, .venv/, venv/, __pycache__/, .tox/), tracked or not`,
      countKind: 'exact',
      why: 'installed dependencies, virtual environments and bytecode caches are not the project\'s own source',
      source: `the adapter's argument --exclude ${BANDIT_EXCLUDED_TOP_DIRS.map((d) => `${SCAN_TARGET}/${d}`).join(',')}`,
    }, presentTop.length, 'directories', presentTop.map((d) => `${d}/`));

    // Extract audit evidence from bandit metrics
    const banditMetrics = stdout.trim() ? JSON.parse(stdout) : {};
    const metricKeys = Object.keys(banditMetrics.metrics || {}).filter(k => k !== '_totals');

    logger.info({ findingsCount: findings.length }, 'Bandit scan completed');

    // bandit lists the files it could not parse in `errors`; those were not analysed.
    const banditErrors: Array<{ filename?: string; reason?: string }> =
      Array.isArray(banditMetrics.errors) ? banditMetrics.errors : [];
    const incomplete = analysisIncomplete('bandit', banditErrors.length, 'file(s) it could not parse',
      banditErrors[0] ? `${String(banditErrors[0].filename ?? '').replace('/scan-target/', '')}: ${banditErrors[0].reason ?? ''}` : null);

    return {
      scanner: 'bandit',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        filesAnalyzed: metricKeys.length || undefined,
        rulesEvaluated: 40,
        checksPerformed: [
          'SQL injection detection', 'Shell injection detection', 'Insecure hash functions',
          'Hardcoded passwords', 'Unsafe deserialization', 'Insecure TLS/SSL',
          'Weak crypto key sizes', 'Temp file security',
        ],
        scanScope: `Python SAST analysis of ${metricKeys.length} file(s) with all severity and confidence levels`,
        configuration: existsSync('/configs/bandit.yaml') ? 'Custom bandit.yaml' : 'Default rules (-l -i, all severities)',
        leftOut: leftOutList(excludedEntry, nosecEntry, b101Entry),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Bandit scan failed');
    return {
      scanner: 'bandit',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
