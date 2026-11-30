import { existsSync, readFileSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { NPX_OFFLINE } from './knip.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('c8', command, options);
const logger = createLogger('scanner-c8');

const SCAN_TARGET = '/scan-target';

interface CoverageSummaryFile {
  lines: { total: number; covered: number; pct: number };
  statements: { total: number; covered: number; pct: number };
  functions: { total: number; covered: number; pct: number };
  branches: { total: number; covered: number; pct: number };
}

interface CoverageSummary {
  total: CoverageSummaryFile;
  [filePath: string]: CoverageSummaryFile;
}

/**
 * True only for a summary entry that carries real line, branch and function
 * figures (a numeric total and pct for each), as c8's json-summary writes them.
 * An entry such as `{}` measured nothing and must not read as 0% coverage.
 * Exported for the adapter test.
 */
export function isMeasuredCoverageEntry(entry: unknown): entry is CoverageSummaryFile {
  if (!entry || typeof entry !== 'object') return false;
  const e = entry as Record<string, unknown>;
  return ['lines', 'branches', 'functions'].every((k) => {
    const m = e[k] as { total?: unknown; pct?: unknown } | undefined;
    return !!m && typeof m === 'object'
      && typeof m.total === 'number' && Number.isFinite(m.total)
      && typeof m.pct === 'number' && Number.isFinite(m.pct);
  });
}

export async function runC8(jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('c8', (reportDir) => runC8In(jobData, claimRepoCodeScratch('c8', reportDir)));
}

/** Directories whose .py files the gate does not count (the old probe's `-not -path` terms). */
const PY_GATE_EXCLUDED: ReadonlySet<string> = new Set(['node_modules', '.venv', 'venv']);

/**
 * Whether the target has Python of its own, from the one file walk at any
 * depth. The old probe was `find -maxdepth 4`: measured 2026-11-15, a lone
 * a/b/c/d/deep.py was not found and the scanner skipped as
 * `no_matching_files`. null when the walk failed: whether there is Python is
 * then unknown. A walk cut at its limit counts as having Python: it proves
 * nothing either way, and the later steps decide.
 */
async function hasPythonSource(): Promise<boolean | null> {
  const listing = await enumerateScanTargetFiles(SCAN_TARGET);
  if (listing.status === 'failed') return null;
  return listing.status === 'truncated'
    || listing.paths.some((p) => p.endsWith('.py') && !hasDirSegmentIn(p.replace(`${SCAN_TARGET}/`, ''), PY_GATE_EXCLUDED));
}

async function runC8In(jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for JS/TS project or Python project
    const hasPackageJson = existsSync(`${SCAN_TARGET}/package.json`);
    // Python counts only when there is no package.json (see the gate below).
    const hasPython = hasPackageJson ? null : await hasPythonSource();
    if (!hasPackageJson && hasPython === null) {
      return {
        scanner: 'c8',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Python source is unknown. c8 was NOT run.',
      };
    }

    if (!hasPackageJson && !hasPython) {
      return {
        scanner: 'c8',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json or Python files found',
        skipReason: 'no_matching_files',
        skipHint: 'No testable project detected — c8 requires a JavaScript/TypeScript or Python project',
      };
    }

    // Coverage reports already in the repo (coverage/coverage-summary.json,
    // .nyc_output/...) are NOT read: a committed file is not evidence about this
    // commit, and a planted one bought the coverage bonus with no tests run
    // Coverage is only what c8 measures during this run.
    let coverageSummary: CoverageSummary | null = null;

    // c8 measures the repository's own test suite: it runs that code.
    if (hasPackageJson) {
      const notOptedIn = repoCodeGate('c8', startTime);
      if (notOptedIn) return notOptedIn;
    }

    // If no coverage data exists, attempt to generate it for JS/TS projects
    if (!coverageSummary && hasPackageJson) {
      try {
        const run = await execAsync(
          `cd ${SCAN_TARGET} && npx --yes c8 --reporter json-summary --reports-dir ${reportDir} npx jest --passWithNoTests || true`,
          { maxBuffer: 50 * 1024 * 1024, timeout: 180000 }
        );

        const tmpCoveragePath = `${reportDir}/coverage-summary.json`;
        if (existsSync(tmpCoveragePath)) {
          const raw = readFileSync(tmpCoveragePath, 'utf-8');
          coverageSummary = JSON.parse(raw) as CoverageSummary;
        }

        // c8 always writes a summary, even when the test command never ran
        // (offline, `npx jest` cannot be fetched): then it holds only `total`
        // with 0 lines. That used to read as covered with 0 findings.
        const measuredNothing = coverageSummary
          && Object.keys(coverageSummary).every((k) => k === 'total')
          && Number(coverageSummary.total?.lines?.total ?? 0) === 0;
        if (measuredNothing) {
          const out = `${run?.stdout ?? ''}\n${run?.stderr ?? ''}`;
          const offline = NPX_OFFLINE.test(out);
          const tail = scrubDiagnostic(out.trim().split('\n').filter(Boolean).slice(-2).join(' | '), 300);
          return {
            scanner: 'c8',
            success: true,
            skipped: true,
            findings: [],
            duration: Date.now() - startTime,
            rawOutput: out.slice(0, 2000),
            skipReason: offline ? 'tool_unavailable_offline' : 'analysis_incomplete',
            skipHint: offline
              ? `c8 ran \`npx jest\`, which is fetched at scan time, and the registry was unreachable, so NO coverage was measured. npx said: ${tail}`
              : `c8 measured 0 lines: the test command produced no coverage, so coverage is unknown, not clean. Output: ${tail}`,
          };
        }
      } catch {
        // Coverage generation failed, will be handled below
      }
    }

    if (!coverageSummary) {
      return {
        scanner: 'c8',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No coverage data available',
        skipReason: 'no_test_config',
        skipHint: 'c8 measures coverage by running the JS/TS test suite under c8 during the scan; coverage reports committed in the repo are not trusted. Python coverage comes from the pytest scanner.',
      };
    }

    // A summary in which no entry carries real figures measured nothing.
    if (!Object.values(coverageSummary).some(isMeasuredCoverageEntry)) {
      return {
        scanner: 'c8',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify(coverageSummary).slice(0, 2000),
        skipReason: 'analysis_incomplete',
        skipHint: 'c8 wrote a coverage summary with no line, branch and function figures, so coverage is unknown, not clean.',
      };
    }

    const threshold = (jobData.options as Record<string, unknown>)?.coverageThreshold as number ?? 70;

    // Check per-file coverage
    for (const [filePath, fileCoverage] of Object.entries(coverageSummary)) {
      if (filePath === 'total') continue;
      if (!isMeasuredCoverageEntry(fileCoverage)) continue;

      const linePct = fileCoverage.lines?.pct ?? 0;
      const branchPct = fileCoverage.branches?.pct ?? 0;
      const funcPct = fileCoverage.functions?.pct ?? 0;
      const avgCoverage = (linePct + branchPct + funcPct) / 3;

      if (avgCoverage < threshold) {
        const cleanPath = filePath.replace(`${SCAN_TARGET}/`, '');

        findings.push({
          ruleId: 'COVERAGE-LOW',
          severity: 'medium',
          title: `Low test coverage: ${cleanPath} (${avgCoverage.toFixed(1)}%)`,
          description: `File has ${linePct.toFixed(1)}% line, ${branchPct.toFixed(1)}% branch, and ${funcPct.toFixed(1)}% function coverage. Threshold: ${threshold}%.`,
          filePath: cleanPath,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: 'CWE-1164',
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: `Add tests to increase coverage above ${threshold}%. Focus on uncovered branches and functions.`,
          metadata: {
            lineCoverage: linePct,
            branchCoverage: branchPct,
            functionCoverage: funcPct,
            averageCoverage: avgCoverage,
            threshold,
            linesTotal: fileCoverage.lines?.total ?? 0,
            linesCovered: fileCoverage.lines?.covered ?? 0,
          },
        });
      }
    }

    // Check overall coverage
    const totalCoverage = coverageSummary.total;
    if (isMeasuredCoverageEntry(totalCoverage)) {
      const overallAvg = (
        (totalCoverage.lines?.pct ?? 0) +
        (totalCoverage.branches?.pct ?? 0) +
        (totalCoverage.functions?.pct ?? 0)
      ) / 3;

      if (overallAvg < threshold) {
        findings.unshift({
          ruleId: 'COVERAGE-LOW',
          severity: 'medium',
          title: `Overall test coverage below threshold: ${overallAvg.toFixed(1)}%`,
          description: `Project-wide coverage is ${overallAvg.toFixed(1)}% (lines: ${totalCoverage.lines?.pct ?? 0}%, branches: ${totalCoverage.branches?.pct ?? 0}%, functions: ${totalCoverage.functions?.pct ?? 0}%). Threshold: ${threshold}%.`,
          filePath: null,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: 'CWE-1164',
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: `Increase overall test coverage to at least ${threshold}%.`,
          metadata: {
            lineCoverage: totalCoverage.lines?.pct ?? 0,
            branchCoverage: totalCoverage.branches?.pct ?? 0,
            functionCoverage: totalCoverage.functions?.pct ?? 0,
            averageCoverage: overallAvg,
            threshold,
          },
        });
      }
    }

    logger.info({ findingsCount: findings.length }, 'c8 coverage scan completed');

    return {
      scanner: 'c8',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify(coverageSummary.total || {}),
      evidence: {
        checksPerformed: [
          'Line coverage analysis',
          'Branch coverage analysis',
          'Function coverage analysis',
          `Threshold enforcement (${threshold}%)`,
        ],
        scanScope: 'Code coverage analysis via c8/istanbul',
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: `Coverage threshold: ${threshold}%`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'c8 coverage scan failed');
    return {
      scanner: 'c8',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
