import { readFile } from 'fs/promises';
import { existsSync, readFileSync, mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { runNpmInstall } from './npm-install.js';
import { toolErrorSummary } from './no-report-reason.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('jest', command, options);
const logger = createLogger('scanner-jest');

const SCAN_TARGET = '/scan-target';

interface JestTestResult {
  ancestorTitles: string[];
  title: string;
  status: 'passed' | 'failed' | 'pending' | 'skipped';
  failureMessages: string[];
  fullName: string;
  duration: number | null;
}

/**
 * One entry of the report's top-level `testResults`. Jest's `--json` output names
 * the per-test list `assertionResults`, the path `name` and the suite error
 * `message`. The old reader used `testResults` / `testFilePath` /
 * `failureMessage` (the in-process API's names), so every real report threw
 * "suite.testResults is not iterable" and the scan always ended `errored`.
 */
interface JestSuiteResult {
  name?: string;
  message?: string;
  assertionResults?: JestTestResult[];
  /** In-process (programmatic) API names, kept as fallbacks. */
  testFilePath?: string;
  testResults?: JestTestResult[];
  numPassingTests: number;
  numFailingTests: number;
  numPendingTests: number;
  status: 'passed' | 'failed';
  failureMessage?: string;
}

interface JestReport {
  success: boolean;
  numTotalTestSuites: number;
  numPassedTestSuites: number;
  numFailedTestSuites: number;
  numTotalTests: number;
  numPassedTests: number;
  numFailedTests: number;
  numPendingTests: number;
  testResults: JestSuiteResult[];
  coverageMap?: Record<string, {
    path: string;
    statementMap: Record<string, unknown>;
    s: Record<string, number>;
  }>;
}

function hasJestConfig(dir: string): boolean {
  const configs = [
    'jest.config.js', 'jest.config.ts', 'jest.config.mjs', 'jest.config.cjs',
  ];
  for (const f of configs) {
    if (existsSync(`${dir}/${f}`)) return true;
  }
  // Check package.json for jest config, devDependencies, or test script
  try {
    const pkg = JSON.parse(readFileSync(`${dir}/package.json`, 'utf-8'));
    if (pkg.jest) return true;
    if (pkg.devDependencies?.jest || pkg.dependencies?.jest) return true;
    if (pkg.scripts?.test?.includes('jest')) return true;
  } catch { /* ignore */ }
  return false;
}

const NODE_MODULES: ReadonlySet<string> = new Set(['node_modules']);
/** The test file names the old probe looked for: *.test.{ts,js,tsx,jsx}, *.spec.{ts,js}. */
const TEST_FILE = /\.(test\.(ts|js|tsx|jsx)|spec\.(ts|js))$/;
const VITEST_CONFIG = /^vitest\.config\./;

/**
 * The project's test files and vitest configs, from the one file walk at any
 * depth, outside node_modules/. The old probes were `find -maxdepth 4` (tests)
 * and `-maxdepth 3` (vitest config): measured 2026-11-15, a lone
 * src/app/components/foo/Bar.test.ts (depth 5) was not found, and the scanner
 * reported the HIGH finding "No Jest tests found". null when the walk failed:
 * a failed walk is not evidence that the project has no tests, so the caller
 * must not turn null into a "no tests" finding.
 */
async function projectTestFiles(): Promise<{ tests: string[]; vitestConfigs: string[]; truncated: boolean } | null> {
  const listing = await enumerateScanTargetFiles(SCAN_TARGET);
  if (listing.status === 'failed') return null;
  const rel = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, '')).filter((p) => !hasDirSegmentIn(p, NODE_MODULES));
  const name = (p: string) => p.split('/').pop() as string;
  return {
    tests: rel.filter((p) => TEST_FILE.test(name(p))),
    vitestConfigs: rel.filter((p) => VITEST_CONFIG.test(name(p))),
    truncated: listing.status === 'truncated',
  };
}

function computeCoverage(report: JestReport): number | null {
  if (!report.coverageMap) return null;
  let totalStatements = 0;
  let coveredStatements = 0;
  for (const file of Object.values(report.coverageMap)) {
    const counts = Object.values(file.s);
    totalStatements += counts.length;
    coveredStatements += counts.filter(c => c > 0).length;
  }
  if (totalStatements === 0) return null;
  return Math.round((coveredStatements / totalStatements) * 100);
}

// Note: exec() is used intentionally here — all commands are constant strings targeting
// the container's /scan-target directory with no user-controlled input interpolation.
// This pattern is consistent with all 29 other external binary scanners in the codebase.

export async function runJest(_jobData: ScanJobData): Promise<ScannerResult> {
  let reportDir: string | null = null;
  try {
    return await runJestInner();
  } finally {
    if (reportDir) rmSync(reportDir, { recursive: true, force: true });
  }

  async function runJestInner(): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    if (!existsSync(`${SCAN_TARGET}/package.json`)) {
      return {
        scanner: 'jest',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No package.json found — Jest requires a JavaScript/TypeScript project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json found — not a JS/TS project',
      };
    }

    const project = await projectTestFiles();
    if (project === null) {
      return {
        scanner: 'jest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The search for Jest test files failed (the file walk of the scan target did not complete), so whether this project has tests is unknown. Jest was NOT run.',
      };
    }

    // Skip if project uses Vitest instead of Jest
    if (project.vitestConfigs.length > 0) {
      return {
        scanner: 'jest',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: `Project uses Vitest (${project.vitestConfigs.slice(0, 3).join(', ')}) — Jest scanner skipped. Tests are run by the Vitest-compatible runner.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Project uses Vitest (vitest.config found). Jest scanner not applicable.',
      };
    }

    // A walk cut at its limit that shows no test file proves nothing: Jest then decides.
    const configured = hasJestConfig(SCAN_TARGET);
    const testFiles = configured || project.tests.length > 0 || project.truncated;
    if (!testFiles) {
      findings.push({
        ruleId: 'JEST-NO-TESTS',
        severity: 'high',
        title: 'No Jest tests found',
        description: 'No Jest configuration or test files (*.test.ts, *.test.js, *.spec.ts, *.spec.js) were found. ' +
          'Projects without tests have no automated verification of correctness. ' +
          'AI-generated code without tests has a high risk of undetected logic bugs.',
        filePath: 'package.json',
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Add Jest tests. Install jest with `npm install --save-dev jest` and create test files.',
        metadata: { reason: 'no-tests' },
      });

      return {
        scanner: 'jest',
        success: true,
        findings,
        duration: Date.now() - startTime,
        rawOutput: 'No Jest tests found',
        evidence: {
          checksPerformed: ['Jest config/test file detection'],
          scanScope: 'JS/TS project — no test files detected',
        },
      };
    }

    // npm install runs the repository's lifecycle scripts, and jest its tests.
    const notOptedIn = repoCodeGate('jest', startTime);
    if (notOptedIn) return notOptedIn;

    // Install dependencies
    // (npm-install.ts: node-gyp gets the image's own Node headers, and a failure quotes npm.)
    const installFailed = await runNpmInstall('jest', execAsync, SCAN_TARGET, 'npm install --include=dev', 'its tests were NOT run', startTime);
    if (installFailed) return installFailed;

    // Run jest with JSON reporter and optional coverage
    // A fresh report path per scan, removed afterwards. It used to be the fixed
    // /tmp/jest-results.json, never deleted, so a later scan whose jest wrote no
    // report silently reused the previous scan's results.
    reportDir = claimRepoCodeScratch('jest', mkdtempSync(join(tmpdir(), 'jest-report-')));
    const REPORT_PATH = join(reportDir, 'results.json');
    //
    // `--coverageThreshold='{}'`: the project's own coverage thresholds are not this scanner's
    // check (it reports the tests and the measured coverage, and never read the threshold's
    // outcome), and Jest checks them BEFORE it writes the JSON report. Measured 2026-11-16 on
    // bulletproof-agentic-data-plane (jest 29.7, `coverageThreshold` set, `overrides.glob ^11`):
    // 78 tests passed, the threshold check threw "TypeError: Cannot read properties of undefined
    // (reading 'sync')" in @jest/reporters CoverageReporter.js, and no report was written. With
    // an empty threshold the same run writes the report (78 passed, coverage for 39 files).
    //
    // Jest's stderr is kept (it was `2>/dev/null`): when no report appears, it is the only place
    // that says why.
    const cmd = `cd ${SCAN_TARGET} && npx --yes jest --json --outputFile=${REPORT_PATH} ` +
      `--forceExit --passWithNoTests --coverage --coverageReporters=json-summary ` +
      `--coverageThreshold='{}' --no-cache --ci || true`;

    const run = await execAsync(cmd, { maxBuffer: 100 * 1024 * 1024, timeout: 300000 });

    if (!existsSync(REPORT_PATH)) {
      logger.warn('Jest wrote no JSON report');
      const said = toolErrorSummary(typeof run?.stderr === 'string' ? run.stderr : '');
      return {
        scanner: 'jest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'Jest wrote no JSON report, so whether the project\'s tests pass is unknown. '
          + (said ? `Jest reported: ${said}` : 'Jest printed no error.'),
      };
    }

    const reportRaw = await readFile(REPORT_PATH, 'utf-8');
    const report: JestReport = JSON.parse(reportRaw);

    // Jest's --json report always carries numTotalTests. Without it this is not
    // a Jest report, and nothing in it says a test ran.
    if (typeof report?.numTotalTests !== 'number') {
      return {
        scanner: 'jest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The Jest report has no test count (numTotalTests), so it cannot show that any test ran.',
        rawOutput: reportRaw.slice(0, 2000),
      };
    }

    // Failures the report does not identify (no suite path / no test name).
    let unidentifiedFailures = 0;

    // Process test failures as findings
    for (const suite of (report.testResults || [])) {
      const cleanPath = (suite.name || suite.testFilePath || '').replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
      const tests = suite.assertionResults ?? suite.testResults ?? [];
      const suiteMessage = suite.message || suite.failureMessage || '';

      // Suite-level failure (e.g. syntax error, import failure). A suite with no
      // path names nothing in the project, so it is not a finding.
      if (suite.status === 'failed' && suiteMessage && tests.length === 0) {
        if (!cleanPath) { unidentifiedFailures++; continue; }
        findings.push({
          ruleId: 'JEST-ERROR',
          severity: 'high',
          title: `Test suite failed to run: ${cleanPath}`,
          description: `The test suite could not execute. This usually indicates a syntax error, ` +
            `missing import, or configuration problem.\n\n${suiteMessage.slice(0, 500)}`,
          filePath: cleanPath,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: suiteMessage.slice(0, 200),
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: 'Fix the syntax or import error preventing the test suite from loading.',
          metadata: { suiteStatus: suite.status },
        });
        continue;
      }

      // Individual test failures
      for (const test of tests) {
        // A failed entry needs a test name to be a finding ("Test failed: undefined" names nothing).
        const testName = typeof test?.fullName === 'string' ? test.fullName.trim() : '';
        if (test?.status === 'failed' && !testName) unidentifiedFailures++;
        if (test?.status === 'failed' && testName) {
          const failureMsg = (test.failureMessages ?? []).join('\n').slice(0, 500);
          const lineMatch = failureMsg.match(/:(\d+):\d+\)/);
          const lineNumber = lineMatch ? parseInt(lineMatch[1]) : null;

          findings.push({
            ruleId: 'JEST-FAIL',
            severity: 'medium',
            title: `Test failed: ${test.fullName}`,
            description: `Test "${test.fullName}" in ${cleanPath} failed.\n\n${failureMsg}`,
            filePath: cleanPath,
            lineNumber,
            columnNumber: null,
            codeSnippet: failureMsg.slice(0, 200),
            cweId: null,
            owaspCategory: null,
            fixAvailable: true,
            fixDescription: `Fix the failing test or the code it validates. Test: ${test.title}`,
            metadata: {
              testName: test.fullName,
              ancestors: test.ancestorTitles,
              duration: test.duration,
            },
          });
        }
      }
    }

    const coverage = computeCoverage(report);

    // `--passWithNoTests` makes a run with no tests exit 0. Zero tests and no
    // finding is not a pass: nothing was verified. Neither is a run whose only
    // failures carry no suite path or test name.
    if ((report.numTotalTests === 0 || unidentifiedFailures > 0) && findings.length === 0) {
      return {
        scanner: 'jest',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: unidentifiedFailures > 0
          ? `Jest reported ${unidentifiedFailures} failure(s) with no suite path or test name, so they cannot be reported as findings. The result is unknown, not clean.`
          : `Jest ran 0 tests (${report.numTotalTestSuites ?? 0} suite(s)), so nothing was verified. The result is unknown, not clean.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify({ totalTests: 0, suites: report.numTotalTestSuites ?? 0 }),
      };
    }

    logger.info({
      totalTests: report.numTotalTests,
      passed: report.numPassedTests,
      failed: report.numFailedTests,
      pending: report.numPendingTests,
      coverage,
      findingsCount: findings.length,
    }, 'Jest test run completed');

    return {
      scanner: 'jest',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify({
        totalTests: report.numTotalTests,
        passed: report.numPassedTests,
        failed: report.numFailedTests,
        pending: report.numPendingTests,
        suites: report.numTotalTestSuites,
        coverage,
      }),
      evidence: {
        checksPerformed: [
          'Jest test execution',
          'Test failure detection',
          ...(coverage !== null ? ['Statement coverage analysis'] : []),
        ],
        scanScope: `${report.numTotalTests} tests across ${report.numTotalTestSuites} suites`,
        filesAnalyzed: report.numTotalTestSuites,
        rulesEvaluated: report.numTotalTests,
        configuration: `coverage: ${coverage ?? 'N/A'}%, passed: ${report.numPassedTests}/${report.numTotalTests}`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Jest scan failed');
    return {
      scanner: 'jest',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
  }
}
