import { existsSync, readFileSync } from 'fs';
// fast-check: Property-based testing for JS/TS — generates random inputs to find edge cases
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic, scrubDiagnosticTail } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('fast-check', command, options);
const logger = createLogger('scanner-fast-check');

const SCAN_TARGET = '/scan-target';

interface JestResult {
  numFailedTestSuites: number;
  numPassedTestSuites: number;
  numTotalTestSuites: number;
  numFailedTests: number;
  numPassedTests: number;
  numTotalTests: number;
  testResults: JestTestSuite[];
}

interface JestTestSuite {
  name: string;
  status: string;
  message: string;
  assertionResults: JestAssertion[];
}

interface JestAssertion {
  ancestorTitles: string[];
  title: string;
  status: string;
  failureMessages: string[];
  fullName: string;
}

const NODE_MODULES: ReadonlySet<string> = new Set(['node_modules']);
/** The old probe's names: `*.property.test.*`, `*.prop.test.*`, `*.property.spec.*`. */
const PROPERTY_TEST = /\.(property\.test|prop\.test|property\.spec)\./;

export async function runFastCheck(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('fast-check', (reportDir) => runFastCheckIn(_jobData, claimRepoCodeScratch('fast-check', reportDir)));
}

async function runFastCheckIn(_jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for package.json
    if (!existsSync(`${SCAN_TARGET}/package.json`)) {
      return {
        scanner: 'fast-check',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json found',
        skipReason: 'no_matching_files',
        skipHint: 'No JavaScript/TypeScript project detected — fast-check requires a Node.js project',
      };
    }

    // Check for fast-check dependency or property test files
    let hasFastCheck = false;
    try {
      const pkg = JSON.parse(readFileSync(`${SCAN_TARGET}/package.json`, 'utf-8'));
      const allDeps = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
      };
      hasFastCheck = 'fast-check' in allDeps;
    } catch {
      // Package.json parse failed
    }

    if (!hasFastCheck) {
      // Check for property test files, from the one file walk at any depth. The
      // old probe was `find -maxdepth 4`: measured 2026-11-15, a lone
      // src/lib/math/sum/sum.property.test.ts (depth 5) was not found and the
      // scanner skipped as `no_property_tests`. A walk that failed is not
      // evidence that there are none; a walk cut at its limit proves nothing.
      const listing = await enumerateScanTargetFiles(SCAN_TARGET);
      if (listing.status === 'failed') {
        return {
          scanner: 'fast-check',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: 'The file walk of the scan target failed, so whether this project has property tests is unknown. fast-check was NOT run.',
        };
      }
      const hasPropertyTests = listing.status === 'truncated' || listing.paths.some((p) => {
        const rel = p.replace(`${SCAN_TARGET}/`, '');
        return PROPERTY_TEST.test(rel.split('/').pop() as string) && !hasDirSegmentIn(rel, NODE_MODULES);
      });

      if (!hasPropertyTests) {
        return {
          scanner: 'fast-check',
          success: true,
          skipped: true,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: 'No fast-check dependency or property test files found',
          skipReason: 'no_property_tests',
          skipHint: 'Install fast-check and add property-based test files (*.property.test.ts)',
        };
      }
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('fast-check', startTime);
    if (notOptedIn) return notOptedIn;

    // Run Jest with property test path pattern
    const cmd = `cd ${SCAN_TARGET} && npx --yes jest --testPathPattern="property|prop" --json --outputFile=${reportDir}/results.json 2>/dev/null || true`;
    const run = await execAsync(cmd, { maxBuffer: 50 * 1024 * 1024, timeout: 180000 });

    // No report means jest never ran the property tests. That used to fall
    // through to success with 0 findings: a clean result for tests never run.
    if (!existsSync(`${reportDir}/results.json`)) {
      return {
        scanner: 'fast-check',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'Jest wrote no results for the property tests, so they were NOT run. ' +
          `Output: ${scrubDiagnosticTail(`${run?.stdout ?? ''}${run?.stderr ?? ''}`.trim(), 300) || '(none)'}`,
      };
    }

    // Parse results
    if (existsSync(`${reportDir}/results.json`)) {
      const raw = readFileSync(`${reportDir}/results.json`, 'utf-8');
      const results: JestResult = JSON.parse(raw);

      // Jest's --json report always carries numTotalTests; without it nothing
      // in the file says a property test ran.
      if (typeof results?.numTotalTests !== 'number') {
        return {
          scanner: 'fast-check',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: 'The Jest results for the property tests have no test count (numTotalTests), so they cannot show that any test ran.',
          rawOutput: raw.slice(0, 2000),
        };
      }

      // Suites Jest could not load (status failed, no assertions run): their
      // properties were never checked.
      const unloaded = (results.testResults ?? []).filter(
        (suite) => suite?.status === 'failed' && (suite.assertionResults ?? []).length === 0);

      for (const suite of (results.testResults ?? [])) {
        for (const assertion of (suite.assertionResults ?? [])) {
          if (assertion.status === 'failed') {
            const testFile = suite.name.replace(`${SCAN_TARGET}/`, '');
            const failureMsg = assertion.failureMessages.join('\n').slice(0, 2000);

            // Extract counterexample from fast-check failure message if present
            const counterexampleMatch = failureMsg.match(/Counterexample:\s*(.+)/);
            const counterexample = counterexampleMatch?.[1] ?? null;

            findings.push({
              ruleId: 'FASTCHECK-COUNTEREXAMPLE',
              severity: 'high',
              title: `Property test failure: ${assertion.fullName.slice(0, 80)}`,
              description: `Property-based test found a counterexample that violates an invariant.${counterexample ? ` Counterexample: ${counterexample}` : ''}`,
              filePath: testFile,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: failureMsg,
              cweId: 'CWE-20',
              owaspCategory: null,
              fixAvailable: false,
              fixDescription: 'Investigate the counterexample and fix the underlying code to satisfy the property.',
              metadata: {
                testName: assertion.fullName,
                ancestorTitles: assertion.ancestorTitles,
                counterexample,
                suiteStatus: suite.status,
              },
            });
          }
        }
      }

      // Report summary even with no failures (for evidence)
      logger.info(
        {
          findingsCount: findings.length,
          totalTests: results.numTotalTests,
          passed: results.numPassedTests,
          failed: results.numFailedTests,
        },
        'fast-check scan completed'
      );

      if (results.numTotalTests === 0 || unloaded.length > 0) {
        const first = unloaded[0];
        return {
          scanner: 'fast-check',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint: unloaded.length > 0
            ? `Jest could not load ${unloaded.length} property test suite(s), so their properties were NOT checked`
              + `${first?.name ? ` (${String(first.name).replace(`${SCAN_TARGET}/`, '')}: ${scrubDiagnostic(String(first.message ?? '').trim().split('\n')[0], 200)})` : ''}.`
            : 'Jest ran 0 property tests, so no property was checked. The result is unknown, not clean.',
          findings,
          duration: Date.now() - startTime,
          rawOutput: raw.slice(0, 5000),
        };
      }
    }

    return {
      scanner: 'fast-check',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: existsSync(`${reportDir}/results.json`)
        ? readFileSync(`${reportDir}/results.json`, 'utf-8')
        : 'No test output generated',
      evidence: {
        checksPerformed: [
          'Property-based test execution',
          'Counterexample detection',
          'Invariant violation analysis',
        ],
        scanScope: 'Property-based testing via fast-check/Jest',
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: 'Jest with property/prop test path pattern',
      },
    };
  } catch (error) {
    logger.error({ error }, 'fast-check scan failed');
    return {
      scanner: 'fast-check',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
