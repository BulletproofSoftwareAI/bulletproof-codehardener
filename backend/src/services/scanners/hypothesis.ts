import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, LeftOutByDefault } from '../../types/index.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { readdirSync, readFileSync } from 'fs';
import { readFile } from 'fs/promises';
import path from 'path';
import { execShell, testFile, type ShellExecOptions } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { repoCodeGate } from './repo-code.js';
import { extendedImageGate } from './extended-image.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import {
  installedNote, type PythonInstallItem, planTestInstall, pythonEnvCommand, pythonInstallFailedResult, readPythonEnvOutcome, requirementsCapLeftOut, requirementsFilesListing, subdirRequirementsCapLeftOut, subdirRequirementsListing,
} from './python-env.js';
import { leftOutList } from './left-out.js';
import { PYTEST_EXIT_MEANING, pytestLeftOut, rootPytestConfigText } from './pytest.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): the command text is constant; the only repository-derived parts are the
// requirements file names, each passed as one single-quoted positional parameter (python-env.ts).

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('hypothesis', command, options);
const logger = createLogger('scanner-hypothesis');

const SCAN_TARGET = '/scan-target';
/** The one repo-runner step: install the project's dependencies (pip, from the indexes) and run its suite (as pytest.ts). */
export const HYPOTHESIS_STEP_TIMEOUT_MS = 600_000;
/** pytest's exit status, written by the step into its report directory (the shell's `$?` after pytest). */
const PYTEST_EXIT_FILE = 'pytest.exit';

/** A pytest short-summary failure: `FAILED tests/test_x.py::test_name - AssertionError`. */
const FAILED_LINE = /^FAILED (\S+?\.py)::(\S+)(?: - (.*))?$/gm;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * pytest's final summary (`1 failed, 2 passed in 0.12s`, `no tests ran in
 * 0.00s`, `1 error in 0.09s`), as counts. null when there is none: pytest did
 * not finish a session. Exported for the adapter test.
 */
export function pytestSummary(output: string): { passed: number; failed: number; errors: number; ran: number } | null {
  const lines = output.split('\n').map((l) => l.replace(/^=+\s*|\s*=+$/g, '').trim());
  const summary = [...lines].reverse().find((l) => /^(no tests ran|\d+ \w+(, \d+ \w+)*) in [\d.]+s\b/.test(l));
  if (!summary) return null;
  const count = (word: RegExp) => Number(summary.match(new RegExp(`(\\d+) ${word.source}`))?.[1] ?? 0);
  const passed = count(/passed/);
  const failed = count(/failed/);
  const errors = count(/errors?/);
  return { passed, failed, errors, ran: passed + failed + count(/xfailed/) + count(/xpassed/) };
}

/**
 * Hypothesis prints the failing input under the test's name: `Falsifying
 * example: test_x(` (older releases) or `Failing test case: test_x(`
 * (Hypothesis 6.170, measured in the scanner image). A pytest failure without
 * that block is an ordinary failing test, not a property violation. Returns the
 * counterexample text, or null. Exported for the adapter test.
 */
export function hypothesisCounterexample(output: string, testName: string): string | null {
  const fn = testName.split('::').pop()!.replace(/\[.*$/, '');
  const m = output.match(new RegExp(`(?:Falsifying example|Failing test case): ${escapeRe(fn)}\\(([^]*?)\\n(?:E\\s+)?\\)`));
  if (!m) return null;
  return `${fn}(${m[1].replace(/\n(?:E\s+)?/g, ' ').trim()})`;
}

/** Directories whose .py files the gate does not count (the old probe's `-not -path` terms). */
const PY_GATE_EXCLUDED: ReadonlySet<string> = new Set(['node_modules', '.venv', 'venv']);

interface PythonListing {
  hasPython: boolean;
  /** The scan target's files, target-relative (for what pytest's defaults leave out). */
  rels: string[];
  truncated: boolean;
}

/**
 * The scan's one file walk at any depth, and whether the target has Python of its own. The old
 * probe was `find -maxdepth 4`: measured 2026-11-15, a lone a/b/c/d/deep.py was not found and the
 * scanner skipped as `no_matching_files`. null when the walk failed: whether there is Python is
 * then unknown. A walk cut at its limit counts as having Python: it proves nothing either way, and
 * the later steps decide.
 */
async function pythonListing(): Promise<PythonListing | null> {
  const listing = await enumerateScanTargetFiles(SCAN_TARGET);
  if (listing.status === 'failed') return null;
  const truncated = listing.status === 'truncated';
  return {
    truncated,
    rels: listing.paths.filter((p) => p.startsWith(`${SCAN_TARGET}/`)).map((p) => p.slice(SCAN_TARGET.length + 1)),
    hasPython: truncated
      || listing.paths.some((p) => p.endsWith('.py') && !hasDirSegmentIn(p.replace(`${SCAN_TARGET}/`, ''), PY_GATE_EXCLUDED)),
  };
}

/**
 * The files (target-relative) the dependency check reads for the word "hypothesis", as data: the
 * root `requirements*.txt`, setup.py and pyproject.toml (the old `cat requirements*.txt setup.py
 * pyproject.toml | grep -i hypothesis`), and also every requirements file the install reads or its
 * cap leaves out (python-env.ts: `dev-requirements.txt`, `requirements/test.txt`) and setup.cfg (a
 * project installed from it gets its `test`/`dev` extras). A project that declared hypothesis only
 * in one of those was skipped as `no_property_tests` ("Add hypothesis to your Python
 * dependencies") although it had, and the install would have installed it. Exported for the test.
 */
export function dependencyFilesChecked(): string[] {
  let rootReqs: string[] = [];
  try { rootReqs = readdirSync(SCAN_TARGET).filter((n) => /^requirements.*\.txt$/.test(n)); } catch { /* no target */ }
  const { files, omitted } = requirementsFilesListing(SCAN_TARGET);
  const below = subdirRequirementsListing(SCAN_TARGET);
  return [...[...new Set([...rootReqs, ...files, ...omitted, ...below.files, ...below.omitted])].sort(), 'setup.py', 'setup.cfg', 'pyproject.toml'];
}

/** pytest's exit status as the step recorded it; null when the step did not get that far (or wrote something else). */
async function pytestExitCode(reportDir: string): Promise<number | null> {
  try {
    const text = (await readFile(path.join(reportDir, PYTEST_EXIT_FILE), 'utf-8')).trim();
    return /^\d+$/.test(text) ? Number(text) : null;
  } catch {
    return null;
  }
}

/**
 * The step's own text after the environment (python-env.ts): nothing runs after a failed install,
 * pytest's stderr goes with its stdout, and its exit status is recorded for the adapter.
 *
 * Measured 2026-11-15 in chiso-scanner-extended:0.2.2 (pytest 9.1.1, Hypothesis 6.170.15) with the
 * old `python3 -m pytest -x --tb=short -q 2>/dev/null || true`: pytest writes to stderr exactly what
 * explains a run with no summary (a conftest.py that fails to import: `ImportError while loading
 * conftest '/scan-target/conftest.py'.` and the ModuleNotFoundError, exit 4; a usage error in
 * pytest.ini: `ERROR: usage: ... unrecognized arguments`, exit 4; a sessionfinish hook that raises:
 * its traceback, exit 1), and the old command dropped it, so the error said "Last output: (none)".
 * And `|| true` dropped the exit status: a pytest_runtest_logreport hook that raised after two of
 * three tests printed `2 passed in 0.08s` and exited 3 (INTERNALERROR, the third test never ran),
 * which the summary alone reports as a clean run.
 */
const STEP_BODY = 'if [ -e "$ch_out/pyenv.failed" ]; then exit 0; fi\n'
  + 'python3 -m pytest -x --tb=short -q 2>&1\n'
  + `printf '%s\\n' "$?" > "$ch_out/${PYTEST_EXIT_FILE}"\n`
  + 'exit 0';

/** The whole repo-runner step for `install` (python-env.ts, then {@link STEP_BODY}), run with cwd /scan-target. Exported so the exact text can be run in the scanner image. */
export function hypothesisStepCommand(reportDir: string, install: readonly PythonInstallItem[]): string {
  return pythonEnvCommand({ systemSite: true }, reportDir, install, STEP_BODY);
}

/** For a run that did not end as pytest means it to (exit 2, 3, 4): the code, what it means, and pytest's last INTERNALERROR line. */
function abnormalExitNote(exitCode: number | null, output: string): string {
  if (exitCode !== 2 && exitCode !== 3 && exitCode !== 4) return '';
  const internal = output.split('\n').filter((l) => l.startsWith('INTERNALERROR>')).slice(-1)[0];
  return ` pytest exited with code ${exitCode} (${PYTEST_EXIT_MEANING[exitCode]}).`
    + (internal ? ` pytest reported: ${internal.slice(0, 300)}` : '');
}

export async function runHypothesis(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards (as pytest.ts): pip's log, the failed-install
  // record and pytest's exit status. The repo-runner sends and accepts only the paths an adapter claimed.
  return withScanTempDir('hypothesis', (reportDir) => runHypothesisIn(claimRepoCodeScratch('hypothesis', reportDir), _jobData.pythonTestExtras));
}

async function runHypothesisIn(reportDir: string, extras?: readonly string[]): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for Python files
    const listing = await pythonListing();
    if (listing === null) {
      return {
        scanner: 'hypothesis',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Python source is unknown. Hypothesis was NOT run.',
      };
    }

    if (!listing.hasPython) {
      return {
        scanner: 'hypothesis',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Python files found',
        skipReason: 'no_matching_files',
        skipHint: 'No .py files found — Hypothesis requires a Python project',
      };
    }

    // Check for hypothesis in the project's declared dependencies, in-process (read as data).
    const reqCheck = dependencyFilesChecked()
      .map((n) => `${SCAN_TARGET}/${n}`)
      .filter((p) => testFile(p))
      .flatMap((p) => { try { return readFileSync(p, 'utf-8').split('\n'); } catch { return []; } })
      .filter((l) => /hypothesis/i.test(l))
      .join('\n');

    if (!reqCheck.trim()) {
      return {
        scanner: 'hypothesis',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No hypothesis dependency found in requirements',
        skipReason: 'no_property_tests',
        skipHint: 'Add hypothesis to your Python dependencies to enable property-based testing',
      };
    }

    // The project's declared dependencies (requirements files, the project itself with its test
    // extras: python-env.ts) are installed with pip, as pytest.ts does. Measured 2026-11-15 in
    // chiso-scanner-extended:0.2.2: run without them, a property test that imports a declared
    // dependency (toolz) at module level was a collection error (`1 error`, 0 tests ran), and one
    // that imports it in its body became a HIGH "Property test failure" with the counterexample
    // `xs=[]` for a ModuleNotFoundError. pip ships only in the scanner-extended image, so a target
    // that declares something to install is a loud skip without it. One that declares nothing
    // never needed pip and still runs (the image's Hypothesis, which schemathesis brings in).
    const install = planTestInstall(SCAN_TARGET, { extras });
    if (install.length > 0) {
      const notInImage = extendedImageGate('hypothesis', startTime);
      if (notInImage) return notInImage;
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('hypothesis', startTime);
    if (notOptedIn) return notOptedIn;

    // ONE step in the repo-runner: the environment, the install and the suite (as separate steps the
    // install would land in another step's HOME: python-env.ts). pytest and Hypothesis come from the
    // image, visible through --system-site-packages; a project that pins another Hypothesis gets it
    // (measured: `hypothesis==6.140.0` in requirements.txt was installed and the tests ran on it).
    const cmd = hypothesisStepCommand(reportDir, install);
    const { stdout, stderr } = await execAsync(cmd, {
      cwd: SCAN_TARGET,
      maxBuffer: 50 * 1024 * 1024,
      timeout: HYPOTHESIS_STEP_TIMEOUT_MS,
    });

    const env = await readPythonEnvOutcome(reportDir);
    if (env.failed.length > 0) {
      logger.warn({ failed: env.failed }, 'hypothesis: the project\'s dependencies could not be installed');
      return pythonInstallFailedResult('hypothesis', 'its property tests were NOT run', env, startTime);
    }

    const output = stdout + '\n' + stderr;
    const exitCode = await pytestExitCode(reportDir);
    const exitNote = abnormalExitNote(exitCode, output);

    // pytest prints a summary line when a session finishes; without one it did
    // not run (pytest missing, or it crashed before collecting).
    const summary = pytestSummary(output);
    if (!summary) {
      return {
        scanner: 'hypothesis',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'pytest printed no result summary, so no property test was shown to run.'
          + `${exitNote || (exitCode !== null ? ` pytest exited with code ${exitCode}.` : '')} `
          + `Last output: ${scrubDiagnostic(output.trim().split('\n').slice(-3).join(' | '), 300) || '(none)'}`,
        rawOutput: output.slice(0, 5000),
      };
    }

    // Only a failure Hypothesis reported a counterexample for is a property
    // violation. Every `FAILED ` block used to become one, even an ordinary
    // failing test or an empty `FAILED ` line.
    const otherFailures: string[] = [];
    for (const m of output.matchAll(FAILED_LINE)) {
      const filePath = m[1].replace(`${SCAN_TARGET}/`, '');
      const testName = m[2];
      const counterexample = hypothesisCounterexample(output, testName);
      if (!counterexample) {
        otherFailures.push(`${filePath}::${testName}`);
        continue;
      }
      const snippet = `${m[0]}\n${counterexample}`.slice(0, 2000);

      findings.push({
        ruleId: 'HYPOTHESIS-COUNTEREXAMPLE',
        severity: 'high',
        title: `Property test failure: ${testName.slice(0, 80)}`,
        description: `Hypothesis found a falsifying example that violates a property invariant. Counterexample: ${counterexample}`,
        filePath,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: snippet,
        cweId: 'CWE-20',
        owaspCategory: null,
        fixAvailable: false,
        fixDescription: 'Investigate the falsifying example and fix the code to satisfy the property under test.',
        metadata: {
          testName,
          counterexample,
          isHypothesisSpecific: true,
          failureMessage: m[3] ?? null,
        },
      });
    }

    logger.info(
      { findingsCount: findings.length, ...summary, otherFailures: otherFailures.length, exitCode },
      'Hypothesis scan completed'
    );

    // 0 tests ran (`no tests ran`) is not a clean property-test run.
    if (summary.ran === 0) {
      return {
        scanner: 'hypothesis',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `pytest ran 0 tests${summary.errors ? ` (${summary.errors} error(s) during collection)` : ''}, so no property test ran.${exitNote}`,
        findings,
        duration: Date.now() - startTime,
        rawOutput: output.slice(0, 5000),
      };
    }
    // pytest runs with -x: an ordinary failure, or a collection error, stops
    // the session and the tests after it never run. An exit of 2, 3 or 4 after
    // a summary means the session did not finish as pytest meant it to.
    const incomplete: Partial<ScannerResult> = summary.errors > 0
      ? analysisIncomplete('pytest', summary.errors, 'error(s) collecting or running tests', null)
      : analysisIncomplete('pytest', Math.max(otherFailures.length, summary.failed - findings.length),
        'failing test(s) that are not property-test failures (pytest -x stops there, so later tests did not run)',
        otherFailures[0] ?? null);
    const abnormal: Partial<ScannerResult> = !incomplete.skipped && exitNote
      ? {
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `pytest ran ${summary.ran} test(s) but did not finish the session, so the tests after that point did not run; the findings shown are incomplete.${exitNote}`,
      }
      : {};

    const leftOut: LeftOutByDefault[] = [
      ...pytestLeftOut(listing.rels, listing.truncated, rootPytestConfigText(SCAN_TARGET), 'hypothesis'),
      ...(leftOutList(
        requirementsCapLeftOut('hypothesis', SCAN_TARGET, [''], 'the property tests ran without what those files declare'),
        subdirRequirementsCapLeftOut('hypothesis', SCAN_TARGET, 'the property tests ran without what those files declare'),
      ) ?? []),
    ];

    return {
      scanner: 'hypothesis',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: output,
      ...incomplete,
      ...abnormal,
      evidence: {
        leftOut,
        checksPerformed: [
          'Property-based test execution via Hypothesis',
          'Falsifying example detection',
          'Invariant violation analysis',
        ],
        scanScope: 'Property-based testing via Python Hypothesis/pytest',
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: `pytest with Hypothesis integration; installed first: ${installedNote(install)}`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Hypothesis scan failed');
    return {
      scanner: 'hypothesis',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
