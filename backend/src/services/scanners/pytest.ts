import { readFile } from 'fs/promises';
import { existsSync, readFileSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, LeftOutByDefault } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { execShell, type ArgvExecError, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { installedNote, planTestInstall, pythonEnvCommand, pythonInstallFailedResult, readPythonEnvOutcome, requirementsCapLeftOut, subdirRequirementsCapLeftOut } from './python-env.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';
import { PYTEST_TIMEOUT_DEFAULT_SECONDS, PYTEST_TIMEOUT_MAX_SECONDS, pytestStepSeconds } from './test-run-settings.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('pytest', command, options);
const logger = createLogger('scanner-pytest');

const SCAN_TARGET = '/scan-target';
/**
 * The one repo-runner step: install the project's dependencies (pip, from the indexes) and run its suite.
 * This is the default; a project's own setting sets another, at most 1800 s (test-run-settings.ts,
 * owner ruling 2026-11-29, decision 6), and the pipeline's limit for pytest follows it.
 */
export const PYTEST_STEP_TIMEOUT_MS = PYTEST_TIMEOUT_DEFAULT_SECONDS * 1000;

/** What pytest's exit codes mean (pytest's ExitCode), for a hint. hypothesis.ts runs pytest too. */
export const PYTEST_EXIT_MEANING: Record<number, string> = {
  2: 'interrupted, usually by a collection error',
  3: 'an internal error in pytest or one of its plugins',
  4: 'a usage error (an option or the configuration)',
  5: 'no tests were collected',
};

/** One phase of a test in pytest-json-report 1.5.0: `crash` and `longrepr` are there when the phase failed (measured, setup included). */
export interface PytestStage { outcome: string; duration: number; longrepr?: string; crash?: { path: string; lineno: number; message: string } }

interface PytestResult {
  nodeid: string;
  outcome: 'passed' | 'failed' | 'error' | 'skipped' | 'xfailed' | 'xpassed';
  setup?: PytestStage;
  call?: PytestStage;
  teardown?: PytestStage;
  duration: number;
}

interface PytestReport {
  created: number;
  duration: number;
  exitcode: number;
  root: string;
  environment: Record<string, string>;
  summary: {
    passed?: number;
    failed?: number;
    error?: number;
    skipped?: number;
    total: number;
  };
  tests: PytestResult[];
  collectors?: { nodeid: string; outcome: string; longrepr?: string }[];
}

/** A small text file of the target, or '' (a CI file read for a test command). */
function readSmallText(p: string): string {
  try { return String(readFileSync(p, 'utf-8')).slice(0, CI_READ_BYTES); } catch { return ''; }
}

function hasPytestConfig(dir: string): boolean {
  // Direct pytest config files
  const directConfigs = ['pytest.ini', 'setup.cfg', 'tox.ini', 'conftest.py'];
  for (const f of directConfigs) {
    if (existsSync(`${dir}/${f}`)) return true;
  }

  // Check pyproject.toml for pytest references
  if (existsSync(`${dir}/pyproject.toml`)) {
    try {
      const content = require('fs').readFileSync(`${dir}/pyproject.toml`, 'utf-8');
      if (content.includes('[tool.pytest') || content.includes('pytest')) return true;
    } catch { /* ignore */ }
  }

  // Check requirements.txt for pytest dependency
  const reqFiles = ['requirements.txt', 'requirements-dev.txt', 'requirements-test.txt'];
  for (const f of reqFiles) {
    if (existsSync(`${dir}/${f}`)) {
      try {
        const content = require('fs').readFileSync(`${dir}/${f}`, 'utf-8');
        if (content.split('\n').some((line: string) => line.trim().startsWith('pytest'))) return true;
      } catch { /* ignore */ }
    }
  }

  return false;
}

/**
 * The phase that failed, in pytest's order (set-up, the test, teardown); the call phase when none
 * says so. Measured with pytest 9.1.1 and pytest-json-report 1.5.0
 * (`__fixtures__/python-env/pytest-env-and-setup.json`): a test that errors in a fixture has
 * `setup: {outcome: "failed", crash, longrepr}` and no `call`, so reading `call` alone stored such
 * a test with no error text at all (closure row 11: 63 findings that said only "errored").
 */
export function failedStage(t: Pick<PytestResult, 'setup' | 'call' | 'teardown'>): { stage: PytestStage | undefined; phase: 'setup' | 'call' | 'teardown' } {
  for (const phase of ['setup', 'call', 'teardown'] as const) {
    if (t[phase]?.outcome === 'failed') return { stage: t[phase], phase };
  }
  return { stage: t.call, phase: 'call' };
}

/** A program name or a system path of one: `docker`, `shellcheck`, `/bin/dash`. Never a path into the project (`./scripts/x.sh`). */
const PROGRAM = /^(?:[A-Za-z0-9_][A-Za-z0-9_.+-]*|\/(?:usr\/(?:local\/)?)?s?bin\/[A-Za-z0-9_][A-Za-z0-9_.+-]*)$/;

/**
 * Owner ruling 2026-11-29 (closure row 10, "report as env skip"): what the scanner image lacks when
 * a test failed or errored only for that, or null. Measured with pytest 9.1.1 and
 * pytest-json-report 1.5.0 (`__fixtures__/python-env/pytest-env-and-setup.json`); the 0.2.2 scan of
 * bulletproofsoftware recorded 403 such failures (/bin/dash, docker, shellcheck, a second group).
 * Read from the failing phase's crash line only (never from an assertion's compared values):
 *  - `FileNotFoundError: [Errno 2] No such file or directory: '<program>'` raised in subprocess.py
 *    (starting a program), for a program name or a system path; a project file stays a failure;
 *  - a shell's own "<program>: not found" / "command not found" (dash: `sh: 1: x: not found`);
 *  - the suite's own refusal (`pytest.fail`): "<program> is not on PATH" / "is not installed", or
 *    that the test user needs a second group;
 *  - `KeyError: "getgrnam(): name not found: '<group>'"`.
 */
export function notRunnableInImage(stage: PytestStage | undefined): string | null {
  const msg = stage?.crash?.message ?? '';
  const spawned = /\/subprocess\.py$/.test(stage?.crash?.path ?? '') || /subprocess\.py/.test(stage?.longrepr ?? '');
  const missing = /^FileNotFoundError: \[Errno 2\] No such file or directory: '([^']+)'/.exec(msg);
  if (missing && spawned && PROGRAM.test(missing[1])) return missing[1];
  const shell = /(?:^|\s)(?:\S*\/)?(?:ba|da|a|z)?sh: (?:\d+: )?(?:line \d+: )?([^\s:]+): (?:command )?not found/.exec(msg);
  if (shell && PROGRAM.test(shell[1])) return shell[1];
  if (/^Failed: /.test(msg)) {
    const absent = /\b([A-Za-z0-9_][A-Za-z0-9_.+-]*) is not (?:on (?:the )?PATH|installed)\b/.exec(msg);
    if (absent) return absent[1];
    if (/\b(?:two|second|another) (?:user )?groups?\b/i.test(msg)) return 'a second user group';
  }
  const group = /^KeyError: ["']getgrnam\(\): name not found: '?([^'"]+?)'?["']$/.exec(msg.split('\n')[0]);
  if (group) return `group ${group[1]}`;
  return null;
}

/** Test files of another kind: shell and bats suites, and Python test scripts pytest's default names do not collect (`tests/test-gate-contract.py`). */
const OTHER_TEST_FILE = /(?:^|\/)(?:test[-_.][^/]*\.(?:sh|bash|bats|py)|[^/]*[-_]test\.(?:sh|bash|bats)|run[-_]?tests?\.(?:sh|bash|py)|[^/]*\.bats)$/i;
/** CI configuration files read for a test command. */
const CI_FILE = /^(?:\.github\/workflows\/[^/]+\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci\/config\.ya?ml|azure-pipelines\.ya?ml|\.travis\.ya?ml|Jenkinsfile)$/;
const CI_RUNS_TESTS = /\b(?:pytest|unittest|bats|run[-_]?tests?|make\s+(?:test|check)|tox|nox)\b|\btests?\/[\w./-]+\.(?:sh|bash|py|bats)\b/;
/** A CI file is read up to this many bytes. */
const CI_READ_BYTES = 64 * 1024;

/**
 * Closure row 7: a project with tests pytest does not collect (shell suites, a Python test script
 * named with hyphens, a CI workflow that runs tests) is not a project without tests. What shows it,
 * at most 5 entries; empty when nothing does. `own` drops installed packages; `read` returns a
 * CI file's text.
 */
export function otherTestSuite(rels: readonly string[], own: (rel: string) => boolean, read: (rel: string) => string): string[] {
  const files = rels.filter((r) => own(r) && OTHER_TEST_FILE.test(r));
  const ci = rels.filter((r) => CI_FILE.test(r) && CI_RUNS_TESTS.test(read(r).slice(0, CI_READ_BYTES))).map((r) => `${r} (runs tests)`);
  return [...files.slice(0, 5), ...ci].slice(0, 5);
}

/** Directories whose files the "does it have Python / tests" gates do not count (the old probes' `-not -path` terms). */
const PY_GATE_EXCLUDED: ReadonlySet<string> = new Set(['node_modules', '.venv', 'venv']);

/** A test file by pytest's default `python_files` (`test_*.py`, `*_test.py`). */
export function isPytestTestFile(rel: string): boolean {
  const base = rel.slice(rel.lastIndexOf('/') + 1);
  return /^test_.*\.py$/.test(base) || /_test\.py$/.test(base);
}

/**
 * pytest 9.1.1's default `norecursedirs` (the `parser.addini("norecursedirs", ...)` default in
 * _pytest/main.py, read in the scanner image 2026-11-15). Each is matched against a directory's
 * NAME (fnmatch, case-sensitive).
 */
export const PYTEST_DEFAULT_NORECURSEDIRS: readonly string[] = ['*.egg', '.*', '_darcs', 'build', 'CVS', 'dist', 'node_modules', 'venv', '{arch}'];
const fnmatchRe = (glob: string): RegExp => {
  const body = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${body}$`);
};
const NORECURSE_RES = PYTEST_DEFAULT_NORECURSEDIRS.map(fnmatchRe);

/** The directories (target-relative) pytest treats as a virtual environment: they hold `pyvenv.cfg` or `conda-meta/history`. */
export function venvDirsIn(rels: readonly string[]): Set<string> {
  const dirs = new Set<string>();
  for (const r of rels) {
    const m = /^(.+)\/(?:pyvenv\.cfg|conda-meta\/history)$/.exec(r);
    if (m) dirs.add(m[1]);
  }
  return dirs;
}

/**
 * Which of pytest's own defaults stops it collecting `rel` when it runs at the target root: the
 * first directory on the path that is a virtual environment (`collect_in_virtualenv` is off), or
 * whose name matches the default `norecursedirs`. null when neither does. Measured with pytest
 * 9.1.1 in the scanner image, 2026-11-15: of test files in tests/, build/, dist/, .hidden/,
 * node_modules/x/, venv/, .venv/, pkg.egg/, _darcs/, CVS/, {arch}/, sub/build/, sub/.cfg/ and
 * myenv/ (holding pyvenv.cfg), `pytest --collect-only` collected tests/ alone; with
 * `norecursedirs =` set empty in pytest.ini it collected all but myenv/.
 */
export function pytestDefaultSkip(rel: string, venvDirs: ReadonlySet<string>): 'virtualenv' | 'norecursedirs' | null {
  const parts = rel.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (venvDirs.has(parts.slice(0, i + 1).join('/'))) return 'virtualenv';
    if (NORECURSE_RES.some((re) => re.test(parts[i]))) return 'norecursedirs';
  }
  return null;
}

/** The files pytest reads its configuration from (_pytest/config/findpaths.py, pytest 9.1.1), at the target root. */
const PYTEST_CONFIG_FILES = ['pytest.toml', '.pytest.toml', 'pytest.ini', '.pytest.ini', 'pyproject.toml', 'tox.ini', 'setup.cfg'];

export function rootPytestConfigText(dir: string): string {
  return PYTEST_CONFIG_FILES.map((f) => {
    try { return existsSync(`${dir}/${f}`) ? String(readFileSync(`${dir}/${f}`, 'utf-8')) : ''; } catch { return ''; }
  }).join('\n');
}

const INVENTORY_NOTE = 'Counted in the scan\'s file inventory, which itself lists no untracked file under node_modules, venv, .venv, '
  + 'dist, build, .git and the other directories of its file-inventory entries.';

/**
 * What pytest's own collection defaults leave out of this run, counted in the scan's file listing
 * (`rels`, target-relative). `config` is the text of the root's pytest configuration files: a
 * project that sets `norecursedirs` (or passes `--collect-in-virtualenv`) replaces that default,
 * which is then not listed; one that sets `testpaths` or `python_files` decides what is collected
 * itself, so the default's effect is listed without a count. `scanner` is the adapter whose run of
 * pytest at the target root this describes (hypothesis.ts runs it too): the rules are `<scanner>.…`.
 */
export function pytestLeftOut(rels: readonly string[], truncated: boolean, config: string, scanner = 'pytest'): LeftOutByDefault[] {
  const venvDirs = venvDirsIn(rels);
  const ownSelection = /\b(testpaths|python_files)\b/.test(config);
  const lowerBound = truncated ? ' The file inventory was cut at its limit, so the count is a lower bound.' : '';
  const tests = rels.filter(isPytestTestFile);
  const entries: LeftOutByDefault[] = [];
  const add = (kind: 'norecursedirs' | 'virtualenv', rule: { rule: string; what: string; why: string; source: string }) => {
    if (ownSelection) {
      entries.push(leftOutUncounted({ ...rule, what: `${rule.what} Not counted: the project's own pytest configuration sets testpaths or python_files, which decide what is collected.` }, 'files'));
    } else {
      entries.push(leftOutFiles({ ...rule, what: `${rule.what}${lowerBound}`, countKind: 'partial' }, tests, (r) => pytestDefaultSkip(r, venvDirs) === kind));
    }
  };
  if (!/\bnorecursedirs\b/.test(config)) {
    add('norecursedirs', {
      rule: `${scanner}.norecursedirs-default`,
      what: `Test files (test_*.py, *_test.py) under a directory pytest does not enter by default: one named ${PYTEST_DEFAULT_NORECURSEDIRS.join(', ')}, at any depth. They were not run. ${INVENTORY_NOTE}`,
      why: 'pytest\'s default: these names are build output, installed packages, eggs and VCS or tool directories, whose tests are not the project\'s own.',
      source: 'the tool\'s own default: pytest 9.1.1 norecursedirs (the project\'s pytest configuration does not set it)',
    });
  }
  if (!/collect-in-virtualenv/.test(config)) {
    add('virtualenv', {
      rule: `${scanner}.virtualenv-dirs`,
      what: `Test files under a directory that is a virtual environment (it holds pyvenv.cfg or conda-meta/history). They were not run. ${INVENTORY_NOTE}`,
      why: 'pytest\'s default: an environment\'s installed packages carry their own test suites.',
      source: 'the tool\'s own default: pytest 9.1.1 skips virtual environments unless --collect-in-virtualenv is given (_pytest/main.py _in_venv); the adapter does not give it',
    });
  }
  return entries;
}

/** For a run that collected nothing: the test files pytest's defaults set aside, which may be why. */
function notCollectedNote(leftOut: readonly LeftOutByDefault[]): string {
  const counted = leftOut.filter((e) => (e.rule === 'pytest.norecursedirs-default' || e.rule === 'pytest.virtualenv-dirs') && (e.count ?? 0) > 0);
  return counted.map((e) => ` ${e.count} test file(s) are in directories pytest skips by default (${e.rule}${e.examples?.length ? `, e.g. ${e.examples[0]}` : ''}).`).join('');
}

/**
 * The step reached {@link PYTEST_STEP_TIMEOUT_MS} and was stopped. Measured 2026-11-16, 0.2.2 full
 * scan of bulletproof-validation-gate: its suite has eight tests that each wait out a 60-77 s
 * deadline and takes 723 s in the scanner image (`32 failed, 264 passed, 1 skipped in 723.31s`); the
 * step was stopped at 600 s, at 48%, and the result's error was the whole shell text of the step
 * ("Command failed: set -- '/tmp/pytest-...' '--' ch_out=$1; shift ..."). `stdout` is what pytest
 * had printed (`-q`: a row of dots ending `[ 48%]` per 72 tests).
 */
export function pytestStoppedAtLimit(stdout: string, startTime: number, limitMs = PYTEST_STEP_TIMEOUT_MS): ScannerResult {
  const progress = [...stdout.matchAll(/\[\s*(\d{1,3})%\]/g)].pop()?.[1];
  const reached = progress !== undefined
    ? `pytest had run about ${progress}% of the tests`
    : 'no test progress had been printed (the time may have gone to installing the dependencies)';
  return {
    scanner: 'pytest',
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error: `The project's test suite did not finish within the ${limitMs / 1000} s this step allows `
      + `(the dependency install and the test run together): ${reached} when it was stopped. `
      + 'Its tests were NOT all run, so the result is unknown. '
      + `A suite that needs longer can be given up to ${PYTEST_TIMEOUT_MAX_SECONDS} s with the project's pytest time limit setting.`,
    rawOutput: stdout.slice(-2000),
  };
}

// Note: exec() is used intentionally here — all commands are constant strings targeting
// the container's /scan-target directory with no user-controlled input interpolation.
// This pattern is consistent with all 29 other external binary scanners in the codebase.

export async function runPytest(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('pytest', (reportDir) => runPytestIn(_jobData, claimRepoCodeScratch('pytest', reportDir)));
}

async function runPytestIn(_jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // The gates read the scan's one file walk, at any depth. The old probes were `find -maxdepth 6`
    // for a .py file and `find -maxdepth 4` for a test file: measured 2026-11-15 in the scanner
    // image, a project whose only Python sits at a/b/c/d/e/f/x.py was skipped as "No Python
    // files found", and one whose only test is services/api/v1/tests/test_core.py got the HIGH
    // finding "No pytest tests found", while pytest itself, run at the root, ran and passed both
    // (`1 passed`). A walk that failed proves nothing either way: a loud error, never a skip or
    // a finding. A walk cut at its limit counts as having both: pytest then decides.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'pytest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The search for pytest test files failed (the scan\'s file walk), so whether this project has Python source and tests is unknown. pytest was NOT run.',
      };
    }
    const truncated = listing.status === 'truncated';
    const rels = listing.paths.filter((p) => p.startsWith(`${SCAN_TARGET}/`)).map((p) => p.slice(SCAN_TARGET.length + 1));
    const own = (rel: string) => !hasDirSegmentIn(rel, PY_GATE_EXCLUDED);

    if (!truncated && !rels.some((r) => r.endsWith('.py') && own(r))) {
      return {
        scanner: 'pytest',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No Python files found — pytest requires a Python project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Python files found — not a Python project',
      };
    }

    const testFiles = hasPytestConfig(SCAN_TARGET) || truncated || rels.some((r) => isPytestTestFile(r) && own(r));
    // Closure row 7: tests of another kind are not "no tests". pytest has nothing to collect, so it is
    // not applicable here, and no finding is raised.
    const otherSuite = testFiles ? [] : otherTestSuite(rels, own, (r) => readSmallText(`${SCAN_TARGET}/${r}`));
    if (!testFiles && otherSuite.length > 0) {
      return {
        scanner: 'pytest',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: scrubDiagnostic('No test pytest would collect (test_*.py, *_test.py, or a pytest configuration), but the project has tests of another kind: '
          + `${otherSuite.join(', ')}. pytest was NOT run, and no "no tests" finding is raised.`, 600),
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No pytest tests; the project has tests of another kind',
      };
    }
    if (!testFiles) {
      findings.push({
        ruleId: 'PYTEST-NO-TESTS',
        severity: 'high',
        title: 'No pytest tests found',
        description: 'No pytest configuration or test files (test_*.py, *_test.py) were found in this Python project. ' +
          'Projects without tests have no automated verification of correctness. ' +
          'AI-generated code without tests has a high risk of undetected logic bugs.',
        filePath: '.',
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Add pytest tests. Install pytest with `pip install pytest` and create test_*.py files.',
        metadata: { reason: 'no-tests' },
      });

      return {
        scanner: 'pytest',
        success: true,
        findings,
        duration: Date.now() - startTime,
        rawOutput: 'No pytest tests found',
        evidence: {
          leftOut: [leftOutFiles({
            rule: 'pytest.test-search-skip-dirs',
            what: 'Test files (test_*.py, *_test.py) under a directory named node_modules, .venv or venv, at any depth: the search for tests does not count them (pytest does not collect them by default either). '
              + INVENTORY_NOTE,
            why: 'Those directories hold installed third-party packages, whose tests are not the project\'s own.',
            source: 'the adapter: PY_GATE_EXCLUDED in backend/src/services/scanners/pytest.ts',
          }, rels.filter(isPytestTestFile), (r) => !own(r))],
          checksPerformed: ['pytest config/test file detection'],
          scanScope: 'Python project — no test files detected',
        },
      };
    }

    // The project's declared dependencies (requirements files, the project itself with its test
    // extras: python-env.ts) are installed with pip, which ships only in the opt-in
    // scanner-extended image (the default image removes it). Running the suite without them
    // would turn every ImportError into a test failure, so a target that declares something to
    // install is a loud skip instead. One that declares nothing never needed pip and still runs.
    const install = planTestInstall(SCAN_TARGET, { extras: _jobData.pythonTestExtras });
    if (install.length > 0) {
      const notInImage = extendedImageGate('pytest', startTime);
      if (notInImage) return notInImage;
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('pytest', startTime);
    if (notOptedIn) return notOptedIn;

    // ONE step in the repo-runner: the environment, the install and the suite. As separate steps
    // the install landed in the first step's HOME and the suite never saw it (python-env.ts).
    // pytest, pytest-json-report and pytest-cov come from the image (scanner-requirements/pytest.txt),
    // visible in the environment through --system-site-packages.
    const REPORT_PATH = `${reportDir}/results.json`;
    const COVERAGE_PATH = `${reportDir}/coverage.json`;
    const cmd = pythonEnvCommand({ systemSite: true }, reportDir, install,
      'if [ -e "$ch_out/pyenv.failed" ]; then exit 0; fi\n' +
      'python3 -m pytest --json-report --json-report-file="$ch_out/results.json" ' +
      '--cov=. --cov-report=json:"$ch_out/coverage.json" --tb=short -q --no-header 2>&1\n' +
      'exit 0');

    const stepTimeoutMs = pytestStepSeconds(_jobData.pytestTimeoutSeconds) * 1000;
    let pytestOutput: string;
    try {
      ({ stdout: pytestOutput } = await execAsync(cmd, { cwd: SCAN_TARGET, maxBuffer: 100 * 1024 * 1024, timeout: stepTimeoutMs }));
    } catch (error) {
      const e = error as ArgvExecError;
      // Stopped by the step's own time limit (not an output overflow, not a refused start): said in plain words.
      if (e.killed === true && e.code !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        logger.warn({ timeoutMs: stepTimeoutMs }, 'pytest: the step was stopped at its time limit');
        return pytestStoppedAtLimit(typeof e.stdout === 'string' ? e.stdout : '', startTime, stepTimeoutMs);
      }
      throw error;
    }

    const env = await readPythonEnvOutcome(reportDir);
    if (env.failed.length > 0) {
      logger.warn({ failed: env.failed }, 'pytest: the project\'s dependencies could not be installed');
      return pythonInstallFailedResult('pytest', 'its tests were NOT run', env, startTime);
    }

    if (!existsSync(REPORT_PATH)) {
      const hint = scrubDiagnostic(pytestOutput.trim().split('\n').slice(-10).join('\n'));
      logger.warn({ hint }, 'pytest produced no JSON report');
      return {
        scanner: 'pytest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `pytest produced no JSON report. Last output:\n${hint}`,
      };
    }

    const reportRaw = await readFile(REPORT_PATH, 'utf-8');
    const report: PytestReport = JSON.parse(reportRaw);

    if (report.collectors) {
      for (const collector of report.collectors) {
        if (collector.outcome === 'failed') {
          const cleanPath = collector.nodeid.replace(`${SCAN_TARGET}/`, '');
          findings.push({
            ruleId: 'PYTEST-ERROR',
            severity: 'high',
            title: `Test collection failed: ${cleanPath}`,
            description: `pytest could not collect tests from ${cleanPath}. ` +
              `This usually indicates a syntax error or import failure.\n\n${(collector.longrepr || '').slice(0, 500)}`,
            filePath: cleanPath,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: (collector.longrepr || '').slice(0, 200),
            cweId: null,
            owaspCategory: null,
            fixAvailable: true,
            fixDescription: 'Fix the syntax or import error preventing test collection.',
            metadata: { collectorOutcome: collector.outcome },
          });
        }
      }
    }

    // Owner ruling 2026-11-29 (closure row 10): a test that failed only because the scanner image
    // lacks a program or a group is not a failure of the project. It is listed, and the run is partial.
    const notRunnable: Array<{ test: string; need: string }> = [];
    for (const test of report.tests) {
      if (test.outcome === 'failed' || test.outcome === 'error') {
        const parts = test.nodeid.split('::');
        const filePath = parts[0].replace(`${SCAN_TARGET}/`, '');
        const testName = parts.slice(1).join('::') || test.nodeid;
        // The phase that failed, set-up included (closure row 11: set-up errors had no text).
        const { stage, phase } = failedStage(test);
        const need = notRunnableInImage(stage);
        if (need !== null) {
          notRunnable.push({ test: test.nodeid.replace(`${SCAN_TARGET}/`, ''), need });
          continue;
        }
        const crash = stage?.crash;
        const longrepr = stage?.longrepr || '';
        const where = phase === 'setup' ? ' in set-up' : phase === 'teardown' ? ' in teardown' : '';

        findings.push({
          ruleId: test.outcome === 'error' ? 'PYTEST-ERROR' : 'PYTEST-FAIL',
          severity: test.outcome === 'error' ? 'high' : 'medium',
          title: `Test ${test.outcome}: ${testName}`,
          description: `Test "${testName}" in ${filePath} ${test.outcome === 'error' ? 'errored' : 'failed'}${where}.\n\n` +
            scrubDiagnostic(crash ? `${crash.message} (${crash.path}:${crash.lineno})` : longrepr, 500),
          filePath,
          lineNumber: crash?.lineno || null,
          columnNumber: null,
          codeSnippet: scrubDiagnostic(longrepr || crash?.message || '', 200),
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Fix the failing test or the code it validates. Test: ${testName}`,
          metadata: {
            testId: test.nodeid,
            outcome: test.outcome,
            phase,
            duration: test.duration,
          },
        });
      }
    }

    let coverage: number | null = null;
    try {
      if (existsSync(COVERAGE_PATH)) {
        const covRaw = await readFile(COVERAGE_PATH, 'utf-8');
        const covData = JSON.parse(covRaw);
        coverage = Math.round(covData.totals?.percent_covered ?? 0);
      }
    } catch { /* coverage is optional */ }

    const summary = report.summary;
    const totalTests = summary.total || 0;
    const passed = summary.passed || 0;
    const failed = summary.failed || 0;
    const errors = summary.error || 0;
    const skipped = summary.skipped || 0;

    logger.info({
      totalTests, passed, failed, errors, skipped, coverage,
      findingsCount: findings.length,
    }, 'pytest test run completed');

    // pytest exit code 5 is "no tests were collected"; the report's own total is
    // 0 then. Nothing ran, so this is not a clean pass. Exit code 3 (an internal
    // error) also leaves a report, measured with pytest 9.1.1 and
    // pytest-json-report 1.5.0 when a conftest hook raises:
    // `{"exitcode": 3, "summary": {"total": 0, "collected": 0}, "tests": []}`.
    // 2, 3 and 4 mean the run did not finish as pytest meant it to, so a run with
    // passed tests and one of them is not clean either.
    const needs = [...notRunnable.reduce((m, n) => m.set(n.need, (m.get(n.need) ?? 0) + 1), new Map<string, number>())]
      .sort((a, b) => b[1] - a[1]).map(([need, n]) => `${need} (${n})`).join(', ');
    const leftOut: LeftOutByDefault[] = [
      ...pytestLeftOut(rels, truncated, rootPytestConfigText(SCAN_TARGET)),
      ...(notRunnable.length > 0 ? [leftOutCounted({
        rule: 'pytest.not-runnable-in-image',
        what: scrubDiagnostic(`Tests that failed or errored only because the scanner image lacks what they need (${needs}): not runnable in the scanner image. `
          + 'They are not reported as failures of the project, and their result is unknown.', 600),
        why: 'Owner ruling 2026-11-29: a test that needs a program the scanner image does not have (/bin/dash, docker, shellcheck) or a second user group '
          + 'says nothing about the project; reporting it as a failed test blamed the project for the image.',
        source: 'the adapter: notRunnableInImage in backend/src/services/scanners/pytest.ts',
      }, notRunnable.length, 'tests', notRunnable.map((n) => scrubDiagnostic(`${n.test} (needs ${n.need})`, 300)))] : []),
      ...(leftOutList(
        requirementsCapLeftOut('pytest', SCAN_TARGET, [''], 'the tests ran without what those files declare'),
        subdirRequirementsCapLeftOut('pytest', SCAN_TARGET, 'the tests ran without what those files declare'),
      ) ?? []),
    ];
    const abnormalExit = report.exitcode === 2 || report.exitcode === 3 || report.exitcode === 4;
    if (findings.length === 0 && (totalTests === 0 || report.exitcode === 5 || abnormalExit)) {
      const meaning = PYTEST_EXIT_MEANING[report.exitcode];
      const internal = pytestOutput.split('\n').filter((l) => l.startsWith('INTERNALERROR>')).slice(-1)[0];
      return {
        scanner: 'pytest',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `pytest ran ${totalTests} test(s) (exit code ${report.exitcode}${meaning ? `: ${meaning}` : ''}), ` +
          `${totalTests === 0 ? 'so nothing was verified' : 'so the run did not finish'}. The result is unknown, not clean.` +
          (internal ? ` pytest reported: ${internal.slice(0, 300)}` : '') +
          notCollectedNote(leftOut),
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify({ totalTests, exitcode: report.exitcode }),
      };
    }

    return {
      scanner: 'pytest',
      success: true,
      findings,
      duration: Date.now() - startTime,
      ...(notRunnable.length > 0
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint: scrubDiagnostic(`${notRunnable.length} of ${totalTests} test(s) are not runnable in the scanner image: ${needs}. `
              + 'They are not counted as failures of the project; their result is unknown, and the findings cover the other tests only.', 600),
          }
        : {}),
      rawOutput: JSON.stringify({ totalTests, passed, failed, errors, skipped, coverage, notRunnableInImage: notRunnable.length }),
      evidence: {
        leftOut,
        checksPerformed: [
          'pytest test execution',
          'Test failure detection',
          ...(coverage !== null ? ['Statement coverage analysis'] : []),
        ],
        scanScope: `${totalTests} tests`,
        filesAnalyzed: new Set(report.tests.map(t => t.nodeid.split('::')[0])).size,
        rulesEvaluated: totalTests,
        configuration: `coverage: ${coverage ?? 'N/A'}%, passed: ${passed}/${totalTests}; installed first: ${installedNote(install)}; step limit ${stepTimeoutMs / 1000} s`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'pytest scan failed');
    return {
      scanner: 'pytest',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
