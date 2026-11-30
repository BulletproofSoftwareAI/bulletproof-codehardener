/**
 * The scanned project's own Python dependencies, installed for the step that needs them
 * (pytest, mutmut and hypothesis run its tests; license-finder lists what it installs).
 *
 * ── Why the old install never reached the tests (measured 2026-11-15) ─────────
 * pytest ran `pip3 install -r requirements.txt --break-system-packages 2>/dev/null || true`,
 * `pip3 install -e . ...` and then `python3 -m pytest` as three separate steps. Since 0.2.2 each
 * step runs in the repo-runner as a session uid, on a read-only root filesystem, with a fresh
 * HOME per step (repo-code-isolation.md). Measured in the scanner-extended image under those
 * conditions (`--read-only`, tmpfs /tmp and /scan-target, uid 20001): pip cannot write the system
 * site-packages, so it installs into the user site of the FIRST step's HOME
 * (`$HOME/.local/lib/python3.12/site-packages`) and reports success; the pytest step has another
 * HOME, does not see it, and fails with `ModuleNotFoundError: No module named 'fastapi'` while
 * loading conftest.py. With the first step's HOME the same suite passes. Without
 * `--break-system-packages` pip refuses outright: the image's Python is "externally managed"
 * (PEP 668, /usr/lib/python3.12/EXTERNALLY-MANAGED).
 *
 * ── What this does instead ────────────────────────────────────────────────────
 * One step, in the repo-runner: a virtual environment in that step's own HOME (repo-runner /tmp,
 * a tmpfs emptied when the scan's session ends), the project's declared dependencies installed
 * into it with its own pip, and the adapter's command run with that environment's python in the
 * SAME step. Nothing is written to the scanner, or to any system site-packages; no
 * `--break-system-packages`. Measured in the image: `python3 -m venv` works as a non-root uid on the
 * read-only root and seeds pip 25.0.1 from ensurepip.
 *
 *  - `systemSite: true` (pytest, mutmut, hypothesis): `--system-site-packages`, so the image's own pytest,
 *    pytest-json-report, pytest-cov and mutmut (installed from hashed locks at build time), and
 *    Hypothesis (installed with schemathesis), are importable without a download. A requirement the image already satisfies is not
 *    reinstalled; a pin that differs is installed into the environment and shadows the image's
 *    copy, so the project gets the version it declares.
 *  - `systemSite: false` (license-finder): an empty environment, so what is installed is exactly
 *    the project's dependency closure and nothing of the scanner's.
 *
 * What is installed, in order (planned in the scanner from the file names; nothing is read as code):
 *   `r <file>`  a pip requirements file, installed from its own directory (`-r` includes and
 *               relative paths resolve there);
 *   `P <dir>`   the project itself, editable, with the extras `test`, `tests`, `testing`, `dev`
 *               (measured: pip 25.0.1 only warns "does not provide the extra" for one that is not
 *               declared, and installs the rest);
 *   `X <dir> <extras>`  the same, with those extras and the ones the project's own setting names
 *               (test-run-settings.ts; owner ruling 2026-11-29, decision 2), as one comma-separated
 *               word of names checked against PEP 508's identifier;
 *   `p <dir>`   the project itself, editable, without extras.
 * A test run's requirements files are the root's (and its `requirements/`); when the root has no
 * `requirements.txt`, also `<dir>/requirements.txt` exactly one level down ({@link subdirRequirementsListing};
 * owner ruling 2026-11-29, decision 5: bulletproof-markdown-for-agents keeps its dependencies in
 * `app/requirements.txt`).
 * A failed install is recorded in `pyenv.failed` (one line per failed command) and pip's own
 * output in `pyenv.log`, both in the step's report directory; {@link readPythonEnvOutcome} reads
 * them back and {@link pythonInstallFailedResult} turns a failure into a visible failed result
 * that quotes pip's errors. A step never runs its tests after a failed install: every import error
 * would otherwise be reported as a failing test.
 *
 * Not installed: PEP 735 `[dependency-groups]` (pip 25.0.1 in the environment has no `--group`) and
 * Poetry's `[tool.poetry.group.*]` development groups, which are not extras.
 *
 * The file names reach the shell as positional parameters, each one single-quoted word
 * ({@link shellQuote}), so a repository file name cannot become shell syntax.
 */
import { existsSync, lstatSync, readdirSync, readFileSync } from 'fs';
import { readFile } from 'fs/promises';
import path from 'path';
import type { LeftOutByDefault, ScannerResult } from '../../types/index.js';
import { isRequirementsFile } from './dependency-manifests.js';
import { leftOutCounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';
import { DEFAULT_TEST_EXTRAS, MAX_PROJECT_TEST_EXTRAS, PYTHON_EXTRA_NAME, testExtrasFor } from './test-run-settings.js';

/** One thing to install into the environment. `path` is relative to the step's cwd and starts with `./` (or is `.`). */
export interface PythonInstallItem {
  kind: 'requirements' | 'project' | 'project-with-test-extras';
  path: string;
  /** `project-with-test-extras` only: the extras, when the project's own setting adds to {@link TEST_EXTRAS}. */
  extras?: readonly string[];
}

/** The extras a test run asks for; pip installs those the project declares and warns about the rest. */
export const TEST_EXTRAS = DEFAULT_TEST_EXTRAS.join(',');
/** At most this many requirements files are installed for one project directory. */
export const MAX_REQUIREMENTS_FILES = 12;
/** At most this many `<dir>/requirements.txt` one level down are installed (when the root has no requirements.txt). */
export const MAX_SUBDIR_REQUIREMENTS_FILES = 8;
/** Names the environment's report files carry in the step's report directory. */
export const PYENV_LOG = 'pyenv.log';
export const PYENV_FAILED = 'pyenv.failed';
/** pip's own log is read back up to this many bytes (its end: the errors are last). */
const PYENV_LOG_READ_BYTES = 256 * 1024;

const PROJECT_TABLE = /^\s*\[(project|build-system|tool\.poetry)\]\s*$/m;
const SETUP_CFG_TABLE = /^\s*\[(metadata|options)\]\s*$/m;

function readSmall(p: string): string {
  try { return String(readFileSync(p, 'utf-8')); } catch { return ''; }
}

/**
 * pip can install the directory as a project: a setup.py, a pyproject.toml that declares a project
 * or a build backend (`[project]`, `[build-system]`, `[tool.poetry]`), or a setup.cfg with
 * `[metadata]`/`[options]` next to a pyproject.toml (pip needs one of setup.py and pyproject.toml).
 * A pyproject.toml that holds only tool settings (`[tool.black]`, `[tool.pytest.ini_options]`) is
 * not one: installing it would fail or install an empty `UNKNOWN` distribution.
 */
export function isInstallableProject(dir: string): boolean {
  if (existsSync(path.join(dir, 'setup.py'))) return true;
  if (!existsSync(path.join(dir, 'pyproject.toml'))) return false;
  if (PROJECT_TABLE.test(readSmall(path.join(dir, 'pyproject.toml')))) return true;
  return existsSync(path.join(dir, 'setup.cfg')) && SETUP_CFG_TABLE.test(readSmall(path.join(dir, 'setup.cfg')));
}

/**
 * The pip requirements files (`.txt`) directly in `dir` and in its `requirements/` directory,
 * `requirements.txt` first, then by name: `files` the first {@link MAX_REQUIREMENTS_FILES} (what is
 * installed), `omitted` the rest.
 */
export function requirementsFilesListing(dir: string): { files: string[]; omitted: string[] } {
  const names = (d: string): string[] => {
    try { return readdirSync(d); } catch { return []; }
  };
  const found: string[] = [];
  for (const n of names(dir)) if (n.endsWith('.txt') && isRequirementsFile(n)) found.push(n);
  for (const n of names(path.join(dir, 'requirements'))) {
    if (n.endsWith('.txt') && isRequirementsFile(`requirements/${n}`)) found.push(`requirements/${n}`);
  }
  const rank = (f: string): number => (f === 'requirements.txt' ? 0 : 1);
  const all = [...new Set(found)].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  return { files: all.slice(0, MAX_REQUIREMENTS_FILES), omitted: all.slice(MAX_REQUIREMENTS_FILES) };
}

/** Directories one level down whose `requirements.txt` is not the project's: VCS and tool state, installed packages, and `requirements/` (already read). */
const NOT_A_PROJECT_DIR = /^(\.|node_modules$|venv$|env$|site-packages$|__pycache__$|mutants$|requirements$)/;

/**
 * `<dir>/requirements.txt` exactly one level below `root`, for a root that has no `requirements.txt`:
 * `files` the first {@link MAX_SUBDIR_REQUIREMENTS_FILES} by directory name (code-point order, so the
 * same on every host), `omitted` the rest. Nothing is followed through a symbolic link: a directory
 * or a requirements.txt that is one is not used, so no file outside the repository is read. Hidden
 * directories, installed packages and `requirements/` are not looked in. Empty when the root has a
 * `requirements.txt`.
 */
export function subdirRequirementsListing(root: string): { files: string[]; omitted: string[] } {
  if (existsSync(path.join(root, 'requirements.txt'))) return { files: [], omitted: [] };
  let names: string[];
  try { names = readdirSync(root).map(String); } catch { return { files: [], omitted: [] }; }
  const found: string[] = [];
  for (const n of [...names].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (NOT_A_PROJECT_DIR.test(n)) continue;
    try {
      if (!lstatSync(path.join(root, n)).isDirectory()) continue;
      if (!lstatSync(path.join(root, n, 'requirements.txt')).isFile()) continue;
    } catch {
      continue;
    }
    found.push(`${n}/requirements.txt`);
  }
  return { files: found.slice(0, MAX_SUBDIR_REQUIREMENTS_FILES), omitted: found.slice(MAX_SUBDIR_REQUIREMENTS_FILES) };
}

/** The one-level-down requirements files {@link MAX_SUBDIR_REQUIREMENTS_FILES} left out of a test run's install: `<scanner>.subdir-requirements-cap`, or null. */
export function subdirRequirementsCapLeftOut(scanner: string, root: string, effect: string): LeftOutByDefault | null {
  const { omitted } = subdirRequirementsListing(root);
  if (omitted.length === 0) return null;
  return leftOutCounted({
    rule: `${scanner}.subdir-requirements-cap`,
    what: `requirements.txt files one directory down past the first ${MAX_SUBDIR_REQUIREMENTS_FILES} (by directory name; read only when the root has no requirements.txt): `
      + `they were not installed, so ${effect}.`,
    why: 'Bounds the installs one scan step makes from the directories below the root.',
    source: `the adapter: MAX_SUBDIR_REQUIREMENTS_FILES (${MAX_SUBDIR_REQUIREMENTS_FILES}) in backend/src/services/scanners/python-env.ts`,
  }, omitted.length, 'files', omitted);
}

/** The requirements files that are installed for `dir` ({@link requirementsFilesListing}). */
export function requirementsFilesIn(dir: string): string[] {
  return requirementsFilesListing(dir).files;
}

/**
 * The requirements files {@link MAX_REQUIREMENTS_FILES} left out of the install, counted in the
 * project directories `dirs` (relative to `root`, `''` for the root): `<scanner>.requirements-file-cap`,
 * or null when the cap did not bite. `effect` says what a file left out means for that scanner.
 */
export function requirementsCapLeftOut(scanner: string, root: string, dirs: readonly string[], effect: string): LeftOutByDefault | null {
  const omitted = dirs.flatMap((d) => requirementsFilesListing(d === '' ? root : path.join(root, d)).omitted.map((f) => (d === '' ? f : `${d}/${f}`)));
  if (omitted.length === 0) return null;
  return leftOutCounted({
    rule: `${scanner}.requirements-file-cap`,
    what: `Requirements files past the first ${MAX_REQUIREMENTS_FILES} of a project directory (requirements.txt first, then by name, `
      + `in the directory and its requirements/): they were not installed, so ${effect}.`,
    why: 'Bounds the installs one scan step makes from a single project directory.',
    source: `the adapter: MAX_REQUIREMENTS_FILES (${MAX_REQUIREMENTS_FILES}) in backend/src/services/scanners/python-env.ts`,
  }, omitted.length, 'files', omitted);
}

/** `./rel` for a path relative to the step's cwd; `.` for the cwd itself. */
function dotted(rel: string): string {
  return rel === '' || rel === '.' ? '.' : `./${rel}`;
}

/**
 * What a TEST run installs for the project at `root` (pytest, mutmut, hypothesis): its requirements files
 * (and, when the root has no requirements.txt, those one level down: {@link subdirRequirementsListing}), then
 * the project itself with its test extras, plus the ones `o.extras` (the project's own setting) names.
 * Empty when the project declares nothing to install: the step then runs with the image's own python3,
 * as before, and needs no pip. Throws when `o.extras` is not a valid list ({@link testExtrasFor}).
 */
export function planTestInstall(root: string, o: { extras?: readonly string[] | null } = {}): PythonInstallItem[] {
  const extras = testExtrasFor(o.extras);
  const items: PythonInstallItem[] = [...requirementsFilesIn(root), ...subdirRequirementsListing(root).files]
    .map((f) => ({ kind: 'requirements', path: dotted(f) }));
  if (isInstallableProject(root)) {
    items.push(extras.length > DEFAULT_TEST_EXTRAS.length
      ? { kind: 'project-with-test-extras', path: '.', extras }
      : { kind: 'project-with-test-extras', path: '.' });
  }
  return items;
}

/** What `items` installs, for a result's evidence: `-r ./requirements.txt, -e .[test,tests,testing,dev]`, or `nothing (...)`. Scrubbed: the names are the repository's. */
export function installedNote(items: readonly PythonInstallItem[]): string {
  if (items.length === 0) return 'nothing (the project declares nothing to install)';
  return scrubDiagnostic(items.map((i) => (i.kind === 'requirements'
    ? `-r ${i.path}`
    : `-e ${i.path}${i.kind === 'project-with-test-extras' ? `[${(i.extras ?? DEFAULT_TEST_EXTRAS).join(',')}]` : ''}`)).join(', '), 1000);
}

/** `'a'` with any `'` in it closed and reopened: one shell word, whatever `s` holds. */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** The positional parameters for {@link pythonEnvScript}: the report directory, the items, then `--`. */
export function pythonEnvArgs(reportDir: string, items: readonly PythonInstallItem[]): string[] {
  const code = { requirements: 'r', project: 'p', 'project-with-test-extras': 'P' } as const;
  return [reportDir, ...items.flatMap((i) => (i.kind === 'project-with-test-extras' && i.extras
    ? ['X', i.path, extrasWord(i.extras)]
    : [code[i.kind], i.path])), '--'];
}

/** The `X` item's extras as one word, checked again here: only PEP 508 names, bounded, ever reach pip's `[...]`. */
function extrasWord(extras: readonly string[]): string {
  if (extras.length === 0 || extras.length > DEFAULT_TEST_EXTRAS.length + MAX_PROJECT_TEST_EXTRAS || !extras.every((e) => PYTHON_EXTRA_NAME.test(e))) {
    throw new Error('A test run\'s extras must be 1 to ' + (DEFAULT_TEST_EXTRAS.length + MAX_PROJECT_TEST_EXTRAS) + ' valid Python extra names (PEP 508).');
  }
  return extras.join(',');
}

/**
 * The shell text that builds the environment. It consumes its positional parameters up to and
 * including `--` (see {@link pythonEnvArgs}) and leaves, for the adapter's own text that follows:
 *   ch_out   the report directory;
 *   PATH     with the environment's bin directory first when one was made, so the adapter's
 *            `python3 -m pytest`, and a tool that starts `python3` or `pip3` itself
 *            (license_finder), runs the environment's interpreter; unchanged when the project
 *            declares nothing to install (the image's own python3, as before);
 *   and `$ch_out/pyenv.failed` exists when anything failed to install.
 */
export function pythonEnvScript(o: { systemSite: boolean }): string {
  const venv = o.systemSite ? 'python3 -m venv --system-site-packages "$HOME/pyenv"' : 'python3 -m venv "$HOME/pyenv"';
  return [
    'ch_out=$1; shift',
    'ch_env=',
    `: > "$ch_out/${PYENV_LOG}"`,
    'if [ "$#" -gt 0 ] && [ "$1" != -- ]; then',
    '  export PIP_NO_CACHE_DIR=1 PIP_PROGRESS_BAR=off PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1',
    `  if ${venv} >> "$ch_out/${PYENV_LOG}" 2>&1; then ch_env=1; PATH="$HOME/pyenv/bin:$PATH"; export PATH; else printf '%s\\n' 'python3 -m venv' >> "$ch_out/${PYENV_FAILED}"; fi`,
    'fi',
    'while [ "$#" -ge 2 ] && [ "$1" != -- ]; do',
    '  ch_k=$1; ch_p=$2; shift 2',
    '  [ -n "$ch_env" ] || continue',
    '  case $ch_k in',
    `    r) ( cd -- "$(dirname -- "$ch_p")" && python3 -m pip install -r "$(basename -- "$ch_p")" ) >> "$ch_out/${PYENV_LOG}" 2>&1 || printf 'pip install -r %s\\n' "$ch_p" >> "$ch_out/${PYENV_FAILED}" ;;`,
    `    p) python3 -m pip install -e "$ch_p" >> "$ch_out/${PYENV_LOG}" 2>&1 || printf 'pip install -e %s\\n' "$ch_p" >> "$ch_out/${PYENV_FAILED}" ;;`,
    `    P) python3 -m pip install -e "$ch_p[${TEST_EXTRAS}]" >> "$ch_out/${PYENV_LOG}" 2>&1 || printf 'pip install -e %s[${TEST_EXTRAS}]\\n' "$ch_p" >> "$ch_out/${PYENV_FAILED}" ;;`,
    `    X) ch_x=$1; shift; python3 -m pip install -e "$ch_p[$ch_x]" >> "$ch_out/${PYENV_LOG}" 2>&1 || printf 'pip install -e %s[%s]\\n' "$ch_p" "$ch_x" >> "$ch_out/${PYENV_FAILED}" ;;`,
    '  esac',
    'done',
    '[ "$#" -gt 0 ] && shift',
  ].join('\n');
}

/**
 * The whole command for execShell: the positional parameters (each one quoted word: a file name
 * from the repository never becomes shell syntax), the environment, then `body`, the adapter's
 * own text, which must not start anything after a failed install.
 */
export function pythonEnvCommand(o: { systemSite: boolean }, reportDir: string, items: readonly PythonInstallItem[], body: string): string {
  return `set -- ${pythonEnvArgs(reportDir, items).map(shellQuote).join(' ')}\n${pythonEnvScript(o)}\n${body}`;
}

export interface PythonEnvOutcome {
  /** The commands that failed (`pip install -r ./requirements.txt`), in order; empty when all succeeded. */
  failed: string[];
  /** pip's own error lines, for a message. */
  pipErrors: string;
  /** pip found no installable version ("from versions: none") with the index reachable: the packages it named ({@link noBuildForImage}); null when not. */
  noBuild?: string[] | null;
}

/** pip's "from versions: none" line, and the requirement's name in it. */
const NO_VERSIONS = /Could not find a version that satisfies the requirement ([A-Za-z0-9][A-Za-z0-9._-]*)[^\n]*\(from versions: none\)/g;
/** pip could not reach the index at all (measured, __fixtures__/mutmut3/install-fails: "Failed to establish a new connection"): then "from versions: none" says nothing about the image. */
const INDEX_UNREACHABLE = /Failed to establish a new connection|connection broken by|ProxyError|Could not fetch URL|Network is unreachable|Temporary failure in name resolution/;

/**
 * Owner ruling 2026-11-29 (decision 4). pip printed "from versions: none": it found no version it
 * can install in this image. Measured 2026-11-16 (bulletproof-process-knowledge-mcp): `onnxruntime`
 * 1.28.0 has wheels for manylinux (glibc), macOS and Windows only and no source distribution, and
 * the scanner image is Alpine (musl). The packages pip named (deduplicated, at most 5), possibly
 * none; null when the log has no such line, or when it shows the index was not reached (the same
 * line is printed then, so it would not say the image is the cause).
 */
export function noBuildForImage(log: string): string[] | null {
  if (!/\(from versions: none\)/.test(log) || INDEX_UNREACHABLE.test(log)) return null;
  return [...new Set([...log.matchAll(NO_VERSIONS)].map((m) => m[1]))].slice(0, 5);
}

/**
 * pip's own words from its log: every `ERROR:` line, the `×` lines of a failed build, and the
 * first lines of the build's own output between `[N lines of output]` and `[end of output]`
 * (measured, pip 25.0.1: "ERROR: No matching distribution found for x==9.9.9"; for a setup.py
 * that exits: "× python setup.py egg_info did not run successfully." and its output). The last
 * lines of the log when it has none of these.
 */
export function pipErrorSummary(log: string, max = 600): string {
  const lines = log.split(/\r?\n/);
  const picked: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i].trim();
    if (/^ERROR:/.test(l) || /^×/.test(l)) picked.push(l);
    if (/\[\d+ lines? of output\]$/.test(l)) {
      for (let j = i + 1; j < lines.length && j <= i + 3 && !/\[end of output\]/.test(lines[j]); j++) {
        if (lines[j].trim()) picked.push(lines[j].trim());
      }
    }
  }
  return scrubDiagnostic((picked.length > 0 ? [...new Set(picked)] : lines.filter((l) => l.trim()).slice(-5).map((l) => l.trim())).join(' | '), max);
}

async function readTail(p: string, bytes: number): Promise<string> {
  try {
    const text = await readFile(p, 'utf-8');
    return text.length > bytes ? text.slice(-bytes) : text;
  } catch {
    return '';
  }
}

/** What the environment step left in `reportDir`. */
export async function readPythonEnvOutcome(reportDir: string): Promise<PythonEnvOutcome> {
  const failed = (await readTail(path.join(reportDir, PYENV_FAILED), 16 * 1024)).split('\n').map((l) => l.trim()).filter(Boolean);
  const log = await readTail(path.join(reportDir, PYENV_LOG), PYENV_LOG_READ_BYTES);
  return { failed, pipErrors: failed.length > 0 ? pipErrorSummary(log) : '', noBuild: failed.length > 0 ? noBuildForImage(log) : null };
}

/**
 * The project's dependencies could not be installed, so `notDone` ("its tests were NOT run"): a
 * failed result naming the commands and pip's own errors. Never a clean pass, never findings made
 * from import errors.
 */
export function pythonInstallFailedResult(scanner: string, notDone: string, outcome: PythonEnvOutcome, startTime: number): ScannerResult {
  const noBuild = outcome.noBuild
    ? ` No build of ${outcome.noBuild.length > 0 ? scrubDiagnostic(outcome.noBuild.join(', '), 300) : 'a required package'} exists for this image (Alpine/musl): `
      + 'pip found no version it can install here ("from versions: none"), as for a package published only as glibc (manylinux), macOS or Windows wheels; '
      + 'the same is printed for a package the index does not have at all. A scan with this image cannot install it.'
    : '';
  return {
    scanner,
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error: `pip could not install the project's declared dependencies (${scrubDiagnostic(outcome.failed.join('; '), 300)}), so ${notDone}.${noBuild} ` +
      `pip reported: ${outcome.pipErrors || 'nothing (see the step output)'}`,
  };
}
