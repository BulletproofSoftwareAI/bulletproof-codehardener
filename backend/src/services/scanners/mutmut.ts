/**
 * mutmut 3.x, the version in the scanner image (3.8.1, measured 2026-11-15 in scanner-extended).
 *
 * ── Why the old driver never ran (measured) ───────────────────────────────────
 * It drove mutmut 2.x: `mutmut run --paths-to-mutate=src --no-progress --CI; mutmut results`.
 * mutmut 3.8.1 has no such options: `Error: No such option '--paths-to-mutate'.` (exit 2), and
 * `mutmut results` then printed nothing the 2.x parser read ("killed: N"), so every Python repo
 * got "mutmut reported no mutants". Its interface, read from the installed package
 * (mutmut/__main__.py, configuration.py, stats.py) and checked by live runs:
 *  - no CLI option for what to mutate: the configuration is `[tool.mutmut]` in pyproject.toml,
 *    else `[mutmut]` in setup.cfg, read from the working directory when mutmut is imported (even
 *    `--help` fails without a guessable source directory). `source_paths` (list), `also_copy`,
 *    `do_not_mutate` (globs ending in `.py` or `*`), `use_git_change_detection`, ...;
 *  - `mutmut run [--max-children N]` copies the source paths, `tests/`, `test/`, `test*.py`,
 *    setup.cfg and pyproject.toml into `./mutants/` and runs pytest there, in its own process;
 *    the tests see nothing else of the project unless `also_copy` names it (alsoCopyFor);
 *  - `mutmut results --all true` prints `    <mutant>: <status>` for every mutant, statuses
 *    killed, survived, timeout, suspicious, "no tests", skipped, "caught by type check",
 *    "check was interrupted by user", "not checked", segfault (stats.py status_by_exit_code);
 *  - `mutmut show <mutant>` prints `# <mutant>: <status>`, then a unified diff of the FUNCTION,
 *    headed `--- <file relative to the project>`, its `@@ -a,b` counted from the function's
 *    `def` line (line 1);
 *  - tests that cannot run: `BadTestExecutionCommandsException: Failed to run pytest with args`,
 *    exit 1, and `results` prints nothing; an interrupt (SIGINT) prints "Aborted!" and leaves
 *    the unchecked mutants "not checked".
 *
 * ── Where it runs ────────────────────────────────────────────────────────────
 * One repo-runner step (repository code: the project's tests, once per mutant). It installs the
 * project's declared dependencies into a virtual environment first (python-env.ts, shared with
 * pytest), then copies the runner's working copy of the target into that step's own home and
 * runs mutmut THERE: the configuration this driver appends to `setup.cfg` and the `mutants/` tree
 * are written in that copy, never in the scanner's /scan-target and never in the runner's
 * working copy that later steps of the scan use. A committed `mutants/` or `.mutmut-cache` is
 * removed in the copy first, so a planted state cannot answer for a run. A project with its own
 * `[tool.mutmut]` / `[mutmut]` section keeps it; nothing is appended then.
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'fs';
import { readFile } from 'fs/promises';
import path from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { extendedImageGate } from './extended-image.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { repoCodeGate } from './repo-code.js';
import { installedNote, planTestInstall, pythonEnvCommand, pythonInstallFailedResult, readPythonEnvOutcome, requirementsCapLeftOut, subdirRequirementsCapLeftOut } from './python-env.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('mutmut', command, options);
const logger = createLogger('scanner-mutmut');

const SCAN_TARGET = '/scan-target';
/** `mutmut run` is interrupted (SIGINT: it keeps what it checked) after this long. */
export const MUTMUT_RUN_SECONDS = 1200;
/** The whole step: the dependency install, the run, and the reads after it. */
export const MUTMUT_STEP_TIMEOUT_MS = (MUTMUT_RUN_SECONDS + 900) * 1000;
/** Parallel mutant workers. mutmut's default is os.cpu_count(), which ignores the runner's CPU limit. */
export const MUTMUT_MAX_CHILDREN = 2;
/** Survived mutants located (one `mutmut show` each) and reported as findings. */
export const MAX_SURVIVOR_FINDINGS = 20;

/** A path this driver writes into a mutmut configuration: plain names only, nothing INI or a glob could read otherwise. */
const SAFE_PATH = /^[A-Za-z0-9_][A-Za-z0-9_.-]*(\/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$/;
/** Never mutated: test code inside a source path. */
const DO_NOT_MUTATE = ['*/tests/*', '*/test/*', '*test_*.py', '*_test.py', '*conftest.py'];
/** What mutmut 3.8.1 copies into `mutants/` by itself (configuration.py `also_copy`), besides the source paths. */
const MUTMUT_COPIES = new Set(['tests', 'test', 'setup.cfg', 'pyproject.toml']);
/** Never copied into `mutants/`: mutmut's own state, version control, installed packages and caches. */
const NOT_COPIED = /^(mutants|\.mutmut-cache|\.git|node_modules|venv|\.venv|site-packages|__pycache__|\.tox|\.nox|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.hypothesis)$/;
/** A top-level name this driver writes as one `also_copy` line: nothing INI reads as a comment, a key or a continuation. */
const COPY_SAFE = /^[A-Za-z0-9_.][A-Za-z0-9_.+@-]*$/;
/** Directories that are never source to mutate. */
const NOT_SOURCE = /^(tests?|testing|docs?|examples?|scripts|mutants|build|dist|site-packages|node_modules|venv|env|__pycache__)$/i;

type Status = 'killed' | 'survived' | 'timeout' | 'suspicious' | 'no tests' | 'skipped' | 'caught by type check' |
  'check was interrupted by user' | 'not checked' | 'segfault';
const STATUSES: readonly Status[] = ['killed', 'survived', 'timeout', 'suspicious', 'no tests', 'skipped', 'caught by type check',
  'check was interrupted by user', 'not checked', 'segfault'];

function mutationScoreToSeverity(score: number): Severity {
  if (score < 30) return 'high';
  if (score < 70) return 'medium';
  return 'low';
}

/** A test file as the old probe matched it: `test_*.py`, `*_test.py`, `tests.py`. */
const isTestName = (base: string) => /^test_.*\.py$/.test(base) || /_test\.py$/.test(base) || base === 'tests.py';
const baseOf = (rel: string) => rel.slice(rel.lastIndexOf('/') + 1);

/**
 * The Python test files among the scan's file listing (`rels`, target-relative), at any depth,
 * outside venv/ and .venv/ (the old probe's `-not -path` terms). The old probe was
 * `find -maxdepth 4`: measured 2026-11-15 in the scanner image, a project whose only test is
 * tests/unit/core/models/test_mod.py (depth 5) printed 0 lines, so it got the HIGH finding "No
 * Python test files found for mutation testing".
 */
export function pythonTestFilesIn(rels: readonly string[]): string[] {
  return rels.filter((r) => isTestName(baseOf(r)) && !r.split('/').slice(0, -1).some((d) => d === 'venv' || d === '.venv'));
}

/**
 * The `.py` files among `rels`, at any depth, outside hidden, venv and node_modules directories (the
 * old probe's `-not -path` terms). The old probe was `find -maxdepth 3`: measured 2026-11-15, for
 * src/company/pkg/mod.py (a src layout one package deeper) it listed only scripts/tool.py, so
 * there was "No Python source to mutate"; mutmut 3.8.1 given `source_paths = src` mutated
 * src/company/pkg/mod.py (it walks a source path at any depth, mutmut/utils/file_utils.py).
 */
export function pythonSourceFilesIn(rels: readonly string[]): string[] {
  return rels.filter((r) => r.endsWith('.py') && !r.split('/').some((seg) => seg.startsWith('.') || seg === 'venv' || seg === 'node_modules'));
}

const isTestFile = (n: string) => /^test_.*\.py$/.test(n) || /_test\.py$/.test(n) || n === 'tests.py' || n === 'conftest.py';

/**
 * What to mutate, from the target's `.py` files (relative): `src` or `lib` when it holds Python
 * (mutmut's own guess looks at those first), else the top-level packages (directories with an
 * `__init__.py`, and `app/`), else the top-level modules. Tests, setup.py and tool scripts are not
 * source.
 */
export function sourcePathsFrom(pyFiles: readonly string[]): string[] {
  for (const d of ['src', 'lib']) if (pyFiles.some((f) => f.startsWith(`${d}/`))) return [d];
  const packages = new Set<string>();
  for (const f of pyFiles) {
    const parts = f.split('/');
    if (parts.length < 2 || !SAFE_PATH.test(parts[0]) || NOT_SOURCE.test(parts[0])) continue;
    if ((parts.length === 2 && parts[1] === '__init__.py') || parts[0] === 'app') packages.add(parts[0]);
  }
  if (packages.size > 0) return [...packages].sort();
  return pyFiles.filter((f) => !f.includes('/') && SAFE_PATH.test(f) && !isTestFile(f)
    && !['setup.py', 'noxfile.py', 'fabfile.py', 'manage.py'].includes(f)).sort();
}

/** `glob` as mutmut matches it (fnmatch: `*` spans `/`). */
const fnmatchRe = (glob: string): RegExp => {
  const body = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${body}$`);
};
const DO_NOT_MUTATE_RES = DO_NOT_MUTATE.map(fnmatchRe);
const inPaths = (rel: string, paths: readonly string[]) => paths.some((p) => rel === p || rel.startsWith(`${p}/`));
const isTestCode = (rel: string) => isTestFile(baseOf(rel)) || rel.split('/').slice(0, -1).some((d) => d === 'tests' || d === 'test');

/**
 * mutmut prints, after it generates the mutants, `done in 96ms (2 files mutated, 2 ignored, 0
 * unmodified)` (mutmut 3.8.1, measured): `ignored` are the files of the source paths that
 * `do_not_mutate` (or `only_mutate`) set aside, copied unmutated. null when the line is not there.
 */
export function ignoredFileCount(runLog: string): number | null {
  const m = /\((\d+) files mutated, (\d+) ignored, (\d+) unmodified\)/.exec(runLog);
  return m ? Number(m[2]) : null;
}

/**
 * What this run left out by default. `rels`: the scan's file listing; `sourcePaths` and `ownConfig`
 * as the driver configured mutmut; `survived`/`shown`: the survived mutants and how many of them
 * were handed to `mutmut show` for findings.
 */
export function mutmutLeftOut(o: {
  rels: readonly string[]; truncated: boolean; sourcePaths: readonly string[]; ownConfig: boolean; runLog: string; survived: number; shown: number;
}): LeftOutByDefault[] {
  const lowerBound = o.truncated ? ' The file inventory was cut at its limit, so the count is a lower bound.' : '';
  const py = o.rels.filter((r) => r.endsWith('.py'));
  const ignored = ignoredFileCount(o.runLog);
  const dnmRule = {
    rule: 'mutmut.do-not-mutate',
    what: `Python files inside the source paths (${o.sourcePaths.join(', ')}) that are test code (${DO_NOT_MUTATE.join(' ')}): mutmut copies them unmutated. `
      + 'The count is mutmut\'s own ("N ignored").',
    why: 'Mutating the tests themselves would measure nothing about the code under test.',
    source: 'the adapter: DO_NOT_MUTATE in backend/src/services/scanners/mutmut.ts, written as do_not_mutate into the [mutmut] section it appends to setup.cfg',
  };
  return leftOutList(
    o.ownConfig ? null : leftOutFiles({
      rule: 'mutmut.source-paths',
      what: `Python files outside the source paths the driver chose (${o.sourcePaths.join(', ')}: src/ or lib/ when it holds Python, else the top-level packages, `
        + 'else the top-level modules), other than test code: no mutant is made in them. Counted in the scan\'s file inventory, which lists no '
        + `untracked file under node_modules, venv, build, dist and the other directories of its file-inventory entries.${lowerBound}`,
      countKind: 'partial',
      why: 'Tests, docs, examples, scripts, setup.py and tool files are not the code the tests are meant to verify.',
      source: 'the adapter: sourcePathsFrom and NOT_SOURCE in backend/src/services/scanners/mutmut.ts (the project has no [tool.mutmut]/[mutmut] configuration of its own)',
    }, py, (r) => !inPaths(r, o.sourcePaths) && !isTestCode(r)),
    o.ownConfig ? null : ignored === null
      ? leftOutUncounted({ ...dnmRule, what: `${dnmRule.what} Not counted: mutmut did not print that line in this run.` }, 'files')
      : leftOutCounted(dnmRule, ignored, 'files', py.filter((r) => inPaths(r, o.sourcePaths) && DO_NOT_MUTATE_RES.some((re) => re.test(r)))),
    leftOutUncounted({
      rule: 'mutmut.decorated-functions',
      what: 'Functions with a decorator other than one @staticmethod or @classmethod (route handlers, @property, @lru_cache, ...): mutmut makes no mutant in them. '
        + 'Not counted: mutmut does not report how many it passed over.',
      why: 'mutmut\'s own rule: a decorator runs when the function is defined, so copying the function for its mutants could have side effects or break the import.',
      source: 'the tool\'s own default: mutmut 3.8.1 mutation/file_mutation.py (measured: an @functools.lru_cache function got no mutant)',
    }, 'functions'),
    leftOutByCap({
      rule: 'mutmut.result-cap',
      what: `Survived mutants past the first ${MAX_SURVIVOR_FINDINGS}: mutmut reported ${o.survived} survived, ${o.shown} were located with \`mutmut show\` for findings. `
        + 'The mutation score counts every mutant.',
      why: 'Bounds the `mutmut show` calls and the findings one mutation run adds to a scan; the score already says how many survived.',
      source: `the adapter: MAX_SURVIVOR_FINDINGS (${MAX_SURVIVOR_FINDINGS}) in backend/src/services/scanners/mutmut.ts`,
    }, o.survived, o.shown, 'mutants'),
    requirementsCapLeftOut('mutmut', SCAN_TARGET, [''], 'the tests ran without what those files declare'),
    subdirRequirementsCapLeftOut('mutmut', SCAN_TARGET, 'the tests ran without what those files declare'),
  ) ?? [];
}

/** The project configures mutmut itself (`[tool.mutmut]` in pyproject.toml, `[mutmut]` in setup.cfg). */
export function hasOwnMutmutConfig(root: string): boolean {
  const read = (f: string) => { try { return String(readFileSync(path.join(root, f), 'utf-8')); } catch { return ''; } };
  return /^\s*\[tool\.mutmut\]\s*$/m.test(read('pyproject.toml')) || /^\s*\[mutmut\]\s*$/m.test(read('setup.cfg'));
}

/** The `[mutmut]` section this driver appends to setup.cfg in its copy of the project. */
export function mutmutConfig(sourcePaths: readonly string[], alsoCopy: readonly string[]): string {
  const list = (key: string, values: readonly string[]) => (values.length === 0 ? [] : [`${key} =`, ...values.map((v) => `    ${v}`)]);
  return [
    '[mutmut]',
    ...list('source_paths', sourcePaths),
    ...list('also_copy', alsoCopy),
    ...list('do_not_mutate', DO_NOT_MUTATE),
    // A fresh copy with no earlier run: git change detection has nothing to compare.
    'use_git_change_detection = false',
    '',
  ].join('\n');
}

/**
 * What the tests need in `mutants/` besides what mutmut copies: every other top-level file and
 * directory of the project, from the scan's file listing (`rels`, target-relative).
 *
 * mutmut runs the tests inside `mutants/`, which holds only the source paths, `tests/`, `test/`,
 * `test*.py`, setup.cfg, pyproject.toml and what `also_copy` names. The driver used to name the
 * root conftest.py, pytest.ini, tox.ini and the top-level directories that hold test files, so a
 * test that reads anything else of its project found nothing there. Measured 2026-11-16, 0.2.2
 * full scans, both suites green under plain pytest:
 *   bulletproof-event-router  tests/runtime/_load.py loads runtime/bridge-daemon.py:
 *     FileNotFoundError: ... '/tmp/ch-home-LAEFmp/mutmut-work/mutants/runtime/bridge-daemon.py'
 *   bulletproof-docs-portal   tests/test_version.py reads CHANGELOG.md:
 *     FileNotFoundError: ... '/tmp/ch-home-oIOBoB/mutmut-work/mutants/CHANGELOG.md'
 * and mutmut stopped with "failed to collect stats. runner returned 1" before any mutant.
 * Checked against mutmut 3.8.1 in the scanner image (`--network none`, the driver's own step) on a
 * project whose tests read VERSION.txt and data/limits.json: without the two `also_copy` lines,
 * FileNotFoundError and 5 mutants "not checked"; with them, 4 killed and 1 survived.
 * Not copied: the source paths (mutmut copies and mutates them), what mutmut copies itself,
 * {@link NOT_COPIED}, and a name {@link COPY_SAFE} does not accept.
 */
export function alsoCopyFor(rels: readonly string[], sourcePaths: readonly string[]): string[] {
  const out = new Set<string>();
  for (const r of rels) {
    const first = r.split('/')[0];
    if (first === '.' || first === '..' || !COPY_SAFE.test(first) || NOT_COPIED.test(first) || MUTMUT_COPIES.has(first)) continue;
    if (sourcePaths.some((p) => p === first || p.startsWith(`${first}/`))) continue;
    out.add(first);
  }
  return [...out].sort();
}

/** The step's own text, after the environment (python-env.ts). */
export function mutmutStepBody(): string {
  return [
    'if [ -e "$ch_out/pyenv.failed" ]; then exit 0; fi',
    'ch_work="$HOME/mutmut-work"',
    'if ! cp -a . "$ch_work" 2> "$ch_out/copy.err"; then printf \'%s\\n\' copy > "$ch_out/mutmut.failed"; exit 0; fi',
    'cd "$ch_work" || exit 0',
    // A committed state must not answer for this run.
    'rm -rf mutants .mutmut-cache',
    'if [ -s "$ch_out/mutmut.cfg" ]; then { printf \'\\n\'; cat "$ch_out/mutmut.cfg"; } >> setup.cfg; fi',
    // The run's own seconds: the image's timeout (BusyBox) exits with mutmut's status, never 124
    // (measured), so the time is how a run cut at the limit is told from one that failed.
    'ch_t0=$(date +%s)',
    `timeout -s INT -k 30 ${MUTMUT_RUN_SECONDS} python3 -m mutmut run --max-children ${MUTMUT_MAX_CHILDREN} > "$ch_out/run.log" 2>&1`,
    'echo "$?" > "$ch_out/run.status"',
    'echo "$(( $(date +%s) - ch_t0 ))" > "$ch_out/run.seconds"',
    'python3 -m mutmut results --all true > "$ch_out/results.txt" 2>> "$ch_out/run.log"',
    `sed -n 's/^ *\\([^ ]*\\): survived$/\\1/p' "$ch_out/results.txt" | head -n ${MAX_SURVIVOR_FINDINGS} > "$ch_out/survivors.txt"`,
    'mkdir -p "$ch_out/show"; ch_i=0',
    'while IFS= read -r ch_m; do ch_i=$((ch_i + 1)); python3 -m mutmut show "$ch_m" > "$ch_out/show/$ch_i.diff" 2>&1; done < "$ch_out/survivors.txt"',
    // The tests could not run: pytest's own words, once, outside mutmut (which hides them unless debug=true).
    // Measured: when the clean run fails, `results` lists every mutant as "not checked".
    'if ! grep -qv \': not checked$\' "$ch_out/results.txt"; then python3 -m pytest -x -q --no-header -p no:cacheprovider --ignore=mutants > "$ch_out/pytest-check.log" 2>&1; fi',
    'exit 0',
  ].join('\n');
}

export interface MutantLocation { mutant: string; file: string; line: number | null; removed: string; added: string }

/** `mutmut results --all true`: mutant -> status. */
export function parseResults(text: string): Map<string, Status> {
  const out = new Map<string, Status>();
  for (const raw of text.split('\n')) {
    const m = /^\s+(\S+): (.+?)\s*$/.exec(raw);
    if (m && (STATUSES as readonly string[]).includes(m[2])) out.set(m[1], m[2] as Status);
  }
  return out;
}

/** The function a mutant name belongs to: `pkg.mod.x_total__mutmut_3` -> total; `pkg.mod.xǁCartǁadd__mutmut_1` -> Cart.add. */
export function functionOfMutant(mutant: string): { cls: string | null; fn: string } | null {
  const last = mutant.split('.').pop() ?? '';
  const method = /^xǁ([^ǁ]+)ǁ(.+)__mutmut_\d+$/.exec(last);
  if (method) return { cls: method[1], fn: method[2] };
  const fn = /^x_(.+)__mutmut_\d+$/.exec(last);
  return fn ? { cls: null, fn: fn[1] } : null;
}

/**
 * Where a survived mutant is, from `mutmut show`: the file from the diff's `---` line, and the line
 * of the first changed line, counted from the function's `def` line in the original file (the
 * diff numbers the function from 1). Checked against the file's text; when it does not match, the
 * removed line is looked for in the file after the `def`, else the line is unknown.
 */
export function locateMutant(show: string, source: string | null): MutantLocation | null {
  const lines = show.split('\n');
  const head = /^# (\S+): /.exec(lines[0] ?? '');
  const fileLine = lines.find((l) => l.startsWith('--- '));
  if (!head || !fileLine) return null;
  const mutant = head[1];
  const file = fileLine.slice(4).trim();
  const hunkAt = lines.findIndex((l) => /^@@ -\d+/.test(l));
  let offset = hunkAt >= 0 ? Number(/^@@ -(\d+)/.exec(lines[hunkAt])![1]) - 1 : 0;
  let removed = '';
  let added = '';
  for (const l of lines.slice(hunkAt + 1)) {
    if (l.startsWith('-') && !removed) { removed = l.slice(1); continue; }
    if (l.startsWith('+') && !added) { added = l.slice(1); continue; }
    if (removed) continue;
    if (l.startsWith(' ')) offset++;
  }
  if (source === null || !removed.trim()) return { mutant, file, line: null, removed, added };
  const src = source.split('\n');
  const f = functionOfMutant(mutant);
  let defLine = -1;
  if (f) {
    const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    let from = 0;
    if (f.cls) from = Math.max(0, src.findIndex((l) => new RegExp(`^\\s*class\\s+${esc(f.cls!)}\\b`).test(l)));
    const def = new RegExp(`^\\s*(async\\s+)?def\\s+${esc(f.fn)}\\s*\\(`);
    defLine = src.findIndex((l, i) => i >= from && def.test(l));
  }
  if (defLine >= 0) {
    const at = defLine + offset;
    if (src[at] !== undefined && src[at].trim() === removed.trim()) return { mutant, file, line: at + 1, removed, added };
    const found = src.findIndex((l, i) => i >= defLine && l.trim() === removed.trim());
    if (found >= 0) return { mutant, file, line: found + 1, removed, added };
  }
  return { mutant, file, line: null, removed, added };
}

async function readOr(p: string): Promise<string> {
  try { return await readFile(p, 'utf-8'); } catch { return ''; }
}

/** The last line of mutmut's own output that says why it stopped (an exception, "Failed to run clean test", "Aborted!"). */
function whyStopped(runLog: string): string {
  const lines = runLog.split(/[\r\n]+/).map((l) => l.trim()).filter(Boolean);
  const why = lines.filter((l) => /Exception|Error|Failed to run|Aborted!|Stopping early/.test(l)).slice(-1)[0];
  return scrubDiagnostic(why ?? lines.slice(-1)[0] ?? '', 400);
}

/** pytest's own error lines (`E   ModuleNotFoundError: ...`, `ImportError while loading conftest ...`). */
function pytestErrors(log: string): string {
  const picked = log.split('\n').map((l) => l.trim()).filter((l) => /^E\s|^ImportError|^ERROR|Error:/.test(l));
  return scrubDiagnostic([...new Set(picked)].slice(0, 4).join(' | '), 500);
}

/**
 * pytest's closing line (`473 passed, 1 skipped, 7 warnings in 23.90s`, `1 failed, 51 passed in
 * 14.43s`), without the time: `green` when it counts no failure and no error. null when the log has none.
 */
export function pytestOutcome(log: string): { counts: string; green: boolean } | null {
  for (const raw of log.split('\n').reverse()) {
    const m = /^=*\s*((?:\d+ [a-z]+(?:, )?)+) in [\d.]+s\b/.exec(raw.trim());
    if (m) return { counts: m[1], green: /\bpassed\b/.test(m[1]) && !/\b(failed|errors?)\b/.test(m[1]) };
  }
  return null;
}

/**
 * The test that stopped mutmut's own run of the suite, from its log: pytest's `FAILED <test>` or
 * `ERROR <test>` line, and the exception line above it (pytest shortens the one on the summary line).
 */
export function mutmutFailingTest(runLog: string): string {
  const lines = runLog.split(/[\r\n]+/).map((l) => l.trim());
  const at = lines.findIndex((l) => /^(FAILED|ERROR) \S/.test(l));
  if (at < 0) return '';
  const test = lines[at].replace(/ - .*$/, '').replace(/^(FAILED|ERROR) /, '');
  const why = lines.slice(0, at).reverse().find((l) => /^(E\s+)?[\w.]*(Error|Exception|Failed|Exit|Interrupt): \S/.test(l));
  return `${test}${why ? ` (${scrubDiagnostic(why.replace(/^E\s+/, ''), 300)})` : ''}`.slice(0, 500);
}

/** mutmut 3's own refusal of a project whose code is imported as `src.<module>` (stats.py record_trampoline_hit). */
const SRC_PACKAGE = /Failed trampoline hit\. Module name starts with `src\.`/;

export async function runMutmut(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check prerequisites — need Python files and tests
    const hasPyFiles = existsSync(`${SCAN_TARGET}/setup.py`) ||
      existsSync(`${SCAN_TARGET}/pyproject.toml`) ||
      existsSync(`${SCAN_TARGET}/requirements.txt`);

    if (!hasPyFiles) {
      return {
        scanner: 'mutmut',
        success: true,
        skipped: true,
        skipReason: 'no_python_project',
        skipHint: 'No setup.py, pyproject.toml, or requirements.txt found — mutmut requires a Python project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Not a Python project',
      };
    }

    // The gates read the scan's one file walk, at any depth (pythonTestFilesIn, pythonSourceFilesIn).
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'mutmut',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The search for Python test files failed (the scan\'s file walk), so whether this project has tests is unknown. mutmut was NOT run.',
      };
    }
    const truncated = listing.status === 'truncated';
    const rels = listing.paths.filter((p) => p.startsWith(`${SCAN_TARGET}/`)).map((p) => p.slice(SCAN_TARGET.length + 1));
    const tests = pythonTestFilesIn(rels);
    // A walk cut at its limit that shows no test proves nothing: mutmut then decides.
    if (tests.length === 0 && !truncated) {
      findings.push({
        ruleId: 'MUTATION-002',
        severity: 'high',
        title: 'No Python test files found for mutation testing',
        description: 'No Python test files (test_*.py, *_test.py) were found. ' +
          'Without tests, mutation testing cannot validate code quality. ' +
          'AI-generated Python code without tests has high risk of undetected logic bugs.',
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Add unit tests using pytest or unittest.',
        metadata: { mutationScore: 0, reason: 'no-tests' },
      });

      return {
        scanner: 'mutmut',
        success: true,
        findings,
        duration: Date.now() - startTime,
        rawOutput: 'No Python test files found',
      };
    }

    const ownConfig = hasOwnMutmutConfig(SCAN_TARGET);
    const sourcePaths = sourcePathsFrom(pythonSourceFilesIn(rels));
    if (!ownConfig && sourcePaths.length === 0) {
      return {
        scanner: 'mutmut',
        success: true,
        skipped: true,
        // A listing cut at its limit that shows no source proves nothing: unknown, not "nothing to mutate".
        skipReason: truncated ? 'analysis_incomplete' : 'no_matching_files',
        skipHint: truncated
          ? 'The file inventory was cut at its limit before it showed Python source to mutate, so what to mutate is unknown. mutmut was NOT run.'
          : 'No Python source to mutate (looked for src/, lib/, top-level packages and modules other than tests and setup.py)',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Python source files found to mutate',
      };
    }

    // The project's tests need its dependencies (python-env.ts), installed with pip, which ships
    // only in the opt-in scanner-extended image: without them every mutant's test run fails on
    // an import, which is not mutation testing. A project that declares nothing needs no pip.
    const install = planTestInstall(SCAN_TARGET, { extras: _jobData.pythonTestExtras });
    if (install.length > 0) {
      const notInImage = extendedImageGate('mutmut', startTime);
      if (notInImage) return notInImage;
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('mutmut', startTime);
    if (notOptedIn) return notOptedIn;

    return await withScanTempDir('mutmut', async (dir) => {
      const outDir = claimRepoCodeScratch('mutmut', dir);
      const alsoCopy = alsoCopyFor(rels, sourcePaths);
      writeFileSync(path.join(outDir, 'mutmut.cfg'), ownConfig ? '' : mutmutConfig(sourcePaths, alsoCopy), { mode: 0o600 });

      await execAsync(pythonEnvCommand({ systemSite: true }, outDir, install, mutmutStepBody()),
        { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: MUTMUT_STEP_TIMEOUT_MS });

      const env = await readPythonEnvOutcome(outDir);
      if (env.failed.length > 0) return pythonInstallFailedResult('mutmut', 'mutation testing did NOT run', env, startTime);
      if (existsSync(path.join(outDir, 'mutmut.failed'))) {
        return { scanner: 'mutmut', success: false, findings: [], duration: Date.now() - startTime,
          error: `The project could not be copied for mutmut, so mutation testing did NOT run: ${scrubDiagnostic((await readOr(path.join(outDir, 'copy.err'))).trim(), 300)}` };
      }

      const runStatus = (await readOr(path.join(outDir, 'run.status'))).trim();
      const runLog = await readOr(path.join(outDir, 'run.log'));
      const statuses = parseResults(await readOr(path.join(outDir, 'results.txt')));
      const count = (s: Status) => [...statuses.values()].filter((v) => v === s).length;
      const where = ownConfig ? 'the paths the project\'s own mutmut configuration names' : sourcePaths.join(', ');

      // Which of the two it is, in plain words (measured 2026-11-16, 0.2.2 full scans). The step runs
      // the suite once more outside mutmut (pytest-check.log) when no mutant was judged:
      //  - red there too: the project's own tests do not pass in the runner (bulletproof-compliance:
      //    `ModuleNotFoundError: No module named 'fastapi'`), and mutmut needs a passing suite;
      //  - green there (bulletproof-runtime-security: `473 passed, 1 skipped`): the suite fails only
      //    as mutmut runs it. Its message was "failed to collect stats. runner returned 1" alone;
      //    the test that failed (it parses app/*.py and met mutmut's instrumented copy) was not named.
      // Owner ruling 2026-11-29 (decision 1): red there too is an incomplete skip (the pytest scanner
      // reports those tests); green there stays a failed scanner, so a fault of this driver (2a: the
      // copy lacked project files) stays visible. No outcome line to read is not evidence of either:
      // a failed scanner.
      const cannotRun = async (): Promise<ScannerResult> => {
        const checkLog = await readOr(path.join(outDir, 'pytest-check.log'));
        const pytestSaid = pytestErrors(checkLog);
        const outside = pytestOutcome(checkLog);
        const failing = mutmutFailingTest(runLog);
        if (outside !== null && !outside.green) {
          return {
            scanner: 'mutmut', success: true, skipped: true, skipReason: 'analysis_incomplete',
            skipHint: `The project's own tests do not pass in the runner (pytest: ${scrubDiagnostic(outside.counts, 200)}), and mutmut needs a passing suite, `
              + `so mutation testing did NOT run (mutmut exit ${scrubDiagnostic(runStatus || 'unknown', 20)}). The pytest scanner reports the failing tests. The result is unknown, not clean. `
              + `mutmut reported: ${whyStopped(runLog)}${pytestSaid ? `. pytest reported: ${pytestSaid}` : ''}`,
            findings: [], duration: Date.now() - startTime, rawOutput: runLog.slice(-2000),
          };
        }
        const which = outside === null ? ''
          : ` The suite passes on its own (pytest: ${outside.counts}) and fails only as mutmut runs it${failing ? `: ${failing}` : ''}. `
            + 'mutmut runs the tests in its own copy of the project (mutants/), against its instrumented version of the source, and more than once in one process; '
            + 'a test that reads the source as text, or that cannot run twice in one process, fails there.';
        return {
          scanner: 'mutmut', success: false, findings: [], duration: Date.now() - startTime,
          error: `mutmut could not run the project's tests (exit ${runStatus || 'unknown'}), so mutation testing did NOT run.${which} ` +
            `mutmut reported: ${whyStopped(runLog)}${pytestSaid ? `. pytest reported: ${pytestSaid}` : ''}`,
          rawOutput: runLog.slice(-2000),
        };
      };
      // A run cut at the time limit. Measured with mutmut 3.8.1 and the image's BusyBox timeout (a
      // limit of a few seconds, 2026-11-15): cut during its stats run it exits 1 with "failed to
      // collect stats. runner returned 2" and every mutant "not checked"; cut while testing mutants
      // it prints "Stopping..." and exits 0. Neither says "Aborted!", and timeout's own status is
      // mutmut's, so the run's seconds tell it. Any other non-zero exit before a mutant was judged
      // means the project's tests did not run (BadTestExecutionCommandsException).
      const runSeconds = Number((await readOr(path.join(outDir, 'run.seconds'))).trim());
      const cutByTime = Number.isFinite(runSeconds) && runSeconds >= MUTMUT_RUN_SECONDS;
      const aborted = cutByTime || /Aborted!/.test(runLog);
      const stoppedBy = cutByTime ? `the ${MUTMUT_RUN_SECONDS} s limit` : whyStopped(runLog);
      // Measured: the suite ran, but no test reached a mutated function. mutmut 3.8.1 mutates no
      // decorated function other than a staticmethod/classmethod (file_mutation.py), so a project
      // whose code is all route handlers (`@app.get`) ends here, exit 1.
      const noTestReaches = /Stopping early, because/.test(runLog);
      // Measured (bulletproof-a2a-gateway, src/__init__.py, tests do `from src import audit`): mutmut 3.8.1
      // takes src/ for a directory ON the import path and stops at its own assertion when a mutated
      // function's module is `src.<name>`. No setting changes that; the suite itself is green.
      const srcPackage = SRC_PACKAGE.test(runLog);
      const srcPackageHint = 'mutmut 3 cannot test a project whose code is imported as `src.<module>` (src/ is itself the package): '
        + 'it stopped at its own check, "Failed trampoline hit. Module name starts with `src.`, which is invalid". '
        + 'Mutation testing did not happen. The result is unknown, not clean.';
      const noTestHint = `mutmut found no test that runs any mutated function in ${where} (mutmut 3 does not mutate decorated functions, such as route handlers): ` +
        `${whyStopped(runLog)}. The result is unknown, not clean.`;
      const toolLimit = (): ScannerResult => ({
        scanner: 'mutmut', success: true, skipped: true, skipReason: 'analysis_incomplete',
        skipHint: srcPackage ? srcPackageHint : noTestHint,
        findings: [], duration: Date.now() - startTime, rawOutput: runLog.slice(-2000),
      });

      if (statuses.size === 0) {
        if (noTestReaches || srcPackage) return toolLimit();
        if (runStatus !== '0' && !aborted) return cannotRun();
        return {
          scanner: 'mutmut', success: true, skipped: true, skipReason: 'analysis_incomplete',
          skipHint: aborted
            ? `mutmut was stopped at the ${MUTMUT_RUN_SECONDS} s limit before it generated any mutant. The result is unknown, not clean.`
            : `mutmut generated no mutants in ${where}, so mutation testing did not happen. The result is unknown, not clean.`,
          findings: [], duration: Date.now() - startTime, rawOutput: runLog.slice(-2000),
        };
      }

      const killed = count('killed') + count('caught by type check');
      const survived = count('survived');
      const timeout = count('timeout');
      const suspicious = count('suspicious');
      const noTests = count('no tests');
      const segfault = count('segfault');
      const unchecked = count('not checked') + count('check was interrupted by user');
      const skippedMutants = count('skipped');
      // A mutant whose tests time out or crash is detected (mutmut's own reading of timeouts).
      // A suspicious one is not counted as detected; a mutant no test runs is not detected.
      const detected = killed + timeout + segfault;
      const judged = detected + survived + suspicious + noTests;
      const totalMutants = statuses.size;

      if (judged === 0) {
        if (noTestReaches || srcPackage) return toolLimit();
        if (runStatus !== '0' && !aborted) return cannotRun();
        return {
          scanner: 'mutmut', success: true, skipped: true, skipReason: 'analysis_incomplete',
          skipHint: `mutmut generated ${totalMutants} mutant(s) but checked none (${unchecked} not checked, ${skippedMutants} skipped): ${cutByTime ? `stopped at ${stoppedBy}` : stoppedBy}. ` +
            'The mutation score is unknown, not 0%.',
          findings: [], duration: Date.now() - startTime, rawOutput: runLog.slice(-2000),
        };
      }

      const overallScore = Math.round((detected / judged) * 100);

      const showDir = path.join(outDir, 'show');
      const shows: string[] = [];
      try {
        const files = readdirSync(showDir).filter((f) => /^\d+\.diff$/.test(f)).sort((a, b) => parseInt(a) - parseInt(b));
        for (const f of files) shows.push(await readOr(path.join(showDir, f)));
      } catch { /* no survivor was shown */ }

      for (const show of shows) {
        const loc0 = locateMutant(show, null);
        if (!loc0 || statuses.get(loc0.mutant) !== 'survived') continue;
        // The scanner's /scan-target holds the same files as the copy mutmut ran in.
        const rel = path.posix.normalize(loc0.file);
        const safe = !rel.startsWith('..') && !path.isAbsolute(rel);
        const source = safe ? await readOr(path.join(SCAN_TARGET, rel)) : '';
        const loc = locateMutant(show, source === '' ? null : source) ?? loc0;
        findings.push({
          ruleId: 'MUTATION-002',
          severity: mutationScoreToSeverity(overallScore),
          title: `Survived mutant in ${loc.file}${loc.line !== null ? `:${loc.line}` : ''}`,
          description: `A code mutation${loc.line !== null ? ` at line ${loc.line}` : ''} was not caught by any test: ` +
            `\`${loc.removed.trim()}\` changed to \`${loc.added.trim()}\` and every test still passed. ` +
            `Overall mutation score: ${overallScore}% (${detected}/${judged} detected). ` +
            'This indicates weak test assertions around this code path.',
          filePath: loc.file,
          lineNumber: loc.line,
          columnNumber: null,
          codeSnippet: show.split('\n').slice(1, 40).join('\n'),
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Add a test that fails when ${loc.line !== null ? `line ${loc.line} of ` : ''}${loc.file} changes this way.`,
          metadata: {
            mutantId: loc.mutant,
            overallMutationScore: overallScore,
            totalKilled: killed,
            totalMutants,
          },
        });
      }

      // A low score with no survivor to point at (every undetected mutant has no test, or is suspicious).
      if (overallScore < 70 && findings.length === 0) {
        findings.push({
          ruleId: 'MUTATION-002',
          severity: mutationScoreToSeverity(overallScore),
          title: `Low mutation score: ${overallScore}% (${detected}/${judged} mutants detected)`,
          description: `The overall mutation score is ${overallScore}%, below the recommended 70% threshold: ` +
            `${survived} survived, ${noTests} had no test that runs them, ${suspicious} were suspicious.`,
          filePath: null,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: `Killed: ${killed}\nSurvived: ${survived}\nTimeout: ${timeout}\nSuspicious: ${suspicious}\nNo tests: ${noTests}`,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: 'Improve test assertions to catch more logic changes. Focus on boundary conditions and edge cases.',
          metadata: { mutationScore: overallScore, killed, survived, suspicious, noTests, timeout, totalMutants },
        });
      }

      logger.info({ overallScore, totalMutants, killed, survived, unchecked, findingsCount: findings.length }, 'mutmut scan completed');

      const summary = { totalMutants, killed, survived, timeout, suspicious, noTests, segfault, skipped: skippedMutants, unchecked, score: overallScore };
      return {
        scanner: 'mutmut',
        success: true,
        findings,
        duration: Date.now() - startTime,
        // Interrupted at the time limit, or stopped: what was checked is reported, and the run is not complete.
        ...(unchecked > 0
          ? {
              skipped: true,
              skipReason: 'analysis_incomplete' as const,
              skipHint: `mutmut checked ${totalMutants - unchecked} of ${totalMutants} mutants before it stopped (${stoppedBy || `exit ${runStatus}`}); ` +
                'the score covers those only.',
            }
          : {}),
        rawOutput: JSON.stringify(summary),
        evidence: {
          leftOut: mutmutLeftOut({ rels, truncated, sourcePaths, ownConfig, runLog, survived, shown: Math.min(survived, MAX_SURVIVOR_FINDINGS) }),
          checksPerformed: [
            'Python mutation testing',
            'Test quality validation via mutation score',
            'Survived mutant identification',
          ],
          scanScope: `Mutation analysis of Python source in ${where}, ${totalMutants} mutants generated`,
          filesAnalyzed: undefined,
          rulesEvaluated: judged,
          configuration: `Mutation score: ${overallScore}%, Source: ${where}, mutmut 3 (${MUTMUT_MAX_CHILDREN} workers); installed first: ${installedNote(install)}`,
        },
      };
    });
  } catch (error) {
    logger.error({ error }, 'mutmut scan failed');
    return {
      scanner: 'mutmut',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
