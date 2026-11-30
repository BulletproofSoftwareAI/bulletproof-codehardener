/**
 * The mutmut 3.x driver, against outputs measured on 2026-11-15 with mutmut 3.8.1 in the
 * scanner-extended image (Python 3.12.16, pytest 9.1.1), run by this driver's own step text under
 * the repo-runner's conditions (`--read-only`, tmpfs /tmp and /scan-target, uid 20001):
 *   __fixtures__/mutmut3/class/            a src-layout package (pyproject `[project]`, installed
 *        editable): `total()` with a test that kills 6 of its 11 mutants, and a class `Cart`
 *        (5 of 7 killed). results.txt, the 7 `mutmut show` diffs, run.log, run.status (0), and
 *        the two source files (*.py.src).
 *   __fixtures__/mutmut3/tests-fail/       conftest.py imports a module nothing declares: run
 *        exit 1 (BadTestExecutionCommandsException), every mutant "not checked", pytest-check.log.
 *   __fixtures__/mutmut3/no-test-reaches/  a FastAPI app whose only function is a route handler
 *        (decorated, so not mutated): "Stopping early, because we could not find any test case".
 *   __fixtures__/mutmut3/install-fails/    the same app with no index reachable: pip's log.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, chmodSync, readdirSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { sourcePathsFrom, locateMutant, mutmutConfig, alsoCopyFor, parseResults, functionOfMutant, pytestOutcome, mutmutFailingTest } from './mutmut.js';

const FX = path.join(__dirname, '__fixtures__', 'mutmut3');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

const target = new Map<string, string>();
const shellCalls: Array<{ cmd: string; cwd?: string; cfg: string }> = [];
/** Which measured run the stand-in step reproduces: files copied into the step's report directory. */
let replay: string | null = null;
let replayEdit: ((dir: string) => void) | null = null;

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown) => typeof p === 'string' && (p === '/scan-target' || p.startsWith('/scan-target/'));
  const childNames = (p: string) => {
    const names = new Map<string, boolean>();
    for (const k of target.keys()) {
      if (!k.startsWith(`${p}/`)) continue;
      const rest = k.slice(p.length + 1).split('/');
      names.set(rest[0], names.get(rest[0]) === true || rest.length > 1);
    }
    return names;
  };
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? target.has(p) || childNames(p).size > 0 : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (inTarget(p)
      ? (() => { if (!target.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return target.get(p); })()
      : (actual.readFileSync as Function)(p, ...rest))) as typeof actual.readFileSync,
    readdirSync: ((p: string, opts?: { withFileTypes?: boolean }) => {
      if (!inTarget(p)) return (actual.readdirSync as Function)(p, opts);
      const names = childNames(p);
      if (names.size === 0) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return opts?.withFileTypes
        ? [...names].map(([name, dir]) => ({ name, isDirectory: () => dir, isFile: () => !dir }))
        : [...names.keys()];
    }) as typeof actual.readdirSync,
  };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) => (typeof p === 'string' && target.has(p) ? target.get(p) : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
  };
});

vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_adapter: string, cmd: string, opts: { cwd?: string } = {}) => {
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      shellCalls.push({ cmd, cwd: opts.cwd, cfg: readFileSync(path.join(dir, 'mutmut.cfg'), 'utf8') });
      if (replay) {
        const copy = (from: string, to: string) => {
          for (const e of readdirSync(from, { withFileTypes: true })) {
            if (e.isDirectory()) { mkdirSync(path.join(to, e.name), { recursive: true }); copy(path.join(from, e.name), path.join(to, e.name)); }
            else if (!e.name.endsWith('.src')) copyFileSync(path.join(from, e.name), path.join(to, e.name));
          }
        };
        copy(path.join(FX, replay), dir);
        replayEdit?.(dir);
      }
      return { stdout: '', stderr: '' };
    },
  };
});

// The gates read the scan's file walk: every file of the target.
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => ({ paths: [...target.keys()].sort(), status: 'ok' as const }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run(): Promise<ScannerResult> { const { runMutmut } = await import('./mutmut.js'); return runMutmut(job); }
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

/** The measured class fixture's files, as the scanner's /scan-target holds them. */
function classProject(): void {
  target.set('/scan-target/pyproject.toml', '[project]\nname = "calc"\nversion = "0.1.0"\n\n[tool.pytest.ini_options]\npythonpath = ["src"]\ntestpaths = ["tests"]\n');
  target.set('/scan-target/src/calc/__init__.py', '');
  target.set('/scan-target/src/calc/core.py', fx('class/core.py.src'));
  target.set('/scan-target/src/calc/shop.py', fx('class/shop.py.src'));
  target.set('/scan-target/tests/test_core.py', 'from calc.core import total\n');
  target.set('/scan-target/tests/test_shop.py', 'from calc.shop import Cart\n');
}

const bin = mkdtempSync(path.join(tmpdir(), 'ch-mutmut-pip-'));
writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
chmodSync(path.join(bin, 'pip3'), 0o755);
process.env.PATH = `${bin}:${process.env.PATH ?? ''}`;

beforeEach(() => {
  target.clear();
  shellCalls.length = 0;
  replay = null;
  replayEdit = null;
});

describe('reading mutmut 3.8.1', () => {
  it('results --all true: every mutant and its status', () => {
    const s = parseResults(fx('class/results.txt'));
    expect(s.size).toBe(18);
    expect([...s.values()].filter((v) => v === 'killed')).toHaveLength(11);
    expect(s.get('calc.shop.xǁCartǁslow_total__mutmut_2')).toBe('survived');
    expect([...parseResults(fx('tests-fail/results.txt')).values()]).toEqual(['not checked', 'not checked']);
  });

  it('a mutant name names its function, and a method its class', () => {
    expect(functionOfMutant('calc.core.x_total__mutmut_3')).toEqual({ cls: null, fn: 'total' });
    expect(functionOfMutant('calc.shop.xǁCartǁ__init____mutmut_1')).toEqual({ cls: 'Cart', fn: '__init__' });
  });

  it('a survivor\'s file and line come from `mutmut show` and the original file', () => {
    const core = fx('class/core.py.src');
    const shop = fx('class/shop.py.src');
    expect(locateMutant(fx('class/show/1.diff'), core)).toMatchObject({ file: 'src/calc/core.py', line: 3, removed: '    if discount > 50:', added: '    if discount >= 50:' });
    expect(locateMutant(fx('class/show/3.diff'), core)).toMatchObject({ line: 4, added: '        raise ValueError(None)' });
    // A method: the diff numbers the dedented method from 1; the file has it at line 12.
    expect(locateMutant(fx('class/show/6.diff'), shop)).toMatchObject({ file: 'src/calc/shop.py', line: 13 });
    expect(locateMutant(fx('class/show/7.diff'), shop)).toMatchObject({ line: 14 });
    // Without the file, or with a file that does not hold the line: the location is the file only.
    expect(locateMutant(fx('class/show/1.diff'), null)).toMatchObject({ file: 'src/calc/core.py', line: null });
    expect(locateMutant(fx('class/show/1.diff'), 'def total(prices, discount):\n    return 0\n')).toMatchObject({ line: null });
  });
});

describe('what the driver configures', () => {
  it('source paths: src/ or lib/, else top-level packages, else top-level modules; never tests or setup.py', () => {
    expect(sourcePathsFrom(['src/calc/core.py', 'tests/test_a.py'])).toEqual(['src']);
    expect(sourcePathsFrom(['app/main.py', 'pkg/__init__.py', 'tests/__init__.py', 'docs/conf.py'])).toEqual(['app', 'pkg']);
    expect(sourcePathsFrom(['calc.py', 'setup.py', 'conftest.py', 'test_calc.py'])).toEqual(['calc.py']);
    expect(sourcePathsFrom(['setup.py', 'tests/test_a.py'])).toEqual([]);
  });

  it('the [mutmut] section: source paths, what the tests need copied, test code never mutated, no git comparison', () => {
    const copy = alsoCopyFor(['conftest.py', 'pytest.ini', 'testing/test_x.py', 'tests/test_y.py', 'src/a/b.py', 'src/a/tests/test_z.py'], ['src']);
    expect(copy).toEqual(['conftest.py', 'pytest.ini', 'testing']);
    expect(mutmutConfig(['src'], copy)).toBe([
      '[mutmut]', 'source_paths =', '    src', 'also_copy =', '    conftest.py', '    pytest.ini', '    testing',
      'do_not_mutate =', '    */tests/*', '    */test/*', '    *test_*.py', '    *_test.py', '    *conftest.py',
      'use_git_change_detection = false', '',
    ].join('\n'));
  });
});

describe('what the tests find in mutants/ (measured 2026-11-16, 0.2.2 full scans)', () => {
  // bulletproof-event-router: tests/runtime/_load.py loads runtime/bridge-daemon.py (runtime/ has no
  // __init__.py, so it is not a source path). bulletproof-docs-portal: tests/test_version.py reads
  // CHANGELOG.md. Neither was copied, and mutmut stopped with FileNotFoundError before any mutant.
  it('every top-level file and directory of the project is copied, not only conftest.py, pytest.ini, tox.ini and test directories', () => {
    const eventRouter = ['app/__init__.py', 'app/main.py', 'runtime/bridge-daemon.py', 'tests/runtime/_load.py', 'tests/runtime/test_bridge_backfill.py',
      'requirements.txt', 'CHANGELOG.md', 'config.example/router.yaml', '.github/workflows/ci.yml', 'data/.gitkeep'];
    const copy = alsoCopyFor(eventRouter, ['app']);
    expect(copy).toContain('runtime');
    expect(copy).toContain('CHANGELOG.md');
    expect(copy).toEqual(['.github', 'CHANGELOG.md', 'config.example', 'data', 'requirements.txt', 'runtime']);
    expect(mutmutConfig(['app'], copy)).toContain('also_copy =\n    .github\n    CHANGELOG.md\n    config.example\n    data\n    requirements.txt\n    runtime\n');
  });

  it('never the source paths, what mutmut copies itself, its own state, VCS data, installed packages, or a name INI would read otherwise', () => {
    expect(alsoCopyFor(['app.py', 'pkg/__init__.py', 'tests/test_a.py', 'test/test_b.py', 'setup.cfg', 'pyproject.toml', 'mutants/app.py', '.mutmut-cache/x',
      '.git/config', 'node_modules/x/y.py', 'venv/bin/python', '.venv/pyvenv.cfg', '__pycache__/a.pyc', '.tox/x', '.pytest_cache/v',
      '#notes/a.txt', ';x', 'my dir/a.txt', 'a=b/c', 'README.md'], ['app.py', 'pkg'])).toEqual(['README.md']);
  });

  it('the adapter writes them into the [mutmut] section it appends', async () => {
    target.set('/scan-target/pyproject.toml', '[tool.pytest.ini_options]\npythonpath = ["."]\n');
    target.set('/scan-target/pkg/__init__.py', 'def double(x):\n    return x * 2\n');
    target.set('/scan-target/tests/test_pkg.py', 'from pkg import double\n');
    target.set('/scan-target/VERSION.txt', '1.2.3\n');
    target.set('/scan-target/data/limits.json', '{}\n');
    replay = 'tests-fail';
    await run();
    expect(shellCalls[0].cfg).toContain('also_copy =\n    VERSION.txt\n    data\n');
  });
});

describe('the mutmut adapter', () => {
  it('one repo-runner step: the environment, a private copy, the configuration, mutmut 3\'s own commands', async () => {
    classProject();
    replay = 'class';
    await run();
    expect(shellCalls).toHaveLength(1);
    const { cmd, cwd, cfg } = shellCalls[0];
    expect(cwd).toBe('/scan-target');
    expect(cmd).toMatch(/^set -- '[^']+' 'P' '\.' '--'\n/);
    expect(cmd).toContain('python3 -m venv --system-site-packages "$HOME/pyenv"');
    // mutmut runs in a copy in the step's home: the configuration and mutants/ are written there.
    const at = (s: string) => { const i = cmd.indexOf(s); expect(i, s).toBeGreaterThan(-1); return i; };
    expect(at('cp -a . "$ch_work"')).toBeLessThan(at('cd "$ch_work"'));
    expect(at('cd "$ch_work"')).toBeLessThan(at('rm -rf mutants .mutmut-cache'));
    expect(at('rm -rf mutants .mutmut-cache')).toBeLessThan(at('>> setup.cfg'));
    expect(at('>> setup.cfg')).toBeLessThan(at('python3 -m mutmut run --max-children 2'));
    expect(cmd).toContain('python3 -m mutmut results --all true');
    expect(cmd).toContain('python3 -m mutmut show "$ch_m"');
    // mutmut 2.x's options, which 3.8.1 rejects (measured: "No such option '--paths-to-mutate'").
    expect(cmd).not.toMatch(/--paths-to-mutate|--no-progress|--CI/);
    expect(cfg).toContain('source_paths =\n    src\n');
  });

  it('measured run: every survivor is a finding at its line; the score counts what mutmut judged', async () => {
    classProject();
    replay = 'class';
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.findings.map((f) => `${f.filePath}:${f.lineNumber}`)).toEqual([
      'src/calc/core.py:3', 'src/calc/core.py:3', 'src/calc/core.py:4', 'src/calc/core.py:4', 'src/calc/core.py:4',
      'src/calc/shop.py:13', 'src/calc/shop.py:14',
    ]);
    expect(r.findings[5].description).toContain('`time.sleep(0.5)` changed to `time.sleep(1.5)`');
    expect(JSON.parse(r.rawOutput!)).toMatchObject({ totalMutants: 18, killed: 11, survived: 7, unchecked: 0, score: 61 });
    expect(r.findings[0].severity).toBe('medium');
    expect(classify(r)).toBe('covered');
  });

  it('a project with its own [tool.mutmut] keeps it: nothing is appended', async () => {
    classProject();
    target.set('/scan-target/pyproject.toml', `${target.get('/scan-target/pyproject.toml')}\n[tool.mutmut]\nsource_paths = ["src"]\n`);
    replay = 'class';
    await run();
    expect(shellCalls[0].cfg).toBe('');
  });

  it('measured: the tests cannot import a dependency -> errored, quoting mutmut and pytest, no findings', async () => {
    target.set('/scan-target/pyproject.toml', '[tool.pytest.ini_options]\npythonpath = ["."]\n');
    target.set('/scan-target/pkg/__init__.py', 'def double(x):\n    return x * 2\n');
    target.set('/scan-target/tests/conftest.py', 'import missingdep  # noqa\n');
    target.set('/scan-target/tests/test_pkg.py', 'from pkg import double\n');
    replay = 'tests-fail';
    const r = await run();
    // Nothing to install (the pyproject.toml holds tool settings only): no environment.
    expect(shellCalls[0].cmd.split('\n')[0]).toMatch(/^set -- '[^']+' '--'$/);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('mutmut could not run the project\'s tests (exit 1), so mutation testing did NOT run');
    expect(r.error).toContain('BadTestExecutionCommandsException: Failed to run pytest');
    expect(r.error).toContain("E   ModuleNotFoundError: No module named 'missingdep'");
    expect(classify(r)).toBe('errored');
  });

  // The three below: real output of the 0.2.2 driver's step, 2026-11-16, in the scanner image.
  const smallProject = () => {
    target.set('/scan-target/pyproject.toml', '[tool.pytest.ini_options]\npythonpath = ["."]\n');
    target.set('/scan-target/pkg/__init__.py', 'def double(x):\n    return x * 2\n');
    target.set('/scan-target/tests/test_pkg.py', 'from pkg import double\n');
  };

  it('measured (bulletproof-runtime-security): the suite is green on its own and fails only under mutmut -> errored, naming the test and saying so', async () => {
    smallProject();
    replay = 'suite-green-outside';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('mutmut could not run the project\'s tests (exit 1), so mutation testing did NOT run.');
    expect(r.error).toContain('The suite passes on its own (pytest: 473 passed, 1 skipped, 7 warnings) and fails only as mutmut runs it: '
      + 'tests/test_audit_forwarder.py::test_af01_event_type_map_is_total_over_component_emits (Failed: non-literal emit event_type in behavioral_monitor.py:19149)');
    expect(r.error).toContain('a test that reads the source as text, or that cannot run twice in one process, fails there');
    expect(classify(r)).toBe('errored');
  });

  // Owner ruling 2026-11-29 (scanner-failures decision 1): a suite red on its own too is an incomplete
  // skip (the pytest scanner reports those tests); green on its own stays errored (the test above).
  it('measured (bulletproof-event-router, once runtime/ is copied): the project\'s own suite is red -> an incomplete skip saying mutmut needs a passing suite, not a failure', async () => {
    smallProject();
    replay = 'suite-red-outside';
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.error).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.skipHint).toContain('The project\'s own tests do not pass in the runner (pytest: 1 failed, 51 passed, 1 skipped), and mutmut needs a passing suite, '
      + 'so mutation testing did NOT run (mutmut exit 1). The pytest scanner reports the failing tests. The result is unknown, not clean.');
    expect(r.skipHint).toContain('mutmut reported: ');
    expect(r.skipHint).not.toContain('fails only as mutmut runs it');
    expect(classify(r)).toBe('gap');
  });

  it('no pytest closing line to read (the conftest import failed before one was printed): stays errored, never a skip', async () => {
    smallProject();
    replay = 'tests-fail';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(classify(r)).toBe('errored');
  });

  it('the project\'s own extras (decision 2) reach mutmut\'s install, and the evidence lists what was installed', async () => {
    classProject();
    replay = 'class';
    const { runMutmut } = await import('./mutmut.js');
    const r = await runMutmut({ ...job, pythonTestExtras: ['server'] } as ScanJobData);
    expect(shellCalls[0].cmd.split('\n')[0]).toMatch(/^set -- '[^']+' 'X' '\.' 'test,tests,testing,dev,server' '--'$/);
    expect(r.evidence?.configuration).toContain('installed first: -e .[test,tests,testing,dev,server]');
  });

  it('measured (bulletproof-a2a-gateway): code imported as src.<module> is mutmut 3\'s own limit -> unknown, not clean, not a failure', async () => {
    target.set('/scan-target/requirements.txt', 'fastapi==0.115.6\n');
    target.set('/scan-target/src/__init__.py', '');
    target.set('/scan-target/src/audit.py', 'def f():\n    return 1\n');
    target.set('/scan-target/tests/test_audit.py', 'from src import audit\n');
    replay = 'src-package';
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('mutmut 3 cannot test a project whose code is imported as `src.<module>`');
    expect(r.skipHint).toContain('Failed trampoline hit. Module name starts with `src.`, which is invalid');
    expect(r.skipHint).toContain('unknown, not clean');
    expect(r.findings).toEqual([]);
    expect(classify(r)).toBe('gap');
  });

  it('pytest\'s closing line and the failing test are read from the logs', () => {
    expect(pytestOutcome('...\n473 passed, 1 skipped, 7 warnings in 23.90s\n')).toEqual({ counts: '473 passed, 1 skipped, 7 warnings', green: true });
    expect(pytestOutcome('1 failed, 51 passed, 1 skipped in 14.55s')).toEqual({ counts: '1 failed, 51 passed, 1 skipped', green: false });
    expect(pytestOutcome('============ 1 error in 0.06s ============')).toEqual({ counts: '1 error', green: false });
    expect(pytestOutcome('no summary here')).toBeNull();
    expect(mutmutFailingTest('AssertionError: assert 401 == 200\n +  where 401 = x\n===== short test summary info =====\nFAILED tests/test_auth.py::test_correct_token_gets_200[bearer] - assert 401 =...\n'))
      .toBe('tests/test_auth.py::test_correct_token_gets_200[bearer] (AssertionError: assert 401 == 200)');
    expect(mutmutFailingTest('Aborted!')).toBe('');
  });

  it('measured: no test reaches a mutated function (route handlers are not mutated) -> unknown, not clean', async () => {
    target.set('/scan-target/requirements.txt', 'fastapi==0.115.6\nhttpx==0.28.1\n');
    target.set('/scan-target/app/__init__.py', '');
    target.set('/scan-target/app/main.py', 'from fastapi import FastAPI\n');
    target.set('/scan-target/tests/test_health.py', '');
    replay = 'no-test-reaches';
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('does not mutate decorated functions');
    expect(r.skipHint).toContain('Stopping early, because we could not find any test case for any mutant');
    expect(classify(r)).toBe('gap');
  });

  it('measured: the dependencies cannot be installed -> errored, quoting pip; mutmut never ran', async () => {
    target.set('/scan-target/requirements.txt', 'fastapi==0.115.6\nhttpx==0.28.1\n');
    target.set('/scan-target/app/__init__.py', '');
    target.set('/scan-target/tests/test_health.py', '');
    replay = 'install-fails';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('pip install -r ./requirements.txt');
    expect(r.error).toContain('ERROR: No matching distribution found for fastapi==0.115.6');
    expect(r.error).toContain('mutation testing did NOT run');
  });

  it('stopped at the time limit (inline: the measured results with the last 4 mutants "not checked"): reported, and incomplete', async () => {
    classProject();
    replay = 'class';
    replayEdit = (dir) => {
      const lines = readFileSync(path.join(dir, 'results.txt'), 'utf8').trimEnd().split('\n');
      const edited = lines.map((l, i) => (i >= lines.length - 4 ? l.replace(/: \w+$/, ': not checked') : l));
      writeFileSync(path.join(dir, 'results.txt'), `${edited.join('\n')}\n`);
      writeFileSync(path.join(dir, 'run.log'), 'Aborted!\n');
      writeFileSync(path.join(dir, 'run.status'), '1\n');
    };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('mutmut checked 14 of 18 mutants before it stopped (Aborted!)');
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it('the default image (no pip) with something to install: the loud tool_not_installed skip, nothing run', async () => {
    classProject();
    const saved = process.env.PATH;
    process.env.PATH = mkdtempSync(path.join(tmpdir(), 'ch-mutmut-nopip-'));
    try {
      const r = await run();
      expect(r.skipReason).toBe('tool_not_installed');
      expect(r.skipHint).toContain('pip3');
      expect(shellCalls).toHaveLength(0);
    } finally {
      process.env.PATH = saved;
    }
  });
});
