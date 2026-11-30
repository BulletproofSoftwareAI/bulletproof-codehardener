/**
 * hypothesis installs the project's declared dependencies, in the repo-runner step that runs its suite
 * (the same one step as pytest.ts: python-env.ts).
 *
 * Measured 2026-11-15 in chiso-scanner-extended:0.2.2 (built from release/0.2.2: Python 3.12.16, pytest
 * 9.1.1, Hypothesis 6.170.15 brought in by schemathesis, pip 26.3 system / 25.0.1 in the step's venv) and
 * confirmed for two fixtures in codehardener-scanner-extended:local (0.2.1, Hypothesis 6.170.14), under
 * the repo-runner's conditions as a plain `docker run --rm` (`--read-only`, tmpfs /tmp and /scan-target
 * holding a copy of the fixture, uid 20001; `--network none`, except the runs that install from PyPI,
 * which had the default network). Fixtures in `__fixtures__/hypothesis-deps/`:
 *  - `old-module-import.stdout`: the old `python3 -m pytest -x --tb=short -q 2>/dev/null || true`, with
 *    `toolz==1.0.0` in requirements.txt and `from toolz import unique` at the top of the property test:
 *    `ModuleNotFoundError: No module named 'toolz'`, `1 error`, 0 tests ran;
 *  - `old-lazy-import.stdout`: the same, with the import in the test's body: Hypothesis reports the
 *    ModuleNotFoundError as `Failing test case: test_unique_has_no_duplicates(xs=[], ...)`, which the
 *    adapter made a HIGH "Property test failure";
 *  - `toolz-installed.stdout`: the new step on that fixture: pip installs toolz-1.0.0 and `2 passed`;
 *  - `pip-no-such-package.log`: the step's pyenv.log for `no-such-package-codehardener-zz==9.9.9`
 *    (pyenv.failed: `pip install -r ./requirements.txt`; pytest never started, no pytest.exit);
 *  - `midrun-internal-error.stdout`: a pytest_runtest_logreport hook that raises after the second of
 *    three tests: `2 passed in 0.08s`, exit 3; the third test never ran;
 *  - `conftest-import-error.stdout`: a conftest.py importing an UNDECLARED module: the ImportError is on
 *    stderr (which the old command dropped), no summary, exit 4;
 *  - `usage-error.stdout`: `addopts = --no-such-option` in pytest.ini: stderr only, exit 4.
 * Also measured, not as fixtures: `hypothesis==6.140.0` in requirements.txt was installed into the
 * venv and the tests ran on it (`2 passed`, one asserting the version; the old command ran the image's
 * 6.170.15 and that test failed); `pyyaml` declared is already in the image (6.0.3): `1 passed` with
 * and without the install; a property test under build/ and one in a directory holding pyvenv.cfg were
 * not run (`1 passed`, tests/ only), as pytest.ts measured for pytest's defaults.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';

const FX = path.join(__dirname, '__fixtures__', 'hypothesis-deps');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** /scan-target does not exist on the host: its files. */
const target = new Map<string, string>();
const shellCalls: Array<{ cmd: string; cwd?: string; timeout?: number }> = [];
/** What the step "does": writes into its report directory, returns its stdout. */
let onShell: (cmd: string, dir: string) => string = () => '';
let listing: string[] = [];

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown): p is string => typeof p === 'string' && (p === '/scan-target' || p.startsWith('/scan-target/'));
  const isDir = (p: string) => [...target.keys()].some((k) => k.startsWith(`${p}/`));
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? target.has(p) || isDir(p) : actual.existsSync(p)),
    statSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.statSync as Function)(p, ...rest);
      if (!target.has(p) && !isDir(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return { isFile: () => target.has(p), isDirectory: () => !target.has(p) };
    }) as typeof actual.statSync,
    readFileSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.readFileSync as Function)(p, ...rest);
      if (!target.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return target.get(p);
    }) as typeof actual.readFileSync,
    readdirSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.readdirSync as Function)(p, ...rest);
      const names = new Set<string>();
      for (const k of target.keys()) if (k.startsWith(`${p}/`)) names.add(k.slice(p.length + 1).split('/')[0]);
      if (names.size === 0) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return [...names];
    }) as typeof actual.readdirSync,
  };
});

vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_adapter: string, cmd: string, opts: { cwd?: string; timeout?: number } = {}) => {
      shellCalls.push({ cmd, cwd: opts.cwd, timeout: opts.timeout });
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      return { stdout: onShell(cmd, dir), stderr: '' };
    },
  };
});

vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => ({ paths: listing.map((r) => `/scan-target/${r}`), status: 'ok' as const }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run() { const { runHypothesis } = await import('./hypothesis.js'); return runHypothesis(job); }

/** The step ran pytest to the end with this exit status and printed `stdout`. */
const pytestRan = (stdout: string, exit: number) => (_cmd: string, dir: string) => {
  writeFileSync(path.join(dir, 'pytest.exit'), `${exit}\n`);
  return stdout;
};

const realPath = process.env.PATH;
/** pip3 on PATH: the scanner-extended image (the gate looks for it). */
function withPip(): void {
  const bin = mkdtempSync(path.join(tmpdir(), 'ch-hyp-pip-'));
  writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
  chmodSync(path.join(bin, 'pip3'), 0o755);
  process.env.PATH = bin;
}

beforeEach(() => {
  target.clear();
  shellCalls.length = 0;
  onShell = () => '';
  listing = ['tests/test_prop.py', 'requirements.txt'];
  withPip();
});
afterEach(() => { process.env.PATH = realPath; });

describe('hypothesis: the project\'s declared dependencies are installed, in the step that runs the suite', () => {
  it('requirements.txt: one step, the venv, pip install -r before pytest; pytest\'s stderr kept, nothing swallowed', async () => {
    target.set('/scan-target/requirements.txt', 'hypothesis\ntoolz==1.0.0\n');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const r = await run();
    expect(shellCalls).toHaveLength(1);
    const { cmd, cwd, timeout } = shellCalls[0];
    expect(cwd).toBe('/scan-target');
    expect(timeout).toBe(600_000);
    expect(cmd).toMatch(/^set -- '[^']+' 'r' '\.\/requirements\.txt' '--'\n/);
    expect(cmd).toContain('python3 -m venv --system-site-packages "$HOME/pyenv"');
    expect(cmd).not.toContain('--break-system-packages');
    expect(cmd.indexOf('python3 -m pip install -r')).toBeGreaterThan(0);
    expect(cmd.indexOf('python3 -m pip install -r')).toBeLessThan(cmd.indexOf('python3 -m pytest'));
    expect(cmd).toContain('if [ -e "$ch_out/pyenv.failed" ]; then exit 0; fi\npython3 -m pytest -x --tb=short -q 2>&1\n');
    expect(cmd).not.toContain('2>/dev/null');
    expect(cmd).not.toContain('|| true');
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.evidence?.configuration).toContain('installed first: -r ./requirements.txt');
  });

  it('a pyproject.toml project: installed editable with its test extras', async () => {
    listing = ['calc.py', 'tests/test_prop.py', 'pyproject.toml'];
    target.set('/scan-target/pyproject.toml', '[project]\nname = "calc"\ndependencies = ["toolz==1.0.0"]\n\n[project.optional-dependencies]\ntest = ["hypothesis"]\n');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const r = await run();
    expect(shellCalls[0].cmd).toMatch(/^set -- '[^']+' 'P' '\.' '--'\n/);
    expect(r.evidence?.configuration).toContain('installed first: -e .[test,tests,testing,dev]');
    expect(r.skipped).toBeUndefined();
  });

  it('the project names more extras (owner ruling 2026-11-29, decision 2): installed with the defaults', async () => {
    listing = ['calc.py', 'tests/test_prop.py', 'pyproject.toml'];
    target.set('/scan-target/pyproject.toml', '[project]\nname = "calc"\ndependencies = ["toolz==1.0.0"]\n\n[project.optional-dependencies]\ntest = ["hypothesis"]\n');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const { runHypothesis } = await import('./hypothesis.js');
    const r = await runHypothesis({ ...job, pythonTestExtras: ['server'] } as ScanJobData);
    expect(shellCalls[0].cmd).toMatch(/^set -- '[^']+' 'X' '\.' 'test,tests,testing,dev,server' '--'\n/);
    expect(r.evidence?.configuration).toContain('installed first: -e .[test,tests,testing,dev,server]');
  });

  it('a failed install is a failed result that quotes pip; what the step printed never becomes a finding', async () => {
    target.set('/scan-target/requirements.txt', 'hypothesis\nno-such-package-codehardener-zz==9.9.9\n');
    onShell = (_cmd, dir) => {
      writeFileSync(path.join(dir, 'pyenv.failed'), 'pip install -r ./requirements.txt\n');
      writeFileSync(path.join(dir, 'pyenv.log'), fx('pip-no-such-package.log'));
      // Inline: the old run's output (a ModuleNotFoundError as a "counterexample"), as if it had been printed.
      return fx('old-lazy-import.stdout');
    };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('pip install -r ./requirements.txt');
    expect(r.error).toContain('ERROR: No matching distribution found for no-such-package-codehardener-zz==9.9.9');
    expect(r.error).toContain('its property tests were NOT run');
  });

  it('without pip (the default image) and something to install: the loud skip, no step started', async () => {
    target.set('/scan-target/requirements.txt', 'hypothesis\ntoolz==1.0.0\n');
    process.env.PATH = mkdtempSync(path.join(tmpdir(), 'ch-hyp-nopip-'));
    const r = await run();
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain('pip3');
    expect(shellCalls).toEqual([]);
  });

  it('nothing to install (hypothesis only in a PEP 735 group): no pip needed, the image\'s python3 runs the suite', async () => {
    listing = ['tests/test_prop.py', 'pyproject.toml'];
    target.set('/scan-target/pyproject.toml', '[dependency-groups]\ntest = ["hypothesis"]\n');
    process.env.PATH = mkdtempSync(path.join(tmpdir(), 'ch-hyp-nopip-'));
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const r = await run();
    expect(shellCalls).toHaveLength(1);
    expect(shellCalls[0].cmd).toMatch(/^set -- '[^']+' '--'\n/);
    expect(r.evidence?.configuration).toContain('installed first: nothing');
    expect(r.skipped).toBeUndefined();
  });
});

describe('hypothesis: the old run\'s output, measured (why the install is needed)', () => {
  it('a dependency imported in a property test\'s body, not installed: Hypothesis "fails" it, and that read as a HIGH property violation', async () => {
    // What the adapter makes of that output when it is printed: this is what an uninstalled
    // dependency produced. With the install, the same fixture prints `toolz-installed.stdout`.
    target.set('/scan-target/requirements.txt', 'hypothesis\ntoolz==1.0.0\n');
    onShell = pytestRan(fx('old-lazy-import.stdout'), 1);
    const before = await run();
    expect(before.findings.map((f) => f.ruleId)).toEqual(['HYPOTHESIS-COUNTEREXAMPLE']);
    expect(before.findings[0].codeSnippet).toContain('ModuleNotFoundErro');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    expect((await run()).findings).toEqual([]);
  });

  it('imported at module level: a collection error, 0 tests ran (a gap, not a result)', async () => {
    target.set('/scan-target/requirements.txt', 'hypothesis\ntoolz==1.0.0\n');
    onShell = pytestRan(fx('old-module-import.stdout'), 2);
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('pytest ran 0 tests (1 error(s) during collection)');
    expect(r.skipHint).toContain('pytest exited with code 2 (interrupted, usually by a collection error)');
  });
});

describe('hypothesis: what `2>/dev/null || true` hid', () => {
  beforeEach(() => { target.set('/scan-target/requirements.txt', 'hypothesis\n'); });

  it('exit 3 after `2 passed` (an INTERNALERROR mid-run, the third test never ran): incomplete, not clean', async () => {
    onShell = pytestRan(fx('midrun-internal-error.stdout'), 3);
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('pytest ran 2 test(s) but did not finish the session');
    expect(r.skipHint).toContain('pytest exited with code 3 (an internal error in pytest or one of its plugins)');
    expect(r.skipHint).toContain('INTERNALERROR> RuntimeError: logreport broke');
  });

  it('the same summary with exit 0 is a clean run (control)', async () => {
    onShell = pytestRan(fx('midrun-internal-error.stdout'), 0);
    const r = await run();
    expect(r.skipped).toBeUndefined();
  });

  it('a conftest.py that fails to import (stderr only, exit 4): the error quotes pytest, not "(none)"', async () => {
    onShell = pytestRan(fx('conftest-import-error.stdout'), 4);
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('pytest exited with code 4');
    expect(r.error).toContain("E   ModuleNotFoundError: No module named 'toolz'");
  });

  it('a usage error in pytest.ini (stderr only, exit 4): the error quotes pytest', async () => {
    onShell = pytestRan(fx('usage-error.stdout'), 4);
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('unrecognized arguments: --no-such-option');
  });
});

describe('hypothesis: the dependency check reads the files the install reads', () => {
  for (const [file, text] of [
    ['requirements/test.txt', 'hypothesis==6.170.15\n'],
    ['dev-requirements.txt', 'hypothesis\n'],
    ['setup.cfg', '[options.extras_require]\ntest = hypothesis\n'],
  ] as const) {
    it(`hypothesis declared only in ${file}: the suite runs (it was skipped as no_property_tests)`, async () => {
      listing = ['tests/test_prop.py', file];
      target.set(`/scan-target/${file}`, text);
      if (file === 'setup.cfg') target.set('/scan-target/pyproject.toml', '[build-system]\nrequires = ["setuptools"]\n');
      onShell = pytestRan(fx('toolz-installed.stdout'), 0);
      const r = await run();
      expect(r.skipReason).toBeUndefined();
      expect(shellCalls).toHaveLength(1);
      if (file !== 'setup.cfg') expect(shellCalls[0].cmd).toContain(`'r' './${file}'`);
    });
  }

  it('declared nowhere: no_property_tests (control)', async () => {
    target.set('/scan-target/requirements.txt', 'toolz==1.0.0\n');
    expect((await run()).skipReason).toBe('no_property_tests');
    expect(shellCalls).toEqual([]);
  });
});

describe('hypothesis: what the run leaves out by default (evidence.leftOut)', () => {
  it('pytest\'s collection defaults, counted in the file listing (measured: build/ and a venv dir were not run)', async () => {
    listing = ['tests/test_prop.py', 'build/test_built.py', 'myenv/pyvenv.cfg', 'myenv/test_env.py', 'requirements.txt'];
    target.set('/scan-target/requirements.txt', 'hypothesis\n');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const r = await run();
    const byRule = Object.fromEntries((r.evidence?.leftOut ?? []).map((e) => [e.rule, e]));
    expect(byRule['hypothesis.norecursedirs-default']).toMatchObject({ count: 1, examples: ['build/test_built.py'] });
    expect(byRule['hypothesis.virtualenv-dirs']).toMatchObject({ count: 1, examples: ['myenv/test_env.py'] });
    expect(byRule['hypothesis.requirements-file-cap']).toBeUndefined();
  });

  it('requirements files past the cap of 12: counted and named', async () => {
    target.set('/scan-target/requirements.txt', 'hypothesis\n');
    for (let i = 1; i <= 12; i++) target.set(`/scan-target/requirements/r${String(i).padStart(2, '0')}.txt`, 'toolz\n');
    onShell = pytestRan(fx('toolz-installed.stdout'), 0);
    const r = await run();
    const cap = (r.evidence?.leftOut ?? []).find((e) => e.rule === 'hypothesis.requirements-file-cap');
    expect(cap).toMatchObject({ count: 1, unit: 'files', examples: ['requirements/r12.txt'] });
    expect(cap?.what).toContain('the property tests ran without what those files declare');
    expect(shellCalls[0].cmd).not.toContain('r12.txt');
  });
});
