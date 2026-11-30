/**
 * pytest installs the project's declared dependencies, in the repo-runner step that runs its suite.
 *
 * Measured 2026-11-15 in the scanner-extended image (Python 3.12.16, pip 25.0.1 from ensurepip in a
 * venv, pytest 9.1.1, pytest-json-report 1.5.0), under the repo-runner's conditions (`--read-only`,
 * tmpfs /tmp and /scan-target, uid 20001):
 *  - the old three steps: pip fell back to a user install in the first step's HOME, and the pytest
 *    step (another HOME) failed with `ModuleNotFoundError: No module named 'fastapi'` loading conftest;
 *  - the new single step (python-env.ts) on the same fixture (requirements.txt: fastapi, httpx;
 *    tests/conftest.py imports fastapi.testclient): `1 passed`, report exitcode 0;
 *  - `__fixtures__/python-env/pip-no-such-package.log` and `pip-setup-py-fails.log`: pip's own output
 *    for a requirement the index does not have and for a setup.py that exits;
 *  - `pytest-internal-error.json` / `.stdout`: a conftest hook that raises -> exit code 3, total 0.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, chmodSync, realpathSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import { pipErrorSummary, planTestInstall, pythonEnvCommand, shellQuote, isInstallableProject } from './python-env.js';

const FX = path.join(__dirname, '__fixtures__', 'python-env');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** /scan-target does not exist on the host: its files for the adapter-level tests. */
const target = new Map<string, string>();
const shellCalls: Array<{ cmd: string; cwd?: string }> = [];
let onShell: (cmd: string, dir: string) => string = () => '';

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown) => typeof p === 'string' && p.startsWith('/scan-target');
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? target.has(p) || [...target.keys()].some((k) => k.startsWith(`${p}/`)) : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (inTarget(p)
      ? (() => { if (!target.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return target.get(p); })()
      : (actual.readFileSync as Function)(p, ...rest))) as typeof actual.readFileSync,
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
    execShell: async (_adapter: string, cmd: string, opts: { cwd?: string } = {}) => {
      shellCalls.push({ cmd, cwd: opts.cwd });
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      return { stdout: onShell(cmd, dir), stderr: '' };
    },
  };
});

// The gates read the scan's file walk: a Python file and a test file exist.
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => ({ paths: ['/scan-target/app/main.py', '/scan-target/tests/test_a.py'], status: 'ok' as const }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run() { const { runPytest } = await import('./pytest.js'); return runPytest(job); }

/** pip3 on PATH: the scanner-extended image (the gate looks for it). */
function withPip(): void {
  const bin = mkdtempSync(path.join(tmpdir(), 'ch-pytest-pip-'));
  writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
  chmodSync(path.join(bin, 'pip3'), 0o755);
  process.env.PATH = `${bin}:${process.env.PATH ?? ''}`;
}

beforeEach(() => {
  target.clear();
  shellCalls.length = 0;
  onShell = () => '';
});

describe('python-env: what a test run installs', () => {
  const dir = (files: Record<string, string>) => {
    const d = mkdtempSync(path.join(tmpdir(), 'ch-pyenv-plan-'));
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(d, f)), { recursive: true });
      writeFileSync(path.join(d, f), text);
    }
    return d;
  };

  it('requirements files at the root and in requirements/, requirements.txt first; constraints are not installed', () => {
    const d = dir({ 'requirements.txt': 'fastapi\n', 'requirements-dev.txt': 'pytest\n', 'requirements/test.txt': 'httpx\n', 'constraints.txt': 'x<2\n', 'requirements.in': 'fastapi\n' });
    expect(planTestInstall(d)).toEqual([
      { kind: 'requirements', path: './requirements.txt' },
      { kind: 'requirements', path: './requirements-dev.txt' },
      { kind: 'requirements', path: './requirements/test.txt' },
    ]);
  });

  it('a pyproject.toml that declares a project, a setup.py, or setup.cfg metadata with a pyproject.toml: the project itself, with its test extras', () => {
    expect(planTestInstall(dir({ 'pyproject.toml': '[project]\nname = "calc"\n' }))).toEqual([{ kind: 'project-with-test-extras', path: '.' }]);
    expect(planTestInstall(dir({ 'pyproject.toml': '[build-system]\nrequires = ["hatchling"]\n' }))).toHaveLength(1);
    expect(planTestInstall(dir({ 'setup.py': 'from setuptools import setup\nsetup()\n' }))).toHaveLength(1);
    expect(isInstallableProject(dir({ 'pyproject.toml': '[tool.black]\n', 'setup.cfg': '[metadata]\nname = x\n' }))).toBe(true);
  });

  it('a pyproject.toml with only tool settings, or a setup.cfg alone, is not installed (pip cannot build either)', () => {
    expect(planTestInstall(dir({ 'pyproject.toml': '[tool.pytest.ini_options]\naddopts = "-q"\n' }))).toEqual([]);
    expect(planTestInstall(dir({ 'setup.cfg': '[metadata]\nname = x\n' }))).toEqual([]);
  });

  it('pip\'s own errors are what the result quotes (measured logs)', () => {
    expect(pipErrorSummary(fx('pip-no-such-package.log'))).toBe(
      'ERROR: Could not find a version that satisfies the requirement no-such-package-codehardener-zz==9.9.9 (from versions: none) | ' +
      'ERROR: No matching distribution found for no-such-package-codehardener-zz==9.9.9');
    const build = pipErrorSummary(fx('pip-setup-py-fails.log'));
    expect(build).toContain('× python setup.py egg_info did not run successfully.');
    expect(build).toContain('setup.py refuses to build');
  });

  it('a repository file name reaches the shell as one quoted word, never as syntax', () => {
    const name = "./requirements-$(touch pwned)-'x'.txt";
    const cmd = pythonEnvCommand({ systemSite: true }, '/tmp/r', [{ kind: 'requirements', path: name }], 'true');
    expect(cmd.split('\n')[0]).toBe(`set -- '/tmp/r' 'r' ${shellQuote(name)} '--'`);
    expect(shellQuote(name)).toBe("'./requirements-$(touch pwned)-'\\''x'\\''.txt'");
  });
});

describe('python-env: the generated shell, run for real with stand-ins for python3', () => {
  // A stand-in `python3` on PATH records its arguments and fails `pip install` for one file.
  // This checks the shell text itself: argument handling, quoting, the failure record, PATH.
  it('records each failed install, keeps going, and puts the environment first on PATH', async () => {
    const { spawnSync } = await import('node:child_process');
    const work = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-pyenv-sh-')));
    const out = path.join(work, 'out'); mkdirSync(out);
    const home = path.join(work, 'home'); mkdirSync(home);
    const proj = path.join(work, 'proj'); mkdirSync(path.join(proj, 'requirements'), { recursive: true });
    const odd = "requirements-$(touch PWNED)-'q'.txt";
    writeFileSync(path.join(proj, odd), 'x\n');
    writeFileSync(path.join(proj, 'requirements', 'bad.txt'), 'x\n');
    const bin = path.join(work, 'bin'); mkdirSync(bin);
    const log = path.join(work, 'calls.log');
    // `python3 -m venv DIR` makes DIR/bin/python3 (this same stand-in); `-m pip install -r bad.txt` fails.
    const stub = `#!/bin/sh\nprintf '%s|' "$(pwd)" "$@" >> ${shellQuote(log)}; echo >> ${shellQuote(log)}\n` +
      `if [ "$2" = venv ]; then mkdir -p "$4/bin"; cp "$0" "$4/bin/python3"; exit 0; fi\n` +
      `case "$*" in *bad.txt*) echo "ERROR: No matching distribution found for x"; exit 1;; esac\nexit 0\n`;
    writeFileSync(path.join(bin, 'python3'), stub); chmodSync(path.join(bin, 'python3'), 0o755);
    const cmd = pythonEnvCommand({ systemSite: true }, out,
      [{ kind: 'requirements', path: `./${odd}` }, { kind: 'requirements', path: './requirements/bad.txt' }, { kind: 'project-with-test-extras', path: '.' }],
      'command -v python3 > "$ch_out/which"');
    const r = spawnSync('/bin/sh', ['-c', cmd], { cwd: proj, env: { PATH: `${bin}:/usr/bin:/bin`, HOME: home }, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(readFileSync(path.join(out, 'pyenv.failed'), 'utf8')).toBe('pip install -r ./requirements/bad.txt\n');
    expect(readFileSync(path.join(out, 'pyenv.log'), 'utf8')).toContain('ERROR: No matching distribution found for x');
    expect(readFileSync(path.join(out, 'which'), 'utf8').trim()).toBe(path.join(home, 'pyenv', 'bin', 'python3'));
    const calls = readFileSync(log, 'utf8').trim().split('\n');
    expect(calls[0]).toBe(`${proj}|-m|venv|--system-site-packages|${path.join(home, 'pyenv')}|`);
    expect(calls[1]).toBe(`${proj}|-m|pip|install|-r|${odd}|`);
    expect(calls[2]).toBe(`${path.join(proj, 'requirements')}|-m|pip|install|-r|bad.txt|`);
    expect(calls[3]).toBe(`${proj}|-m|pip|install|-e|.[test,tests,testing,dev]|`);
    // `$(touch PWNED)` in the name was never run: no file named PWNED appeared anywhere the step ran.
    for (const d of [proj, path.join(proj, 'requirements'), home, work]) expect(existsSync(path.join(d, 'PWNED'))).toBe(false);
  });

  it('nothing to install: no environment, no pip, the image\'s python3 stays first', async () => {
    const { spawnSync } = await import('node:child_process');
    const out = mkdtempSync(path.join(tmpdir(), 'ch-pyenv-none-'));
    const cmd = pythonEnvCommand({ systemSite: true }, out, [], 'printf "%s" "$PATH" > "$ch_out/path"');
    const r = spawnSync('/bin/sh', ['-c', cmd], { env: { PATH: '/usr/bin:/bin', HOME: out }, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(readFileSync(path.join(out, 'path'), 'utf8')).toBe('/usr/bin:/bin');
    expect(readFileSync(path.join(out, 'pyenv.log'), 'utf8')).toBe('');
  });
});

describe('pytest adapter', () => {
  it('one repo-runner step: environment, install and suite together; never the system site-packages', async () => {
    withPip();
    target.set('/scan-target/requirements.txt', 'fastapi==0.115.6\nhttpx==0.28.1\n');
    target.set('/scan-target/pytest.ini', '[pytest]\npythonpath = .\n');
    onShell = (_cmd, dir) => { writeFileSync(path.join(dir, 'results.json'), JSON.stringify({ exitcode: 0, summary: { passed: 1, total: 1 }, tests: [{ nodeid: 'tests/test_health.py::test_health', outcome: 'passed', duration: 0 }] })); return '1 passed\n'; };
    const r = await run();
    expect(shellCalls).toHaveLength(1);
    const { cmd, cwd } = shellCalls[0];
    expect(cwd).toBe('/scan-target');
    expect(cmd).toMatch(/^set -- '[^']+' 'r' '\.\/requirements\.txt' '--'\n/);
    expect(cmd).toContain('python3 -m venv --system-site-packages "$HOME/pyenv"');
    expect(cmd).not.toContain('--break-system-packages');
    expect(cmd.indexOf('python3 -m pip install -r')).toBeLessThan(cmd.indexOf('python3 -m pytest'));
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.rawOutput).toContain('"passed":1');
  });

  it('a failed install is a failed result that quotes pip; the suite never runs', async () => {
    withPip();
    target.set('/scan-target/requirements.txt', 'no-such-package-codehardener-zz==9.9.9\n');
    onShell = (_cmd, dir) => {
      writeFileSync(path.join(dir, 'pyenv.failed'), 'pip install -r ./requirements.txt\n');
      writeFileSync(path.join(dir, 'pyenv.log'), fx('pip-no-such-package.log'));
      return '';
    };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('pip install -r ./requirements.txt');
    expect(r.error).toContain('ERROR: No matching distribution found for no-such-package-codehardener-zz==9.9.9');
    expect(r.error).toContain('its tests were NOT run');
  });

  it('measured exit code 3 (a conftest hook raised): unknown, not clean, and says why', async () => {
    target.set('/scan-target/conftest.py', 'def pytest_collection_modifyitems(items):\n    raise RuntimeError("plugin broke")\n');
    onShell = (_cmd, dir) => { writeFileSync(path.join(dir, 'results.json'), fx('pytest-internal-error.json')); return fx('pytest-internal-error.stdout'); };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('pytest ran 0 test(s) (exit code 3: an internal error in pytest or one of its plugins)');
    expect(r.skipHint).toContain('The result is unknown, not clean.');
    expect(r.skipHint).toContain('INTERNALERROR> RuntimeError: plugin broke');
  });

  it('exit code 3 after passed tests is still not clean (inline: the measured report with one passed test added)', async () => {
    target.set('/scan-target/conftest.py', '');
    const rep = JSON.parse(fx('pytest-internal-error.json'));
    rep.summary = { passed: 1, total: 1 };
    rep.tests = [{ nodeid: 'test_one.py::test_one', outcome: 'passed', duration: 0 }];
    onShell = (_cmd, dir) => { writeFileSync(path.join(dir, 'results.json'), JSON.stringify(rep)); return ''; };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('so the run did not finish');
  });
});
