/**
 * The pytest adapter and the project's own test-run settings (owner ruling 2026-11-29,
 * scanner-failures RESULT.md decisions 2, 4, 5, 6), through runPytest with the job data the
 * scan context builds (scan-context.ts from projects.python_test_extras / pytest_timeout_seconds).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';

/** /scan-target does not exist on the host: its files. */
const target = new Map<string, string>();
const shellCalls: Array<{ cmd: string; timeout?: number }> = [];
let onShell: (cmd: string, dir: string) => string = () => '';
let shellError: Error | null = null;
const DEFAULT_LISTING = ['/scan-target/app/main.py', '/scan-target/tests/test_a.py'];
let listing: string[] = DEFAULT_LISTING;

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown) => typeof p === 'string' && p.startsWith('/scan-target');
  const isDir = (p: string) => [...target.keys()].some((k) => k.startsWith(`${p}/`));
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? target.has(p) || isDir(p) : actual.existsSync(p)),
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
    lstatSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.lstatSync as Function)(p, ...rest);
      if (!target.has(p) && !isDir(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return { isDirectory: () => isDir(p), isFile: () => target.has(p), isSymbolicLink: () => false };
    }) as typeof actual.lstatSync,
  };
});

vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  execShell: async (_adapter: string, cmd: string, opts: { timeout?: number } = {}) => {
    shellCalls.push({ cmd, timeout: opts.timeout });
    if (shellError) throw shellError;
    const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
    return { stdout: onShell(cmd, dir), stderr: '' };
  },
}));
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => ({ paths: listing, status: 'ok' as const }),
}));
vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeGate: () => null }));
vi.mock('./repo-code-scratch.js', async (orig) => ({ ...(await orig<typeof import('./repo-code-scratch.js')>()), claimRepoCodeScratch: (_a: string, p: string) => p }));

const job = (extra: Partial<ScanJobData> = {}) => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], ...extra }) as unknown as ScanJobData;
async function run(extra: Partial<ScanJobData> = {}) { const { runPytest } = await import('./pytest.js'); return runPytest(job(extra)); }
const passed = (_cmd: string, dir: string) => {
  writeFileSync(path.join(dir, 'results.json'), JSON.stringify({ exitcode: 0, summary: { passed: 1, total: 1 }, tests: [{ nodeid: 'tests/test_a.py::test_a', outcome: 'passed', duration: 0 }] }));
  return '1 passed\n';
};

const bin = mkdtempSync(path.join(tmpdir(), 'ch-pytest-owner-pip-'));
writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
chmodSync(path.join(bin, 'pip3'), 0o755);
process.env.PATH = `${bin}:${process.env.PATH ?? ''}`;

beforeEach(() => {
  target.clear();
  shellCalls.length = 0;
  onShell = () => '';
  shellError = null;
  listing = DEFAULT_LISTING;
});

describe('decision 6: pytest\'s step limit follows the project setting', () => {
  it('default: 600 s (negative control)', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    onShell = passed;
    const r = await run();
    expect(shellCalls[0].timeout).toBe(600_000);
    expect(r.evidence?.configuration).toContain('step limit 600 s');
  });

  it('the project sets 900 s: the step gets 900 s, and a stopped suite names 900 s', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    onShell = passed;
    await run({ pytestTimeoutSeconds: 900 });
    expect(shellCalls[0].timeout).toBe(900_000);

    shellCalls.length = 0;
    shellError = Object.assign(new Error('Command failed: set -- x'), { killed: true, signal: 'SIGTERM', code: null, stdout: '..... [ 91%]', stderr: '' });
    const r = await run({ pytestTimeoutSeconds: 900 });
    expect(shellCalls[0].timeout).toBe(900_000);
    expect(r.success).toBe(false);
    expect(r.error).toContain('did not finish within the 900 s this step allows');
    expect(r.error).toContain('pytest had run about 91% of the tests');
    expect(r.error).toContain('can be given up to 1800 s with the project\'s pytest time limit setting');
  });

  it('a value outside the bounds (never stored) is the default, not the value', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    onShell = passed;
    await run({ pytestTimeoutSeconds: 86_400 });
    expect(shellCalls[0].timeout).toBe(600_000);
  });
});

describe('decision 2: the project\'s own extras reach pip', () => {
  it('compliance names server: the step installs .[test,tests,testing,dev,server]; the evidence says so', async () => {
    target.set('/scan-target/pyproject.toml', '[project]\nname = "compliance"\n');
    onShell = passed;
    const r = await run({ pythonTestExtras: ['server'] });
    expect(shellCalls[0].cmd.split('\n')[0]).toMatch(/^set -- '[^']+' 'X' '\.' 'test,tests,testing,dev,server' '--'$/);
    expect(r.evidence?.configuration).toContain('installed first: -e .[test,tests,testing,dev,server]');
  });

  it('none named: the step is the one it always was (negative control)', async () => {
    target.set('/scan-target/pyproject.toml', '[project]\nname = "compliance"\n');
    onShell = passed;
    await run();
    expect(shellCalls[0].cmd.split('\n')[0]).toMatch(/^set -- '[^']+' 'P' '\.' '--'$/);
  });

  it('an invalid name in the job (never stored) fails the scanner loudly; nothing runs', async () => {
    target.set('/scan-target/pyproject.toml', '[project]\nname = "compliance"\n');
    const r = await run({ pythonTestExtras: ['server];touch /tmp/x;['] });
    expect(r.success).toBe(false);
    expect(r.error).toContain('not a valid Python extra name');
    expect(shellCalls).toHaveLength(0);
  });
});

describe('decision 5: requirements one level down, recorded in the evidence', () => {
  it('bulletproof-markdown-for-agents\' layout: both files installed, and listed', async () => {
    target.set('/scan-target/requirements-dev.txt', 'pytest\nrespx\n');
    target.set('/scan-target/app/requirements.txt', 'fastapi\n');
    target.set('/scan-target/app/main.py', '');
    onShell = passed;
    const r = await run();
    expect(shellCalls[0].cmd.split('\n')[0]).toMatch(/^set -- '[^']+' 'r' '\.\/requirements-dev\.txt' 'r' '\.\/app\/requirements\.txt' '--'$/);
    expect(r.evidence?.configuration).toContain('installed first: -r ./requirements-dev.txt, -r ./app/requirements.txt');
  });
});

describe('decision 4: no build for this image', () => {
  it('pip printed "from versions: none" for onnxruntime: a failed scanner whose error names the package and the cause', async () => {
    target.set('/scan-target/requirements.txt', 'qdrant-client[fastembed]\n');
    onShell = (_cmd, dir) => {
      writeFileSync(path.join(dir, 'pyenv.failed'), 'pip install -r ./requirements.txt\n');
      writeFileSync(path.join(dir, 'pyenv.log'), readFileSync(path.join(__dirname, '__fixtures__', 'python-env', 'pip-no-musl-build.log'), 'utf8'));
      return '';
    };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.error).toContain('No build of onnxruntime exists for this image (Alpine/musl)');
  });
});

// ─── Closure rows 10, 7 and 11 (coordinator brief 2026-11-29; row 10 is the operator's "report as env skip") ───
// __fixtures__/python-env/pytest-env-and-setup.json: pytest 9.1.1 + pytest-json-report 1.5.0, run 2026-11-29 on a
// suite written to reproduce each case (absent programs are named *-codehardener-absent so none exists anywhere);
// local paths rewritten to /scan-target and /usr/lib/python3.12, the per-phase traceback/stdout/stderr dropped.
const MEASURED = readFileSync(path.join(__dirname, '__fixtures__', 'python-env', 'pytest-env-and-setup.json'), 'utf8');
const measured = (_cmd: string, dir: string) => { writeFileSync(path.join(dir, 'results.json'), MEASURED); return ''; };

describe('closure row 10: a test the scanner image cannot run is an environment skip, not a failure of the project', () => {
  it('measured: missing programs, the suite\'s own refusals and a missing group are listed as not runnable; real failures stay findings', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    onShell = measured;
    const r = await run();
    const byTest = Object.fromEntries(r.findings.map((f) => [String(f.title).replace(/^Test \w+: /, ''), f.ruleId]));
    // Negative controls: the project's own failures (an assertion, a data file it lacks, a script of its own
    // that is not there, an assertion whose text says "is not installed", a fixture that raises) stay findings.
    expect(byTest).toEqual({
      test_real_assertion: 'PYTEST-FAIL',
      test_real_missing_data_file: 'PYTEST-FAIL',
      test_real_missing_repo_script: 'PYTEST-FAIL',
      test_real_assertion_mentions_not_installed: 'PYTEST-FAIL',
      test_setup_error_real: 'PYTEST-ERROR',
    });
    const entry = r.evidence?.leftOut?.find((e) => e.rule === 'pytest.not-runnable-in-image');
    expect(entry).toMatchObject({ count: 7, unit: 'tests' });
    expect(entry?.examples).toEqual([
      'tests/test_env.py::test_group_lookup (needs group codehardener-absent-group)',
      'tests/test_env.py::test_needs_dash (needs /bin/dash-codehardener-absent)',
      'tests/test_env.py::test_needs_shellcheck (needs shellcheck-codehardener-absent)',
      'tests/test_env.py::test_setup_error_docker (needs docker-codehardener-absent)',
      'tests/test_env.py::test_shell_not_found (needs shellcheck-codehardener-absent)',
      'tests/test_env.py::test_suite_refuses_one_group (needs a second user group)',
      'tests/test_env.py::test_suite_refuses_without_docker (needs docker)',
    ]);
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('7 of 13 test(s) are not runnable in the scanner image: shellcheck-codehardener-absent (2), ');
    expect(r.skipHint).toContain('They are not counted as failures of the project');
  });

  it('a run whose failures are all the project\'s own: no skip, no entry (negative control)', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    const rep = JSON.parse(MEASURED);
    rep.tests = rep.tests.filter((t: { nodeid: string }) => /test_real_|test_passes/.test(t.nodeid));
    onShell = (_cmd, dir) => { writeFileSync(path.join(dir, 'results.json'), JSON.stringify(rep)); return ''; };
    const r = await run();
    expect(r.findings).toHaveLength(4);
    expect(r.skipped).toBeUndefined();
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'pytest.not-runnable-in-image')).toBeUndefined();
  });
});

describe('closure row 11: a test that errors in set-up keeps its error text', () => {
  it('measured: the set-up crash line is in the finding, scrubbed and bounded, and the phase is named', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    onShell = measured;
    const r = await run();
    const f = r.findings.find((x) => x.title === 'Test error: test_setup_error_real')!;
    expect(f.description).toContain('errored in set-up.');
    expect(f.description).toContain('RuntimeError: the fixture could not open its database (/scan-target/tests/test_env.py:42)');
    expect(f.codeSnippet).toContain('RuntimeError');
    expect(f.metadata).toMatchObject({ phase: 'setup', outcome: 'error' });
  });

  it('a credential in the set-up text is redacted, and a long one is cut with a mark', async () => {
    target.set('/scan-target/pytest.ini', '[pytest]\n');
    const rep = JSON.parse(MEASURED);
    const t = rep.tests.find((x: { nodeid: string }) => x.nodeid.endsWith('test_setup_error_real'));
    t.setup.crash.message = 'RuntimeError: cannot connect to postgres://admin:hunter2-very-secret@db:5432/app';
    t.setup.longrepr = `${'x'.repeat(5000)} postgres://admin:hunter2-very-secret@db:5432/app`;
    onShell = (_cmd, dir) => { writeFileSync(path.join(dir, 'results.json'), JSON.stringify(rep)); return ''; };
    const r = await run();
    const f = r.findings.find((x) => x.title === 'Test error: test_setup_error_real')!;
    expect(f.description).not.toContain('hunter2');
    expect(f.description).toContain('db:5432/app');
    expect(String(f.codeSnippet).length).toBeLessThanOrEqual(260);
  });
});

describe('closure row 7: tests of another kind are not "no tests"', () => {
  const noPytest = (files: Record<string, string>) => {
    listing = ['/scan-target/hooks/gate.py', ...Object.keys(files).map((f) => `/scan-target/${f}`)];
    for (const [f, text] of Object.entries(files)) target.set(`/scan-target/${f}`, text);
  };

  it('a shell suite run by CI (measured layout: tests/run_tests.sh, .github/workflows/ci.yml): no high finding, pytest not applicable', async () => {
    noPytest({ 'tests/run_tests.sh': '#!/bin/sh\n', 'tests/test_hooks.sh': '#!/bin/sh\n', '.github/workflows/ci.yml': 'jobs:\n  t:\n    steps:\n      - run: tests/run_tests.sh\n' });
    const r = await run();
    expect(r.findings).toEqual([]);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toContain('tests/run_tests.sh');
    expect(r.skipHint).toContain('.github/workflows/ci.yml (runs tests)');
    expect(shellCalls).toHaveLength(0);
  });

  it('a Python test named with hyphens (measured: tests/test-gate-contract.py): not "no tests"', async () => {
    noPytest({ 'tests/test-gate-contract.py': 'print(1)\n' });
    const r = await run();
    expect(r.findings).toEqual([]);
    expect(r.skipHint).toContain('tests/test-gate-contract.py');
  });

  it('pytest\'s own configuration and *_test.py are honoured: pytest runs, never the no-tests finding', async () => {
    noPytest({ 'pytest.ini': '[pytest]\npython_files = check_*.py\n', 'check_gate.py': 'def test_x():\n    pass\n' });
    onShell = passed;
    expect((await run()).findings.map((f) => f.ruleId)).not.toContain('PYTEST-NO-TESTS');
    expect(shellCalls).toHaveLength(1);
    target.clear(); shellCalls.length = 0;
    noPytest({ 'pkg/gate_test.py': 'def test_x():\n    pass\n' });
    await run();
    expect(shellCalls).toHaveLength(1);
  });

  it('no test of any kind: the high PYTEST-NO-TESTS finding, as before (negative control)', async () => {
    noPytest({ 'README.md': '# x\n', '.github/workflows/lint.yml': 'jobs:\n  l:\n    steps:\n      - run: ruff check .\n' });
    const r = await run();
    expect(r.findings.map((f) => `${f.ruleId} ${f.severity}`)).toEqual(['PYTEST-NO-TESTS high']);
  });
});

describe('notRunnableInImage, case by case', () => {
  const at = (message: string, crashPath = '/scan-target/tests/test_x.py', longrepr = '') => ({ outcome: 'failed', duration: 0, longrepr, crash: { path: crashPath, lineno: 1, message } });
  it('shell formats: bash (measured on this host as /bin/sh), and dash\'s and BusyBox\'s "not found" (their format, not measured here)', async () => {
    const { notRunnableInImage } = await import('./pytest.js');
    expect(notRunnableInImage(at('AssertionError: /bin/sh: shellcheck: command not found\n'))).toBe('shellcheck');
    expect(notRunnableInImage(at('AssertionError: sh: 1: shellcheck: not found\n'))).toBe('shellcheck');
    expect(notRunnableInImage(at('AssertionError: sh: docker: not found'))).toBe('docker');
    // A script of the project's own that is missing is the project's failure.
    expect(notRunnableInImage(at('AssertionError: sh: 1: ./scripts/run.sh: not found'))).toBeNull();
  });
  it('FileNotFoundError counts only when a program was being started', async () => {
    const { notRunnableInImage } = await import('./pytest.js');
    const msg = "FileNotFoundError: [Errno 2] No such file or directory: 'docker'";
    expect(notRunnableInImage(at(msg, '/usr/lib/python3.12/subprocess.py'))).toBe('docker');
    expect(notRunnableInImage(at(msg, '/scan-target/tests/test_x.py'))).toBeNull();
    expect(notRunnableInImage(at("FileNotFoundError: [Errno 2] No such file or directory: '/opt/app/bin/tool'", '/usr/lib/python3.12/subprocess.py'))).toBeNull();
  });
  it('a refusal counts only as the suite\'s own pytest.fail, never inside an assertion', async () => {
    const { notRunnableInImage } = await import('./pytest.js');
    expect(notRunnableInImage(at('Failed: shellcheck is not installed'))).toBe('shellcheck');
    expect(notRunnableInImage(at("AssertionError: assert 'docker is not on PATH' == ''"))).toBeNull();
    expect(notRunnableInImage(at('Failed: expected two rows, got one'))).toBeNull();
    expect(notRunnableInImage(undefined)).toBeNull();
  });
});
