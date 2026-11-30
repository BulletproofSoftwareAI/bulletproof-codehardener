/**
 * pytest: its gates look at every depth, and what pytest's own collection defaults and the
 * adapter's install cap leave out is in the scan result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`; pytest 9.1.1,
 * pytest-json-report, Python 3.12.16):
 *  - the old test-file probe `find -maxdepth 4 ( -name test_*.py -o -name *_test.py ) ...` printed
 *    0 lines for a project whose only test is services/api/v1/tests/test_core.py (depth 5), and the
 *    old Python probe `find -maxdepth 6 -name *.py ...` printed 0 lines for one whose only Python
 *    is a/b/c/d/e/f/{x,test_x}.py (depth 7); `python3 -m pytest` at the root ran and passed both
 *    (`1 passed`). So the first got the HIGH finding "No pytest tests found" and the second the
 *    skip "No Python files found";
 *  - of 14 test files in tests/, build/, dist/, .hidden/, node_modules/x/, venv/, .venv/, pkg.egg/,
 *    _darcs/, CVS/, {arch}/, sub/build/, sub/.cfg/ and myenv/ (which holds pyvenv.cfg),
 *    `pytest --collect-only` collected tests/ alone (__fixtures__/pytest-defaults/norecurse-results.json
 *    is that run's report); with `norecursedirs =` set empty in pytest.ini it collected 13, all
 *    but myenv/ (the virtual-environment rule, which norecursedirs does not control);
 *  - a project whose only test is build/test_build.py: `no tests ran`, exit code 5
 *    (build-only-results.json).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const FX = path.join(__dirname, '__fixtures__', 'pytest-defaults');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

const world = vi.hoisted(() => ({
  /** What the scan's file walk lists, target-relative. */
  tree: [] as string[],
  status: 'ok' as 'ok' | 'truncated' | 'failed',
  /** Files the adapter reads at the target root (absolute), with their content. */
  files: new Map<string, string>(),
  /** The report the stand-in step writes; null: none. */
  report: null as string | null,
  shell: [] as string[],
}));

vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => (world.status === 'failed'
    ? { paths: [], status: 'failed' as const }
    : { paths: world.tree.map((f) => `/scan-target/${f}`), status: world.status }),
}));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown) => typeof p === 'string' && p.startsWith('/scan-target');
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? world.files.has(p) : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (inTarget(p)
      ? (() => { if (!world.files.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return world.files.get(p); })()
      : (actual.readFileSync as Function)(p, ...rest))) as typeof actual.readFileSync,
    readdirSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.readdirSync as Function)(p, ...rest);
      const names = new Set<string>();
      for (const k of world.files.keys()) if (k.startsWith(`${p}/`)) names.add(k.slice(p.length + 1).split('/')[0]);
      if (names.size === 0) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return [...names];
    }) as typeof actual.readdirSync,
  };
});

vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_adapter: string, cmd: string) => {
      world.shell.push(cmd);
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      if (dir && world.report !== null) writeFileSync(path.join(dir, 'results.json'), world.report);
      return { stdout: '', stderr: '' };
    },
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run(): Promise<ScannerResult> { const { runPytest } = await import('./pytest.js'); return runPytest(job); }
const entry = (r: ScannerResult, rule: string) => r.evidence?.leftOut?.find((e) => e.rule === rule);
const ruleIds = (r: ScannerResult) => r.findings.map((f) => f.ruleId);

/** The measured norecursedirs fixture, as a git checkout that tracks every file lists it. */
const NORECURSE_TREE = [
  'tests/test_tests.py', 'build/test_build.py', 'dist/test_dist.py', '.hidden/test__hidden.py', 'node_modules/x/test_node_modules_x.py',
  'venv/test_venv.py', '.venv/test__venv.py', 'pkg.egg/test_pkg_egg.py', '_darcs/test__darcs.py', 'CVS/test_CVS.py',
  '{arch}/test__arch_.py', 'sub/build/test_sub_build.py', 'sub/.cfg/test_sub__cfg.py', 'myenv/test_myenv.py', 'myenv/pyvenv.cfg',
];

beforeEach(() => {
  world.tree = [];
  world.status = 'ok';
  world.files.clear();
  world.report = fx('norecurse-results.json');
  world.shell.length = 0;
});

describe('the gates look at every depth', () => {
  it('measured: the only test five levels down -> pytest runs, no "No pytest tests found" finding', async () => {
    world.tree = ['pkg/__init__.py', 'pkg/core.py', 'services/api/v1/tests/test_core.py'];
    const r = await run();
    expect(ruleIds(r)).not.toContain('PYTEST-NO-TESTS');
    expect(world.shell.some((c) => c.includes('python3 -m pytest'))).toBe(true);
    expect(r.success).toBe(true);
  });

  it('measured: the only Python seven levels down -> not "No Python files found"; pytest runs', async () => {
    world.tree = ['a/b/c/d/e/f/x.py', 'a/b/c/d/e/f/test_x.py'];
    const r = await run();
    expect(r.skipReason).toBeUndefined();
    expect(world.shell).toHaveLength(1);
  });

  it('no test file at any depth: PYTEST-NO-TESTS, as before (control); the tests under node_modules/venv the search does not count are counted', async () => {
    world.tree = ['pkg/core.py', 'node_modules/x/test_vendored.py'];
    const r = await run();
    expect(ruleIds(r)).toEqual(['PYTEST-NO-TESTS']);
    expect(world.shell).toHaveLength(0);
    expect(entry(r, 'pytest.test-search-skip-dirs')).toMatchObject({ count: 1, unit: 'files', examples: ['node_modules/x/test_vendored.py'] });
  });

  it('no Python at any depth: the no_matching_files skip, as before (control)', async () => {
    world.tree = ['README.md', 'web/app.js'];
    expect((await run()).skipReason).toBe('no_matching_files');
  });

  it('a file walk that failed: an error, never the skip or the finding', async () => {
    world.status = 'failed';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/search for pytest test files failed/);
    expect(world.shell).toHaveLength(0);
  });

  it('a walk cut at its limit proves nothing: pytest runs and decides', async () => {
    world.status = 'truncated';
    world.tree = ['README.md'];
    await run();
    expect(world.shell).toHaveLength(1);
  });
});

describe('what pytest\'s own defaults leave out is in the scan result', () => {
  it('measured tree: 12 test files under default norecursedirs, 1 in a virtual environment; tests/ ran', async () => {
    world.tree = NORECURSE_TREE;
    const r = await run();
    expect(JSON.parse(r.rawOutput!)).toMatchObject({ totalTests: 1, passed: 1 });
    const nr = entry(r, 'pytest.norecursedirs-default');
    expect(nr).toMatchObject({ count: 12, unit: 'files' });
    expect(nr!.examples).toContain('sub/.cfg/test_sub__cfg.py');
    expect(nr!.examples).not.toContain('tests/test_tests.py');
    expect(nr!.source).toContain('pytest 9.1.1 norecursedirs');
    expect(entry(r, 'pytest.virtualenv-dirs')).toMatchObject({ count: 1, examples: ['myenv/test_myenv.py'] });
  });

  it('a project that sets norecursedirs replaces the default: not listed; the virtual-environment rule still is (measured)', async () => {
    world.tree = NORECURSE_TREE;
    world.files.set('/scan-target/pytest.ini', '[pytest]\nnorecursedirs =\n');
    const r = await run();
    expect(entry(r, 'pytest.norecursedirs-default')).toBeUndefined();
    expect(entry(r, 'pytest.virtualenv-dirs')).toMatchObject({ count: 1 });
  });

  it('a project that sets testpaths decides what is collected: listed, not counted', async () => {
    world.tree = NORECURSE_TREE;
    world.files.set('/scan-target/pyproject.toml', '[tool.pytest.ini_options]\ntestpaths = ["tests"]\n');
    const r = await run();
    expect(entry(r, 'pytest.norecursedirs-default')).toMatchObject({ count: null });
    expect(entry(r, 'pytest.norecursedirs-default')!.what).toContain('Not counted');
  });

  it('a rule that matched nothing is listed with count 0', async () => {
    world.tree = ['tests/test_a.py', 'app/main.py'];
    const r = await run();
    expect(entry(r, 'pytest.norecursedirs-default')).toMatchObject({ count: 0 });
    expect(entry(r, 'pytest.virtualenv-dirs')).toMatchObject({ count: 0 });
  });

  it('a truncated walk makes the count a lower bound, and says so', async () => {
    world.tree = NORECURSE_TREE;
    world.status = 'truncated';
    expect(entry(await run(), 'pytest.norecursedirs-default')!.what).toContain('lower bound');
  });

  it('measured: the only test is under build/ -> exit 5, unknown, and the hint names the default that set it aside', async () => {
    world.tree = ['mod.py', 'build/test_build.py'];
    world.report = fx('build-only-results.json');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('exit code 5');
    expect(r.skipHint).toContain('1 test file(s) are in directories pytest skips by default (pytest.norecursedirs-default, e.g. build/test_build.py)');
  });
});

describe('the requirements-file cap', () => {
  it('14 requirements files at the root: 12 installed, the 2 left out are counted by name', async () => {
    const { MAX_REQUIREMENTS_FILES } = await import('./python-env.js');
    world.tree = ['tests/test_a.py', 'app/main.py'];
    for (let i = 1; i <= 14; i++) world.files.set(`/scan-target/requirements-${String(i).padStart(2, '0')}.txt`, 'six\n');
    const bin = mkdtempSync(path.join(tmpdir(), 'ch-pytest-pip-'));
    writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
    chmodSync(path.join(bin, 'pip3'), 0o755);
    const saved = process.env.PATH;
    process.env.PATH = `${bin}:${saved ?? ''}`;
    try {
      const r = await run();
      expect(world.shell[0].split('\n')[0].match(/'r'/g)).toHaveLength(MAX_REQUIREMENTS_FILES);
      expect(entry(r, 'pytest.requirements-file-cap')).toMatchObject({ count: 2, unit: 'files', examples: ['requirements-13.txt', 'requirements-14.txt'] });
    } finally {
      process.env.PATH = saved;
    }
  });

  it('the cap did not bite: no entry', async () => {
    world.tree = ['tests/test_a.py', 'app/main.py'];
    expect(entry(await run(), 'pytest.requirements-file-cap')).toBeUndefined();
  });

  it('python-env on a real directory: the listing keeps 12 and names the rest', async () => {
    const { requirementsFilesListing, requirementsCapLeftOut } = await import('./python-env.js');
    const d = mkdtempSync(path.join(tmpdir(), 'ch-reqs-'));
    mkdirSync(path.join(d, 'requirements'));
    writeFileSync(path.join(d, 'requirements.txt'), '');
    for (let i = 1; i <= 13; i++) writeFileSync(path.join(d, 'requirements', `r${String(i).padStart(2, '0')}.txt`), '');
    const l = requirementsFilesListing(d);
    expect(l.files[0]).toBe('requirements.txt');
    expect(l.files).toHaveLength(12);
    expect(l.omitted).toEqual(['requirements/r12.txt', 'requirements/r13.txt']);
    expect(requirementsCapLeftOut('x', d, [''], 'e')).toMatchObject({ rule: 'x.requirements-file-cap', count: 2 });
  });
});
