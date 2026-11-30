/**
 * ruff: the Python gate looks at every depth, and what ruff leaves out is in the result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (ruff 0.16.6, `--network none`):
 *  - a target whose only Python file is a/b/c/d/deep.py: the old gate
 *    (`find /scan-target -maxdepth 4 -name '*.py' ...`) printed nothing, so ruff
 *    was skipped as `no_matching_files`, while `ruff check .` reports I001 and
 *    F401 in that file;
 *  - `ruff check --show-files .` lists .hidden/h.py, a/b/c/d/deep.py, a/s.pyi,
 *    build/x/b.py and vendor/v/v.py, and leaves out .venv/lib/x.py,
 *    node_modules/p/x.py, pkg/_build/y.py (its default `exclude`) and
 *    ignoredir/i.py (named by .gitignore; linted when the target has no .git);
 *  - the parser kept the first 200 diagnostics and said nothing of the rest.
 * The diagnostics below have the shape ruff 0.16.6 printed for deep.py; the
 * file walk is served by a `find` double that honours `-maxdepth`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let shown: string[] | null = null;
let diagnostics: unknown[] = [];
let walkKilled = false;
const calls: Array<{ file: string; args: readonly string[] }> = [];

const depthOf = (rel: string) => rel.split('/').length;

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    calls.push({ file, args });
    if (file === 'find') {
      if (walkKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      cb(null, files.filter((f) => depthOf(f) <= max).map((f) => `/scan-target/${f}\n`).join(''), '');
    } else if (file === 'ruff' && args.includes('--show-files')) {
      cb(null, (shown ?? []).map((f) => `/scan-target/${f}\n`).join(''), '');
    } else if (file === 'ruff') {
      cb(null, JSON.stringify(diagnostics), '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runRuff, RUFF_MAX_FINDINGS } = await import('./ruff.js');
const job = {} as ScanJobData;
const ruffRuns = () => calls.filter((c) => c.file === 'ruff' && !c.args.includes('--show-files')).length;

const diag = (code: string, n: number) => ({
  cell: null, code, end_location: { column: 10, row: n }, filename: '/scan-target/a/b/c/d/deep.py',
  fix: null, location: { column: 1, row: n }, message: code === 'F401' ? '`os` imported but unused' : 'Import block is un-sorted or un-formatted',
  name: code === 'F401' ? 'unused-import' : 'unsorted-imports', noqa_row: n, severity: 'error', url: `https://docs.astral.sh/ruff/rules/${code}`,
});

beforeEach(() => {
  calls.length = 0;
  walkKilled = false;
  files = ['a/b/c/d/deep.py'];
  shown = ['a/b/c/d/deep.py'];
  diagnostics = [diag('I001', 1), diag('F401', 1)];
});

describe('ruff: the gate looks at every depth', () => {
  it('a project whose only Python file is five levels down is linted, not skipped', async () => {
    const r = await runRuff(job);
    expect(r.skipped).toBeUndefined();
    expect(r.success).toBe(true);
    expect(ruffRuns()).toBe(1);
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(['RUFF-F401', 'RUFF-I001']);
  });

  it('no Python file: skipped as no_matching_files (control)', async () => {
    files = ['src/app.ts', 'README.md'];
    const r = await runRuff(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(ruffRuns()).toBe(0);
  });

  it('Python only under a directory ruff does not lint: skipped, and the hint says where they are', async () => {
    files = ['docs/_build/conf.py', 'site-packages/x.py'];
    const r = await runRuff(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/The only Python files \(2\) are under directories ruff does not lint by default \(_build, site-packages\)/);
  });

  it('a file walk that failed: failed, ruff not run, never no_matching_files', async () => {
    walkKilled = true;
    const r = await runRuff(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(r.error).toMatch(/file walk of the scan target failed/);
    expect(ruffRuns()).toBe(0);
  });
});

describe('ruff: what it leaves out is in the result', () => {
  it('diagnostics past the cap are counted as left out', async () => {
    diagnostics = Array.from({ length: RUFF_MAX_FINDINGS + 7 }, (_, i) => diag('F401', i + 1));
    const r = await runRuff(job);
    expect(r.findings).toHaveLength(RUFF_MAX_FINDINGS);
    const cap = r.evidence?.leftOut?.find((e) => e.rule === 'ruff.result-cap');
    expect(cap).toMatchObject({ count: 7, unit: 'findings' });
    expect(cap?.what).toMatch(/ruff reported 207, the first 200 became findings/);
  });

  it('a cap that did not bite is not listed', async () => {
    const r = await runRuff(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'ruff.result-cap')).toBeUndefined();
  });

  it('files under ruff\'s default exclude and files it did not lint otherwise (.gitignore) are counted, by rule', async () => {
    files = ['a/b/c/d/deep.py', 'pkg/_build/y.py', 'ignoredir/i.py', 'build/x/b.py'];
    shown = ['a/b/c/d/deep.py', 'build/x/b.py'];
    const r = await runRuff(job);
    const lo = r.evidence?.leftOut ?? [];
    expect(lo.find((e) => e.rule === 'ruff.default-exclude')).toMatchObject({ count: 1, unit: 'files', examples: ['pkg/_build/y.py'] });
    expect(lo.find((e) => e.rule === 'ruff.respect-gitignore')).toMatchObject({ count: 1, unit: 'files', examples: ['ignoredir/i.py'] });
  });

  it('a rule that matched nothing is listed with count 0', async () => {
    const r = await runRuff(job);
    const lo = r.evidence?.leftOut ?? [];
    expect(lo.find((e) => e.rule === 'ruff.default-exclude')).toMatchObject({ count: 0 });
    expect(lo.find((e) => e.rule === 'ruff.respect-gitignore')).toMatchObject({ count: 0 });
  });

  it('when --show-files lists nothing, the file rules are not counted (null), never 0', async () => {
    shown = [];
    const r = await runRuff(job);
    const lo = r.evidence?.leftOut ?? [];
    expect(lo.find((e) => e.rule === 'ruff.default-exclude')?.count).toBeNull();
    expect(lo.find((e) => e.rule === 'ruff.respect-gitignore')?.what).toMatch(/Not counted: ruff --show-files listed no file/);
  });
});
