/**
 * bandit: the pre-gate sees Python at any depth, and what its defaults leave out is in the result.
 *
 * Measured 2026-11-15 with bandit 1.9.4 in the scanner image (codehardener-scanner-extended:local):
 *  - A project whose only Python file is a/b/c/d/e/m.py: the 0.2.1 adapter (gate `find -maxdepth 4`)
 *    returned `no_matching_files`; the adapter built from this tree ran bandit and reported 3 issues.
 *  - The same issue in m.py of 16 directories, with the adapter's `--exclude`: not reported from the
 *    top-level node_modules/, .venv/, venv/, __pycache__/; reported from sub/node_modules/, sub/venv/.
 *  - app/n.py with `# nosec` and `# nosec B602` on two shell=True calls: 35 results; with
 *    --ignore-nosec 38. The adapter returned 38 findings, 3 marked bandit.nosec (all in app/n.py).
 *  - The fixture committed to git: the scan's file listing holds none of the node_modules/, .venv/, venv/
 *    files (it never enters dependency directories), so the directories present are what is counted.
 * The reports below are shaped like that output.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const state = vi.hoisted(() => ({
  runs: [] as { file: string; args: readonly string[] }[],
  first: '' as string,
  second: '' as string | Error,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
  present: [] as string[],
}));

vi.mock('fs', async (orig) => {
  const real = await orig<typeof import('fs')>();
  return { ...real, existsSync: (p: string) => state.present.includes(String(p)) || real.existsSync(p) };
});

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    state.runs.push({ file, args });
    if (args.includes('--ignore-nosec')) {
      if (state.second instanceof Error) { cb(Object.assign(state.second, { code: 2 }), '', 'boom'); return; }
      cb(null, state.second, '');
      return;
    }
    cb(null, state.first, '');
  },
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runBandit, isPythonTestFile } from './bandit.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['bandit'] } as ScanJobData;
const issue = (file: string, line: number, id = 'B602') => ({
  code: `${line} subprocess.call("ls", shell=True)`, col_offset: 0, end_col_offset: 34, filename: `/scan-target/${file}`,
  issue_confidence: 'HIGH', issue_cwe: { id: 78, link: '' }, issue_severity: 'HIGH', issue_text: 'subprocess call with shell=True',
  line_number: line, line_range: [line], more_info: '', test_id: id, test_name: 'subprocess_popen_with_shell_equals_true',
});
const report = (...results: unknown[]) => JSON.stringify({ errors: [], results, metrics: { _totals: {}, '/scan-target/app/m.py': {} } });

describe('bandit', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.first = report(issue('app/m.py', 2));
    state.second = report(issue('app/m.py', 2), issue('app/n.py', 2), issue('app/n.py', 3));
    state.listing = { paths: ['/scan-target/a/b/c/d/e/m.py', '/scan-target/app/m.py', '/scan-target/node_modules/x/y.py', '/scan-target/sub/node_modules/z.py', '/scan-target/README.md'], status: 'ok' };
  });

  it('runs on a project whose only Python file is deeper than the old gate looked', async () => {
    state.listing = { paths: ['/scan-target/a/b/c/d/e/m.py'], status: 'ok' };
    const r = await runBandit(job);
    expect(r.skipped).not.toBe(true);
    expect(state.runs.some((x) => x.file === 'bandit')).toBe(true);
    expect(state.runs.some((x) => x.file === 'find')).toBe(false);
  });

  it('skips with no_matching_files only when the listing is whole and has no Python outside the excluded directories', async () => {
    state.listing = { paths: ['/scan-target/node_modules/x/y.py', '/scan-target/README.md'], status: 'ok' };
    const r = await runBandit(job);
    expect(r).toMatchObject({ skipped: true, skipReason: 'no_matching_files' });
    expect(r.skipHint).toContain('node_modules/');
    state.listing.status = 'truncated';
    expect((await runBandit(job)).skipped).not.toBe(true);
    state.listing = { paths: [], status: 'failed' };
    expect((await runBandit(job)).success).toBe(false);
  });

  it('issues on # nosec lines are emitted, marked bandit.nosec, and counted', async () => {
    const r = await runBandit(job);
    expect(r.findings.map((f) => [`${f.filePath}:${f.lineNumber}`, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['app/m.py:2', null], ['app/n.py:2', 'bandit.nosec'], ['app/n.py:3', 'bandit.nosec'],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'bandit.nosec')).toMatchObject({ count: 2, unit: 'findings', examples: ['app/n.py'] });
  });

  it('the --ignore-nosec run failing keeps the first run and says nosec was not counted', async () => {
    state.second = new Error('Command failed');
    const r = await runBandit(job);
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(1);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'bandit.nosec')).toMatchObject({ count: null });
  });

  it('the top-level excluded directories are counted; the same names deeper are scanned, not counted', async () => {
    state.present = ['/scan-target/node_modules', '/scan-target/venv'];
    const e = (await runBandit(job)).evidence?.leftOut?.find((x) => x.rule === 'bandit.exclude-dirs');
    state.present = [];
    expect(e).toMatchObject({ count: 2, unit: 'directories', examples: ['node_modules/', 'venv/'] });
    expect(e?.what).toContain('the files in them are NOT counted');
    const args = state.runs.find((x) => x.file === 'bandit')!.args;
    expect(args[args.indexOf('--exclude') + 1]).toBe('/scan-target/node_modules,/scan-target/.venv,/scan-target/venv,/scan-target/__pycache__');
  });
  // Operator ruling 2026-11-29 ("Tune all four"): B101 (assert_used) in test files is reported, set
  // aside; B101 in any other file stays open at bandit's own severity.
  const b101 = (file: string, line: number) => ({
    ...issue(file, line, 'B101'), code: `${line} assert x == 1`, issue_cwe: { id: 703, link: '' }, issue_severity: 'LOW',
    issue_text: 'Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.', test_name: 'assert_used',
  });

  it('test files, for B101: tests/ or test/ directories, test_*.py, *_test.py, conftest.py, and nothing else', () => {
    for (const p of ['tests/m.py', 'pkg/tests/m.py', 'test/m.py', 'a/test/b/m.py', 'test_m.py', 'app/test_m.py', 'app/m_test.py', 'conftest.py', 'app/conftest.py']) {
      expect(isPythonTestFile(p), p).toBe(true);
    }
    for (const p of ['app/m.py', 'testing/m.py', 'test_utils/m.py', 'mytests/m.py', 'tests.py', 'test.py', 'contest.py', 'app/attest.py', 'app/test_.py', 'app/_test.py', 'latest/m.py']) {
      expect(isPythonTestFile(p), p).toBe(false);
    }
  });

  it('B101 in a test file is reported, marked bandit.b101-test-files and counted; B101 elsewhere stays open at its own severity', async () => {
    state.first = report(b101('tests/test_m.py', 3), b101('app/conftest.py', 4), b101('app/m.py', 5), issue('tests/test_m.py', 6));
    state.second = state.first;
    const r = await runBandit(job);
    expect(r.findings.map((f) => [`${f.filePath}:${f.lineNumber}`, f.ruleId, f.severity, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['tests/test_m.py:3', 'B101', 'low', 'bandit.b101-test-files'],
      ['app/conftest.py:4', 'B101', 'low', 'bandit.b101-test-files'],
      // Negative controls: B101 outside tests, and another test id inside a test file, are open.
      ['app/m.py:5', 'B101', 'low', null],
      ['tests/test_m.py:6', 'B602', 'high', null],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'bandit.b101-test-files')).toMatchObject({
      count: 2, unit: 'findings', examples: ['app/conftest.py', 'tests/test_m.py'],
    });
  });
});
