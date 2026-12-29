/**
 * opengrep (semgrep): what semgrep skips is in the scan result, and a run that wrote no report fails.
 *
 * Measured 2026-11-15 with semgrep 1.183.0 in the scanner image (codehardener-scanner-extended:local):
 *  - The adapter's arguments without network (the registry packs cannot be fetched): exit 2, nothing on
 *    stdout. The 0.2.1 adapter returned success, 0 findings, filesAnalyzed 12 (a find count); the
 *    adapter from this tree fails, quoting semgrep's ConnectionError for semgrep.dev.
 *  - A local rule for `eval(...)` in a.py of 17 directories, no .semgrepignore, with `-v`: `paths.skipped`
 *    lists .venv/a.py, build/a.py, dist/a.py, node_modules/m (the directory, once), sub/node_modules/a.py,
 *    test/a.py, tests/a.py, vendor/a.py as `semgrepignore_patterns_match`, `reports` as
 *    `cli_exclude_flags_match`, a 6 MB src/big.py as `exceeded_size_limit`. Without `-v` only `scanned`.
 *  - `eval(x)  # nosemgrep`: not reported; reported with --disable-nosem, and `extra.is_ignored` is not set
 *    either way, so the comments are counted.
 * The report below is shaped like that output.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({ runs: [] as string[][], stdout: '' as string, stderr: '' as string }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'semgrep') {
      state.runs.push(args);
      if (!state.stdout) { cb(Object.assign(new Error('Command failed'), { code: 2 }), '', state.stderr); return; }
      cb(null, state.stdout, state.stderr);
      return;
    }
    cb(null, '', '');
  },
}));

import { runOpengrep, countNosemComments } from './opengrep.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['opengrep'] } as ScanJobData;
const dir = mkdtempSync(path.join(tmpdir(), 'opengrep-nosem-'));
writeFileSync(path.join(dir, 'ns.py'), 'x = input()\neval(x)  # nosemgrep\n');
writeFileSync(path.join(dir, 'a.py'), 'x = input()\neval(x)\n');
const result = (p: string) => ({ check_id: 'py-eval', path: p, start: { line: 2, col: 1 }, end: { line: 2, col: 8 }, extra: { message: 'eval', severity: 'ERROR', lines: 'eval(x)' } });
const REPORT = {
  results: [result('/scan-target/src/a.py')],
  errors: [],
  paths: {
    scanned: [path.join(dir, 'a.py'), path.join(dir, 'ns.py')],
    skipped: [
      { path: '/scan-target/.venv/a.py', reason: 'semgrepignore_patterns_match' },
      { path: '/scan-target/node_modules/m', reason: 'semgrepignore_patterns_match' },
      { path: '/scan-target/tests/a.py', reason: 'semgrepignore_patterns_match' },
      { path: '/scan-target/reports', reason: 'cli_exclude_flags_match' },
      { path: '/scan-target/src/big.py', reason: 'exceeded_size_limit' },
      { path: '/scan-target/x.bin', reason: 'binary_file' },
    ],
  },
};

describe('opengrep', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.stdout = JSON.stringify(REPORT);
    state.stderr = '';
  });

  it('asks semgrep for the skipped paths (-v, not --quiet)', async () => {
    await runOpengrep(job);
    expect(state.runs[0]).toContain('-v');
    expect(state.runs[0]).not.toContain('--quiet');
  });

  it('uses only rules that are on disk: nothing is fetched at scan time', async () => {
    await runOpengrep(job);
    const configs = state.runs[0].filter((a) => a.startsWith('--config'));
    expect(configs).toContain('--config=/opt/codehardener-rules');
    expect(configs.filter((c) => !c.startsWith('--config=/'))).toEqual([]);
    expect(state.runs[0]).toContain('--metrics=off');
  });

  it('a missing rules directory is a gap, never a clean scan', async () => {
    // semgrep 1.189.0's own report for it (exit 7).
    state.stdout = JSON.stringify({
      results: [], paths: { scanned: [] },
      errors: [{ level: 'error', type: 'SemgrepError', message: 'WARNING: unable to find a config; path `/opt/codehardener-rules` does not exist' }],
    });
    expect(await runOpengrep(job)).toMatchObject({ skipped: true, skipReason: 'analysis_incomplete' });
  });

  it('a baked rule is named without the image path, and a CWE written as one string is kept whole', async () => {
    const id = 'python.exec.python_exec_rule-subprocess-popen-shell-true';
    const hit = result('/scan-target/src/a.py');
    state.stdout = JSON.stringify({ ...REPORT, results: [
      { ...hit, check_id: `opt.codehardener-rules.${id}`, extra: { ...hit.extra, metadata: { cwe: 'CWE-78', owasp: ['A1:2017-Injection', 'A03:2021-Injection'] } } },
      { ...hit, extra: { ...hit.extra, metadata: { cwe: ['CWE-95: Eval Injection'] } } },
    ] });
    expect((await runOpengrep(job)).findings.map((f) => [f.ruleId, f.cweId, f.owaspCategory])).toEqual([
      [id, 'CWE-78', 'A1:2017-Injection'],
      ['py-eval', 'CWE-95: Eval Injection', null],
    ]);
  });

  it('every skip reason semgrep gave is counted under its rule, with the paths', async () => {
    const list = (await runOpengrep(job)).evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'opengrep.semgrepignore')).toMatchObject({ count: 3, unit: 'paths', examples: ['.venv/a.py', 'node_modules/m', 'tests/a.py'] });
    expect(list.find((e) => e.rule === 'opengrep.semgrepignore')?.source).toContain('built-in .semgrepignore');
    expect(list.find((e) => e.rule === 'opengrep.exclude-reports')).toMatchObject({ count: 1, examples: ['reports'] });
    expect(list.find((e) => e.rule === 'opengrep.max-target-bytes')).toMatchObject({ count: 1, examples: ['src/big.py'] });
    expect(list.find((e) => e.rule === 'opengrep.skipped-binary-file')).toMatchObject({ count: 1 });
    expect(list.find((e) => e.rule === 'opengrep.nosemgrep')).toMatchObject({ count: 1, unit: 'comments' });
  });

  it('filesAnalyzed is the number of files semgrep says it read', async () => {
    expect((await runOpengrep(job)).evidence?.filesAnalyzed).toBe(2);
  });

  it('no report is a failed scan that quotes semgrep, never a clean one', async () => {
    state.stdout = '';
    state.stderr = "requests.exceptions.ConnectionError: HTTPSConnectionPool(host='semgrep.dev', port=443): Max retries exceeded with url: /c/auto\n";
    const r = await runOpengrep(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('semgrep wrote no report');
    expect(r.error).toContain('semgrep.dev');
  });

  it('an error-level semgrep error makes the result a gap, its findings kept', async () => {
    state.stdout = JSON.stringify({ ...REPORT, errors: [{ level: 'error', message: 'Syntax error at line 3', path: '/scan-target/src/bad.py' }, { level: 'warn', message: 'partial parse' }] });
    const r = await runOpengrep(job);
    expect(r).toMatchObject({ success: true, skipped: true, skipReason: 'analysis_incomplete' });
    expect(r.skipHint).toContain('src/bad.py');
    expect(r.findings).toHaveLength(1);
  });

  it('nosemgrep comments are counted in the files read', () => {
    expect(countNosemComments([path.join(dir, 'a.py'), path.join(dir, 'ns.py'), path.join(dir, 'gone.py')])).toMatchObject({ count: 1, unread: 1 });
  });
});
