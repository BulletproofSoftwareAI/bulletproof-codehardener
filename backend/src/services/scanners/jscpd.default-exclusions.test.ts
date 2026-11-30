/**
 * jscpd: clone file names are target-relative, and what jscpd and the adapter leave out is in the result.
 *
 * Measured 2026-11-20 with jscpd 5.4.2 (`npm install jscpd@5.4.2` in node:22.23.4-alpine3.23 on
 * linux/arm64), the adapter's exact command from a private cwd with an empty --config, on a tree with
 * the same 27-line block in dup.js of 10 directories (`lib/` in the target's .gitignore), 120 more
 * clone pairs under pairs/, two 1,201-line files, two 138 kB files, two files whose block sits between
 * jscpd:ignore-start and jscpd:ignore-end (marked/), and the block in node_modules/m,
 * sub/node_modules/m, dist, .next and vendor:
 *  - 128 clones and 253 sources (9 dup.js, 240 pair files, both long and both big files: jscpd 5 has no
 *    per-file line limit and its own --max-size is 1mb); names are absolute with --absolute.
 *  - The same command with --no-gitignore --silent: 129 clones, 254 sources (lib/dup.js), and a report
 *    is written as without --silent.
 *  - jscpd 5 lists no files: `--debug` prints the merged config and exits without detection, `--list`
 *    lists formats. So gitignored files are counted as the difference in sources of the two runs, and
 *    oversized files and ignore markers from the scan's own file listing.
 *  - (jscpd 4.3.0, 2026-11-15) the 0.2.1 adapter named files `../../..test/dup.js` (jscpd named files
 *    relative to its private current directory); with --absolute they are `/scan-target/test/dup.js`.
 *  - The same tree committed to git: the scan's file listing holds .next/dup.js and dist/dup.js and none
 *    of the node_modules/ or vendor/ files (it never enters dependency directories; measured 2026-11-15).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({
  runs: [] as Array<{ args: string[]; cwd?: string }>,
  report: '' as string,
  /** The --no-gitignore run's report; null: that run writes none. */
  noGitignoreReport: null as string | null,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], opts: { cwd?: string } | undefined, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file !== 'jscpd') { cb(null, '', ''); return; }
    state.runs.push({ args, cwd: opts?.cwd });
    // jscpd 5: --debug prints its config and exits; the adapter must not rely on it.
    if (args.includes('--debug')) { cb(new Error('--debug is not a file listing in jscpd 5'), '', ''); return; }
    const body = args.includes('--no-gitignore') ? state.noGitignoreReport : state.report;
    if (body !== null) {
      const out = args[args.indexOf('--output') + 1];
      mkdirSync(out, { recursive: true });
      writeFileSync(path.join(out, 'jscpd-report.json'), body);
    }
    cb(null, '\u001b[32mJSON report saved to x/jscpd-report.json\u001b[39m\n', 'Using config from x/jscpd.json\n');
  },
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing, paths: [...state.listing.paths] }) }));

import { runJscpd, reportFileName, countIgnoreMarkers, JSCPD_MAX_FINDINGS } from './jscpd.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['jscpd'] } as ScanJobData;
const dup = (a: string, b: string) => ({ format: 'javascript', lines: 27, tokens: 600, firstFile: { name: a, startLoc: { line: 1 } }, secondFile: { name: b, startLoc: { line: 1 } }, fragment: 'x' });
const reportWith = (sources: number) => JSON.stringify({
  duplicates: Array.from({ length: 123 }, (_, k) => dup(`/scan-target/many/p${k}a.js`, `/scan-target/many/p${k}b.js`)),
  statistics: { total: { sources, clones: 123, percentage: 60 } },
});
const rule = async (name: string) => ((await runJscpd(job)).evidence?.leftOut ?? []).find((e) => e.rule === name);
/** A path in a temp tree as the adapter names it (target-relative only under /scan-target). */
const named = (abs: string) => abs.replace(/^\//, '');

describe('jscpd', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.report = reportWith(246);
    state.noGitignoreReport = reportWith(247);
    // The listing as it is for a git checkout with all of them tracked: dist/ and .next/ files are kept, the
    // dependency directories (node_modules/, vendor/) never are (measured on the fixture committed to git).
    state.listing = { paths: ['/scan-target/.next/dup.js', '/scan-target/dist/dup.js', '/scan-target/src/dup.js', '/scan-target/README.md'], status: 'ok' };
  });

  it('runs with --absolute, and a name relative to the directory jscpd ran in is resolved, never mangled', async () => {
    const r = await runJscpd(job);
    expect(r.findings[0].filePath).toBe('many/p0a.js');
    expect(r.findings[0].metadata?.secondFile).toBe('many/p0b.js');
    for (const { args } of state.runs) expect(args).toContain('--absolute');
    expect(state.runs).toHaveLength(2);
    for (const { args } of state.runs) expect(args).not.toContain('--debug');
    expect(reportFileName('../../../../scan-target/src/a.js', '/tmp/x/y/cwd-1')).toBe('src/a.js');
    expect(reportFileName('/scan-target/src/a.js', '/tmp/x/y/cwd-1')).toBe('src/a.js');
  });

  it('the --no-gitignore run has the same private cwd and empty --config as the first', async () => {
    await runJscpd(job);
    const [first, second] = state.runs;
    expect(second.args).toContain('--no-gitignore');
    expect(second.cwd).toBe(first.cwd);
    expect(second.cwd!.startsWith('/scan-target')).toBe(false);
    const cfg = (a: string[]) => a[a.indexOf('--config') + 1];
    expect(cfg(second.args)).toBe(cfg(first.args));
    expect(cfg(second.args).startsWith(second.cwd!)).toBe(true);
  });

  it('the cap is counted: 123 clones, 100 findings, 23 left out', async () => {
    const r = await runJscpd(job);
    expect(r.findings).toHaveLength(JSCPD_MAX_FINDINGS);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'jscpd.max-findings')).toMatchObject({ count: 23, unit: 'clones' });
  });

  it('gitignored files are counted as the difference in sources with and without --no-gitignore', async () => {
    const g = await rule('jscpd.gitignore');
    expect(g).toMatchObject({ count: 1, unit: 'files' });
    expect(g?.examples).toBeUndefined();
    expect(g?.what).toContain('with and without --no-gitignore');
    // Never negative.
    state.noGitignoreReport = reportWith(240);
    expect(await rule('jscpd.gitignore')).toMatchObject({ count: 0 });
  });

  it('a --no-gitignore run that wrote no report, or an unreadable one, makes the gitignore count unknown, never zero', async () => {
    for (const body of [null, 'not json', '[]', '{"statistics":{"total":{}}}']) {
      state.noGitignoreReport = body;
      const g = await rule('jscpd.gitignore');
      expect(g, String(body)).toMatchObject({ count: null, unit: 'files' });
      expect(g?.what, String(body)).toContain('not counted');
    }
    // A first report without a source count cannot be subtracted from either.
    state.report = JSON.stringify({ duplicates: [dup('/scan-target/a.js', '/scan-target/b.js')], statistics: { total: { percentage: 30 } } });
    expect(await rule('jscpd.gitignore')).toMatchObject({ count: null });
  });

  it('ignored-directory files, short clones and the removed per-file line limit', async () => {
    const list = (await runJscpd(job)).evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'jscpd.ignore-dirs')).toMatchObject({ count: 2, examples: ['.next/dup.js', 'dist/dup.js'] });
    expect(list.find((e) => e.rule === 'jscpd.ignore-dirs')?.what).toContain('node_modules/ and vendor/ are NOT counted');
    expect(list.find((e) => e.rule === 'jscpd.min-clone-size')).toMatchObject({ count: null, unit: 'clones' });
    // jscpd 5 has no per-file line limit (--max-lines is per block).
    expect(list.find((e) => e.rule === 'jscpd.file-lines')).toBeUndefined();
  });

  it('files over 1 MiB outside the ignored directories are counted under jscpd.max-size, from the scan listing', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'jscpd-size-'));
    mkdirSync(path.join(dir, 'dist'));
    const big = path.join(dir, 'big.js');
    writeFileSync(big, 'x'.repeat(1024 * 1024 + 1));
    writeFileSync(path.join(dir, 'exact.js'), 'x'.repeat(1024 * 1024));
    writeFileSync(path.join(dir, 'small.js'), 'x\n');
    writeFileSync(path.join(dir, 'dist', 'huge.js'), 'x'.repeat(2 * 1024 * 1024));
    state.listing = { paths: [big, path.join(dir, 'exact.js'), path.join(dir, 'small.js'), path.join(dir, 'dist', 'huge.js')], status: 'ok' };
    const m = await rule('jscpd.max-size');
    expect(m).toMatchObject({ count: 1, unit: 'files', countKind: 'partial', examples: [named(big)], source: 'jscpd\'s own default: --max-size 1mb' });
    expect(m?.what).toContain('only the ones git tracks');
    // A file the listing names but that cannot be sized is said, not counted as small.
    state.listing = { paths: [big, path.join(dir, 'gone.js')], status: 'truncated' };
    const m2 = await rule('jscpd.max-size');
    expect(m2).toMatchObject({ count: 1, countKind: 'partial' });
    expect(m2?.what).toContain('1 file(s) could not be sized');
    expect(m2?.what).toContain('the listing was also incomplete');
  });

  it('ignore markers are counted in the listing\'s files outside the ignored directories; a lower bound when the listing is incomplete', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'jscpd-marked-'));
    mkdirSync(path.join(dir, 'vendor'));
    const marked = path.join(dir, 'marked.js');
    writeFileSync(marked, '/* jscpd:ignore-start */\nx\n/* jscpd:ignore-end */\n/* jscpd:ignore-start */\ny\n/* jscpd:ignore-end */\n');
    writeFileSync(path.join(dir, 'plain.js'), 'x\n');
    writeFileSync(path.join(dir, 'vendor', 'v.js'), '/* jscpd:ignore-start */\n');
    state.listing = { paths: [marked, path.join(dir, 'plain.js'), path.join(dir, 'vendor', 'v.js')], status: 'ok' };
    const k = await rule('jscpd.ignore-markers');
    expect(k).toMatchObject({ count: 2, unit: 'markers', examples: [named(marked)] });
    expect(k?.countKind).toBeUndefined();
    expect(k?.what).toContain('scan\'s file listing');
    state.listing = { ...state.listing, status: 'truncated' };
    expect(await rule('jscpd.ignore-markers')).toMatchObject({ count: 2, countKind: 'lower-bound' });
  });

  it('countIgnoreMarkers counts start markers and the files it could not read', () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'jscpd-markers-'));
    writeFileSync(path.join(dir, 'a.js'), '/* jscpd:ignore-start */\nx\n/* jscpd:ignore-end */\n');
    writeFileSync(path.join(dir, 'b.js'), 'x\n');
    expect(countIgnoreMarkers([path.join(dir, 'a.js'), path.join(dir, 'b.js'), path.join(dir, 'gone.js')])).toMatchObject({ count: 1, unread: 1 });
  });
});
