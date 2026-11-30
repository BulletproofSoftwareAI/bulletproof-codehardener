/**
 * scancode: low-confidence copyleft matches are emitted marked, the size gate reads the scan's file
 * listing, and only --ignore patterns that leave something out are passed.
 *
 * Measured 2026-11-15 with scancode 32.0.2 in the scanner image (codehardener-scanner-extended:local), a
 * GPL-2.0 notice in gpl.c of src, node_modules/x, sub/node_modules/x, vendor, sub/vendor, venv,
 * __pycache__, dist, build and .git/x, plus src/app.min.js:
 *  - the 0.2.1 arguments: every gpl.c but .git/x/gpl.c reported (gpl-2.0-plus, 100), src/app.min.js not
 *    read. So `--ignore node_modules/*`, `vendor/*`, `venv/*` and `__pycache__/*` left out nothing;
 *    without `--ignore .git/*` .git/x/gpl.c is still not read.
 *  - "you can redistribute it under the terms of the GNU Lesser General Public License version 2.1 or
 *    something like that": gpl-2.0 at 68.18 (dropped by the adapter's threshold of 80) and lgpl-2.1-plus
 *    at 90.
 * The report below is shaped like that output.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';

const state = vi.hoisted(() => ({
  runs: [] as string[][],
  report: '' as string,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'scancode') {
      state.runs.push(args);
      const out = args[args.indexOf('--json-pp') + 1];
      mkdirSync(path.dirname(out), { recursive: true });
      writeFileSync(out, state.report);
    }
    cb(null, file === 'which' ? '/usr/local/bin/scancode\n' : '', '');
  },
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runScancode } from './scancode.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: ['scancode'] } as ScanJobData;
const m = (key: string, score: number) => ({ license_expression: key, matches: [{ license_expression: key, score, start_line: 1, end_line: 1, matched_text: 'GNU' }] });
const REPORT = JSON.stringify({
  headers: [{ errors: [], extra_data: { files_count: 3 } }],
  files: [
    { path: 'scan-target/src/gpl.c', type: 'file', license_detections: [m('gpl-2.0-plus', 100)], scan_errors: [] },
    { path: 'scan-target/src/partial2.c', type: 'file', license_detections: [m('gpl-2.0', 68.18), m('lgpl-2.1-plus', 90)], scan_errors: [] },
    { path: 'scan-target/src/mit.c', type: 'file', license_detections: [m('mit', 50)], scan_errors: [] },
  ],
});

describe('scancode', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.report = REPORT;
    state.listing = { paths: ['/scan-target/src/gpl.c', '/scan-target/src/partial2.c', '/scan-target/src/mit.c', '/scan-target/src/app.min.js', '/scan-target/dist/b.min.js'], status: 'ok' };
  });

  it('a copyleft match below the threshold is emitted, marked, and counted; a permissive one is not a finding', async () => {
    const r = await runScancode(job);
    expect(r.findings.map((f) => [f.filePath, f.metadata?.licenseKey, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['src/gpl.c', 'gpl-2.0-plus', null],
      ['src/partial2.c', 'gpl-2.0', 'scancode.confidence-threshold'],
      ['src/partial2.c', 'lgpl-2.1-plus', null],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'scancode.confidence-threshold')).toMatchObject({ count: 1, unit: 'matches', examples: ['src/partial2.c'] });
  });

  it('passes only --ignore *.min.js, and counts the minified files it leaves out', async () => {
    const r = await runScancode(job);
    const args = state.runs[0];
    expect(args.filter((_a, i) => args[i - 1] === '--ignore')).toEqual(['*.min.js']);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'scancode.ignore-minified')).toMatchObject({ count: 2, examples: ['dist/b.min.js', 'src/app.min.js'] });
  });

  it('the size gate counts the listing without dist/ and *.min.js; over 1000, a cut listing or a failed one does not run scancode', async () => {
    state.listing.paths = [
      ...Array.from({ length: 1000 }, (_, i) => `/scan-target/src/f${i}.c`),
      ...Array.from({ length: 50 }, (_, i) => `/scan-target/dist/d${i}.c`),
      '/scan-target/src/x.min.js',
    ];
    expect((await runScancode(job)).skipped).not.toBe(true);
    state.listing.paths.push('/scan-target/src/one-more.c');
    expect(await runScancode(job)).toMatchObject({ skipped: true, skipReason: 'coverage_threshold' });
    state.listing = { paths: ['/scan-target/src/a.c'], status: 'truncated' };
    expect(await runScancode(job)).toMatchObject({ skipped: true, skipReason: 'coverage_threshold' });
    state.listing = { paths: [], status: 'failed' };
    expect((await runScancode(job)).success).toBe(false);
    expect(state.runs).toHaveLength(1);
  });
});
