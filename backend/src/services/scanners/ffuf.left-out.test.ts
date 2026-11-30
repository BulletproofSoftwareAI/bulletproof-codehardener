/**
 * ffuf: results past the cap, and the 401/403 paths, are in the scan result.
 *
 * The defect: the adapter read the first 200 results (`.slice(0, 200)`) and then dropped every
 * 401/403 among them (`if (severity === 'info') continue`), with nothing in the result saying so.
 *
 * Measured 2026-11-15, ffuf 2.3.0 in the scanner image (chiso-scanner-extended:0.2.2, `--network
 * none`), the adapter's argv (`-fc 404 -t 10 -timeout 10 -ac`, /app/tools/wordlists/common.txt,
 * 4752 words) against a loopback server answering 401 on /admin, /administrator, /admin.php,
 * /manager, 403 on /backup, /private, /.htaccess, /.htpasswd, /server-status, 200 with a
 * path-dependent body on about one path in ten, 404 elsewhere: 485 results (476 x 200, 5 x 403,
 * 4 x 401), calibrated; the first 200 held 194 x 200, 3 x 403, 3 x 401. The 0.2.2 adapter turned
 * that into 194 findings: 285 results past the cap and the 6 protected paths read were not shown.
 * The report below has that shape (statuses in ffuf's order are made up, the counts are measured).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

const state = vi.hoisted(() => ({ json: '', stderr: '' }));

vi.mock('child_process', async () => {
  const { writeFileSync: write } = await import('node:fs');
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
      if (file === 'ffuf') write(args[args.indexOf('-o') + 1], state.json);
      cb(null, '', state.stderr);
    },
  });
});

import { runFfuf, FFUF_MAX_RESULTS } from './ffuf.js';
import { defaultExclusionOf } from './left-out.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8080/' } as unknown as ScanJobData;
const STDERR = ':: Progress: [4752/4752] :: Job [1/1] :: 55 req/sec :: Duration: [0:00:02] :: Errors: 0 ::\n';

function result(word: string, status: number, i: number) {
  return {
    input: { FFUFHASH: `h${i}`, FUZZ: word }, position: i, status, length: status === 200 ? 100 + i : 12, words: 1, lines: 1,
    'content-type': '', redirectlocation: '', url: `http://127.0.0.1:8080/${word}`, duration: 1000, resultfile: '', host: '127.0.0.1:8080',
  };
}

/** 485 results: 401 at 0, 50, 120 and 300; 403 at 10, 80, 150, 350, 400; 200 elsewhere. */
function report(): string {
  const at = new Map<number, number>([[0, 401], [50, 401], [120, 401], [300, 401], [10, 403], [80, 403], [150, 403], [350, 403], [400, 403]]);
  const results = Array.from({ length: 485 }, (_, i) => result(`w${i}`, at.get(i) ?? 200, i));
  return JSON.stringify({ commandline: 'ffuf ...', time: '', results, config: { matchers: { IsCalibrated: true } } });
}

beforeEach(() => {
  state.json = report();
  state.stderr = STDERR;
});

describe('ffuf left out by default', () => {
  it('the 401/403 paths among the results read are findings set aside by ffuf.protected-endpoints, at severity info', async () => {
    const r = await runFfuf(job);
    expect(r.success).toBe(true);
    const marked = r.findings.filter((f) => defaultExclusionOf(f)?.rule === 'ffuf.protected-endpoints');
    expect(marked.map((f) => f.metadata?.path)).toEqual(['/w0', '/w10', '/w50', '/w80', '/w120', '/w150']);
    expect(marked.every((f) => f.severity === 'info')).toBe(true);
    expect(marked[0].title).toBe('Protected endpoint discovered: /w0 (HTTP 401)');
    // the other findings are unchanged: the 194 x 200 among the first 200, not marked
    expect(r.findings.filter((f) => !defaultExclusionOf(f))).toHaveLength(194);
    expect(r.findings).toHaveLength(FFUF_MAX_RESULTS);
  });

  it('the results past the cap and the protected paths are counted in evidence.leftOut', async () => {
    const r = await runFfuf(job);
    const leftOut = r.evidence?.leftOut ?? [];
    expect(leftOut.find((e) => e.rule === 'ffuf.result-cap')).toMatchObject({ count: 285, unit: 'results' });
    expect(leftOut.find((e) => e.rule === 'ffuf.result-cap')?.what).toContain('ffuf reported 485 path(s), the first 200 were read');
    expect(leftOut.find((e) => e.rule === 'ffuf.protected-endpoints')).toMatchObject({ count: 6, unit: 'findings' });
  });

  it('a run under the cap with no protected path: no cap entry, the protected rule listed with 0', async () => {
    state.json = JSON.stringify({ results: [result('admin', 200, 0)], config: { matchers: { IsCalibrated: true } } });
    const r = await runFfuf(job);
    expect(r.findings).toHaveLength(1);
    expect(r.evidence?.leftOut?.map((e) => [e.rule, e.count])).toEqual([['ffuf.protected-endpoints', 0]]);
  });
});
