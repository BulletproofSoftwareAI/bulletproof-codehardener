/**
 * ffuf: 401 and 403 pages are reported on a server that protects whole prefixes, and a server that
 * answers every path still does not become thousands of hidden endpoints.
 *
 * ffuf is a test double that asks a made-up server (a function from path to answer) for each word
 * and writes the report ffuf writes. Given `-ac` it does what ffuf 2.3.0's auto-calibration was
 * measured to do: it asks for `admin` and `.htaccess` with a random suffix and for random names,
 * and drops every result of the size those answers share, whatever its status.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

interface Answer { status: number; length: number; words?: number; lines?: number }
const state = vi.hoisted(() => ({
  server: (_path: string): { status: number; length: number; words?: number; lines?: number } => ({ status: 404, length: 0 }),
  /** The made-up paths' run fails to reach the server. */
  controlErrors: 0,
  calls: [] as string[][],
}));

/** ffuf 2.3.0's own list, from the reports in __fixtures__/ffuf. */
const DEFAULT_MC = '200-299,301,302,307,401,403,405,500';
const WORDS = ['.htaccess', '.htpasswd', 'admin', 'admin.php', 'administrator', 'backup', 'health', 'index', ...Array.from({ length: 4745 }, (_, i) => `word${i}`)];

vi.mock('child_process', async () => {
  const fs = await import('node:fs');
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    execFile: (_file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
      state.calls.push(args);
      const after = (flag: string) => args[args.indexOf(flag) + 1];
      const control = after('-w').endsWith('control-words.txt');
      const words = control ? fs.readFileSync(after('-w'), 'utf8').trim().split('\n') : WORDS;
      const errors = control ? state.controlErrors : 0;
      const ranges = (args.includes('-mc') ? after('-mc') : DEFAULT_MC).split(',').map((r) => r.split('-').map(Number));
      const reports = (status: number) => after('-mc') === 'all' || ranges.some(([from, to = from]) => status >= from && status <= to);
      let hits = words.map((word, i) => ({ word, i, a: state.server(word) })).filter((h) => h.a.status !== 404 && reports(h.a.status));
      if (args.includes('-ac')) {
        const probes = ['adminQkZrTnWp', '.htaccessQkZrTnWp', 'QkZrTnWpLsVb', 'XcVbNmAs'].map((p) => state.server(p)).filter((a) => a.status !== 404);
        if (probes.length && probes.every((p) => p.length === probes[0].length)) hits = hits.filter((h) => h.a.length !== probes[0].length);
      }
      fs.writeFileSync(after('-o'), JSON.stringify({
        commandline: 'ffuf ...',
        results: hits.map(({ word, i, a }) => ({
          input: { FUZZ: word }, position: i + 1, status: a.status, length: a.length, words: a.words ?? 1, lines: a.lines ?? 1,
          'content-type': '', redirectlocation: '', url: `http://127.0.0.1:8080/${word}`, resultfile: '', host: '127.0.0.1:8080',
        })),
        config: { matchers: { IsCalibrated: true } },
      }));
      cb(null, '', `:: Progress: [${words.length}/${words.length}] :: Job [1/1] :: 55 req/sec :: Duration: [0:00:02] :: Errors: ${errors} ::\n`);
    },
  });
});

import { runFfuf, catchAllAnswers } from './ffuf.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8080/' } as unknown as ScanJobData;
const serve = (fn: (path: string) => Answer) => { state.server = fn; };
const paths = (r: Awaited<ReturnType<typeof runFfuf>>) => r.findings.map((f) => `${f.metadata?.path} ${f.metadata?.statusCode}`);
const catchAllEntry = (r: Awaited<ReturnType<typeof runFfuf>>) => r.evidence?.leftOut?.find((e) => e.rule === 'ffuf.catch-all');

beforeEach(() => {
  state.calls.length = 0;
  state.controlErrors = 0;
});

describe('ffuf: protected paths', () => {
  it('a server that protects every path starting with admin or .ht: each real 401 path is reported', async () => {
    serve((p) => (/^(admin|\.ht)/.test(p) ? { status: 401, length: 12 } : { status: 404, length: 9 }));
    const r = await runFfuf(job);
    expect(paths(r)).toEqual(['/.htaccess 401', '/.htpasswd 401', '/admin 401', '/admin.php 401', '/administrator 401']);
    expect(r.skipped).toBeFalsy();
    expect(catchAllEntry(r)).toBeUndefined();
  });

  it('a catch-all answer of the same size does not hide a 401 or 403', async () => {
    serve((p) => (p === 'admin' ? { status: 401, length: 0 } : p === 'backup' ? { status: 403, length: 0 } : { status: 302, length: 0 }));
    const r = await runFfuf(job);
    expect(paths(r)).toEqual(['/admin 401', '/backup 403']);
    expect(catchAllEntry(r)).toMatchObject({ count: WORDS.length - 2, unit: 'results' });
  });
});

describe('ffuf: a server that answers every path', () => {
  it.each([
    ['one page for all', () => ({ status: 200, length: 33 })],
    ['401 for all', () => ({ status: 401, length: 12 })],
  ] as Array<[string, (p: string) => Answer]>)('%s: only the real page is a finding, the rest is counted', async (_name, answer) => {
    serve((p) => (p === 'admin' ? { status: 200, length: 104, words: 6 } : answer(p)));
    const r = await runFfuf(job);
    expect(paths(r)).toEqual(['/admin 200']);
    expect(r.skipped).toBeFalsy();
    expect(catchAllEntry(r)).toMatchObject({ count: WORDS.length - 1, unit: 'results' });
    // the paths left out stay in the raw report, every one
    expect(JSON.parse(r.rawOutput as string).results).toHaveLength(WORDS.length);
  });

  it('a JSON answer that repeats the path: a real one-word page such as /health is not left out, and the run is not complete', async () => {
    serve((p) => (p === 'health' ? { status: 200, length: 61 } : { status: 200, length: 24 + p.length }));
    const r = await runFfuf(job);
    expect(paths(r)).toContain('/health 200');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('answers made-up paths with HTTP 200');
    expect(catchAllEntry(r)).toBeUndefined();
  });

  it.each([404, 410])('HTTP %i for every path but one: a complete run with the one page', async (status) => {
    serve((p) => (p === 'admin' ? { status: 200, length: 104 } : { status, length: 20 + p.length }));
    const r = await runFfuf(job);
    expect(paths(r)).toEqual(['/admin 200']);
    expect(r.skipped).toBeFalsy();
  });

  it.each([308, 400, 429, 500, 503])('HTTP %i for every path: the run is not reported as complete, and says the status', async (status) => {
    serve(() => ({ status, length: 20 }));
    const r = await runFfuf(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain(`answered made-up paths with HTTP ${status}`);
  });

  it('a different page each time: the run is not reported as complete', async () => {
    serve((p) => { const n = [...p].reduce((a, c) => a * 31 + c.charCodeAt(0), 7) % 1e9; return { status: 200, length: n, words: n, lines: n }; });
    const r = await runFfuf(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('answers made-up paths with HTTP 200');
  });

  it('made-up paths that were not all answered: the run is not reported as complete', async () => {
    serve(() => ({ status: 404, length: 0 }));
    state.controlErrors = 1;
    const r = await runFfuf(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('no answer to every made-up path');
  });
});

describe('catchAllAnswers', () => {
  const c = (status: number, length: number) => ({ status, length });
  it('one odd answer is not a catch-all; two alike are', () => {
    expect(catchAllAnswers([c(500, 20)])).toEqual({ answers: [], unmatched: [] });
    expect(catchAllAnswers([c(500, 20), c(200, 5), c(200, 5)])).toEqual({ answers: [{ status: 200, length: 5 }], unmatched: [] });
  });
});
