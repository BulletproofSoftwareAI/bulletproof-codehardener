/**
 * schemathesis results. The scanner images ship schemathesis 4.32.7, which
 * rejects the options the adapter used to pass (`--validate-schema`, `--dry-run`,
 * `--stateful=links`, `--hypothesis-max-examples`) with exit 2, and requires
 * `--url` for a file schema. That rejection was swallowed and reported as a
 * clean, covered run. Fixtures are real 4.32.7 captures from the scanner image:
 *   schemathesis-live-report.json         `--report json` against a server whose /boom returns 500
 *   schemathesis-unreachable-report.json  the same spec against a closed port
 *   schemathesis-old-argv.stdout          what 4.32.7 prints for the old argv
 *   openapi.json                          the spec both runs used (2 operations, no security)
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'schemathesis');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const SPEC = '/scan-target/openapi.json';

/** The schemathesis double: writes `report` to `--report-json-path`, prints `stdout`, exits with `exitCode`. */
let report: string | null = null;
let stdout = '';
let exitCode = 0;
let spawnError: (Error & { code?: string }) | null = null;
const calls: string[][] = [];

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], _opts: unknown, cb?: Function) => {
    calls.push([file, ...args]);
    if (spawnError) { cb?.(spawnError, '', ''); return { on: vi.fn() }; }
    const target = args.find((a) => a.startsWith('--report-json-path='))?.slice('--report-json-path='.length);
    if (target && report !== null) writeFileSync(target, report);
    const err = exitCode === 0 ? null : Object.assign(new Error(`exit ${exitCode}`), { code: exitCode, stdout, stderr: '' });
    cb?.(err, stdout, '');
    return { on: vi.fn() };
  }),
}));

// /scan-target does not exist on the host: the spec is served from the fixture.
vi.mock('./scan-target-path.js', async (orig) => {
  const actual = await orig<typeof import('./scan-target-path.js')>();
  return { ...actual, confineToScanTarget: vi.fn((raw: string) => ({ ok: true, path: path.posix.join('/scan-target', raw), exists: true })) };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return { ...actual, readFile: ((p: string, ...rest: unknown[]) => (p === SPEC ? Promise.resolve(fx('openapi.json')) : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile };
});

const job = (targetUrl?: string) => ({
  scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [],
  openapiSpecPath: 'openapi.json', ...(targetUrl ? { targetUrl } : {}),
} as unknown as ScanJobData);
const run = async (url?: string) => (await import('./schemathesis.js')).runSchemathesis(job(url));
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}
const SECURITY_TITLE = '2 API endpoint(s) without security definitions';

beforeEach(() => { report = null; stdout = ''; exitCode = 0; spawnError = null; calls.length = 0; });

describe('schemathesis results', () => {
  it('live run: each failing check x operation is a finding, plus the spec security finding (positive control)', async () => {
    report = fx('schemathesis-live-report.json'); exitCode = 1;
    const r = await run('http://127.0.0.1:8097');
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(r.findings.map((f) => f.title).sort()).toEqual([
      SECURITY_TITLE,
      'API failure: GET /boom — ST103 Undocumented status code',
      'API failure: TRACE /boom — ST101 Server error',
      'API failure: TRACE /boom — ST204 Wrong response to undeclared method',
      'API failure: TRACE /items — ST204 Wrong response to undeclared method',
    ].sort());
    const st101 = r.findings.find((f) => f.title.includes('ST101'))!;
    expect(st101.severity).toBe('high');
    expect(st101.cweId).toBe('CWE-390');
    expect(r.evidence?.scanScope).toContain('2 of 2 operation(s) tested with 4 generated test case(s)');
    expect(classify(r).classification).toBe('covered');
  });

  it('live run with no failures is covered, keeping only the spec finding', async () => {
    const real = JSON.parse(fx('schemathesis-live-report.json'));
    report = JSON.stringify({ ...real, failures: [] });
    const r = await run('http://127.0.0.1:8097');
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => f.title)).toEqual([SECURITY_TITLE]);
  });

  it('placeholder failures ({}, no code, no operations) are dropped', async () => {
    const real = JSON.parse(fx('schemathesis-live-report.json'));
    report = JSON.stringify({ ...real, failures: [{}, { code: 'ST101' }, { code: 'ST101', operations: [] }, { operations: ['GET /x'] }, real.failures[0]] });
    const r = await run('http://127.0.0.1:8097');
    expect(r.findings.map((f) => f.title).sort()).toEqual([SECURITY_TITLE, 'API failure: TRACE /boom — ST101 Server error'].sort());
    expect(r.findings.some((f) => /undefined|unknown/.test(f.title))).toBe(false);
  });

  it('unreachable target (real report: 0 tested, 2 errored, Network Error) -> target_unreachable gap', async () => {
    report = fx('schemathesis-unreachable-report.json'); exitCode = 1;
    stdout = 'Failed to establish a new connection: [Errno 111] Connection refused\n';
    const r = await run('http://127.0.0.1:9');
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.findings.map((f) => f.title)).toEqual([SECURITY_TITLE]);
    expect(classify(r).classification).toBe('gap');
  });

  it('rejected options (the old argv under 4.x: exit 2, no report) -> errored, quoting the tool', async () => {
    stdout = fx('schemathesis-old-argv.stdout'); exitCode = 2;
    const r = await run('http://127.0.0.1:8097');
    expect(r.success).toBe(false);
    expect(r.error).toContain("No such option '--validate-schema'");
    expect(classify(r).classification).toBe('errored');
  });

  it('a report that exists but tested nothing, or is incomplete or not JSON -> errored, never covered', async () => {
    const real = JSON.parse(fx('schemathesis-live-report.json'));
    for (const body of ['{}', 'not json', JSON.stringify({ ...real, complete: false }), JSON.stringify({ ...real, operations: { ...real.operations, tested: 0 } })]) {
      report = body;
      const r = await run('http://127.0.0.1:8097');
      expect(r.success, body.slice(0, 40)).toBe(false);
      expect(classify(r).classification, body.slice(0, 40)).toBe('errored');
    }
  });

  it('no target URL -> no_target_url gap, schemathesis not started, the spec finding kept', async () => {
    const r = await run();
    expect(calls).toEqual([]);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_target_url');
    expect(r.skipHint).toContain('NOT fuzzed');
    expect(r.findings.map((f) => f.title)).toEqual([SECURITY_TITLE]);
    expect(classify(r).classification).toBe('gap');
  });

  it('binary missing (ENOENT) -> tool_not_installed gap', async () => {
    spawnError = Object.assign(new Error('spawn schemathesis ENOENT'), { code: 'ENOENT' });
    const r = await run('http://127.0.0.1:8097');
    expect(r.skipReason).toBe('tool_not_installed');
    expect(classify(r).classification).toBe('gap');
  });

  it('argv is the 4.x CLI: spec, --url, --max-examples, JSON report into a private dir; none of the removed options', async () => {
    report = fx('schemathesis-live-report.json');
    await run('http://127.0.0.1:8097');
    const [file, ...args] = calls[0];
    expect(file).toBe('schemathesis');
    expect(args.slice(0, 3)).toEqual(['run', SPEC, '--url=http://127.0.0.1:8097']);
    expect(args).toContain('--max-examples=50');
    expect(args).toContain('--report=json');
    for (const gone of ['--dry-run', '--validate-schema', '--stateful', '--hypothesis-max-examples', '--cassette-path']) {
      expect(args.some((a) => a.startsWith(gone)), gone).toBe(false);
    }
  });
});

describe('schemathesis: operations past the per-failure cap are counted', () => {
  // Measured 2026-11-15, schemathesis 4.33.4 in chiso-scanner-extended:0.2.2: a spec of 25 GET
  // operations against a server that answers 500 to everything -> operations tested 25, and 3
  // failures (ST101, ST103, ST204) each naming all 25 operations. The 0.2.2 adapter kept 20 of each
  // (60 findings) and said nothing of the other 15. The report below has that shape.
  const ops = Array.from({ length: 25 }, (_, i) => `GET /op${i}`);
  const capped = () => {
    const real = JSON.parse(fx('schemathesis-live-report.json'));
    return JSON.stringify({
      ...real,
      operations: { total: 25, selected: 25, tested: 25, errored: 0, skipped: 0, skip_reasons: [] },
      failures: [
        { type: 'ServerError', code: 'ST101', title: 'Server error', severity: 'critical', count: 25, operations: ops },
        { type: 'UndefinedStatusCode', code: 'ST103', title: 'Undocumented status code', severity: 'medium', count: 25, operations: ops },
        { type: 'UnsupportedMethodResponse', code: 'ST204', title: 'Wrong response to undeclared method', severity: 'medium', count: 25, operations: ops },
      ],
    });
  };

  it('20 operations of each failing check become findings; the 15 others are in evidence.leftOut', async () => {
    report = capped(); exitCode = 1;
    const r = await run('http://127.0.0.1:8097');
    expect(r.findings.filter((f) => f.metadata?.operation)).toHaveLength(60);
    const entry = r.evidence?.leftOut?.find((e) => e.rule === 'schemathesis.operations-per-failure-cap');
    expect(entry).toMatchObject({ count: 15, unit: 'findings' });
    expect(entry?.what).toContain('schemathesis reported 75 failing check x operation pair(s), 60 became findings (ST101: 5 of 25 operations; ST103: 5 of 25 operations; ST204: 5 of 25 operations)');
  });

  it('a run under the cap has no cap entry (control)', async () => {
    report = fx('schemathesis-live-report.json'); exitCode = 1;
    const r = await run('http://127.0.0.1:8097');
    expect(r.evidence?.leftOut).toBeUndefined();
  });
});
