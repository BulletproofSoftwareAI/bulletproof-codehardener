/**
 * dalfox: a finding must be something dalfox found, and "covered" must mean the
 * run reached the target. The fixtures are real dalfox 3.2.4 output (the
 * linux-aarch64-musl release binary, run in alpine:3.23 on an isolated Docker
 * network against a local node server), captured 2026-11-20:
 *   dalfox3-clean.json    a page that does not reflect `q`     -> no findings, status clean
 *   dalfox3-reflect.json  a page that echoes `q` raw           -> one `V` finding, status findings
 *   dalfox3-dom.json      inline JS writes `q` to innerHTML    -> one `A` (AST) finding
 *   dalfox3-closed.*      a closed port                        -> status skipped, CONNECTION_FAILED
 * `*.json` is what dalfox wrote to `--output`; `*.stderr` is its log.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { readFileSync, writeFileSync, mkdtempSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { __testOnly } from './spawn/chokepoint.js';

const FX = path.join(__dirname, '__fixtures__', 'dalfox');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** What the fake dalfox writes to --output (null: nothing) and prints to stderr. */
type Reply = { json: string | null; stderr: string };
let reply: Reply = { json: null, stderr: '' };
const argvSeen: string[][] = [];
const timeoutsSeen: Array<number | undefined> = [];
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const r: Reply = file === 'dalfox' ? reply : { json: null, stderr: '' };
    if (file === 'dalfox') {
      argvSeen.push(args);
      timeoutsSeen.push(typeof opts === 'object' && opts !== null ? (opts as { timeout?: number }).timeout : undefined);
      const i = args.indexOf('--output');
      if (i >= 0 && r.json !== null) writeFileSync(args[i + 1], r.json);
    }
    if (callback) callback(null, '', r.stderr);
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8099/?q=1' } as unknown as ScanJobData;

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

/** A copy of a fixture report with `meta` (or the whole report) edited. */
function withMeta(name: string, edit: (meta: Record<string, unknown>) => void): string {
  const report = JSON.parse(fx(name)) as { meta: Record<string, unknown> };
  edit(report.meta);
  return JSON.stringify(report);
}

let savedPath: string | undefined;
beforeAll(() => {
  // A fake dalfox on PATH (the adapter's runs are mocked; the chokepoint resolves the program).
  savedPath = process.env.PATH;
  const bin = mkdtempSync(path.join(tmpdir(), 'dalfox-bin-'));
  writeFileSync(path.join(bin, 'dalfox'), '#!/bin/sh\nexit 0\n');
  chmodSync(path.join(bin, 'dalfox'), 0o755);
  process.env.PATH = `${bin}:${savedPath}`;
  __testOnly.trustTestDir(bin); // fixture dir: exempt from the chokepoint's writable-root rule
});
afterAll(() => { process.env.PATH = savedPath; });
beforeEach(() => {
  reply = { json: null, stderr: '' }; argvSeen.length = 0; timeoutsSeen.length = 0;
});
afterEach(() => { vi.restoreAllMocks(); });

async function run(): Promise<ScannerResult> {
  const { runDalfox } = await import('./dalfox.js');
  return runDalfox(job);
}

describe('dalfox 3 results', () => {
  it('clean, reachable page: status clean -> covered with 0 findings', async () => {
    reply = { json: fx('dalfox3-clean.json'), stderr: '' };
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(r.evidence?.configuration).toContain('dalfox 3.2.4');
    expect(classify(r).classification).toBe('covered');
  });

  it('reflecting page (positive control): the V finding is a high, verified XSS on q', async () => {
    reply = { json: fx('dalfox3-reflect.json'), stderr: '' };
    const r = await run();
    expect(r.findings).toHaveLength(1);
    const f = r.findings[0];
    expect(f.ruleId).toBe('DALFOX-XSS');
    expect(f.severity).toBe('high');
    expect(f.title).toBe('Verified XSS: q via inHTML');
    expect(f.codeSnippet).toContain('<svg onload=alert(1)');
    expect(f.metadata).toMatchObject({ verified: true, detectionMethod: 'reflection', confidence: 'high', parameter: 'q' });
    expect(classify(r).classification).toBe('covered');
  });

  it('DOM-XSS page: the A (AST) finding keeps dalfox\'s medium severity and is not "verified"', async () => {
    reply = { json: fx('dalfox3-dom.json'), stderr: '' };
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].severity).toBe('medium');
    expect(r.findings[0].title).toBe('DOM-based XSS: q via DOM-XSS');
    expect(r.findings[0].metadata).toMatchObject({ verified: false, detectionMethod: 'ast' });
    expect(classify(r).classification).toBe('covered');
  });

  it('closed port: status skipped / CONNECTION_FAILED -> target_unreachable gap, never covered', async () => {
    reply = { json: fx('dalfox3-closed.json'), stderr: fx('dalfox3-closed.stderr') };
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('connection refused');
    expect(classify(r).classification).toBe('gap');
  });

  it('closed port with no log line: the hint still names dalfox\'s error code', async () => {
    reply = { json: fx('dalfox3-closed.json'), stderr: '' };
    const r = await run();
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('CONNECTION_FAILED');
  });

  it('no report file -> errored, never covered', async () => {
    reply = { json: null, stderr: 'Error: something broke\n' };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('wrote no report');
    expect(classify(r).classification).toBe('errored');
  });

  it('a dalfox 2 style array report -> errored (it carries no run evidence), never covered', async () => {
    reply = { json: '[\n{}]', stderr: '' };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('dalfox 2 format');
    expect(classify(r).classification).toBe('errored');
  });

  it('a report with no target_summary -> errored, never covered', async () => {
    reply = { json: withMeta('dalfox3-clean.json', (m) => { delete m.target_summary; }), stderr: '' };
    const r = await run();
    expect(r.success).toBe(false);
    expect(classify(r).classification).toBe('errored');
  });

  it('meta.incomplete -> analysis_incomplete gap, findings kept', async () => {
    reply = { json: withMeta('dalfox3-reflect.json', (m) => { m.incomplete = true; }), stderr: '' };
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('incomplete');
    expect(classify(r).classification).toBe('gap');
  });

  it('runs `dalfox scan <url>` with a JSON report file and the whole budget as its timeout', async () => {
    const { DALFOX_BUDGET_MS } = await import('./dalfox.js');
    reply = { json: fx('dalfox3-clean.json'), stderr: '' };
    await run();
    expect(argvSeen).toHaveLength(1);
    expect(argvSeen[0].slice(0, 2)).toEqual(['scan', job.targetUrl]);
    expect(argvSeen[0]).toEqual(expect.arrayContaining(['--no-color', '--format', 'json', '--output']));
    expect(argvSeen[0]).not.toContain('--skip-headless');
    expect(timeoutsSeen[0]).toBe(DALFOX_BUDGET_MS);
  });
});

describe('dalfox entry filter, report parser and run evidence', () => {
  it('isRealDalfoxEntry needs a type AND a parameter, payload or PoC', async () => {
    const { isRealDalfoxEntry } = await import('./dalfox.js');
    for (const empty of [{}, null, [], 'x', { type: '' }, { type: 'V' }, { param: 'q' }, { type: 'V', param: '  ' }]) {
      expect(isRealDalfoxEntry(empty)).toBe(false);
    }
    expect(isRealDalfoxEntry({ type: 'V', param: 'q' })).toBe(true);
    expect(isRealDalfoxEntry({ type: 'R', payload: '<svg>' })).toBe(true);
    expect(isRealDalfoxEntry({ type: 'A', data: 'http://x/?q=1' })).toBe(true);
  });

  it('parseDalfoxReport accepts the real reports and refuses anything else', async () => {
    const { parseDalfoxReport } = await import('./dalfox.js');
    for (const n of ['dalfox3-clean.json', 'dalfox3-reflect.json', 'dalfox3-dom.json', 'dalfox3-closed.json']) {
      expect(parseDalfoxReport(fx(n)).ok).toBe(true);
    }
    expect(parseDalfoxReport('not json')).toEqual({ ok: false, reason: 'the report is not valid JSON' });
    expect(parseDalfoxReport('[]').ok).toBe(false);
    expect(parseDalfoxReport('{"meta":{}}').ok).toBe(false);
    expect(parseDalfoxReport('{"findings":[]}').ok).toBe(false);
  });

  it('dalfoxRunEvidence reads the real meta blocks', async () => {
    const { dalfoxRunEvidence, parseDalfoxReport } = await import('./dalfox.js');
    const meta = (n: string) => { const p = parseDalfoxReport(fx(n)); if (!p.ok) throw new Error(p.reason); return p.meta; };
    expect(dalfoxRunEvidence(meta('dalfox3-clean.json'))).toMatchObject({ tested: true, reported: 0, incomplete: false });
    expect(dalfoxRunEvidence(meta('dalfox3-reflect.json'))).toMatchObject({ tested: true, reported: 1, incomplete: false });
    expect(dalfoxRunEvidence(meta('dalfox3-closed.json'))).toMatchObject({ tested: false, unreachable: 'CONNECTION_FAILED' });
    expect(dalfoxRunEvidence({})).toMatchObject({ tested: false, unreachable: null });
  });
});

describe('dalfox finding-count cross-check', () => {
  it("dalfox's findings_count LOWER than the findings kept -> analysis_incomplete (the check is both ways)", async () => {
    reply = { json: withMeta('dalfox3-reflect.json', (m) => { m.findings_count = 0; }), stderr: '' };
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('reported 0 finding(s) but 1 could be read');
    expect(classify(r).classification).toBe('gap');
  });

  it("dalfox's findings_count higher than the findings kept -> analysis_incomplete, findings kept, both counts in the hint", async () => {
    reply = { json: withMeta('dalfox3-reflect.json', (m) => { m.findings_count = 3; }), stderr: '' };
    const r = await run();
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings).toHaveLength(1);
    expect(r.skipHint).toContain('reported 3 finding(s) but 1 could be read');
    expect(classify(r).classification).toBe('gap');
  });
});
