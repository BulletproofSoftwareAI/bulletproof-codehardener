/**
 * BackstopJS results. Fixtures are real BackstopJS 6.3.25 reports captured in the
 * scanner-extended image against a local page:
 *   backstop-pass.json   page unchanged since the reference (pass, 0.00%)
 *   backstop-fail.json   page changed after the reference (fail, 99.97%)
 *   backstop-dead.json   target port closed: BackstopJS marks the pair "pass" with
 *                        `engineErrorMsg: net::ERR_UNSAFE_PORT` and prints "1 Passed"
 *   backstop-noref.json  `test` with no reference: fail, `error`, no diff
 * The report's existence used to be the only check in auto-config mode, so a run
 * whose page never loaded read as a clean baseline.
 */
import { describe, it, expect, vi } from 'vitest';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { backstopResultFromReport, runBackstop } from './backstop.js';

/** The `backstop test --config=<dir>/backstop-auto.json` double writes `autoReport` where that config points. */
let autoReport: string | null = null;
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const m = /backstop test --config=(\S+)\/backstop-auto\.json/.exec(cmd);
    if (m && autoReport !== null) {
      mkdirSync(path.join(m[1], 'data', 'json_report'), { recursive: true });
      writeFileSync(path.join(m[1], 'data', 'json_report', 'jsonReport.json'), autoReport);
    }
    callback?.(null, { stdout: cmd.startsWith('test -f') ? 'missing\n' : '', stderr: '' });
    return { on: vi.fn() };
  }),
}));
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));

const FX = path.join(__dirname, '__fixtures__', 'backstop');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const parse = (content: string) => backstopResultFromReport(content, Date.now());
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

describe('BackstopJS report -> result', () => {
  it('a changed page is a high visual-regression finding (positive control)', () => {
    const r = parse(fx('backstop-fail.json'));
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].title).toBe('BackstopJS: Visual Regression - Homepage (desktop)');
    expect(r.findings[0].severity).toBe('high');
    expect(r.findings[0].metadata?.misMatchPercentage).toBe(99.97);
    expect(classify(r).classification).toBe('covered');
  });

  it('an unchanged page is covered with 0 findings and says how many pairs were compared', () => {
    const r = parse(fx('backstop-pass.json'));
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(r.findings).toHaveLength(0);
    expect(r.evidence?.scanScope).toBe('1 of 1 scenario/viewport pair(s) compared');
    expect(classify(r).classification).toBe('covered');
  });

  it('a page that never loaded ("pass" + engineErrorMsg net::ERR_*) is target_unreachable, never a clean pass', () => {
    const r = parse(fx('backstop-dead.json'));
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('net::ERR_UNSAFE_PORT');
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('gap');
  });

  it('a pair that could not be compared (no reference) is errored, not "Visual Regression - undefined"', () => {
    const r = parse(fx('backstop-noref.json'));
    expect(r.success).toBe(false);
    expect(r.error).toContain('Reference file not found');
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('errored');
  });

  it('some pairs compared and some not -> analysis_incomplete, keeping the compared findings', () => {
    const fail = JSON.parse(fx('backstop-fail.json'));
    const dead = JSON.parse(fx('backstop-dead.json'));
    const r = parse(JSON.stringify({ ...fail, tests: [...fail.tests, ...dead.tests] }));
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings).toHaveLength(1);
    expect(r.skipHint).toContain('compared 1 of 2');
  });

  it('{}, {"tests":[]}, placeholder pairs, non-JSON -> errored', () => {
    for (const body of ['{}', '{"testSuite":"x","tests":[]}', '{"tests":[{}]}', '{"tests":[{"status":"fail","pair":{"diff":{}}}]}', 'not json', '[]']) {
      const r = parse(body);
      expect(r.success, body).toBe(false);
      expect(r.findings, body).toHaveLength(0);
      expect(classify(r).classification, body).toBe('errored');
    }
  });
});

describe('BackstopJS auto-config run (target URL, no backstop.json)', () => {
  const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:9/' } as unknown as ScanJobData;

  it('a report whose page never loaded is target_unreachable, not "Baseline captured"', async () => {
    autoReport = fx('backstop-dead.json');
    const r = await runBackstop(job);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.rawOutput ?? '').not.toContain('Baseline captured');
    expect(classify(r).classification).toBe('gap');
  });

  it('a report with a compared pair is covered (positive control)', async () => {
    autoReport = fx('backstop-pass.json');
    const r = await runBackstop(job);
    expect(r.success).toBe(true);
    expect(r.evidence?.scanScope).toBe('1 of 1 scenario/viewport pair(s) compared');
    expect(classify(r).classification).toBe('covered');
  });
});
