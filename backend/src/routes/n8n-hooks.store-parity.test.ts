/**
 * The n8n transport stores what the in-process queue stores for the same scanner
 * results (0.2.2 review, defect 3).
 *
 * Measured by reading and running n8n-hooks.routes.ts at 3f07a4b (2026-11-15):
 *  - `POST /internal/scanners/execute` answered with scanner, success, findingsCount,
 *    duration, findings, rawOutput and error only: `skipped`, `skipReason`, `skipHint`
 *    and `evidence` (so `evidence.leftOut`) were dropped, and neither the non-vacuity
 *    gate nor the spawn chokepoint's refusals were applied. A tool_not_installed skip
 *    or a vacuous run therefore reached the import as `success: true`, not skipped.
 *  - `POST /internal/findings/import` wrote no `scanners_executed` (so no `_finding_intake`
 *    row, and no `evidence.leftOut` of any scanner), did not apply the non-vacuity gate
 *    to what was posted, had no in-scan dedup, and a posted duplicate hit the unique
 *    index (23505) and failed the import part-way with a 500.
 * The shipped workflow n8n-workflows/scan-orchestrator.json pushes the execute response
 * whole into `results` and posts that array to the import.
 *
 * Both handlers run for real off the router stack; the database is a stub that records
 * each statement, and `pipeline.js` is the real module with one adapter replaced.
 */
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';
import type { ScannerResult } from '../types/index.js';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));
vi.mock('../controllers/suppressions.controller.js', () => ({ applySuppressions: vi.fn().mockResolvedValue(0) }));
vi.mock('../services/defectdojo/index.js', () => ({ importScanToDefectDojo: vi.fn().mockResolvedValue(undefined) }));

const adapter = vi.hoisted(() => ({ run: null as null | ((d: unknown) => Promise<ScannerResult>) }));
vi.mock('../services/scanners/pipeline.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../services/scanners/pipeline.js')>();
  return {
    ...real,
    // The dev host has no /scan-target to read a git configuration from.
    switchOffTargetGitPrograms: vi.fn().mockResolvedValue(undefined),
    SCANNER_MAP: { ...real.SCANNER_MAP, gitleaks: (d: unknown) => adapter.run!(d), checkov: (d: unknown) => adapter.run!(d) },
  };
});

import { startTool, takeRefusals } from '../services/scanners/spawn/chokepoint.js';
import { leftOutCounted } from '../services/scanners/left-out.js';

type Q = { strings: string[]; values: unknown[] };
const text = (q: Q) => q.strings.join('?');
const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';

async function handler(path: string) {
  const { n8nHooksRoutes } = await import('./n8n-hooks.routes.js');
  const layer = (n8nHooksRoutes as any).stack.find((l: any) => l.route?.path === path && l.route.methods.post);
  return layer.route.stack[layer.route.stack.length - 1].handle;
}
const mkRes = () => { const r: any = {}; r.status = vi.fn(() => r); r.json = vi.fn(() => r); return r; };

async function execute(scanner: string): Promise<{ status: number; body: Record<string, any> }> {
  const res = mkRes();
  await (await handler('/scanners/execute'))({ body: { scanId: SCAN, projectId: PROJECT, scanner } } as any, res);
  return { status: res.status.mock.calls[0]?.[0] ?? 200, body: res.json.mock.calls[0][0] };
}

async function importResults(results: unknown[]): Promise<{ status: number; body: Record<string, any> }> {
  const res = mkRes();
  await (await handler('/findings/import'))({ body: { scanId: SCAN, projectId: PROJECT, results } } as any, res);
  return { status: res.status.mock.calls[0]?.[0] ?? 200, body: res.json.mock.calls[0][0] };
}

const inserts = () => dbExecute.mock.calls.map((c) => c[0] as Q).filter((q) => text(q).includes('INSERT INTO findings'));
const completion = () => dbExecute.mock.calls.map((c) => c[0] as Q)
  .find((q) => text(q).includes('UPDATE scans') && text(q).includes("status = 'completed'"));
/** The stored scans.scanners_executed, or undefined when the completion UPDATE wrote none. */
function storedExecuted(): Array<Record<string, any>> | undefined {
  const upd = completion();
  if (!upd || !text(upd).includes('scanners_executed')) return undefined;
  const v = upd.values.find((x) => typeof x === 'string' && x.includes('"_finding_intake"'));
  return v === undefined ? undefined : JSON.parse(v as string);
}

const finding = (over: Record<string, unknown> = {}) => ({
  ruleId: 'aws-access-key-id', title: 'Secret Detected: AWS', description: 'd', severity: 'high' as const, filePath: 'settings.py',
  lineNumber: 3, columnNumber: 1, codeSnippet: 'Line 3: ****', cweId: 'CWE-798', owaspCategory: null,
  fixAvailable: true, fixDescription: null, metadata: {}, ...over,
});

/** The result shapes of the review's import probe (review-0.2.2/area1/import-probe.mjs). */
const NOT_INSTALLED: ScannerResult = {
  scanner: 'checkov', success: true, skipped: true, skipReason: 'tool_not_installed',
  skipHint: 'checkov is not installed in this scanner image', findings: [], duration: 1,
  rawOutput: 'checkov NOT RUN: checkov not installed',
};
const LEFT_OUT = leftOutCounted({
  rule: 'gitleaks.allowlist-paths', what: 'files under node_modules/', why: 'third-party code',
  source: 'scanner-configs/gitleaks.toml [allowlist] paths',
}, 4, 'files');

beforeAll(async () => { await handler('/findings/import'); }, 120000);
beforeEach(() => {
  vi.clearAllMocks();
  adapter.run = null;
  dbExecute.mockImplementation(async () => ({ rows: [{}] }));
});

describe('POST /internal/scanners/execute answers with the whole result, gated as in the pipeline', () => {
  it('a tool_not_installed skip keeps skipped, skipReason and skipHint', async () => {
    adapter.run = async () => ({ ...NOT_INSTALLED });
    const { status, body } = await execute('checkov');
    expect(status).toBe(200);
    expect(body).toMatchObject({ scanner: 'checkov', success: true, skipped: true, skipReason: 'tool_not_installed',
      skipHint: NOT_INSTALLED.skipHint, findingsCount: 0 });
  });

  it('evidence, with its leftOut, is in the answer', async () => {
    adapter.run = async () => ({ scanner: 'gitleaks', success: true, findings: [finding()], duration: 3, rawOutput: '[{}]',
      evidence: { filesAnalyzed: 7, leftOut: [LEFT_OUT] } });
    const { body } = await execute('gitleaks');
    expect(body.evidence.leftOut).toEqual([LEFT_OUT]);
    expect(body.evidence.filesAnalyzed).toBe(7);
    expect(body.findingsCount).toBe(1);
  });

  it('a clean run on a degenerate frame is the non-vacuity gate\'s vacuous_success, not a clean pass', async () => {
    adapter.run = async () => ({ scanner: 'checkov', success: true, findings: [], duration: 1, rawOutput: '' });
    const { body } = await execute('checkov');
    expect(body).toMatchObject({ success: false, skipped: true, skipReason: 'vacuous_success' });
  });

  it('a start the spawn chokepoint refused is the scanner\'s tool_error, even when the adapter swallowed it', async () => {
    adapter.run = async () => {
      try { startTool('gitleaks', 'sh', ['-c', 'id'], { env: {} }); } catch { /* swallowed by the adapter */ }
      return { scanner: 'gitleaks', success: true, findings: [], duration: 1, rawOutput: '[]' };
    };
    const { body } = await execute('gitleaks');
    expect(body.success).toBe(false);
    expect(body.error).toMatch(/^tool_error: the spawn chokepoint refused 1 start\(s\) of gitleaks/);
    expect(takeRefusals()).toEqual([]);
  });

  it('the operator prose it now carries is redacted as the stored row is (n8n keeps response bodies)', async () => {
    const url = 'https://' + 'user:pa55word' + '@staging.example.test/app';
    adapter.run = async () => ({ scanner: 'checkov', success: true, skipped: true, skipReason: 'target_unreachable',
      skipHint: `no answer from ${url}`, findings: [], duration: 1, rawOutput: 'x',
      evidence: { configuration: `target ${url}`, scanScope: `scope ${url}` } });
    const { body } = await execute('checkov');
    expect(JSON.stringify({ h: body.skipHint, e: body.evidence })).not.toContain('pa55word');
    expect(body.skipHint).toContain('staging.example.test');
  });

  it("an error that quotes the tool's own output is redacted too", async () => {
    const url = 'https://' + 'user:pa55word' + '@registry.example.test/v2';
    adapter.run = async () => ({ scanner: 'checkov', success: false, findings: [], duration: 1,
      error: `checkov printed no report (exit status 1; it said: cannot reach ${url})` });
    const { body } = await execute('checkov');
    expect(body.success).toBe(false);
    expect(body.error).toContain('registry.example.test');
    expect(body.error).not.toContain('pa55word');
  });

  it('a scanner that throws answers as the pipeline records it: failed, with the redacted error', async () => {
    adapter.run = async () => { throw new Error('checkov exploded'); };
    const { status, body } = await execute('checkov');
    expect(status).toBe(200);
    expect(body).toMatchObject({ scanner: 'checkov', success: false, findings: [], error: 'checkov exploded' });
  });
});

describe('POST /internal/findings/import stores what the queue stores', () => {
  it('scanners_executed is written: each posted analyzer with its skip and leftOut, plus the _finding_intake row', async () => {
    await importResults([
      { ...NOT_INSTALLED },
      { scanner: 'gitleaks', success: true, findings: [finding()], duration: 3, rawOutput: '[{}]', evidence: { leftOut: [LEFT_OUT] } },
    ]);
    const stored = storedExecuted();
    expect(stored, 'the completion UPDATE writes scanners_executed').toBeDefined();
    const by = Object.fromEntries(stored!.map((r) => [r.scanner, r]));
    expect(by.checkov).toMatchObject({ success: true, skipped: true, skipReason: 'tool_not_installed' });
    expect(by.gitleaks.evidence.leftOut).toEqual([LEFT_OUT]);
    expect(by._finding_intake.evidence.leftOut[0]).toMatchObject({ rule: 'finding-intake.in-scan-duplicate', count: 0 });
  });

  it('a posted vacuous run is gated here too: stored and scored as vacuous_success', async () => {
    await importResults([{ scanner: 'checkov', success: true, findings: [], duration: 1, rawOutput: '' }]);
    const by = Object.fromEntries((storedExecuted() ?? []).map((r) => [r.scanner, r]));
    expect(by.checkov).toMatchObject({ success: false, skipped: true, skipReason: 'vacuous_success' });
    // The coverage that ceilings the score has it as a gap (executedCount counts the census row).
    const coverage = JSON.parse(completion()!.values[3] as string);
    expect(JSON.stringify(coverage.gaps)).toContain('vacuous_success');
    expect(JSON.stringify(coverage.gaps)).toContain('checkov');
  });

  it('a posted duplicate is stored once and counted, as in the queue', async () => {
    await importResults([{ scanner: 'gitleaks', success: true, duration: 1, rawOutput: '[{}]', findings: [finding(), finding()] }]);
    expect(inserts()).toHaveLength(1);
    const intake = (storedExecuted() ?? []).find((r) => r.scanner === '_finding_intake');
    expect(intake?.evidence.leftOut[0]).toMatchObject({ count: 1, examples: ['gitleaks aws-access-key-id settings.py:3'] });
  });

  it('a copy the unique index refuses (23505) is counted and the import goes on', async () => {
    let n = 0;
    dbExecute.mockImplementation(async (q: Q) => {
      // The index reads a null line as 0: a copy with line 0 is the same row to it.
      if (text(q).includes('INSERT INTO findings') && ++n === 2) throw Object.assign(new Error('duplicate key'), { code: '23505' });
      return { rows: [{}] };
    });
    const { status } = await importResults([{ scanner: 'gitleaks', success: true, duration: 1, rawOutput: '[{}]', findings: [
      finding({ lineNumber: null }), finding({ lineNumber: 0 }), finding({ lineNumber: 9, title: 'third' }),
    ] }]);
    expect(status).toBe(200);
    expect(inserts()).toHaveLength(3);
    const intake = (storedExecuted() ?? []).find((r) => r.scanner === '_finding_intake');
    expect(intake?.evidence.leftOut[0].count).toBe(1);
    // The refused copy is not counted in the stored totals: two findings, both open.
    const counts = JSON.parse(completion()!.values.find((v) => typeof v === 'string' && v.includes('"raw"')) as string);
    expect(counts).toMatchObject({ total: 2, raw: { total: 2 } });
  });
});
