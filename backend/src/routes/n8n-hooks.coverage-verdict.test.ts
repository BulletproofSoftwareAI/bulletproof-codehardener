import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';

/**
 * R1 (CISO re-review 2026-08-15, finding R1 / condition 2) — THE n8n TRANSPORT
 * EMITS THE VERDICT IT COMPUTED.
 *
 * `POST /internal/findings/import` is the WRITE path for an n8n-orchestrated scan:
 * there is no earlier persisted assessment for it to carry, so whatever it computes
 * IS the verdict for that scan. It already ceilinged the score with a real coverage
 * assessment and persisted it (REQ-SB-063 / INT-010, pinned in
 * `coverage-read-paths.test.ts`), but its RESPONSE carried only
 * `{scanId, imported, score, qualityLevel}` — so the automation that called it was
 * told a ceilinged number with no statement that a coverage gap existed. Downstream,
 * a capped scan read as a clean one.
 *
 * The real scorer runs here; nothing in the coverage chain is mocked.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

// PARTIAL, not total (Q22 / CISO B1 wiring, 2026-08-17). A total factory makes every
// symbol not listed here `undefined` inside this suite, so the moment
// `n8n-hooks.routes.ts` imported a THIRD symbol from this module —
// `terminalVerdictForUnassessedScan` — all four arms below took a 500 and asserted
// against `undefined`. The two stubs are kept for the reason they were added; every
// other export is now the REAL one.
//
// Importing the real module is side-effect-free: `scan.queue.ts`'s only module-level
// construction is `new Queue(...)` and BullMQ connects lazily — verified by running a
// suite that imports it unmocked with `REDIS_URL` pointed at a dead port, which passes
// with no connection error and no open handle under the hanging-process reporter.
vi.mock('../services/queue/scan.queue.js', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  batchGetPriorDismissedStatuses: vi.fn().mockResolvedValue(new Map()),
  findingFingerprint: vi.fn().mockReturnValue(null),
}));
vi.mock('../controllers/suppressions.controller.js', () => ({
  applySuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../services/defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

/** Pull the POST /findings/import handler straight off the router stack. */
async function importHandler() {
  const { n8nHooksRoutes } = await import('./n8n-hooks.routes.js');
  const layer = (n8nHooksRoutes as any).stack.find(
    (l: any) => l.route?.path === '/findings/import' && l.route.methods.post
  );
  return layer.route.stack[layer.route.stack.length - 1].handle;
}

/**
 * One posted result set with a DEEP analyzer that never ran. `opengrep` is a deep
 * scanner and `tool_not_installed` is an explicit gap reason, so this ceilings at 600
 * while the un-ceilinged score for zero findings would be a clean 1000.
 */
const DEEP_GAP_RESULTS = [
  { scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: 1 },
  { scanner: 'trivy', success: true, skipped: false, findings: [], duration: 5 },
  { scanner: 'gitleaks', success: true, skipped: false, findings: [], duration: 5 },
];

/** Every analyzer ran and found nothing — no gap, nothing to caveat. */
const CLEAN_RESULTS = [
  { scanner: 'trivy', success: true, skipped: false, findings: [], duration: 5 },
  { scanner: 'gitleaks', success: true, skipped: false, findings: [], duration: 5 },
];

beforeEach(() => {
  vi.clearAllMocks();
  dbExecute.mockResolvedValue({ rows: [] });
});

// The first import of the router loads the whole route and scoring graph. On a
// loaded host that alone outran the 10 s test timeout of the first test (seen:
// 10038 ms), so it is done here, under a hook timeout sized for it, and each
// test measures only its own request.
beforeAll(async () => { await importHandler(); }, 120000);

describe('R1 — POST /internal/findings/import emits the coverage verdict', () => {
  it('a ceilinged scan is NOT reported to n8n as a bare number', async () => {
    const handler = await importHandler();
    const res = mockRes();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: DEEP_GAP_RESULTS } } as any, res);

    const body = res.json.mock.calls[0][0];

    // Unchanged: the response still reports what was actually persisted.
    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('moderate');

    // Added: the verdict that number was reached by.
    expect(body.coverage).toBeDefined();
    expect(body.coverage.evaluated).toBe(true);
    expect(body.coverage.ceilingApplied).toBe(true);
    expect(body.coverage.gapCount).toBeGreaterThan(0);
    expect(body.coverage.explanation).toContain('opengrep');
    expect(body.coverage.explanation).toContain('tool_not_installed');

    // ...and the caveat, in the one wording every other surface uses.
    expect(body.notice).toContain('CAPPED by a coverage gap, not earned');
    expect(body.notice).toContain('Restore the missing analyzer(s)');
  });

  it('VACUITY GUARD: a fully-covered import gets 1000, no ceiling and NO caveat', async () => {
    // Without this arm the assertions above could pass because every import had
    // started reporting a gap.
    const handler = await importHandler();
    const res = mockRes();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: CLEAN_RESULTS } } as any, res);

    const body = res.json.mock.calls[0][0];
    expect(body.score).toBe(1000);
    expect(body.coverage.ceilingApplied).toBe(false);
    expect(body.coverage.gapCount).toBe(0);
    expect(body.notice).toBeUndefined();
  });

  it('the emitted verdict is the one PERSISTED, not a second opinion', async () => {
    // The response and the row must agree: an integration that trusts the response
    // and an operator who later opens the scan must see the same coverage facts.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      if (sqlText(q).includes('UPDATE scans')) updates.push({ text: sqlText(q), values: q.values });
      return Promise.resolve({ rows: [] });
    });

    const handler = await importHandler();
    const res = mockRes();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: DEEP_GAP_RESULTS } } as any, res);

    const scanUpdate = updates.find(u => u.text.includes("SET status = 'completed'"))!;
    // Bind order: score, score_raw, quality_level, coverage_assessment, ...
    const persisted = JSON.parse(scanUpdate.values[3] as string);
    const body = res.json.mock.calls[0][0];

    expect(body.coverage.evaluated).toBe(persisted.evaluated);
    expect(body.coverage.gapCount).toBe(persisted.gapCount);
    expect(body.coverage.ceilingApplied).toBe(persisted.ceilingApplied);
    expect(body.coverage.explanation).toBe(persisted.explanation);
    expect(body.score).toBe(scanUpdate.values[0]);
  });

  it('a client-supplied 1000 for a gapped scan is answered with the gap, not the claim', async () => {
    // The clamp already refused to STORE the posted 1000. Before this change the
    // caller was told "600" with no reason, which reads as a scoring quirk rather
    // than as "your deep analyzer never ran".
    const handler = await importHandler();
    const res = mockRes();
    await handler(
      { body: { scanId: SCAN, projectId: PROJECT, results: DEEP_GAP_RESULTS, score: 1000, qualityLevel: 'excellent' } } as any,
      res
    );

    const body = res.json.mock.calls[0][0];
    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('moderate');
    expect(body.coverage.ceilingApplied).toBe(true);
    expect(body.notice).toBeTruthy();
  });
});
