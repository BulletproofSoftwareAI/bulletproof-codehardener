/**
 * GET /scans/:id/findings serves why a finding is not open.
 *
 * Measured by reading scans.controller.ts at c23d735 (2026-11-15): its
 * `transformFinding` served `status` but neither `dismissed_reason` nor
 * `dismissed_at`, while GET /findings (findings.controller.ts) served both. The
 * dashboard's scan page reads this endpoint, so a carried-forward or
 * default-excluded finding fetched there arrived with no word of why.
 */
import { describe, it, expect, vi } from 'vitest';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

import { getScanFindings } from './scans.controller.js';

const SCAN = '33333333-3333-3333-3333-333333333333';
const REASON = '[Auto] Carried forward from scan s-1 (2026-11-01): the same scanner, rule and file (any line) was marked ignored there; no reason was recorded there';

describe('GET /scans/:id/findings', () => {
  it('serves dismissedReason and dismissedAt', async () => {
    dbExecute.mockImplementation(async (q: { strings: TemplateStringsArray }) => {
      const t = q.strings.join('?');
      if (t.includes('SELECT s.id FROM scans s')) return { rows: [{ id: SCAN }] };
      if (t.includes('SELECT COUNT(*)')) return { rows: [{ count: '2' }] };
      return { rows: [
        { id: 'f-1', scan_id: SCAN, severity: 'high', title: 't', status: 'ignored', dismissed_reason: REASON, dismissed_at: '2026-11-15T10:00:00.000Z' },
        { id: 'f-2', scan_id: SCAN, severity: 'high', title: 't', status: 'open', dismissed_reason: null, dismissed_at: null },
      ] };
    });
    const res: any = { status: vi.fn(() => res), json: vi.fn(() => res) };
    await getScanFindings({ params: { id: SCAN }, query: { status: 'all' }, user: { id: 'u-1' } } as any, res);
    const body = res.json.mock.calls[0][0];
    expect(body.data[0]).toMatchObject({ status: 'ignored', dismissedReason: REASON, dismissedAt: '2026-11-15T10:00:00.000Z' });
    expect(body.data[1]).toMatchObject({ status: 'open', dismissedReason: null, dismissedAt: null });
  });
});
