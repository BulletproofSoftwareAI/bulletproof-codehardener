/**
 * POST /internal/findings/import stores findings by the SAME insert-time rule as
 * the in-process queue (scan.queue.ts `dispositionAtInsert`).
 *
 * Measured by reading n8n-hooks.routes.ts at c23d735 (2026-11-15): the route did
 * `effectiveStatus = priorStatus || 'open'` and its INSERT had no
 * `dismissed_reason` / `dismissed_at` columns at all, so on this transport a
 * carried-forward status had no reason, `fixed` was carried, and a finding a
 * scanner's default rule set aside was stored open.
 */
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';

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

import { withDefaultExclusion, defaultExclusionReason } from '../services/scanners/left-out.js';

type Q = { strings: string[]; values: unknown[] };
const text = (q: Q) => q.strings.join('?');
const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const EXCLUSION = { rule: 'gosec.exclude-dir-vendor', why: 'third-party code', source: '--exclude-dir=vendor' };

async function importHandler() {
  const { n8nHooksRoutes } = await import('./n8n-hooks.routes.js');
  const layer = (n8nHooksRoutes as any).stack.find((l: any) => l.route?.path === '/findings/import' && l.route.methods.post);
  return layer.route.stack[layer.route.stack.length - 1].handle;
}
const res = () => { const r: any = {}; r.status = vi.fn(() => r); r.json = vi.fn(() => r); return r; };
const f = (over: Record<string, unknown> = {}) => ({
  ruleId: 'G101', title: 't', description: 'd', severity: 'high', filePath: 'a.go', lineNumber: 3,
  columnNumber: null, codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: false, fixDescription: null,
  metadata: {}, ...over,
});

beforeAll(async () => { await importHandler(); }, 120000);
beforeEach(() => {
  vi.clearAllMocks();
  dbExecute.mockImplementation(async (q: Q) => {
    if (text(q).includes('DISTINCT ON (f.scanner, f.rule_id, f.file_path, f.line_number)')) {
      return { rows: [
        { scanner: 'gosec', rule_id: 'G101', file_path: 'a.go', status: 'deferred', dismissed_reason: 'next sprint',
          scan_id: 'scan-0', scan_created_at: '2026-11-02T00:00:00Z', carried_forward: null, line_number: 3, code_snippet: null },
        { scanner: 'gosec', rule_id: 'G102', file_path: 'a.go', status: 'fixed', dismissed_reason: null,
          scan_id: 'scan-0', scan_created_at: '2026-11-02T00:00:00Z', carried_forward: null, line_number: 3, code_snippet: null },
        // gosec's measured `code` form: each line prefixed with its own number.
        { scanner: 'gosec', rule_id: 'G401', file_path: 'b.go', status: 'ignored', dismissed_reason: 'legacy checksum',
          scan_id: 'scan-0', scan_created_at: '2026-11-02T00:00:00Z', carried_forward: null, line_number: 9,
          code_snippet: '8: func main() {\n9: \tfmt.Println(md5.Sum(b))\n10: }\n' },
      ] };
    }
    return { rows: [{}] };
  });
});

describe('n8n import: insert-time disposition', () => {
  it('carried forward with its reason, fixed not carried, default exclusion ignored', async () => {
    const handler = await importHandler();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: [
      { scanner: 'gosec', success: true, duration: 1, findings: [
        f(),
        f({ ruleId: 'G102' }),
        withDefaultExclusion(f({ ruleId: 'G103' }) as any, EXCLUSION),
      ] },
    ] } } as any, res());
    const rows = dbExecute.mock.calls.map((c) => c[0] as Q).filter((q) => text(q).includes('INSERT INTO findings'))
      .map((q) => ({ status: q.values[5], reason: q.values[17], metadata: JSON.parse(q.values[16] as string) }));
    expect(rows[0].status).toBe('deferred');
    expect(rows[0].reason).toBe('[Auto] Carried forward from scan scan-0 (2026-11-02): the same scanner, rule and file was marked deferred there, matched at the same line (line 3); reason given there: next sprint');
    expect(rows[1]).toMatchObject({ status: 'open', reason: null });
    expect(rows[1].metadata.earlierFixed.scanId).toBe('scan-0');
    expect(rows[2]).toMatchObject({ status: 'ignored', reason: defaultExclusionReason(EXCLUSION) });
  });
});

describe('n8n import: the same line-aware match as the in-process queue', () => {
  const rowsOf = () => dbExecute.mock.calls.map((c) => c[0] as Q).filter((q) => text(q).includes('INSERT INTO findings'))
    .map((q) => ({ line: q.values[9], status: q.values[5], reason: q.values[17] as string | null }));

  it('five findings of one rule in one file, one dismissed: only that one carries', async () => {
    const handler = await importHandler();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: [
      { scanner: 'gosec', success: true, duration: 1, findings: [1, 2, 3, 4, 5].map((l) => f({ lineNumber: l, title: `t${l}` })) },
    ] } } as any, res());
    expect(rowsOf().map((r) => r.status)).toEqual(['open', 'open', 'deferred', 'open', 'open']);
  });

  it('shifted line with an equal snippet carries once; a different snippet arrives open', async () => {
    const handler = await importHandler();
    const g401 = (line: number, body: string, title: string) => f({ ruleId: 'G401', filePath: 'b.go', lineNumber: line, title,
      codeSnippet: `${line - 1}: func main() {\n${line}: \t${body}\n${line + 1}: }\n` });
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: [
      { scanner: 'gosec', success: true, duration: 1, findings: [
        g401(12, 'fmt.Println(md5.Sum(b))', 'moved'),
        g401(30, 'fmt.Println(md5.Sum(b))', 'copy'),
        g401(40, 'fmt.Println(md5.Sum(c))', 'other'),
      ] },
    ] } } as any, res());
    const rows = rowsOf();
    expect(rows.map((r) => r.status)).toEqual(['ignored', 'open', 'open']);
    expect(rows[0].reason).toContain('matched by the same code at a different line (line 9 → line 12)');
  });
});
