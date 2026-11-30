/**
 * "Zero open" on every surface that reports it (operator ruling 2026-11-29,
 * "Exclude info from done"): open findings of severity low and above still need
 * work, open info findings are counted beside them, and the existing `total` /
 * `open` fields keep counting both.
 *
 * Each surface is driven through its real handler with the database mocked, once
 * with info-only open findings (zero open) and once with one low finding added
 * (the negative control: it counts).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
const poolQuery = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a) },
  pool: { query: (...a: unknown[]) => poolQuery(...a) },
}));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

// Stand-ins for Redis and outbound work these handlers import but this file does not drive
// (same partial mock as coverage-read-paths.test.ts).
vi.mock('../queue/scan.queue.js', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  addScanJob: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(undefined),
  syncProjectToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

import { getDashboardSummary } from '../../controllers/dashboard.controller.js';
import { getScan } from '../../controllers/scans.controller.js';
import { getProjectStats } from '../../controllers/projects.controller.js';
import { previewBadge } from '../../controllers/badges.controller.js';
import { handleMcpTool } from '../mcp/server.js';
import { reportsRoutes } from '../../routes/reports.routes.js';
import { ACTIONABLE_SEVERITIES, INFORMATIONAL_SEVERITY } from './open-findings.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const OWNER = '11111111-1111-1111-1111-111111111111';
const BADGE = '55555555-5555-5555-5555-555555555555';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  res.send = vi.fn(() => res);
  res.setHeader = vi.fn(() => res);
  return res;
}
/** The wire form, as a client reads it. */
const bodyOf = (res: any) => JSON.parse(JSON.stringify(res.json.mock.calls[0][0])).data;

/** Open counts by severity. INFO_ONLY is "zero open"; WITH_LOW adds one low finding. */
const INFO_ONLY = { critical: 0, high: 0, medium: 0, low: 0, info: 5 };
const WITH_LOW = { ...INFO_ONLY, low: 1 };
const total = (c: typeof INFO_ONLY) => c.critical + c.high + c.medium + c.low + c.info;
const asStrings = (c: Record<string, number>) =>
  Object.fromEntries(Object.entries(c).map(([k, v]) => [k, String(v)]));

beforeEach(() => vi.clearAllMocks());

describe('dashboard summary: the headline open count', () => {
  async function summary(open: typeof INFO_ONLY) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('COUNT(*) as count FROM projects')) return Promise.resolve({ rows: [{ count: '1' }] });
      if (t.includes('avg_score')) return Promise.resolve({ rows: [{ total: '1', completed: '1', avg_score: 1000 }] });
      if (t.includes('coverage_assessments')) {
        return Promise.resolve({ rows: [{ coverage: [], coverage_assessments: [], quality_levels: [] }] });
      }
      if (t.includes('open_total')) {
        // The aggregate must count open info itself; a row without it reads as 0.
        expect(t).toContain("f.status = 'open' AND f.severity = 'info') as info");
        return Promise.resolve({ rows: [{ open_total: String(total(open)), ...asStrings(open) }] });
      }
      return Promise.resolve({ rows: [] });
    });
    const res = mockRes();
    await getDashboardSummary({ user: { id: OWNER } } as any, res);
    return bodyOf(res);
  }

  it('info-only open findings: zero actionable, the info counted beside it, total unchanged', async () => {
    const s = await summary(INFO_ONLY);
    expect(s.openFindings).toMatchObject({ total: 5, actionable: 0, informational: 5, low: 0, info: 5 });
  });

  it('negative control: one low finding is one actionable finding', async () => {
    const s = await summary(WITH_LOW);
    expect(s.openFindings).toMatchObject({ total: 6, actionable: 1, informational: 5, low: 1 });
  });
});

describe('GET /scans/:id: openActionable and openInformational', () => {
  async function scan(open: typeof INFO_ONLY) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('FROM scans s') && t.includes('JOIN projects p')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            findings_count: { ...open, total: total(open) }, scanners_executed: null,
            created_at: '2026-11-29T00:00:00Z',
          }],
        });
      }
      if (t.includes("FILTER (WHERE f.status = 'false_positive')")) return Promise.resolve({ rows: [{}] });
      return Promise.resolve({ rows: [] });
    });
    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
    return bodyOf(res);
  }

  it('info-only: zero actionable; findingsCount itself is unchanged and carries no new keys', async () => {
    const s = await scan(INFO_ONLY);
    expect(s.openActionable).toBe(0);
    expect(s.openInformational).toBe(5);
    expect(s.findingsCount).toEqual(INFO_ONLY);
  });

  it('negative control: one low finding is one actionable finding', async () => {
    const s = await scan(WITH_LOW);
    expect(s.openActionable).toBe(1);
    expect(s.openInformational).toBe(5);
  });
});

describe('GET /scans/:id: per-analyzer and per-file openActionable', () => {
  /** vale ran and has open findings; `actionable` of them are low and above. */
  async function scanWith(actionable: number) {
    const seen: Array<{ text: string; values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      seen.push({ text: t, values: q.values });
      if (t.includes('FROM scans s') && t.includes('JOIN projects p')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            findings_count: { ...INFO_ONLY, low: actionable, total: 5 + actionable },
            scanners_executed: [{ scanner: 'vale', success: true, findings: 5 + actionable, duration: 1 }],
            created_at: '2026-11-29T00:00:00Z',
          }],
        });
      }
      if (t.includes('GROUP BY f.file_path')) {
        return Promise.resolve({
          rows: [{ path: 'README.md', total_findings: 5 + actionable, open_findings: 5 + actionable,
            open_actionable_findings: actionable, resolved_findings: 0, scanners: ['vale'] }],
        });
      }
      if (t.includes('GROUP BY COALESCE(f.tool_name, f.scanner)')) {
        return Promise.resolve({ rows: [{ scanner_name: 'vale', open_count: 5 + actionable, actionable_count: actionable }] });
      }
      if (t.includes("FILTER (WHERE f.status = 'false_positive')")) return Promise.resolve({ rows: [{}] });
      return Promise.resolve({ rows: [] });
    });
    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
    return { body: bodyOf(res), seen };
  }

  it('the two queries count only open findings of severity low and above', async () => {
    const { seen } = await scanWith(0);
    const files = seen.find((q) => q.text.includes('GROUP BY f.file_path'))!;
    expect(files.text).toMatch(/f\.status = 'open' AND f\.severity IN\s+\)::int as open_actionable_findings/);
    expect(files.values).toContainEqual([...ACTIONABLE_SEVERITIES]);
    const scanners = seen.find((q) => q.text.includes('GROUP BY COALESCE(f.tool_name, f.scanner)'))!;
    expect(scanners.text).toMatch(/FILTER \(WHERE f\.severity IN\s+\)::int as actionable_count/);
    expect(scanners.values).toContainEqual([...ACTIONABLE_SEVERITIES]);
  });

  it('info-only: the analyzer and the file have 0 actionable, their open counts unchanged', async () => {
    const { body } = await scanWith(0);
    expect(body.scannerResults[0]).toMatchObject({ scanner: 'vale', findingsCount: 5, openActionable: 0 });
    expect(body.filesScanned[0]).toMatchObject({ path: 'README.md', openFindings: 5, openActionable: 0 });
  });

  it('negative control: one low finding is 1 actionable on both', async () => {
    const { body } = await scanWith(1);
    expect(body.scannerResults[0]).toMatchObject({ findingsCount: 6, openActionable: 1 });
    expect(body.filesScanned[0]).toMatchObject({ openFindings: 6, openActionable: 1 });
  });
});

describe('GET /projects/:id/stats: openActionable and openInformational', () => {
  async function stats(open: typeof INFO_ONLY | null) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('scanners_executed')) return Promise.resolve({ rows: [{ scanners_executed: [] }] });
      if (t.includes('total_scans')) {
        const latest = open
          ? Object.fromEntries(Object.entries(open).map(([k, v]) => [`latest_${k}`, String(v)]))
          : {};
        return Promise.resolve({
          rows: [{ name: 'demo', total_scans: '1', latest_scan_id: open ? SCAN : null, ...latest }],
        });
      }
      return Promise.resolve({ rows: [] });
    });
    const res = mockRes();
    await getProjectStats({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
    return bodyOf(res);
  }

  it('info-only: zero actionable; findings.total still counts the info', async () => {
    const s = await stats(INFO_ONLY);
    expect(s.openActionable).toBe(0);
    expect(s.openInformational).toBe(5);
    expect(s.findings.total).toBe(5);
  });

  it('negative control: one low finding is one actionable finding', async () => {
    const s = await stats(WITH_LOW);
    expect(s.openActionable).toBe(1);
    expect(s.openInformational).toBe(5);
  });

  it('no completed scan: both are null, like findings', async () => {
    const s = await stats(null);
    expect(s.findings).toBeNull();
    expect(s.openActionable).toBeNull();
    expect(s.openInformational).toBeNull();
  });
});

describe('MCP codehardener_status: openActionable and openInformational', () => {
  async function status(open: typeof INFO_ONLY) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('FROM scans s') && t.includes('JOIN projects p')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            findings_count: { ...open, total: total(open) }, scanners_executed: [],
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });
    return handleMcpTool('codehardener_status', { scanId: SCAN }, OWNER) as Promise<Record<string, any>>;
  }

  it('info-only: zero actionable; findingsCount.total still counts the info', async () => {
    const out = await status(INFO_ONLY);
    expect(out.openActionable).toBe(0);
    expect(out.openInformational).toBe(5);
    expect(out.findingsCount.total).toBe(5);
  });

  it('negative control: one low finding is one actionable finding', async () => {
    const out = await status(WITH_LOW);
    expect(out.openActionable).toBe(1);
  });
});

describe('findings-count badge', () => {
  /** A small findings table; the mock applies the query's own status and severity filter to it. */
  async function badge(rows: Array<{ status: string; severity: string }>) {
    poolQuery.mockImplementation((text: string, params: unknown[]) => {
      if (text.includes('FROM badges b')) {
        return Promise.resolve({
          rows: [{ id: BADGE, user_id: OWNER, project_id: PROJECT, type: 'findings-count', style: 'flat', label: null, config: {} }],
        });
      }
      if (text.includes('FROM findings f')) {
        expect(text).toContain("f.status = 'open' AND f.severity = ANY($2::text[])");
        const severities = params[1] as string[];
        const count = rows.filter((r) => r.status === 'open' && severities.includes(r.severity)).length;
        return Promise.resolve({ rows: [{ count: String(count) }] });
      }
      return Promise.resolve({ rows: [] });
    });
    const res = mockRes();
    await previewBadge({ params: { id: BADGE }, user: { id: OWNER } } as any, res);
    return String(res.send.mock.calls[0][0]);
  }

  it('passes exactly the low-and-above severities', async () => {
    await badge([]);
    const countCall = poolQuery.mock.calls.find(([t]) => String(t).includes('FROM findings f'))!;
    expect(countCall[1]).toEqual([PROJECT, [...ACTIONABLE_SEVERITIES]]);
  });

  it('info-only open findings: 0, green', async () => {
    const svg = await badge([{ status: 'open', severity: 'info' }, { status: 'open', severity: 'info' }]);
    expect(svg).toContain('>0<');
    expect(svg).toContain('#4c1');
  });

  it('negative control: one open low finding is 1, not green; a dismissed high is not counted', async () => {
    const svg = await badge([
      { status: 'open', severity: 'info' },
      { status: 'open', severity: 'low' },
      { status: 'ignored', severity: 'high' },
    ]);
    expect(svg).toContain('>1<');
    expect(svg).not.toContain('#4c1');
  });
});

describe('project JSON report: open_actionable and open_informational', () => {
  it('splits open into low-and-above and info, and keeps open', async () => {
    const queries: Array<{ text: string; values: unknown[] }> = [];
    let stored = '';
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      queries.push({ text: t, values: q.values });
      if (t.includes('SELECT id FROM projects')) return Promise.resolve({ rows: [{ id: PROJECT }] });
      if (t.includes('INSERT INTO reports')) {
        stored = String(q.values[9]);
        return Promise.resolve({ rows: [{ id: 'r1', report_type: 'security_summary', format: 'json' }] });
      }
      if (t.includes('as open_actionable')) {
        return Promise.resolve({ rows: [{ total: '6', open: '6', open_actionable: '1', open_informational: '5' }] });
      }
      return Promise.resolve({ rows: [] });
    });
    const layer = (reportsRoutes as any).stack.find((l: any) => l.route?.path === '/' && l.route.methods.post);
    const handler = layer.route.stack[layer.route.stack.length - 1].handle;
    const res = mockRes();
    const next = vi.fn();
    await handler(
      { body: { title: 't', reportType: 'security_summary', format: 'json', projectId: PROJECT }, user: { id: OWNER } },
      res,
      next,
    );
    expect(next).not.toHaveBeenCalled();

    const counts = queries.find((q) => q.text.includes('as open_actionable'))!;
    expect(counts.text).toContain("COUNT(*) FILTER (WHERE f.status = 'open') as open,");
    expect(counts.text).toMatch(/f\.status = 'open' AND f\.severity IN\s+\) as open_actionable/);
    expect(counts.text).toMatch(/f\.status = 'open' AND f\.severity =\s+\) as open_informational/);
    expect(counts.values).toContainEqual([...ACTIONABLE_SEVERITIES]);
    expect(counts.values).toContain(INFORMATIONAL_SEVERITY);
    expect(JSON.parse(stored).findingsSummary).toMatchObject({ open: '6', open_actionable: '1', open_informational: '5' });
  });
});
