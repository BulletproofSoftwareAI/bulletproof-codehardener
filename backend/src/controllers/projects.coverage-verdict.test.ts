import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * R3 (CISO re-review 2026-08-15, `docs/security/CISO-rereview-req-sb-061-2026-08-15.md`
 * finding R3 / condition 1) — THE PROJECT PAYLOAD CARRIES A VERDICT, NOT A BAND.
 *
 * The defect, in the reviewer's words: "a project whose latest scan hard-FAILed shows
 * 600 in amber, with a 60% amber ring, on the projects and home surfaces … it cannot be
 * closed in the dashboard alone — it needs the project payload to carry the verdict".
 * `transformProject` served `lastScore: row.last_score` and nothing else, so there was
 * no verdict for any renderer to honour.
 *
 * This suite drives the REAL scorer. It does not mock `quality-score.js` or
 * `coverage-verdict.js` — mocking them is precisely how twelve coverage-blind read
 * paths survived a green suite (see the header of `coverage-read-paths.test.ts`).
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a), transaction: vi.fn() },
}));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

vi.mock('../services/defectdojo/index.js', () => ({
  syncProjectToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

import { listProjects, getProject } from './projects.controller.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import type { ScannerCoverageEntry } from '../types/index.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const OWNER = '11111111-1111-1111-1111-111111111111';
const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}
const bodyOf = (res: any) => res.json.mock.calls[0][0].data ?? res.json.mock.calls[0][0];

/**
 * A scan that HARD-FAILED REQ-SB-061, built by the real scorer rather than hand-written,
 * so the fixture cannot drift from what the pipeline actually persists: one analyzer that
 * ran, succeeded, reported no error and MEASURED ZERO files, against an inventory
 * denominator of 633.
 */
const ZERO_COVERAGE_ENTRIES: ScannerCoverageEntry[] = [
  {
    scanner: 'semgrep',
    success: true,
    skipped: false,
    skipReason: null,
    error: null,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' },
  },
  {
    // The denominator. `toCoverageEntries` strips this on every read path, which is
    // exactly why the verdict has to be carried rather than re-derived.
    scanner: '_file_inventory',
    success: true,
    skipped: false,
    skipReason: null,
    error: null,
    evidence: { filesAnalyzed: 633, coverageSource: 'scanner' },
  },
];

const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/** What the pipeline stores in `scans.coverage_assessment` for that scan. */
function persistedZeroCoverageAssessment() {
  const scored = calculateQualityScore(NO_FINDINGS, undefined, ZERO_COVERAGE_ENTRIES);
  expect(scored.coverage.zeroCoverage).toBe(true); // fixture guard: non-vacuous
  expect(scored.score).toBe(600);
  expect(scored.qualityLevel).toBe('unknown');
  return scored.coverage;
}

/** The `scanners_executed` JSONB as persisted — denominator row included, as on disk. */
const PERSISTED_SCANNERS_EXECUTED = [
  { scanner: 'semgrep', success: true, skipped: false, evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  { scanner: '_file_inventory', success: true, evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
];

/**
 * A joined project row whose STORED pair has been laundered to a perfect 1000/excellent
 * — the shape the review calls out, where a read path that echoes the row serves a clean
 * verdict for a scan that measured nothing.
 */
function joinedProjectRow(overrides: Record<string, unknown> = {}) {
  return {
    id: PROJECT,
    name: 'p',
    description: null,
    last_scan_id: SCAN,
    last_scan_at: '2026-08-15T00:00:00Z',
    last_score: 1000,
    scan_count: '1',
    open_findings: '0',
    created_at: '2026-08-01T00:00:00Z',
    updated_at: '2026-08-15T00:00:00Z',
    last_scan_findings_count: NO_FINDINGS,
    last_scan_scanners_executed: PERSISTED_SCANNERS_EXECUTED,
    last_scan_coverage_assessment: persistedZeroCoverageAssessment(),
    last_scan_score: 1000,
    last_scan_quality_level: 'excellent',
    last_scan_status: 'completed',
    last_scan_profile: null,
    ...overrides,
  };
}

function mockList(row: Record<string, unknown>) {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = sqlText(q);
    if (t.includes('COUNT(*) as count')) return Promise.resolve({ rows: [{ count: '1' }] });
    return Promise.resolve({ rows: [row] });
  });
}

beforeEach(() => vi.clearAllMocks());

describe('R3 — GET /projects (listProjects) carries the coverage verdict', () => {
  it('serves the not-assessed VERDICT, not a graded band, for a hard-FAILed project', async () => {
    mockList(joinedProjectRow());
    const res = mockRes();
    await listProjects({ query: {}, user: { id: OWNER } } as any, res);

    const [project] = bodyOf(res);

    // The number the dashboard draws.
    expect(project.lastScore).toBe(600);
    // ...and the verdict it must draw it WITH. `unknown` is terminal and ranks below
    // `critical`; a renderer may not paint it as any graded colour.
    expect(project.lastQualityLevel).toBe('unknown');
    expect(project.lastQualityLevel).not.toBe('moderate');

    // The gap is stated, not merely implied by a lower number.
    expect(project.lastScoreCoverage.ceilingApplied).toBe(true);
    expect(project.lastScoreCoverage.explanation).toContain('ZERO COVERAGE');
    expect(project.lastScoreCoverage.explanation).toContain('hard FAIL');
    expect(project.lastScoreCoverage.explanation).not.toContain('Full coverage');

    // And the caveat an operator reads.
    expect(project.lastScoreNotice).toContain('CAPPED by a coverage gap, not earned');
  });

  it('does NOT echo the laundered stored score: the payload is reconstructed, not forwarded', async () => {
    // The row says 1000/excellent in BOTH `projects.last_score` and `scans.score`.
    // Serving either is the defect; the projection is bounded by the coverage
    // assessment that was actually persisted for the scan.
    mockList(joinedProjectRow());
    const res = mockRes();
    await listProjects({ query: {}, user: { id: OWNER } } as any, res);

    const [project] = bodyOf(res);
    expect(project.lastScore).not.toBe(1000);
    expect(project.lastQualityLevel).not.toBe('excellent');
  });

  it('VACUITY GUARD: a clean, fully-covered project still scores 1000 / excellent', async () => {
    // Without this the arms above could pass because the payload had started
    // reporting everything as not-assessed.
    const clean = calculateQualityScore(NO_FINDINGS, undefined, [
      { scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      { scanner: '_file_inventory', success: true, skipped: false, skipReason: null, error: null,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ]);
    expect(clean.score).toBe(1000);

    mockList(joinedProjectRow({
      last_scan_coverage_assessment: clean.coverage,
      last_scan_scanners_executed: [
        { scanner: 'semgrep', success: true, skipped: false, evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      ],
      last_scan_quality_level: 'excellent',
    }));
    const res = mockRes();
    await listProjects({ query: {}, user: { id: OWNER } } as any, res);

    const [project] = bodyOf(res);
    expect(project.lastScore).toBe(1000);
    expect(project.lastQualityLevel).toBe('excellent');
    expect(project.lastScoreCoverage.ceilingApplied).toBe(false);
    // The caveat is ABSENT on a clean project. One that is always printed is one an
    // operator learns to ignore.
    expect(project.lastScoreNotice).toBeNull();
  });

  it('NEGATIVE CONTROL: a project with no scan is not handed a verdict it never had', async () => {
    mockList(joinedProjectRow({
      last_scan_id: null,
      last_score: null,
      last_scan_findings_count: null,
      last_scan_scanners_executed: null,
      last_scan_coverage_assessment: null,
      last_scan_score: null,
      last_scan_quality_level: null,
      last_scan_status: null,
    }));
    const res = mockRes();
    await listProjects({ query: {}, user: { id: OWNER } } as any, res);

    const [project] = bodyOf(res);
    // NEVER SCORED is `null` — a different fact from a low number (BRD Z.2 clause 3).
    expect(project.lastScore).toBeNull();
    expect(project.lastQualityLevel).toBe('unknown');
    expect(project.lastScoreCoverage.evaluated).toBe(false);
    expect(project.lastScoreCoverage.explanation).toContain('Absence of a score is NOT a clean result');
    // ...and it is not reported as a CAPPED score, because nothing capped it.
    expect(project.lastScoreCoverage.ceilingApplied).toBe(false);
    expect(project.lastScoreNotice).toBeNull();
  });
});

describe('R3 — GET /projects/:id (getProject) carries the same verdict', () => {
  it('serves 600 / unknown for the hard-FAILed project, on the detail surface too', async () => {
    dbExecute.mockResolvedValue({ rows: [joinedProjectRow({ recent_scans: [] })] });
    const res = mockRes();
    await getProject({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);

    const project = bodyOf(res);
    expect(project.lastScore).toBe(600);
    expect(project.lastQualityLevel).toBe('unknown');
    expect(project.lastScoreNotice).toContain('Restore the missing analyzer(s)');
  });

  it('the read query actually JOINs the scan the score came from', async () => {
    // The verdict is derived from the scan `projects.last_score` was written from,
    // not from an arbitrary recent scan. If this JOIN is dropped, every project
    // silently degrades to the not-assessed branch.
    dbExecute.mockResolvedValue({ rows: [joinedProjectRow({ recent_scans: [] })] });
    const res = mockRes();
    await getProject({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);

    const text = sqlText(dbExecute.mock.calls[0][0]);
    expect(text).toContain('LEFT JOIN scans ls ON ls.id = p.last_scan_id');
  });
});
