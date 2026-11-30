import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * REQ-SB-026 — the MCP surface (added 2026-08-15).
 *
 * "A project/scan that has not been assessed by an analyzer MUST yield an
 * explicit 'not assessed' verdict for that analyzer. It MUST NEVER yield 1000,
 * 'clean', or 'excellent' on the basis of absent data."
 *
 * The acceptance criterion names six surfaces: API, markdown, SARIF, PDF, MCP,
 * dashboard. Five of them had arms; the 2026-08-14 adversarial pass found the
 * MCP one untested. MCP is the surface an AI coding assistant reads directly —
 * a bare number here is a number Claude or Cursor repeats to a developer as a
 * verdict, with no way for either to know an analyzer was dead.
 *
 * These arms drive the real scorer and the real coverage classifier (neither is
 * mocked — only the database beneath them is), so they assert what the tools
 * actually return, not what a stubbed score says they return.
 *
 * Every gap arm is paired with a FULLY-COVERED inverse. Without the inverse a
 * handler that unconditionally stapled a caveat onto every payload would pass,
 * and the arm would prove nothing.
 */

vi.mock('../../config/env.js', () => ({
  env: {
    DEFECTDOJO_URL: 'http://defectdojo:8080',
    DEFECTDOJO_API_KEY: '',
    DEFECTDOJO_ENABLED: false,
    N8N_URL: 'http://n8n:5678',
    N8N_ENABLED: false,
    N8N_WEBHOOK_BASE: 'http://n8n:5678/webhook',
    N8N_API_KEY: '',
  },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

vi.mock('../../db/client.js', () => ({
  db: { execute: vi.fn() },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({
    strings,
    values,
    _tag: 'sql',
  }),
}));

// The queue pulls in BullMQ/Redis at import time; nothing here enqueues a scan.
vi.mock('../queue/scan.queue.js', () => ({
  addScanJob: vi.fn().mockResolvedValue(undefined),
}));

import { db } from '../../db/client.js';
import { executeMcpTool } from './server.js';
// REQ-SB-031 AC-003 (B5). The fleet, from the pipeline's own definition rather
// than a second copy — see the fixture note below for why these fixtures now
// enumerate it.
import { PROFILE_SCANNERS } from '../scanners/pipeline.js';

/**
 * THE FLEET, every analyzer executed clean.
 *
 * ── Why these fixtures are 69 rows and not 3 (REQ-SB-031 AC-003, B5) ────────
 * `scoreScanWithCoverage` now passes the row's stored `profile` into
 * `toCoverageEntries`, which synthesizes one `not_in_profile` gap per fleet
 * analyzer the row does not account for. That is the point of the change: a
 * pre-031 row that recorded 12 of 69 analyzers stops reading as fully covered.
 *
 * It also means a THREE-ROW fixture carrying a real profile is, by the product's
 * own definition, a scan that assessed 3 of 69 — so the old fixtures would have
 * scored 899 with 66 synthesized gaps, and every "fully covered" inverse control
 * in this file would have been asserting the opposite of its name.
 *
 * Note that `'full'` is NOT a magic exemption: `profileExclusionResults`
 * subtracts the ASSESSED scanners from the fleet and never consults
 * `PROFILE_SCANNERS[profile]`, so a three-row `'full'` fixture synthesizes 66
 * exclusions exactly as a `'deep'` one would. The only fixture that is genuinely
 * fully covered is one that names the fleet. This is that fixture.
 */
const FLEET_CLEAN = PROFILE_SCANNERS.full!.map((scanner) => ({
  scanner,
  success: true,
  skipped: false,
  skipReason: undefined as string | undefined,
  findings: 0,
  duration: 10,
}));

/**
 * `scans.scanners_executed` as the pipeline persists it. The gap is
 * `llm-vuln-scan` skipped for `llm_bridge_unavailable` — a member of
 * GAP_REASONS, tier `deep`, ceiling 600. Chosen because it is the exact live
 * shape the scanner-blindness incident produced: the deepest analyzer silently
 * absent while every cheap scanner reported success.
 *
 * EXACTLY ONE gap, deliberately: every arm below asserts `gapCount === 1` and
 * names this analyzer, so the deep-gap ceiling under test stays attributable to
 * it rather than being reached by an accumulation of profile exclusions.
 */
const COVERAGE_WITH_GAP = FLEET_CLEAN.map((row) =>
  row.scanner === 'llm-vuln-scan'
    ? { ...row, skipped: true, skipReason: 'llm_bridge_unavailable', duration: 0 }
    : row,
);

/** The same scan with nothing skipped — the inverse control. */
const COVERAGE_COMPLETE = FLEET_CLEAN;

/** A project row with ZERO open findings — absent data is the only thing degrading it. */
const CLEAN_PROJECT_ROW = {
  id: 'proj-1',
  name: 'Test Project',
  last_score: 1000,
  critical_count: '0',
  high_count: '0',
  medium_count: '0',
  low_count: '0',
  critical: '0',
  high: '0',
  medium: '0',
  low: '0',
  last_scan_at: '2026-08-14T00:00:00.000Z',
  scan_ids: ['scan-1'],
};

/**
 * Queue `db.execute` results IN CALL ORDER. Both handlers issue exactly two
 * queries: the project rollup, then the coverage read for its completed scans.
 */
function queueDb(...responses: Array<{ rows: unknown[] }>): void {
  const queue = [...responses];
  (db.execute as ReturnType<typeof vi.fn>).mockImplementation(async () =>
    queue.shift() ?? { rows: [] }
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('REQ-SB-026 — MCP codehardener_score', () => {
  it('a coverage gap yields an explicit not-assessed verdict, not a bare number', async () => {
    queueDb(
      { rows: [CLEAN_PROJECT_ROW] },
      { rows: [{ scanners_executed: COVERAGE_WITH_GAP }] },
    );

    const result = (await executeMcpTool('codehardener_score', {
      projectId: 'proj-1',
    })) as Record<string, any>;

    // 1. The payload CARRIES a coverage verdict at all — the structural half.
    expect(result.coverage, 'MCP score payload must carry a coverage verdict').toBeDefined();
    expect(result.coverage.evaluated).toBe(true);
    expect(result.coverage.gapCount).toBe(1);
    expect(result.coverage.ceilingApplied).toBe(true);

    // 2. It NAMES the analyzer that was not assessed and why.
    expect(result.coverage.explanation).toMatch(/llm-vuln-scan \(llm_bridge_unavailable\)/);
    expect(result.coverage.explanation).toMatch(/capped at 600/i);

    // 3. The number itself is ceilinged and the verdict is not `excellent`.
    expect(result.score).toBe(600);
    expect(result.qualityLevel).not.toBe('excellent');

    // 4. The PROSE an agent reads leads with the gap, not with reassurance.
    expect(result.recommendation).toMatch(/CAPPED by a coverage gap/);
    expect(result.recommendation).toMatch(/Restore the missing analyzer/);

    // 5. No surface describes such a scan as clean (BRD text assertion). The
    //    caveat's own "before treating this project as clean" is the opposite
    //    of a cleanliness claim, so this bans the CLAIM, not the word.
    const serialized = JSON.stringify(result);
    expect(serialized).not.toMatch(/Good security posture/);
    expect(serialized).not.toMatch(/is clean|clean bill of health|no security issues/i);
    expect(serialized).not.toMatch(/"badge":"Excellent"/);
  });

  it('INVERSE — a fully covered project carries NO spurious caveat', async () => {
    queueDb(
      { rows: [CLEAN_PROJECT_ROW] },
      { rows: [{ scanners_executed: COVERAGE_COMPLETE }] },
    );

    const result = (await executeMcpTool('codehardener_score', {
      projectId: 'proj-1',
    })) as Record<string, any>;

    expect(result.coverage.evaluated).toBe(true);
    expect(result.coverage.gapCount).toBe(0);
    expect(result.coverage.ceilingApplied).toBe(false);
    expect(result.score).toBe(1000);
    expect(result.qualityLevel).toBe('excellent');
    // The caveat is absent from the PROSE. (`coverage.explanation` still states
    // the coverage facts — "0 coverage gaps" — which is the point: the facts are
    // always reported, the WARNING only when there is something to warn about.)
    expect(result.recommendation).toBe('Good security posture! Keep monitoring.');
    expect(result.recommendation).not.toMatch(/CAPPED/);
    expect(result.coverage.explanation).not.toMatch(/capped at/i);
  });
});

describe('REQ-SB-026 — MCP codehardener_get_quality_score', () => {
  /**
   * The twin of `codehardener_score`, and the one an agent reaches for by name.
   * It shipped serving `projects.last_score` bare: a number with no coverage
   * block, no gap explanation and no caveat — the same fail-open shape
   * REQ-SB-SEC-072 removed from `handleScore` and left standing here.
   */
  it('a coverage gap yields an explicit not-assessed verdict, not a bare number', async () => {
    queueDb(
      { rows: [CLEAN_PROJECT_ROW] },
      { rows: [{ scanners_executed: COVERAGE_WITH_GAP }] },
    );

    const result = (await executeMcpTool('codehardener_get_quality_score', {
      projectId: 'proj-1',
    })) as Record<string, any>;

    expect(result.coverage, 'MCP quality-score payload must carry a coverage verdict').toBeDefined();
    expect(result.coverage.evaluated).toBe(true);
    expect(result.coverage.gapCount).toBe(1);
    expect(result.coverage.ceilingApplied).toBe(true);
    expect(result.coverage.explanation).toMatch(/llm-vuln-scan \(llm_bridge_unavailable\)/);

    // The number an agent quotes must be the coverage-aware one, never the
    // stored 1000 this project's row still carries.
    expect(result.score).toBe(600);
    expect(result.score).not.toBe(CLEAN_PROJECT_ROW.last_score);
    expect(result.qualityLevel).not.toBe('excellent');

    expect(result.notice).toMatch(/CAPPED by a coverage gap/);
    expect(result.notice).toMatch(/Restore the missing analyzer/);

    const serialized = JSON.stringify(result);
    expect(serialized).not.toMatch(/is clean|clean bill of health|no security issues/i);
    expect(serialized).not.toMatch(/excellent/i);
  });

  it('INVERSE — a fully covered project carries NO spurious caveat', async () => {
    queueDb(
      { rows: [CLEAN_PROJECT_ROW] },
      { rows: [{ scanners_executed: COVERAGE_COMPLETE }] },
    );

    const result = (await executeMcpTool('codehardener_get_quality_score', {
      projectId: 'proj-1',
    })) as Record<string, any>;

    expect(result.coverage.evaluated).toBe(true);
    expect(result.coverage.gapCount).toBe(0);
    expect(result.coverage.ceilingApplied).toBe(false);
    expect(result.score).toBe(1000);
    expect(result.qualityLevel).toBe('excellent');
    // No caveat key AT ALL on a covered project — not an empty string, not a
    // "no gaps" caveat. A caveat that is always present is one an agent stops
    // reading.
    expect(result.notice).toBeUndefined();
    expect(Object.keys(result)).not.toContain('notice');
    expect(result.coverage.explanation).not.toMatch(/capped at/i);
  });
});

/**
 * REQ-SB-061 / CISO condition C2 — a score of ZERO is data, not absence.
 *
 * `codehardener_history` and `codehardener_get_trends` built their series with
 * `.filter(Boolean)`, which deletes a legitimate 0. The scan did not merely rank
 * badly — it VANISHED from the series, so `current` and `direction` then
 * described the previous, PASSING scan. The CISO review found this reporting
 * `direction: 'stable'` across a run that scored nothing, on the surface an AI
 * assistant reads and repeats to a developer.
 *
 * Fixed 2026-08-15 after operator ratification. REQ-SB-061 itself no longer
 * produces a 0 (it caps at 600), but `scan.queue.ts` still writes 0 for
 * all-skipped and all-failed scans, so the deletion stayed live for that
 * population — which is why this is asserted rather than assumed away.
 */
describe('REQ-SB-061 / C2 — a zero score survives the MCP trend series', () => {
  // INT-004: these rows carry FULL coverage deliberately. The point of these two
  // arms is zero-survival, and a coverage-less row now (correctly) cannot serve
  // 1000 — so leaving `scanners_executed` off would silently turn them into
  // assertions that an unassessed scan scores 1000, which is the defect.
  //
  // REQ-SB-031 AC-003 (B5): `profile` says `'full'` now rather than `'deep'`, to
  // match what `scanners_executed` actually names. The row is the whole fleet, so
  // no exclusion is synthesized either way — but a row claiming `'deep'` while
  // recording all 69 analyzers is a fixture that describes a scan which cannot
  // exist, and the profile column is now READ rather than decorative.
  const rows = (scores: Array<number | null>) =>
    scores.map((score, i) => ({
      id: `scan-${i}`,
      status: 'completed',
      score,
      quality_level: score === 0 ? 'unknown' : 'excellent',
      findings_count: { total: 0 },
      scanners_executed: COVERAGE_COMPLETE,
      completed_at: `2026-08-1${i}T00:00:00Z`,
      profile: 'full',
    }));

  it('codehardener_history: the newest scan scoring 0 is the CURRENT score, not the one before it', async () => {
    // Newest first, as the query orders them: a zero-scoring scan today, a
    // perfect one yesterday.
    vi.mocked(db.execute).mockResolvedValueOnce({ rows: rows([0, 1000]) } as never);

    const result = (await executeMcpTool('codehardener_history', { projectId: 'p1', _userId: 'u1' })) as {
      trend: { current: number; previous: number; direction: string };
    };

    expect(result.trend.current, 'the zero was deleted and the PREVIOUS passing score served')
      .toBe(0);
    expect(result.trend.previous).toBe(1000);
    // 1000 -> 0 is the sharpest possible degradation; reporting it as 'stable'
    // (which is what the deletion produced) is the exact defect.
    expect(result.trend.direction).toBe('down');
  });

  it('codehardener_history: a genuinely absent score is still treated as absent (negative control)', async () => {
    // Without this, "keep every value" would pass the arm above while letting a
    // NULL score (a scan that never scored) enter the arithmetic as 0 and drag
    // the average down — absence and zero are different facts.
    vi.mocked(db.execute).mockResolvedValueOnce({ rows: rows([1000, null, 800]) } as never);

    const result = (await executeMcpTool('codehardener_history', { projectId: 'p1', _userId: 'u1' })) as {
      trend: { current: number; average: number };
    };

    expect(result.trend.current).toBe(1000);
    // Only the two real scores are averaged; the NULL is not a zero.
    expect(result.trend.average).toBe(900);
  });
});

/**
 * INT-004 / REQ-SB-026 — the SCAN-level MCP tools (added 2026-08-15).
 *
 * The three tools that serve a SCAN's number shipped echoing `scans.score` and
 * `scans.quality_level` straight off the row: no coverage recompute, no ceiling,
 * no coverage block. So a scan whose deepest analyzer never ran but whose row
 * still stores 1000/`excellent` was reported to Claude or Cursor as an excellent
 * scan — by the tool an assistant polls to decide whether a change is safe to
 * ship. This is the B5 residual on the read side, and the acceptance criterion
 * for INT-004 names it exactly: "cannot report 1000 for a partial-coverage scan".
 *
 * These arms drive the REAL scorer, the REAL coverage classifier and the REAL
 * clamp (`clampToStoredAssessment`) — only the database beneath them is mocked —
 * so they assert what the tools return, not what a stub says they return.
 *
 * `STORED_LAUNDERED_1000` is the whole point of the fixture: the row's own
 * columns say 1000/`excellent`. Nothing but the coverage clamp stands between
 * that and the response.
 */
describe('INT-004 — MCP scan-level tools cannot serve a laundered score', () => {
  /** A COMPLETED scan, zero findings, STORED at 1000/excellent — with a dead deep analyzer. */
  const gapBearingScanRow = (id = 'scan-1') => ({
    id,
    status: 'completed',
    score: 1000,
    quality_level: 'excellent',
    findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    scanners_executed: COVERAGE_WITH_GAP,
    started_at: '2026-08-15T00:00:00.000Z',
    completed_at: '2026-08-15T00:05:00.000Z',
    duration: 300,
    // REQ-SB-031 AC-003 (B5). `scoreScanWithCoverage` READS this column now. It
    // names `'full'` because `scanners_executed` above names the whole fleet:
    // the single gap under test is `llm-vuln-scan`'s dead bridge, and that stays
    // the only gap precisely because nothing else is missing from the row.
    profile: 'full',
    project_name: 'Test Project',
  });

  /** The inverse control: same row, nothing skipped. */
  const coveredScanRow = (id = 'scan-1') => ({
    ...gapBearingScanRow(id),
    scanners_executed: COVERAGE_COMPLETE,
  });

  describe('codehardener_status', () => {
    it('a gap-bearing scan carries coverage and CANNOT return the stored 1000/excellent', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({ rows: [gapBearingScanRow()] } as never);

      const result = (await executeMcpTool('codehardener_status', {
        scanId: 'scan-1',
      })) as Record<string, any>;

      // 1. The structural half — the payload carries a coverage verdict at all.
      expect(result.coverage, 'MCP status payload must carry a coverage verdict').toBeDefined();
      expect(result.coverage.evaluated).toBe(true);
      expect(result.coverage.gapCount).toBe(1);
      expect(result.coverage.ceilingApplied).toBe(true);

      // 2. It NAMES the analyzer that was not assessed, and why.
      expect(result.coverage.explanation).toMatch(/llm-vuln-scan \(llm_bridge_unavailable\)/);
      expect(result.coverage.explanation).toMatch(/capped at 600/i);

      // 3. THE REFUTATION. The stored pair is 1000/`excellent`; the tool serves
      //    neither. This is the assertion the clamp exists to satisfy.
      expect(result.score).toBe(600);
      expect(result.score).not.toBe(1000);
      expect(result.qualityLevel).not.toBe('excellent');

      // 4. The caveat is prose an agent will actually read, not just a flag.
      expect(result.notice).toMatch(/CAPPED by a coverage gap/);
      expect(result.notice).toMatch(/Restore the missing analyzer/);

      // 5. No surface describes such a scan as clean (BRD text assertion).
      const serialized = JSON.stringify(result);
      expect(serialized).not.toMatch(/is clean|clean bill of health|no security issues/i);
      expect(serialized).not.toMatch(/"qualityLevel":"excellent"/);
    });

    it('INVERSE — a fully covered scan keeps its 1000 and carries NO caveat', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({ rows: [coveredScanRow()] } as never);

      const result = (await executeMcpTool('codehardener_status', {
        scanId: 'scan-1',
      })) as Record<string, any>;

      expect(result.coverage.evaluated).toBe(true);
      expect(result.coverage.gapCount).toBe(0);
      expect(result.coverage.ceilingApplied).toBe(false);
      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
      // Without this arm, a handler that stapled a caveat onto every payload
      // would pass the arm above and prove nothing.
      expect(result.notice).toBeUndefined();
      expect(Object.keys(result)).not.toContain('notice');
    });

    it('a scan that has not completed reports NOT ASSESSED, not a fabricated score', async () => {
      // BRD Z.2 clause 3: `score: null` (never computed) must stay distinct from
      // `coverage.evaluated: false` (computed, no coverage data). A running scan
      // must not be handed 1000 out of its empty finding counts.
      vi.mocked(db.execute).mockResolvedValueOnce({
        rows: [{ ...gapBearingScanRow(), status: 'running', score: null, quality_level: null, findings_count: null }],
      } as never);

      const result = (await executeMcpTool('codehardener_status', {
        scanId: 'scan-1',
      })) as Record<string, any>;

      expect(result.score).toBeNull();
      expect(result.qualityLevel).toBe('unknown');
      expect(result.coverage.evaluated).toBe(false);
      expect(result.coverage.explanation).toMatch(/Not assessed/i);
      expect(JSON.stringify(result)).not.toMatch(/excellent/i);
    });
  });

  describe('codehardener_history', () => {
    it('the HEAD data point is coverage-clamped, so the series cannot present a laundered 1000', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({
        rows: [gapBearingScanRow('scan-new'), coveredScanRow('scan-old')],
      } as never);

      const result = (await executeMcpTool('codehardener_history', {
        projectId: 'p1',
      })) as Record<string, any>;

      // The head of the series — what an agent quotes as "where we are now".
      expect(result.trend.current).toBe(600);
      expect(result.trend.coverage.ceilingApplied).toBe(true);
      expect(result.trend.coverage.gapCount).toBe(1);
      expect(result.trend.notice).toMatch(/CAPPED by a coverage gap/);

      // Every DATA POINT carries its own verdict, not just the head.
      expect(result.scans[0].score).toBe(600);
      expect(result.scans[0].qualityLevel).not.toBe('excellent');
      expect(result.scans[0].coverage.explanation).toMatch(/llm-vuln-scan/);
      // The covered older scan is untouched — the clamp is not a blanket haircut.
      expect(result.scans[1].score).toBe(1000);
      expect(result.scans[1].coverage.ceilingApplied).toBe(false);

      // And the DIRECTION follows the clamped values: 1000 -> 600 is a fall, and
      // reporting it as 'stable' (which the raw stored 1000s would have) is the
      // laundering this closes.
      expect(result.trend.previous).toBe(1000);
      expect(result.trend.direction).toBe('down');
    });

    it('INVERSE — an all-covered history reports no head caveat', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({
        rows: [coveredScanRow('scan-new'), coveredScanRow('scan-old')],
      } as never);

      const result = (await executeMcpTool('codehardener_history', {
        projectId: 'p1',
      })) as Record<string, any>;

      expect(result.trend.current).toBe(1000);
      expect(result.trend.coverage.ceilingApplied).toBe(false);
      expect(result.trend.notice).toBeUndefined();
      expect(result.trend.direction).toBe('stable');
    });
  });

  describe('codehardener_get_trends', () => {
    it('current/best/average are computed over CLAMPED scores, not stored ones', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({
        rows: [gapBearingScanRow('scan-new'), gapBearingScanRow('scan-old')],
      } as never);

      const result = (await executeMcpTool('codehardener_get_trends', {
        projectId: 'p1',
      })) as Record<string, any>;

      expect(result.trend.current).toBe(600);
      // `best: 1000` on a project whose deep analyzer never ran is exactly the
      // "clean on the basis of absent data" claim REQ-SB-026 forbids.
      expect(result.trend.best).toBe(600);
      expect(result.trend.best).not.toBe(1000);
      expect(result.trend.average).toBe(600);
      expect(result.trend.coverage.ceilingApplied).toBe(true);
      expect(result.trend.notice).toMatch(/CAPPED by a coverage gap/);

      expect(result.scans[0].score).toBe(600);
      expect(result.scans[0].coverage.explanation).toMatch(/llm-vuln-scan \(llm_bridge_unavailable\)/);

      const serialized = JSON.stringify(result);
      expect(serialized).not.toMatch(/"qualityLevel":"excellent"/);
    });

    it('INVERSE — a fully covered window keeps 1000 and carries no caveat', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({
        rows: [coveredScanRow('scan-new'), coveredScanRow('scan-old')],
      } as never);

      const result = (await executeMcpTool('codehardener_get_trends', {
        projectId: 'p1',
      })) as Record<string, any>;

      expect(result.trend.current).toBe(1000);
      expect(result.trend.best).toBe(1000);
      expect(result.trend.coverage.ceilingApplied).toBe(false);
      expect(result.trend.notice).toBeUndefined();
      expect(result.scans[0].coverage.evaluated).toBe(true);
      expect(result.scans[0].coverage.gapCount).toBe(0);
    });

    it('an EMPTY window reports not-assessed rather than letting 0 read as a measurement', async () => {
      vi.mocked(db.execute).mockResolvedValueOnce({ rows: [] } as never);

      const result = (await executeMcpTool('codehardener_get_trends', {
        projectId: 'p1',
      })) as Record<string, any>;

      expect(result.trend.current).toBe(0);
      expect(result.trend.coverage.evaluated).toBe(false);
      expect(result.trend.coverage.explanation).toMatch(/Not assessed/i);
      expect(result.trend.coverage.explanation).toMatch(/placeholders, not measurements/);
    });
  });

  /**
   * REQ-SB-031 AC-003 (B5) — the three scan-level tools must SELECT the column
   * their scorer reads.
   *
   * `scoreScanWithCoverage` now reads `row.profile`. `handleStatus` gets it free
   * from `SELECT s.*` and `handleGetTrends` already named it; `handleHistory`
   * used an explicit column list that did NOT, so every point in the history
   * series would have stayed profile-blind while the other two tools were
   * corrected — the same per-tool drift `coverage-verdict.ts` exists to prevent.
   *
   * ── Why this asserts on the QUERY TEXT ──────────────────────────────────────
   * `db.execute` is mocked, so the mock supplies `profile` on the row no matter
   * what the SELECT asked for. A missing column is therefore INVISIBLE to any
   * behavioural assertion in this file — the mock IS the database, which is the
   * same construction that let `sso_sessions.updated_at` ship missing under 641
   * green unit tests. Asserting the emitted SQL names the column is the only
   * check at this level that can fail when the column is dropped.
   */
  describe('B5 — the scan-level SELECTs carry `profile`', () => {
    /** Capture the SQL each handler emits, alongside a usable result. */
    function captureSql(rows: unknown[]): string[] {
      const seen: string[] = [];
      vi.mocked(db.execute).mockImplementation((async (q: { strings: TemplateStringsArray }) => {
        seen.push(q.strings.join(' '));
        return { rows };
      }) as never);
      return seen;
    }

    it('codehardener_history selects s.profile', async () => {
      const seen = captureSql([coveredScanRow('scan-1')]);
      await executeMcpTool('codehardener_history', { projectId: 'p1' });

      const query = seen.find((s) => s.includes('FROM scans s'));
      expect(query, 'no scan query was emitted').toBeDefined();
      expect(
        query,
        'handleHistory scores with scoreScanWithCoverage but does not select the profile it reads',
      ).toContain('s.profile');
    });

    it('codehardener_get_trends selects s.profile', async () => {
      const seen = captureSql([coveredScanRow('scan-1')]);
      await executeMcpTool('codehardener_get_trends', { projectId: 'p1' });

      const query = seen.find((s) => s.includes('FROM scans s'));
      expect(query).toBeDefined();
      expect(query).toContain('s.profile');
    });

    it('codehardener_status selects the whole row, which includes profile', async () => {
      const seen = captureSql([coveredScanRow('scan-1')]);
      await executeMcpTool('codehardener_status', { scanId: 'scan-1' });

      const query = seen.find((s) => s.includes('FROM scans s'));
      expect(query).toBeDefined();
      // `s.*` is the reason this handler needed no widening. If it is ever
      // narrowed to a column list, this arm is where that has to be noticed.
      expect(query).toMatch(/SELECT\s+s\.\*/);
    });

    it('a pre-031 `standard` row scored through the scan-level path serves 899, not 1000', async () => {
      // The behavioural half, once the column is actually present: the live
      // `fa535798` shape — profile `standard`, its 12 analyzers clean, no `llm-*`
      // rows — STORED at 1000/`excellent`. The clamp is an upper bound, so the
      // 899 can only have come from the read-path synthesis.
      const preFix = {
        ...coveredScanRow('scan-1'),
        profile: 'standard',
        scanners_executed: PROFILE_SCANNERS.standard!.map((scanner) => ({
          scanner, success: true, skipped: false, findings: 0, duration: 5,
        })),
      };
      vi.mocked(db.execute).mockResolvedValueOnce({ rows: [preFix] } as never);

      const result = (await executeMcpTool('codehardener_status', {
        scanId: 'scan-1',
      })) as Record<string, any>;

      expect(result.score).toBe(899);
      expect(result.score).not.toBe(1000);
      expect(result.qualityLevel).toBe('good');
      expect(result.coverage.ceilingApplied).toBe(true);
      expect(result.coverage.gapCount).toBe(
        PROFILE_SCANNERS.full!.length - PROFILE_SCANNERS.standard!.length,
      );
      expect(result.coverage.explanation).toContain('not_in_profile');
      expect(result.notice).toMatch(/CAPPED by a coverage gap/);
    });
  });
});
