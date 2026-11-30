import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Q29, PORTFOLIO-ROLLUP HALF — the account headline inherits a constituent's
 * TERMINAL verdict, not just its zero-coverage one.
 *
 * ── The hole this closes ─────────────────────────────────────────────────────
 * Q29 (`4172875b`) made `assessCoverage` the single seam owning the terminal
 * verdict, and wired both `scan-coverage.ts` loaders to SELECT `scans.quality_level`
 * and hand it back as `CoverageWithPersistedVerdict.storedVerdicts`. Every call site
 * that reads coverage THROUGH a loader inherited the fix for free.
 *
 * `getDashboardSummary` does not go through a loader. It aggregates the columns
 * itself with `jsonb_agg` and passes an object LITERAL, and it aggregated only
 * `scanners_executed` and `coverage_assessment`. Those two carry REQ-SB-061's
 * zero-coverage verdict — a fact about measured FILE COUNTS — and they have never
 * carried Q22's terminal verdict, which is a fact about analyzer OUTCOMES and lives
 * in the separate `scans.quality_level` column. So the account-wide rollup inherited
 * one hard FAIL and laundered the other: the headline could read `moderate` while
 * the worst scan in the portfolio assessed nothing at all.
 *
 * ── The rule, and its three edges ────────────────────────────────────────────
 *  1. INHERIT FROM ANY ONE CONSTITUENT. A rollup has no single stored pair to clamp
 *     against, which is exactly why it was uncovered. `applyStoredTerminalVerdict`
 *     folds with `.some(isTerminalStoredVerdict)`, so one terminal constituent makes
 *     the rollup terminal — a portfolio may never read cleaner than its own worst
 *     scan.
 *  2. MONOTONIC DOWNWARD ONLY, and the SCORE DOES NOT MOVE (operator ruling Q2 —
 *     the number keeps carrying trend data). Pinned below by scoring the identical
 *     portfolio with and without the verdict and asserting the scores are EQUAL
 *     while the verdicts differ.
 *  3. ABSENCE IS NOT A TERMINAL VERDICT. An empty portfolio, a NULL `quality_level`,
 *     and an unrecognised legacy `risk_level` string must not MANUFACTURE a hard
 *     FAIL. Preserving a stored terminal verdict and inventing one are different
 *     acts and only the first is ratified.
 *
 * ── Why the fixture is not hand-written ──────────────────────────────────────
 * Earlier today's B1 finding was precisely a fixture that was not the production
 * shape: it matched the code rather than the database, and hid a dead control
 * through a full green suite. So neither half of this fixture is typed out to match
 * the implementation:
 *
 *  - The aggregate's COLUMN NAMES AND ALIASES are parsed out of the controller's own
 *    SQL (`coverageAggregates()`). The mocked row is keyed by whatever the real query
 *    aliases its columns to, so aliasing a column one way in SQL and reading it
 *    another way in TypeScript cannot pass.
 *  - The AGGREGATION SEMANTICS were MEASURED against the running PostgreSQL 16
 *    through the real `pg` driver, on the real `scans.quality_level`
 *    (`character varying(20)`), rather than assumed — see {@link jsonbAgg}.
 *
 * No network, no running stack: the DB is mocked, and the measurement above is
 * recorded as the constant this file reproduces.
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

import { getDashboardSummary } from './dashboard.controller.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import type { ScannerCoverageEntry } from '../types/index.js';

// ─── The production aggregate, read off the controller's own SQL ──────────────

const CONTROLLER_FILE = path.join(__dirname, 'dashboard.controller.ts');

/**
 * The `jsonb_agg` columns of the rollup query, paired with the aliases the query
 * actually gives them.
 *
 * Parsed from source rather than restated, so this fixture is built from the SHAPE
 * THE SQL PRODUCES. Deleting the `quality_level` aggregate does not quietly leave a
 * fixture that still supplies it — the key disappears from the mocked row and the
 * behavioural tests below go red, which is the point.
 */
function coverageAggregates(): { column: string; alias: string }[] {
  const src = readFileSync(CONTROLLER_FILE, 'utf8');
  const found = [...src.matchAll(/jsonb_agg\(s\.(\w+)\)\s*,\s*'\[\]'::jsonb\)\s+as\s+(\w+)/g)].map(
    (m) => ({ column: m[1], alias: m[2] })
  );
  if (found.length === 0) {
    throw new Error('coverageAggregates: parsed zero jsonb_agg aggregates from dashboard.controller.ts');
  }
  return found;
}

/** One row of the `DISTINCT ON (s.project_id)` subquery — one constituent scan. */
interface ConstituentScan {
  scanners_executed: unknown;
  coverage_assessment: unknown;
  /** `null` models a SQL NULL in `scans.quality_level` (`character varying(20)`). */
  quality_level: string | null;
}

/**
 * Reproduce `jsonb_agg(<column>)` over a set of rows.
 *
 * MEASURED against the live PostgreSQL 16 through the real `pg` driver, not assumed:
 *
 *   SELECT COALESCE(jsonb_agg(v), '[]'::jsonb)
 *     FROM (VALUES ('unknown'::varchar(20)),(NULL),('excellent'::varchar(20))) t(v);
 *   → driver yields  ["unknown", null, "excellent"]   (types: string, null, string)
 *
 *   -- zero rows, through the same COALESCE the controller uses
 *   → driver yields  []
 *
 * So: a flat JS array, one element per row in row order, a JSON `null` element for a
 * SQL NULL, and `[]` (never SQL NULL, never `undefined`) for an empty portfolio.
 * jsonb columns arrive already parsed — the controller's own `Array.isArray` guards
 * depend on exactly that and have since REQ-SB-SEC-072.
 */
function jsonbAgg(rows: readonly ConstituentScan[], column: string): unknown[] {
  if (!(column in ({ scanners_executed: 0, coverage_assessment: 0, quality_level: 0 } as const))) {
    throw new Error(
      `jsonbAgg: the controller aggregates a column this fixture cannot model: ${column}. ` +
        'Add it to ConstituentScan rather than letting the fixture silently drop it.'
    );
  }
  return rows.map((row) => {
    const value = (row as unknown as Record<string, unknown>)[column];
    return value === undefined ? null : value;
  });
}

/** The single row the rollup query returns, keyed by the SQL's OWN aliases. */
function coverageAggregateRow(rows: readonly ConstituentScan[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const { column, alias } of coverageAggregates()) out[alias] = jsonbAgg(rows, column);
  return out;
}

// ─── Constituent scans ────────────────────────────────────────────────────────

const OWNER = '11111111-1111-1111-1111-111111111111';

/** Three analyzers that ran and succeeded: no gap, no ceiling, nothing to explain. */
const CLEAN_ENTRIES: ScannerCoverageEntry[] = [
  { scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 187, coverageSource: 'scanner' } },
  { scanner: 'trivy', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 187, coverageSource: 'scanner' } },
  { scanner: 'gitleaks', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 187, coverageSource: 'scanner' } },
];

/**
 * The same three analyzers, every one of them ERRORED — Q22's other terminal shape.
 * Entries EXIST here, so this constituent is not carried by the collapse path below;
 * the verdict has to arrive on `storedVerdicts` or not at all.
 */
const ALL_FAILED_ENTRIES: ScannerCoverageEntry[] = CLEAN_ENTRIES.map((e) => ({
  ...e,
  success: false,
  error: 'scanner exited non-zero',
  evidence: null,
}));

const healthyScan = (quality_level: string | null = 'excellent'): ConstituentScan => ({
  scanners_executed: CLEAN_ENTRIES,
  coverage_assessment: null,
  quality_level,
});

/**
 * A scan Q22 assessed as terminal because NO analyzer produced a reading — it
 * recorded no scanner rows at all, and `scans.quality_level` therefore stores
 * `'unknown'`.
 *
 * This is the constituent from the reported defect, and it is the harder case:
 * `combineScanCoverage` returns `[]` the moment ANY constituent contributes zero
 * entries, so the whole portfolio's per-scan structure is gone by the time the
 * scorer sees it. A verdict smuggled inside the entries could not survive that. A
 * flat, per-scan `storedVerdicts` list does.
 */
const UNASSESSED_SCAN: ConstituentScan = {
  scanners_executed: [],
  coverage_assessment: null,
  quality_level: 'unknown',
};

/** A scan whose analyzers all failed; stored terminal, but its entries survive. */
const ALL_FAILED_SCAN: ConstituentScan = {
  scanners_executed: ALL_FAILED_ENTRIES,
  coverage_assessment: null,
  quality_level: 'unknown',
};

// ─── Driving the real controller ──────────────────────────────────────────────

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}
const bodyOf = (res: any) => res.json.mock.calls[0][0].data ?? res.json.mock.calls[0][0];

interface OpenFindings {
  critical: number;
  high: number;
  medium: number;
  low: number;
}
const NO_OPEN: OpenFindings = { critical: 0, high: 0, medium: 0, low: 0 };

/**
 * Matched on a fragment of each query's own SQL rather than on call order, so a
 * reordering of the controller's `Promise.all` cannot feed the wrong rows to the
 * wrong consumer. Everything not named here returns no rows, which is a legitimate
 * account state and keeps this file focused on the headline.
 */
async function servedSummary(
  constituents: readonly ConstituentScan[],
  open: OpenFindings = NO_OPEN
): Promise<Record<string, any>> {
  const total = open.critical + open.high + open.medium + open.low;
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = q.strings.join(' ');
    if (t.includes('COUNT(*) as count')) return Promise.resolve({ rows: [{ count: '1' }] });
    if (t.includes('avg_score')) {
      return Promise.resolve({ rows: [{ total: '1', completed: '1', avg_score: 1000 }] });
    }
    if (t.includes('coverage_assessments')) {
      return Promise.resolve({ rows: [coverageAggregateRow(constituents)] });
    }
    if (t.includes('open_total')) {
      return Promise.resolve({
        rows: [{
          open_total: String(total),
          critical: String(open.critical),
          high: String(open.high),
          medium: String(open.medium),
          low: String(open.low),
        }],
      });
    }
    return Promise.resolve({ rows: [] });
  });

  const res = mockRes();
  await getDashboardSummary({ user: { id: OWNER } } as any, res);
  return bodyOf(res);
}

/**
 * The SAME portfolio scored WITHOUT the stored verdicts — the reading the headline
 * gave before this fix, reproduced through the real scorer rather than asserted as a
 * remembered constant.
 *
 * Every "the verdict changed" claim below is stated against this control, which is
 * also what makes each one non-vacuous: if the control ever stops being a graded
 * band, the test says so instead of quietly passing.
 */
function controlWithoutStoredVerdicts(
  constituents: readonly ConstituentScan[],
  open: OpenFindings = NO_OPEN
) {
  const row = coverageAggregateRow(constituents);
  const entries = (row.coverage as unknown[]).flatMap((raw) =>
    Array.isArray(raw) && raw.length > 0 ? (raw as ScannerCoverageEntry[]) : [null]
  );
  // Mirrors `combineScanCoverage`'s fail-closed collapse: one constituent with zero
  // entries makes the whole set unassessable.
  const combined = entries.some((e) => e === null) ? [] : (entries as ScannerCoverageEntry[]);
  return calculateQualityScore(
    { ...open, info: 0, total: open.critical + open.high + open.medium + open.low },
    undefined,
    { entries: combined, persisted: (row.coverage_assessments as unknown[]).map(() => null) }
  );
}

beforeEach(() => vi.clearAllMocks());

// ─── The gate ─────────────────────────────────────────────────────────────────

describe('Q29 rollup — the SQL actually aggregates the verdict column', () => {
  it('aggregates quality_level alongside the two columns it already carried', () => {
    // Non-vacuity for every behavioural test below: they are all fed by a fixture
    // built from THIS parse, so a parse that found nothing would build an empty row
    // and assert nothing. Named explicitly rather than left implicit.
    const aggregates = coverageAggregates();
    expect(aggregates.map((a) => a.column).sort()).toEqual([
      'coverage_assessment',
      'quality_level',
      'scanners_executed',
    ]);
    expect(aggregates.find((a) => a.column === 'quality_level')?.alias).toBe('quality_levels');
  });

  it('the DISTINCT ON subquery selects quality_level, so the aggregate can resolve it', () => {
    // A mocked DB cannot catch `column s.quality_level does not exist`. The source
    // can: aggregating a column the subquery does not project is a runtime failure of
    // the whole dashboard, not a degraded verdict.
    const src = readFileSync(CONTROLLER_FILE, 'utf8');
    const subquery = /SELECT DISTINCT ON \(s\.project_id\)([\s\S]*?)FROM scans s/.exec(src);
    expect(subquery, 'the rollup DISTINCT ON subquery must be findable').not.toBeNull();
    expect(subquery![1]).toContain('s.quality_level');
  });
});

describe('Q29 rollup — a terminal constituent makes the rollup terminal', () => {
  it('a portfolio whose worst constituent assessed NOTHING reports the terminal verdict', async () => {
    // THE REPORTED DEFECT, verbatim: one healthy project, one whose latest completed
    // scan assessed nothing at all. The headline used to read a graded band.
    const portfolio = [healthyScan('excellent'), UNASSESSED_SCAN];

    const control = controlWithoutStoredVerdicts(portfolio);
    expect(control.qualityLevel, 'control must be a GRADED band or this test is vacuous')
      .toBe('moderate');

    const summary = await servedSummary(portfolio);
    expect(summary.qualityScoreLevel).toBe('unknown');
    expect(summary.qualityScoreLevel).not.toBe('moderate');
  });

  it('carries the verdict even though combineScanCoverage collapsed the entries to []', async () => {
    // The structural point. That constituent contributes zero entries, so the fail-
    // closed collapse erases every per-scan boundary before the scorer runs. The
    // verdict survives only because it travels as its own flat per-scan list.
    const portfolio = [healthyScan('excellent'), UNASSESSED_SCAN];
    expect(controlWithoutStoredVerdicts(portfolio).coverage.explanation)
      .toContain('No analyzer ran at all');

    const summary = await servedSummary(portfolio);
    expect(summary.qualityScoreLevel).toBe('unknown');
  });

  it('also inherits it from a constituent whose analyzers all ERRORED', async () => {
    // The other Q22 terminal shape. Entries EXIST for this one, so it is not carried
    // by the collapse path — a fix that only worked when the entry set was emptied
    // would pass the two tests above and fail here.
    const portfolio = [healthyScan('excellent'), ALL_FAILED_SCAN];

    const control = controlWithoutStoredVerdicts(portfolio);
    expect(control.coverage.evaluated, 'entries must survive, or this is the collapse case again')
      .toBe(true);
    expect(control.coverage.gapCount).toBeGreaterThan(0);
    expect(['excellent', 'good', 'moderate', 'poor', 'critical'])
      .toContain(control.qualityLevel);

    const summary = await servedSummary(portfolio);
    expect(summary.qualityScoreLevel).toBe('unknown');
  });

  it('MONOTONIC DOWNWARD: the verdict drops, the SCORE does not move (ruling Q2)', async () => {
    // A hard FAIL is "a terminal qualityLevel, plus a non-zero CI exit code. NOT
    // score 0. Score carries trend data." Same portfolio, same number, different
    // verdict — asserted against the control rather than a remembered constant.
    const portfolio = [healthyScan('excellent'), ALL_FAILED_SCAN];
    const control = controlWithoutStoredVerdicts(portfolio);
    const summary = await servedSummary(portfolio);

    expect(summary.qualityScore).toBe(control.score);
    expect(summary.qualityScoreLevel).not.toBe(control.qualityLevel);
    expect(summary.qualityScoreLevel).toBe('unknown');
  });

  it('says WHY, on the headline, rather than dropping a band silently', async () => {
    // Every skip must be LOUD. A verdict with no stated reason is the silent half of
    // the behaviour this module exists to abolish.
    const summary = await servedSummary([healthyScan('excellent'), UNASSESSED_SCAN]);
    expect(summary.qualityScoreCoverage.explanation).toContain('STORED verdict');
    expect(summary.qualityScoreCoverage.explanation).toContain('scans.quality_level');
  });

  it('one terminal constituent is enough, wherever it sits in the portfolio', async () => {
    // ANY, not ALL, and not "the last one". A rollup may never read cleaner than its
    // own worst scan, so position must not matter.
    for (const portfolio of [
      [UNASSESSED_SCAN, healthyScan('excellent'), healthyScan('good')],
      [healthyScan('excellent'), UNASSESSED_SCAN, healthyScan('good')],
      [healthyScan('excellent'), healthyScan('good'), UNASSESSED_SCAN],
    ]) {
      const summary = await servedSummary(portfolio);
      expect(summary.qualityScoreLevel).toBe('unknown');
    }
  });
});

describe('Q29 rollup — the preserved negative: a graded portfolio stays graded', () => {
  it('genuinely assessed scans still report their earned band', async () => {
    const summary = await servedSummary([healthyScan('excellent'), healthyScan('good')]);
    expect(summary.qualityScoreLevel).toBe('excellent');
    expect(summary.qualityScoreLevel).not.toBe('unknown');
    expect(summary.qualityScore).toBe(1000);
  });

  it('including `critical` when it is EARNED — the band nearest the terminal one', async () => {
    // `critical` is the assertion that matters here: it is the graded verdict a
    // careless fold could most easily swallow into `unknown`, and the two mean
    // opposite things — "we looked and it is terrible" versus "we looked at nothing".
    const earned: OpenFindings = { critical: 40, high: 40, medium: 40, low: 40 };
    const portfolio = [healthyScan('excellent'), healthyScan('good')];

    const control = controlWithoutStoredVerdicts(portfolio, earned);
    expect(control.qualityLevel, 'the fixture must actually earn `critical`').toBe('critical');

    const summary = await servedSummary(portfolio, earned);
    expect(summary.qualityScoreLevel).toBe('critical');
    expect(summary.qualityScoreLevel).not.toBe('unknown');
  });
});

describe('Q29 rollup — absence is NOT a terminal verdict', () => {
  it('constituents with a NULL quality_level do not manufacture one', async () => {
    // A SQL NULL aggregates to a JSON `null` element (measured). An unscored legacy
    // row is not evidence of a hard FAIL, and clamping it to one would report every
    // such row as a failure it was never assessed to be.
    const portfolio = [healthyScan(null), healthyScan(null)];
    expect(coverageAggregateRow(portfolio).quality_levels).toEqual([null, null]);

    const summary = await servedSummary(portfolio);
    expect(summary.qualityScoreLevel).toBe('excellent');
    expect(summary.qualityScoreLevel).not.toBe('unknown');
  });

  it('a mix of NULL and graded verdicts still reports the graded band', async () => {
    const summary = await servedSummary([healthyScan(null), healthyScan('excellent')]);
    expect(summary.qualityScoreLevel).not.toBe('unknown');
    expect(summary.qualityScoreLevel).toBe('excellent');
  });

  it('an EMPTY portfolio does not read as terminal', async () => {
    // Zero completed scans aggregates to `[]` through the controller's COALESCE
    // (measured). `.some()` over an empty array is false, so nothing is inherited.
    // The 600/`moderate` reading below is the PRE-EXISTING "no analyzer ran at all"
    // ceiling and is not this change's to move — what is pinned is only that an
    // account with no scans is not reported as a hard FAIL.
    expect(coverageAggregateRow([]).quality_levels).toEqual([]);

    const summary = await servedSummary([]);
    expect(summary.qualityScoreLevel).not.toBe('unknown');
    expect(summary.qualityScoreLevel).toBe('moderate');
  });

  it('an UNRECOGNISED stored string is not terminal either', async () => {
    // Deliberately narrower than `clampToStoredAssessment`'s reading of the same
    // column, which ranks an unrecognisable pre-015 `risk_level` as `unknown`
    // fail-closed. That clamp is a read-only projection and can afford pessimism;
    // reading a legacy `'high'` as terminal here would not PRESERVE a hard FAIL, it
    // would INVENT one. Only preserving is ratified.
    const summary = await servedSummary([healthyScan('high'), healthyScan('excellent')]);
    expect(summary.qualityScoreLevel).not.toBe('unknown');
    expect(summary.qualityScoreLevel).toBe('excellent');
  });
});
