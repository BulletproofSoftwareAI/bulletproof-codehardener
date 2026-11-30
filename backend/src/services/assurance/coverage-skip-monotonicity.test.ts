import { describe, it, expect } from 'vitest';
import {
  calculateQualityScore,
  coverageGapPenalty,
  NOT_IN_PROFILE_REASON,
} from './quality-score.js';
import { terminalVerdictForUnassessedScan } from '../queue/scan.queue.js';
// The REAL pseudo-row builder, imported on purpose. See the CISO B1 suite at the
// bottom of this file: a hand-written `{ scanner: '_file_inventory', ... }` literal
// is precisely what let Q22 ship as a control that could never fire.
import { fileInventoryAuditRow, type FileInventory } from '../scanners/pipeline.js';
import type { ScannerResult, ScannerCoverageEntry } from '../../types/index.js';

/**
 * REQ-SB-023 — the k-matrix. "Skip→score effect MUST be per-analyzer, replacing
 * the all-or-nothing guard. Any skipped or unassessed analyzer MUST degrade the
 * score."
 *
 * Acceptance, verbatim from the BRD row: "for k skipped analyzers, k ∈ {0,1,2,…,n},
 * the score is monotonically non-increasing in k, and for every k ≥ 1 the score is
 * strictly less than the k = 0 score with identical findings."
 *
 * ── The defect this file pins ───────────────────────────────────────────────
 * Probed 2026-08-15 on `wip/inc-n-clause-closure-20260811` @ `e3917e3d`: k = 0 and
 * k = 1 BOTH scored 800. A skipped analyzer cost nothing.
 *
 * The reason it cost nothing is structural, and it is why no amount of tuning the
 * ceiling table could have fixed it. Coverage was priced by a ceiling only, and a
 * ceiling is a `min()`: it binds while the score is above it and is inert below.
 * One open HIGH already takes the score to `SEVERITY_CEILINGS.high` = 800, so the
 * supporting-tier coverage ceiling of 899 had nothing left to bite — for k = 1 and
 * equally for k = 50. The one mechanism in the product that DID price skips by
 * count was the guard in `scan.queue.ts`, and it fired only at k = n, zeroing the
 * whole score. Skipping every analyzer but one was free; skipping the last one
 * cost everything.
 *
 * ── What must NOT move ──────────────────────────────────────────────────────
 * Operator rulings Q4 (2026-08-07) and Q17 (2026-08-15). A clean scan's headline
 * score is ratified — 899 on `quick`/`standard`/`comprehensive`/`deep`, 1000 on
 * `full` — and profile exclusion is priced by that 101-point ceiling drop and by
 * nothing else. The suites below assert both halves: the count penalty bites where
 * the ceiling cannot, and it is arithmetically incapable of reaching a scan whose
 * ceiling still binds.
 */

/** One open HIGH → severity ceiling 800. The probe's exact finding shape. */
const ONE_HIGH = { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 };
const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/** A scanner that ran and measured files. */
const ran = (scanner: string): ScannerCoverageEntry => ({
  scanner,
  success: true,
  skipped: false,
  evidence: { filesAnalyzed: 633, coverageSource: 'scanner' },
});

/**
 * k analyzers that were dispatched and did not run, plus one that did.
 *
 * The names are deliberately unknown to `DEEP_SCANNERS`/`CORE_SCANNERS`, so every
 * gap prices at the MILDEST tier (`supporting`, ceiling 899). That is the hostile
 * case for this row: the tier ceiling is at its weakest, so anything the matrix
 * measures is the count penalty and not the ceiling. `binary_not_found` is a
 * runtime skip — NOT `not_in_profile`, which is a different, ruled, thing.
 */
function kSkipped(k: number): ScannerCoverageEntry[] {
  const skipped: ScannerCoverageEntry[] = Array.from({ length: k }, (_, i) => ({
    scanner: `supporting-analyzer-${i}`,
    success: true,
    skipped: true,
    skipReason: 'binary_not_found',
  }));
  // At least one entry always ran, so the empty-array rule ("no analyzer ran at
  // all", ceiling 600) is never what the matrix is measuring.
  return [ran('bandit'), ...skipped];
}

const scoreAtK = (k: number) => calculateQualityScore(ONE_HIGH, undefined, kSkipped(k)).score;

describe('REQ-SB-023 — k-matrix: skipping k analyzers costs monotonically', () => {
  // THE PINNED MATRIX. These are exact numbers, not inequalities, and that is the
  // point: the inequality half of the row is satisfiable by a penalty of one point,
  // which would be a technically-monotone answer to a defect about skips being
  // free. Pin the values so that any future movement of the per-analyzer price is a
  // decision someone had to make on purpose.
  //
  //   penalty(k) = min(round(60 * sqrt(k)), 99)   [COVERAGE_GAP_PENALTY]
  //   score(k)   = min(800 - penalty(k), 899)     [severity ceiling, then coverage]
  const MATRIX: ReadonlyArray<readonly [k: number, score: number]> = [
    [0, 800],   // nothing skipped — the reference score
    [1, 740],   // 60 * sqrt(1) = 60. THE DEFECT: this used to also be 800.
    [2, 715],   // 60 * sqrt(2) = 85
    [3, 701],   // 60 * sqrt(3) = 104, capped at 99
    [8, 701],   // capped
    [25, 701],  // capped — "many"
  ];

  it.each(MATRIX)('k = %i skipped analyzers scores %i', (k, expected) => {
    expect(scoreAtK(k)).toBe(expected);
  });

  it('k = 0 → k = 1 is a STRICT decrease (the probed defect, directly)', () => {
    // The single assertion the 2026-08-15 probe would have failed: it measured
    // 800 === 800 with identical findings and one more analyzer skipped.
    expect(scoreAtK(1)).toBeLessThan(scoreAtK(0));
  });

  it('is monotonically non-increasing in k across the whole matrix', () => {
    const scores = MATRIX.map(([k]) => scoreAtK(k));
    for (let i = 1; i < scores.length; i++) {
      expect(
        scores[i],
        `score at k=${MATRIX[i]![0]} rose above k=${MATRIX[i - 1]![0]}`
      ).toBeLessThanOrEqual(scores[i - 1]!);
    }
  });

  it('every k >= 1 scores strictly below k = 0, with identical findings', () => {
    const reference = scoreAtK(0);
    for (const [k] of MATRIX.filter(([k]) => k >= 1)) {
      expect(scoreAtK(k), `k=${k} did not cost anything`).toBeLessThan(reference);
    }
  });

  it('prices the count on a CLEAN scan too, once the ceiling stops binding', () => {
    // A clean scan sits at its coverage ceiling, so the count penalty is invisible
    // in the score — by design, see the "must not move" suite below. It is still
    // COMPUTED, and the computation is what a report or a future ceiling change
    // reads. Asserted against the exported rule so the matrix above is not the only
    // witness to it.
    const gapsOf = (k: number) =>
      calculateQualityScore(CLEAN, undefined, kSkipped(k)).coverage.gaps;
    expect(coverageGapPenalty(gapsOf(0))).toBe(0);
    expect(coverageGapPenalty(gapsOf(1))).toBe(60);
    expect(coverageGapPenalty(gapsOf(2))).toBe(85);
    expect(coverageGapPenalty(gapsOf(99))).toBe(99); // the cap
  });
});

describe('REQ-SB-023 — the ratified numbers the count penalty must not touch', () => {
  it('does not price `not_in_profile` — Q4 and Q17 already priced it', () => {
    // Q17 ratified the 101-point drop from 1000 to 899 as the WHOLE cost of a
    // disclosed profile exclusion. Counting the ~50 excluded analyzers of a `quick`
    // scan here would re-price a ratified number by the back door.
    const excluded: ScannerCoverageEntry[] = Array.from({ length: 50 }, (_, i) => ({
      scanner: `absent-analyzer-${i}`,
      success: true,
      skipped: true,
      skipReason: NOT_IN_PROFILE_REASON,
    }));
    const result = calculateQualityScore(ONE_HIGH, undefined, [ran('bandit'), ...excluded]);

    expect(coverageGapPenalty(result.coverage.gaps)).toBe(0);
    expect(result.coverage.gapCount).toBe(50); // still gaps, still reported
    expect(result.score).toBe(800);            // unchanged by their number
  });

  it('leaves a ceiling-bound clean scan exactly on its ceiling, at every k', () => {
    // The cap is derived as the distance between the two closest tier ceilings
    // (899 - 800), which makes `1000 - penalty >= 899` an arithmetic guarantee.
    // A clean scan therefore reports its ratified ceiling no matter how many
    // analyzers gapped — this is what keeps Q17's 899 out of the blast radius.
    for (const k of [1, 2, 3, 25, 200]) {
      const result = calculateQualityScore(CLEAN, undefined, kSkipped(k));
      expect(result.score, `clean scan with k=${k} left its ceiling`).toBe(899);
      expect(result.qualityLevel).toBe('good');
    }
  });

  it('cannot let any VOLUME of mild gaps outrank one deeper gap', () => {
    // The cap's load-bearing property. 200 supporting gaps must still score better
    // than a single dead deep analyzer, or the count penalty has silently become a
    // tier signal — the precision COVERAGE_CEILINGS explicitly refuses to claim.
    const manyMild = calculateQualityScore(CLEAN, undefined, kSkipped(200)).score;
    const oneDeep = calculateQualityScore(CLEAN, undefined, [
      ran('bandit'),
      { scanner: 'opengrep', success: true, skipped: true, skipReason: 'binary_not_found' },
    ]).score;
    expect(manyMild).toBeGreaterThan(oneDeep);
    expect(oneDeep).toBe(600);
  });

  it('never drives a score below the floor', () => {
    const floored = { critical: 40, high: 40, medium: 40, low: 40, info: 40, total: 200 };
    expect(calculateQualityScore(floored, undefined, kSkipped(25)).score).toBeGreaterThanOrEqual(0);
  });
});

describe('REQ-SB-023 — what replaced the all-or-nothing guard', () => {
  const result = (over: Partial<ScannerResult>): ScannerResult => ({
    scanner: 'bandit',
    success: true,
    skipped: false,
    findings: [],
    duration: 1,
    ...over,
  } as ScannerResult);

  // The guard's three branches are preserved AS VERDICTS and deleted as scores,
  // per operator ruling Q2: a hard FAIL is "a terminal qualityLevel, plus a
  // non-zero CI exit code. NOT score 0."
  //
  // ALL THREE NOW MAP TO `unknown` — operator ruling Q22, RATIFIED 2026-08-17
  // (docs/operator-decisions-2026-08-17.md:30-35). Two of these arms used to pin
  // `critical`, which is a GRADED band off qualityLevelForScore's threshold table
  // and therefore asserts "we looked and it is terrible" about a scan that took no
  // measurement at all. `unknown` says what happened: we looked at nothing.
  it.each([
    ['no scanner ran at all', [] as ScannerResult[], 'unknown'],
    ['every scanner skipped', [result({ skipped: true }), result({ scanner: 'trivy', skipped: true })], 'unknown'],
    ['every scanner failed', [result({ success: false }), result({ scanner: 'trivy', success: false })], 'unknown'],
  ] as const)('%s → terminal verdict "%s"', (_label, results, verdict) => {
    expect(terminalVerdictForUnassessedScan([...results])).toBe(verdict);
  });

  it('Q22: an all-failed scan is NEVER handed the graded band `critical`', () => {
    // The masquerade arm, asserted negatively as well as positively. `critical`
    // is reachable ONLY through qualityLevelForScore, i.e. only for a scan that
    // was actually measured; an all-failed scan measuring nothing must not borrow
    // it. Same honesty-over-masquerade line as SEC-026 and C1.
    const allFailed = [result({ success: false }), result({ scanner: 'trivy', success: false })];
    expect(terminalVerdictForUnassessedScan(allFailed)).not.toBe('critical');
    expect(terminalVerdictForUnassessedScan([])).not.toBe('critical');
  });

  it('Q22 does NOT collapse the genuine critical case — a measured, terrible scan still grades', () => {
    // The other half of the ruling, and the one a careless implementation breaks.
    // `unknown` is for "nothing was assessed". A scan where an analyzer ran
    // successfully and the findings are catastrophic was assessed, and must keep
    // reporting the graded band it earned.
    const catastrophic = { critical: 500, high: 2000, medium: 50000, low: 10000, info: 0, total: 62500 };
    const measured = calculateQualityScore(catastrophic, undefined, [ran('bandit'), ran('trivy')]);
    expect(measured.qualityLevel).toBe('critical');
    expect(measured.qualityLevel).not.toBe('unknown');
    // And the terminal override does not fire on it at all — it is not a terminal scan.
    expect(terminalVerdictForUnassessedScan([result({}), result({ scanner: 'trivy' })])).toBeNull();
  });

  it('returns null — no override — as soon as ONE analyzer was assessed', () => {
    // The other side of the discontinuity. n-1 skips is no longer "fine"; it is
    // priced by coverageGapPenalty, which is why this branch can stop pretending
    // the difference between k = n-1 and k = n is the difference between a score
    // and no score.
    expect(terminalVerdictForUnassessedScan([result({}), result({ scanner: 'trivy', skipped: true })])).toBeNull();
  });

  it('does NOT zero the score of a scan where every analyzer skipped', () => {
    // Q2's stated harm was concrete: 0 is falsy, and `mcp/server.ts`'s
    // `.filter(Boolean)` deletes it from the trend an assistant reads, so the
    // loudest possible failure rendered as no change at all.
    const allSkipped = calculateQualityScore(CLEAN, undefined, [
      { scanner: 'opengrep', success: true, skipped: true, skipReason: 'binary_not_found' },
      { scanner: 'trivy', success: true, skipped: true, skipReason: 'binary_not_found' },
    ]);
    expect(allSkipped.score).toBeGreaterThan(0);
    expect(allSkipped.score).toBeLessThanOrEqual(600); // deep gap ceiling still binds
  });
});

/**
 * CISO B1 — Q22 SHIPPED AS A CONTROL THAT COULD NEVER FIRE. Probed 2026-08-17 on
 * `wip/inc-n-clause-closure-20260811`, one commit after Q22 landed (`b21bcebf`).
 *
 * ── The defect ──────────────────────────────────────────────────────────────
 * `runScanPipeline` unconditionally appends `fileInventoryAuditRow(fileInventory)`
 * to the results array it returns, and `scan.queue.ts` hands that WHOLE array to
 * `terminalVerdictForUnassessedScan`. The pseudo-row is `success: true` with no
 * `skipped` key — by design, and it must stay that way, because a `success: false`
 * audit row would be classified as a second coverage gap and would move scores.
 * It is `success: true` even when the file walk THREW; `measured` gates only
 * whether `filesAnalyzed` is emitted.
 *
 * So the predicate `results.filter(r => r.success && !r.skipped).length` counted
 * that row and nothing else was needed: `assessed >= 1` on every completed
 * pipeline run, the function returned `null` every time, and the `results.length
 * === 0` branch was unreachable — a pipeline that dispatched no analyzer at all
 * still appended the audit row. All three of Q22's terminal branches were live in
 * the source and dead in production.
 *
 * ── Why 641 green tests said otherwise, which is the part that matters ───────
 * The existing arms above, and the ones in `scan.queue.test.ts`, hand-build their
 * results arrays. None of them contains an `_file_inventory` row. The fixture was
 * not the production shape, so the suite asserted the behaviour of an input the
 * product never produces. That is the `sso_sessions.updated_at` failure mode
 * CLAUDE.md records verbatim — "the mock is the world".
 *
 * The fix for the TEST is therefore not "add a row"; a literal
 * `{ scanner: '_file_inventory', success: true, ... }` re-opens this silently the
 * next time `fileInventoryAuditRow` changes shape. These arms CALL the real
 * builder. If the pseudo-row ever gains a field, loses `success: true`, or is
 * renamed, this suite moves with it or fails.
 */
describe('CISO B1 — Q22 against the PRODUCTION results shape, not a fixture', () => {
  const analyzer = (over: Partial<ScannerResult>): ScannerResult => ({
    scanner: 'bandit',
    success: true,
    skipped: false,
    findings: [],
    duration: 1,
    ...over,
  } as ScannerResult);

  const inventory = (status: FileInventory['status']): FileInventory => ({
    totalFiles: status === 'failed' ? 0 : 633,
    sourceFiles: status === 'failed' ? 0 : 500,
    byExtension: status === 'failed' ? {} : { ts: 500, json: 133 },
    byLanguage: status === 'failed' ? {} : { 'JavaScript/TypeScript': 500 },
    status,
    paths: [],
  });

  /** EXACTLY what `runScanPipeline` returns: analyzers, then the audit row. */
  const productionShape = (
    analyzers: ScannerResult[],
    status: FileInventory['status'] = 'ok',
  ): ScannerResult[] => [...analyzers, fileInventoryAuditRow(inventory(status))];

  const ALL_FAILED = [
    analyzer({ success: false, error: 'timeout' }),
    analyzer({ scanner: 'trivy', success: false, error: 'crash' }),
  ];
  const ALL_SKIPPED = [
    analyzer({ skipped: true, success: true }),
    analyzer({ scanner: 'trivy', skipped: true, success: true }),
  ];

  it('the real pseudo-row is exactly the thing that defeated the predicate', () => {
    // Pinned from the real builder, so the premise of this whole suite is asserted
    // rather than assumed. If any of these three facts changes, the reasoning in
    // `terminalVerdictForUnassessedScan`'s header needs re-reading.
    const row = fileInventoryAuditRow(inventory('ok'));
    expect(row.scanner).toBe('_file_inventory');
    expect(row.scanner.startsWith('_')).toBe(true);
    expect(row.success).toBe(true);
    expect(row.skipped).toBeUndefined();
    // ...and it is STILL `success: true` when the walk failed outright.
    const failedWalk = fileInventoryAuditRow(inventory('failed'));
    expect(failedWalk.success).toBe(true);
    expect(failedWalk.evidence?.filesAnalyzed).toBeUndefined();
  });

  it('all-failed + the real audit row → `unknown` (returned `null` before B1)', () => {
    expect(terminalVerdictForUnassessedScan(productionShape(ALL_FAILED))).toBe('unknown');
    expect(terminalVerdictForUnassessedScan(productionShape(ALL_FAILED))).not.toBe('critical');
  });

  it('all-skipped + the real audit row → `unknown` (returned `null` before B1)', () => {
    expect(terminalVerdictForUnassessedScan(productionShape(ALL_SKIPPED))).toBe('unknown');
  });

  it('all-failed + a FAILED-WALK audit row → `unknown` (the worst shape of all)', () => {
    // Every analyzer crashed AND the file walk threw, so not one fact about the
    // target was measured. This is the input for which a graded verdict is least
    // defensible, and it was returning `null` — i.e. keep the scorer's band.
    expect(terminalVerdictForUnassessedScan(productionShape(ALL_FAILED, 'failed'))).toBe('unknown');
  });

  it('no analyzer dispatched at all, only the audit row → `unknown`', () => {
    // The `results.length === 0` branch as production can actually reach it. The
    // array is never empty in production — the pipeline always appends the row —
    // so "no results" has to mean "no ANALYZER results" or the branch is dead.
    expect(terminalVerdictForUnassessedScan(productionShape([]))).toBe('unknown');
  });

  it('PRESERVED NEGATIVE: one genuinely successful analyzer + the audit row → null', () => {
    // The load-bearing half. Excluding the pseudo-row must not make `unknown`
    // easier to reach for a scan that WAS assessed; a measured, terrible scan
    // still gets its graded band from `qualityLevelForScore`.
    const oneGood = [analyzer({}), analyzer({ scanner: 'trivy', success: false, error: 'crash' })];
    expect(terminalVerdictForUnassessedScan(productionShape(oneGood))).toBeNull();
    // ...including when the file walk itself failed: analyzer coverage is what
    // this verdict is about, and one analyzer did read the target.
    expect(terminalVerdictForUnassessedScan(productionShape(oneGood, 'failed'))).toBeNull();
  });

  it('the pseudo-row ALONE cannot lift any of the terminal branches', () => {
    // Stated as the general rule rather than case-by-case: for every terminal
    // input, adding audit evidence must not change the verdict. This is the arm
    // that fails if a future pseudo-row is added without an `_` prefix.
    for (const [label, analyzers] of [
      ['all-failed', ALL_FAILED],
      ['all-skipped', ALL_SKIPPED],
      ['none dispatched', [] as ScannerResult[]],
    ] as const) {
      expect(
        terminalVerdictForUnassessedScan(productionShape(analyzers)),
        `${label}: audit evidence changed the verdict`
      ).toBe(terminalVerdictForUnassessedScan([...analyzers]));
    }
  });
});
