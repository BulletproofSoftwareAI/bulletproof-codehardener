import { describe, it, expect } from 'vitest';
import {
  toCoverageEntries,
  combineScanCoverage,
  clampToStoredAssessment,
  toPersistedCoverageAssessment,
} from './scan-coverage.js';
import { calculateQualityScore } from './quality-score.js';
// REQ-SB-031 AC-003 (B5). Imported so the arms below measure the read-path
// synthesis against the LIVE pipeline's own definitions rather than a fixture
// copy of them — a hand-written fleet list here would pass while the product
// disagreed with itself.
import { PROFILE_SCANNERS, profileExclusionResults } from '../scanners/pipeline.js';

/**
 * REQ-SB-SEC-072. `scans.scanners_executed` is JSONB — its contents are whatever
 * some past version of the pipeline wrote, and the compiler does not police it.
 * Every read path now feeds it to the scorer, so this narrowing is the boundary
 * between "coverage we can vouch for" and "coverage we cannot". It must fail
 * CLOSED at every ambiguity, because the whole defect class being closed here is
 * an unknown quietly scoring as a pass.
 */

const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
const scoreOf = (raw: unknown) => calculateQualityScore(CLEAN, undefined, toCoverageEntries(raw)).score;

describe('toCoverageEntries', () => {
  it('passes through a well-formed pipeline entry', () => {
    expect(toCoverageEntries([
      { scanner: 'trivy', success: true, skipped: false, findings: 3, duration: 12 },
    ])).toEqual([
      // REQ-SB-061: `evidence` is now carried through so the scorer can see HOW MUCH
      // was covered. This row recorded no count, so it narrows to an explicit
      // `filesAnalyzed: null` — not measured, which is not the same fact as zero.
      {
        scanner: 'trivy', success: true, skipped: false, skipReason: null, error: null,
        evidence: null,
      },
    ]);
  });

  it('REQ-SB-061: carries a MEASURED file count through, and narrows away everything else', () => {
    expect(toCoverageEntries([
      {
        scanner: 'semgrep', success: true, skipped: false,
        evidence: {
          filesAnalyzed: 633, coverageSource: 'scanner',
          scanScope: 'audit prose the scorer has no business reading',
        },
      },
      // A count with no provenance marker stays a count, and the classifier then
      // refuses it: narrowing must not pre-judge, only narrow.
      { scanner: 'bandit', success: true, evidence: { filesAnalyzed: 42 } },
      // A non-object evidence value is not a measurement.
      { scanner: 'gosec', success: true, evidence: 'nonsense' },
    ]).map(e => e.evidence)).toEqual([
      { filesAnalyzed: 633, coverageSource: 'scanner' },
      { filesAnalyzed: 42 },
      null,
    ]);
  });

  it('reads a MISSING success flag as failure, never as success', () => {
    // A row written before `success` existed must not be credited as coverage.
    const [entry] = toCoverageEntries([{ scanner: 'opengrep' }]);
    expect(entry.success).toBe(false);
    // ...and that reading is load-bearing: it caps the score.
    expect(scoreOf([{ scanner: 'opengrep' }])).toBe(600);
  });

  it('drops audit pseudo-scanners so they cannot inflate coverage', () => {
    // `_file_inventory` is a census row the pipeline injects, not an analyzer.
    expect(toCoverageEntries([
      { scanner: '_file_inventory', success: true, evidence: { filesAnalyzed: 900 } },
      { scanner: 'trivy', success: true },
    ]).map(e => e.scanner)).toEqual(['trivy']);
  });

  it('drops entries that are not recognisable scanner rows', () => {
    expect(toCoverageEntries([null, 42, 'trivy', {}, { scanner: '' }, { scanner: 'trivy', success: true }]))
      // `evidence` joins the entry under REQ-SB-061: the scorer needs
      // evidence.coverageSource/filesAnalyzed to tell a MEASURED zero from a
      // count nobody took. Null here because this row carried none — which is
      // exactly the 'not measured' case that must never read as zero.
      .toEqual([{ scanner: 'trivy', success: true, skipped: false, skipReason: null, error: null, evidence: null }]);
  });

  it('yields [] for a non-array column, which the scorer reads as maximal gap', () => {
    // NULL / {} / a string in the column means we have no coverage record for a
    // scan that exists. `[]` is FAIL-CLOSED in calculateQualityScore ("no
    // analyzer ran at all", ceiling 600) — deliberately not the fail-open
    // not-evaluated sentinel.
    for (const raw of [null, undefined, {}, 'nope', 7]) {
      expect(toCoverageEntries(raw)).toEqual([]);
      expect(scoreOf(raw)).toBe(600);
    }
  });

  it('preserves skipReason so the not-applicable table can still exempt a scanner', () => {
    // A genuinely inapplicable scanner is NOT a gap and must not cap the score.
    expect(scoreOf([
      { scanner: 'mutmut', success: true, skipped: true, skipReason: 'no_python_project' },
      { scanner: 'trivy', success: true, skipped: false },
    ])).toBe(1000);
  });

  it('treats a non-string skipReason as unreported, and therefore as a gap', () => {
    const [entry] = toCoverageEntries([{ scanner: 'trivy', success: true, skipped: true, skipReason: { x: 1 } }]);
    expect(entry.skipReason).toBeNull();
    expect(scoreOf([{ scanner: 'trivy', success: true, skipped: true, skipReason: { x: 1 } }])).toBe(800);
  });
});

describe('combineScanCoverage (rollups)', () => {
  it('inherits the WORST tier across constituents, not the best', () => {
    expect(calculateQualityScore(CLEAN, undefined, combineScanCoverage([
      [{ scanner: 'opengrep', success: true, skipped: false }],                        // perfect
      [{ scanner: 'trivy', success: true, skipped: true, skipReason: 'tool_not_installed' }], // core gap
    ])).score).toBe(800);
  });

  it('fails closed when ANY constituent recorded no analyzer coverage', () => {
    // The fail-open shape being removed: a scan contributing zero entries is
    // invisible to concatenation, so without this the rollup would score 1000.
    expect(combineScanCoverage([
      [{ scanner: 'opengrep', success: true, skipped: false }],
      null,
    ])).toEqual([]);
    expect(calculateQualityScore(CLEAN, undefined, combineScanCoverage([
      [{ scanner: 'opengrep', success: true, skipped: false }],
      null,
    ])).score).toBe(600);
  });

  it('scores a fully-covered portfolio at 1000', () => {
    expect(calculateQualityScore(CLEAN, undefined, combineScanCoverage([
      [{ scanner: 'opengrep', success: true, skipped: false }],
      [{ scanner: 'trivy', success: true, skipped: false }],
    ])).score).toBe(1000);
  });
});

describe('clampToStoredAssessment (REQ-SB-030)', () => {
  // A response-time recompute is allowed to disagree with what was stored — but
  // only DOWNWARDS. Every case below is the same question asked from a different
  // side: can this function ever hand back something higher or cleaner than the
  // stored pair it was given?
  const PERFECT = { score: 1000, qualityLevel: 'excellent' as const };

  it('never raises a score above the stored one', () => {
    expect(clampToStoredAssessment(PERFECT, { score: 0, qualityLevel: 'unknown' }).score).toBe(0);
    expect(clampToStoredAssessment(PERFECT, { score: 600, qualityLevel: 'moderate' }).score).toBe(600);
  });

  it('never launders a stored not-assessed verdict into a graded one', () => {
    // `unknown` is the not-assessed state; REQ-SB-026 forbids it presenting as
    // clean, excellent, or indeed as any band at all.
    expect(clampToStoredAssessment(PERFECT, { score: 0, qualityLevel: 'unknown' }).qualityLevel)
      .toBe('unknown');
  });

  it('re-derives the verdict from the CLAMPED score when none was stored', () => {
    // Otherwise a row stored at 600 would print `excellent` beside the 600 —
    // the number clamped and the verdict laundered.
    expect(clampToStoredAssessment(PERFECT, { score: 600, qualityLevel: null }))
      .toEqual({ score: 600, qualityLevel: 'moderate' });
  });

  it('keeps a LOWER recompute: this is a bound, not a pin', () => {
    expect(clampToStoredAssessment({ score: 800, qualityLevel: 'good' }, { score: 1000, qualityLevel: 'excellent' }))
      .toEqual({ score: 800, qualityLevel: 'good' });
  });

  it('fails CLOSED on a stored verdict it cannot rank', () => {
    // A legacy pre-015 `risk_level` value, or one a newer build wrote. It cannot
    // be compared, so it is read as not-assessed rather than let through.
    expect(clampToStoredAssessment(PERFECT, { score: 1000, qualityLevel: 'low_risk' }).qualityLevel)
      .toBe('unknown');
  });

  it('serves the recompute unchanged when NOTHING was stored', () => {
    // Absence of a stored assessment is not evidence of a bad one — clamping it
    // to zero would report every unscored legacy row as a failure.
    expect(clampToStoredAssessment(PERFECT, { score: null, qualityLevel: null })).toEqual(PERFECT);
    expect(clampToStoredAssessment(PERFECT, { score: 'n/a', qualityLevel: 7 })).toEqual(PERFECT);
  });

  it('does not read a non-finite stored score as a clamp', () => {
    // `NaN` would make Math.min return NaN and every score vanish.
    expect(clampToStoredAssessment(PERFECT, { score: NaN, qualityLevel: null })).toEqual(PERFECT);
  });
});

describe('toPersistedCoverageAssessment (REQ-SB-063 read path)', () => {
  const FULL_COVERAGE = {
    evaluated: true,
    totalScanners: 3,
    executedCount: 3,
    notApplicableCount: 0,
    gapCount: 0,
    gaps: [],
    ceiling: null,
    ceilingApplied: false,
    scoreBeforeCeiling: 1000,
    explanation: 'Full coverage: 3 analyzer(s) ran, 0 not applicable, 0 coverage gaps.',
    // REQ-SB-061: assessments written from 2026-08-15 carry this flag, so a
    // round-trip of a CURRENT row must be byte-verbatim including it.
    zeroCoverage: false,
  };

  const GAPPED_COVERAGE = {
    evaluated: true,
    totalScanners: 2,
    executedCount: 1,
    notApplicableCount: 0,
    gapCount: 1,
    gaps: [{ scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' }],
    ceiling: 600,
    ceilingApplied: true,
    scoreBeforeCeiling: 1000,
    explanation: '1 coverage gap(s); worst is tier "deep" — opengrep (tool_not_installed). Score capped at 600.',
    zeroCoverage: false,
  };

  it('round-trips a well-formed persisted assessment verbatim', () => {
    expect(toPersistedCoverageAssessment(FULL_COVERAGE)).toEqual(FULL_COVERAGE);
    expect(toPersistedCoverageAssessment(GAPPED_COVERAGE)).toEqual(GAPPED_COVERAGE);
  });

  it('REQ-SB-061: a row written BEFORE the flag existed reads false — and keeps its ceiling', () => {
    // The read path narrows this field leniently ON PURPOSE: a missing flag is not
    // evidence of zero coverage, so it must not be inferred from `ceiling === 0`
    // (any future ceiling of 0 would then masquerade as this specific verdict).
    // The honest consequence, asserted rather than assumed: a historical
    // zero-coverage scan reads `zeroCoverage: false` — but the ceiling and the
    // explanation persisted ALONGSIDE it still carry the cap, so the row does not
    // silently become clean.
    const legacy = { ...GAPPED_COVERAGE } as Record<string, unknown>;
    delete legacy.zeroCoverage;
    const read = toPersistedCoverageAssessment(legacy)!;
    expect(read.zeroCoverage, 'absence was inferred as zero coverage').toBe(false);
    expect(read.ceiling, 'the persisted cap was lost on a legacy row').toBe(600);
    expect(read.ceilingApplied).toBe(true);
    expect(read.explanation).toContain('capped at 600');
  });

  it('NFR-SB-C005: a NULL column (row predates migration 026) returns null, not full coverage', () => {
    expect(toPersistedCoverageAssessment(null)).toBeNull();
    expect(toPersistedCoverageAssessment(undefined)).toBeNull();
  });

  it('fails closed on non-object / structurally wrong JSONB rather than guessing', () => {
    for (const raw of ['nope', 7, true, [], {}]) {
      expect(toPersistedCoverageAssessment(raw)).toBeNull();
    }
  });

  it('fails closed when any required scalar has the wrong type', () => {
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, evaluated: 'yes' })).toBeNull();
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, totalScanners: '3' })).toBeNull();
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, gaps: 'not-an-array' })).toBeNull();
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, ceiling: 'nope' })).toBeNull();
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, explanation: 42 })).toBeNull();
  });

  it('accepts ceiling: null explicitly (the well-formed "no ceiling" reading)', () => {
    expect(toPersistedCoverageAssessment({ ...FULL_COVERAGE, ceiling: null })?.ceiling).toBeNull();
  });

  it('drops an individual malformed gap but keeps the assessment and its gapCount scalar', () => {
    const withBadGap = {
      ...GAPPED_COVERAGE,
      gaps: [
        { scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' },
        { scanner: 'trivy', reason: 'errored', tier: 'not-a-real-tier', kind: 'gap' }, // bad tier
      ],
    };
    const result = toPersistedCoverageAssessment(withBadGap);
    expect(result).not.toBeNull();
    // The scalar count is preserved even though one gap entry could not be parsed —
    // the ceiling that scalar justified must not silently loosen.
    expect(result!.gapCount).toBe(1);
    expect(result!.gaps).toEqual([
      { scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' },
    ]);
  });
});

// ---------------------------------------------------------------------------
// REQ-SB-031 AC-003, residual B5 — the rows a PRE-FIX scan never wrote
// ---------------------------------------------------------------------------
//
// REQ-SB-031 fixed the WRITE side. A row persisted BEFORE it has no
// `not_in_profile` entries at all, so on read it shows zero coverage gaps and
// recomputes to 1000 / excellent — the live `fa535798` shape, still expressible
// as "excellent" on every read path, which is exactly what AC-003 forbids.
//
// These arms pin the read-path synthesis that closes it. The reference the whole
// suite measures against is the LIVE PIPELINE's own builder: whatever
// `profileExclusionResults` would have persisted at scan time is what a pre-fix
// row must read back as. Nothing here re-derives a fleet or a profile membership
// list of its own — that would be the second copy operator ruling Q4's builder
// note exists to forbid.

/** The 12 analyzers `standard` actually dispatches, all clean — the pre-fix shape. */
const PRE_FIX_STANDARD_ROW = PROFILE_SCANNERS.standard!.map((scanner) => ({
  scanner,
  success: true,
  skipped: false,
  findings: 0,
  duration: 5,
}));

/** Every fleet analyzer, all clean: a `full` scan with genuinely nothing missing. */
const CLEAN_FULL_ROW = PROFILE_SCANNERS.full!.map((scanner) => ({
  scanner,
  success: true,
  skipped: false,
  findings: 0,
  duration: 5,
}));

/** What the LIVE pipeline writes today for the same scan (pipeline.ts:1441). */
const POST_FIX_STANDARD_ROW = [
  ...PRE_FIX_STANDARD_ROW,
  ...profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!).map((r) => ({
    scanner: r.scanner,
    success: r.success,
    skipped: r.skipped,
    skipReason: r.skipReason,
    skipHint: r.skipHint,
    findings: 0,
    duration: 0,
  })),
];

describe('REQ-SB-031 AC-003 / B5 — a persisted pre-fix row reads back at its real ceiling', () => {
  it('ARM 1: the fa535798 shape (profile `standard`, no synthetic rows) recomputes to 899 / good, not 1000 / excellent', () => {
    // The defect, first: entries alone — which is what every read path had —
    // report a spotless scan.
    const blind = calculateQualityScore(CLEAN, undefined, toCoverageEntries(PRE_FIX_STANDARD_ROW));
    expect(blind.score, 'the pre-fix reading is the defect being closed').toBe(1000);
    expect(blind.qualityLevel).toBe('excellent');
    expect(blind.coverage.gapCount).toBe(0);

    // The same row, read WITH the profile the scan stored.
    const read = calculateQualityScore(
      CLEAN,
      undefined,
      toCoverageEntries(PRE_FIX_STANDARD_ROW, 'standard')
    );
    expect(read.score, 'a standard-profile scan is not expressible as 1000').toBe(899);
    expect(read.qualityLevel).toBe('good');
    expect(read.coverage.ceiling).toBe(899);
    expect(read.coverage.ceilingApplied).toBe(true);

    // Every synthesized gap is the ruled reason at the ruled tier. If either
    // drifted, the ratified 899 would silently become 600 (opengrep's own tier)
    // and the gaps would start counting against `coverageGapPenalty`.
    expect(read.coverage.gapCount).toBeGreaterThan(0);
    for (const gap of read.coverage.gaps) {
      expect(gap.reason).toBe('not_in_profile');
      expect(gap.tier).toBe('supporting');
      expect(gap.kind).toBe('gap');
    }

    // 899 is the CEILING, not a penalty: operator Q17 ratified the drop from 1000
    // to the supporting ceiling as the whole price of disclosed exclusion, and
    // `coverageGapPenalty` excludes `not_in_profile` from the count. ~57 gaps must
    // therefore cost exactly the same as one.
    expect(read.coverage.scoreBeforeCeiling).toBe(1000);
  });

  it('ARM 1b: the synthesis is the LIVE builder, and the profile is NAMED in it', () => {
    const entries = toCoverageEntries(PRE_FIX_STANDARD_ROW, 'standard');
    const synthesized = entries
      .filter((e) => e.skipReason === 'not_in_profile')
      .map((e) => e.scanner);

    // Identical, in content and order, to what the pipeline persists for a live
    // scan of the same profile. This is the AC-003 requirement stated exactly:
    // the pre-fix row reads as the post-fix row.
    expect(synthesized).toEqual(
      profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!).map((r) => r.scanner)
    );
    expect(synthesized).toContain('llm-vuln-scan');
    expect(synthesized).toContain('llm-threatmodel');

    // AC-003's "with the profile named as the reason". The name lives in the
    // reused builder's `skipHint` — `ScannerCoverageEntry` has no field to carry
    // it, so the score path receives the ruling it implies (the pinned
    // `supporting` tier) and the prose stays with the builder both sides share.
    for (const row of profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!)) {
      expect(row.skipHint).toContain("not in the 'standard' profile");
    }
  });

  it('ARM 2: a POST-fix row already carrying the rows is unchanged — no doubling', () => {
    const post = toCoverageEntries(POST_FIX_STANDARD_ROW, 'standard');

    // Same count as reading it with no profile at all: the synthesis did not fire.
    expect(post.length).toBe(toCoverageEntries(POST_FIX_STANDARD_ROW).length);
    expect(post.length).toBe(PROFILE_SCANNERS.full!.length);

    // No scanner named twice. A doubled row would double `gapCount` and, for any
    // gap reason that IS counted, silently re-price the scan.
    const names = post.map((e) => e.scanner);
    expect(new Set(names).size).toBe(names.length);

    // And it scores identically to the pre-fix row read with the profile — the
    // two shapes are the same scan, so they must be the same number.
    const score = calculateQualityScore(CLEAN, undefined, post);
    expect(score.score).toBe(899);
    expect(score.qualityLevel).toBe('good');
    expect(score.coverage.gapCount).toBe(
      calculateQualityScore(CLEAN, undefined, toCoverageEntries(PRE_FIX_STANDARD_ROW, 'standard'))
        .coverage.gapCount
    );
  });

  it('ARM 2b: a post-fix row written against a SMALLER fleet is not topped up from today\'s', () => {
    // The reachable half of the idempotency gate. Simple doubling is impossible
    // without it (the excluded rows themselves enter `assessed`), but a row
    // written when the fleet was shorter would otherwise acquire analyzers that
    // did not exist when it ran — re-scoring history against a fleet it was never
    // measured against. A row that already declares its exclusions is
    // authoritative about them.
    const NEWER = ['llm-vuln-scan', 'llm-threatmodel'];
    const olderFleetRow = POST_FIX_STANDARD_ROW.filter((r) => !NEWER.includes(r.scanner));
    expect(olderFleetRow.length, 'fixture assumes these are in the fleet today')
      .toBe(POST_FIX_STANDARD_ROW.length - NEWER.length);

    const read = toCoverageEntries(olderFleetRow, 'standard');
    expect(read.map((e) => e.scanner)).toEqual(olderFleetRow.map((r) => r.scanner));
    for (const scanner of NEWER) {
      expect(read.map((e) => e.scanner)).not.toContain(scanner);
    }
  });

  it('ARM 3: a clean `full`-profile row still reaches 1000 / excellent', () => {
    const read = calculateQualityScore(CLEAN, undefined, toCoverageEntries(CLEAN_FULL_ROW, 'full'));
    expect(read.score, 'the synthesis must not invent a gap where none exists').toBe(1000);
    expect(read.qualityLevel).toBe('excellent');
    expect(read.coverage.gapCount).toBe(0);
    expect(read.coverage.ceilingApplied).toBe(false);
  });

  it('gate 1: an EMPTY entry set is left alone — synthesis may never RAISE a ceiling', () => {
    // `[]` is already the maximal reading ("no analyzer ran at all", ceiling 600).
    // Appending supporting-tier rows to it would lift that to 899.
    expect(toCoverageEntries([], 'standard')).toEqual([]);
    expect(calculateQualityScore(CLEAN, undefined, toCoverageEntries([], 'standard')).score).toBe(600);
  });

  it('gate 3: no recognised profile, no synthesis — a client-posted result set is not profile-scoped', () => {
    // `n8n-hooks.routes.ts` narrows a result array POSTED by a client. No profile
    // of ours ever scoped it, so attributing ~57 profile exclusions to it would be
    // a fabricated claim about someone else's scanner run.
    const posted = [{ scanner: 'trivy', success: true, skipped: false, findings: 0, duration: 1 }];
    expect(toCoverageEntries(posted)).toHaveLength(1);
    expect(toCoverageEntries(posted, null)).toHaveLength(1);
    expect(toCoverageEntries(posted, 'no-such-profile')).toHaveLength(1);
    expect(toCoverageEntries(posted, 42)).toHaveLength(1);
    expect(calculateQualityScore(CLEAN, undefined, toCoverageEntries(posted)).score).toBe(1000);
  });

  it('the synthesized rows are never a MEASUREMENT — REQ-SB-061 stays silent on them', () => {
    // `evidence: null` on every synthetic row. If one carried `filesAnalyzed: 0`
    // with a provenance marker, ~57 of them would trip the 0-of-N hard FAIL and
    // re-price every historical standard scan at 600 / unknown.
    const synthesized = toCoverageEntries(PRE_FIX_STANDARD_ROW, 'standard').filter(
      (e) => e.skipReason === 'not_in_profile'
    );
    expect(synthesized.length).toBeGreaterThan(0);
    for (const entry of synthesized) {
      expect(entry.evidence).toBeNull();
      expect(entry.success).toBe(true);
      expect(entry.skipped).toBe(true);
      expect(entry.error).toBeNull();
    }
    expect(
      calculateQualityScore(CLEAN, undefined, toCoverageEntries(PRE_FIX_STANDARD_ROW, 'standard'))
        .coverage.zeroCoverage
    ).toBe(false);
  });
});
