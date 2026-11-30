import { describe, it, expect } from 'vitest';
import { PROFILE_SCANNERS, SCANNER_MAP, profileExclusionResults } from './pipeline.js';
import {
  calculateQualityScore,
  classifyScannerEntry,
  GAP_REASONS,
  NOT_APPLICABLE_REASONS,
  NOT_IN_PROFILE_REASON,
} from '../assurance/quality-score.js';
import { toCoverageEntries } from '../assurance/scan-coverage.js';
import type { ScannerCoverageEntry } from '../../types/index.js';

/**
 * REQ-SB-031 — an analyzer excluded by PROFILE MEMBERSHIP must be reported.
 *
 * BRD row, verbatim: "An analyzer excluded by **profile membership** MUST be
 * reported as `not_assessed` with the profile named as the reason, MUST prevent
 * score 1000, and MUST NOT be presented as inapplicable."
 *
 * ── The defect these tests pin ──────────────────────────────────────────────
 * `PROFILE_SCANNERS.standard` lists 12 of the 69 fleet analyzers. The other 57
 * produced no row anywhere in the scan record, so `assessCoverage` counted 12
 * entries, found 0 gaps, and printed "Full coverage: 12 analyzer(s) ran, 0
 * coverage gaps" while a clean standard scan scored 1000 / "excellent". Measured
 * on this branch before the fix, for every profile except `full`.
 *
 * That is the live `fa535798` shape (976, `standard`, zero `llm-*` rows,
 * "excellent") that AC-003 requires be no longer expressible, and it is
 * `silent_under_scan_reported_as_clean` at the top of the score: absence of a row
 * was byte-indistinguishable from a row that ran clean.
 *
 * ── What is NOT claimed here ────────────────────────────────────────────────
 * The per-analyzer skip→score rule is REQ-SB-023 and is asserted in
 * `coverage-skip-monotonicity.test.ts`, which closed it on 2026-08-15: the
 * all-or-nothing guard's three branches are now verdict-only
 * (`terminalVerdictForUnassessedScan`) and the count is priced by
 * `coverageGapPenalty`. These tests assert only that the new rows cannot perturb
 * either: they are `skipped`, never `successful`, so they cannot move a scan into
 * a terminal branch, and `not_in_profile` is excluded from the count penalty by
 * operator rulings Q4 and Q17 — which is what keeps the four numbers below intact.
 */

const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/** A scanner that ran and measured files — the shape of a healthy entry. */
const ran = (scanner: string): ScannerCoverageEntry => ({
  scanner,
  success: true,
  skipped: false,
  evidence: { filesAnalyzed: 633, coverageSource: 'scanner' },
});

/** The coverage record a scan on `profile` now produces with nothing wrong. */
function cleanRecordFor(profile: string): ScannerCoverageEntry[] {
  const members = PROFILE_SCANNERS[profile]!;
  return [
    ...members.map(ran),
    ...profileExclusionResults(profile, 'profile', members).map((r) => ({
      scanner: r.scanner,
      success: r.success,
      skipped: r.skipped,
      skipReason: r.skipReason ?? null,
    })),
  ];
}

describe('REQ-SB-031 — profileExclusionResults emits one row per un-dispatched analyzer', () => {
  it('reports every fleet analyzer the profile does not list', () => {
    const members = PROFILE_SCANNERS.standard!;
    const rows = profileExclusionResults('standard', 'profile', members);

    expect(rows.length).toBe(PROFILE_SCANNERS.full!.length - members.length);
    expect(rows.length).toBeGreaterThan(0); // non-vacuity: `standard` really is partial

    const reported = new Set(rows.map((r) => r.scanner));
    // The two analyzers AC-003 names by hand. Their absence from a standard scan
    // is the whole incident.
    expect(reported.has('llm-vuln-scan')).toBe(true);
    expect(reported.has('llm-threatmodel')).toBe(true);
    // And nothing that actually ran.
    for (const member of members) expect(reported.has(member)).toBe(false);
  });

  it('names the profile in the served hint, per the BRD row', () => {
    const rows = profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!);
    const llm = rows.find((r) => r.scanner === 'llm-vuln-scan')!;

    expect(llm.skipReason).toBe('not_in_profile');
    // The requirement is that the PROFILE is named, not merely that a reason
    // exists. `skipReason` is closed machine vocabulary; `skipHint` is the
    // per-instance half and is what the dashboard renders.
    expect(llm.skipHint).toContain("'standard'");
    expect(llm.skipHint).toContain('llm-vuln-scan');
  });

  it('never reports the SCANNER_MAP aliases, whose targets did run', () => {
    // `semgrep` and `eslint` resolve to the same runners as `opengrep` and
    // `eslint-security`. Reporting an alias as un-assessed would be a fabricated
    // gap — the mirror image of the defect being fixed.
    const aliases = Object.keys(SCANNER_MAP).filter((s) => !PROFILE_SCANNERS.full!.includes(s));
    expect(aliases.sort()).toEqual(['eslint', 'semgrep']);

    const rows = profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!);
    for (const alias of aliases) {
      expect(rows.some((r) => r.scanner === alias)).toBe(false);
    }
  });

  it('emits NOTHING when every fleet analyzer already has a row', () => {
    // Absence is the healthy signal, exactly as for `fileCoverageGapResult`.
    expect(profileExclusionResults('full', 'profile', PROFILE_SCANNERS.full!)).toEqual([]);
  });

  it('treats a context-augmented scanner as assessed, not excluded', () => {
    // `augmentScannersWithContext` adds scanners AFTER profile selection, and the
    // caller passes the rows that actually exist rather than the profile list, so
    // an augmented scanner must never be double-reported.
    const members = PROFILE_SCANNERS.standard!;
    const withZap = profileExclusionResults('standard', 'profile', [...members, 'zap']);
    expect(withZap.some((r) => r.scanner === 'zap')).toBe(false);
    expect(withZap.length).toBe(
      profileExclusionResults('standard', 'profile', members).length - 1
    );
  });

  it('names the operator\'s real action for the explicit and auto selection modes', () => {
    // A scan that passed an explicit scanner list was not narrowed by a profile;
    // telling the operator it was would be a false record of their own action.
    const explicit = profileExclusionResults('standard', 'explicit', ['gitleaks']);
    expect(explicit[0]!.skipHint).toContain('scanner list this scan requested');
    expect(explicit[0]!.skipHint).not.toContain("'standard' profile");

    const auto = profileExclusionResults('auto', 'auto', ['gitleaks']);
    expect(auto[0]!.skipHint).toContain('language detection');
  });

  it('marks the rows skipped and NOT successful, so REQ-SB-023\'s guard cannot move', () => {
    // `scan.queue.ts` counts `success && !skipped` as successful and `skipped` as
    // skipped. These rows must land in the second bucket only: `success: false`
    // would send an operator to debug a tool that is fine, and a successful row
    // would let 57 analyzers that never ran satisfy an "at least one ran" test.
    for (const row of profileExclusionResults('quick', 'profile', PROFILE_SCANNERS.quick!)) {
      expect(row.success).toBe(true);
      expect(row.skipped).toBe(true);
      expect(row.findings).toEqual([]);
      expect(row.duration).toBe(0);
    }
  });
});

describe('REQ-SB-031 — the classification is a GAP, never not-applicable', () => {
  it('is in GAP_REASONS and absent from NOT_APPLICABLE_REASONS', () => {
    // "MUST NOT be presented as inapplicable" — and NOT_APPLICABLE carries no
    // penalty at all, so it could not satisfy "MUST prevent score 1000" either.
    // The row's two clauses are only simultaneously satisfiable by a gap.
    expect(GAP_REASONS.has(NOT_IN_PROFILE_REASON)).toBe(true);
    expect(NOT_APPLICABLE_REASONS.has(NOT_IN_PROFILE_REASON)).toBe(false);
  });

  it('classifies as `gap` and not as `ambiguous` or `not_applicable`', () => {
    const { classification, reason } = classifyScannerEntry({
      scanner: 'llm-vuln-scan',
      success: true,
      skipped: true,
      skipReason: NOT_IN_PROFILE_REASON,
    });
    expect(classification).toBe('gap');
    expect(reason).toBe(NOT_IN_PROFILE_REASON);
  });
});

describe('REQ-SB-031 / AC-003 — the fa535798 shape is no longer expressible', () => {
  it('a clean `standard` scan can no longer reach 1000 or "excellent"', () => {
    // The live row: fa535798-57c1-46dc-ae22-ad179de06cc1 — profile `standard`,
    // score 976, quality_level `excellent`, zero `llm-*` rows in
    // scanners_executed. Replayed as its coverage record.
    const result = calculateQualityScore(CLEAN, undefined, cleanRecordFor('standard'));

    expect(result.score).toBeLessThan(1000);
    expect(result.qualityLevel).not.toBe('excellent');
    expect(result.coverage.ceilingApplied).toBe(true);
    expect(result.coverage.gapCount).toBeGreaterThan(0);
    // And it says so, naming the analyzers rather than only the count.
    expect(result.coverage.explanation).toContain('llm-vuln-scan');
    expect(result.coverage.explanation).toContain(NOT_IN_PROFILE_REASON);
  });

  it('survives the persistence round-trip that every read path uses', () => {
    // `GET /scans/:id` recomputes from the persisted JSONB. A ceiling that only
    // exists in the pipeline's in-memory array would be resurrected away by the
    // very read path REQ-SB-030 exists to bind.
    const persisted = JSON.parse(JSON.stringify(
      cleanRecordFor('standard').map((e) => ({
        scanner: e.scanner,
        success: e.success,
        skipped: e.skipped ?? false,
        skipReason: e.skipReason ?? null,
        skipHint: null,
        findings: 0,
        duration: 0,
        error: null,
        evidence: e.evidence ?? null,
      }))
    ));

    const result = calculateQualityScore(CLEAN, undefined, toCoverageEntries(persisted));
    expect(result.score).toBe(899);
    expect(result.qualityLevel).not.toBe('excellent');
  });
});

describe('REQ-SB-031 — the measured score impact, and the blast radius it must not have', () => {
  // These numbers are the ratified behaviour change. If one of them moves, the
  // product's headline score for its two most-used profiles has moved with it,
  // and that is a decision, not a refactor.
  it.each([
    ['quick', 899, 'good'],
    ['standard', 899, 'good'],
    ['comprehensive', 899, 'good'],
    ['deep', 899, 'good'],
  ] as const)('a clean `%s` scan scores %i / "%s"', (profile, score, level) => {
    const result = calculateQualityScore(CLEAN, undefined, cleanRecordFor(profile));
    expect(result.score).toBe(score);
    expect(result.qualityLevel).toBe(level);
  });

  it('a clean `full` scan still scores 1000 / "excellent"', () => {
    // 1000 is now reachable exactly when the WHOLE FLEET was assessed, which is
    // REQ-SB-024's clause stated positively. If this ever fails, 1000 has become
    // unreachable outright and the score has stopped discriminating.
    const result = calculateQualityScore(CLEAN, undefined, cleanRecordFor('full'));
    expect(result.score).toBe(1000);
    expect(result.qualityLevel).toBe('excellent');
  });

  it('does NOT cap a light profile at the deep-analyzer ceiling of 600', () => {
    // THE LOAD-BEARING ASSERTION for the tier pin in `gapTier`. Unpinned, a
    // profile exclusion would price at the excluded scanner's own tier, and
    // `standard` omits two DEEP_SCANNERS — so every quick and standard scan in
    // the product would cap at 600 / "moderate" regardless of findings. A ceiling
    // that fires identically on every scan of the two most-used profiles reports
    // nothing about any of them.
    const result = calculateQualityScore(CLEAN, undefined, cleanRecordFor('standard'));
    expect(result.coverage.ceiling).toBe(899);
    expect(result.coverage.gaps.every((g) => g.tier === 'supporting')).toBe(true);
  });

  it('still prices a REAL deep failure at 600 alongside profile exclusions', () => {
    // The asymmetry the pin must preserve: only never-having-been-dispatched is
    // pinned. An analyzer that IS in the profile and then breaks is unchanged, and
    // its deep ceiling must still win over the supporting exclusions.
    const record: ScannerCoverageEntry[] = [
      ...cleanRecordFor('deep').filter((e) => e.scanner !== 'llm-vuln-scan'),
      { scanner: 'llm-vuln-scan', success: false, skipped: false, error: 'agent loop threw' },
    ];
    const result = calculateQualityScore(CLEAN, undefined, record);
    expect(result.score).toBe(600);
    expect(result.coverage.gaps.find((g) => g.scanner === 'llm-vuln-scan')!.tier).toBe('deep');
  });
});
