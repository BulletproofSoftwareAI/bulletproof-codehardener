import { describe, it, expect } from 'vitest';
import {
  calculateQualityScore,
  terminalVerdictForUnassessedScan,
  NO_ANALYZER_READING_REASON,
  NO_ANALYZER_READING_SCANNER,
} from './quality-score.js';
// The REAL pseudo-row builder and the REAL `scanners_executed` projection, on
// purpose. A hand-written `{ scanner: '_file_inventory', ... }` literal is exactly
// what let Q22 ship as a control that could never fire (CISO B1), and a hand-written
// row projection is the drift surface item (c) exists to close. `toExecutedEntry`
// became importable in this same change; this suite is its first consumer.
import { fileInventoryAuditRow, type FileInventory } from '../scanners/pipeline.js';
import { toExecutedEntry } from '../queue/scan.queue.js';
import type { ScannerResult, ScannerCoverageEntry } from '../../types/index.js';

/**
 * A SCAN THAT DISPATCHED NO ANALYZER STILL STORED 1000.
 *
 * ── The defect, measured 2026-08-17 on `wip/inc-n-clause-closure-20260811` ────
 * Found while closing the n8n Q22 parity (commit 49bb2fbc). Q22 and CISO B1 made
 * the VERDICT honest — `terminalVerdictForUnassessedScan` returns `unknown` for a
 * scan whose analyzers produced no reading, on both transports. The NUMBER was
 * never touched:
 *
 *     nothing dispatched, only the audit row  ->  score 1000, verdict "unknown"
 *     every analyzer skipped not-applicable   ->  score 1000, verdict "unknown"
 *
 * ...and the explanation string said, out loud, "Full coverage: 1 analyzer(s) ran"
 * about a scan that dispatched none. The "1" was the file walk.
 *
 * It is fail-CLOSED on the read paths (`unknown` ranks below `critical` in
 * QUALITY_LEVEL_RANK and `clampToStoredAssessment` takes the minimum), but it is
 * wrong AT THE ORIGIN, and every surface that reads the raw stored score — the
 * dashboard headline, `ch score`, the attestation predicate, a CI gate keyed on
 * score — saw 1000.
 *
 * ── Why the existing ceiling could never fire ────────────────────────────────
 * `assessCoverage` HAS capped "no analyzer ran at all" at 600 since REQ-SB-SEC-071.
 * It asked the question as `entries.length === 0`, and that is unreachable in
 * production for precisely the reason CISO B1 documented for the verdict:
 * `runScanPipeline` unconditionally appends `fileInventoryAuditRow(...)`, which is
 * `success: true` with no `skipped` key even when the walk threw. The pseudo-row
 * classified as an analyzer that COVERED something, so `gaps` came back empty and
 * the "Full coverage" branch fired. Same root cause as B1, one file over.
 *
 * ── What these arms pin ──────────────────────────────────────────────────────
 * They build their input the way B1's arms do — by CALLING the real builders — so a
 * change to either shape moves this suite or fails it.
 */
describe('the score half of Q22 — a scan that read nothing may not store 1000', () => {
  const analyzer = (over: Partial<ScannerResult>): ScannerResult => ({
    scanner: 'bandit',
    success: true,
    skipped: false,
    findings: [],
    duration: 1,
    ...over,
  } as ScannerResult);

  const inventory = (status: FileInventory['status'] = 'ok'): FileInventory => ({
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

  /**
   * EXACTLY what `scan.queue.ts` scores: the pipeline's results, through the
   * production row projection. Not a local copy of either.
   */
  const scoreProductionShape = (
    analyzers: ScannerResult[],
    status: FileInventory['status'] = 'ok',
  ) =>
    calculateQualityScore(
      CLEAN,
      ALL_BONUSES,
      productionShape(analyzers, status).map(toExecutedEntry) as ScannerCoverageEntry[],
    );

  const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  // Every bonus granted — 280 points. The defect's worst case: a scan that read
  // nothing but is maximally decorated. If the mechanism were subtractive rather
  // than a ceiling, this is the input that would climb back over it.
  const ALL_BONUSES = {
    hasSbom: true, hasSignedAttestation: true, cleanSecrets: true, cleanIac: true,
    hasSupplyChainVerification: true, multipleProfilesUsed: true, highMutationScore: true,
    cleanPackageValidation: true, cleanLicenseSnippets: true, noConfirmedExploits: true,
    allTestsPassing: true, highTestCoverage: true,
  };

  it('THE DEFECT: nothing dispatched, only the real audit row — was 1000, is 600', () => {
    const r = scoreProductionShape([]);

    expect(r.score, 'a scan that dispatched no analyzer stored a top score').not.toBe(1000);
    expect(r.score).toBe(600);
    // ...and the 600 is the ceiling doing it, not an accident of penalties.
    expect(r.coverage.ceiling).toBe(600);
    expect(r.coverage.ceilingApplied).toBe(true);
  });

  it('THE SECOND DOOR: every analyzer skipped NOT-APPLICABLE — was 1000, is 600', () => {
    // These skips raise no gap BY DESIGN (a Python linter on a Go repo is not a
    // coverage hole), so the classifier found nothing to blame and the "Full
    // coverage" branch fired on a scan where not one analyzer looked at anything.
    const r = scoreProductionShape([
      analyzer({ scanner: 'bandit', skipped: true, skipReason: 'no_python_project' }),
      analyzer({ scanner: 'pmd', skipped: true, skipReason: 'no_java_project' }),
      analyzer({ scanner: 'newman', skipped: true, skipReason: 'no_postman_collection' }),
    ]);

    expect(r.score).not.toBe(1000);
    expect(r.score).toBe(600);
    expect(r.coverage.gapCount).toBe(1);
  });

  it('the explanation stops claiming "Full coverage: 1 analyzer(s) ran" for a scan with none', () => {
    // The string itself was the tell. Asserted negatively AND positively: a right
    // number with a lying explanation is the same class of defect one layer down.
    const e = scoreProductionShape([]).coverage.explanation;

    expect(e).not.toContain('Full coverage');
    expect(e).toContain('No analyzer ran at all');
    expect(e).toContain('NONE of which produced a reading');
    // It names the pseudo-row as the thing that was being miscounted.
    expect(e).toContain('audit-evidence row(s) excluded');
  });

  it('the cause is ITEMISED as a gap, not just applied as a number', () => {
    // `gaps[]` is what `toAttestedCoverage` signs, what `coverage_gap_count`
    // persists, and what the Scanner Coverage UI renders. A bare ceiling with an
    // empty `gaps[]` would be the right number with no stated cause — a smaller
    // version of the same masquerade.
    const g = scoreProductionShape([]).coverage.gaps;

    expect(g).toHaveLength(1);
    expect(g[0].scanner).toBe(NO_ANALYZER_READING_SCANNER);
    expect(g[0].reason).toBe(NO_ANALYZER_READING_REASON);
    expect(g[0].tier).toBe('deep');
    // `_`-prefixed, so nothing downstream can mistake the synthetic row for an
    // analyzer — including this module's own audit-row predicate.
    expect(g[0].scanner.startsWith('_')).toBe(true);
  });

  it('600 is the EXISTING deep ceiling, not a new band', () => {
    // The number is derived from COVERAGE_CEILINGS via the gap's tier, so it is the
    // same 600 that REQ-SB-061 zero-coverage and REQ-SB-SEC-074's unusable
    // denominator already carry. Pinned against the value a `deep` gap produces by
    // the ORDINARY route, so a change to the table moves both together or fails.
    const ordinaryDeepGap = calculateQualityScore(CLEAN, ALL_BONUSES, [
      { scanner: 'trivy', success: true, skipped: false },
      { scanner: 'llm-vuln-scan', success: true, skipped: true, skipReason: 'no_llm_api_key' },
    ]);

    expect(ordinaryDeepGap.coverage.ceiling).toBe(600);
    expect(scoreProductionShape([]).coverage.ceiling).toBe(ordinaryDeepGap.coverage.ceiling);
  });

  it('and it is NOT zero — operator ruling Q2, the score keeps carrying trend', () => {
    // "NOT score 0. Score carries trend data; zeroing it destroys the history."
    // The named harm is concrete: 0 is falsy, and `mcp/server.ts`'s `.filter(Boolean)`
    // deletes it from the trend an AI assistant reads.
    const r = scoreProductionShape([]);
    expect(r.score).toBeGreaterThan(0);
    expect(Boolean(r.score)).toBe(true);
  });

  describe('THE INVARIANT — a scan that read nothing cannot come out un-ceilinged', () => {
    // Stated as a general rule over Q22's whole population rather than case by
    // case. This is the property the "Full coverage" early return silently violated,
    // and the one arm that fails if a future edit reopens any route to it.
    const POPULATION: ReadonlyArray<readonly [string, ScannerResult[]]> = [
      ['none dispatched', []],
      ['all failed', [
        analyzer({ success: false, error: 'timeout' }),
        analyzer({ scanner: 'trivy', success: false, error: 'crash' }),
      ]],
      ['all skipped, gap reasons', [
        analyzer({ skipped: true, skipReason: 'binary_not_found' }),
        analyzer({ scanner: 'trivy', skipped: true, skipReason: 'tool_not_installed' }),
      ]],
      ['all skipped, NOT-APPLICABLE reasons', [
        analyzer({ skipped: true, skipReason: 'no_python_project' }),
        analyzer({ scanner: 'pmd', skipped: true, skipReason: 'no_java_project' }),
      ]],
      ['all skipped with NO reason at all', [
        analyzer({ skipped: true }),
      ]],
      ['mixed failure and not-applicable', [
        analyzer({ success: false, error: 'crash' }),
        analyzer({ scanner: 'pmd', skipped: true, skipReason: 'no_java_project' }),
      ]],
    ];

    it.each(POPULATION)('%s: verdict is terminal AND the score is ceilinged', (_label, analyzers) => {
      const results = productionShape(analyzers);

      // The verdict half (Q22 / CISO B1) — unchanged, restated here so the two
      // halves are asserted against the SAME input in the SAME arm. That they
      // disagreed about the same scan is the entire defect.
      expect(terminalVerdictForUnassessedScan(results)).toBe('unknown');

      // The score half.
      const r = scoreProductionShape(analyzers);
      expect(r.coverage.ceiling, 'a scan that read nothing came out un-ceilinged').not.toBeNull();
      expect(r.score).toBeLessThan(1000);
      expect(r.score).toBeGreaterThan(0);
    });

    it.each(POPULATION)('%s: the FAILED-WALK variant is no weaker', (_label, analyzers) => {
      // Every analyzer produced nothing AND the file walk threw, so not one fact
      // about the target was measured. The pseudo-row is still `success: true` here
      // — that is what made this the worst shape of all for the verdict.
      const r = scoreProductionShape(analyzers, 'failed');
      expect(r.coverage.ceiling).not.toBeNull();
      expect(r.score).toBeLessThan(1000);
    });
  });

  describe('PRESERVED NEGATIVES — nothing that WAS assessed moves', () => {
    it('one successful analyzer is enough: the scan is graded, and can still reach 1000', () => {
      // The load-bearing half. If this rule made `unknown`/600 any easier to reach
      // for a scan that was genuinely assessed, it would be the coverage signal's
      // own "trains people to ignore it" failure mode.
      const r = scoreProductionShape([analyzer({})]);

      expect(terminalVerdictForUnassessedScan(productionShape([analyzer({})]))).toBeNull();
      expect(r.score).toBe(1000);
      expect(r.qualityLevel).toBe('excellent');
      expect(r.coverage.gapCount).toBe(0);
      expect(r.coverage.explanation).toContain('Full coverage');
    });

    it('one successful analyzer among failures still grades, at its own tier', () => {
      const r = scoreProductionShape([
        analyzer({}),
        analyzer({ scanner: 'trivy', success: false, error: 'crash' }),
      ]);
      expect(r.coverage.gaps.map((g) => g.scanner)).not.toContain(NO_ANALYZER_READING_SCANNER);
      expect(r.coverage.ceiling).toBe(800); // trivy is core — the ordinary table
    });

    it('SUBORDINATION: a named gap keeps its RATIFIED tier and is not overridden to deep', () => {
      // Operator ruling Q17 priced disclosed profile exclusion at the 101-point drop
      // to `supporting` (899) and ratified it as the product's headline score for
      // quick/standard/comprehensive/deep. This rule must not re-price it by the back
      // door — which is exactly what an unconditional `deep` pin would have done to
      // every scan whose in-profile analyzers also skipped.
      const r = calculateQualityScore(CLEAN, ALL_BONUSES, [
        { scanner: 'some-brand-new-scanner', success: true, skipped: true, skipReason: 'tool_not_installed' },
      ]);

      expect(r.coverage.gaps.map((g) => g.scanner)).not.toContain(NO_ANALYZER_READING_SCANNER);
      expect(r.coverage.gaps[0].tier).toBe('supporting');
      expect(r.score).toBe(899);
      // ...and it is still not a top score, which is all the requirement asks.
      expect(r.score).not.toBe(1000);
    });
  });
});
