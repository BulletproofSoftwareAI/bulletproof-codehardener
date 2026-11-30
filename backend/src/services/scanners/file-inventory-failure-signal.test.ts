import { describe, it, expect } from 'vitest';

/**
 * C6 / R2-K4 (CISO re-review 2026-08-15, finding C6 / condition 5) — A FAILED FILE
 * WALK IS NOT AN EMPTY TARGET.
 *
 * `collectFileInventory` returns `totalFiles: 0` for BOTH outcomes: a target that
 * genuinely contains no files (`status: 'ok'`) and a walk that threw
 * (`status: 'failed'`). The `_file_inventory` audit row stamped that 0 with
 * `coverageSource: 'scanner'` regardless, so `classifyCoverage` read the failure as a
 * MEASUREMENT of zero — "we looked and there was nothing" asserted about a scan where
 * nothing could be looked at — and `scans.controller.ts` served `totalFiles: 0` for
 * both. "We couldn't look" reached the operator as "there was nothing to scan".
 *
 * The whole suite runs the real `classifyCoverage` and the real scorer. The last
 * describe block is the guard that this is a SIGNAL fix and not a silent re-score.
 */

import { fileInventoryAuditRow, fileCoverageGapResult, type FileInventory } from './pipeline.js';
import { classifyCoverage } from '../reports/coverage-state.js';
import { calculateQualityScore } from '../assurance/quality-score.js';
import { toCoverageEntries } from '../assurance/scan-coverage.js';
import type { ScannerCoverageEntry } from '../../types/index.js';

const FAILED: FileInventory = {
  totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {}, status: 'failed', paths: [],
};
/** A real, empty target: the walk finished and counted nothing. */
const EMPTY_OK: FileInventory = {
  totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {}, status: 'ok', paths: [],
};
const POPULATED_OK: FileInventory = {
  totalFiles: 633, sourceFiles: 400, byExtension: { ts: 633 }, byLanguage: { 'JavaScript/TypeScript': 633 },
  status: 'ok', paths: [],
};

describe('C6 — the failed inventory is distinguishable from the empty one', () => {
  it('a FAILED walk claims no measurement; an EMPTY target claims a measured zero', () => {
    const failed = fileInventoryAuditRow(FAILED);
    const empty = fileInventoryAuditRow(EMPTY_OK);

    // The structural difference. Absence is the codebase's vocabulary for "not
    // measured" (ScanEvidence.filesAnalyzed: "Absent means not measured and MUST
    // serialize as absent, never as 0"), so it must be ABSENT, not `null` and not 0.
    expect('filesAnalyzed' in failed.evidence!).toBe(false);
    expect(empty.evidence!.filesAnalyzed).toBe(0);

    // ...and it survives serialization as absence, which is what a consumer sees.
    expect(JSON.parse(JSON.stringify(failed)).evidence.filesAnalyzed).toBeUndefined();
    expect(JSON.parse(JSON.stringify(empty)).evidence.filesAnalyzed).toBe(0);

    // The two rows are not merely differently worded — they are different facts.
    expect(failed.evidence!.scanScope).not.toBe(empty.evidence!.scanScope);
    expect(failed.evidence!.scanScope).toContain('ABSENCE of measurement');
    expect(failed.evidence!.scanScope).toContain('not a target containing 0 files');
  });

  it('the classifier that every coverage surface uses reports them differently', () => {
    // This is the assertion that matters: the distinction is not decoration, it
    // changes what `classifyCoverage` — the single source of truth for coverage
    // display state — says about the row.
    const failed = classifyCoverage(fileInventoryAuditRow(FAILED) as any);
    const empty = classifyCoverage(fileInventoryAuditRow(EMPTY_OK) as any);

    expect(failed.coverageState).toBe('not_measured');
    expect(failed.filesScanned).toBeUndefined();

    expect(empty.coverageState).toBe('measured');
    expect(empty.filesScanned).toBe(0);
  });

  it('the REST surface serves absent-vs-zero, using its existing narrowing', () => {
    // `scans.controller.ts` builds `totalFiles: inventoryEntry.evidence?.filesAnalyzed ?? null`.
    // Reproduced verbatim rather than driving the controller, because the point is
    // that the fix required no change there: the surface already distinguished
    // absent from zero, and was being fed a fabricated zero.
    const served = (inv: FileInventory) => fileInventoryAuditRow(inv).evidence?.filesAnalyzed ?? null;

    expect(served(FAILED)).toBeNull();
    expect(served(EMPTY_OK)).toBe(0);
    expect(served(POPULATED_OK)).toBe(633);
  });

  it('a TRUNCATED walk keeps its genuine count — that prefix really was counted', () => {
    const truncated = fileInventoryAuditRow({ ...POPULATED_OK, status: 'truncated' });
    expect(truncated.evidence!.filesAnalyzed).toBe(633);
    expect(classifyCoverage(truncated as any).coverageState).toBe('measured');
    // Its gap is reported separately, and under its OWN reason.
    expect(fileCoverageGapResult({ ...POPULATED_OK, status: 'truncated' })!.skipReason)
      .toBe('file_inventory_truncated');
    expect(fileCoverageGapResult(FAILED)!.skipReason).toBe('file_inventory_failed');
    // ...and a healthy walk raises no gap at all.
    expect(fileCoverageGapResult(EMPTY_OK)).toBeNull();
  });

  it('end to end: the two outcomes are distinguishable in the persisted JSONB', () => {
    // What a reader of `scans.scanners_executed` can actually tell apart, for the
    // two scans that both counted zero files.
    const failedScan = [fileCoverageGapResult(FAILED), fileInventoryAuditRow(FAILED)];
    const emptyScan = [fileCoverageGapResult(EMPTY_OK), fileInventoryAuditRow(EMPTY_OK)].filter(Boolean);

    const persistedFailed = JSON.parse(JSON.stringify(failedScan));
    const persistedEmpty = JSON.parse(JSON.stringify(emptyScan));

    // The failed scan carries a named coverage gap AND an unmeasured audit row.
    expect(persistedFailed.some((r: any) => r.skipReason === 'file_inventory_failed')).toBe(true);
    expect(persistedFailed.find((r: any) => r.scanner === '_file_inventory').evidence.filesAnalyzed)
      .toBeUndefined();

    // The empty scan carries no gap and an honest measured zero.
    expect(persistedEmpty.some((r: any) => r.skipReason)).toBe(false);
    expect(persistedEmpty.find((r: any) => r.scanner === '_file_inventory').evidence.filesAnalyzed)
      .toBe(0);
  });
});

describe('C6 — this is a SIGNAL fix: no score moves', () => {
  /** One analyzer that ran and measured nothing, as the pipeline would record it. */
  const analyzerMeasuringZero: ScannerCoverageEntry = {
    scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' },
  };

  const scoreOf = (inv: FileInventory) => {
    const gap = fileCoverageGapResult(inv);
    const entries: ScannerCoverageEntry[] = [
      analyzerMeasuringZero,
      // The pipeline scores its OWN results, so the `_`-prefixed row is present here
      // (unlike on a read path, where `toCoverageEntries` strips it).
      fileInventoryAuditRow(inv) as unknown as ScannerCoverageEntry,
      ...(gap ? toCoverageEntries([gap]) : []),
    ];
    return calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 }, undefined, entries
    );
  };

  it('a failed walk still scores exactly as before: 600 / moderate, gap named', () => {
    // The removed `0` only ever fed `assessZeroCoverage`'s `filesPresent`, which is a
    // MAX over measured counts — and 0 cannot be the maximum of a set containing it.
    // The ceiling comes, as it did before, from the `file_inventory_failed` gap.
    const failed = scoreOf(FAILED);
    expect(failed.score).toBe(600);
    expect(failed.qualityLevel).toBe('moderate');
    expect(failed.coverage.ceilingApplied).toBe(true);
    expect(failed.coverage.explanation).toContain('file_inventory_failed');
    // No false vintage claim: this is a modern scan, and the provenance marker is
    // retained on the audit row precisely so it cannot be mistaken for a pre-067 one.
    expect(failed.coverage.explanation).not.toContain('VINTAGE');
  });

  it('an empty target still scores 1000 — 0-of-0 is not 0-of-N', () => {
    const empty = scoreOf(EMPTY_OK);
    expect(empty.score).toBe(1000);
    expect(empty.coverage.zeroCoverage).toBe(false);
  });

  it('DISCRIMINATION GUARD: a populated target read by nobody is still a hard FAIL', () => {
    // The REQ-SB-061 rule must remain armed where it was armed before. If this arm
    // ever goes green-by-accident the audit row has stopped supplying the
    // denominator, which would be a far worse regression than C6 itself.
    const hardFail = scoreOf(POPULATED_OK);
    expect(hardFail.coverage.zeroCoverage).toBe(true);
    expect(hardFail.qualityLevel).toBe('unknown');
    expect(hardFail.coverage.explanation).toContain('ZERO COVERAGE');
  });

  it('RECORDED RESIDUAL: a failed walk is graded `moderate`, not terminal `unknown`', () => {
    // Stated as an executable fact rather than left in prose. The REQ-SB-061 hard-FAIL
    // rule requires a denominator (`filesPresent > 0` in `assessZeroCoverage`), and a
    // walk that threw supplies none — so "we could not look at anything" resolves to a
    // graded moderate at the 600 ceiling, while "we looked at 633 files and read none
    // of them" resolves to the terminal not-assessed verdict. Closing that gap is a
    // change to the RULE (quality-score.ts), not to the audit row this test covers.
    expect(scoreOf(FAILED).qualityLevel).toBe('moderate');
    expect(scoreOf(POPULATED_OK).qualityLevel).toBe('unknown');
    // Both land on the same number, which is why the verdict is the only thing that
    // tells these two apart on a score surface.
    expect(scoreOf(FAILED).score).toBe(scoreOf(POPULATED_OK).score);
  });
});
