import { describe, it, expect } from 'vitest';
import { fileCoverageGapResult } from './pipeline.js';
import type { FileInventory } from './pipeline.js';
import { calculateQualityScore } from '../assurance/quality-score.js';
import { toCoverageEntries } from '../assurance/scan-coverage.js';

/**
 * REQ-SB-SEC-074 (partial) — the FILE half of mission law item 4.
 *
 * The law: *score 1000 must be unreachable while any analyzer was skipped OR ANY
 * FILE WENT UNCOVERED.* `REQ-SB-SEC-071` bound the first clause only —
 * `assessCoverage` keys entirely on `ScannerCoverageEntry[]`, i.e. scanner
 * execution. A scan that ran every analyzer but covered part of the tree could
 * still reach 1000.
 *
 * Two of the three paths §12.15 names need no coverage denominator and are closed
 * here:
 *   - the `find … | head -50000` truncation, which was previously unflagged
 *     ENTIRELY — nothing in the pipeline or the scorer read that limit;
 *   - the `catch` that logs "continuing without it" and proceeds with a zero
 *     inventory.
 *
 * The third (per-file uncovered / inline chunk shortfall) remains blocked on
 * retaining the path list and is deliberately NOT claimed here.
 *
 * Mechanism: the gap is expressed as an ordinary entry in the SAME
 * `scanners_executed` vocabulary every other coverage gap uses, so all twelve
 * read paths fixed by `REQ-SB-SEC-072` inherit it with no call-site change.
 */

const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

function inventory(overrides: Partial<FileInventory> = {}): FileInventory {
  return {
    totalFiles: 1200,
    sourceFiles: 800,
    byExtension: { ts: 800 },
    byLanguage: { 'JavaScript/TypeScript': 800 },
    status: 'ok',
    // `paths` is REQUIRED on FileInventory (INC-C). These cases assert on the
    // count fields only, so an empty list is inert here — but it must be
    // present for the double to match the interface it doubles.
    paths: [],
    ...overrides,
  };
}

describe('REQ-SB-SEC-074 — fileCoverageGapResult', () => {
  it('emits NOTHING when the inventory is healthy', () => {
    // Absence is the healthy signal. Emitting a success row instead would make
    // `entries.length` non-zero for a scan where NO analyzer ran, defeating
    // scan-coverage's "empty array = maximal gap" fail-closed rule.
    expect(fileCoverageGapResult(inventory({ status: 'ok' }))).toBeNull();
  });

  it('emits a truncation gap when the file walk hit its limit', () => {
    const result = fileCoverageGapResult(inventory({ status: 'truncated' }));
    expect(result).not.toBeNull();
    expect(result!.scanner).toBe('file-inventory');
    expect(result!.skipped).toBe(true);
    expect(result!.skipReason).toBe('file_inventory_truncated');
    expect(result!.skipHint).toBeTruthy();
    expect(result!.findings).toEqual([]);
  });

  it('emits a failure gap when inventory collection threw', () => {
    const result = fileCoverageGapResult(inventory({ status: 'failed', totalFiles: 0, sourceFiles: 0 }));
    expect(result).not.toBeNull();
    expect(result!.scanner).toBe('file-inventory');
    expect(result!.skipReason).toBe('file_inventory_failed');
    expect(result!.skipHint).toBeTruthy();
  });
});

describe('REQ-SB-SEC-074 — the gap makes 1000 unreachable', () => {
  // A spotless scan with zero findings scores exactly 1000 before any ceiling.
  it('a clean scan with NO file-coverage gap still reaches 1000', () => {
    const result = calculateQualityScore(CLEAN, undefined, [
      { scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null },
    ]);
    expect(result.score).toBe(1000);
  });

  for (const reason of ['file_inventory_truncated', 'file_inventory_failed']) {
    it(`caps an otherwise-perfect scan at 600 for ${reason}`, () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        { scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null },
        { scanner: 'file-inventory', success: true, skipped: true, skipReason: reason, error: null },
      ]);

      // Operator's decision 2026-08-07: 600, the same ceiling as an un-run deep
      // analyzer — if the tree was truncated we cannot bound what is in the
      // uncovered part, so it is an unknown of unbounded severity.
      expect(result.score).toBe(600);
      expect(result.coverage.ceiling).toBe(600);

      const gap = result.coverage.gaps.find((g) => g.scanner === 'file-inventory');
      expect(gap).toBeDefined();
      expect(gap!.reason).toBe(reason);
      // Explicitly listed, not merely fail-closed into 'ambiguous'.
      expect(gap!.kind).toBe('gap');
      expect(gap!.tier).toBe('deep');
    });
  }
});

describe('REQ-SB-SEC-074 — the gap survives persistence', () => {
  it('is NOT stripped as a pseudo-scanner audit row', () => {
    // The pipeline also writes a `_file_inventory` AUDIT row, which
    // toCoverageEntries deliberately strips (underscore prefix). The coverage
    // entry must not share that fate, or every read path would lose the gap.
    const persisted = [
      { scanner: '_file_inventory', success: true },
      { scanner: 'file-inventory', success: true, skipped: true, skipReason: 'file_inventory_truncated' },
      { scanner: 'semgrep', success: true, skipped: false },
    ];

    const entries = toCoverageEntries(persisted);
    expect(entries.map((e) => e.scanner)).toEqual(['file-inventory', 'semgrep']);

    // And it still caps when read back out of the database shape.
    const result = calculateQualityScore(CLEAN, undefined, entries);
    expect(result.score).toBe(600);
  });

  it('leaves scans predating this change unaffected', () => {
    // Backward compatibility: an old scan has no file-inventory row at all, and
    // absence must not be read as a gap.
    const entries = toCoverageEntries([{ scanner: 'semgrep', success: true, skipped: false }]);
    expect(calculateQualityScore(CLEAN, undefined, entries).score).toBe(1000);
  });
});
