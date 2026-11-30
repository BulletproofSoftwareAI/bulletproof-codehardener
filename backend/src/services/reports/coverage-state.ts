/**
 * THE single source of truth for coverage display state. REQ-SB-067, and the
 * coverage half of REQ-SB-062.
 *
 * Every backend surface that serializes or renders per-scanner coverage MUST call
 * this. The dashboard MUST NOT re-derive it — it consumes the served
 * `coverageState` field. `coverage-state.test.ts` asserts, statically, that
 * `dashboard/src/**` performs no coverage derivation.
 *
 * CR-04 (docs/analysis/phase1-critic-gate.md §9.2): `backend/` and `dashboard/` are
 * separate npm projects with no workspace and no shared package, so a literal
 * shared module across both is not currently possible. The resolution is: backend
 * classifies and serves; dashboard renders and derives nothing.
 */

/** Whether a per-scanner file count is a real measurement or absent. */
export type CoverageState = 'measured' | 'not_measured';

/**
 * Absolute plausibility ceiling for a per-scanner file count on the READ path.
 *
 * `collectFileInventory` in pipeline.ts caps its own `find` at 50,000 paths, and the
 * write path additionally rejects any count exceeding that scan's
 * `inventory.totalFiles`, so no row written after this remediation can legitimately
 * carry a larger number. A stored value above this ceiling is therefore either a
 * scanner bug or tampering, and is reported as `not_measured` rather than rendered
 * as trustworthy evidence.
 *
 * This is the read-path half of the MEDIUM finding in
 * docs/analysis/inc1-code-review.md §1a: `classifyCoverage` cannot see the scan's
 * inventory, so a fixed ceiling is the strongest bound available here.
 */
export const MAX_PLAUSIBLE_FILES_SCANNED = 50_000;

export interface CoverageClassification {
  coverageState: CoverageState;
  /** Present ONLY when coverageState === 'measured'. Absent means not measured — never 0. */
  filesScanned?: number;
}

export interface CoverageClassifierInput {
  success: boolean;
  skipped?: boolean;
  evidence?: { filesAnalyzed?: number | null; coverageSource?: string } | null;
}

/**
 * Classify one scanner result's coverage.
 *
 * `not_measured` when ANY of:
 *  - the scanner skipped (BRD Z.2 clause 1);
 *  - the scanner did not succeed;
 *  - `evidence.coverageSource !== 'scanner'` — no provenance marker, which is every
 *    row written before REQ-SB-067 landed and therefore possibly an inferred count;
 *  - `evidence.filesAnalyzed` is not a PLAUSIBLE file count: it must be a
 *    non-negative INTEGER no greater than {@link MAX_PLAUSIBLE_FILES_SCANNED}. Files
 *    are countable, so `3.7` is not a measurement, and `Number.MAX_SAFE_INTEGER` is
 *    not a repository. Both used to classify as `measured` — the MEDIUM finding in
 *    docs/analysis/inc1-code-review.md §1a. An implausible value is rejected, not
 *    clamped: silently rounding `3.7` to `4` would invent a measurement, which is the
 *    same class of defect as the inference this module exists to remove.
 *
 * Note the asymmetry that is the whole point of this module: a `measured` result
 * may legitimately carry `filesScanned: 0` ("we measured, and it was zero"), while a
 * `not_measured` result omits the key ENTIRELY. Absence is structural, not
 * `undefined`-valued, so `JSON.stringify` drops it and a client sees the key missing.
 */
export function classifyCoverage(input: CoverageClassifierInput): CoverageClassification {
  if (input.skipped === true) return { coverageState: 'not_measured' };
  if (input.success !== true) return { coverageState: 'not_measured' };

  const evidence = input.evidence;
  if (!evidence || evidence.coverageSource !== 'scanner') {
    return { coverageState: 'not_measured' };
  }

  const n = evidence.filesAnalyzed;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 0 || n > MAX_PLAUSIBLE_FILES_SCANNED) {
    return { coverageState: 'not_measured' };
  }

  return { coverageState: 'measured', filesScanned: n };
}

/** Human-readable label. The ONE place this wording is defined for backend surfaces. */
export const COVERAGE_NOT_MEASURED_LABEL = 'not measured';
