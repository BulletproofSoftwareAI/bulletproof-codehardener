/**
 * Shared shapes for the BRD §6 proof-scan harness.
 *
 * The assertion modules are PURE: they take a normalized finding list (plus, for
 * the live gates, a normalized scan record) and return results. Nothing here
 * performs I/O, spends quota, or touches the network — that is confined to the
 * adapters and the runner, so the assertion set can be executed against the
 * RECORDED artifacts (`reports/llm-scan-ab/{shipped,fixed}.json`) with no live
 * scan at all. That is what makes the harness self-proving.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO' | 'UNKNOWN';

/** Ordering used by "severity >= HIGH" and "rated <= HIGH" assertions. */
export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
  UNKNOWN: 0,
};

export function normalizeSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').trim().toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW' || s === 'INFO') {
    return s;
  }
  return 'UNKNOWN';
}

/**
 * A finding, normalized across the two sources the harness must read:
 *   - the recorded A/B artifacts (`reports/llm-scan-ab/*.json`)
 *   - a live scan's persisted `findings` rows
 *
 * `sourceKind` is retained because some assertions are only meaningful on one of
 * them, and a harness that silently treats "field absent because this source has
 * no such field" as "field absent because the product failed" would be lying.
 */
export interface ProofFinding {
  /** Stable identifier within the source (`F-01`, or the findings.id UUID). */
  id: string;
  file: string | null;
  line: number | null;
  category: string | null;
  severity: Severity;
  title: string;
  description: string;
  /** Empty string when absent — §6.2 assertion 3 tests non-emptiness. */
  exploitScenario: string;
  /**
   * REQ-SB-052 structured citation chain, when the source carries one.
   * `undefined` means the SOURCE has no such field (recorded A/B artifacts),
   * which is distinct from `[]` meaning the product emitted an empty chain.
   */
  structuredCitations?: { path: string; lineStart: number; lineEnd: number; matchedText: string }[];
  /** Which scanner produced it, when known. */
  scanner?: string;
  raw: unknown;
}

export interface ProofFindingSet {
  /** Where these findings came from, for the report header. */
  sourceLabel: string;
  sourceKind: 'recorded-ab-artifact' | 'live-scan';
  /** `shipped` (pre-fix arm) or `fixed` (post-fix arm) when the source declares it. */
  arm: 'shipped' | 'fixed' | 'unknown';
  findings: ProofFinding[];
}

/**
 * One per-scanner row as persisted in `scans.scanners_executed`, normalized.
 * Only the fields the acceptance gates read are modeled.
 */
export interface ProofScannerRow {
  scanner: string;
  success: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  duration?: number;
  evidence?: {
    /** ABSENT means NOT MEASURED. Never coerce to 0 — that is the AC-002 defect. */
    filesAnalyzed?: number | null;
    coverageSource?: string | null;
    filesReadLog?: string[] | null;
    scanScope?: string | null;
    modelUsed?: string | null;
    transport?: string | null;
    [k: string]: unknown;
  } | null;
}

/** A live scan record, normalized from the database row. */
export interface ProofScanRecord {
  scanId: string;
  projectId: string;
  status: string;
  /** Quality score 0-1000, or null when not scored. */
  score: number | null;
  qualityLevel?: string | null;
  /** Wall clock in ms as recorded by the product. */
  duration: number | null;
  scannersExecuted: ProofScannerRow[];
  /** Total files present in the scan target inventory, when recorded. */
  filesPresent?: number | null;
  startedAt?: string | null;
  completedAt?: string | null;
}

export type AssertionStatus = 'PASS' | 'FAIL' | 'NOT_EVALUABLE';

export interface AssertionResult {
  /** Stable id, e.g. `MUST-FIND-2`, `AC-001`, `AC-002.Z4`. */
  id: string;
  /** Short name. */
  name: string;
  /** The BRD clause this encodes, quoted so the report carries its own spec. */
  spec: string;
  /** Where the clause lives, e.g. "BRD §6.2 assertion 2". */
  provenance: string;
  status: AssertionStatus;
  /** Names WHICH assertion failed and WHAT was seen. Never a bare boolean. */
  message: string;
  /** Structured evidence for the artifact record. */
  observed: Record<string, unknown>;
}

export interface AssertionSuiteResult {
  suite: string;
  sourceLabel: string;
  results: AssertionResult[];
  /**
   * PASS only when every result is PASS. A NOT_EVALUABLE result yields
   * INCOMPLETE, never PASS — an assertion that could not be run has not been
   * satisfied, and collapsing the two is how a proof becomes vacuous.
   */
  verdict: 'PASS' | 'FAIL' | 'INCOMPLETE';
}

export function summarize(suite: string, sourceLabel: string, results: AssertionResult[]): AssertionSuiteResult {
  const anyFail = results.some((r) => r.status === 'FAIL');
  const anyUneval = results.some((r) => r.status === 'NOT_EVALUABLE');
  return {
    suite,
    sourceLabel,
    results,
    verdict: anyFail ? 'FAIL' : anyUneval ? 'INCOMPLETE' : 'PASS',
  };
}
