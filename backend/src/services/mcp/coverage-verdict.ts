import { calculateQualityScore } from '../assurance/quality-score.js';
import {
  loadCoverageForScans,
  toCoverageEntries,
  toPersistedCoverageAssessment,
  clampToStoredAssessment,
} from '../assurance/scan-coverage.js';
import type { QualityLevel } from '../../types/index.js';

/**
 * The coverage verdict an MCP score payload must carry (REQ-SB-026).
 *
 * MCP is the surface an AI coding assistant reads DIRECTLY. Whatever this
 * returns is what Claude or Cursor repeats to a developer as the security
 * verdict for their project — so a number with no statement of what was and was
 * not assessed is the worst shape the requirement forbids: it is a claim about
 * code that nothing looked at, made by a tool the developer trusts.
 *
 * Two project-rollup tools serve that number — `codehardener_score` and
 * `codehardener_get_quality_score`. They shipped divergent: REQ-SB-SEC-072 made
 * the first coverage-aware and left the second serving `projects.last_score`
 * bare, with no coverage block, no named gap and no caveat. This module is the
 * ONE place the rollup is scored and narrated, so the two cannot drift again —
 * the caveat text in particular exists in exactly one copy.
 */

/** Severity counts for the rollup. Mirrors `quality-score.ts`'s internal shape. */
export interface RollupFindingCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

/**
 * The coverage facts as an agent sees them. Deliberately a projection rather
 * than the whole {@link CoverageAssessment}: an MCP payload is read by a model
 * with a token budget, so it carries the four fields that change a decision —
 * was coverage checked, how many analyzers gapped, did that cap the number, and
 * WHICH analyzer with WHICH reason (in `explanation`).
 */
export interface McpCoverageVerdict {
  evaluated: boolean;
  gapCount: number;
  ceilingApplied: boolean;
  explanation: string;
}

export interface McpRollupScore {
  score: number;
  qualityLevel: QualityLevel;
  coverage: McpCoverageVerdict;
  /**
   * The caveat, present ONLY when a coverage gap actually capped the score.
   * Absent on a fully covered project — a caveat that is always there is one an
   * agent learns to ignore, which is the same failure as not printing it.
   */
  notice?: string;
}

/**
 * Score a project rollup against the REAL coverage of its completed scans.
 *
 * `scanIds` MUST be completed scans only: `loadCoverageForScans` fails closed on
 * a scan with no coverage record, and a queued scan legitimately has none yet.
 */
export async function scoreRollupWithCoverage(
  scanIds: readonly string[],
  findings: RollupFindingCounts
): Promise<McpRollupScore> {
  const coverage = await loadCoverageForScans(scanIds);
  const { score, qualityLevel, coverage: assessment } = calculateQualityScore(
    findings,
    undefined,
    coverage
  );

  const verdict: McpRollupScore = {
    score,
    qualityLevel,
    coverage: {
      evaluated: assessment.evaluated,
      gapCount: assessment.gapCount,
      ceilingApplied: assessment.ceilingApplied,
      explanation: assessment.explanation,
    },
  };

  if (assessment.ceilingApplied) {
    verdict.notice = cappedScoreNotice(assessment.explanation, 'project');
  }

  return verdict;
}

/**
 * The capped-score caveat, in ONE copy.
 *
 * A coverage gap outranks "good security posture" in the prose too. Zero open
 * findings with a dead analyzer is not a clean bill of health, and telling an
 * agent otherwise is how the 76-missed-findings incident read to its operator.
 *
 * `subject` is the only thing that varies between the rollup tools (which score
 * a project) and the scan-level tools (which score one run). The sentence is
 * otherwise byte-identical, so an agent that learns to recognise it on one tool
 * recognises it on all five.
 */
function cappedScoreNotice(explanation: string, subject: 'project' | 'scan'): string {
  return (
    `Score is CAPPED by a coverage gap, not earned: ${explanation} ` +
    `Restore the missing analyzer(s) before treating this ${subject} as clean.`
  );
}

// ---------------------------------------------------------------------------
// INT-004 / REQ-SB-026 — the SCAN-level half (added 2026-08-15)
// ---------------------------------------------------------------------------
//
// The rollup helper above closed the project-summary tools. It left the three
// tools that serve a SCAN's number — `codehardener_status`, `codehardener_history`
// and `codehardener_get_trends` — echoing `scans.score` / `scans.quality_level`
// straight off the row, with no coverage block and no ceiling. A scan whose
// deepest analyzer never ran but whose row still stores 1000/`excellent` was
// therefore repeated to Claude or Cursor as an excellent scan, by the very tool
// an assistant polls to decide whether a change is safe to ship. That is the B5
// residual on the read side, and it is the same fail-open shape REQ-SB-026
// forbids: a verdict asserted on the basis of absent data.

/**
 * The row columns a scan-level score is derived from. Deliberately `unknown`:
 * these are raw JSONB/driver values, not compiler-checked shapes, and every one
 * of them is narrowed fail-closed below.
 */
export interface ScanScoreRow {
  findings_count?: unknown;
  scanners_executed?: unknown;
  coverage_assessment?: unknown;
  score?: unknown;
  quality_level?: unknown;
  status?: unknown;
  /**
   * REQ-SB-031 AC-003 (B5). `scans.profile` — the evidence that a pre-031 row's
   * missing analyzers were EXCLUDED BY A PROFILE rather than simply absent.
   * Optional because it is optional at `toCoverageEntries`, and its absence is
   * not fail-open: a row with no recognised profile is read exactly as it is
   * today. Every handler that calls {@link scoreScanWithCoverage} must select
   * this column — `handleStatus` gets it from `SELECT s.*`, and the two explicit
   * column lists (`handleHistory`, `handleGetTrends`) name it.
   */
  profile?: string | null;
}

export interface McpScanScore {
  /**
   * `null` means NEVER SCORED — the scan has not completed, or carries no
   * finding counts. It is a DIFFERENT fact from `coverage.evaluated === false`
   * ("scored, but with no coverage data supplied"), and BRD Z.2 clause 3
   * requires the two stay distinguishable on every serializing surface.
   */
  score: number | null;
  qualityLevel: QualityLevel;
  coverage: McpCoverageVerdict;
  /** Present ONLY when a coverage gap actually capped the score. */
  notice?: string;
}

const NOT_ASSESSED: McpCoverageVerdict = {
  evaluated: false,
  gapCount: 0,
  ceilingApplied: false,
  explanation:
    'Not assessed: this scan has not produced a scored result yet, so no coverage was evaluated. ' +
    'Absence of a score is NOT a clean result.',
};

/** Narrow `scans.findings_count` JSONB. A non-object is "no counts", not zeroes. */
function toFindingCounts(raw: unknown): RollupFindingCounts | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const c = raw as Record<string, unknown>;
  const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
  return {
    critical: num(c.critical),
    high: num(c.high),
    medium: num(c.medium),
    low: num(c.low),
    info: num(c.info),
    total: num(c.total),
  };
}

/**
 * Score ONE scan the way the REST read path scores it (INT-004).
 *
 * This is a deliberate mirror of `scans.controller.ts`'s `transformScan`, step
 * for step and helper for helper — the same gate, the same
 * `calculateQualityScore(counts, undefined, {entries, persisted})` call, the
 * same {@link clampToStoredAssessment} bound, and the same
 * "persisted assessment wins over the recompute" preference. Nothing here is a
 * second implementation of the clamp; if the REST rule changes, it changes in
 * `scan-coverage.ts` and both surfaces move together. MCP diverging from the API
 * on the same scan would be its own defect.
 *
 * SYNCHRONOUS on purpose. Every column it needs is one the calling handlers
 * already fetch, so making the three tools coverage-correct costs no extra
 * query — not even in `codehardener_history`, which scores a whole page of scans.
 *
 * Fail-closed at both ends: absent/empty `scanners_executed` reads as "no
 * analyzer ran at all" (ceiling 600) inside `calculateQualityScore`, never as
 * full coverage, and the stored pair is an upper bound on what may be served.
 */
export function scoreScanWithCoverage(row: ScanScoreRow): McpScanScore {
  const counts = toFindingCounts(row.findings_count);

  // Same gate as the REST path: an unscored or incomplete scan is reported as
  // not-assessed rather than being handed a fabricated 1000 from zero counts.
  if (!counts || (counts.total <= 0 && row.status !== 'completed')) {
    return { score: null, qualityLevel: 'unknown', coverage: { ...NOT_ASSESSED } };
  }

  const result = calculateQualityScore(counts, undefined, {
    // REQ-SB-031 AC-003 (B5). The scan's stored profile, so a row written before
    // the pipeline emitted `not_in_profile` entries still reports the analyzers
    // its profile never dispatched. Without it the three scan-level tools tell an
    // AI assistant that a `standard` scan of 12 of 69 analyzers is excellent —
    // which is the same fail-open shape INT-004 closed one layer up, arriving by
    // a different route. `ScanScoreRow.profile` is `unknown`-adjacent on purpose;
    // `toCoverageEntries` fails closed on anything it does not recognise.
    entries: toCoverageEntries(row.scanners_executed, row.profile),
    persisted: [toPersistedCoverageAssessment(row.coverage_assessment)],
  });

  // REQ-SB-030. The recompute may CONFIRM or LOWER the coverage-aware value the
  // pipeline persisted, never raise it.
  const bounded = clampToStoredAssessment(result, {
    score: row.score,
    qualityLevel: row.quality_level,
  });

  // REQ-SB-063: the DURABLY PERSISTED assessment is the reading that actually
  // ceilinged this scan and was signed into its attestation. Falls back to the
  // recompute for rows predating migration 026 — which is itself fail-closed,
  // being derived from the same `toCoverageEntries` narrowing.
  const assessment = toPersistedCoverageAssessment(row.coverage_assessment) ?? result.coverage;

  const verdict: McpScanScore = {
    score: bounded.score,
    qualityLevel: bounded.qualityLevel,
    coverage: {
      evaluated: assessment.evaluated,
      gapCount: assessment.gapCount,
      ceilingApplied: assessment.ceilingApplied,
      explanation: assessment.explanation,
    },
  };

  if (assessment.ceilingApplied) {
    verdict.notice = cappedScoreNotice(assessment.explanation, 'scan');
  }

  return verdict;
}
