'use client';

import { cn } from '@/lib/utils';
import type { ProjectScoreCoverage, QualityLevel } from '@/types';

/**
 * R3 (CISO re-review 2026-08-15) — THE COVERAGE CAVEAT FOR PROJECT-LEVEL SCORES.
 *
 * ── What this closes ─────────────────────────────────────────────────────────
 * `b1ee6a31` made the project payload carry a verdict (`lastQualityLevel`,
 * `lastScoreCoverage`, `lastScoreNotice`). Nothing read it. The projects list and
 * the home surfaces went on mapping the bare number through a five-band colour
 * table, so a project whose latest scan HARD-FAILED REQ-SB-061 rendered as
 * "600, amber, 60% ring" — a moderate-looking result for a scan that measured
 * nothing.
 *
 * ── Reused, not reinvented ───────────────────────────────────────────────────
 * The not-assessed treatment already exists and is already shipped on
 * `/scans/[id]`. It is exactly two things, and this closes the project half by
 * reusing both rather than inventing a third rendering of the same fact:
 *
 *   1. `ScoreGauge` given the SERVED `qualityLevel`. It already turns `'unknown'`
 *      into neutral grey, the label "Not Assessed", and a ZERO-length arc — a
 *      60%-full ring being a graded statement whatever colour it is drawn in.
 *      Call sites pass `qualityLevel={project.lastQualityLevel}`; nothing about
 *      `ScoreGauge`'s contract changes.
 *   2. A caveat sentence in `text-xs text-warning` — the styling and the register
 *      of `ScoreGauge`'s own `CoverageCaveat`. That is what this component is.
 *
 * ── Why this does NOT feed `ScoreGauge.coverage` ─────────────────────────────
 * `ScoreGaugeCoverage` requires `totalScanners`, `executedCount` and `ceiling`.
 * A project payload carries none of the three — `lastScoreCoverage` mirrors the
 * narrower `McpCoverageVerdict`, because those three are properties of one scan
 * run, not of a project. Passing the narrow block through the wide prop would
 * mean widening `ScoreGauge`, on which `/scans/[id]` depends, and would render
 * "3 of undefined analyzers did not run". So the gauge gets the verdict it can
 * already take, and the caveat is rendered from the backend's own sentence here.
 *
 * ── Everything below is SERVED ───────────────────────────────────────────────
 * Per CR-04 the dashboard renders and derives nothing. `lastScoreNotice` and
 * `explanation` are printed verbatim — not reworded, not summarised, not
 * reconstructed from the number. The only client-side derivation is WHICH of the
 * two served sentences to show, and the short chip label, both branching on
 * served booleans in precisely the way `ScoreGauge` already derives its own
 * "Not Assessed" label and its "score capped at N" clause.
 */

export interface ProjectScoreVerdictProps {
  /** The served verdict. `undefined` = this surface was not told; render nothing. */
  qualityLevel?: QualityLevel | null;
  /** The served coverage block. */
  coverage?: ProjectScoreCoverage | null;
  /** The served caveat, present only when a gap actually capped the score. */
  notice?: string | null;
  /**
   * Compact surfaces — a table cell, a four-row list — get a short warning chip
   * carrying the full served sentence as its title, because a three-line
   * paragraph in a 90px cell is a caveat nobody reads. The chip is still LOUD:
   * it is always rendered, never colour alone, and never behind a hover-only
   * affordance for its existence (only for its full wording).
   */
  compact?: boolean;
  className?: string;
}

/**
 * The single decision this component makes: is there anything to caveat?
 *
 * Exported so the call sites that need to know (e.g. to reserve layout) branch
 * on the SAME predicate this renders on, instead of a second copy that can drift.
 *
 * Deliberately does NOT fire on a merely-imperfect score. A project with real
 * findings and full analyzer coverage is a measured result, and papering a
 * coverage warning over it would devalue the warning where it means something.
 */
export function hasScoreCaveat(props: Pick<ProjectScoreVerdictProps, 'qualityLevel' | 'coverage' | 'notice'>): boolean {
  if (props.qualityLevel === 'unknown') return true;
  if (props.notice) return true;
  if (props.coverage && !props.coverage.evaluated) return true;
  if (props.coverage?.ceilingApplied) return true;
  return false;
}

export function ProjectScoreVerdict({
  qualityLevel,
  coverage,
  notice,
  compact = false,
  className,
}: ProjectScoreVerdictProps) {
  if (!hasScoreCaveat({ qualityLevel, coverage, notice })) return null;

  // Prefer the backend's purpose-written caveat; fall back to the coverage
  // classifier's explanation, which is what carries the not-assessed wording
  // ("Absence of a score is NOT a clean result.") when no ceiling was applied.
  const sentence = notice ?? coverage?.explanation ?? null;

  const notAssessed = qualityLevel === 'unknown' || coverage?.evaluated === false;
  const chip = notAssessed ? 'Not assessed' : 'Capped by coverage gap';

  if (compact) {
    return (
      <span
        className={cn('block text-xs text-warning', className)}
        // The full served sentence, verbatim, for the reader who wants it. The
        // fact that there IS a caveat is never hidden — only its long form.
        title={sentence ?? undefined}
      >
        {chip}
      </span>
    );
  }

  return (
    <div className={cn('text-xs text-warning mt-1 max-w-[16rem]', className)}>
      {sentence ?? chip}
    </div>
  );
}
