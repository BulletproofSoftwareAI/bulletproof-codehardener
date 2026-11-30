'use client';

import { cn } from '@/lib/utils';

/**
 * Analyzer-coverage assessment, as served beside the score by `GET /scans/:id`.
 * Structural mirror of the backend's `AttestedCoverage` — only the fields this
 * caveat needs are read.
 */
export interface ScoreGaugeCoverage {
  evaluated: boolean;
  totalScanners: number;
  executedCount: number;
  gapCount: number;
  ceiling: number | null;
  ceilingApplied: boolean;
  explanation: string;
}

interface ScoreGaugeProps {
  score: number;
  scoreRaw?: number;
  size?: 'sm' | 'md' | 'lg';
  showLabel?: boolean;
  trend?: 'up' | 'down' | 'stable';
  /**
   * INC-F. OPTIONAL by design: call sites that do not hold a coverage
   * assessment omit it and render exactly as before. Only `/scans/[id]` has one.
   *
   * Three distinguishable states, and the distinction is the point:
   *   `undefined` — this surface does not know. Render nothing.
   *   `null`      — coverage was never computed (the scan was not scored).
   *   `{…}`       — computed; `evaluated: false` means computed but with no
   *                 coverage data supplied, so enforcement was impossible.
   */
  coverage?: ScoreGaugeCoverage | null;
  /**
   * The verdict as SERVED by the backend. B3 (CISO review 2026-08-15).
   *
   * This component used to take no verdict at all and derive the band from the
   * score, which is fine for the five graded bands and WRONG for the sixth value
   * the backend emits: `'unknown'` means the scan was not assessed, and a score of
   * 600 derives to "Medium Risk" — a graded verdict for a scan nothing looked at,
   * which REQ-SB-026 forbids and INT-005 tests for.
   *
   * Optional, so every call site that has no verdict renders exactly as before.
   * Per CR-04 the dashboard renders and derives nothing: when this is supplied it
   * is OBEYED, not cross-checked against the number.
   */
  qualityLevel?: 'excellent' | 'good' | 'moderate' | 'poor' | 'critical' | 'unknown';
}

/**
 * The coverage caveat. A quality score that omits analyzers is not the same
 * number as one that ran them all, and a gauge that cannot say so is inviting
 * the reader to over-trust it.
 *
 * Every word rendered here is SERVED, not derived — `explanation` and `ceiling`
 * come from the backend's single coverage classifier. Per CR-04 the dashboard
 * renders and derives nothing.
 */
function CoverageCaveat({ coverage }: { coverage: ScoreGaugeCoverage | null }) {
  if (coverage === null) {
    return (
      <div className="text-xs text-warning mt-1 max-w-[16rem]">
        Coverage not evaluated — this score is not coverage-verified.
      </div>
    );
  }

  if (!coverage.evaluated) {
    return (
      <div className="text-xs text-warning mt-1 max-w-[16rem]">
        Coverage not evaluated — this score is not coverage-verified.
        {coverage.explanation ? ` ${coverage.explanation}` : ''}
      </div>
    );
  }

  if (coverage.gapCount === 0) return null;

  return (
    <div className="text-xs text-warning mt-1 max-w-[16rem]">
      {coverage.gapCount} of {coverage.totalScanners} analyzers did not run
      {/* Only claim a cap when the ceiling actually bound. `ceilingApplied` exists
          precisely so this cannot assert a reduction that never happened. */}
      {coverage.ceilingApplied && coverage.ceiling !== null
        ? ` — score capped at ${coverage.ceiling}.`
        : '.'}
    </div>
  );
}

export function ScoreGauge({ score: rawScore, scoreRaw, size = 'md', showLabel = true, trend, coverage, qualityLevel }: ScoreGaugeProps) {
  const score = typeof rawScore === 'number' && !isNaN(rawScore) ? rawScore : 0;
  // B3. The served verdict wins over anything derivable from the number. Kept as
  // one boolean so the three places that branch on it cannot drift apart.
  const notAssessed = qualityLevel === 'unknown';
  const getScoreLevel = (score: number) => {
    if (score >= 900) return 'excellent';
    if (score >= 750) return 'good';
    if (score >= 500) return 'medium';
    if (score >= 250) return 'high';
    return 'critical';
  };

  const getScoreLabel = (level: string) => {
    const labels: Record<string, string> = {
      excellent: 'Excellent',
      good: 'Good',
      medium: 'Medium Risk',
      high: 'High Risk',
      critical: 'Critical',
    };
    return labels[level] ?? level;
  };

  const getScoreColor = (level: string) => {
    const colors: Record<string, string> = {
      excellent: '#22c55e',
      good: '#06b6d4',
      medium: '#eab308',
      high: '#f97316',
      critical: '#ef4444',
    };
    return colors[level] ?? '#6b7280';
  };

  const level = getScoreLevel(score);
  // Neutral grey and an explicit label, never a band colour: a not-assessed scan
  // rendered in critical red asserts a finding about the code, and a not-assessed
  // scan rendered in green asserts a clean bill of health. Both are claims we did
  // not make.
  const color = notAssessed ? '#6b7280' : getScoreColor(level);
  const label = notAssessed ? 'Not Assessed' : getScoreLabel(level);

  const sizeConfig = {
    sm: { diameter: 80, stroke: 6, fontSize: 'text-lg', labelSize: 'text-xs' },
    md: { diameter: 120, stroke: 8, fontSize: 'text-3xl', labelSize: 'text-sm' },
    lg: { diameter: 160, stroke: 10, fontSize: 'text-4xl', labelSize: 'text-base' },
  };

  const { diameter, stroke, fontSize, labelSize } = sizeConfig[size];
  const radius = (diameter - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  // No arc for a not-assessed scan. A 60%-full ring IS a graded statement, whatever
  // colour it is drawn in.
  const progress = notAssessed ? 0 : (score / 1000) * circumference;
  const offset = circumference - progress;

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width: diameter, height: diameter }}>
        <svg
          width={diameter}
          height={diameter}
          viewBox={`0 0 ${diameter} ${diameter}`}
          className="transform -rotate-90"
        >
          {/* Background circle */}
          <circle
            cx={diameter / 2}
            cy={diameter / 2}
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth={stroke}
            className="text-bg-tertiary"
          />
          {/* Progress circle */}
          <circle
            cx={diameter / 2}
            cy={diameter / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            className="transition-all duration-500 ease-out"
          />
        </svg>
        {/* Score text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={cn('font-bold text-text-primary', fontSize)}>{score}</span>
          <span className="text-text-tertiary text-xs">/1000</span>
        </div>
      </div>
      {showLabel && (
        <div className="mt-2 text-center">
          <span className={cn('font-medium', labelSize)} style={{ color }}>
            {label}
          </span>
          {trend && trend !== 'stable' && (
            <span
              className={cn(
                'ml-2 text-xs',
                trend === 'up' ? 'text-success' : 'text-error'
              )}
            >
              {trend === 'up' ? '↑' : '↓'} trending {trend}
            </span>
          )}
          {scoreRaw !== undefined && scoreRaw !== score && (
            <div className="text-xs text-text-tertiary mt-1" title="Score before triage (all findings counted)">
              Raw: {scoreRaw}
            </div>
          )}
          {coverage !== undefined && <CoverageCaveat coverage={coverage} />}
        </div>
      )}
    </div>
  );
}
