'use client';

import { StatsCard } from '@/components/StatsCard';
import { SeverityDot } from '@/components/SeverityBadge';
import { splitOpenCounts } from '@/lib/open-findings';
import type { DashboardSummary } from '@/types';

/**
 * The home page's "Open Findings" headline.
 *
 * Counts open findings of severity low and above (operator ruling 2026-11-29,
 * "Exclude info from done"), so it reads 0 when only info findings are open. The
 * info findings are still shown, as their own count beside the severities.
 */
export function OpenFindingsCard({ openFindings }: { openFindings: DashboardSummary['openFindings'] }) {
  const { actionable, informational } = splitOpenCounts(openFindings);
  return (
    <StatsCard
      title="Open Findings"
      value={actionable}
      href="/findings"
      subtitle={
        <div className="flex items-center gap-3 flex-wrap">
          <span className="flex items-center gap-1">
            <SeverityDot severity="critical" />
            <span>{openFindings.critical} Critical</span>
          </span>
          <span className="flex items-center gap-1">
            <SeverityDot severity="high" />
            <span>{openFindings.high} High</span>
          </span>
          <span className="flex items-center gap-1">
            <SeverityDot severity="medium" />
            <span>{openFindings.medium} Medium</span>
          </span>
          <span className="flex items-center gap-1">
            <SeverityDot severity="low" />
            <span>{openFindings.low} Low</span>
          </span>
          <span className="flex items-center gap-1" title="Listed, not counted as open">
            <SeverityDot severity="info" />
            <span>{informational} Informational</span>
          </span>
        </div>
      }
    />
  );
}
