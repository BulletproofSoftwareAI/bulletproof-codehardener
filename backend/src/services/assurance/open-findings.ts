/**
 * What "zero open" counts (operator ruling 2026-11-29, "Exclude info from done").
 *
 * A finding is open while its status is `open`. That has not changed: an info
 * finding stays `open` in the database, is listed wherever open findings are
 * listed, and keeps its own count.
 *
 * "Open findings that still need work" are the open findings of severity low and
 * above: ACTIONABLE. Open info findings are INFORMATIONAL and are counted beside
 * them, never inside them. The done check, the dashboard headline, the findings
 * badge and every report line that says how much work is left read ACTIONABLE.
 *
 * The existing fields keep their meaning, so no client is surprised: `total` and
 * `open` still count every open finding, info included. The split is served next
 * to them (`openActionable` / `openInformational` on a scan, a project and the
 * MCP status tool; `actionable` / `informational` on the dashboard summary's
 * `openFindings`; `open_actionable` / `open_informational` on the project JSON
 * report). It is derived from the per-severity counts on read, so every scan ever
 * stored reads the same way and nothing in `scans.findings_count` was rewritten.
 *
 * The signed attestation predicate is unchanged: it already carries each severity,
 * and a new field in it needs a predicate version (attestation.ts).
 *
 * `dashboard/src/lib/open-findings.ts` is the dashboard's copy of this definition.
 */

/** Open findings of these severities need work. */
export const ACTIONABLE_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

/** Open findings of this severity are listed and counted, but do not need work. */
export const INFORMATIONAL_SEVERITY = 'info' as const;

/** True when an open finding of this severity still needs work. */
export function isActionableSeverity(severity: unknown): boolean {
  return typeof severity === 'string'
    && (ACTIONABLE_SEVERITIES as readonly string[]).includes(severity);
}

/** Per-severity counts as they arrive: numbers from JSONB, numeric strings from `COUNT(*)`. */
export interface OpenSeverityCounts {
  critical?: unknown;
  high?: unknown;
  medium?: unknown;
  low?: unknown;
  info?: unknown;
}

export interface OpenFindingsSplit {
  /** Open findings of severity low and above. Zero means nothing is left to do. */
  actionable: number;
  /** Open info findings. */
  informational: number;
}

function toCount(value: unknown): number {
  const n = typeof value === 'string' ? Number(value) : value;
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0;
}

/** Split per-severity open counts into the actionable and informational counts. */
export function splitOpenCounts(counts: OpenSeverityCounts | null | undefined): OpenFindingsSplit {
  if (!counts || typeof counts !== 'object') return { actionable: 0, informational: 0 };
  return {
    actionable: ACTIONABLE_SEVERITIES.reduce((sum, s) => sum + toCount(counts[s]), 0),
    informational: toCount(counts[INFORMATIONAL_SEVERITY]),
  };
}
