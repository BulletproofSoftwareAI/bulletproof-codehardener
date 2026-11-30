/**
 * What "zero open" counts (operator ruling 2026-11-29, "Exclude info from done").
 *
 * The dashboard's copy of `backend/src/services/assurance/open-findings.ts`; keep
 * the two in step. Open findings of severity low and above still need work
 * (actionable). Open info findings stay listed and are counted beside them
 * (informational), never inside the open count a reader treats as work left.
 */

/** Open findings of these severities need work. */
export const ACTIONABLE_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

/** Open findings of this severity are listed and counted, but do not need work. */
export const INFORMATIONAL_SEVERITY = 'info';

/** True when an open finding of this severity still needs work. */
export function isActionableSeverity(severity: string | null | undefined): boolean {
  return typeof severity === 'string'
    && (ACTIONABLE_SEVERITIES as readonly string[]).includes(severity.toLowerCase());
}

export interface OpenFindingsSplit {
  /** Open findings of severity low and above. Zero means nothing is left to do. */
  actionable: number;
  /** Open info findings. */
  informational: number;
}

type SeverityCounts = Partial<Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>>;

const count = (n: unknown): number => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0);

/** Split per-severity open counts into the actionable and informational counts. */
export function splitOpenCounts(counts: SeverityCounts | null | undefined): OpenFindingsSplit {
  return {
    actionable: ACTIONABLE_SEVERITIES.reduce((sum, s) => sum + count(counts?.[s]), 0),
    informational: count(counts?.info),
  };
}

/** Split a list of findings, counting only the open ones. */
export function splitOpenFindings(
  findings: ReadonlyArray<{ status?: string | null; severity?: string | null }>,
): OpenFindingsSplit {
  let actionable = 0;
  let informational = 0;
  for (const f of findings) {
    if (f.status !== 'open') continue;
    if (isActionableSeverity(f.severity)) actionable++;
    else if (f.severity?.toLowerCase() === INFORMATIONAL_SEVERITY) informational++;
  }
  return { actionable, informational };
}

/**
 * The open findings that decide pass/fail or "clear" for one analyzer or one file.
 * The API serves `openActionable` (low and above) beside the open count; a response
 * without it falls back to the open count, which can only read stricter.
 */
export function blockingOpenCount(row: { openActionable?: number | null }, openCount: number): number {
  return typeof row.openActionable === 'number' ? row.openActionable : openCount;
}
