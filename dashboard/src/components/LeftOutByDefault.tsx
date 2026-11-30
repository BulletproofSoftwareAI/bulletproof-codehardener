'use client';

/**
 * "Nothing hidden" (owner's ruling 2026-11-14): what a scan left out by default,
 * and why a finding is not open.
 *
 * Every string rendered here comes from the scan (rule text written by a
 * scanner adapter, paths from the scanned repository, a person's or a model's
 * dismissal reason). It is rendered as React text children only, which React
 * escapes; nothing here sets raw HTML, and nothing must.
 */
import { cn } from '@/lib/utils';
import type { LeftOutByDefault, LeftOutCountKind, PipelineLeftOut } from '@/types';

/**
 * "12 files", "at least 12 files", "at least 0 files (only part counted)",
 * "at most 3 fingerprints", or "not counted": the same words as the backend
 * reports (reports/left-out-rows.ts formatLeftOutCount). A signed entry with a
 * number and no kind (signed before the kind was) says so.
 */
export function leftOutCountLabel(
  entry: { count: number | null; unit: string; countKind?: LeftOutCountKind | null },
  { kindSigned = true }: { kindSigned?: boolean } = {},
): string {
  if (entry.count === null) return 'not counted';
  const n = `${entry.count.toLocaleString()} ${entry.unit}`;
  switch (entry.countKind) {
    case 'lower-bound': return `at least ${n}`;
    case 'partial': return `at least ${n} (only part counted)`;
    case 'upper-bound': return `at most ${n}`;
    case 'exact': return n;
    default: return kindSigned ? n : `${n} (whether this is the whole effect was not signed)`;
  }
}

interface LeftOutListProps {
  entries: ReadonlyArray<LeftOutByDefault | PipelineLeftOut> | undefined;
  /** Heading above the list. */
  title?: string;
  /** Show each entry's `scanner` (for the pipeline's own entries). */
  showScanner?: boolean;
  className?: string;
}

/** One block per rule: rule id, what, count, why, source, examples. Renders nothing when there are none. */
export function LeftOutList({ entries, title = 'Left out by default', showScanner = false, className }: LeftOutListProps) {
  if (!entries || entries.length === 0) return null;
  return (
    <div className={cn('mt-3 pt-3 border-t border-border-primary', className)} data-testid="left-out-by-default">
      <h5 className="text-xs font-semibold text-text-tertiary uppercase tracking-wider mb-2">
        {title} ({entries.length})
      </h5>
      <ul className="space-y-2">
        {entries.map((e, i) => (
          <li key={`${e.rule}-${i}`} className="text-sm rounded border border-border-primary bg-bg-secondary/40 p-2">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <span className="font-mono text-xs text-text-primary">
                {showScanner && 'scanner' in e ? `${e.scanner} · ` : ''}{e.rule}
              </span>
              <span className={cn('text-xs font-medium', e.count === null ? 'text-warning' : 'text-text-secondary')}>
                {leftOutCountLabel(e)}
              </span>
            </div>
            <p className="text-text-secondary mt-1">{e.what}</p>
            <p className="text-xs text-text-tertiary mt-1"><span className="font-medium">Why:</span> {e.why}</p>
            <p className="text-xs text-text-tertiary"><span className="font-medium">Rule lives in:</span> {e.source}</p>
            {e.examples && e.examples.length > 0 && (
              <p className="text-xs text-text-tertiary font-mono mt-1 break-all">
                e.g. {e.examples.join(', ')}
              </p>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * Why a finding is not open. Rendered wherever a dismissed finding or its status
 * label is shown. Nothing for an open finding; "No reason was recorded" for a
 * dismissed one without a reason, so the absence is visible.
 */
export function DismissedReason({ status, reason, className }: { status: string; reason?: string | null; className?: string }) {
  if (!status || status === 'open') return null;
  const automatic = typeof reason === 'string' && reason.startsWith('[Auto] ');
  return (
    <p className={cn('text-xs text-text-tertiary', className)} data-testid="dismissed-reason">
      <span className="font-medium">{automatic ? 'Set aside automatically:' : 'Reason:'}</span>{' '}
      {reason ? reason : 'No reason was recorded.'}
    </p>
  );
}
