/**
 * Reading `evidence.leftOut` back out of `scans.scanners_executed`: THE ONE
 * READER. The scan API (`GET /scans/:id`), the Markdown, SARIF and GitLab
 * reports, and the signed v3 predicate (`assurance/attested-left-out.ts`) all
 * read through it, so they show the same entries for the same scan; the
 * dashboard and its PDF show what the API serves.
 *
 * The column is JSONB written by the queue (`toExecutedEntry`), and by the n8n
 * import route from what the caller posted, so a reader narrows each entry to
 * the LeftOutByDefault shape instead of trusting it.
 *
 * THE RULES, stated here and nowhere else:
 *  1. Which rows: a row is read when it produced a result (`rowProducedResult`):
 *     `success: true` and either not skipped, or skipped as `analysis_incomplete`.
 *     A partial run (gosec that could not type-check part of the target, a
 *     linter that could not read some files) RAN: its findings are stored and the
 *     default rules applied to it, so what they left out is shown with them. A row
 *     skipped for any other reason did not run, and a failed row produced nothing;
 *     neither is read.
 *  2. Which entries: an entry without a rule, a what, a why and a source, whose
 *     count is neither `null` nor a non-negative integer (`-3`, `2.5`, `"4"`, no
 *     count at all), or whose `countKind` is not one of the kinds, is MALFORMED:
 *     it is dropped, and the drop is counted (`leftOutRowsAndDropsOf`; the signed
 *     predicate carries the counts).
 *  3. What a count claims: the entry's `countKind` (types/index.ts
 *     LeftOutCountKind); absent means `exact`. A count with no kind whose `what`
 *     says it is not the whole effect ("lower bound", "at least this many", "cut
 *     at its limit", "may be more", "not counted") is read as NOT COUNTED
 *     (`null`): a number that only the unsigned text qualifies must never read as
 *     exact. An adapter that sets a kind is read by its kind.
 *
 * Every string here can carry scan-target text (paths in `examples`, a tool's
 * words in `what`): the sink escapes it (markdown-generator escapeMarkdownField,
 * React text in the dashboard).
 */
import type { LeftOutByDefault, LeftOutCountKind } from '../../types/index.js';
import { LEFT_OUT_MAX_EXAMPLES } from '../scanners/left-out.js';

/** One left-out entry with the scanner (or `_`-prefixed pipeline stage) that reported it. */
export interface LeftOutRow extends LeftOutByDefault {
  scanner: string;
}

const MAX_FIELD = 2000;

export const LEFT_OUT_COUNT_KINDS: readonly LeftOutCountKind[] = ['exact', 'lower-bound', 'partial', 'upper-bound'];

/**
 * The words with which a `what` says its count is not the whole effect (rule 3).
 * Taken from the adapters' texts at 3f07a4b (grep of backend/src/services/scanners
 * and queue for "lower bound", "at least", "not counted", "cut at its limit",
 * "may be more"); every adapter whose text uses them sets `countKind`.
 */
export const COUNT_QUALIFIER = /\blower bound\b|\bat least this many\b|\bcut at its limit\b|\bmay be more\b|\bnot counted\b/i;

/** Rule 1: whether a stored row ran and produced a result, so its `leftOut` is read. */
export function rowProducedResult(row: { success?: unknown; skipped?: unknown; skipReason?: unknown }): boolean {
  return row.success === true && (row.skipped !== true || row.skipReason === 'analysis_incomplete');
}
const str = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() ? (v.length > MAX_FIELD ? `${v.slice(0, MAX_FIELD)}…` : v) : null;

/** One stored entry narrowed to the contract shape (rules 2 and 3), or null when it is malformed. */
function narrowEntry(item: unknown): LeftOutByDefault | null {
  if (!item || typeof item !== 'object') return null;
  const e = item as Record<string, unknown>;
  const rule = str(e.rule), what = str(e.what), why = str(e.why), source = str(e.source);
  if (!rule || !what || !why || !source) return null;
  if (!(e.count === null || (typeof e.count === 'number' && Number.isInteger(e.count) && e.count >= 0))) return null;
  if (e.countKind !== undefined && !LEFT_OUT_COUNT_KINDS.includes(e.countKind as LeftOutCountKind)) return null;
  const kind = e.countKind as LeftOutCountKind | undefined;
  // Rule 3: a number qualified only in words is not read as exact.
  const count = e.count !== null && kind === undefined && COUNT_QUALIFIER.test(what) ? null : e.count;
  const unit = str(e.unit) ?? 'items';
  const examples = Array.isArray(e.examples)
    ? e.examples.filter((x): x is string => typeof x === 'string').slice(0, LEFT_OUT_MAX_EXAMPLES).map((x) => x.slice(0, MAX_FIELD))
    : [];
  return {
    rule, what, why, source, count,
    ...(count !== null && kind !== undefined ? { countKind: kind } : {}),
    unit,
    ...(examples.length ? { examples } : {}),
  };
}

/** The well-formed entries of one evidence object's `leftOut`, or [] when there are none. */
export function narrowLeftOut(raw: unknown): LeftOutByDefault[] {
  if (!Array.isArray(raw)) return [];
  return raw.map(narrowEntry).filter((e): e is LeftOutByDefault => e !== null);
}

/** The entries of ONE stored row, by rules 1 to 3: [] for a row that did not produce a result. */
export function leftOutOfRow(row: { success?: unknown; skipped?: unknown; skipReason?: unknown; evidence?: unknown }): LeftOutByDefault[] {
  if (!rowProducedResult(row)) return [];
  const evidence = row.evidence && typeof row.evidence === 'object' ? (row.evidence as Record<string, unknown>) : null;
  return narrowLeftOut(evidence?.leftOut);
}

/**
 * Every left-out entry of a scan, in the order the rows were stored, each with
 * its scanner, from the rows that produced a result (rule 1).
 */
export function leftOutRowsOf(scannersExecuted: unknown): LeftOutRow[] {
  return leftOutRowsAndDropsOf(scannersExecuted).rows;
}

/**
 * {@link leftOutRowsOf}, plus how many stored entries {@link narrowLeftOut}
 * dropped as malformed, per scanner (in stored order; only scanners that had a
 * drop). A `leftOut` that is present but not a list counts as one dropped entry.
 * The signed attestation (v3) attests these counts, so a drop is never silent.
 */
export function leftOutRowsAndDropsOf(scannersExecuted: unknown): {
  rows: LeftOutRow[];
  dropped: Array<{ scanner: string; entries: number }>;
} {
  const parsed = typeof scannersExecuted === 'string' ? safeParse(scannersExecuted) : scannersExecuted;
  const rows: LeftOutRow[] = [];
  const dropped: Array<{ scanner: string; entries: number }> = [];
  if (!Array.isArray(parsed)) return { rows, dropped };
  for (const s of parsed) {
    if (!s || typeof s !== 'object') continue;
    const r = s as Record<string, unknown>;
    if (typeof r.scanner !== 'string' || !r.scanner || !rowProducedResult(r)) continue;
    const evidence = r.evidence && typeof r.evidence === 'object' ? (r.evidence as Record<string, unknown>) : null;
    const raw = evidence?.leftOut;
    const kept = narrowLeftOut(raw);
    for (const entry of kept) rows.push({ scanner: r.scanner, ...entry });
    const lost = Array.isArray(raw) ? raw.length - kept.length : raw === undefined || raw === null ? 0 : 1;
    if (lost > 0) dropped.push({ scanner: r.scanner, entries: lost });
  }
  return { rows, dropped };
}

/** "12 files", "at least 12 files", "at most 3 fingerprints", or "not counted". */
export function formatLeftOutCount(entry: Pick<LeftOutByDefault, 'count' | 'unit' | 'countKind'>): string {
  if (entry.count === null) return 'not counted';
  const n = `${entry.count} ${entry.unit}`;
  switch (entry.countKind) {
    case 'lower-bound': return `at least ${n}`;
    case 'partial': return `at least ${n} (only part counted)`;
    case 'upper-bound': return `at most ${n}`;
    default: return n;
  }
}

function safeParse(text: string): unknown {
  try { return JSON.parse(text); } catch { return null; }
}
