/**
 * What a scan left out by default, shaped for the SIGNED predicate (v3).
 *
 * Owner's ruling 2026-11-15: the signed attestation carries the "left out by
 * default" list (rule, count, source), so a verifier of the attestation sees
 * what the scan skipped by default as well as its findings and score.
 *
 * Read from the same stored `scans.scanners_executed` rows, through the same
 * narrowing, as the scan API, the reports and the dashboard
 * (`reports/left-out-rows.ts`), so the signed list cannot disagree with what
 * those show for the same scan.
 */
import { sql } from 'drizzle-orm';
import { db } from '../../db/client.js';
import { createLogger } from '../../utils/logger.js';
import { leftOutRowsAndDropsOf } from '../reports/left-out-rows.js';
import { DEFAULT_EXCLUSION_REASON_PREFIX } from '../scanners/left-out.js';
import type {
  AttestedDefaultExclusionDismissal,
  AttestedLeftOut,
  AttestedLeftOutEntry,
} from './attestation.js';

const logger = createLogger('attested-left-out');

/** The stored row the queue writes on every completed scan since 0.2.2 (scan.queue.ts `findingIntakeAuditRow`). */
const RECORD_MARKER_ROW = '_finding_intake';

/** Code-unit order, so the result does not depend on locale. */
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
/** `null` (not counted) sorts before every number. */
const cmpCount = (a: number | null, b: number | null): number =>
  a === b ? 0 : a === null ? -1 : b === null ? 1 : a - b;
/** `null` (not counted) sorts before every kind. */
const cmpKind = (a: string | null, b: string | null): number =>
  a === b ? 0 : a === null ? -1 : b === null ? 1 : cmp(a, b);

/**
 * THE ORDER of `leftOut.entries`: scanner, then rule, then unit, source, count
 * and countKind. Total over the attested fields, so two entries compare equal
 * only when they are identical and the sorted list is the same whatever order
 * the scanners finished in.
 */
export function compareAttestedLeftOutEntries(a: AttestedLeftOutEntry, b: AttestedLeftOutEntry): number {
  return cmp(a.scanner, b.scanner) || cmp(a.rule, b.rule) || cmp(a.unit, b.unit)
    || cmp(a.source, b.source) || cmpCount(a.count, b.count) || cmpKind(a.countKind, b.countKind);
}

/**
 * Project a scan's stored `scanners_executed` (JSONB value, or its JSON text)
 * and its default-exclusion dismissals onto the predicate's `leftOut` section.
 *
 * Field by field: `what`, `why` and `examples` are not carried (see
 * `AttestedLeftOutEntry`); `countKind` is, always (`exact` for a number stored
 * without one, `null` for no number). The rows read, the entries kept and the
 * count read from each are `leftOutRowsAndDropsOf`'s (reports/left-out-rows.ts,
 * the one reader), so this list is what the scan API and the reports show.
 */
export function toAttestedLeftOut(
  scannersExecuted: unknown,
  dismissedByDefaultRule: AttestedDefaultExclusionDismissal[] | null,
): AttestedLeftOut {
  const parsed = typeof scannersExecuted === 'string' ? safeParse(scannersExecuted) : scannersExecuted;
  const recorded = Array.isArray(parsed)
    && parsed.some((r) => !!r && typeof r === 'object' && (r as { scanner?: unknown }).scanner === RECORD_MARKER_ROW);
  const { rows, dropped } = leftOutRowsAndDropsOf(parsed);
  const entries = rows
    .map((r): AttestedLeftOutEntry => ({
      scanner: r.scanner, rule: r.rule, count: r.count,
      countKind: r.count === null ? null : r.countKind ?? 'exact',
      unit: r.unit, source: r.source,
    }))
    .sort(compareAttestedLeftOutEntries);
  const malformedDropped = [...dropped].sort((a, b) => cmp(a.scanner, b.scanner) || a.entries - b.entries);
  return {
    recorded,
    entries,
    malformedDropped,
    dismissedByDefaultRule: dismissedByDefaultRule === null
      ? null
      : [...dismissedByDefaultRule].sort((a, b) => cmp(a.scanner, b.scanner) || cmp(a.rule, b.rule) || a.findings - b.findings),
  };
}

/**
 * How many findings of `scanId` are stored dismissed by a default rule, per
 * scanner and rule. "Dismissed" is the disposition set the reports use
 * (`fixed`, `ignored`, `false_positive`, `deferred`: reports/disposition-data.ts);
 * "by a default rule" is the finding's own mark, `metadata.defaultExclusion`
 * (left-out.ts withDefaultExclusion), which the queue stores on the row whatever
 * reason it writes; or, for a row with no mark, the reason prefix the queue
 * writes for an exclusion (`[Auto] Default exclusion `). Matching on the reason
 * alone missed the rows the queue stores with a carried-forward reason
 * (`[Auto] Carried forward from scan ...`, scan.queue.ts dispositionAtInsert):
 * a default-exclusion finding matching an earlier scan's dismissal keeps that
 * dismissal's reason and status, and its mark (review claim a, 2026-11-15;
 * tests/integration/attested-left-out.itest.ts). A finding a person re-opened is
 * `open` and is not counted.
 *
 * NEVER THROWS. It runs on the attestation path, which is already non-fatal to
 * the scan, and a failed read must not cost the scan its attestation either:
 * a read that fails, or returns a row it cannot read, yields `null` ("not
 * counted"), which the predicate carries as such, and the reason is logged.
 */
export async function readDefaultExclusionDismissals(scanId: string): Promise<AttestedDefaultExclusionDismissal[] | null> {
  try {
    const result = await db.execute(sql`
      SELECT f.scanner,
             COALESCE(f.metadata->'defaultExclusion'->>'rule', '') AS rule,
             COUNT(*)::int AS findings
      FROM findings f
      WHERE f.scan_id = ${scanId}
        AND f.status IN ('fixed', 'ignored', 'false_positive', 'deferred')
        AND (f.metadata ? 'defaultExclusion' OR f.dismissed_reason LIKE ${DEFAULT_EXCLUSION_REASON_PREFIX + '%'})
      GROUP BY f.scanner, COALESCE(f.metadata->'defaultExclusion'->>'rule', '')
    `);
    const out: AttestedDefaultExclusionDismissal[] = [];
    for (const row of result.rows as Array<Record<string, unknown>>) {
      const findings = typeof row.findings === 'number' ? row.findings : Number(row.findings);
      if (typeof row.scanner !== 'string' || !row.scanner || typeof row.rule !== 'string'
        || !Number.isInteger(findings) || findings < 0) {
        logger.warn({ scanId }, 'Default-exclusion dismissal count returned a row it cannot read; attesting it as not counted');
        return null;
      }
      // A stored reason with the prefix but no rule in the finding's metadata:
      // counted, under a rule id that says so rather than under no rule.
      out.push({ scanner: row.scanner, rule: row.rule || '(rule not recorded)', findings });
    }
    return out;
  } catch (error) {
    logger.warn({ error, scanId }, 'Default-exclusion dismissal count failed; attesting it as not counted');
    return null;
  }
}

function safeParse(text: string): unknown {
  try { return JSON.parse(text); } catch { return null; }
}
