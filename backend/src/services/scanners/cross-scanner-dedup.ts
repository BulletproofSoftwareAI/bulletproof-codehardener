/**
 * Cross-scanner duplicate collapse for SCA findings.
 *
 * grype and trivy both parse the same lockfiles from the same advisory feeds, so
 * an SCA vulnerability that either of them can see is normally reported TWICE.
 * The second copy is not new information; it is the same remediation (bump one
 * package in one lockfile) counted twice against the quality score.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * THE KEY — and why `filePath` is in it
 * ─────────────────────────────────────────────────────────────────────────────
 *   ruleId + purl + scanSource + normalizeFindingPath(filePath)
 *
 * Dropping `filePath` and keying on the purl alone UNDER-counts. A purl carries
 * no workspace qualifier (`pkg:npm/postcss@8.4.31`) and trivy reports
 * `PkgPath: null` for lockfile findings, so the same package at the same version
 * in two different lockfiles produces an identical purl. This repository has six
 * lockfiles (root, backend, cli, dashboard, marketing, sdks/node). Those are two
 * independently-remediable instances — fixing the root lockfile does not fix
 * marketing's — and merging them would mark a genuinely open vulnerability as a
 * duplicate of an unrelated one.
 *
 * The path must be NORMALIZED rather than compared raw, because the two scanners
 * spell the same file differently:
 *
 *   grype  -> `/marketing/package-lock.json`   (rooted at its scan dir)
 *   trivy  -> `marketing/package-lock.json`    (relative Target)
 *
 * `normalizeFindingPath` maps both onto `marketing/package-lock.json`, so
 * cross-scanner dedup still fires, while root-vs-marketing stays distinct.
 *
 * `scanSource` ('filesystem' | 'image') is in the key so a CVE found in the
 * source tree is never merged with the same CVE found inside a container image —
 * those are different artifacts with different remediations.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * A PURL IS REQUIRED
 * ─────────────────────────────────────────────────────────────────────────────
 * Rows without a purl are never grouped, never surveyed, never touched. This is
 * load-bearing, not an optimization: trivy's license findings carry no purl, and
 * that absence is the only thing stopping 406 `LICENSE-MIT` rows from collapsing
 * into a single row and silently returning ~81 points of penalty (4·√406).
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHAT HAPPENS TO THE LOSER
 * ─────────────────────────────────────────────────────────────────────────────
 * Status becomes `false_positive` — the only value in the `findings.status` CHECK
 * constraint that means "present but not counted", and the same value the
 * `llm-triage` stage already uses for its own cross-scanner duplicates. No
 * migration, no new status value.
 *
 * `false_positive` is a STORAGE detail and a lie if read literally, so the truth
 * lives in two places that presentation code reads instead:
 *   - `dismissed_reason` = `[Auto] duplicate of <scanner> finding <ruleId>`
 *   - `metadata.dedup.verdict` = `'duplicate'`
 * Reports render these as "Duplicates", never as "False Positives", and SARIF
 * exports them as `underReview` rather than `accepted`.
 *
 * Survivor selection is deterministic because an attestation is signed over the
 * resulting finding set: highest severity, then fix-available, then
 * lexicographically-first scanner name. Never insertion order, never a
 * database-dependent ordering.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * RECOMPUTED EVERY SCAN — NEVER INHERITED
 * ─────────────────────────────────────────────────────────────────────────────
 * See `batchGetPriorDismissedStatuses` in scan.queue.ts. Auto-dedup dismissals
 * are explicitly excluded from the prior-dismissal carry-forward. If they were
 * inherited, a profile containing trivy but not grype (`quick`) would insert the
 * trivy row pre-dismissed with no grype row left to survive, and the CVE would
 * disappear permanently behind a green score.
 */

import { sql } from 'drizzle-orm';
import { db } from '../../db/client.js';
import { createLogger } from '../../utils/logger.js';
import type { Severity } from '../../types/index.js';
import { DUPLICATE_REASON_PREFIX } from '../assurance/dismissal-reasons.js';

const logger = createLogger('cross-scanner-dedup');

/** Prefix every auto-dedup dismissal reason starts with. Matched by SQL and by report code. */
export const DEDUP_REASON_PREFIX = DUPLICATE_REASON_PREFIX;

/** Scanners whose SCA findings participate in cross-scanner dedup. */
export const DEDUP_SCANNERS: readonly string[] = ['grype', 'trivy'];

/**
 * Separator joining the four key components.
 *
 * NUL, written as an escape — never as a literal control byte in this source
 * file, which would make git treat the whole module as binary and silently
 * un-reviewable. A NUL is used rather than a space or a colon because it is the
 * one byte that cannot occur in a POSIX path, a purl, or a rule id, so no
 * combination of components can be re-partitioned into a different but equal
 * key (`a|b` + `c` vs `a` + `b|c`).
 */
const KEY_SEPARATOR = '\u0000';

const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface DedupCandidate {
  id: string;
  scanner: string;
  ruleId: string | null;
  severity: string;
  filePath: string | null;
  fixAvailable: boolean;
  purl: string | null;
  scanSource: string | null;
}

export interface DedupDecision {
  key: string;
  survivor: DedupCandidate;
  losers: DedupCandidate[];
}

/**
 * Reduce a scanner-reported path to a single comparable form.
 *
 * Strips a `/scan-target/` prefix and then any remaining leading slash, so
 * grype's `/marketing/package-lock.json` and trivy's `marketing/package-lock.json`
 * compare equal while `package-lock.json` (root) stays distinct from
 * `marketing/package-lock.json`.
 */
export function normalizeFindingPath(p: string | null | undefined): string {
  return (p ?? '').replace(/^\/scan-target\//, '').replace(/^\//, '');
}

/**
 * Build the grouping key, or `null` when the row must not participate.
 *
 * Returns `null` without a purl or without a ruleId. Callers MUST treat `null`
 * as "leave this row completely alone".
 */
export function buildDedupKey(c: DedupCandidate): string | null {
  if (!c.purl || !c.ruleId) return null;
  return [c.ruleId, c.purl, c.scanSource ?? '', normalizeFindingPath(c.filePath)].join(KEY_SEPARATOR);
}

/**
 * Pick the survivor of a duplicate group deterministically.
 *
 * Order: highest severity, then fix-available, then lexicographically-first
 * scanner, then lexicographically-first id. The final id tie-break exists so the
 * result is total even if one scanner somehow emits two identical rows — an
 * attestation signed over a non-deterministic finding set is not reproducible.
 */
export function chooseSurvivor(group: DedupCandidate[]): DedupCandidate {
  return [...group].sort((a, b) => {
    const sev = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
    if (sev !== 0) return sev;
    const fix = Number(b.fixAvailable) - Number(a.fixAvailable);
    if (fix !== 0) return fix;
    const scanner = a.scanner.localeCompare(b.scanner);
    if (scanner !== 0) return scanner;
    return a.id.localeCompare(b.id);
  })[0]!;
}

/**
 * Group candidates and decide survivors. Pure — no I/O, so the numbers in the
 * tests are the numbers the queue acts on.
 *
 * Rows with no dedup key, and groups of one, produce no decision at all.
 */
export function planDedup(candidates: DedupCandidate[]): DedupDecision[] {
  const groups = new Map<string, DedupCandidate[]>();
  for (const c of candidates) {
    const key = buildDedupKey(c);
    if (key === null) continue;
    const bucket = groups.get(key);
    if (bucket) bucket.push(c);
    else groups.set(key, [c]);
  }

  const decisions: DedupDecision[] = [];
  for (const [key, group] of groups) {
    if (group.length < 2) continue;
    // Only collapse rows that actually came from different scanners. Two rows
    // from the SAME scanner sharing a key are already handled by the in-scan
    // dedup in scan.queue.ts; treating them here would be a second, differently
    // -keyed opinion on the same question.
    if (new Set(group.map((g) => g.scanner)).size < 2) continue;
    const survivor = chooseSurvivor(group);
    decisions.push({ key, survivor, losers: group.filter((g) => g.id !== survivor.id) });
  }
  // Stable output ordering for reproducible logs and attestations.
  decisions.sort((a, b) => a.key.localeCompare(b.key));
  return decisions;
}

/** Render the dismissal reason stored on a loser. */
export function dedupReason(survivor: DedupCandidate): string {
  return `${DEDUP_REASON_PREFIX}${survivor.scanner} finding ${survivor.ruleId ?? 'unknown'}`;
}

/** True when a dismissal reason marks an auto-dedup loser rather than a real dismissal. */
export function isDedupReason(reason: string | null | undefined): boolean {
  return typeof reason === 'string' && reason.startsWith(DEDUP_REASON_PREFIX);
}

export interface DedupResult {
  /** Groups collapsed. */
  groups: number;
  /** Rows demoted to duplicate. */
  duplicates: number;
}

/**
 * Collapse cross-scanner SCA duplicates for one scan.
 *
 * Considers only `open` rows from {@link DEDUP_SCANNERS}: a row a human or a
 * suppression rule already dismissed is not ours to relabel, and re-labelling it
 * would overwrite a real audit reason with a dedup reason.
 */
export async function applyCrossScannerDedup(scanId: string): Promise<DedupResult> {
  // `IN (${sql.join(...)})`, not `= ANY(${array})`. Drizzle expands a JS array in
  // a template hole into a comma-separated PLACEHOLDER LIST — `ANY(($2, $3))` —
  // which Postgres rejects with 42809 "op ANY/ALL (array) requires array on right
  // side". The unit suite mocks db/client.js and cannot see this; the
  // PostgreSQL-backed integration suite caught it on the first run.
  const scannerList = sql.join(
    DEDUP_SCANNERS.map((s) => sql`${s}`),
    sql`, `,
  );
  const rows = await db.execute(sql`
    SELECT id, scanner, rule_id, severity, file_path, fix_available, metadata
    FROM findings
    WHERE scan_id = ${scanId}
      AND status = 'open'
      AND scanner IN (${scannerList})
  `);

  const candidates: DedupCandidate[] = (rows.rows as Array<Record<string, unknown>>).map((r) => {
    const meta = (typeof r.metadata === 'string' ? safeParse(r.metadata) : r.metadata) as
      | Record<string, unknown>
      | null;
    const purl = meta?.purl;
    const scanSource = meta?.scanSource;
    return {
      id: r.id as string,
      scanner: r.scanner as string,
      ruleId: (r.rule_id as string | null) ?? null,
      severity: (r.severity as string) ?? 'info',
      filePath: (r.file_path as string | null) ?? null,
      fixAvailable: r.fix_available === true,
      purl: typeof purl === 'string' && purl.length > 0 ? purl : null,
      scanSource: typeof scanSource === 'string' ? scanSource : null,
    };
  });

  const decisions = planDedup(candidates);
  if (decisions.length === 0) return { groups: 0, duplicates: 0 };

  let duplicates = 0;
  for (const decision of decisions) {
    const reason = dedupReason(decision.survivor);
    for (const loser of decision.losers) {
      await db.execute(sql`
        UPDATE findings
        SET status = 'false_positive',
            dismissed_reason = ${reason},
            dismissed_at = NOW(),
            metadata = COALESCE(metadata, '{}'::jsonb) || ${JSON.stringify({
              dedup: {
                verdict: 'duplicate',
                survivorFindingId: decision.survivor.id,
                survivorScanner: decision.survivor.scanner,
              },
            })}::jsonb
        WHERE id = ${loser.id}
      `);
      duplicates++;
    }

    await db.execute(sql`
      UPDATE findings
      SET metadata = COALESCE(metadata, '{}'::jsonb) || ${JSON.stringify({
        dedup: {
          verdict: 'primary',
          duplicateFindingIds: decision.losers.map((l) => l.id),
        },
      })}::jsonb
      WHERE id = ${decision.survivor.id}
    `);
  }

  logger.info({ scanId, groups: decisions.length, duplicates }, 'Cross-scanner SCA duplicates collapsed');
  return { groups: decisions.length, duplicates };
}

function safeParse(s: string): Record<string, unknown> | null {
  try {
    return JSON.parse(s) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** Re-exported for callers that need the severity ordering used by chooseSurvivor. */
export type { Severity };
