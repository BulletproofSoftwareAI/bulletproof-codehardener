import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import {
  classifyScannerEntry,
  qualityLevelForScore,
  type CoverageAssessment,
  type CoverageGap,
  type CoverageTier,
  type CoverageWithPersistedVerdict,
} from './quality-score.js';
// REQ-SB-031 AC-003 (B5). The FLEET and the per-profile membership list are
// defined in exactly one place — `PROFILE_SCANNERS` in the pipeline, as operator
// ruling Q4 demanded ("define the expected core set per profile explicitly and in
// one place, adjacent to PROFILE_SCANNERS. Do not infer it.") — and the rows are
// built by exactly one function. This module reuses BOTH rather than re-deriving
// either, so a read-path synthesis can never disagree with what a live scan of
// the same profile would have written.
import { PROFILE_SCANNERS, profileExclusionResults } from '../scanners/pipeline.js';
import type { QualityLevel, ScannerCoverageEntry } from '../../types/index.js';
import type {
  AttestedAnalyzer,
  AttestedCoverage,
  AttestedTransport,
} from './attestation.js';

/**
 * Loading a scan's real scanner coverage out of the database (REQ-SB-SEC-072).
 *
 * `calculateQualityScore` requires coverage. The scan pipeline has it in memory;
 * every OTHER caller has to read it back from `scans.scanners_executed`, which
 * is where the pipeline persisted it. This module exists so those callers pass
 * the scan's ACTUAL coverage rather than reaching for the not-evaluated sentinel
 * — the sentinel is a last resort, not a convenience.
 *
 * These helpers deliberately return `[]` rather than the sentinel when a scan
 * has no recorded coverage. An empty array is FAIL-CLOSED in
 * `calculateQualityScore` ("no analyzer ran at all", ceiling 600); the sentinel
 * is fail-open. A scan row that exists but recorded no scanners is a scan we
 * cannot vouch for, so it gets the fail-closed reading.
 */

/** Shape of one `scans.scanners_executed` element, as persisted by the pipeline. */
interface PersistedScannerEntry {
  scanner?: unknown;
  success?: unknown;
  skipped?: unknown;
  skipReason?: unknown;
  error?: unknown;
  findings?: unknown;
  duration?: unknown;
  evidence?: unknown;
}

/**
 * Narrow persisted JSONB into `ScannerCoverageEntry[]`.
 *
 * The column is JSONB, so its contents are whatever some past version of the
 * pipeline wrote — it is NOT typed by the compiler. Anything that is not a
 * recognisable entry is dropped rather than coerced, and a row missing
 * `success` is read as `success: false` (fail-closed), never as a success.
 * The pseudo-scanner rows the pipeline injects for audit evidence
 * (`_file_inventory` and friends) are excluded: they are not analyzers, and
 * counting them as coverage would inflate it.
 *
 * @param profile The scan's stored `scans.profile`, when the caller has the row
 *   in hand. Supplying it enables the REQ-SB-031 read-path synthesis — see
 *   {@link synthesizeProfileExclusions}. Omitting it is not a bug and is not
 *   fail-open: a caller with no profile evidence (the n8n import route posts a
 *   client-supplied result array that was never scoped by one of our profiles)
 *   MUST NOT have profile exclusions attributed to it.
 */
export function toCoverageEntries(raw: unknown, profile?: unknown): ScannerCoverageEntry[] {
  if (!Array.isArray(raw)) return [];

  const entries: ScannerCoverageEntry[] = [];
  for (const item of raw as PersistedScannerEntry[]) {
    if (!item || typeof item !== 'object') continue;
    const scanner = item.scanner;
    if (typeof scanner !== 'string' || scanner.length === 0) continue;
    if (scanner.startsWith('_')) continue; // pseudo-scanner audit row, not an analyzer

    entries.push({
      scanner,
      success: item.success === true,
      skipped: item.skipped === true,
      skipReason: typeof item.skipReason === 'string' ? item.skipReason : null,
      error: typeof item.error === 'string' ? item.error : null,
      // REQ-SB-061: the measured file count travels with the entry, so the scorer
      // reads the same coverage facts here as it does in the pipeline. Narrowed to
      // the two keys the rule consults; anything else in the persisted evidence is
      // audit detail the scorer has no business seeing. A non-object evidence value
      // becomes `null` — not measured — rather than being passed through.
      evidence: narrowCoverageEvidence(item.evidence),
    });
  }
  return synthesizeProfileExclusions(entries, profile);
}

/**
 * REQ-SB-031 AC-003, residual B5 — the rows a PRE-REQ-SB-031 scan never wrote.
 *
 * ── The residual ────────────────────────────────────────────────────────────
 * REQ-SB-031 fixed the WRITE side: `pipeline.ts:profileExclusionResults` now
 * appends one `not_in_profile` row per fleet analyzer the running profile did not
 * dispatch, those rows persist into `scans.scanners_executed`, and every read path
 * inherits the resulting 899 ceiling with no call-site change. Rows persisted
 * BEFORE that commit have no such entries. `classifyCoverage` therefore finds zero
 * gaps in them and `assessCoverage` returns "Full coverage … No ceiling applied",
 * so the live `fa535798` shape (`standard`, 12 of 69 analyzers, zero `llm-*` rows)
 * still recomputes to 1000 / excellent on every read — the exact
 * `silent_under_scan_reported_as_clean` reading AC-003 exists to make
 * inexpressible. Absence of a row still reads as a row that ran clean, for the
 * whole population of scans that predates the fix.
 *
 * ── Synthesis, not a backfill ───────────────────────────────────────────────
 * The alternative was a migration rewriting `scanners_executed` for historical
 * rows. Rejected, and not merely because synthesis is reversible: that column is
 * the INPUT to `toAttestedAnalyzers`, i.e. to the SIGNED attestation predicate for
 * those scans. Appending rows to it would leave every affected scan's stored
 * signature disagreeing with its own re-derived payload — manufacturing an
 * integrity failure in the audit record in order to fix a display defect. History
 * is evidence. It is read differently here; it is not edited.
 *
 * ── One definition, reused ──────────────────────────────────────────────────
 * The fleet and the per-profile membership are `PROFILE_SCANNERS`, and the rows
 * are built by `profileExclusionResults` — the pipeline's own, called here with
 * the same arguments the pipeline passes (`assessed` = the scanners that actually
 * carry a row). No second copy of the core set exists to drift, per operator
 * ruling Q4's builder note. What a pre-031 row synthesizes to is therefore, by
 * construction, what a fresh scan of the same profile would have persisted.
 *
 * ── The three gates, and why each is fail-closed ────────────────────────────
 *  1. NO ENTRIES → unchanged. An empty entry set is already the maximal reading
 *     ("no analyzer ran at all", ceiling 600). Adding supporting-tier rows to it
 *     would RAISE the ceiling to 899 — a synthesis that improved a score. The
 *     only direction this function is permitted to move a score is down.
 *  2. A `not_in_profile` ROW ALREADY PRESENT → unchanged. The idempotency gate.
 *     Evaluated AFTER the builder runs, because the reason string it compares
 *     against is taken from the builder's own output rather than from a second
 *     copy of the constant. Behaviour is identical either way — a post-fix row
 *     whose fleet is complete yields no synthetic rows at gate 4 regardless.
 *     MEASURED, not assumed: simple doubling is already impossible without it,
 *     because `profileExclusionResults` subtracts `assessed` from the fleet and a
 *     post-fix row names every fleet analyzer between its real and its excluded
 *     rows — deleting this line does not turn any doubling test red. What it
 *     actually buys is the case that IS reachable: a post-fix row written when
 *     the fleet was SMALLER. Ungated, today's longer `PROFILE_SCANNERS.full`
 *     would top that row up with analyzers that did not exist when it ran,
 *     re-scoring history against a fleet it was never measured against. A row
 *     that has already declared its own exclusions is authoritative about them.
 *  3. NO RECOGNISED PROFILE → unchanged. `not_in_profile` is a CLAIM — that this
 *     analyzer was excluded by a profile the operator chose — and the stored
 *     `scans.profile` column is the only evidence for it. Inferring the claim
 *     from absence alone would also fire on `n8n-hooks.routes.ts`, whose entries
 *     are a client-POSTED result array that no profile of ours ever scoped;
 *     every such import would acquire ~66 fabricated profile exclusions.
 *
 * A `full`-profile row needs no fourth gate: `profileExclusionResults` returns []
 * when every fleet analyzer is accounted for, so a clean `full` scan keeps 1000
 * through the ordinary path rather than through a special case.
 *
 * ── What is NOT recoverable on the read path ────────────────────────────────
 * Two things, stated rather than left to be discovered:
 *  - `ScannerCoverageEntry` has no `skipHint` field, so the per-row hint that
 *    NAMES the profile ("… is not in the 'standard' profile …") is built by the
 *    reused function and then dropped in the mapping below. The profile name
 *    reaches the score path only as the ruling it implies — the pinned
 *    `supporting` tier — never as prose. The dashboard's Scanner Coverage panel
 *    reads `scanners_executed` directly and is unaffected either way: these rows
 *    are scoring inputs, never persisted.
 *  - The SELECTION MODE is not stored. `profileExclusionResults` is therefore
 *    called with `'profile'`, which is right for the profile-scoped population
 *    this gate admits, but a historical scan that passed an explicit scanner list
 *    while carrying the column's `'standard'` default will have its exclusions
 *    described as profile exclusions. That affects the discarded hint only, never
 *    the reason, the tier or the score.
 */
export function synthesizeProfileExclusions(
  entries: ScannerCoverageEntry[],
  profile: unknown
): ScannerCoverageEntry[] {
  if (entries.length === 0) return entries;                                      // gate 1
  if (typeof profile !== 'string' || !PROFILE_SCANNERS[profile]) return entries;  // gate 3

  const synthetic = profileExclusionResults(
    profile,
    'profile',
    entries.map((e) => e.scanner)
  );
  if (synthetic.length === 0) return entries;

  // The reason is read off the builder's own output rather than imported or
  // written out here. `gapTier` pins that exact string to `supporting` (899) and
  // `coverageGapPenalty` excludes that exact string from the count penalty, so a
  // second copy free to drift would silently re-price these rows at their own
  // tier (600 for opengrep) and start counting them. Taking it from the row that
  // is being synthesized makes drift impossible rather than merely unlikely.
  const reason = synthetic[0]?.skipReason ?? null;
  if (reason === null) return entries; // a builder that stopped naming a reason
  if (entries.some((e) => e.skipReason === reason)) return entries;              // gate 2

  return [
    ...entries,
    ...synthetic.map((row) => ({
      scanner: row.scanner,
      // Mirrors the persisted shape exactly: nothing errored — the analyzer was
      // never asked to run — so `success: true` / `skipped: true`.
      success: true,
      skipped: true,
      skipReason: reason,
      error: null,
      // Never measured anything, so never a measurement. `null` keeps these rows
      // invisible to `assessZeroCoverage` (REQ-SB-061) and neutral to the
      // pre-coverage vintage marker, both of which key on `evidence`.
      evidence: null,
    })),
  ];
}

/**
 * Narrow persisted `evidence` down to the coverage facts. Anything unrecognisable
 * yields `null` ("not measured"), never a fabricated count.
 *
 * `coverageSource` is copied only when it is a string; the classifier then demands
 * the exact value `'scanner'`, so a row with no provenance marker stays not-measured
 * exactly as REQ-SB-067 requires.
 */
function narrowCoverageEvidence(
  raw: unknown
): { filesAnalyzed?: number | null; coverageSource?: string } | null {
  if (!raw || typeof raw !== 'object') return null;
  const e = raw as Record<string, unknown>;
  return {
    filesAnalyzed: typeof e.filesAnalyzed === 'number' ? e.filesAnalyzed : null,
    ...(typeof e.coverageSource === 'string' ? { coverageSource: e.coverageSource } : {}),
  };
}

/**
 * Coverage for ONE scan, read from `scans.scanners_executed` AND
 * `scans.coverage_assessment`.
 *
 * A scan id that matches no row yields no entries and no persisted assessment —
 * fail-closed, per the module note.
 *
 * REQ-SB-061. The second column is why the return type is no longer a bare array.
 * `toCoverageEntries` strips the `_file_inventory` pseudo-row, which is the
 * denominator the 0-of-N hard-FAIL rule needs, so a score recomputed from entries
 * alone can NEVER reproduce that verdict — and the three callers of this function
 * that `UPDATE scans.score` would therefore overwrite a stored 0 with 1000 on the
 * first dismissed finding. Carrying the persisted assessment fixes all of them
 * HERE, at the read, rather than requiring each call site to remember; see
 * {@link CoverageWithPersistedVerdict}.
 *
 * The value is accepted directly by `calculateQualityScore`, so every existing
 * call site keeps working unchanged.
 */
export async function loadScanCoverage(scanId: string): Promise<CoverageWithPersistedVerdict> {
  const result = await db.execute(sql`
    SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ${scanId}
  `);
  const row = result.rows[0] as Record<string, unknown> | undefined;
  return {
    // REQ-SB-031 AC-003 (B5). The third column is why: a row persisted before the
    // pipeline emitted `not_in_profile` rows carries none, and without the profile
    // there is no evidence from which to read the exclusions back. See
    // {@link synthesizeProfileExclusions}.
    entries: toCoverageEntries(row?.scanners_executed, row?.profile),
    persisted: [toPersistedCoverageAssessment(row?.coverage_assessment)],
    // Operator ratification 2026-08-17. The FOURTH column, and the reason is the
    // same one that made this function return more than a bare array: a verdict the
    // entries cannot reproduce has to be CARRIED. `coverage_assessment` records
    // REQ-SB-061's file-count verdict; it has never recorded Q22's
    // `terminalVerdictForUnassessedScan`, which is a statement about analyzer
    // OUTCOMES and lives in `scans.quality_level`. Three recompute paths read
    // coverage through this function and then wrote a graded band over that stored
    // terminal one — `findings.controller` (triage/dismiss), `mcp/server`
    // (`codehardener_dismiss`) and `projects.controller.getProjectStats` (`ch score`)
    // — so dismissing one finding turned a hard-failed scan green, CI gate included.
    // Fixing it HERE, at the read, means none of those three call sites changes and
    // no future one has to remember. A row that matches nothing yields `undefined`,
    // which is not the terminal verdict and so asserts nothing either way.
    storedVerdicts: [row?.quality_level],
  };
}

const COVERAGE_TIERS: ReadonlySet<CoverageTier> = new Set(['deep', 'core', 'supporting']);
const COVERAGE_GAP_KINDS: ReadonlySet<CoverageGap['kind']> = new Set(['errored', 'gap', 'ambiguous']);

/**
 * Narrow one element of a persisted `CoverageAssessment.gaps` array.
 *
 * Same fail-closed contract as {@link toCoverageEntries}: a gap row missing a
 * required field, or carrying a `tier`/`kind` this build does not recognise
 * (e.g. written by a future version), is dropped rather than guessed at. A
 * dropped gap can only ever make the read-path assessment look BETTER than the
 * one that was actually attested, never worse — see the caller for why that
 * direction is closed off separately.
 */
function toCoverageGap(raw: unknown): CoverageGap | null {
  if (!raw || typeof raw !== 'object') return null;
  const g = raw as Record<string, unknown>;
  if (typeof g.scanner !== 'string' || g.scanner.length === 0) return null;
  if (typeof g.reason !== 'string') return null;
  if (typeof g.tier !== 'string' || !COVERAGE_TIERS.has(g.tier as CoverageTier)) return null;
  if (typeof g.kind !== 'string' || !COVERAGE_GAP_KINDS.has(g.kind as CoverageGap['kind'])) return null;
  return { scanner: g.scanner, reason: g.reason, tier: g.tier as CoverageTier, kind: g.kind as CoverageGap['kind'] };
}

/**
 * Narrow `scans.coverage_assessment` (REQ-SB-063) into a {@link CoverageAssessment}.
 *
 * This is the READ side of the write path in `scan.queue.ts`, which persists
 * `calculateQualityScore`'s own `coverage` result verbatim. Reading it back
 * therefore does not recompute anything — it is the SAME reading that ceilinged
 * the score and was signed into the attestation for that scan, which is the
 * whole point of persisting it (INC-E: one reading, not a fourth chance to
 * disagree with the other three).
 *
 * Returns `null`, never a fabricated assessment, when the column is absent or
 * malformed:
 *   - `null` column value        — the row predates migration 026, or the write
 *                                  failed and left the row without one.
 *   - present but not an object  — defensive; the column is JSONB and nothing
 *                                  in the schema stops a hand edit.
 *   - `evaluated` not boolean, or the numeric/string fields missing their
 *     expected type — treated as unusable rather than coerced, so a caller
 *     cannot be handed a "coverage" object assembled from garbage.
 *
 * Callers MUST fall back to the pre-026 read path (parsing `scanners_executed`
 * via {@link toCoverageEntries}) on `null` — NEVER to a hand-built "full
 * coverage" default. NFR-SB-C005 is unconditional: a row with no coverage data
 * renders as UNKNOWN coverage, never as clean.
 *
 * `gaps` is narrowed leniently relative to the rest of the object: an
 * individual malformed gap entry is dropped (via {@link toCoverageGap}) rather
 * than invalidating the whole assessment. `gapCount` is read from the persisted
 * scalar rather than re-derived from the (possibly shortened) `gaps` array, so
 * the count and the ceiling it justified stay intact even when one gap's shape
 * could not be parsed — only the itemised detail list may come back shorter.
 */
export function toPersistedCoverageAssessment(raw: unknown): CoverageAssessment | null {
  if (!raw || typeof raw !== 'object') return null;
  const a = raw as Record<string, unknown>;

  if (typeof a.evaluated !== 'boolean') return null;
  if (typeof a.totalScanners !== 'number') return null;
  if (typeof a.executedCount !== 'number') return null;
  if (typeof a.notApplicableCount !== 'number') return null;
  if (typeof a.gapCount !== 'number') return null;
  if (!Array.isArray(a.gaps)) return null;
  if (a.ceiling !== null && typeof a.ceiling !== 'number') return null;
  if (typeof a.ceilingApplied !== 'boolean') return null;
  if (typeof a.scoreBeforeCeiling !== 'number') return null;
  if (typeof a.explanation !== 'string') return null;

  return {
    evaluated: a.evaluated,
    totalScanners: a.totalScanners,
    executedCount: a.executedCount,
    notApplicableCount: a.notApplicableCount,
    gapCount: a.gapCount,
    gaps: a.gaps.map(toCoverageGap).filter((g): g is CoverageGap => g !== null),
    ceiling: a.ceiling as number | null,
    ceilingApplied: a.ceilingApplied,
    scoreBeforeCeiling: a.scoreBeforeCeiling,
    explanation: a.explanation,
    // REQ-SB-061. Narrowed leniently, unlike the fields above: rows written before
    // this flag existed simply do not carry it, and a missing flag is not evidence
    // of zero coverage. It is read as `true` only when the persisted value says so —
    // never inferred from `ceiling === 0`, because that would let any future ceiling
    // of 0 masquerade as this specific verdict. Absence reads false; the ceiling and
    // explanation that were persisted alongside it still carry the cap either way.
    zeroCoverage: a.zeroCoverage === true,
  };
}

/**
 * Combine several scans' raw `scanners_executed` values into ONE coverage set
 * for a rollup score (a project total, an account-wide dashboard figure) whose
 * finding counts are drawn from several scans at once.
 *
 * Concatenation is the right combinator because `calculateQualityScore` resolves
 * gaps by WORST TIER, not by count: a rollup therefore inherits the worst
 * coverage gap of any scan feeding it, which is the only reading that stops a
 * rollup printing a healthier number than one of its own constituents. The gap
 * COUNT in the resulting assessment is portfolio-wide and may name the same
 * scanner more than once; the ceiling it produces is unaffected by that.
 *
 * FAIL-CLOSED on an unassessable constituent. A scan that recorded NO analyzer
 * coverage at all contributes zero entries, and zero entries are INVISIBLE to
 * concatenation — so a single such scan would otherwise let the rollup score as
 * though that scan were perfectly covered. That is the exact fail-open shape
 * this requirement exists to remove, so it collapses the whole set to `[]`,
 * which `calculateQualityScore` reads as "no analyzer ran at all" (ceiling 600).
 * Callers must therefore pass only scans that are EXPECTED to have coverage
 * (i.e. completed ones); a queued scan is not evidence of a coverage gap.
 */
export function combineScanCoverage(
  perScanRaw: readonly unknown[],
  perScanProfile?: readonly unknown[]
): ScannerCoverageEntry[] {
  const combined: ScannerCoverageEntry[] = [];
  for (const [i, raw] of perScanRaw.entries()) {
    // REQ-SB-031 AC-003 (B5). Index-aligned with `perScanRaw`, and OPTIONAL: a
    // caller that cannot name each constituent's profile (dashboard.controller
    // aggregates `scanners_executed` alone via `jsonb_agg`) passes nothing and
    // gets today's reading, rather than having one scan's profile attributed to
    // another's entries.
    const entries = toCoverageEntries(raw, perScanProfile?.[i]);
    if (entries.length === 0) return []; // unassessable constituent → maximal gap
    combined.push(...entries);
  }
  return combined;
}

/**
 * Coverage for a SET of completed scans. See {@link combineScanCoverage} for the
 * combination rule and its fail-closed behaviour.
 */
export async function loadCoverageForScans(
  scanIds: readonly string[]
): Promise<CoverageWithPersistedVerdict> {
  if (scanIds.length === 0) return { entries: [], persisted: [] };

  const result = await db.execute(sql`
    SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(${scanIds}::uuid[])
  `);
  const rows = result.rows as Record<string, unknown>[];
  // REQ-SB-061, INT-004. Every constituent's PERSISTED verdict travels with the
  // combined entries, so a rollup inherits a hard FAIL from any one scan feeding
  // it — the same direction `combineScanCoverage` already fails in, and the reason
  // MCP (which an AI assistant reads directly) could otherwise report 1000 for a
  // project whose latest scan read nothing.
  return {
    entries: combineScanCoverage(
      rows.map((row) => row.scanners_executed),
      // REQ-SB-031 AC-003 (B5) — per-constituent, so a rollup over a pre-fix
      // `standard` scan inherits that scan's profile exclusions rather than
      // reading it as fully covered.
      rows.map((row) => row.profile)
    ),
    persisted: rows.map((row) => toPersistedCoverageAssessment(row.coverage_assessment)),
    // Operator ratification 2026-08-17, and the rollup direction of the same rule
    // `persisted` already travels in: a project total inherits a TERMINAL verdict
    // from any one constituent, because a rollup may never read cleaner than its own
    // worst scan. `scoreRollupWithCoverage` (mcp/coverage-verdict.ts) applies no
    // clamp of its own — it is a rollup, so there is no single stored pair to clamp
    // against — which is exactly why the verdict has to arrive with the evidence.
    storedVerdicts: rows.map((row) => row.quality_level),
  };
}

// ---------------------------------------------------------------------------
// REQ-SB-030 — a recompute may CONFIRM or LOWER, never resurrect
// ---------------------------------------------------------------------------
//
// Read paths that recompute a score at response time (the recompute is
// deliberate: a stored score can predate a formula change) must not serve a
// higher or cleaner verdict than the coverage-aware value the pipeline
// persisted. Without this, a scan STORED at 0 / `unknown` recomputes on every
// GET into whatever its `scanners_executed` row happens to support, and the
// stored assessment — the one made with the pipeline's full in-memory knowledge
// of what did and did not run — is silently discarded.
//
// The stored value is therefore an UPPER BOUND on what a recompute may serve.

/**
 * Cleanliness order of the verdict bands, worst first, so "no cleaner than
 * stored" is a comparison and not a chain of special cases.
 *
 * `unknown` ranks BELOW `critical` on purpose: it is the not-assessed state, and
 * REQ-SB-026 forbids an unassessed scan presenting as any graded verdict at all.
 */
const QUALITY_LEVEL_RANK: Record<QualityLevel, number> = {
  unknown: 0,
  critical: 1,
  poor: 2,
  moderate: 3,
  good: 4,
  excellent: 5,
};

/**
 * Clamp a freshly recomputed score/verdict to the scan's STORED assessment.
 *
 * FAIL-CLOSED on both halves. A stored verdict this build does not recognise
 * (a legacy pre-015 `risk_level` value, or one a newer build wrote) cannot be
 * ranked, so it is read as `unknown` rather than allowed through — the same
 * reading `toCoverageEntries` gives an unrecognisable coverage row.
 *
 * Absence is the one thing that is NOT read as a low stored value: a row that
 * carries no stored assessment at all is served by the recompute unchanged. An
 * absent score is not evidence of a bad one, and clamping it to zero would
 * report every unscored legacy row as a failure it was never assessed to be.
 */
export function clampToStoredAssessment(
  recomputed: { score: number; qualityLevel: QualityLevel },
  stored: { score: unknown; qualityLevel: unknown }
): { score: number; qualityLevel: QualityLevel } {
  const storedScore =
    typeof stored.score === 'number' && Number.isFinite(stored.score) ? stored.score : null;
  const storedLevel: QualityLevel | null =
    typeof stored.qualityLevel === 'string'
      ? (stored.qualityLevel in QUALITY_LEVEL_RANK ? (stored.qualityLevel as QualityLevel) : 'unknown')
      : null;

  if (storedScore === null && storedLevel === null) return recomputed;

  const score = storedScore === null ? recomputed.score : Math.min(recomputed.score, storedScore);
  // Re-derived from the score actually served, through the scorer's own
  // threshold table, so a clamped number can never be printed beside the verdict
  // its un-clamped version earned.
  let qualityLevel =
    score === recomputed.score ? recomputed.qualityLevel : qualityLevelForScore(score);
  if (storedLevel !== null && QUALITY_LEVEL_RANK[storedLevel] < QUALITY_LEVEL_RANK[qualityLevel]) {
    qualityLevel = storedLevel;
  }

  return { score, qualityLevel };
}

// ---------------------------------------------------------------------------
// INC-E — the same data, shaped for the SIGNED predicate (REQ-SB-028, INT-009)
// ---------------------------------------------------------------------------
//
// These live beside `toCoverageEntries` on purpose. Both the score and the
// attestation are derived from `scans.scanners_executed`, and if they narrowed
// it differently the signed record could disagree with the number it signs.
// Same source, same exclusions, same classifier (`classifyScannerEntry`).

/**
 * Narrow persisted `scanners_executed` JSONB into the predicate's analyzer
 * records.
 *
 * Same fail-closed reading as {@link toCoverageEntries}: an unrecognisable entry
 * is dropped rather than coerced, a missing `success` reads as `false`, and the
 * `_`-prefixed pseudo-scanner audit rows are excluded because they are not
 * analyzers and attesting them as coverage would inflate it.
 *
 * `filesAnalyzed` is populated ONLY when the scanner measured it itself
 * (`evidence.coverageSource === 'scanner'`, REQ-SB-067). Anything else is
 * `null` — "not measured" — and must never be read as zero.
 */
export function toAttestedAnalyzers(raw: unknown): AttestedAnalyzer[] {
  if (!Array.isArray(raw)) return [];

  const analyzers: AttestedAnalyzer[] = [];
  for (const item of raw as PersistedScannerEntry[]) {
    if (!item || typeof item !== 'object') continue;
    const scanner = item.scanner;
    if (typeof scanner !== 'string' || scanner.length === 0) continue;
    if (scanner.startsWith('_')) continue; // pseudo-scanner audit row, not an analyzer

    const entry: ScannerCoverageEntry = {
      scanner,
      success: item.success === true,
      skipped: item.skipped === true,
      skipReason: typeof item.skipReason === 'string' ? item.skipReason : null,
      error: typeof item.error === 'string' ? item.error : null,
    };

    const { classification } = classifyScannerEntry(entry);

    // `errored` wins over `skipped` when a stage reported both, matching the
    // coverage rule. The skipReason is kept either way, so the more specific
    // half is never lost (see AttestedAnalyzer.skipReason).
    const outcome: AttestedAnalyzer['outcome'] =
      entry.success === false ? 'errored' : entry.skipped ? 'skipped' : 'executed';

    const evidence = (item.evidence && typeof item.evidence === 'object'
      ? item.evidence
      : null) as Record<string, unknown> | null;
    const measured =
      evidence?.coverageSource === 'scanner' && typeof evidence.filesAnalyzed === 'number'
        ? evidence.filesAnalyzed
        : null;
    const transport =
      evidence?.transport === 'bridge' || evidence?.transport === 'api' || evidence?.transport === 'mixed'
        ? evidence.transport
        : null;

    analyzers.push({
      scanner,
      outcome,
      skipReason: entry.skipReason ?? null,
      classification: classification === 'covered' ? null : classification,
      filesAnalyzed: measured,
      findings: typeof item.findings === 'number' ? item.findings : 0,
      durationMs: typeof item.duration === 'number' ? item.duration : 0,
      transport,
    });
  }
  return analyzers;
}

/**
 * Project a {@link CoverageAssessment} onto the predicate's coverage block.
 *
 * Field-by-field rather than a spread, so that adding a field to the internal
 * assessment cannot silently widen a SIGNED schema — widening it has to be a
 * deliberate edit here, and by the INC-E gate that means a version bump.
 *
 * RECORDED GAP — `zeroCoverage` IS NOT CARRIED (C5, CISO review 2026-08-15).
 *
 * `CoverageAssessment.zeroCoverage` is the REQ-SB-061 hard-FAIL verdict, and it is
 * deliberately absent from the signed block: adding a field to the attested
 * predicate is a schema widening and by the INC-E gate that requires a predicate
 * version bump, which is out of this change's scope. The consequence, stated
 * rather than left to be discovered: a verifier reading only the structured fields
 * CANNOT distinguish this verdict from any other coverage cap, because inferring
 * it from `ceiling === COVERAGE_CEILINGS.deep` is exactly the inference
 * `toPersistedCoverageAssessment` forbids on the read path — the same ceiling is
 * reached by "no analyzer ran at all" and by a dead deep analyzer.
 *
 * What the signed record DOES carry is `explanation`, which for this verdict opens
 * with "ZERO COVERAGE:" and contains "hard FAIL (REQ-SB-061)". That is a string
 * match rather than a typed field — sufficient for a human auditor, not something
 * a machine verifier should be asked to depend on. Promoting it to a real field
 * belongs to the next predicate version bump.
 */
export function toAttestedCoverage(assessment: CoverageAssessment): AttestedCoverage {
  return {
    evaluated: assessment.evaluated,
    totalScanners: assessment.totalScanners,
    executedCount: assessment.executedCount,
    notApplicableCount: assessment.notApplicableCount,
    gapCount: assessment.gapCount,
    gaps: assessment.gaps.map((gap) => ({
      scanner: gap.scanner,
      reason: gap.reason,
      tier: gap.tier,
      kind: gap.kind,
    })),
    ceiling: assessment.ceiling,
    ceilingApplied: assessment.ceilingApplied,
    scoreBeforeCeiling: assessment.scoreBeforeCeiling,
    explanation: assessment.explanation,
  };
}

/**
 * Summarise the LLM transport actually OBSERVED across a scan's analyzers
 * (REQ-SB-SEC-033).
 *
 * Derived only from analyzers that recorded a transport. An LLM analyzer that
 * executed and recorded nothing yields `'unknown'`, not a guess — INC-D
 * established that `llm-verifier` is the sole stage able to name its transport
 * today, so "an LLM stage ran but we cannot say how it talked" is a real and
 * honest state that this field has to be able to express.
 *
 * `availability` is passed in separately and is NOT allowed to influence `llm`.
 */
/**
 * R-4 (operator ruling 2026-08-11) — `bridgeConfigured` renamed to
 * `bridgeUrlConfigured`, in the attested payload and on the way in.
 *
 * THE COLLISION. `claude-bridge-client.ts` exports a function of the SAME NAME whose
 * predicate is `URL && token && hmacKey` — the real capability check. This field was
 * `URL` only. They agreed by accident, because both services received identical env.
 *
 * REQ-SB-SEC-003 removed the credential from `backend`, so the accident is gone: in
 * that container the function returns FALSE and this field returns TRUE, and the
 * WEAKER one is what gets signed into the attestation.
 *
 * The field is therefore named for what it actually measures — whether a bridge URL
 * is configured in the container that produced the attestation. It is a
 * CONFIGURATION HINT, not evidence of the transport a scan used, and it cannot
 * detect the case that matters: a scanner that could not authenticate (key absent,
 * bridge down, credential rotated) still yields `true`.
 *
 * Deriving the attested transport from the scan record instead is filed as a
 * follow-up; it is outside INC-N's surgical scope.
 */
export function summarizeLlmTransport(
  analyzers: readonly AttestedAnalyzer[],
  availability: { bridgeUrlConfigured: boolean; apiKeyConfigured: boolean }
): AttestedTransport {
  const llmAnalyzers = analyzers.filter((a) => a.scanner.startsWith('llm-'));
  const executed = llmAnalyzers.filter((a) => a.outcome === 'executed');

  let llm: AttestedTransport['llm'];
  if (executed.length === 0) {
    llm = 'none';
  } else {
    const observed = new Set(executed.map((a) => a.transport).filter((t): t is 'bridge' | 'api' | 'mixed' => t !== null));
    if (observed.size === 0) llm = 'unknown';
    else if (observed.size > 1 || observed.has('mixed')) llm = 'mixed';
    else llm = [...observed][0] as AttestedTransport['llm'];
  }

  return {
    llm,
    bridgeUrlConfigured: availability.bridgeUrlConfigured,
    apiKeyConfigured: availability.apiKeyConfigured,
  };
}
