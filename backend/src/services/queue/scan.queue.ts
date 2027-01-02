import { Queue, Job, UnrecoverableError } from 'bullmq';
import { startQueueWorker } from '../scanners/spawn/chokepoint.js';
import { redisUrl } from '../../config/env.js';
import { createLogger } from '../../utils/logger.js';
import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { runScanPipeline } from '../scanners/pipeline.js';
import { withScanTargetLock } from './scan-target-lock.js';
import {
  calculateQualityScore,
  terminalVerdictForUnassessedScan,
} from '../assurance/quality-score.js';
import {
  createScanAttestation,
  signAttestation,
  storeAttestation,
  type AttestedConsent,
} from '../assurance/attestation.js';
import {
  toAttestedAnalyzers,
  toAttestedCoverage,
  summarizeLlmTransport,
} from '../assurance/scan-coverage.js';
import { toAttestedLeftOut, readDefaultExclusionDismissals } from '../assurance/attested-left-out.js';
import {
  classifyConsentRow,
  toAttestedConsent,
  CONSENT_SELECT,
} from '../consent/consent-gate.js';
import { importScanToDefectDojo } from '../defectdojo/index.js';
import { translateFinding } from '../translator/plain-language.js';
import { generateFixDescription } from '../scanners/remediation.js';
import { env } from '../../config/env.js';
import { applySuppressions } from '../../controllers/suppressions.controller.js';
import { getFrameworkSuppressions, applyFrameworkSuppressions, readTargetNpmDependencies } from '../scanners/framework-suppressions.js';
import { buildReachabilityMap } from '../scanners/reachability.js';
import { enrichFinding, shouldAutoSuppress, hasNoConfirmedExploits, type EnrichmentResult } from '../scanners/finding-enrichment.js';
import { verifyTopFindingsForScan } from '../scanners/llm-verifier.js';
import { runTriageStage } from '../scanners/llm-triage.js';
import { generateCandidatePatches } from '../scanners/llm-patch.js';
// INC-D: the queue now synthesises coverage records for stages that threw out of
// their own handling, and those records carry error text into scanners_executed
// and from there into reports. REQ-SB-SEC-046: redact before it travels.
import { scrubDiagnostic } from '../scanners/scrub-diagnostic.js';
// REQ-SB-SEC-027 AC-2. Deliberately its own leaf module rather than another symbol
// out of `llm-agent.js`: see `llm-quota-latch.ts`'s header.
import {
  checkQuotaLatch,
  quotaLatchHint,
  type QuotaLatchState,
} from '../scanners/llm-quota-latch.js';
import { llmVerifyEnabled } from '../../config/env.js';
import { ScanTargetError, redactCredentials } from '../scanners/scan-target.js';
import { applyCrossScannerDedup, DEDUP_REASON_PREFIX } from '../scanners/cross-scanner-dedup.js';
import {
  FRAMEWORK_REASON_PREFIX, DATAFLOW_REASON_PREFIX, LLM_TRIAGE_REASON_PREFIX, TEST_CODE_REASON,
} from '../assurance/dismissal-reasons.js';
import {
  defaultExclusionOf,
  defaultExclusionReason,
  leftOutCounted,
  DEFAULT_EXCLUSION_REASON_PREFIX,
  LEFT_OUT_MAX_EXAMPLES,
} from '../scanners/left-out.js';
import { sanitizeScanPath } from '../scanners/scan-target-files.js';
import { CARRIED_FORWARD_REASON_PREFIX } from '../assurance/dismissal-reasons.js';
import type { NormalizedFinding, ScannerResult } from '../../types/index.js';

const logger = createLogger('scan-queue');

/** Max length of the reason string written to scans.error_message. */
const MAX_ERROR_MESSAGE_LENGTH = 1000;

/**
 * Cut with a marker. A bare `.slice()` makes a truncated reason byte-
 * indistinguishable from a complete one (gate (e) round 9, LOW); the codebase's
 * invariant is that truncation is recorded, never silent. Callers redact FIRST.
 */
const capMarked = (text: string, limit: number): string =>
  text.length > limit ? `${text.slice(0, limit)}…` : text;

/**
 * Render a thrown value as a single-line reason string safe to store in
 * `scans.error_message` and to return over the API.
 *
 * ScanTargetError already carries a redacted, taxonomy-tagged message; the reason code
 * is prefixed so an operator can grep for a class of failure rather than parse prose.
 */
export function describeScanFailure(error: unknown): string {
  if (error instanceof ScanTargetError) {
    return capMarked(`[${error.reason}] ${error.message}`, MAX_ERROR_MESSAGE_LENGTH);
  }
  // Everything else lands here: pipeline, scanner, LLM, DB and driver errors, none of
  // which were written for publication. This string is persisted to
  // `scans.error_message` and returned over the API, so it has to be redacted at this
  // choke point — a connection string in a Postgres or Redis error would otherwise be
  // an authenticated-user disclosure. Only ScanTargetError arrives pre-sanitised.
  const message = error instanceof Error ? error.message : String(error);
  return capMarked(redactCredentials(message || 'Unknown error'), MAX_ERROR_MESSAGE_LENGTH) || 'Unknown error';
}

/**
 * True when re-running the job cannot possibly change the outcome — i.e. the input
 * itself was malformed. Drives the choice between BullMQ's UnrecoverableError and
 * normal retry/backoff.
 */
export function isNonRetryableScanFailure(error: unknown): boolean {
  return error instanceof ScanTargetError && !error.retryable;
}

/**
 * NFR-SB-P002 / operator ruling Q8 — a post-pipeline LLM stage blew its wall clock.
 *
 * A distinct type rather than a bare Error so each call site's catch can tell
 * "the stage broke" from "the stage never came back", and say so in the skipHint.
 * Both degrade through the SAME path — see `stageEscapeRecord`.
 */
export class StageDeadlineError extends Error {
  constructor(readonly stage: string, readonly budgetMs: number) {
    super(`${stage} exceeded its ${budgetMs}ms stage wall-clock ceiling`);
    this.name = 'StageDeadlineError';
  }
}

/**
 * NFR-SB-P002 / operator ruling Q8 (docs/operator-decisions-2026-08-07.md:118-121):
 * the per-analyzer wall clock COVERS the three post-pipeline LLM stages.
 *
 * ── What was unbounded ──────────────────────────────────────────────────────
 * `pipeline.ts` races every in-pipeline scanner against `SCANNER_TIMEOUT_MS`.
 * The three stages below run AFTER `runScanPipeline` returned, so that race never
 * saw them, and they were plain `await`s. The transport ceiling
 * (`CLAUDE_BRIDGE_TIMEOUT_MS`, 180s) bounds ONE CALL; a stage fans out over N
 * findings, so triage's worst case was LLM_TRIAGE_MAX_FINDINGS × LLM_TRIAGE_VOTES
 * × 180s ≈ 3 h of a BullMQ job that nothing could interrupt and that reported no
 * elapsed time when it finally gave up.
 *
 * ── Idiom ───────────────────────────────────────────────────────────────────
 * Deliberately the same shape as the only other race in the codebase
 * (`pipeline.ts` `runOneScanner`): `Promise.race` against a `setTimeout`, handle
 * cleared in `finally` so a fast stage does not hold the event loop open.
 *
 * ── THE RACE ABANDONS; IT DOES NOT CANCEL ───────────────────────────────────
 * `pipeline.ts` also aborts an `AbortController` on expiry, because the scanners
 * it races consume `jobData.llmAbortSignal`. NONE of these three stages takes a
 * signal — `runTriageStage(scanId, budget?)`, `verifyTopFindingsForScan(scanId, budget?)`,
 * `generateCandidatePatches(scanId, budget?)` — so there is nothing to abort, and
 * minting a controller no callee reads would be a cancellation the operator does
 * not actually get. The losing promise therefore keeps running: it may still
 * write its own DB mutations and, for triage/patch, keeps debiting the shared
 * `ScanTokenBudget`. What the ceiling guarantees is that the JOB proceeds and the
 * skip is RECORDED — which is the property Q8 asked for. Wiring real cancellation
 * means growing an `AbortSignal` parameter on all three stage entry points.
 *
 * No `.catch` is attached to the abandoned promise: `Promise.race` subscribes to
 * both arms, so a later rejection is already handled and cannot surface as an
 * unhandled rejection.
 */
async function withStageDeadline<T>(
  stage: string,
  budgetMs: number,
  work: () => Promise<T>,
): Promise<T> {
  let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work(),
      new Promise<never>((_, reject) => {
        timeoutHandle = setTimeout(() => reject(new StageDeadlineError(stage, budgetMs)), budgetMs);
      }),
    ]);
  } finally {
    if (timeoutHandle) clearTimeout(timeoutHandle);
  }
}

/**
 * The loud-skip record a post-pipeline LLM stage leaves when it throws out of its
 * own error handling OR blows its wall clock (NFR-SB-P002 / Q8).
 *
 * ONE builder for all three stages so a timeout cannot be recorded three
 * subtly-different ways — and so the escaped-throw path and the timed-out path are
 * demonstrably the same degrade path, not two.
 *
 * `skipReason` REUSES `llm_stage_error` for both. It is already this vocabulary's
 * member for "an LLM stage threw and returned a partial result" (types/index.ts),
 * it is already in `GAP_REASONS` (quality-score.ts) so the skip drops coverage and
 * can ceiling the score, and a stage that ran out of wall clock IS a stage that did
 * not complete. Minting `llm_stage_timeout` would cost five synchronised
 * declarations and two parity gates to express a distinction the `skipHint` already
 * carries in the form an operator can act on.
 *
 * `elapsedMs` is a measured `Date.now()` delta from BEFORE the stage was entered.
 * The three catches used to hardcode `duration: 0`, so a stage that hung for twenty
 * minutes and then threw reported zero wall clock — the exact measurement Q8 is
 * about, absent on exactly the runs that needed it.
 */
function stageEscapeRecord(
  stage: 'llm-triage' | 'llm-verifier' | 'llm-patch',
  error: unknown,
  elapsedMs: number,
  /** What the operator loses when this stage does not complete. */
  consequence: string,
): ScannerResult {
  const timedOut = error instanceof StageDeadlineError;
  return {
    scanner: stage,
    success: false,
    skipped: true,
    skipReason: 'llm_stage_error',
    skipHint: timedOut
      ? `${stage} exceeded its ${error.budgetMs}ms stage wall-clock ceiling after `
        + `${elapsedMs}ms and was abandoned; ${consequence} Raise the ceiling `
        + `(${stage === 'llm-triage' ? 'LLM_TRIAGE_MAX_WALL_MS'
          : stage === 'llm-verifier' ? 'LLM_VERIFY_MAX_WALL_MS' : 'LLM_PATCH_MAX_WALL_MS'}) `
        + 'or reduce the stage fan-out if this is expected for a repo this size.'
      : `${stage} threw out of its own error handling; ${consequence} `
        + 'Re-run the scan; if it persists, check the LLM transport.',
    // Marked cap (gate (e) round 9, LOW): a bare `.slice(0, 500)` here read as a
    // complete message when it was not.
    error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error', 500),
    findings: [],
    duration: elapsedMs,
  };
}

/**
 * REQ-SB-SEC-027 AC-2 — the loud skip a post-pipeline LLM stage leaves when the
 * process-wide quota latch is holding and the stage was therefore NEVER DISPATCHED.
 *
 * A sibling of `stageEscapeRecord` rather than a fourth branch inside it: that
 * builder's two shapes both describe a stage that RAN and failed (it threw, or it
 * blew its wall clock), and both carry a measured elapsed time as their point.
 * This one describes a stage that did not start. `duration: 0` is the true measured
 * value here — the same number `stageEscapeRecord` exists to stop reporting, which
 * is exactly why the two must not share a builder and let a reader conflate them.
 *
 * ── skipReason: `llm_budget_exhausted`, REUSED ──────────────────────────────
 * Chosen over minting a member (the 5-declaration rule: the union in
 * `types/index.ts`, `GAP_REASONS` in `quality-score.ts`, the INC-D union-
 * completeness gate, and the two parity suites) and over the other three
 * candidates:
 *
 *  - `llm_budget_exhausted` says "an LLM allowance ran out, so this analyzer did
 *    not run". That is this condition exactly, and it is already how `llm-triage`
 *    (:534) and `llm-patch` (:276) report their own allowance-exhausted coverage.
 *    Provider quota and our token ceiling are two allowances; which one ran out is
 *    a `skipHint` distinction, which is the same call `stageEscapeRecord` made for
 *    timed-out-vs-threw.
 *  - `llm_stage_error` would say the stage errored. It did not; it was never asked.
 *  - `llm_bridge_unavailable` would say the transport was down. It is up and
 *    answering — with 429s. Sending an operator to check bridge health is a wrong
 *    answer, not a vague one.
 *  - `llm_not_opted_in` would be flatly false.
 *
 * It is in `GAP_REASONS`, so the un-run stage drops coverage and can ceiling the
 * score — a quota outage must not be able to produce a clean-looking 1000.
 *
 * The misreading this reuse risks — "raise LLM_SCAN_MAX_TOTAL_TOKENS" — is closed
 * head-on by `quotaLatchHint`, which names the horizon, its provenance, and says
 * in words that the token ceiling is not the lever.
 */
function quotaLatchSkipRecord(
  stage: 'llm-triage' | 'llm-verifier' | 'llm-patch',
  latch: QuotaLatchState,
  /** What the operator loses while the latch holds. */
  consequence: string,
): ScannerResult {
  return {
    scanner: stage,
    success: false,
    skipped: true,
    skipReason: 'llm_budget_exhausted',
    skipHint: `${stage} was not dispatched; ${consequence} ${quotaLatchHint(latch)}`,
    error: `LLM quota latch holding until ${new Date(latch.until).toISOString()}`,
    findings: [],
    // Measured, and genuinely zero: nothing ran. Contrast `stageEscapeRecord`,
    // where a zero would be the missing measurement rather than the real one.
    duration: 0,
  };
}

/**
 * The latest decision an earlier scan of the project recorded for one
 * position (scanner + rule + file + line), and where it was made.
 */
export interface PriorDismissal {
  /** `ignored`, `false_positive`, `deferred` or `fixed`. */
  status: string;
  /** The reason recorded with the decision, or null when none was. */
  reason: string | null;
  /**
   * The scan the decision was MADE in. For a row that was itself carried
   * forward, the scan it was first made in (`metadata.carriedForward`), so a
   * decision carried through ten scans still names the scan a person made it in.
   */
  scanId: string;
  /** That scan's creation time, ISO 8601, or null when the row has none. */
  scanDate: string | null;
  /** The scan the matched ROW is in (differs from `scanId` for a carried row). */
  rowScanId: string;
  /** The row's line number, or null when the scanner reported none. */
  lineNumber: number | null;
  /** The row's stored code snippet, as the scanner emitted it. */
  codeSnippet: string | null;
  /**
   * Set only when `reason` is one AI triage wrote ({@link isAiTriageReason}) and a
   * user has since dismissed the finding without a reason of their own, which
   * leaves triage's reason on the row and the user in `dismissed_by`. Such a
   * decision is the user's and is carried; without the user it is not looked up
   * at all (see {@link batchGetPriorDismissedStatuses}).
   */
  confirmedByUser?: true;
}

/** How a new finding was matched to an earlier decision (see {@link matchPriorDismissals}). */
export type CarryMatchKind = 'same_line' | 'same_code' | 'no_line';

/** One new finding's match to an earlier decision. */
export interface CarryMatch {
  prior: PriorDismissal;
  matchedBy: CarryMatchKind;
  /** The new finding's line (null for `no_line`). The old line is `prior.lineNumber`. */
  toLine: number | null;
}

/** What `metadata.carriedForward` holds on a finding stored with a carried-forward status. */
export interface CarriedForwardMark {
  fromScanId: string;
  fromScanDate: string | null;
  status: string;
  reason: string | null;
  /** How the match was made. */
  matchedBy: CarryMatchKind;
  /**
   * The scan of the earlier ROW this finding was matched to, and that row's line.
   * Together with scanner, rule and file they name the row this one supersedes
   * (see {@link batchGetPriorDismissedStatuses}).
   */
  viaScanId: string;
  fromLine: number | null;
  toLine: number | null;
  /**
   * Present (true) only when `reason` is an AI triage reason that a user confirmed
   * ({@link PriorDismissal.confirmedByUser}). The carried row itself has no
   * `dismissed_by`, so this is what keeps the user's decision carried on the scan
   * after next.
   */
  confirmedByUser?: true;
}

/** The reasons llm-triage.ts writes that are not carried: the majority vote and the test/fixture path rule. */
const AI_TRIAGE_REASON_PREFIXES: readonly string[] = [LLM_TRIAGE_REASON_PREFIX, TEST_CODE_REASON];

/** Whether a stored reason is one AI triage wrote (its in-scan duplicate reason is dedup's prefix, handled there). */
export function isAiTriageReason(reason: string | null | undefined): boolean {
  return typeof reason === 'string' && AI_TRIAGE_REASON_PREFIXES.some((p) => reason.startsWith(p));
}

/**
 * The branch of scan `s`; up to 0.4.0 a push stored the full ref (`refs/heads/main`). NULL for a
 * scan that did not store one. Those are MCP scans up to 0.4.0, which cloned `main` or, for
 * a diff scan, the base branch they were given. Which one is not known, and it need not be
 * the project's default branch, so NULL equals no branch: nothing is carried from or to such
 * a scan, and its findings open again rather than hide one on another branch.
 */
const scanBranch = sql`regexp_replace(NULLIF(s.branch, ''), '^refs/heads/', '')`;

/**
 * Batch-fetch all previously dismissed findings for a project in a single query.
 * Returns a Map keyed by fingerprint (scanner:ruleId:filePath) -> the latest
 * decision at each line of that file (see {@link PriorDismissal}); one entry per
 * distinct line, and one for "no line" when the scanner reported none.
 * This replaces per-finding queries (N+1) with one bulk lookup.
 * {@link matchPriorDismissals} decides which new finding each decision reaches.
 *
 * ── Most recent decision per line (owner's ruling, 2026-11-15) ─────────────
 * Until this change the key was scanner + rule + file at any line: measured at
 * fa8eb3d, one `ignored` decision on `bandit B101 app.py:10` set five distinct
 * later findings (lines 10, 20, 30, 40, 50) to `ignored`. Now `DISTINCT ON`
 * includes `line_number`, so several rows can come back per file, and the line
 * and snippet come with them for the match. A null line is one group of its own
 * (`DISTINCT ON` treats NULLs as equal), the most recent of them wins.
 *
 * ── A row whose decision was carried on to a later row no longer speaks ────
 * Every carried row records the row it was matched to (`metadata.carriedForward`
 * `viaScanId` + `fromLine`, with the same scanner, rule and file). That earlier
 * row is left out here (the `superseded` CTE). Without this, a decision moved by
 * code from line 10 to line 13 would stay behind at line 10 for good: any later
 * finding of the same rule landing at line 10, or a new copy of the same code,
 * would inherit it (measured against real PostgreSQL in
 * tests/integration/dedup-carry-forward.itest.ts, "a moved decision does not
 * stay behind": with the `NOT EXISTS` removed, the line-10 row comes back next
 * to the line-13 row). It also means a carried finding a person has since
 * reopened is not re-dismissed from the older row it was carried from.
 * Rows carried before this change have no `viaScanId` and supersede nothing.
 *
 * ── AI triage dismissals are not carried forward (0.2.2 review) ─────────────
 * llm-triage.ts dismisses a finding in three ways. Its in-scan duplicate
 * (`[Auto] duplicate of <finding id>`) shares dedup's prefix and was already
 * left out below. Its majority vote (`[Auto] LLM triage: ...`, N model votes
 * nobody reviewed) and its test/fixture path rule (`[Auto] test/fixture code`,
 * no model call) were carried until this change: the next scan stored the
 * finding dismissed before triage could look at it, on a `quick` or `standard`
 * scan where triage does not run, and after the project's opt-in or the AI
 * transport had been switched off. Triage's own rule R7 (a deterministic
 * critical or high finding is never dismissed, only downgraded and disputed) was
 * skipped too when the severity had risen since. After one carry the reason read
 * `[Auto] Carried forward ...` and was carried on like a person's decision.
 * Both are statements one scan's triage makes, so neither is looked up: the
 * finding arrives open and is re-decided by each scan in which triage runs.
 *
 * Which rows that is:
 *   - a row whose reason starts with one of the two prefixes, and
 *   - a row the 0.2.2 carry wrote from one: its reason starts with
 *     `[Auto] Carried forward `, `metadata.carriedForward.status` is still the
 *     row's status, and `metadata.carriedForward.reason` (the ORIGINAL reason,
 *     however many scans it was carried through, see {@link toPriorDismissal})
 *     starts with one of the two prefixes,
 * in both cases only while `dismissed_by` is null. Triage never sets
 * `dismissed_by`, and the carry does not copy it. The dismiss endpoints set it
 * and keep the stored reason when the user sends none (the dashboard's bulk
 * action sends none), so a triage reason with `dismissed_by` set is a user who
 * dismissed the finding again: that is their decision and it is carried, and
 * the row carried from it says so in `carriedForward.confirmedByUser`, because
 * that row has no `dismissed_by` of its own. A user who dismisses with a reason
 * replaces triage's, and a suppression rule only ever touches open findings;
 * both are carried as before.
 * What the stored data cannot tell: `dismissed_by` is `ON DELETE SET NULL`, so
 * a confirmation without a reason by a user who was later deleted reads as
 * triage's own and is not carried.
 * The `COALESCE`s are required: a carried row whose original decision had no
 * reason has no `carriedForward.reason`, and `NOT (... NULL LIKE ...)` would
 * drop it.
 *
 * ── Default-exclusion dismissals are not carried forward either ────────────
 * Like dedup (below), a default exclusion is a statement the CURRENT scan's rule
 * makes about the current finding set (`[Auto] Default exclusion ...`, set at
 * insert time from `metadata.defaultExclusion`). It is re-decided every scan;
 * inheriting it would keep a finding dismissed after the rule was removed.
 *
 * ── Only from scans of the same branch ──────────────────────────────────────
 * A dismissal is a decision about the code of one branch. Only rows of scans of
 * the current scan's branch are looked up, and only those can supersede one. On
 * another branch the finding stays open until someone dismisses it there.
 * {@link scanBranch} says which scans share a branch.
 * Up to 0.4.0 a dismissal was copied to every branch. Such a copy names the scan of
 * the decision (`carriedForward.fromScanId`, the first one however often it was
 * copied) and the scan it was copied from (`viaScanId`). When either is not a scan of
 * this branch, or is gone, the copy is left out, and so is every copy made from it
 * (the `foreign_copies` CTE): a decision that came back through another branch must not
 * hide a finding someone has reopened here. When a person has dismissed the copy again (`dismissed_by`), it is a decision
 * of this branch, and {@link toPriorDismissal} makes its scan the origin.
 *
 * ── Auto-dedup dismissals are deliberately NOT carried forward ──────────────
 * Cross-scanner dedup (cross-scanner-dedup.ts) demotes the losing copy of a
 * duplicated SCA finding to `false_positive`. Without the exclusion below, that
 * demotion would be inherited by the NEXT scan at INSERT time, before dedup has
 * had any chance to run — and the loser is chosen by a rule (severity, then
 * fix-available, then lexicographic scanner) that makes `trivy` the loser to
 * `grype` on every tie. The `quick` profile runs trivy but NOT grype. So on the
 * next quick scan the trivy row would be inserted already dismissed, with no
 * grype row present to survive in its place, and the CVE would vanish
 * permanently behind a green score.
 *
 * Dedup is a statement about ONE scan's finding set. It must be recomputed from
 * scratch every scan, never inherited. Genuine dismissals — a human ignoring a
 * finding, a suppression rule — carry `dismissed_reason IS NULL` or a reason
 * none of the automatic mechanisms above wrote, and are unaffected.
 *
 * The `IS NULL` arm is required, not defensive: `NULL NOT LIKE '...'` evaluates
 * to NULL, not true, so every one of the 1609 rows this scan dismisses with a
 * NULL reason would otherwise be dropped from the carry-forward.
 */
export async function batchGetPriorDismissedStatuses(
  projectId: string,
  currentScanId: string,
): Promise<Map<string, PriorDismissal[]>> {
  // `superseded`: the earlier rows later rows were carried from. COALESCEd to
  // text on both sides so the anti-join is a plain equality (hashable), and a
  // null rule, file or line compares equal to itself.
  const result = await db.execute(sql`
    WITH RECURSIVE branch_scans AS (
      SELECT s.id, s.created_at
      FROM scans s
      WHERE s.project_id = ${projectId}
        AND s.id != ${currentScanId}
        AND ${scanBranch} = (SELECT ${scanBranch} FROM scans s WHERE s.id = ${currentScanId})
    ),
    superseded AS (
      SELECT DISTINCT
        l.metadata->'carriedForward'->>'viaScanId' AS via_scan_id,
        l.scanner,
        COALESCE(l.rule_id, '') AS rule_id,
        COALESCE(l.file_path, '') AS file_path,
        COALESCE(l.metadata->'carriedForward'->>'fromLine', '') AS from_line
      FROM findings l
      JOIN branch_scans b ON b.id = l.scan_id
      WHERE l.project_id = ${projectId}
        AND l.metadata->'carriedForward'->>'viaScanId' IS NOT NULL
    ),
    copies AS (
      SELECT c.id, c.scan_id::text AS scan_id, c.scanner,
        COALESCE(c.rule_id, '') AS rule_id,
        COALESCE(c.file_path, '') AS file_path,
        COALESCE(c.line_number::text, '') AS line,
        c.metadata->'carriedForward'->>'fromScanId' AS from_scan_id,
        COALESCE(c.metadata->'carriedForward'->>'viaScanId', c.metadata->'carriedForward'->>'fromScanId') AS via_scan_id,
        COALESCE(c.metadata->'carriedForward'->>'fromLine', '') AS from_line
      FROM findings c
      JOIN branch_scans b ON b.id = c.scan_id
      WHERE c.project_id = ${projectId}
        AND c.dismissed_by IS NULL
        AND c.metadata->'carriedForward' IS NOT NULL
    ),
    foreign_copies AS (
      SELECT c.* FROM copies c
      WHERE NOT EXISTS (SELECT 1 FROM branch_scans o WHERE o.id::text = c.from_scan_id)
         OR NOT EXISTS (SELECT 1 FROM branch_scans o WHERE o.id::text = c.via_scan_id)
      UNION
      SELECT c.* FROM copies c
      JOIN foreign_copies x
        ON c.via_scan_id = x.scan_id AND c.scanner = x.scanner AND c.rule_id = x.rule_id
          AND c.file_path = x.file_path AND c.from_line = x.line
    )
    SELECT DISTINCT ON (f.scanner, f.rule_id, f.file_path, f.line_number)
      f.scanner, f.rule_id, f.file_path, f.line_number, f.code_snippet,
      f.status, f.dismissed_reason, f.scan_id,
      s.created_at AS scan_created_at,
      f.metadata->'carriedForward' AS carried_forward,
      (f.dismissed_by IS NOT NULL) AS dismissed_by_set
    FROM findings f
    JOIN branch_scans s ON s.id = f.scan_id
    WHERE f.project_id = ${projectId}
      AND f.status IN ('ignored', 'false_positive', 'fixed', 'deferred')
      AND (
        f.dismissed_reason IS NULL
        OR (f.dismissed_reason NOT LIKE ${DEDUP_REASON_PREFIX + '%'}
            AND f.dismissed_reason NOT LIKE ${DEFAULT_EXCLUSION_REASON_PREFIX + '%'}
            -- Dismissals earlier versions made by a framework rule or by the dataflow
            -- tracer. 0.2.2 makes neither (both are notes on an open finding now), so
            -- a row one of them wrote is not a decision to carry: the finding reopens.
            AND f.dismissed_reason NOT LIKE ${FRAMEWORK_REASON_PREFIX + '%'}
            AND f.dismissed_reason NOT LIKE ${DATAFLOW_REASON_PREFIX + '%'}
            -- AI triage's majority vote and its test/fixture path rule, and the rows
            -- the 0.2.2 carry wrote from either, unless a user dismissed the finding
            -- again (dismissed_by, or carriedForward.confirmedByUser one carry later).
            AND NOT (
              f.dismissed_by IS NULL
              AND (
                f.dismissed_reason LIKE ${LLM_TRIAGE_REASON_PREFIX + '%'}
                OR f.dismissed_reason LIKE ${TEST_CODE_REASON + '%'}
                OR (
                  f.dismissed_reason LIKE ${CARRIED_FORWARD_REASON_PREFIX + '%'}
                  AND COALESCE(f.metadata->'carriedForward'->>'status', '') = f.status
                  AND COALESCE(f.metadata->'carriedForward'->>'confirmedByUser', '') <> 'true'
                  AND (
                    COALESCE(f.metadata->'carriedForward'->>'reason', '') LIKE ${LLM_TRIAGE_REASON_PREFIX + '%'}
                    OR COALESCE(f.metadata->'carriedForward'->>'reason', '') LIKE ${TEST_CODE_REASON + '%'}
                  )
                )
              )
            ))
      )
      -- Not a decision: 0.2.1 copied a dismissal to every line of the same file
      -- and rule at insert, and wrote no reason, date, person or carriedForward.
      -- Every writer that records a decision (a person, a suppression rule,
      -- triage, dedup, the 0.2.2 carry) sets dismissed_at or carriedForward, so
      -- a dismissed row with none of them is such a copy. It is not honoured:
      -- the finding reopens unless a dated decision covers it.
      AND NOT (
        f.dismissed_reason IS NULL
        AND f.dismissed_at IS NULL
        AND f.metadata->'carriedForward' IS NULL
      )
      -- A copy of a decision that was made on, or came through, another branch or a
      -- scan that is gone.
      AND NOT (
        f.dismissed_by IS NULL
        AND COALESCE(f.dismissed_reason, '') LIKE ${CARRIED_FORWARD_REASON_PREFIX + '%'}
        AND COALESCE(f.metadata->'carriedForward'->>'status', '') = f.status
        AND f.id IN (SELECT id FROM foreign_copies)
      )
      AND NOT EXISTS (
        SELECT 1 FROM superseded x
        WHERE x.via_scan_id = f.scan_id::text
          AND x.scanner = f.scanner
          AND x.rule_id = COALESCE(f.rule_id, '')
          AND x.file_path = COALESCE(f.file_path, '')
          AND x.from_line = COALESCE(f.line_number::text, '')
      )
    ORDER BY f.scanner, f.rule_id, f.file_path, f.line_number,
      f.dismissed_at DESC NULLS LAST, s.created_at DESC NULLS LAST
  `);

  const map = new Map<string, PriorDismissal[]>();
  for (const row of result.rows as Array<Record<string, unknown>>) {
    const key = `${row.scanner}:${row.rule_id ?? ''}:${row.file_path ?? ''}`;
    const list = map.get(key);
    if (list) list.push(toPriorDismissal(row));
    else map.set(key, [toPriorDismissal(row)]);
  }
  return map;
}

const isoOrNull = (v: unknown): string | null => {
  if (v === null || v === undefined || v === '') return null;
  const d = v instanceof Date ? v : new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

/**
 * One row of {@link batchGetPriorDismissedStatuses} as a decision with its origin.
 * A row that was itself carried forward, and still holds the status it was carried
 * with, points at the scan the decision was made in; any other row (a person's
 * decision, a rule's, or a carried row someone has since changed) is its own origin.
 * So is a carried row a person dismissed again, which keeps the original reason.
 */
function toPriorDismissal(row: Record<string, unknown>): PriorDismissal {
  const status = String(row.status);
  const reason = typeof row.dismissed_reason === 'string' && row.dismissed_reason ? row.dismissed_reason : null;
  const raw = typeof row.carried_forward === 'string' ? safeJson(row.carried_forward) : row.carried_forward;
  const mark = raw && typeof raw === 'object' ? (raw as Partial<CarriedForwardMark>) : null;
  const where = {
    rowScanId: String(row.scan_id ?? ''),
    lineNumber: lineOrNull(row.line_number),
    codeSnippet: typeof row.code_snippet === 'string' ? row.code_snippet : null,
  };
  // A triage reason on a row the lookup returned: a user dismissed it again.
  const byUser = row.dismissed_by_set === true;
  const confirmed = (why: string | null, earlier: boolean): { confirmedByUser?: true } =>
    (isAiTriageReason(why) && (byUser || earlier) ? { confirmedByUser: true } : {});
  if (
    mark && typeof mark.fromScanId === 'string' && mark.fromScanId && mark.status === status
    && reason !== null && reason.startsWith(CARRIED_FORWARD_REASON_PREFIX)
  ) {
    const original = typeof mark.reason === 'string' && mark.reason ? mark.reason : null;
    return {
      status,
      reason: original,
      scanId: byUser ? where.rowScanId : mark.fromScanId,
      scanDate: isoOrNull(byUser ? row.scan_created_at : mark.fromScanDate),
      ...where,
      ...confirmed(original, mark.confirmedByUser === true),
    };
  }
  return {
    status, reason, scanId: String(row.scan_id ?? ''), scanDate: isoOrNull(row.scan_created_at), ...where,
    ...confirmed(reason, false),
  };
}

function lineOrNull(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null;
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isInteger(n) ? n : null;
}

function safeJson(text: string): unknown {
  try { return JSON.parse(text); } catch { return null; }
}

/**
 * The in-scan dedup key: same scanner + rule + title + file + line = same finding.
 * The insert loops and {@link matchPriorDismissals} key on exactly this text.
 */
export function inScanDedupKey(
  scanner: string,
  finding: Pick<NormalizedFinding, 'ruleId' | 'title' | 'filePath' | 'lineNumber'>,
): string {
  return `${scanner}:${finding.ruleId}:${finding.title}:${finding.filePath ?? ''}:${finding.lineNumber ?? ''}`;
}

/**
 * Line-number text some scanners put INSIDE the snippet. Measured on 2026-11-15
 * by running each tool on a 3-line file and the same file with 3 lines added on
 * top, so the same code sat at a different line:
 *   bandit 1.9.2 `code`:     '1 def f(x):\n2     assert x\n3     return x\n'
 *                         -> '4 def f(x):\n5     assert x\n6     return x\n'
 *   gosec 2.29.0 `code`:     '8: func main() {\n9: \tfmt.Println(...)\n10: }\n'
 *                         -> '11: func main() {\n12: \tfmt.Println(...)\n13: }\n'
 *   gitleaks.ts, trivy.ts:  the adapter writes 'Line <n>: <match>' itself.
 * Left as emitted, the same code at a new line never compares equal. Each
 * pattern is stripped only for the scanner measured to emit it: stripping a
 * leading number from every scanner's snippet would make '10 items' and
 * '20 items' equal and fake a match.
 */
const SNIPPET_LINE_NUMBER_PREFIX: Readonly<Record<string, RegExp>> = {
  bandit: /^\d+(?: |$)/,
  gosec: /^\d+:(?: |$)/,
};
const SNIPPET_LEADING_LINE_LABEL: Readonly<Record<string, RegExp>> = {
  gitleaks: /^Line \d+: /,
  trivy: /^Line \d+: /,
};
/**
 * A snippet that is not code. semgrep 1.183.0 (what opengrep.ts runs, falling
 * back from the `opengrep` binary) emitted `extra.lines` = 'requires login' for
 * every result, measured 2026-11-15 in the scanner image: every finding of a rule
 * in a file would carry the same "snippet", so it cannot tell findings apart.
 */
const SNIPPET_NOT_CODE: Readonly<Record<string, string>> = {
  opengrep: 'requires login',
};

/**
 * Masked text: a run of three or more `*`, or the word REDACTED (bare or as
 * `[REDACTED]`). A snippet holding a mask is never comparable, whatever the
 * scanner: the masked part is the part that tells two findings apart, so two
 * snippets equal after masking can hide two different secrets. Measured
 * 2026-11-15 in chiso-scanner-extended:0.2.2 on one file with two different fake
 * keys per rule: gitleaks 8.30.1 (`--redact`) gives Secret 'REDACTED' and Match
 * 'REDACTED' or 'api_key = "REDACTED"', which gitleaks.ts stores as 'Line 3: ****'
 * and 'Line 4: api_key = "****"' for every key; trivy 0.76.0 replaces the secret
 * in `Match` by one '*' per character. `**` (an exponent, `**kwargs`) is not a
 * mask; a snippet of code that happens to hold `***` loses only the shifted-line
 * match, and reopens when it moves.
 */
const MASKED_TEXT = /\*{3,}|\bREDACTED\b/;

/**
 * A snippet in the form the line matches compare: the scanner's own line-number
 * text removed (see above), every line trimmed, leading and trailing blank lines
 * dropped. Null when nothing is left, when the text is a known not-code
 * placeholder, or when it holds masked text: such a snippet never matches by
 * code, and never tells an exact-line match apart.
 */
export function comparableSnippet(scanner: string, snippet: string | null | undefined): string | null {
  if (typeof snippet !== 'string') return null;
  const label = SNIPPET_LEADING_LINE_LABEL[scanner];
  const perLine = SNIPPET_LINE_NUMBER_PREFIX[scanner];
  const text = (label ? snippet.replace(label, '') : snippet)
    .split(/\r?\n/)
    .map((l) => (perLine ? l.replace(perLine, '') : l).trim())
    .join('\n')
    .trim();
  if (!text || SNIPPET_NOT_CODE[scanner] === text || MASKED_TEXT.test(text)) return null;
  return text;
}

/**
 * Which earlier decision, if any, each new finding of a scan inherits (owner's
 * ruling 2026-11-15: scanner, rule, file AND line; the code snippet breaks the
 * tie when lines shift). The rules, in order:
 *
 *  1. Same line: a prior decision with the same scanner, rule, file and line
 *     carries, to every finding at that line, unless both snippets are
 *     comparable and differ (0.2.2 review): then other code sits at the old line,
 *     and the finding goes to rule 2 like one with no decision at its line. When
 *     either snippet is not comparable (none, blank, a placeholder, masked) the
 *     line alone decides, as the owner ruled.
 *  2. Shifted line: a finding with a line and no prior decision at it (or one
 *     set aside by rule 1) takes a
 *     prior decision of the same scanner, rule and file at another line only when
 *     both snippets are non-empty and equal after {@link comparableSnippet}, and
 *     each such decision goes to ONE finding. A decision that matched any finding
 *     by rule 1 is used up. Ties are decided over the whole scan, not in arrival
 *     order: the pair with the smallest line distance first, then the lower new
 *     line, then the lower old line, then the finding that came first.
 *  3. No line: a finding with a null line takes the prior decision of the same
 *     scanner, rule and file that also had no line, as before this change. There
 *     is no line to match: dependency findings (trivy, grype, syft) are keyed by
 *     the lockfile, and a scanner that reports no line cannot be told apart by one.
 *     It is not used up; every such finding in the file carries it.
 *  4. Anything else is stored open.
 *
 * `fixed` decisions are matched like any other; {@link dispositionAtInsert} then
 * stores the finding open with `metadata.earlierFixed`.
 *
 * Keyed by {@link inScanDedupKey}; a copy with the same key shares the first
 * copy's match (the in-process loop drops such copies anyway).
 */
export function matchPriorDismissals(
  priors: ReadonlyMap<string, readonly PriorDismissal[]>,
  results: ReadonlyArray<{ scanner: string; findings?: readonly NormalizedFinding[] | null }>,
): Map<string, CarryMatch> {
  const matches = new Map<string, CarryMatch>();
  const used = new Set<PriorDismissal>();
  const seen = new Set<string>();
  const shifted: Array<{ key: string; order: number; line: number; snippet: string; scanner: string; candidates: readonly PriorDismissal[] }> = [];

  for (const result of results) {
    for (const finding of result.findings || []) {
      const key = inScanDedupKey(result.scanner, finding);
      if (seen.has(key)) continue;
      seen.add(key);
      const fp = findingFingerprint(result.scanner, finding.ruleId, finding.filePath);
      const candidates = fp ? priors.get(fp) : undefined;
      if (!candidates?.length) continue;
      const line = finding.lineNumber ?? null;
      if (line === null) {
        const prior = candidates.find((p) => p.lineNumber === null);
        if (prior) matches.set(key, { prior, matchedBy: 'no_line', toLine: null });
        continue;
      }
      const snippet = comparableSnippet(result.scanner, finding.codeSnippet);
      const exact = candidates.find((p) => p.lineNumber === line);
      if (exact) {
        const was = comparableSnippet(result.scanner, exact.codeSnippet);
        if (snippet === null || was === null || snippet === was) {
          matches.set(key, { prior: exact, matchedBy: 'same_line', toLine: line });
          used.add(exact);
          continue;
        }
      }
      if (snippet !== null) shifted.push({ key, order: shifted.length, line, snippet, scanner: result.scanner, candidates });
    }
  }

  const pairs: Array<{ key: string; order: number; line: number; prior: PriorDismissal; oldLine: number }> = [];
  for (const s of shifted) {
    for (const prior of s.candidates) {
      if (prior.lineNumber === null || used.has(prior)) continue;
      if (comparableSnippet(s.scanner, prior.codeSnippet) !== s.snippet) continue;
      pairs.push({ key: s.key, order: s.order, line: s.line, prior, oldLine: prior.lineNumber });
    }
  }
  pairs.sort((a, b) => Math.abs(a.line - a.oldLine) - Math.abs(b.line - b.oldLine)
    || a.line - b.line || a.oldLine - b.oldLine || a.order - b.order);
  for (const p of pairs) {
    if (used.has(p.prior) || matches.has(p.key)) continue;
    used.add(p.prior);
    matches.set(p.key, { prior: p.prior, matchedBy: 'same_code', toLine: p.line });
  }
  return matches;
}

/** The `dismissed_reason` of a finding stored with a status carried from an earlier scan. */
export function carriedForwardReason(match: CarryMatch): string {
  const { prior } = match;
  const when = prior.scanDate ? ` (${prior.scanDate.slice(0, 10)})` : ' (date not recorded)';
  const why = (prior.reason ? `; reason given there: ${prior.reason}` : '; no reason was recorded there')
    + (prior.confirmedByUser ? ' (AI triage wrote that reason; a user then dismissed the finding without one of their own)' : '');
  // The matched row can be in a later scan than the decision (a carried row).
  const inRow = prior.rowScanId && prior.rowScanId !== prior.scanId ? ` in scan ${prior.rowScanId}` : '';
  const how = match.matchedBy === 'same_line'
    ? `at the same line (line ${match.toLine}${inRow ? `, as${inRow}` : ''})`
    : match.matchedBy === 'same_code'
      ? `by the same code at a different line (line ${prior.lineNumber}${inRow} → line ${match.toLine})`
      : 'by file alone, as the finding has no line number';
  return `${CARRIED_FORWARD_REASON_PREFIX}from scan ${prior.scanId}${when}: the same scanner, rule and file `
    + `was marked ${prior.status} there, matched ${how}${why}`;
}

/** The status, reason and metadata a finding is inserted with. */
export interface InsertDisposition {
  status: string;
  /** Null when the finding is stored open. */
  dismissedReason: string | null;
  /** Merged into the finding's metadata. */
  metadata: Record<string, unknown>;
}

/**
 * How a finding is stored at insert time, before enrichment, framework
 * suppressions, user rules, dedup and triage run (each of those only touches
 * findings still `open`).
 *
 * The order, and why:
 *
 *  1. A decision CARRIED FORWARD from an earlier scan (a person's or a user
 *     rule's; not dedup's, a default exclusion's, AI triage's or an earlier
 *     version's framework or dataflow dismissal, see
 *     {@link batchGetPriorDismissedStatuses}) keeps its status: it was made about
 *     this scanner, rule and file, at this line or about this code
 *     ({@link matchPriorDismissals}). Its reason names the scan, the date, how it
 *     matched and the earlier reason ({@link carriedForwardReason}).
 *  2. `fixed` is NOT carried: a finding the scanner reports again is not fixed.
 *     It is stored open, and `metadata.earlierFixed` records which scan had
 *     marked it fixed.
 *  3. A finding a scanner's default rule set aside (`metadata.defaultExclusion`,
 *     left-out.ts) is stored `ignored` with `[Auto] Default exclusion ...`. When it
 *     is also carried forward, the carried status stands and the reason names
 *     both facts, carried-forward first.
 *
 * A user's suppression rule (applySuppressions) runs after the insert, on open
 * findings only, so it never overrides either of the above.
 */
export function dispositionAtInsert(
  finding: Pick<NormalizedFinding, 'metadata'>,
  match: CarryMatch | null,
): InsertDisposition {
  const exclusion = defaultExclusionOf(finding);
  const exclusionReason = exclusion ? defaultExclusionReason(exclusion) : null;
  const prior = match?.prior ?? null;
  if (match && prior && prior.status !== 'fixed') {
    const carried: CarriedForwardMark = {
      fromScanId: prior.scanId, fromScanDate: prior.scanDate, status: prior.status, reason: prior.reason,
      matchedBy: match.matchedBy, viaScanId: prior.rowScanId, fromLine: prior.lineNumber, toLine: match.toLine,
      ...(prior.confirmedByUser ? { confirmedByUser: true as const } : {}),
    };
    return {
      status: prior.status,
      dismissedReason: carriedForwardReason(match)
        + (exclusionReason ? `. Also set aside by this scan: ${exclusionReason}` : ''),
      metadata: { carriedForward: carried },
    };
  }
  const earlierFixed = prior?.status === 'fixed'
    ? { earlierFixed: { scanId: prior.scanId, scanDate: prior.scanDate, reason: prior.reason } }
    : {};
  if (exclusionReason) return { status: 'ignored', dismissedReason: exclusionReason, metadata: earlierFixed };
  return { status: 'open', dismissedReason: null, metadata: earlierFixed };
}

/** Rule id of the in-scan duplicate drop, in the `_finding_intake` row's `evidence.leftOut`. */
export const IN_SCAN_DUPLICATE_RULE = 'finding-intake.in-scan-duplicate';

/** `<scanner> <rule> <file>:<line>` of a dropped duplicate; the path is scan-target text (sanitized). */
function duplicateExample(scanner: string, finding: Pick<NormalizedFinding, 'ruleId' | 'filePath' | 'lineNumber'>): string {
  const where = finding.filePath ? sanitizeScanPath(finding.filePath) : '(no file)';
  return `${scanner} ${finding.ruleId ?? '(no rule)'} ${where}${finding.lineNumber != null ? `:${finding.lineNumber}` : ''}`;
}

/**
 * The `_finding_intake` AUDIT row: what the queue itself left out between the
 * scanners' results and the findings table. Today one rule, the in-scan
 * duplicate drop: a finding with the same scanner, rule, title, file and line as
 * one already stored for this scan is not stored again (the in-memory key above,
 * and `idx_findings_unique_per_scan` for the same key with a null rule read as ''
 * and a null line as 0). Listed on every completed scan, with count 0 when
 * nothing was dropped: the rule applied.
 *
 * Same shape as `_file_inventory` (pipeline.ts): `success: true`, never
 * `skipped`, no `filesAnalyzed`, so the coverage readers that strip `_` rows
 * (toCoverageEntries, toAttestedAnalyzers, the controller) see no analyzer here.
 */
export function findingIntakeAuditRow(dropped: number, examples: readonly string[]): ScannerResult {
  return {
    scanner: '_finding_intake',
    success: true,
    findings: [],
    duration: 0,
    evidence: {
      scanScope: `${dropped} duplicate finding(s) within this scan were stored once`,
      leftOut: [leftOutCounted({
        rule: IN_SCAN_DUPLICATE_RULE,
        what: 'Findings with the same scanner, rule, title, file and line as a finding already stored '
          + 'for this scan; the first one is stored, the copies are not. Copies that differ only in '
          + 'column, snippet or description are dropped too. Examples are `<scanner> <rule> <file>:<line>`.',
        why: 'A scanner that reports one finding twice (several rules files, several passes) would '
          + 'otherwise count it twice in the totals and the score.',
        source: 'the pipeline: scan.queue.ts in-scan dedup key, and the unique index '
          + 'idx_findings_unique_per_scan (postgres/init.sql)',
      }, dropped, 'findings', examples)],
    },
  };
}

/**
 * Whether `db.execute` rejected with a unique violation (SQLSTATE 23505).
 * drizzle-orm wraps the driver's error in its own DrizzleQueryError ('Failed
 * query: ...'), which has no `code`; the pg error, with `code: '23505'`, is its
 * `cause`. Measured 2026-11-15 against PostgreSQL
 * (tests/integration/n8n-import-store.itest.ts). Until 0.2.2 both insert loops
 * read `code` on the wrapper only, so a copy the unique index refused (one the
 * in-memory key does not catch: a null line and line 0, a null rule and '')
 * failed the whole scan instead of being counted.
 */
export function isUniqueViolation(error: unknown): boolean {
  const e = error as { code?: unknown; cause?: { code?: unknown } | null } | null | undefined;
  return e?.code === '23505' || e?.cause?.code === '23505';
}

/**
 * The in-scan duplicate drop, used by both transports that store findings (the
 * worker below and `POST /internal/findings/import`), so both drop and count the
 * same copies. `admit` is false for a finding whose {@link inScanDedupKey} was
 * already admitted (counted as dropped); `duplicate` counts one the unique index
 * refused (23505: the same key with a null rule read as '' and a null line as 0);
 * `auditRow` is the `_finding_intake` row stored in scanners_executed.
 */
export function createFindingIntake() {
  const seen = new Set<string>();
  const examples: string[] = [];
  let dropped = 0;
  const duplicate = (scanner: string, finding: NormalizedFinding): void => {
    dropped++;
    if (examples.length < LEFT_OUT_MAX_EXAMPLES) examples.push(duplicateExample(scanner, finding));
  };
  return {
    admit(scanner: string, finding: NormalizedFinding): boolean {
      const key = inScanDedupKey(scanner, finding);
      if (seen.has(key)) {
        duplicate(scanner, finding);
        return false;
      }
      seen.add(key);
      return true;
    },
    duplicate,
    dropped: (): number => dropped,
    auditRow: (): ScannerResult => findingIntakeAuditRow(dropped, examples),
  };
}

/** Build a fingerprint key for dismissed-status lookup */
export function findingFingerprint(scanner: string, ruleId: string | null, filePath: string | null): string | null {
  if (!ruleId && !filePath) return null;
  return `${scanner}:${ruleId ?? ''}:${filePath ?? ''}`;
}

/**
 * REQ-SB-029 — every bonus's substantiation rule, in one exported pure function.
 *
 * Extracted 2026-08-14 (wave 5) from the worker body for exactly one reason:
 * while this logic was inline, scan.queue.test.ts's "bonus computation logic"
 * block RE-IMPLEMENTED each rule locally and asserted its own copy — one arm
 * was literally `expect(3 >= 2)`. That is the fourth refutation pattern (a
 * green test proving nothing), and REQ-SB-029's acceptance ("test per bonus")
 * cannot be met against code a test cannot reach.
 *
 * The rules are UNCHANGED — this is a lift, not a redesign. The common shape is
 * REQ-SB-029 itself: a bonus is granted only when the analyzer that would
 * substantiate it ran (`success && !skipped`); an absent or skipped analyzer
 * yields false, never a default-true.
 *
 * `hasSignedAttestation` is always false here: it is granted only after real
 * signing succeeds AND coverage substantiates it (the REQ-SB-029 gate at the
 * attestation site below), never from scan results alone.
 */

/**
 * RE-EXPORTED, NOT DECLARED (Q35 item (b), 2026-08-17). The declaration — and its
 * whole CISO-B1 header — moved to `services/assurance/quality-score.ts`, next to
 * `TERMINAL_QUALITY_LEVEL` and `assessCoverage`, the other two owners of the
 * not-assessed decision.
 *
 * WHY IT MOVED. It is a pure verdict rule with no I/O, and it was living in a
 * BullMQ module that constructs a `Queue` at import time. That is why SIX suites
 * must `vi.mock` this module, and why closing the n8n transport parity had to
 * convert two of those mocks from total to PARTIAL factories (see the identical
 * comment blocks in `coverage-read-paths.test.ts` and
 * `n8n-hooks.coverage-verdict.test.ts`): a total factory silently made this symbol
 * `undefined` inside those suites, and nine arms took a 500 against it. A verdict
 * rule that cannot be imported without a queue is a verdict rule that gets mocked
 * away.
 *
 * The re-export keeps `n8n-hooks.routes.ts`, `scan.queue.test.ts` and the two
 * partial mocks working with no edit at all.
 */
export { terminalVerdictForUnassessedScan };

/**
 * THE row projection: one `ScannerResult` → one `scanners_executed` row.
 *
 * Hoisted out of the worker body and EXPORTED (Q35 item (c), 2026-08-17). It was a
 * local `const` inside the job handler, reachable by nothing, and three hand-kept
 * copies of it now exist:
 *
 *   1. this one, the original;
 *   2. `deriveImportCoverage` in `routes/n8n-hooks.routes.ts`, which has to build
 *      the same shape for the import transport;
 *   3. a verbatim copy in `services/scanners/files-analyzed-semantics.test.ts:556`,
 *      whose sibling arm asserts the copy has not drifted by grepping THIS file's
 *      source text — a drift detector, which is what you write when you cannot
 *      import the thing.
 *
 * That is the same drift surface CISO B1 was about: a projection every consumer
 * re-types is a projection every consumer is free to get subtly wrong, and
 * `scanners_executed` is what the scorer, the attestation predicate, the dashboard
 * coverage table and the SARIF generator all read. Exporting it makes ONE of them
 * canonical. The other two are NOT rewritten here (one is in another builder's
 * files, one is already-committed test evidence) — collapsing them onto this export
 * is a follow-up.
 *
 * The declaration text is unchanged, deliberately: two suites pin the literal string
 * `const toExecutedEntry = (r: ScannerResult) => ({` against this file's source
 * (`fault-injection-matrix.test.ts` T-FM0b, `files-analyzed-semantics.test.ts` C1),
 * and `export const …` still contains it.
 *
 * Returns a superset of `ScannerCoverageEntry` (it also carries `skipHint`,
 * `findings` and `duration`, which the DB row keeps and the scorer ignores), so the
 * mapped array is passed straight to `calculateQualityScore` with no adaptation.
 */
export const toExecutedEntry = (r: ScannerResult) => ({
  scanner: r.scanner,
  success: r.success,
  skipped: r.skipped || false,
  skipReason: r.skipReason || null,
  // Scrubbed for the same reason as `error`, and it was missed the first time
  // (gate (e) round 8, HIGH). `skipHint` is operator prose that interpolates the
  // TARGET URL — pa11y's target_unreachable hint carries the pa11y/Puppeteer
  // message ("net::ERR_CONNECTION_REFUSED at <url>"), nuclei's names the abandoned
  // address — and it lands in this same `scanners_executed` column, which
  // `GET /scans/:id`, the SARIF invocation, GitLab SAST and the markdown report
  // read. A DAST context reached as `https://user:pass@host` therefore wrote that
  // credential into all of them by a different field than the one that had just
  // been hardened. NOT the signed attestation predicate: `toAttestedAnalyzers`
  // (scan-coverage.ts) projects neither `skipHint` nor `error` into it — an
  // earlier version of this comment said otherwise (gate (e) round 9, LOW).
  skipHint: r.skipHint ? scrubDiagnostic(r.skipHint) : null,
  findings: r.findings.length,
  duration: r.duration,
  // REDACTED on the way to persistence (INC-4 backlog). Scanner `error` strings
  // are built from raw tool stderr — REQ-SB-074 deliberately carries ZAP's
  // stderr into `error` rather than /dev/null, and the other scanners follow the
  // same pattern — so a tool that echoes a registry credential, a bearer token or
  // a connection string in its diagnostics wrote it verbatim into
  // `scans.scanners_executed`, which the dashboard, the SARIF export, GitLab SAST
  // and the markdown report read (the signed predicate does not carry `error`).
  // `redactSecrets` is the same helper
  // attestation.ts:914 and consent-gate.ts:393 already apply to error text on
  // their own persistence paths; this closes the third one. Redaction is
  // best-effort by construction (see consent-disclosures.ts) — it lowers the
  // blast radius of a leaking tool, it is not a guarantee no secret survives.
  //
  // DEFENCE IN DEPTH, not the only control: `briefly()` in run-tool.ts scrubs
  // every `error` runTool builds, and `POST /internal/scanners/execute` scrubs at
  // its own boundary. Kept here because a scanner's own catch block can build an
  // `error` without going through `briefly()` — sqlmap.ts returns `error.message`
  // from a rejected shell exec, whose "Command failed: <cmd>" carries the DAST
  // login it put on the command line. `scrubDiagnostic` DROPS that argv line
  // rather than redacting it, because an ordinary password has no shape
  // `redactSecrets` can recognise (gate (e) round 9, HIGH).
  //
  // Capped AFTER redaction — slicing first could cut a secret and persist a
  // prefix of it — and the cut is marked.
  error: r.error ? scrubDiagnostic(r.error) : null,
  evidence: redactEvidenceProse(r.evidence),
});

/**
 * Redact the OPERATOR-PROSE fields of `ScanEvidence` before persistence.
 *
 * `evidence` sits in the same `scans.scanners_executed` column as `error`, read by
 * the same dashboard, SARIF export and reports — and it was going in verbatim.
 * (Not the signed predicate: `toAttestedCoverage` strips `configuration` and
 * `scanScope`; see scan-coverage.ts.) `configuration` is free text that interpolates job data directly:
 * zap.ts, artillery.ts, gatling.ts and locust.ts all write the DAST target URL
 * into it. A project whose DAST context uses userinfo credentials to reach a
 * staging app — `https://user:pass@host`, an ordinary way to do it — therefore
 * wrote that credential into persisted evidence. `redactSecrets` already carries a
 * URI-userinfo rule, so the helper covers it.
 *
 * CAPPED, with the cut marked (gate (e) round 9, LOW): both fields interpolate
 * attacker-authored input of unbounded length — pa11y's `scanScope` lists up to
 * 20 `.pa11yci` URLs, each with no length limit — into a JSONB column.
 *
 * ONLY the prose fields are touched. `filesAnalyzed`, `coverageSource` and
 * `filesReadLog` carry coverage-machinery invariants (REQ-SB-067 provenance, and
 * `filesReadLog.length < filesAnalyzed` meaning "the list was cut"); running a
 * regex over them could corrupt a sanitized path or a count, so they pass through
 * untouched.
 */
export const redactEvidenceProse = (evidence: ScannerResult['evidence']) => {
  if (!evidence) return null;
  const { configuration, scanScope } = evidence;
  if (configuration === undefined && scanScope === undefined) return evidence;
  return {
    ...evidence,
    ...(configuration !== undefined ? { configuration: scrubDiagnostic(configuration) } : {}),
    ...(scanScope !== undefined ? { scanScope: scrubDiagnostic(scanScope) } : {}),
  };
};

export function computeQualityBonuses(
  results: ScannerResult[],
  profileCount: number,
  enrichmentResults: Map<string, EnrichmentResult>,
) {
  const successfulScannerNames = results.filter(r => r.success && !r.skipped).map(r => r.scanner);
  const scannerHasNoFindings = (name: string) =>
    results.find(r => r.scanner === name && r.success)?.findings.length === 0;

  // Check mutation testing score from stryker/mutmut/pitest evidence
  const mutationScanners = ['stryker', 'mutmut', 'pitest'];
  const mutationResult = results.find(r =>
    mutationScanners.includes(r.scanner) && r.success && !r.skipped
  );
  const mutationScore = mutationResult?.evidence?.configuration
    ? parseFloat(mutationResult.evidence.configuration.match(/score[:\s]*(\d+)/i)?.[1] || '0')
    : (mutationResult?.findings.length === 0 ? 100 : 0);

  // Test runner bonuses
  const testScanners = ['jest', 'pytest'];
  const testResults = results.filter(r => testScanners.includes(r.scanner) && r.success && !r.skipped);
  const allTestsPassing = testResults.length > 0 && testResults.every(r =>
    r.findings.filter(f => f.ruleId.endsWith('-FAIL') || f.ruleId.endsWith('-ERROR') || f.ruleId.endsWith('-NO-TESTS')).length === 0
  );
  const highTestCoverage = testResults.length > 0 && testResults.every(r => {
    if (!r.evidence?.configuration) return false;
    const match = r.evidence.configuration.match(/coverage[:\s]*(\d+)/i);
    return match ? parseFloat(match[1]) >= 80 : false;
  });

  return {
    hasSbom: successfulScannerNames.includes('syft'),
    hasSignedAttestation: false, // granted only after signing + coverage substantiation
    cleanSecrets: successfulScannerNames.includes('gitleaks') && scannerHasNoFindings('gitleaks'),
    cleanIac: successfulScannerNames.includes('checkov') && scannerHasNoFindings('checkov'),
    hasSupplyChainVerification: successfulScannerNames.some(s => ['cosign', 'in-toto'].includes(s)),
    multipleProfilesUsed: profileCount >= 2,
    highMutationScore: !!mutationResult && mutationScore >= 70,
    cleanPackageValidation: successfulScannerNames.includes('package-validator') && scannerHasNoFindings('package-validator'),
    cleanLicenseSnippets: successfulScannerNames.includes('scancode') && scannerHasNoFindings('scancode'),
    noConfirmedExploits: enrichmentResults.size > 0 && hasNoConfirmedExploits(enrichmentResults),
    allTestsPassing,
    highTestCoverage,
  };
}

export interface ScanJobData {
  scanId: string;
  projectId: string;
  userId: string;
  profile: string;
  branch: string;
  commitSha?: string;
  repositoryUrl?: string;
  scanners: string[];
  options?: {
    depth?: 'shallow' | 'full';
    excludePatterns?: string[];
    failThreshold?: string;
    timeout?: number;
    parallel?: boolean;
    healthCheckTimeout?: number;
    /** Minimum mutation score (0-100) to pass without warnings. Default: 20 */
    mutationScoreThreshold?: number;
  };
  // DAST/runtime context (populated from project + per-scan overrides)
  targetUrl?: string;
  containerImage?: string;
  openapiSpecPath?: string;
  authConfig?: {
    loginUrl: string;
    usernameField: string;
    passwordField: string;
    username: string;
    password: string;           // Plaintext — only in-memory during scan execution
    csrfTokenSelector?: string;
    successIndicator: string;
  };
  registryCredentials?: {
    registry: string;
    username: string;
    password: string;           // Plaintext — only in-memory during scan execution
  };
  // The project's test-run settings (migration 031; scanners/test-run-settings.ts). Absent: the defaults.
  /** Extras a Python test run installs in addition to test, tests, testing, dev (pytest, mutmut, hypothesis). */
  pythonTestExtras?: string[];
  /** pytest's step limit in seconds (default 600, at most 1800); the pipeline's limit for pytest follows it. */
  pytestTimeoutSeconds?: number;
  // Scan scope for incremental (PR) scans
  scope?: 'full' | 'incremental';
  prContext?: {
    changedFiles?: string[];
    baseBranch?: string;
    prNumber?: number;
  };
  // Auto-detected context (populated by detectProjectContext in pipeline)
  detectedSpecs?: import('../../types/index.js').DetectedProjectContext;
  // Code-analysis result threaded on in runScanPipeline (consumed by LLM scanners; §12)
  codeAnalysis?: import('../scanners/code-analysis.js').FullAnalysisResult | null;
  // Scan-scoped aggregate LLM token budget (spec §11 R2). Constructed ONCE per scan
  // in runScanPipeline and shared across all LLM stages so total cost is bounded.
  // In-process only — never serialized across the BullMQ/Redis job-data boundary.
  llmBudget?: import('../scanners/llm-agent.js').ScanTokenBudget;
  // The sha that prepareScanTarget actually checked out, written back onto jobData by
  // the pipeline and persisted to scans.commit_sha by the worker. This is what makes a
  // score auditable after the fact: without it the record says which branch was
  // REQUESTED, never which commit was MEASURED. In-process only.
  resolvedCommitSha?: string;
  // F3: per-scanner abort signal threaded onto jobData by runOneScanner's timeout
  // race. When the scanner-level timeout wins, the controller is aborted so the
  // LLM agent loops stop issuing API calls (no orphaned agents draining the
  // shared budget). In-process only — never serialized across the job boundary,
  // like llmBudget. Set/cleared per runOneScanner invocation.
  llmAbortSignal?: AbortSignal;
  /**
   * INC-D defect 4. The terminal state of THIS scan's llm-threatmodel pre-pass,
   * written by runScanPipeline immediately after the pre-pass and consumed by
   * llm-vuln-scan.
   *
   * It exists because the two sources of truth had come apart. llm-vuln-scan scopes
   * itself by reading the STORED `threat_models` row, and llm-threatmodel
   * deliberately persists NOTHING when it fails or returns an incomplete model (it
   * ROLLBACKs so the staleness cache is not poisoned). A threat model that failed on
   * this scan therefore leaves the previous scan's row in place, and llm-vuln-scan
   * would scope to a model of unknown vintage while reporting a clean success. The
   * pipeline ran the pre-pass and threw the outcome away.
   *
   * UNDEFINED MEANS "no pre-pass ran in this process", NOT "the pre-pass failed" —
   * llm-vuln-scan fails OPEN on absence so it stays runnable standalone.
   *
   * In-process only — never serialized across the BullMQ/Redis job-data boundary,
   * like llmBudget and llmAbortSignal.
   */
  llmThreatModelOutcome?: {
    /** True when this scan produced or hash-validated the stored threat model. */
    fresh: boolean;
    /** The pre-pass's own skipReason, for operator-facing copy. */
    skipReason?: string;
  };
}

// Parse Redis URL for connection
function getRedisConnection() {
  const url = new URL(redisUrl);
  return {
    host: url.hostname,
    port: parseInt(url.port) || 6379,
    password: url.password || undefined,
  };
}

const connection = getRedisConnection();

// Create queue
export const scanQueue = new Queue<ScanJobData>('scans', {
  connection,
  defaultJobOptions: {
    attempts: 3,
    backoff: {
      type: 'exponential',
      delay: 5000,
    },
    removeOnComplete: 100,
    removeOnFail: 50,
  },
});

// Add job to queue
export async function addScanJob(data: ScanJobData): Promise<Job<ScanJobData>> {
  const job = await scanQueue.add('scan', data, {
    jobId: data.scanId,
    priority: data.profile === 'quick' ? 1 : data.profile === 'standard' ? 2 : 3,
  });

  logger.info({ scanId: data.scanId, jobId: job.id }, 'Scan job added to queue');

  return job;
}

// Get queue stats
export async function getQueueStats() {
  const [waiting, active, completed, failed] = await Promise.all([
    scanQueue.getWaitingCount(),
    scanQueue.getActiveCount(),
    scanQueue.getCompletedCount(),
    scanQueue.getFailedCount(),
  ]);

  return { waiting, active, completed, failed };
}

/**
 * Trigger n8n scan orchestrator workflow instead of running locally.
 * Falls back to local pipeline if n8n is unavailable.
 */
async function triggerN8nScanWorkflow(jobData: ScanJobData): Promise<boolean> {
  if (!env.N8N_ENABLED) return false;

  try {
    const webhookUrl = `${env.N8N_WEBHOOK_BASE}/scan-orchestrator`;
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(env.N8N_API_KEY ? { 'X-N8N-API-KEY': env.N8N_API_KEY } : {}),
      },
      body: JSON.stringify({
        scanId: jobData.scanId,
        projectId: jobData.projectId,
        userId: jobData.userId,
        profile: jobData.profile,
        branch: jobData.branch,
        commitSha: jobData.commitSha,
        scanners: jobData.scanners,
        callbackUrl: `http://backend:${env.PORT}/internal/findings/import`,
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (response.ok) {
      const result = await response.json() as { executionId?: string };
      if (result.executionId) {
        await db.execute(sql`
          UPDATE scans SET n8n_execution_id = ${result.executionId} WHERE id = ${jobData.scanId}
        `);
      }
      logger.info({ scanId: jobData.scanId, executionId: result.executionId }, 'Scan delegated to n8n');
      return true;
    }

    logger.warn({ scanId: jobData.scanId, status: response.status }, 'n8n webhook failed, falling back to local');
    return false;
  } catch (error) {
    logger.warn({ error, scanId: jobData.scanId }, 'n8n unavailable, falling back to local pipeline');
    return false;
  }
}

// Create worker
export function createScanWorker() {
  // In-process processor only: the chokepoint refuses a sandboxed (file) processor.
  const worker = startQueueWorker<ScanJobData>('scan.queue',
    'scans',
    // Every scan checks out into the one /scan-target, so the whole job runs under
    // withScanTargetLock: two jobs never share the checkout (scan-target-lock.ts).
    (job) => withScanTargetLock(async () => {
      const { scanId, projectId } = job.data;

      logger.info({ scanId, jobId: job.id }, 'Processing scan job');

      try {
        // Update scan status to running. A BullMQ retry re-enters here after the
        // catch below wrote `failed`, an error_message and completed_at for the
        // earlier attempt; clear both so a retry that succeeds does not end
        // `completed` while still carrying the earlier attempt's error.
        const begun = await db.execute(sql`
          UPDATE scans
          SET status = 'running', started_at = NOW(), updated_at = NOW(),
              error_message = NULL, completed_at = NULL
          WHERE id = ${scanId} AND status <> 'cancelled'
        `);
        if (begun.rowCount === 0) {
          logger.info({ scanId }, 'Scan was cancelled before it started');
          return { cancelled: true };
        }

        // Try n8n delegation first
        const delegated = await triggerN8nScanWorkflow(job.data);
        if (delegated) {
          // n8n will handle the rest and call back
          return { delegatedToN8n: true };
        }

        // Run scan pipeline locally (fallback)
        const { scannerResults: results, codeAnalysis, llmBudget } = await runScanPipeline(job.data);

        // Build reachability map from code analysis (if available)
        const reachability = codeAnalysis
          ? await buildReachabilityMap(codeAnalysis.result.endpoints, '/scan-target')
          : null;

        // Track all findings (for score_raw) and open-only (for adjusted score)
        let rawFindings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
        let totalFindings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
        let totalDuration = 0;
        let deduplicatedCount = 0;
        const enrichmentResults = new Map<string, EnrichmentResult>();

        // Batch-fetch all prior dismissed statuses in ONE query (replaces per-finding N+1)
        const dismissedMap = await batchGetPriorDismissedStatuses(projectId, scanId);
        // Which earlier decision each new finding inherits, decided over the whole
        // scan at once (a shifted-line match goes to one finding): matchPriorDismissals.
        const carryMatches = matchPriorDismissals(dismissedMap, results);

        // Deduplicate findings within this scan — same scanner+rule+title+file+line = same finding.
        // Every drop is counted into the `_finding_intake` row of scanners_executed
        // (findingIntakeAuditRow), not only into a log line.
        const intake = createFindingIntake();

        for (const result of results) {
          totalDuration += result.duration;

          for (const finding of result.findings) {
            // Deduplicate: skip if we've already seen this exact finding in this scan
            const dedupKey = inScanDedupKey(result.scanner, finding);
            if (!intake.admit(result.scanner, finding)) continue;

            // Carried-forward status, default exclusion, or open: see dispositionAtInsert.
            const disposition = dispositionAtInsert(finding, carryMatches.get(dedupKey) ?? null);
            let effectiveStatus = disposition.status;

            // Count ALL findings for raw score
            rawFindings[finding.severity]++;
            rawFindings.total++;

            // Enrich finding with code analysis context (if available)
            let enrichment: EnrichmentResult | null = null;
            if (codeAnalysis && reachability && effectiveStatus === 'open') {
              enrichment = enrichFinding(finding, result.scanner, codeAnalysis.result, reachability);

              // Auto-suppress if dataflow analysis confirms sanitization
              const { suppress, reason } = shouldAutoSuppress(enrichment);
              if (suppress) {
                effectiveStatus = 'false_positive';
                enrichment.suppressionReason = reason;
              }
            }

            // Only count open findings toward adjusted severity totals
            if (effectiveStatus === 'open') {
              totalFindings[finding.severity]++;
              totalFindings.total++;
            } else {
              deduplicatedCount++;
            }

            // Translate finding to plain language
            const translated = translateFinding(
              finding.title,
              finding.description,
              finding.severity,
              finding.cweId,
              finding.owaspCategory,
              result.scanner
            );

            // Generate actionable remediation guidance
            const fixDescription = generateFixDescription({
              scanner: result.scanner,
              ruleId: finding.ruleId,
              cweId: finding.cweId,
              title: finding.title,
              description: finding.description,
              originalFix: finding.fixDescription,
            });

            // Build metadata with enrichment data
            const metadata: Record<string, unknown> = {
              ...finding.metadata,
              ...disposition.metadata,
              actionRequired: translated.actionRequired,
              riskExplanation: translated.riskExplanation,
            };
            if (enrichment) {
              metadata.enrichment = {
                reachable: enrichment.reachable,
                reachableFrom: enrichment.reachableFrom,
                dataflowMatch: enrichment.dataflowMatch,
                sanitizationEvidence: enrichment.sanitizationEvidence,
                exploitability: enrichment.exploitability,
              };
            }

            // The insert-time reason (carried forward / default exclusion), or the
            // enrichment's when it auto-suppressed an open finding.
            const dismissedReason = disposition.dismissedReason || enrichment?.suppressionReason || null;

            // Insert finding with carried-forward status if previously dismissed
            // Wrapped in try/catch to handle unique constraint violations from idx_findings_unique_per_scan
            try {
              const insertResult = await db.execute(sql`
                INSERT INTO findings (
                  scan_id, project_id, scanner, rule_id, severity, status,
                  title, description, description_simple,
                  file_path, line_number, column_number,
                  code_snippet, cwe_id, owasp_category, fix_available, fix_description,
                  exploitability, reachable, dataflow_match,
                  metadata,
                  dismissed_reason, dismissed_at
                ) VALUES (
                  ${scanId}, ${projectId}, ${result.scanner}, ${finding.ruleId},
                  ${finding.severity}, ${effectiveStatus}, ${finding.title},
                  ${finding.description}, ${translated.descriptionSimple},
                  ${finding.filePath}, ${finding.lineNumber}, ${finding.columnNumber},
                  ${finding.codeSnippet}, ${finding.cweId}, ${finding.owaspCategory},
                  ${finding.fixAvailable || fixDescription !== null}, ${fixDescription},
                  ${enrichment?.exploitability || null},
                  ${enrichment?.reachable ?? null},
                  ${enrichment?.dataflowMatch || null},
                  ${JSON.stringify(metadata)},
                  ${dismissedReason},
                  ${dismissedReason ? sql`NOW()` : null}
                )
                RETURNING id
              `);

              // Track enrichment for risk score bonus calculation
              if (enrichment && insertResult.rows.length > 0) {
                const findingId = (insertResult.rows[0] as Record<string, unknown>).id as string;
                enrichmentResults.set(findingId, enrichment);
              }
            } catch (insertErr: unknown) {
              // Unique constraint violation (23505) = duplicate finding
              // (idx_findings_unique_per_scan: the same key with a null rule as ''
              // and a null line as 0), counted with the in-memory drops above.
              if (isUniqueViolation(insertErr)) {
                intake.duplicate(result.scanner, finding);
                continue;
              }
              throw insertErr;
            }
          }
        }

        if (intake.dropped() > 0) {
          logger.info({ scanId, inScanDuplicates: intake.dropped() }, 'Duplicate findings deduplicated within scan');
        }

        if (deduplicatedCount > 0) {
          logger.info({ scanId, deduplicatedCount }, 'Findings stored dismissed at insert (carried forward, default exclusion or enrichment)');
        }

        // Apply framework-aware suppressions (runs BEFORE user suppression rules)
        let frameworkNotedCount = 0;
        if (codeAnalysis) {
          const fwSuppressions = getFrameworkSuppressions(
            codeAnalysis.result.frameworks, await readTargetNpmDependencies('/scan-target'));
          frameworkNotedCount = await applyFrameworkSuppressions(scanId, projectId, fwSuppressions);
          if (frameworkNotedCount > 0) {
            logger.info({ scanId, frameworkNotedCount }, 'Framework-default notes written on open findings (none dismissed)');
          }
        }

        // Apply project-level suppression rules to auto-triage findings
        const suppressedCount = await applySuppressions(scanId, projectId);
        if (suppressedCount > 0) {
          logger.info({ scanId, suppressedCount }, 'Findings auto-suppressed by project rules');
        }

        // Collapse grype/trivy SCA duplicates. Runs AFTER the insert loop and the
        // suppression passes (so it never relabels a row someone else already
        // dismissed for a real reason) and BEFORE the count re-query, the quality
        // score and the attestation — otherwise the signed attestation would
        // attest to a finding set containing both copies. Non-fatal by design:
        // a failure here leaves both copies open, which over-counts. That is the
        // safe direction; the unsafe direction is a CVE going missing.
        try {
          const dedup = await applyCrossScannerDedup(scanId);
          if (dedup.duplicates > 0) {
            logger.info({ scanId, ...dedup }, 'Cross-scanner duplicates collapsed');
          }
        } catch (dedupError) {
          logger.warn({ error: dedupError, scanId }, 'Cross-scanner dedup failed (non-fatal)');
        }

        // ── F1: LLM mutation stages BEFORE counts/score/attestation ──────────
        // runTriageStage and verifyTopFindingsForScan suppress FPs/dups and
        // recalibrate severity — they MUTATE finding status/severity. They must
        // run before we re-query counts, compute the score, and sign the
        // attestation, otherwise the score and the signed attestation describe a
        // pre-triage finding set that no longer matches the DB. Each stage stays
        // non-fatal: a throw is caught and logged, and the score then proceeds
        // from the pre-(failed-)stage findings exactly as before. Gated by
        // llmVerifyEnabled (opt-in checked again inside each stage).
        // Candidate-patch generation is deliberately NOT here — it does not mutate
        // findings or the score, so it runs LAST (after attestation).
        if (llmVerifyEnabled) {
          // 1. Triage: N-vote verify, cross-scanner dedupe, FP exclusion, recalibration.
          //    Sets llm_verified on findings it handles so verifyTopFindingsForScan skips them (§12).
          //
          // ── REQ-SB-SEC-027 AC-2 — checked BEFORE the stage is dispatched ─────
          //
          // Per stage, not once for all three. The horizon can pass during a long
          // scan, and a latch that cleared while triage was running must let
          // verification run. Each stage also has to leave its OWN record: a scan
          // that omitted two analyzers because a third consulted the latch on their
          // behalf is exactly the invisible-stage coverage lie INC-D closed.
          const triageLatch = checkQuotaLatch();
          if (triageLatch) {
            logger.warn(
              {
                scanId,
                until: new Date(triageLatch.until).toISOString(),
                remainingMs: triageLatch.remainingMs,
              },
              'llm-triage not dispatched — process-wide LLM quota latch is holding',
            );
            results.push(quotaLatchSkipRecord(
              'llm-triage', triageLatch,
              'findings from this scan were not triaged.',
            ));
          } else {
            // NFR-SB-P002 / Q8: hoisted OUT of the try so the catch can report the wall
            // clock the stage actually burned. Same device as `pipeline.ts`'s hoisted
            // `startTime`, and for the same reason — a failure path that reports no
            // duration is a failure path that cannot be diagnosed.
            const triageStart = Date.now();
            try {
              // §11 R2: pass the scan-scoped budget already partially consumed by the
              // in-pipeline LLM scanners so triage shares the single aggregate ceiling.
              // NFR-SB-P002 / Q8: bounded by the stage wall clock. Triage has the largest
              // fan-out of the three (MAX_FINDINGS × VOTES calls), so it is the stage
              // whose unbounded worst case was worst.
              const triage = await withStageDeadline(
                'llm-triage',
                env.LLM_TRIAGE_MAX_WALL_MS,
                () => runTriageStage(scanId, llmBudget ?? undefined),
              );
              // G-5: a degraded triage (broken vote quorum, unvoted findings, stage
              // error) is a COVERAGE GAP, not a quiet partial. Push its record into
              // `results` HERE — before `scannersExecuted` is built below — so the skip
              // is persisted to scanners_executed, drops the coverage percentage, and
              // shows up in the report and the Scanner Coverage UI.
              //
              // INC-D / operator decision D3: this push is now UNCONDITIONAL. It used
              // to be `if (triage.coverage.skipped)`, so a CLEAN triage pushed nothing
              // and the stage vanished from the record — meaning a working llm-triage
              // (a CORE-tier analyzer) got no coverage credit and was indistinguishable
              // from one that never ran. Q8 also requires per-analyzer wall clock for
              // all three post-pipeline stages, which is impossible for a stage that
              // emits no analyzer record.
              results.push(triage.coverage);
              if (triage.triaged > 0 || triage.duplicates > 0 || triage.falsePositives > 0 || triage.recalibrated > 0) {
                logger.info({ scanId, ...triage }, 'LLM triage stage completed');
              }
            } catch (triageError) {
              const elapsed = Date.now() - triageStart;
              logger.warn(
                { error: triageError, scanId, duration: elapsed },
                'LLM triage failed (non-fatal)',
              );
              // INC-D: a throw that escapes runTriageStage's own catch must still leave
              // a record. Without this the stage is invisible on exactly the failures
              // its internal handling did not anticipate.
              // NFR-SB-P002 / Q8: a wall-clock expiry rejects into this same catch, so the
              // timeout degrades down the loud-skip path that already existed rather than
              // a parallel one.
              results.push(stageEscapeRecord(
                'llm-triage', triageError, elapsed,
                'findings from this scan were not triaged.',
              ));
            }
          }

          // 2. Exploit verification — naturally skips llm_verified-set findings.
          //
          // REQ-SB-SEC-027 AC-2: re-checked, not inherited from triage's check above.
          // This is also the ONE stage the agent-entry latch check in `llm-agent.ts`
          // cannot cover — llm-verifier calls the bridge client directly rather than
          // going through `runBoundedAgent` — so for this stage the queue-side check
          // is the only thing standing between an exhausted quota and a fresh runner.
          const verifierLatch = checkQuotaLatch();
          if (verifierLatch) {
            logger.warn(
              {
                scanId,
                until: new Date(verifierLatch.until).toISOString(),
                remainingMs: verifierLatch.remainingMs,
              },
              'llm-verifier not dispatched — process-wide LLM quota latch is holding',
            );
            results.push(quotaLatchSkipRecord(
              'llm-verifier', verifierLatch,
              'no finding was verified.',
            ));
          } else {
            // NFR-SB-P002 / Q8: hoisted for the same reason as `triageStart` above.
            const verifierStart = Date.now();
            try {
              // INC-D defect 1. This used to be `const llmVerified: number = await ...`
              // with the result thrown away unless positive, and a `catch` that logged
              // and pushed NOTHING. Measured on the F-B capture: llm-verifier was
              // ABSENT from scanners_executed altogether — on success AND on failure.
              // Worse, the catch was DEAD for the failure it was meant to handle,
              // because verifyFindingWithLLM swallows every per-finding error and
              // returns null, so a bridge outage never threw. The stage now returns its
              // own coverage record on every path and it is always recorded.
              // NFR-SB-P002 / Q8: bounded by the stage wall clock. This stage's internal
              // per-request timeout is 30s (llm-verifier.ts `AbortSignal.timeout`), but it
              // issues one request per finding up to LLM_VERIFY_MAX_FINDINGS and its bridge
              // path is bounded only by CLAUDE_BRIDGE_TIMEOUT_MS per call — neither bounds
              // the stage.
              const verifier = await withStageDeadline(
                'llm-verifier',
                env.LLM_VERIFY_MAX_WALL_MS,
                () => verifyTopFindingsForScan(scanId, llmBudget ?? undefined),
              );
              results.push(verifier.coverage);
              if (verifier.verified > 0) {
                logger.info(
                  { scanId, llmVerified: verifier.verified, attempted: verifier.attempted },
                  'LLM exploit verification completed',
                );
              }
            } catch (llmError) {
              const elapsed = Date.now() - verifierStart;
              logger.warn(
                { error: llmError, scanId, duration: elapsed },
                'LLM verification failed (non-fatal)',
              );
              // Backstop: the stage handles its own failures internally now, so this
              // fires only if something escapes it entirely. It must still leave a mark.
              // NFR-SB-P002 / Q8: it is also where a wall-clock expiry lands, and that one
              // is NOT hypothetical — the stage cannot self-report a hang it is stuck in.
              results.push(stageEscapeRecord(
                'llm-verifier', llmError, elapsed,
                'no finding was verified.',
              ));
            }
          }
        }

        // Re-query BOTH counters from DB — the authoritative source of truth.
        // In-memory counters drift because:
        //   1. rawFindings counts findings that fail the DB unique constraint
        //   2. totalFindings misses status changes from framework suppressions
        //   3. User suppression rules change open→suppressed after insertion
        //   4. F1: LLM triage/verification (run just above) suppress FPs/dups and
        //      recalibrate severity, changing open-severity counts in the DB
        const countsResult = await db.execute(sql`
          SELECT
            COUNT(*) FILTER (WHERE severity = 'critical') as raw_critical,
            COUNT(*) FILTER (WHERE severity = 'high')     as raw_high,
            COUNT(*) FILTER (WHERE severity = 'medium')   as raw_medium,
            COUNT(*) FILTER (WHERE severity = 'low')      as raw_low,
            COUNT(*) FILTER (WHERE severity = 'info')     as raw_info,
            COUNT(*)                                       as raw_total,
            COUNT(*) FILTER (WHERE severity = 'critical' AND status = 'open') as adj_critical,
            COUNT(*) FILTER (WHERE severity = 'high'     AND status = 'open') as adj_high,
            COUNT(*) FILTER (WHERE severity = 'medium'   AND status = 'open') as adj_medium,
            COUNT(*) FILTER (WHERE severity = 'low'      AND status = 'open') as adj_low,
            COUNT(*) FILTER (WHERE severity = 'info'     AND status = 'open') as adj_info,
            COUNT(*) FILTER (WHERE status = 'open')                           as adj_total
          FROM findings WHERE scan_id = ${scanId}
        `);
        const countsRow = countsResult.rows[0] as Record<string, unknown>;
        rawFindings = {
          critical: parseInt(countsRow.raw_critical as string) || 0,
          high: parseInt(countsRow.raw_high as string) || 0,
          medium: parseInt(countsRow.raw_medium as string) || 0,
          low: parseInt(countsRow.raw_low as string) || 0,
          info: parseInt(countsRow.raw_info as string) || 0,
          total: parseInt(countsRow.raw_total as string) || 0,
        };
        totalFindings = {
          critical: parseInt(countsRow.adj_critical as string) || 0,
          high: parseInt(countsRow.adj_high as string) || 0,
          medium: parseInt(countsRow.adj_medium as string) || 0,
          low: parseInt(countsRow.adj_low as string) || 0,
          info: parseInt(countsRow.adj_info as string) || 0,
          total: parseInt(countsRow.adj_total as string) || 0,
        };

        const scannersExecuted = results.map(toExecutedEntry);

        // Check if project has used multiple profiles historically
        const profileHistoryResult = await db.execute(sql`
          SELECT COUNT(DISTINCT profile) as profile_count
          FROM scans
          WHERE project_id = ${projectId} AND status = 'completed'
        `);
        const profileCount = parseInt((profileHistoryResult.rows[0] as Record<string, unknown>).profile_count as string) || 0;

        // REQ-SB-029: the substantiation rules live in the exported
        // computeQualityBonuses (top of this file) so the per-bonus tests
        // exercise the production rules, not a copy.
        const qualityBonuses = computeQualityBonuses(results, profileCount, enrichmentResults);

        // REQ-SB-SEC-071: coverage MUST reach the scorer. `calculateQualityScore` grew a
        // coverage-ceiling rule, but a ceiling that is never passed its input cannot fire
        // — which is the same defect class the rule exists to close. Pass `scannersExecuted`
        // at EVERY call site; a bare two-arg call silently scores as if coverage were
        // perfect, and `coverage.evaluated` would report false while the number looked fine.
        const { score: scoreRaw } = calculateQualityScore(rawFindings, qualityBonuses, scannersExecuted);
        const {
          score: adjScore,
          qualityLevel: adjQualityLevel,
          // INC-E: the coverage assessment that ceilinged this score is the SAME
          // one that goes into the signed predicate. Captured here rather than
          // recomputed at the attestation, so the attested coverage block and
          // the attested score can never describe different readings.
          coverage: coverageAssessment,
        } = calculateQualityScore(totalFindings, qualityBonuses, scannersExecuted);
        let score = adjScore;
        let qualityLevel = adjQualityLevel;

        const terminalVerdict = terminalVerdictForUnassessedScan(results);
        if (terminalVerdict) {
          qualityLevel = terminalVerdict as typeof qualityLevel;
        }

        // Build code analysis summary for the scans table
        const codeAnalysisSummary = codeAnalysis ? {
          languages: codeAnalysis.result.languages.map(l => l.language),
          frameworks: codeAnalysis.result.frameworks.map(f => f.name || f.framework),
          endpointCount: codeAnalysis.result.endpoints.length,
          authPatternCount: codeAnalysis.result.authPatterns.length,
          dataFlowCount: codeAnalysis.result.dataFlows.length,
          enrichedFindings: enrichmentResults.size,
          frameworkNoted: frameworkNotedCount,
          durationMs: codeAnalysis.metadata.durationMs,
        } : null;

        // Update scan with results (score_raw = raw score from all findings, score = adjusted)
        //
        // REQ-SB-063 / INT-002: coverage_* columns are written from the SAME
        // `coverageAssessment` object captured above (line ~778) — the one
        // `calculateQualityScore` returned alongside the score and that later
        // goes into the signed attestation (`toAttestedCoverage(coverageAssessment)`
        // below). Not recomputed here. INC-E's whole point is that the attested
        // coverage and the scored coverage are one reading; a third read of
        // `scanners_executed` at persistence time would be a fourth opportunity
        // for that reading to drift from the other two.
        // The rows stored as scans.scanners_executed: the analyzers, plus the
        // _finding_intake audit row (see the UPDATE). Named so the signed
        // attestation's left-out list (v3) is read from exactly what is stored.
        const storedScannersExecuted = [
          ...scannersExecuted,
          toExecutedEntry(intake.auditRow()),
        ];
        await db.execute(sql`
          UPDATE scans
          SET
            status = 'completed',
            error_message = NULL,
            score = ${score},
            score_raw = ${scoreRaw},
            quality_level = ${qualityLevel},
            findings_count = ${JSON.stringify({ ...totalFindings, raw: rawFindings })},
            -- Plus the _finding_intake audit row (in-scan duplicates dropped). Appended
            -- here, after scoring: assessCoverage counts every entry it is given in
            -- totalScanners/executedCount, so it must not see a row that is not an
            -- analyzer. Every read path strips _-prefixed rows (toCoverageEntries).
            scanners_executed = ${JSON.stringify(storedScannersExecuted)},
            coverage_assessment = ${JSON.stringify(coverageAssessment)},
            coverage_evaluated = ${coverageAssessment.evaluated},
            coverage_gap_count = ${coverageAssessment.gapCount},
            coverage_executed_count = ${coverageAssessment.executedCount},
            coverage_total_scanners = ${coverageAssessment.totalScanners},
            code_analysis_summary = ${codeAnalysisSummary ? JSON.stringify(codeAnalysisSummary) : null},
            duration = ${totalDuration},
            -- The sha actually checked out by prepareScanTarget. COALESCE keeps any
            -- explicitly requested commit when the pipeline recorded nothing (e.g. a
            -- project with no repo URL, which scans pre-staged contents in place).
            commit_sha = COALESCE(${job.data.resolvedCommitSha ?? null}, commit_sha),
            completed_at = NOW(),
            updated_at = NOW()
          WHERE id = ${scanId}
        `);

        // Update project last scan info
        await db.execute(sql`
          UPDATE projects
          SET
            last_scan_id = ${scanId},
            last_scan_at = NOW(),
            last_score = ${score},
            updated_at = NOW()
          WHERE id = ${projectId}
        `);

        // Create and store attestation
        try {
          // REQ-SB-SEC-033: consent state comes from the SAME column all five LLM
          // stages gate on — now literally the same code, not the same column
          // read five ways. Fetched alongside the name that was already being
          // read: one extra column, no extra round trip, and it cannot race a
          // concurrent project update the way two reads could.
          //
          // INC-H: the co-fetch STAYS for that reason. Only the decision moved.
          const projectResult = await db.execute(sql`
            SELECT p.name, ${CONSENT_SELECT} FROM projects p WHERE p.id = ${projectId}
          `);
          const projectRow = projectResult.rows[0] as Record<string, unknown> | undefined;
          const projectName = (projectRow?.name as string) || 'Unknown';

          // FAIL HONEST, not fail-closed-to-false: a missing project row means we
          // could not determine consent, and saying 'not_granted' would be a
          // claim we cannot support. 'unknown' is the state that exists.
          //
          // That rule now lives in `classifyConsentRow` rather than in this
          // ternary, so the controller's attestation write cannot disagree with
          // this one about what a missing row means.
          const consent: AttestedConsent = toAttestedConsent(
            classifyConsentRow(projectRow),
            new Date().toISOString(),
          );

          // REQ-SB-028 / INT-009. `results.map(r => r.scanner)` used to go in
          // here: one flat list, executed and skipped and errored alike, under a
          // field named `scannersUsed`. The signed predicate therefore named
          // dead analyzers as used. Same data, now discriminated — and narrowed
          // by the same helper the controller path uses, so the two entry points
          // cannot attest different shapes for the same scan.
          const attestedAnalyzers = toAttestedAnalyzers(scannersExecuted);

          const attestation = await createScanAttestation(
            scanId,
            projectId,
            projectName,
            {
              profile: job.data.profile,
              analyzers: attestedAnalyzers,
              coverage: toAttestedCoverage(coverageAssessment),
              transport: summarizeLlmTransport(attestedAnalyzers, {
                bridgeUrlConfigured: !!env.CLAUDE_BRIDGE_URL,
                apiKeyConfigured: !!env.ANTHROPIC_API_KEY,
              }),
              consent,
              startTime: new Date(Date.now() - totalDuration),
              endTime: new Date(),
              duration: totalDuration,
              findings: totalFindings,
              score,
              qualityLevel,
              // v3: what the scan left out by default, from the rows just stored, and
              // the findings stored dismissed by a default rule (a read that cannot
              // throw: a failure is attested as "not counted").
              leftOut: toAttestedLeftOut(storedScannersExecuted, await readDefaultExclusionDismissals(scanId)),
            }
          );

          // Try to sign with Sigstore (optional, may not be configured)
          const sigResult = await signAttestation(attestation);
          if (sigResult) {
            attestation.signature = sigResult.signature;
            attestation.signatureAlgorithm = sigResult.algorithm;
            attestation.certificate = sigResult.certificate;
            attestation.rekorLogId = sigResult.rekorLogId;

            // REQ-SB-029 (INC-E): a bonus MUST NOT be granted when the analyzer
            // work that would substantiate it did not happen.
            //
            // The pre-existing re-ceiling below is a real control but it is the
            // WRONG one for this bonus: it stops the +30 climbing back over a
            // coverage ceiling, while still HANDING OUT the +30 for a scan whose
            // deepest analyzer never ran. A valid signature over an admittedly
            // incomplete scan is a valid signature over an incomplete statement;
            // it is not evidence of assurance and must not be paid for as one.
            //
            // `evaluated` is required as well as `gapCount === 0`, because an
            // unevaluated coverage set reports zero gaps by having looked at
            // nothing — the fail-open reading REQ-SB-SEC-072 exists to deny.
            const coverageSubstantiatesBonus =
              coverageAssessment.evaluated && coverageAssessment.gapCount === 0;

            if (!coverageSubstantiatesBonus) {
              logger.info(
                {
                  scanId,
                  evaluated: coverageAssessment.evaluated,
                  gapCount: coverageAssessment.gapCount,
                },
                'Signed-attestation bonus withheld — coverage does not substantiate it (REQ-SB-029)',
              );
            }

            // Recalculate score with attestation bonus if signing succeeded
            if (coverageSubstantiatesBonus && !qualityBonuses.hasSignedAttestation) {
              qualityBonuses.hasSignedAttestation = true;
              // Coverage passed here too: the attestation bonus recalculation must not be
              // able to lift a score back over a coverage ceiling. This is the path that
              // adds points AFTER the ceiling was first applied, so omitting it here would
              // reopen the gap for exactly the scans that earned a signed attestation.
              // REQ-SB-023: the second copy of the all-or-nothing guard lived here,
              // re-zeroing the recalculated score. Deleted with the first — the
              // recompute goes through the same scorer, so it carries the same
              // coverage ceiling AND the same per-analyzer count penalty, and the
              // verdict this path never touched is already terminal from above.
              const recalc = calculateQualityScore(totalFindings, qualityBonuses, scannersExecuted);
              score = recalc.score;
              await db.execute(sql`
                UPDATE scans SET score = ${score} WHERE id = ${scanId}
              `);
            }
          } else {
            logger.warn({ scanId, attestationId: attestation.id }, 'Attestation stored UNSIGNED — no signing method available');
          }

          await storeAttestation(attestation);
          logger.info({ scanId, attestationId: attestation.id, signed: !!sigResult }, 'Attestation created');
        } catch (attestError) {
          logger.warn({ error: attestError, scanId }, 'Attestation creation failed (non-fatal)');
        }

        // Import to DefectDojo (non-fatal)
        try {
          const ddResult = await importScanToDefectDojo(scanId, projectId, results, {
            branch: job.data.branch,
            commitSha: job.data.commitSha,
            profile: job.data.profile,
          });
          if (ddResult) {
            logger.info(
              { scanId, engagementId: ddResult.engagementId, imported: ddResult.imported },
              'Results imported to DefectDojo'
            );
          }
        } catch (ddError) {
          logger.warn({ error: ddError, scanId }, 'DefectDojo import failed (non-fatal)');
        }

        // F1: Candidate patch generation runs LAST — after counts, score, and the
        // signed attestation. Patches never mutate finding status/severity or the
        // score, so ordering them here keeps them out of the scored/attested set
        // while still benefiting from the post-triage finding statuses. Non-fatal,
        // opt-in gated within the stage. (Triage + verification already ran above,
        // before the score/attestation, per F1.)
        if (llmVerifyEnabled) {
          // ── REQ-SB-SEC-027 AC-2 — checked BEFORE the stage is dispatched ─────
          //
          // Third and last of the queue-owned dispatch points, and re-checked like the
          // other two: this stage runs after the score and the attestation, so minutes
          // of scan can separate it from the triage check and the horizon may well have
          // passed in between.
          const patchLatch = checkQuotaLatch();
          if (patchLatch) {
            logger.warn(
              {
                scanId,
                until: new Date(patchLatch.until).toISOString(),
                remainingMs: patchLatch.remainingMs,
              },
              'llm-patch not dispatched — process-wide LLM quota latch is holding',
            );
            // APPENDED, not pushed: same reason as this stage's other two records —
            // the scans row was written before this point, so `results` is no longer
            // read. Its own try/catch for the same reason as the failure path below: a
            // failed append must not flip an otherwise-COMPLETE scan to `failed`.
            try {
              await db.execute(sql`
                UPDATE scans
                SET scanners_executed =
                      COALESCE(scanners_executed, '[]'::jsonb) || ${JSON.stringify([
                        toExecutedEntry(quotaLatchSkipRecord(
                          'llm-patch', patchLatch,
                          'no candidate patch was generated for any finding.',
                        )),
                      ])}::jsonb,
                    updated_at = NOW()
                WHERE id = ${scanId}
              `);
            } catch (recordError) {
              logger.warn(
                { error: recordError, scanId },
                'Could not record the llm-patch quota skip in scanners_executed',
              );
            }
          } else {
            // NFR-SB-P002 / Q8: hoisted for the same reason as the two stages above.
            const patchStart = Date.now();
            try {
              // §11 R2: same shared budget — patch generation reports zero if the
              // earlier stages already exhausted it.
              // NFR-SB-P002 / Q8: bounded by the stage wall clock. This is the LAST thing
              // the job does, so before this ceiling a hung patch stage held the scan in
              // `running` indefinitely even though its score, attestation and findings
              // were all already written — the scan was complete in every sense except
              // the one the operator could see.
              const patches = await withStageDeadline(
                'llm-patch',
                env.LLM_PATCH_MAX_WALL_MS,
                () => generateCandidatePatches(scanId, llmBudget ?? undefined),
              );
              // G-5: a failed patch generation leaves the finding with no candidate
              // patch row — observably identical to "the model decided no fix was
              // needed". Make the gap explicit. This stage runs AFTER the scans row was
              // written above, so its coverage entry is APPENDED to the persisted
              // scanners_executed array rather than being pushed into `results` (which
              // nothing reads any more at this point). Parameterized; the appended value
              // is a JSON string bound as a parameter, never interpolated SQL.
              //
              // INC-D / operator decision D3: appended UNCONDITIONALLY. It used to be
              // `if (patches.coverage.skipped)`, so a clean patch stage left no record
              // and got no coverage credit — the same asymmetry fixed for llm-triage
              // and llm-verifier above.
              await db.execute(sql`
                UPDATE scans
                SET scanners_executed =
                      COALESCE(scanners_executed, '[]'::jsonb) || ${JSON.stringify([toExecutedEntry(patches.coverage)])}::jsonb,
                    updated_at = NOW()
                WHERE id = ${scanId}
              `);
              if (patches.generated > 0) {
                logger.info({ scanId, patches: patches.generated }, 'LLM candidate patches generated');
              }
            } catch (patchError) {
              const elapsed = Date.now() - patchStart;
              logger.warn(
                { error: patchError, scanId, duration: elapsed },
                'LLM patch generation failed (non-fatal)',
              );
              // NFR-SB-P002 / Q8: this catch used to log and record NOTHING — the same
              // invisibility INC-D fixed for llm-triage and llm-verifier, left standing on
              // the one stage whose success path DOES append a record. A patch stage that
              // threw (or blew its wall clock) was therefore absent from
              // `scanners_executed` entirely, which reads downstream as "never ran"
              // — indistinguishable from LLM analysis being switched off.
              //
              // Appended rather than pushed into `results`: this stage runs after the
              // scans row was written, so `results` is no longer read. Same parameterized
              // `|| jsonb` append and same `toExecutedEntry` shape as the success path.
              //
              // Its own try/catch because it is the only one of the three escape records
              // that needs a DB round trip: an append failure here must not throw into the
              // job-level catch and flip a scan that is otherwise COMPLETE (score,
              // attestation and findings all persisted) to `failed`.
              try {
                await db.execute(sql`
                  UPDATE scans
                  SET scanners_executed =
                        COALESCE(scanners_executed, '[]'::jsonb) || ${JSON.stringify([
                          toExecutedEntry(stageEscapeRecord(
                            'llm-patch', patchError, elapsed,
                            'no candidate patch was generated for any finding.',
                          )),
                        ])}::jsonb,
                      updated_at = NOW()
                  WHERE id = ${scanId}
                `);
              } catch (recordError) {
                logger.warn(
                  { error: recordError, scanId },
                  'Could not record the llm-patch failure in scanners_executed',
                );
              }
            }
          }
        }

        logger.info(
          { scanId, score, findingsCount: totalFindings.total, duration: totalDuration },
          'Scan completed'
        );

        return { score, findingsCount: totalFindings.total };
      } catch (error) {
        logger.error({ error, scanId }, 'Scan job failed');

        // Persist WHY. A `failed` row with a null error_message tells an operator
        // nothing, and the stale-checkout defect this guards against is exactly the
        // kind that is invisible without a reason string.
        const failed = await db.execute(sql`
          UPDATE scans
          SET status = 'failed',
              error_message = ${describeScanFailure(error)},
              completed_at = NOW(),
              updated_at = NOW()
          WHERE id = ${scanId} AND status <> 'cancelled'
        `);

        // Cancelled while it ran: it stays cancelled, and another attempt would run it again.
        if (failed.rowCount === 0) {
          throw new UnrecoverableError(`Scan was cancelled; it then failed: ${describeScanFailure(error)}`);
        }

        // Malformed input (a bad branch name, sha or repo URL) will fail identically
        // on every attempt. Retrying it three times with exponential backoff produces
        // nothing but noise and delay, so short-circuit BullMQ's retry for those.
        // Transient reasons — clone, fetch, checkout, network — keep normal backoff.
        if (isNonRetryableScanFailure(error)) {
          throw new UnrecoverableError(describeScanFailure(error));
        }

        throw error;
      }
    }),
    {
      connection,
      // One job at a time: every scan uses the same /scan-target checkout, so
      // overlapping jobs emptied and re-cloned it under each other (a scan failed
      // "Failed to clone", or scored another repository's files). Was 5. Scans
      // queue and run one after another (README, "Scans run one at a time").
      concurrency: 1,
      limiter: {
        max: 10,
        duration: 60000,
      },
    }
  );

  worker.on('completed', (job) => {
    logger.info({ jobId: job.id, scanId: job.data.scanId }, 'Job completed');
  });

  worker.on('failed', (job, err) => {
    logger.error({ jobId: job?.id, scanId: job?.data.scanId, error: err }, 'Job failed');
  });

  worker.on('error', (err) => {
    logger.error({ error: err }, 'Worker error');
  });

  return worker;
}
