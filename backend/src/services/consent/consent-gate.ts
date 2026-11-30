/**
 * ─────────────────────────────────────────────────────────────────────────────
 * THE CONSENT GATE — REQ-SB-071 / AC-009 (consent half), INC-H
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * This module answers exactly one question:
 *
 *     "May this project's source code leave the machine?"
 *
 * It is the ONLY place that question is answered. Before INC-H there were
 * EIGHT independent re-derivations of it across six files, each reading
 * `projects.llm_analysis_enabled` and each deciding for itself what a NULL, a
 * zero-row result or a thrown query meant. All eight were correct on the day
 * they were written. That is precisely the problem: correctness of a duplicated
 * control is a snapshot, not a property.
 *
 * The history is not hypothetical:
 *
 *   - D2 was a MISSING copy, not a wrong one. `llm-verifier.ts` was the one
 *     stage that never read the column at all, and raw target source reached
 *     `api.anthropic.com` with no project opt-in on every scan profile.
 *     Duplication fails by OMISSION first, and omission is invisible because
 *     there is nothing to diff against.
 *   - The fix made the surface larger. REQ-SB-SEC-054 closed D2 by adding a
 *     sixth and seventh re-derivation; INC-E (`483d2325`) added an eighth and a
 *     ninth while satisfying REQ-SB-SEC-033. Each was locally right. Each
 *     enlarged the surface on which the NEXT omission would be undetectable.
 *
 * So the invariant this module buys is not "one grep hit". It is:
 *
 *     There is exactly one place where the question is answered, and no code
 *     path can answer it any other way.
 *
 * That is enforced three ways, not by convention:
 *   H1  the column name appears in a code position in this file and nowhere else
 *   H2  `ConsentDecision['state']` is branded, so a call site that writes its
 *       own `=== 'granted'` comparison is a COMPILE ERROR, not a review catch
 *   H4  a new `llm-*` stage that omits the gate fails `GATED_STAGES`
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * TWO QUESTIONS, OPPOSITE FAILURE RULES — read this before changing anything
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * The same column feeds two consumers that must NOT be collapsed into one rule.
 * This is the single most important thing in this file.
 *
 *   THE GATE asks:        "May source leave the machine, right now?"
 *                         Binary. Rule: FAIL CLOSED. Any doubt means no.
 *                         Over-denial is safe and costs a skipped scan.
 *
 *   THE ATTESTATION asks: "What can I truthfully assert about consent at the
 *                         moment I signed?"
 *                         Three-state. Rule: FAIL HONEST. A claim may not
 *                         over-assert AT ALL, because it is signed.
 *
 * This is the difference between a CONTROL and a CLAIM. Both corruption
 * directions are real and both have been reasoned through (operator ruling,
 * 2026-08-10, INC-H Q2):
 *
 *   - If provenance adopts fail-closed-to-false, a transient DB error makes the
 *     signed predicate read `not_granted` — a false statement about a customer,
 *     under signature, indistinguishable forever from a real declination. Worse,
 *     `attestation.ts` refuses to build ANY attestation when an `llm-*` analyzer
 *     executed under non-granted consent, so a DB blip on a legitimately
 *     consented scan produces NO ATTESTATION AT ALL. A semantic collapse becomes
 *     an availability failure inside a security control.
 *
 *   - If the gate adopts three-state and treats `unknown` as anything but deny,
 *     source leaves the machine on a DB error. That is D2's class, reopened by
 *     the very refactor whose purpose was to prevent D2's class.
 *
 * THE RESOLUTION, and the reason this module is shaped the way it is:
 * the three-state is the PRIMITIVE and the boolean is a TOTAL, NARROWING
 * projection (`mayTransmitSource`). Information flows three-state → boolean and
 * never back; reconstructing `unknown` from `false` is not expressible.
 * `mayTransmitSource` is the ONE place where `unknown` and `not_granted` are
 * treated alike, and it is the only boolean projection in the module.
 *
 * COROLLARY — the gate must not know about `llmVerifyEnabled`. "Is a transport
 * configured?" is a THIRD, unrelated question. `llm-triage` and `llm-patch`
 * used to fold it into their gate helper and their callers immediately unfolded
 * it again. Folding it in here would put two questions back inside one function
 * on the day we are separating two others. Callers gate on the key FIRST, then
 * ask this module about consent.
 *
 * @see docs/analysis/inc-h-readback-2026-08-10.md — full state matrix, blast
 *      radius, and the five operator rulings this file implements.
 */

import { sql, type SQL } from 'drizzle-orm';
import { db } from '../../db/client.js';
import { createLogger } from '../../utils/logger.js';
import { redactSecrets } from '../scanners/redact-secrets.js';
import type { AttestedConsent } from '../assurance/attestation.js';
// The consent VOCABULARY is owned by the write path, which is the only thing
// that can create a state; the read path imports it rather than restating three
// string literals that would then be free to drift apart.
import { CONSENT_STATES, type ConsentState } from './consent-events.js';

const logger = createLogger('consent-gate');

// ─── The single occurrence of the column name in a code position ─────────────

/**
 * The consent column, as a spliceable SQL fragment.
 *
 * **CARRIES NO `AS` ALIAS, DELIBERATELY.** Three call sites co-fetch consent
 * inside a query they were already running, and `classifyConsentRow` reads the
 * result by the raw column key. An alias would rename the key, every row would
 * classify as `column_absent`, and every one of those sites would silently
 * degrade a `granted` project to `unknown`. `attestations.inc-e.test.ts` pins
 * this by returning the row under the unaliased key.
 *
 * Verified on drizzle-orm 0.45.2: a nested `SQL` splices as literal query text,
 * while sibling bind parameters still emit as `$1`. Composing this into a
 * template does not create an injection surface and does not shift parameters.
 */
export const CONSENT_SELECT: SQL = sql`p.llm_analysis_enabled`;

/**
 * The row key `CONSENT_SELECT` produces. Derived from nothing — it IS the
 * column name, and it is the only string literal of that name in the codebase.
 */
export const CONSENT_ROW_KEY = 'llm_analysis_enabled' as const;

// ─── The decision type ───────────────────────────────────────────────────────

/** Why consent could not be determined. Only ever present alongside `unknown`. */
export type ConsentUnknownCause = 'no_row' | 'query_error' | 'column_absent';

/**
 * The internal three-state primitive. NOT EXPORTED.
 *
 * Every consumer in the product derives from this and nothing derives from
 * anything else.
 */
type InternalDecision =
  | { state: 'granted'; source: 'projects.llm_analysis_enabled' }
  | { state: 'not_granted'; source: 'projects.llm_analysis_enabled' }
  | {
      state: 'unknown';
      source: 'unavailable';
      cause: ConsentUnknownCause;
      /** Redacted error message. Present only when `cause` is `query_error`. */
      error?: string;
    };

/**
 * The public handle — OPAQUE ON PURPOSE (H2).
 *
 * A plain string brand (`'granted' & {brand}`) would NOT achieve this: an
 * intersection is still assignable to its string member, so `d.state ===
 * 'granted'` would compile happily at any call site and the single-decision
 * invariant would be advisory again. An opaque interface has no `state`
 * property in the public type at all, so reading it is a COMPILE ERROR and the
 * only ways to consume a decision are the projections below.
 *
 * That is the whole point: "there is exactly one place where the question is
 * answered" is enforced by `tsc`, not by review.
 */
declare const CONSENT_OPAQUE: unique symbol;

export interface ConsentDecision {
  readonly [CONSENT_OPAQUE]: true;
}

/** Widen an internal decision to the opaque public handle. */
const seal = (d: InternalDecision): ConsentDecision => d as unknown as ConsentDecision;
/** Narrow back. Legal only inside this module. */
const open = (d: ConsentDecision): InternalDecision => d as unknown as InternalDecision;

/** How to find the project whose consent is being asked about. */
export type ConsentKey =
  | { by: 'projectId'; id: string }
  | { by: 'scanId'; id: string }
  | { by: 'findingId'; id: string };

// Internal constructors — the only places a decision comes into existence.
const GRANTED: InternalDecision = {
  state: 'granted',
  source: 'projects.llm_analysis_enabled',
};
const NOT_GRANTED: InternalDecision = {
  state: 'not_granted',
  source: 'projects.llm_analysis_enabled',
};
const unknown = (cause: ConsentUnknownCause, error?: string): InternalDecision => ({
  state: 'unknown',
  source: 'unavailable',
  cause,
  ...(error === undefined ? {} : { error }),
});

// ─── Classification ──────────────────────────────────────────────────────────

/**
 * The one classification path. Pure, synchronous, total.
 *
 * | Input                              | Decision                 | May transmit |
 * |------------------------------------|--------------------------|--------------|
 * | `true`                             | `granted`                | yes          |
 * | `false`                            | `not_granted`            | no           |
 * | `NULL`                             | `not_granted`            | no           |
 * | non-boolean (`'true'`, `1`, `{}`)  | `not_granted`            | no           |
 * | row present, key absent            | `unknown / column_absent`| no           |
 * | no row (`undefined`)               | `unknown / no_row`       | no           |
 *
 * THE SPLIT IS DELIBERATE. A value that exists and is not `true` is an ANSWERED
 * question whose answer is "no". A row you could not read is an UNANSWERED
 * question. Both deny transmission — that is `mayTransmitSource`'s job and it
 * does not distinguish them. Only the second may not be ASSERTED in a signed
 * record, which is `toAttestedConsent`'s job and it does distinguish them.
 *
 * `column_absent → unknown` is an operator ruling (INC-H Q2, 2026-08-10), and it
 * changes a cryptographically signed field. The alternative — folding it into
 * `not_granted` — was rejected because a broken splice or a driver change would
 * then be signed as a customer declination, with no way to tell the two apart
 * after the fact. Under this ruling a broken splice looks like a broken splice.
 *
 * NOTE ON REACHABILITY: `projects.llm_analysis_enabled` is `BOOLEAN NOT NULL`,
 * and since migration 027 it is `GENERATED ALWAYS AS (llm_analysis_consent =
 * 'granted') STORED` (`postgres/init.sql:66`). Every consent query uses an INNER
 * join, so the `NULL` and `column_absent` rows are not reachable through the
 * shipped schema today. They are handled because they become reachable through a
 * `LEFT JOIN`, a nullability migration, or a driver change — not because they are
 * live failure modes.
 *
 * WHAT 027 CHANGED HERE, AND WHAT IT DELIBERATELY DID NOT (REQ-SB-SEC-034).
 * Consent became three-valued: `granted | denied | consent_pending`. This
 * classifier still reads the boolean, and that is the design, not an oversight:
 * the boolean is now a TOTAL NARROWING PROJECTION of the three states, computed
 * by the database rather than by a call site, and it narrows in exactly the
 * direction the GATE needs — `granted` is the only state that may transmit, so
 * `denied` and `consent_pending` both arrive here as `false` and both answer
 * `not_granted`. Information flows three-state → boolean and never back, the same
 * one-way rule this module already applies to `mayTransmitSource`.
 *
 * The cost is stated rather than hidden: the SIGNED predicate cannot currently
 * tell "declined" from "never asked". `attestation.ts:193` has always said so in
 * as many words, and 027 does not change it, because widening
 * `AttestedConsent.llmAnalysis` is the v3 bump `attestation.ts:203` pre-commits
 * to — not an edit to v2. What 027 supplies is the DATA that bump will need:
 * `projects.llm_analysis_consent`, the `consent_events` ledger, and
 * `scans.consent_at_dispatch` below.
 */
export function classifyConsentRow(
  row: Record<string, unknown> | undefined,
): ConsentDecision {
  if (row === undefined) return seal(unknown('no_row'));
  if (!(CONSENT_ROW_KEY in row)) return seal(unknown('column_absent'));
  return seal(row[CONSENT_ROW_KEY] === true ? GRANTED : NOT_GRANTED);
}

// ─── The state recorded at dispatch (REQ-SB-SEC-036) ─────────────────────────

/**
 * `scans.consent_at_dispatch`, as a spliceable fragment — the same
 * no-`AS`-alias rule and the same reason as `CONSENT_SELECT`.
 *
 * A DIFFERENT QUESTION FROM `CONSENT_SELECT`, and the difference is the whole
 * point of the column. `CONSENT_SELECT` joins `projects` and answers "what is
 * this project's consent NOW". This answers "what was it WHEN THIS SCAN WAS
 * DISPATCHED". They agree until a user changes their mind, and a signed
 * attestation that answers the first while claiming the second is a false
 * statement under signature.
 *
 * Written by the `scans_consent_at_dispatch` BEFORE INSERT trigger (migration
 * 027) rather than by each of the seven dispatch sites, and frozen by a BEFORE
 * UPDATE trigger thereafter, so no application path can omit it or move it.
 */
export const CONSENT_AT_DISPATCH_SELECT: SQL = sql`s.consent_at_dispatch`;

/** The row key `CONSENT_AT_DISPATCH_SELECT` produces. */
export const CONSENT_AT_DISPATCH_ROW_KEY = 'consent_at_dispatch' as const;

/**
 * What a scan row recorded at dispatch — or why it recorded nothing.
 *
 * DELIBERATELY NOT A {@link ConsentDecision}, and this is the most important
 * line in this section. A `ConsentDecision` is gateable: `mayTransmitSource`
 * accepts one. An at-dispatch value MUST NEVER gate anything, because it is a
 * historical record and the gate's question is "may source leave the machine
 * RIGHT NOW". Handing this back as a `ConsentDecision` would put a stale value
 * one function call away from authorising a live transmission — reopening D2's
 * class through the very column added to make consent more honest. A separate
 * type makes that a compile error rather than a review catch.
 *
 * `recorded: false` is not a state and is not a declination. Migration 027
 * comments the column "NULL (never a state) … absence is not a claim": a scan
 * dispatched before the column existed did not decline, it recorded nothing.
 */
export type DispatchConsent =
  | { readonly recorded: true; readonly state: ConsentState }
  | { readonly recorded: false; readonly cause: 'no_row' | 'column_absent' | 'not_recorded' };

/**
 * Read the state a scan row recorded at dispatch. The ONLY place
 * `scans.consent_at_dispatch` is interpreted.
 *
 * WHY IT ROUTES THROUGH THIS MODULE AT ALL. The new column is a second way to
 * ask about consent, and a second way to ask about consent is exactly what this
 * module exists to prevent — INC-H's census found EIGHT re-derivations, and D2,
 * the one that mattered, was a MISSING copy rather than a wrong one. So the
 * column name lives in a code position here and nowhere else, the same rule
 * `CONSENT_ROW_KEY` follows.
 *
 * | Recorded value                      | Result                          |
 * |-------------------------------------|---------------------------------|
 * | `'granted' \| 'denied' \| 'consent_pending'` | `recorded: true`        |
 * | any other string                    | `not_recorded` (CHECK bypassed) |
 * | `NULL` (pre-027 row, or no project) | `not_recorded`                  |
 * | row present, key absent             | `column_absent`                 |
 * | no row                              | `no_row`                        |
 *
 * NO CONSUMER TODAY, BY DESIGN. `scan.queue.ts` and `attestations.controller.ts`
 * still build `AttestedConsent` from the live join, because switching them
 * changes what a SIGNED field means and `attestation.ts:203` pre-commits that
 * change to predicate v3, not to an edit of v2. This function is the read path
 * that bump will use; the itest is what keeps it honest in the meantime.
 */
export function readConsentAtDispatch(
  row: Record<string, unknown> | undefined,
): DispatchConsent {
  if (row === undefined) return { recorded: false, cause: 'no_row' };
  if (!(CONSENT_AT_DISPATCH_ROW_KEY in row)) return { recorded: false, cause: 'column_absent' };
  const value = row[CONSENT_AT_DISPATCH_ROW_KEY];
  return CONSENT_STATES.includes(value as ConsentState)
    ? { recorded: true, state: value as ConsentState }
    : { recorded: false, cause: 'not_recorded' };
}

// ─── Resolution ──────────────────────────────────────────────────────────────

/**
 * The key selects a SQL text and NOTHING ELSE. Every branch funnels into the
 * same `classifyConsentRow` and the same `catch`, so cross-key divergence in
 * deny semantics is impossible BY CONSTRUCTION rather than by test. The
 * table-driven test then proves the structure was not subverted, instead of
 * being the only thing holding it up.
 *
 * ALL THREE MUST STAY INNER JOINS. A `LEFT JOIN` would convert "no such scan"
 * from `no_row → unknown` into a present row with a NULL column →
 * `not_granted`, silently changing a signed field for a scan that does not
 * exist.
 */
function queryFor(key: ConsentKey): SQL {
  switch (key.by) {
    case 'projectId':
      return sql`SELECT ${CONSENT_SELECT} FROM projects p WHERE p.id = ${key.id}`;
    case 'scanId':
      return sql`
        SELECT ${CONSENT_SELECT}
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE s.id = ${key.id}
      `;
    case 'findingId':
      return sql`
        SELECT ${CONSENT_SELECT}
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        JOIN projects p ON p.id = s.project_id
        WHERE f.id = ${key.id}
      `;
  }
}

/**
 * Resolve consent for a project, by whichever key the caller holds.
 *
 * **NEVER THROWS.** A query failure is a `ConsentDecision`, not an exception —
 * because every caller's correct response to a failure is to deny, and a
 * function that can throw invites a caller to wrap it in a `try` whose `catch`
 * re-derives the failure semantics locally. That re-derivation is the thing
 * this module exists to delete.
 */
export async function resolveConsent(key: ConsentKey): Promise<ConsentDecision> {
  try {
    const result = await db.execute(queryFor(key));
    return classifyConsentRow(result.rows[0] as Record<string, unknown> | undefined);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unknown error';
    // REDACTED AT THE BOUNDARY, not at the call site. A DB error message can
    // carry a connection string. Storing it raw and trusting every future
    // consumer to redact it is the same "correct today" bet this module exists
    // to stop taking — so the raw message never leaves this `catch`.
    //
    // REQ-SB-SEC-028: "…before persistence, reporting OR LOGGING". Redaction is
    // hoisted above the log call because it used to sit BELOW it: the returned
    // string was redacted and the `logger.warn` three lines above emitted the
    // same raw message, so a connection string reached the log line while this
    // very comment explained why it must not. One value, both limbs.
    const redacted = redactSecrets(message).slice(0, 500);
    // The key id is deliberately logged but never placed in the returned
    // `error` string — that string reaches a signed predicate.
    logger.warn(
      { err: redacted, keyBy: key.by, keyId: key.id },
      'consent lookup failed — failing closed, recording as unknown',
    );
    return seal(unknown('query_error', redacted));
  }
}

// ─── The two projections ─────────────────────────────────────────────────────

/**
 * THE ONLY BOOLEAN PROJECTION IN THE PRODUCT, and the only place `unknown` and
 * `not_granted` are treated alike.
 *
 * Total and narrowing: three states in, two out, no inverse. `false` here means
 * "do not transmit" and carries no information about WHY — which is exactly
 * right for a control, and exactly wrong for a claim, which is why
 * `toAttestedConsent` does not call this.
 */
export function mayTransmitSource(decision: ConsentDecision): boolean {
  return open(decision).state === 'granted';
}

/**
 * Project a decision into the signed attestation predicate.
 *
 * FAIL HONEST, not fail-closed-to-false. `unknown` survives into the predicate
 * as `unknown` with `source: 'unavailable'`; it is NOT flattened to
 * `not_granted`, because `not_granted` is a CLAIM about the customer and
 * `unknown` is an admission about us.
 *
 * `mechanics` stays pinned at `'pre-consent-record'` and the predicate stays at
 * v2. Making `unknown` reachable on a second attestation path is a change in
 * WHICH STATES OCCUR, not in what the field means — `unknown` is already in the
 * v2 union and any conforming verifier already handles it. The v3
 * pre-commitment in `attestation.ts` governs consent MECHANICS (a consent-event
 * id plus a disclosure version, INC-L / REQ-SB-SEC-036) and is untouched here.
 * Operator ruling, INC-H Q3, 2026-08-10.
 */
export function toAttestedConsent(
  decision: ConsentDecision,
  observedAt: string,
): AttestedConsent {
  const d = open(decision);
  return {
    llmAnalysis: d.state,
    source: d.source,
    mechanics: 'pre-consent-record',
    observedAt,
  };
}

// ─── Operator-facing skip shape ──────────────────────────────────────────────

/**
 * The `llm_not_opted_in` skip SHAPE, identical for every gated stage.
 *
 * A deliberate privacy opt-out is still an UN-RUN ANALYZER. `llm_not_opted_in`
 * is in `GAP_REASONS` for exactly that reason (quality-score.ts: "not a moral
 * judgement — a coverage fact"), so this returns `success: true, skipped: true`
 * and the coverage ceiling applies. It is NOT an error.
 *
 * `skipHint` IS A PARAMETER, DELIBERATELY. The five stages transmit genuinely
 * different things — source, finding context, or both — and their hints say so.
 * Collapsing them to one sentence would change operator-facing text for five
 * stages inside a commit whose contract is that behaviour does not change. What
 * this module owns is the DECISION and the SHAPE, which is what diverged; the
 * prose was never the problem.
 *
 * A stage that could not READ consent is a different shape and does not come
 * through here — see `consentErrorSkip`.
 */
export function consentSkip(
  scanner: string,
  skipHint: string,
  durationMs: number,
): {
  scanner: string;
  success: true;
  skipped: true;
  skipReason: 'llm_not_opted_in';
  skipHint: string;
  findings: never[];
  duration: number;
} {
  return {
    scanner,
    success: true,
    skipped: true,
    skipReason: 'llm_not_opted_in',
    skipHint,
    findings: [],
    duration: durationMs,
  };
}

/**
 * The shape for "we could not determine consent", which is a STAGE FAULT and
 * not a user choice.
 *
 * Distinct from `consentSkip` on purpose: `llm_stage_error` sends the operator
 * to a database, `llm_not_opted_in` sends them to a project setting. Reporting
 * a DB fault as an opt-out would tell them to go change a setting that is
 * already correct — and would make a fault indistinguishable from a preference
 * in the coverage record.
 */
export function consentErrorSkip(
  scanner: string,
  decision: ConsentDecision,
  durationMs: number,
): {
  scanner: string;
  success: false;
  skipped: true;
  skipReason: 'llm_stage_error';
  skipHint: string;
  findings: never[];
  duration: number;
  error: string;
} {
  const cause = consentCause(decision) ?? 'unspecified';
  return {
    scanner,
    success: false,
    skipped: true,
    skipReason: 'llm_stage_error',
    skipHint:
      'The project consent check could not be completed, so analysis was not run. '
      + 'This is a platform fault, not a project setting — check database connectivity.',
    findings: [],
    duration: durationMs,
    error: `consent lookup failed (${cause})`,
  };
}

/**
 * True when the decision is a FAULT (we could not read the answer) rather than
 * an ANSWERED QUESTION whose answer is "no".
 *
 * Callers use this to pick between `consentSkip` and `consentErrorSkip`. It is
 * NOT a gate: both `false` outcomes deny transmission, and denial is decided by
 * `mayTransmitSource` alone.
 */
export function isConsentFault(decision: ConsentDecision): boolean {
  return open(decision).state === 'unknown';
}

/**
 * Diagnostic accessor: why consent was indeterminate, or `null` when the
 * question was actually answered.
 *
 * Deliberately returns the cause and NOT the state, so it cannot be used to
 * reconstruct the gate decision — that stays the exclusive job of
 * `mayTransmitSource`.
 */
export function consentCause(decision: ConsentDecision): ConsentUnknownCause | null {
  const d = open(decision);
  return d.state === 'unknown' ? d.cause : null;
}

/**
 * The underlying failure message when the lookup threw, already redacted and
 * truncated by `resolveConsent`. `null` for every other state.
 *
 * Safe to place in an operator-facing coverage record. NOT placed in the signed
 * predicate — `toAttestedConsent` deliberately does not carry it, because a
 * signed record should assert consent state, not narrate infrastructure.
 */
export function consentErrorMessage(decision: ConsentDecision): string | null {
  const d = open(decision);
  return d.state === 'unknown' ? d.error ?? null : null;
}

// ─── Registries — the new-stage canaries (H4, H5) ────────────────────────────

/**
 * Every stage that TRANSMITS source or finding context to an LLM transport and
 * must therefore gate on consent before doing so.
 *
 * REQ-SB-071's literal language: "a newly added stage that omits the gate fails
 * a lint/type/test check rather than silently bypassing consent." The H4 test
 * enumerates `services/scanners/llm-*.ts` and fails when a file exporting a
 * stage entry point is missing from this list — so the canary is the absence of
 * a name here, which is checkable, rather than the absence of a call, which is
 * not.
 */
export const GATED_STAGES: readonly string[] = [
  'llm-threatmodel',
  'llm-vuln-scan',
  'llm-triage',
  'llm-patch',
  'llm-verifier',
] as const;

/**
 * Paths that READ consent to make a CLAIM about it, rather than to gate
 * transmission. They are held to a weaker assertion than `GATED_STAGES`: they
 * must route through this module, but they do not gate anything and
 * `mayTransmitSource` is irrelevant to them.
 *
 * Kept as a SECOND registry rather than folded into `GATED_STAGES` (operator
 * ruling, INC-H Q5, 2026-08-10) because a control and a claim are different
 * questions, and one registry would re-merge exactly what this module exists to
 * separate.
 */
export const CONSENT_READERS: readonly string[] = [
  'attestations.controller',
  'scan.queue',
] as const;
