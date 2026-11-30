/**
 * ─────────────────────────────────────────────────────────────────────────────
 * THE CONSENT WRITE PATH — REQ-SB-SEC-034 / REQ-SB-SEC-036
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * `consent-gate.ts` is the ONE place the question "may this project's source
 * leave the machine?" is ANSWERED. This module is the ONE place that answer is
 * ever SET. They are deliberately separate files with opposite directions of
 * travel, and neither imports the other's job.
 *
 * The invariant this module buys:
 *
 *     No consent state can change without an immutable, timestamped,
 *     actor-attributed row appearing in `consent_events` in the SAME
 *     transaction.
 *
 * That is enforced three ways, not by convention:
 *
 *   W1  `projects.llm_analysis_enabled` is a GENERATED column as of migration
 *       027, so PostgreSQL REJECTS any INSERT/UPDATE that supplies it. The only
 *       writable consent column in the schema is `llm_analysis_consent`.
 *   W2  the column name `llm_analysis_consent` appears in a code position in
 *       this file and nowhere else in `backend/src` — the write-side mirror of
 *       `consent-gate.ts`'s H1. `consent-disclosures.test.ts` greps for it.
 *   W3  the state change and the ledger row are issued inside one transaction,
 *       so a crash cannot leave a consent whose provenance is missing. A
 *       consent with no event is exactly the "carries no actor, timestamp or
 *       disclosure version" defect `attestation.ts:193` records.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHY `consent_pending` IS NOT ACCEPTED FROM A CALLER
 * ─────────────────────────────────────────────────────────────────────────────
 * `ConsentDecisionInput` is `'granted' | 'denied'`, narrower than the column's
 * three states. `consent_pending` is not a decision an actor can take — it is
 * the schema's way of saying no decision exists. A create path that could pass
 * it would have re-invented the silent default RULING SB-CISO-001 Part 2
 * abolishes, one indirection further down. Rows reach `consent_pending` in
 * exactly two ways, both outside this function: migration 027's backfill, and
 * the column DEFAULT for a row created outside the entry points.
 */

import { sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import { db } from '../../db/client.js';
import { CONSENT_DISCLOSURE_VERSION } from './consent-disclosures.js';

/** Every value `projects.llm_analysis_consent` may hold. */
export const CONSENT_STATES = ['granted', 'denied', 'consent_pending'] as const;
export type ConsentState = (typeof CONSENT_STATES)[number];

/**
 * What an ACTOR may decide. Deliberately narrower than {@link ConsentState}:
 * see the module header.
 */
export const CONSENT_DECISIONS = ['granted', 'denied'] as const;
export type ConsentDecisionInput = (typeof CONSENT_DECISIONS)[number];

/** Which surface the decision was taken on. */
export type ConsentEntryPoint = 'rest' | 'mcp' | 'cli' | 'system';

/**
 * `'dashboard'` is absent from {@link ConsentEntryPoint} on purpose. The
 * dashboard IS a REST client and presents no header the API can trust to tell
 * itself apart from `curl`, so recording `'dashboard'` would be a guess written
 * into an audit record. `'rest'` is what is actually known.
 */
export interface ConsentActor {
  kind: 'user' | 'system';
  /** User id, MCP principal, or a `system:*` label. Never empty. */
  id: string;
}

/** The single named error every entry point raises when consent was omitted. */
export class ConsentRequiredError extends Error {
  readonly code = 'CONSENT_REQUIRED' as const;
  constructor(message: string) {
    super(message);
    this.name = 'ConsentRequiredError';
  }
}

/**
 * The operator-facing sentence every entry point uses when consent is missing.
 *
 * ONE STRING, not one per surface. REQ-SB-SEC-034's acceptance is "a create
 * request omitting the field is rejected with a NAMED error" at every entry
 * point; four surfaces each spelling their own sentence is how three of them end
 * up describing a field that has since been renamed.
 */
export const CONSENT_REQUIRED_MESSAGE =
  'An explicit LLM egress-consent decision is required to create a project. '
  + "Send consent: 'granted' or consent: 'denied'. There is no default: "
  + 'a project must not be created with an answer nobody gave (REQ-SB-SEC-034).';

/**
 * Narrow an untrusted value to a decision, or raise the named error.
 *
 * Used by every entry point so "omitted", "null", "true" and "maybe" all fail
 * the same way. A boolean is REJECTED rather than coerced: `false` from a client
 * that has not been updated for this requirement means "the field I did not know
 * about", and coercing it to `denied` would manufacture a declination.
 */
export function requireConsentDecision(value: unknown): ConsentDecisionInput {
  if (value === 'granted' || value === 'denied') return value;
  throw new ConsentRequiredError(CONSENT_REQUIRED_MESSAGE);
}

/** A drizzle handle — the pool-backed `db`, or a transaction from it. */
type Executor = Pick<NodePgDatabase, 'execute'>;

/**
 * Append the ledger row for a consent decision.
 *
 * `prior` is `null` ONLY for a creation event, where there was no prior state
 * because there was no project. That is a different fact from a prior
 * `consent_pending`, which says the project existed and had not been asked —
 * migration 027 comments the distinction on the column itself.
 *
 * Takes an `Executor` rather than reaching for `db`, so a caller that is already
 * inside a transaction records the event in THAT transaction. W3 depends on it.
 */
export async function appendConsentEvent(
  exec: Executor,
  params: {
    projectId: string;
    actor: ConsentActor;
    entryPoint: ConsentEntryPoint;
    prior: ConsentState | null;
    next: ConsentState;
  },
): Promise<void> {
  await exec.execute(sql`
    INSERT INTO consent_events
      (project_id, actor_kind, actor_id, entry_point, prior_state, new_state, disclosure_version)
    VALUES (
      ${params.projectId},
      ${params.actor.kind},
      ${params.actor.id},
      ${params.entryPoint},
      ${params.prior},
      ${params.next},
      ${CONSENT_DISCLOSURE_VERSION}
    )
  `);
}

/**
 * The SQL fragment that writes the consent state on a project INSERT.
 *
 * W2: this and {@link setProjectConsent} are the only code positions in
 * `backend/src` where the writable consent column is named. Creation paths
 * compose this into the INSERT they were already running rather than issuing a
 * second statement, so a project cannot exist for even one statement's width
 * without its consent state.
 */
export const CONSENT_INSERT_COLUMN = sql`llm_analysis_consent`;

/**
 * The row key a `SELECT p.*` yields for the consent state.
 *
 * Exported so a read site (`transformProject`) does not have to spell the column
 * name itself. W2 is checkable only if the literal really does occur in exactly
 * one file, and a single stray read position would make the grep arm a lie —
 * which is how `residual-record-status-consistency` learned that detectors
 * narrow through what they decline to look at.
 */
export const CONSENT_STATE_ROW_KEY = 'llm_analysis_consent' as const;

/**
 * Create a project with a recorded consent decision, atomically.
 *
 * Exists because the three MCP entry points (`mcp/server.ts`,
 * `mcp/tools/scan-project.ts`, `mcp/tools/scan-targeted.ts`) each auto-create a
 * project with the SAME minimal shape, and three copies of "INSERT the project,
 * then append the event" is three chances for the second half to be forgotten.
 * That is not a hypothetical failure mode in this codebase: `llm-verifier.ts`
 * was the one stage of five that never read the consent gate (D2), and it was
 * invisible precisely because it was an omission rather than a divergence.
 *
 * The REST create path does NOT use this — it builds a much wider INSERT and
 * composes {@link CONSENT_INSERT_COLUMN} into it directly, inside its own
 * transaction, which preserves the same atomicity without forcing a helper to
 * grow eight optional parameters.
 */
export async function createProjectWithConsent(params: {
  userId: string;
  name: string;
  repoUrl: string | null;
  consent: ConsentDecisionInput;
  entryPoint: ConsentEntryPoint;
}): Promise<string> {
  return db.transaction(async (tx) => {
    const created = await tx.execute(sql`
      INSERT INTO projects (user_id, name, repo_url, llm_analysis_consent)
      VALUES (${params.userId}, ${params.name}, ${params.repoUrl}, ${params.consent})
      RETURNING id
    `);
    const projectId = (created.rows[0] as { id: string }).id;

    await appendConsentEvent(tx, {
      projectId,
      actor: { kind: 'user', id: params.userId },
      entryPoint: params.entryPoint,
      prior: null,
      next: params.consent,
    });

    return projectId;
  });
}

/**
 * Change an existing project's consent, appending the ledger row atomically.
 *
 * Returns the prior state, or `null` when the project does not exist (no row
 * updated, no event written — an event about a project that is not there would
 * be a claim, not a record).
 *
 * There is no REST route wired to this yet; project creation is REQ-SB-SEC-034's
 * scope and the update surface is a separate row. It exists because SEC-036's
 * requirement is "consent CHANGES must produce an event", and a change API that
 * lands later must not have to reinvent the write path — which is precisely how
 * `llm-verifier.ts` came to be the one stage that never read the gate (D2).
 */
export async function setProjectConsent(params: {
  projectId: string;
  next: ConsentDecisionInput;
  actor: ConsentActor;
  entryPoint: ConsentEntryPoint;
}): Promise<ConsentState | null> {
  return db.transaction(async (tx) => {
    // Read and write in one statement: a SELECT-then-UPDATE would let a
    // concurrent decision slip between them and be recorded with the wrong
    // `prior_state`, which is the one field of this ledger nobody can
    // reconstruct afterwards.
    const updated = await tx.execute(sql`
      UPDATE projects
         SET llm_analysis_consent = ${params.next},
             updated_at = NOW()
       FROM (SELECT id, llm_analysis_consent AS prior FROM projects WHERE id = ${params.projectId} FOR UPDATE) old
       WHERE projects.id = old.id
      RETURNING old.prior
    `);

    const row = updated.rows[0] as { prior: ConsentState } | undefined;
    if (row === undefined) return null;

    await appendConsentEvent(tx, {
      projectId: params.projectId,
      actor: params.actor,
      entryPoint: params.entryPoint,
      prior: row.prior,
      next: params.next,
    });

    return row.prior;
  });
}
