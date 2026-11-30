/**
 * REQ-SB-SEC-036 — the consent ledger, against a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * The unit suite mocks `db/client.js`, so the mock IS the database. Every claim
 * this requirement makes is a claim about the database:
 *
 *   1. "Consent changes MUST produce an immutable, timestamped, actor-attributed
 *      event." Immutability is a trigger. Against a mock, an `UPDATE` that should
 *      be refused simply resolves.
 *   2. "The consent state at dispatch MUST be recorded on the scan row." It is
 *      recorded by a BEFORE INSERT trigger, deliberately, so that the four
 *      dispatch paths this test does not import are covered too. A mock has no
 *      triggers, so the column would read back as whatever the mock was told.
 *   3. The whole write path is atomic. A mocked `execute` has no transaction to
 *      roll back.
 *
 * The precedent is `sso_sessions.updated_at`, which shipped MISSING under 641
 * green unit tests because the mock answered for a column that did not exist.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import {
  connectAttestationSut,
  createProject,
  createScan,
  createUser,
  rejectionText,
  uniqueEmail,
  sql,
  type AttestationSut,
} from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

type Events = typeof import('../../src/services/consent/consent-events.js');

interface EventRow {
  actor_kind: string;
  actor_id: string;
  entry_point: string;
  prior_state: string | null;
  new_state: string;
  disclosure_version: string;
  /** TIMESTAMPTZ comes back from `db.execute` as the raw string, not a Date. */
  occurred_at: string;
}

describe.skipIf(!pgFresh)(
  `REQ-SB-SEC-036 consent ledger against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
  let sut: AttestationSut;
  let events: Events;
  let userId: string;

  beforeAll(async () => {
    if (!pgFresh) return;
    sut = await connectAttestationSut(pgFresh as string);
    // Imported AFTER the harness has pointed `db/client.js` at the container, so
    // the module under test writes to the same real connection this file reads.
    events = await import('../../src/services/consent/consent-events.js');
    userId = await createUser(sut as never, uniqueEmail('consent-events'));
  }, 120_000);

  afterAll(async () => {
    await sut?.close();
  });

  const ledger = async (projectId: string): Promise<EventRow[]> => {
    const r = await sut.db.execute(sql`
      SELECT actor_kind, actor_id, entry_point, prior_state, new_state,
             disclosure_version, occurred_at
        FROM consent_events
       WHERE project_id = ${projectId}
       ORDER BY occurred_at ASC, new_state ASC
    `);
    return r.rows as unknown as EventRow[];
  };

  it('creating a project writes exactly one event, attributed and versioned', async () => {
    if (!pgFresh) return;

    const projectId = await events.createProjectWithConsent({
      userId, name: 'mcp-created', repoUrl: '/tmp/x', consent: 'granted', entryPoint: 'mcp',
    });

    const rows = await ledger(projectId);
    expect(rows).toHaveLength(1);
    expect(rows[0].new_state).toBe('granted');
    // NULL, not 'consent_pending': there was no prior state because there was no
    // project. Migration 027 comments the distinction on the column.
    expect(rows[0].prior_state).toBeNull();
    expect(rows[0].actor_kind).toBe('user');
    expect(rows[0].actor_id).toBe(userId);
    expect(rows[0].entry_point).toBe('mcp');
    expect(rows[0].disclosure_version).toBe('sec-035-v2');
    // Timestamped, and timestamped at write time rather than defaulted to an
    // epoch or left to the client's clock.
    const at = new Date(rows[0].occurred_at).getTime();
    expect(Number.isNaN(at), `unparseable occurred_at: ${rows[0].occurred_at}`).toBe(false);
    expect(Math.abs(Date.now() - at)).toBeLessThan(120_000);

    // …and the project really carries the state, with the generated boolean
    // agreeing. Two columns, one fact.
    const p = await sut.db.execute(sql`
      SELECT llm_analysis_consent, llm_analysis_enabled FROM projects WHERE id = ${projectId}
    `);
    expect(p.rows[0]).toMatchObject({ llm_analysis_consent: 'granted', llm_analysis_enabled: true });
  });

  it('a second decision APPENDS — the first row is not rewritten', async () => {
    if (!pgFresh) return;

    // This is what "append-only" means operationally, and it is the arm the
    // requirement's acceptance names. A ledger that overwrote in place would show
    // one row here and would have destroyed the evidence of the earlier consent.
    const projectId = await events.createProjectWithConsent({
      userId, name: 'changes-mind', repoUrl: null, consent: 'granted', entryPoint: 'mcp',
    });

    const prior = await events.setProjectConsent({
      projectId, next: 'denied', actor: { kind: 'user', id: userId }, entryPoint: 'rest',
    });
    expect(prior, 'setProjectConsent returns the state it replaced').toBe('granted');

    const rows = await ledger(projectId);
    expect(rows).toHaveLength(2);
    expect(rows.map((r) => r.new_state)).toEqual(['granted', 'denied']);
    // The second row's prior_state is the first row's new_state — the chain is
    // reconstructable without trusting the ordering alone.
    expect(rows[1].prior_state).toBe('granted');
    expect(rows[1].entry_point).toBe('rest');

    // And a third, back again. Consent is revocable and re-grantable; each is a
    // row, none is an edit.
    await events.setProjectConsent({
      projectId, next: 'granted', actor: { kind: 'user', id: userId }, entryPoint: 'rest',
    });
    const after = await ledger(projectId);
    expect(after).toHaveLength(3);
    expect(after[2].prior_state).toBe('denied');
    expect(after[2].new_state).toBe('granted');
  });

  it('a recorded event cannot be rewritten', async () => {
    if (!pgFresh) return;

    // The DB half of append-only. The code-side half (no UPDATE/DELETE is issued
    // anywhere in backend/src) is a grep arm in consent-disclosures.test.ts,
    // because a revoked GRANT is not assertable from inside the application.
    const projectId = await events.createProjectWithConsent({
      userId, name: 'immutable', repoUrl: null, consent: 'denied', entryPoint: 'cli',
    });

    expect(await rejectionText(
      sut.db.execute(sql`UPDATE consent_events SET new_state = 'granted' WHERE project_id = ${projectId}`),
    )).toMatch(/append-only/i);

    expect(await rejectionText(
      sut.db.execute(sql`UPDATE consent_events SET actor_id = 'someone-else' WHERE project_id = ${projectId}`),
    )).toMatch(/append-only/i);

    const rows = await ledger(projectId);
    expect(rows[0].new_state).toBe('denied');
    expect(rows[0].actor_id).toBe(userId);
  });

  it('deleting a project is not blocked by the ledger', async () => {
    if (!pgFresh) return;

    // The reason the immutability trigger fires on UPDATE and NOT on DELETE. A
    // raising DELETE trigger would abort the FK cascade and make project deletion
    // fail permanently — an audit control turned into an availability failure.
    const projectId = await events.createProjectWithConsent({
      userId, name: 'deletable', repoUrl: null, consent: 'granted', entryPoint: 'rest',
    });
    expect(await ledger(projectId)).toHaveLength(1);

    await sut.db.execute(sql`DELETE FROM projects WHERE id = ${projectId}`);
    expect(await ledger(projectId)).toHaveLength(0);
  });

  it('no event is written for a project that does not exist', async () => {
    if (!pgFresh) return;

    // An event about a project that is not there would be a claim, not a record.
    const ghost = '00000000-0000-0000-0000-000000000000';
    const prior = await events.setProjectConsent({
      projectId: ghost, next: 'granted', actor: { kind: 'user', id: userId }, entryPoint: 'rest',
    });
    expect(prior).toBeNull();

    const r = await sut.db.execute(sql`SELECT COUNT(*)::int AS n FROM consent_events WHERE project_id = ${ghost}`);
    expect((r.rows[0] as { n: number }).n).toBe(0);
  });

  it('the consent state and its event are written in ONE transaction', async () => {
    if (!pgFresh) return;

    // W3, proved by breaking it: a ledger insert that fails must roll the state
    // change back, so no project can end up holding a consent whose provenance is
    // missing. Forced with a value the CHECK constraint rejects, because that is
    // the failure a caller could actually cause.
    const projectId = await events.createProjectWithConsent({
      userId, name: 'atomic', repoUrl: null, consent: 'denied', entryPoint: 'rest',
    });

    // Forced through the REAL write path, not a hand-rolled SQL script: an
    // actor_kind the CHECK rejects makes `appendConsentEvent` throw INSIDE
    // `setProjectConsent`'s transaction, which is exactly the shape of the
    // failure W3 exists to survive. `as never` is the only way to express "a
    // caller got this wrong" against a union that otherwise forbids it.
    const rejected = await rejectionText(
      events.setProjectConsent({
        projectId,
        next: 'granted',
        actor: { kind: 'auditor' as never, id: userId },
        entryPoint: 'rest',
      }),
    );
    expect(rejected).toMatch(/consent_events_actor_kind_check/);

    const p = await sut.db.execute(sql`SELECT llm_analysis_consent FROM projects WHERE id = ${projectId}`);
    expect(
      (p.rows[0] as { llm_analysis_consent: string }).llm_analysis_consent,
      'the state must not survive a failed ledger write',
    ).toBe('denied');
  });

  it('an actor may not record consent_pending — it is not a decision', async () => {
    if (!pgFresh) return;

    // `requireConsentDecision` is narrower than the column on purpose. A create
    // path that could pass `consent_pending` would have reinvented the silent
    // default RULING SB-CISO-001 Part 2 abolishes, one indirection down.
    expect(() => events.requireConsentDecision('consent_pending')).toThrow(/explicit LLM egress-consent/i);
    expect(() => events.requireConsentDecision(undefined)).toThrow(events.ConsentRequiredError);
    expect(() => events.requireConsentDecision(null)).toThrow(events.ConsentRequiredError);
    // A boolean is REJECTED rather than coerced: `false` from a client that has
    // not been updated means "the field I did not know about", and coercing it to
    // `denied` would manufacture a declination.
    expect(() => events.requireConsentDecision(false)).toThrow(events.ConsentRequiredError);
    expect(() => events.requireConsentDecision(true)).toThrow(events.ConsentRequiredError);
    expect(events.requireConsentDecision('granted')).toBe('granted');
    expect(events.requireConsentDecision('denied')).toBe('denied');
  });

  it('a scan dispatched without any application-side consent write still records one', async () => {
    if (!pgFresh) return;

    // `createScan` names only (project_id, status, profile, …). Nothing in the
    // insert mentions consent, and the row still carries it — which is the
    // property that makes the four dispatch sites this file never imports safe.
    const projectId = await createProject(sut, userId, { name: 'trigger-only', consent: 'granted' });
    const scanId = await createScan(sut, projectId);

    const r = await sut.db.execute(sql`SELECT consent_at_dispatch FROM scans WHERE id = ${scanId}`);
    expect((r.rows[0] as { consent_at_dispatch: string }).consent_at_dispatch).toBe('granted');
  });
  });
