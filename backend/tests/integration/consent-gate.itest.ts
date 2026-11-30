/**
 * INC-H — the consent gate, against a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * The unit suite mocks `db/client.js` AND `drizzle-orm`, so in `consent-gate.test.ts`
 * the mock IS the database and `sql` is a stub that records template chunks.
 * Two of INC-H's load-bearing claims are therefore untestable there:
 *
 *   1. "`CONSENT_SELECT` splices as literal SQL text, not as a bind parameter."
 *      This was verified once by hand against drizzle 0.45.2 before the design
 *      was adopted, but a hand check is a snapshot. If a future drizzle upgrade
 *      changed nested-fragment handling, every unit test would still pass —
 *      they never build a real query — and three co-fetch sites would start
 *      sending `SELECT $1` to PostgreSQL. That failure would reach production
 *      as "consent could not be determined" on every scan.
 *
 *   2. "All three key shapes resolve against the real schema." The three
 *      queries name `projects.llm_analysis_enabled`, `scans.project_id` and
 *      `findings.scan_id`. A mocked `db.execute` returns canned rows for SQL
 *      that names a column which does not exist — which is exactly how
 *      `sso_sessions.updated_at` shipped missing under 641 green unit tests.
 *
 * Both are round-trip claims. This file makes them round trips.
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

type Gate = typeof import('../../src/services/consent/consent-gate.js');

describe.skipIf(!pgFresh)(
  `INC-H consent gate against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
  let sut: AttestationSut;
  let gate: Gate;

  // One project per consent value, so a key that resolves to the wrong project
  // is a visible failure rather than a coincidence.
  let grantedProject: string;
  let deniedProject: string;
  let pendingProject: string;
  let grantedScan: string;
  let deniedScan: string;
  let pendingScan: string;
  let grantedFinding: string;
  let deniedFinding: string;

  beforeAll(async () => {
    if (!pgFresh) return;
    sut = await connectAttestationSut(pgFresh as string);
    // Imported AFTER the harness has pointed `db/client.js` at the container, so
    // the gate resolves against the same real connection.
    gate = await import('../../src/services/consent/consent-gate.js');

    // `createUser` is typed against the SSO `Sut` but only touches `sut.db`;
    // the attestation suite widens the same way (see
    // attestation-version-compat.itest.ts:85).
    const userId = await createUser(sut as never, uniqueEmail('consent'));

    grantedProject = await createProject(sut, userId, {
      name: 'consented', consent: 'granted',
    });
    // 'denied' — an ANSWERED question whose answer is no. Distinct from
    // `pendingProject` below, which is an UNANSWERED one. Before migration 027
    // the schema could not tell these apart and both were the same `false`.
    deniedProject = await createProject(sut, userId, {
      name: 'not-consented', consent: 'denied',
    });
    pendingProject = await createProject(sut, userId, {
      name: 'never-asked', consent: 'consent_pending',
    });
    pendingScan = await createScan(sut, pendingProject);

    grantedScan = await createScan(sut, grantedProject);
    deniedScan = await createScan(sut, deniedProject);

    const mkFinding = async (scanId: string, projectId: string): Promise<string> => {
      const r = await sut.db.execute(
        sql`INSERT INTO findings (scan_id, project_id, scanner, severity, title)
            VALUES (${scanId}, ${projectId}, 'opengrep', 'high', 'integration fixture')
            RETURNING id`
      );
      return (r.rows[0] as { id: string }).id;
    };
    grantedFinding = await mkFinding(grantedScan, grantedProject);
    deniedFinding = await mkFinding(deniedScan, deniedProject);
  }, 120_000);

  afterAll(async () => {
    await sut?.close();
  });

  it('resolves all three key shapes', async () => {
    if (!pgFresh) return;

    // Every key shape must reach the same column on the same project.
    for (const [key, expected] of [
      [{ by: 'projectId', id: grantedProject }, true],
      [{ by: 'projectId', id: deniedProject }, false],
      [{ by: 'scanId', id: grantedScan }, true],
      [{ by: 'scanId', id: deniedScan }, false],
      [{ by: 'findingId', id: grantedFinding }, true],
      [{ by: 'findingId', id: deniedFinding }, false],
    ] as const) {
      const decision = await gate.resolveConsent(key);
      expect(gate.mayTransmitSource(decision), `${key.by} → ${expected}`).toBe(expected);
      // A row that was READ is an answered question, never a fault — this is what
      // catches a query that silently returns nothing against the real schema.
      expect(gate.isConsentFault(decision), `${key.by} must not be a fault`).toBe(false);
      expect(gate.toAttestedConsent(decision, 'now').source).toBe('projects.llm_analysis_enabled');
    }
  });

  it('splices CONSENT_SELECT as SQL TEXT, not as a bind parameter', async () => {
    if (!pgFresh) return;

    // The claim, exercised end to end: if the fragment bound as `$1`, PostgreSQL
    // would return the STRING 'p.llm_analysis_enabled' rather than the column's
    // boolean, `classifyConsentRow` would see a non-boolean and answer
    // `not_granted`, and a consented project would silently stop being analysed.
    const result = await sut.db.execute(sql`
      SELECT ${gate.CONSENT_SELECT}
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE s.id = ${grantedScan}
    `);

    const row = result.rows[0] as Record<string, unknown>;
    expect(row, 'the co-fetch query returned no row').toBeDefined();
    // Unaliased: the row key IS the column name. An `AS` alias here would make
    // every co-fetch site classify as `column_absent`.
    expect(Object.keys(row)).toContain(gate.CONSENT_ROW_KEY);
    expect(row[gate.CONSENT_ROW_KEY], 'must be a real boolean from the column').toBe(true);
    expect(gate.mayTransmitSource(gate.classifyConsentRow(row))).toBe(true);
  });

  it('an absent row is a fault, and never a signed claim that consent was refused', async () => {
    if (!pgFresh) return;

    // A well-formed UUID that matches nothing. Pre-INC-H, four of the five
    // stages folded this into `llm_not_opted_in` — reporting a data-integrity
    // fault as a customer preference.
    const decision = await gate.resolveConsent({
      by: 'scanId', id: '00000000-0000-0000-0000-000000000000',
    });

    expect(gate.mayTransmitSource(decision), 'must never allow transmission').toBe(false);
    expect(gate.isConsentFault(decision)).toBe(true);
    expect(gate.consentCause(decision)).toBe('no_row');

    const attested = gate.toAttestedConsent(decision, 'now');
    expect(attested.llmAnalysis, 'FAIL HONEST — not a claim about the customer').toBe('unknown');
    expect(attested.source).toBe('unavailable');
  });

  /**
   * EVOLVED BY MIGRATION 027 (REQ-SB-SEC-034), NOT DELETED.
   *
   * The original arm pinned `llm_analysis_enabled` as `NOT NULL DEFAULT FALSE`,
   * because the gate's comments cite exactly that to justify calling the NULL
   * branch unreachable. 027 makes the column `GENERATED ALWAYS AS
   * (llm_analysis_consent = 'granted') STORED`, which keeps the NOT NULL half of
   * that reasoning and REPLACES the default with something stronger: a generated
   * column has no default because it has no independent value at all.
   *
   * Deleting this arm and writing a new one would have lost the thing it was
   * protecting. Both halves are still here, each pinned to the mechanism that now
   * supplies it.
   */
  it('the boolean is NOT NULL and GENERATED, so `not_granted` is still an answered question', async () => {
    if (!pgFresh) return;

    const r = await sut.db.execute(sql`
      SELECT is_nullable, column_default, is_generated, generation_expression
      FROM information_schema.columns
      WHERE table_name = 'projects' AND column_name = 'llm_analysis_enabled'
    `);
    const col = r.rows[0] as {
      is_nullable: string;
      column_default: string | null;
      is_generated: string;
      generation_expression: string | null;
    };
    expect(col, 'the consent column does not exist').toBeDefined();
    expect(col.is_nullable).toBe('NO');
    // The default is GONE, and its absence is the assertion: a generated column
    // cannot carry one. `NULL` here is therefore the correct, stronger successor
    // to the old `DEFAULT FALSE` pin, not a relaxation of it.
    expect(col.column_default).toBeNull();
    expect(col.is_generated).toBe('ALWAYS');
    expect(col.generation_expression).toMatch(/llm_analysis_consent = 'granted'/);
  });

  it('the three-state primitive defaults to consent_pending and is CHECK-constrained', async () => {
    if (!pgFresh) return;

    const r = await sut.db.execute(sql`
      SELECT is_nullable, column_default
      FROM information_schema.columns
      WHERE table_name = 'projects' AND column_name = 'llm_analysis_consent'
    `);
    const col = r.rows[0] as { is_nullable: string; column_default: string };
    expect(col, 'projects.llm_analysis_consent does not exist').toBeDefined();
    expect(col.is_nullable).toBe('NO');
    // THE LOAD-BEARING DEFAULT. RULING SB-CISO-001 Part 2 forbids a server-side
    // default that supplies an ANSWER; `consent_pending` supplies the absence of
    // one. If this default ever became 'granted', every row created outside the
    // consented entry points would be manufactured consent — silently, and for
    // an egress. The mutation proof for this increment flips exactly this literal.
    expect(col.column_default).toMatch(/consent_pending/);

    // And the CHECK really constrains: a fourth state must not be insertable.
    expect(await rejectionText(
      sut.db.execute(sql`
        UPDATE projects SET llm_analysis_consent = 'probably'
        WHERE id = ${pendingProject}
      `),
    )).toMatch(/projects_llm_analysis_consent_check/);
  });

  it('the generated boolean cannot be written, so consent cannot bypass the ledger', async () => {
    if (!pgFresh) return;

    // W1. This is what makes "no consent change without a consent_events row"
    // enforceable rather than aspirational: there is exactly one writable consent
    // column, and `consent-events.ts` is the only module that names it.
    expect(await rejectionText(
      sut.db.execute(sql`
        UPDATE projects SET llm_analysis_enabled = true WHERE id = ${pendingProject}
      `),
    )).toMatch(/can only be updated to DEFAULT/i);
  });

  it('consent_pending denies transmission — an unasked question is not a yes', async () => {
    if (!pgFresh) return;

    for (const key of [
      { by: 'projectId', id: pendingProject },
      { by: 'scanId', id: pendingScan },
    ] as const) {
      const decision = await gate.resolveConsent(key);
      expect(gate.mayTransmitSource(decision), `${key.by} pending must not transmit`).toBe(false);
      // NOT a fault: the row was read successfully. `consent_pending` is a state,
      // and the gate's `unknown` is reserved for "we could not read the answer".
      expect(gate.isConsentFault(decision)).toBe(false);
      // v2 predicate: pending narrows to `not_granted`, exactly as `denied` does.
      // attestation.ts:203 pre-commits the split to v3; this arm pins the current,
      // deliberate conflation so a v3 bump is a visible change here.
      expect(gate.toAttestedConsent(decision, 'now').llmAnalysis).toBe('not_granted');
    }
  });

  describe('the state recorded at dispatch (REQ-SB-SEC-036)', () => {
    it('is captured by the trigger for every dispatch path, and read back through the gate', async () => {
      if (!pgFresh) return;

      // Not written by application code — the BEFORE INSERT trigger supplies it,
      // which is why an INSERT that names only (project_id, status) still records
      // consent. That is the property no dispatch site can omit.
      for (const [projectId, expected] of [
        [grantedProject, 'granted'],
        [deniedProject, 'denied'],
        [pendingProject, 'consent_pending'],
      ] as const) {
        const scanId = await createScan(sut, projectId);
        const r = await sut.db.execute(sql`
          SELECT ${gate.CONSENT_AT_DISPATCH_SELECT} FROM scans s WHERE s.id = ${scanId}
        `);
        const row = r.rows[0] as Record<string, unknown>;
        expect(Object.keys(row)).toContain(gate.CONSENT_AT_DISPATCH_ROW_KEY);

        const recorded = gate.readConsentAtDispatch(row);
        expect(recorded.recorded, `${expected} must be recorded`).toBe(true);
        if (recorded.recorded) expect(recorded.state).toBe(expected);
      }
    });

    it('is frozen after dispatch — "at dispatch" keeps meaning at dispatch', async () => {
      if (!pgFresh) return;

      const scanId = await createScan(sut, grantedProject);
      expect(await rejectionText(
        sut.db.execute(sql`
          UPDATE scans SET consent_at_dispatch = 'denied' WHERE id = ${scanId}
        `),
      )).toMatch(/fixed at dispatch/i);

      // An ordinary scan update must still work — the guard fires on a CHANGE to
      // this column, not on touching the row.
      await sut.db.execute(sql`UPDATE scans SET status = 'completed' WHERE id = ${scanId}`);
      const r = await sut.db.execute(sql`SELECT ${gate.CONSENT_AT_DISPATCH_SELECT} FROM scans s WHERE s.id = ${scanId}`);
      const after = gate.readConsentAtDispatch(r.rows[0] as Record<string, unknown>);
      expect(after.recorded && after.state).toBe('granted');
    });

    it('a changed decision does NOT retroactively change what an old scan recorded', async () => {
      if (!pgFresh) return;

      // The whole reason the column exists. A live join answers "what is consent
      // NOW"; this answers "what was it when we dispatched", and the two diverge
      // the moment someone changes their mind.
      const userId = await createUser(sut as never, uniqueEmail('drift'));
      const projectId = await createProject(sut, userId, { name: 'drift', consent: 'granted' });
      const before = await createScan(sut, projectId);

      const events = await import('../../src/services/consent/consent-events.js');
      await events.setProjectConsent({
        projectId, next: 'denied',
        actor: { kind: 'user', id: userId }, entryPoint: 'rest',
      });

      const after = await createScan(sut, projectId);

      const readState = async (scanId: string): Promise<string | false> => {
        const r = await sut.db.execute(
          sql`SELECT ${gate.CONSENT_AT_DISPATCH_SELECT} FROM scans s WHERE s.id = ${scanId}`
        );
        const d = gate.readConsentAtDispatch(r.rows[0] as Record<string, unknown>);
        return d.recorded && d.state;
      };

      expect(await readState(before), 'the earlier scan ran under the earlier decision').toBe('granted');
      expect(await readState(after)).toBe('denied');
      // …while the LIVE gate answers only for now, and denies.
      expect(gate.mayTransmitSource(await gate.resolveConsent({ by: 'scanId', id: before }))).toBe(false);
    });

    it('an at-dispatch reading is not a gate input', async () => {
      if (!pgFresh) return;

      // A stale `granted` must never be one function call away from authorising a
      // live transmission — that is D2's class. `readConsentAtDispatch` returns a
      // type `mayTransmitSource` does not accept, so this is a compile error, and
      // the runtime shape is asserted here so a future widening of the return type
      // is visible.
      const scanId = await createScan(sut, grantedProject);
      const r = await sut.db.execute(sql`SELECT ${gate.CONSENT_AT_DISPATCH_SELECT} FROM scans s WHERE s.id = ${scanId}`);
      const recorded = gate.readConsentAtDispatch(r.rows[0] as Record<string, unknown>);
      expect(recorded).not.toHaveProperty('state', expect.any(Boolean));
      expect(Object.keys(recorded).sort()).toEqual(['recorded', 'state']);
    });

    it('absence is not a claim: an unreadable row reads as not-recorded, never as denied', async () => {
      if (!pgFresh) return;

      expect(gate.readConsentAtDispatch(undefined)).toEqual({ recorded: false, cause: 'no_row' });
      expect(gate.readConsentAtDispatch({})).toEqual({ recorded: false, cause: 'column_absent' });
      // The pre-027 row: the column exists and holds NULL. Migration 027 comments
      // it "NULL (never a state) … absence is not a claim"; this is the code that
      // honours that.
      expect(gate.readConsentAtDispatch({ consent_at_dispatch: null }))
        .toEqual({ recorded: false, cause: 'not_recorded' });
    });
  });
  });
