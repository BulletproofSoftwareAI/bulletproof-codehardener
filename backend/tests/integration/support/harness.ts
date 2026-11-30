/**
 * Shared plumbing for the PostgreSQL-backed integration tests.
 *
 * The modules under test read their connection string through
 * `src/config/env.ts`, which parses `process.env` at IMPORT time and is then
 * frozen for the life of the module registry. So the connection string must be
 * in `process.env` BEFORE `src/db/client.js` is first imported — which is why
 * every test file loads its subject through `connectSut()` inside `beforeAll`
 * and uses dynamic `import()`, never a top-level static import.
 */

import { sql } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { Client } from 'pg';

export { sql };

/**
 * A plain `pg` connection, independent of the application's module registry.
 *
 * Schema assertions use this rather than `connectSut`: `src/db/client.ts` is a
 * module-level singleton, so a single test file cannot point it at two
 * databases, and `migrations.itest.ts` has to inspect both.
 */
export async function openRawClient(databaseUrl: string): Promise<Client> {
  const client = new Client({ connectionString: databaseUrl });
  await client.connect();
  return client;
}

/**
 * The full text of a rejected query, including the PostgreSQL message.
 *
 * `.rejects.toThrow(/…/)` DOES NOT WORK against drizzle: `db.execute` rejects
 * with `Failed query: <sql>\nparams: …` and hangs the driver's real message —
 * the trigger text, the constraint name, "can only be updated to DEFAULT" — off
 * `error.cause`. Matching on `message` alone therefore passes for ANY failure of
 * that statement, including a typo'd column name, which would make a "the
 * database refused this" assertion green for the wrong reason.
 *
 * Returns `''` when the promise RESOLVES, so `toMatch` fails loudly instead of a
 * missing rejection slipping through as an empty match.
 */
export async function rejectionText(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return '';
  } catch (error) {
    const e = error as { message?: string; cause?: unknown };
    const cause = e.cause as { message?: string } | undefined;
    return `${e.message ?? ''} | ${cause?.message ?? ''}`;
  }
}

export type Sut = Awaited<ReturnType<typeof connectSut>>;

/**
 * Point the application's real database client at `databaseUrl` and load the
 * SSO modules against it.
 *
 * Nothing about the data path is mocked: real `pg`, real `drizzle-orm`, real
 * SQL, real schema. Only `utils/logger.js` is replaced, by the caller, and only
 * so the structured rejection `reason` — which `rejectSaml` sends to the log and
 * nowhere else — can be asserted.
 */
/**
 * Put the connection string and the required flags into `process.env` BEFORE
 * anything imports `src/config/env.ts`. Extracted so a suite that needs a
 * different set of modules (see {@link connectAttestationSut}) prepares the
 * environment identically rather than by copy.
 */
function prepareEnv(databaseUrl: string): void {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = databaseUrl;
  // The SSO kill-switch defaults to OFF in production; every SAML entry point
  // checks it first, so without this the whole suite would go green on
  // `sso_disabled` while proving nothing.
  process.env.SSO_ENABLED = 'true';
  process.env.JWT_SECRET = 'integration-test-only-secret';
  process.env.LOG_LEVEL = 'fatal';
}

export async function connectSut(databaseUrl: string) {
  prepareEnv(databaseUrl);

  const [client, cache, replay, service, errors] = await Promise.all([
    import('../../../src/db/client.js'),
    import('../../../src/services/sso/sso-session-cache.js'),
    import('../../../src/services/sso/assertion-replay.js'),
    import('../../../src/services/sso/saml.service.js'),
    import('../../../src/middleware/errorHandler.js'),
  ]);

  return {
    db: client.db,
    cache,
    replay,
    service,
    errors,
    close: () => client.closeDbConnection(),
  };
}

export type AttestationSut = Awaited<ReturnType<typeof connectAttestationSut>>;

/**
 * Point the application's real database client at `databaseUrl` and load the
 * attestation module against it (INC-E).
 *
 * Separate from {@link connectSut} because the SSO suites have no business
 * importing the signing path and vice versa, but the environment preparation
 * must be identical — hence the shared {@link prepareEnv}.
 *
 * Nothing about the data path is mocked: real `pg`, real JSONB, real
 * round-tripping. That is the entire point. The predicate digest is computed
 * over a canonicalized serialization precisely because JSONB does not preserve
 * key order, and no unit test holding an in-memory object can observe that.
 */
export async function connectAttestationSut(databaseUrl: string) {
  prepareEnv(databaseUrl);

  const [client, attestation, attestedLeftOut] = await Promise.all([
    import('../../../src/db/client.js'),
    import('../../../src/services/assurance/attestation.js'),
    import('../../../src/services/assurance/attested-left-out.js'),
  ]);

  return {
    db: client.db,
    attestation,
    attestedLeftOut,
    close: () => client.closeDbConnection(),
  };
}

// ============================================================================
// Fixtures. Every row is created with a fresh UUID / unique email so files that
// share the database cannot collide.
// ============================================================================

export function uniqueEmail(prefix = 'user'): string {
  return `${prefix}-${randomUUID()}@example.test`;
}

export async function createTeam(sut: Sut, name = 'Integration Team'): Promise<string> {
  const result = await sut.db.execute(
    sql`INSERT INTO teams (name) VALUES (${name}) RETURNING id`
  );
  return (result.rows[0] as { id: string }).id;
}

export interface SsoConfigOverrides {
  idpEntityId?: string;
  idpSsoUrl?: string;
  idpCertificate?: string;
  spEntityId?: string;
  spAcsUrl?: string;
  attributeMapping?: Record<string, string>;
  enabled?: boolean;
  autoProvisionUsers?: boolean;
  autoAddToTeam?: boolean;
  defaultRole?: string;
}

/**
 * Insert a row straight into `sso_configurations`. Used where the test needs a
 * configuration to exist; the service's own `upsertSSOConfig` is exercised
 * separately, as a subject rather than as a fixture.
 */
export async function createSsoConfig(
  sut: Sut,
  teamId: string,
  o: SsoConfigOverrides = {}
): Promise<string> {
  const result = await sut.db.execute(
    sql`INSERT INTO sso_configurations (
          team_id, idp_entity_id, idp_sso_url, idp_certificate,
          sp_entity_id, sp_acs_url, attribute_mapping,
          enabled, auto_provision_users, auto_add_to_team, default_role
        ) VALUES (
          ${teamId},
          ${o.idpEntityId ?? 'https://idp.example.test/entity'},
          ${o.idpSsoUrl ?? 'https://idp.example.test/sso'},
          ${o.idpCertificate ?? 'PLACEHOLDER-CERTIFICATE'},
          ${o.spEntityId ?? 'https://sp.example.test/entity'},
          ${o.spAcsUrl ?? 'https://sp.example.test/acs'},
          ${JSON.stringify(o.attributeMapping ?? {})}::jsonb,
          ${o.enabled ?? true},
          ${o.autoProvisionUsers ?? true},
          ${o.autoAddToTeam ?? true},
          ${o.defaultRole ?? 'member'}
        ) RETURNING id`
  );
  return (result.rows[0] as { id: string }).id;
}

export async function createUser(
  sut: Sut,
  email: string,
  opts: { ssoProvider?: string | null; ssoSubjectId?: string | null; name?: string } = {}
): Promise<string> {
  const result = await sut.db.execute(
    sql`INSERT INTO users (email, name, email_verified, sso_provider, sso_subject_id)
        VALUES (${email}, ${opts.name ?? 'Integration User'}, true,
                ${opts.ssoProvider ?? null}, ${opts.ssoSubjectId ?? null})
        RETURNING id`
  );
  return (result.rows[0] as { id: string }).id;
}

export async function addTeamMember(
  sut: Sut,
  teamId: string,
  userId: string,
  role = 'member'
): Promise<void> {
  await sut.db.execute(
    sql`INSERT INTO team_members (team_id, user_id, role) VALUES (${teamId}, ${userId}, ${role})`
  );
}

// ── Project / scan fixtures (INC-E) ─────────────────────────────────────────
// `attestations.scan_id` is an FK to `scans`, which is an FK to `projects`,
// which is an FK to `users`. An attestation cannot be stored without the chain.

/**
 * Insert a project row.
 *
 * WRITES `llm_analysis_consent`, NOT `llm_analysis_enabled` (migration 027). The
 * boolean is now `GENERATED ALWAYS AS (llm_analysis_consent = 'granted') STORED`,
 * and PostgreSQL REJECTS an INSERT that supplies a value for a generated column —
 * so this fixture would fail outright against the real schema if it had been left
 * alone. That is the point of the generated column: the write path is not
 * something a caller can get wrong quietly.
 *
 * `consent` defaults to `'consent_pending'` rather than `'denied'`, matching the
 * column default and RULING SB-CISO-001 Part 3: a fixture that did not state a
 * decision has not made one. Both deny transmission, so no existing arm changes
 * behaviour; what changes is that a test which means "explicitly declined" now has
 * to say so.
 */
export async function createProject(
  sut: { db: Sut['db'] },
  userId: string,
  opts: { name?: string; consent?: 'granted' | 'denied' | 'consent_pending' } = {}
): Promise<string> {
  const result = await sut.db.execute(
    sql`INSERT INTO projects (user_id, name, llm_analysis_consent)
        VALUES (${userId}, ${opts.name ?? 'Integration Project'},
                ${opts.consent ?? 'consent_pending'})
        RETURNING id`
  );
  return (result.rows[0] as { id: string }).id;
}

export async function createScan(
  sut: { db: Sut['db'] },
  projectId: string,
  opts: { status?: string; profile?: string; scannersExecuted?: unknown } = {}
): Promise<string> {
  const result = await sut.db.execute(
    sql`INSERT INTO scans (project_id, status, profile, scanners_executed,
                           started_at, completed_at, duration)
        VALUES (${projectId}, ${opts.status ?? 'completed'}, ${opts.profile ?? 'standard'},
                ${JSON.stringify(opts.scannersExecuted ?? [])}::jsonb,
                NOW(), NOW(), 1000)
        RETURNING id`
  );
  return (result.rows[0] as { id: string }).id;
}

export interface SsoSessionRow {
  id: string;
  status: string;
  user_id: string | null;
  relay_state: string | null;
  ip_address: string | null;
  user_agent: string | null;
  completed_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

export async function readSession(sut: Sut, sessionId: string): Promise<SsoSessionRow> {
  const result = await sut.db.execute(
    sql`SELECT id, status, user_id, relay_state, host(ip_address) AS ip_address, user_agent,
               completed_at, created_at, updated_at
        FROM sso_sessions WHERE id = ${sessionId}`
  );
  if (result.rows.length === 0) throw new Error(`no sso_sessions row ${sessionId}`);
  return result.rows[0] as unknown as SsoSessionRow;
}

export async function countSessions(
  sut: Sut,
  ssoConfigId: string,
  requestId: string,
  status?: string
): Promise<number> {
  const result = status
    ? await sut.db.execute(
        sql`SELECT COUNT(*)::int AS n FROM sso_sessions
            WHERE sso_config_id = ${ssoConfigId} AND request_id = ${requestId}
              AND status = ${status}`
      )
    : await sut.db.execute(
        sql`SELECT COUNT(*)::int AS n FROM sso_sessions
            WHERE sso_config_id = ${ssoConfigId} AND request_id = ${requestId}`
      );
  return (result.rows[0] as { n: number }).n;
}
