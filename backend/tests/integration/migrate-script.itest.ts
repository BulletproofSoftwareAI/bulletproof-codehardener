/**
 * `scripts/migrate.sh` against a real PostgreSQL: what an install and an upgrade do.
 *
 * It runs inside a throwaway container of the same image the compose service and
 * the Helm Job use, so the shell and psql are the real ones. Each test has its own
 * database; the container is destroyed at the end.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { readdirSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import type { Client } from 'pg';
import { openRawClient } from './support/harness.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const ALL = readdirSync(path.join(REPO, 'postgres/migrations')).sort();
/** What init.sql does not contain. */
const NOT_IN_INIT = ['010b_row_level_security.sql', '019_sso_gdpr_tables.sql', '024_saml_replay_protection.sql'];
const USER = 'ch_itest';
const PASSWORD = randomUUID();

const pgSkipReason = inject('pgSkipReason');

describe.skipIf(!inject('pgFresh'))(
  `scripts/migrate.sh${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let c: StartedPostgreSqlContainer;
    const clients: Client[] = [];

    beforeAll(async () => {
      c = await new PostgreSqlContainer(process.env.INTEGRATION_PG_IMAGE ?? 'postgres:16-alpine')
        .withUsername(USER)
        .withPassword(PASSWORD)
        .withCopyDirectoriesToContainer([
          { source: path.join(REPO, 'postgres'), target: '/app/postgres' },
          { source: path.join(REPO, 'scripts'), target: '/app/scripts' },
        ])
        .start();
    });

    afterAll(async () => {
      for (const client of clients) await client.end();
      await c?.stop();
    });

    async function newDatabase(owner = USER, prefix = 'm_'): Promise<{ name: string; sql: Client }> {
      const name = `${prefix}${randomUUID().replace(/-/g, '').slice(0, 12)}`;
      const r = await c.exec(['psql', '-q', '-v', 'ON_ERROR_STOP=1', '-U', USER, '-d', 'postgres', '-c', `CREATE DATABASE "${name}" OWNER ${owner}`]);
      expect(r.output).toBe('');
      const sql = await openRawClient(`postgres://${USER}:${PASSWORD}@${c.getHost()}:${c.getMappedPort(5432)}/${encodeURI(name)}`);
      clients.push(sql);
      return { name, sql };
    }

    /** The compose way of passing the connection. */
    async function migrate(name: string, env: Record<string, string> = {}): Promise<{ code: number; log: string }> {
      const r = await c.exec(['/bin/sh', '/app/scripts/migrate.sh'], {
        env: { DB_HOST: '127.0.0.1', DB_PORT: '5432', DB_USER: USER, DB_PASSWORD: PASSWORD, DB_NAME: name, ...env },
      });
      return { code: r.exitCode, log: r.output };
    }

    const applied = (log: string) => [...log.matchAll(/^migrate: applied (\S+)$/gm)].map((m) => m[1]);
    const recorded = async (sql: Client) =>
      (await sql.query<{ filename: string }>('SELECT filename FROM applied_migrations')).rows.map((r) => r.filename).sort();

    /** A database as a release without the ledger left it: init.sql, then every file, failures tolerated. */
    async function databaseWithoutLedger(): Promise<{ name: string; sql: Client; projectId: string }> {
      const db = await newDatabase();
      await c.exec(['sh', '-c', `for f in /app/postgres/init.sql /app/postgres/migrations/*.sql; do psql -q -v ON_ERROR_STOP=1 -U ${USER} -d ${db.name} -f $f; done`]);
      await db.sql.query('DROP TABLE applied_migrations');
      const user = await db.sql.query(`INSERT INTO users (email) VALUES ('upgrade@example.test') RETURNING id`);
      const project = await db.sql.query(`INSERT INTO projects (user_id, name) VALUES ($1, 'kept') RETURNING id`, [user.rows[0].id]);
      return { ...db, projectId: project.rows[0].id };
    }

    it('an empty database gets the whole schema, and a second run does nothing', async () => {
      const { name, sql } = await newDatabase();
      const first = await migrate(name);
      expect(first).toMatchObject({ code: 0 });
      expect(applied(first.log)).toEqual(NOT_IN_INIT);
      expect(await recorded(sql)).toEqual(ALL);

      const second = await migrate(name);
      expect(second).toEqual({ code: 0, log: 'migrate: database is up to date (0 new)\n' });
    });

    it('migrations-adopt.sql finds in init.sql exactly what init.sql says it contains', async () => {
      const { name, sql } = await newDatabase();
      await c.exec(['psql', '-q', '-U', USER, '-d', name, '-f', '/app/postgres/init.sql']);
      const said = await recorded(sql);
      await sql.query('DROP TABLE applied_migrations');
      expect((await c.exec(['psql', '-q', '-v', 'ON_ERROR_STOP=1', '-U', USER, '-d', name, '-f', '/app/scripts/migrations-adopt.sql'])).exitCode).toBe(0);
      expect(await recorded(sql)).toEqual(said);
    });

    it('UPGRADE: a database that already has every change is recorded, and nothing runs again', async () => {
      const { name, sql, projectId } = await databaseWithoutLedger();
      const r = await migrate(name);
      expect(r).toMatchObject({ code: 0 });
      expect(applied(r.log)).toEqual([]);
      expect(await recorded(sql)).toEqual(ALL);
      // A second run of 027 would have written a consent event for this project.
      const events = await sql.query('SELECT 1 FROM consent_events WHERE project_id = $1', [projectId]);
      expect(events.rowCount).toBe(0);
    });

    it('UPGRADE: only the missing change runs, rows are kept, and wrong old version numbers do not matter', async () => {
      const { name, sql, projectId } = await databaseWithoutLedger();
      await sql.query(`
        DROP TABLE saml_assertion_replay;
        ALTER TABLE projects DROP COLUMN python_test_extras;
        INSERT INTO schema_migrations (version, name) VALUES ('031', 'something_else') ON CONFLICT DO NOTHING;
      `);
      const r = await migrate(name);
      expect(r).toMatchObject({ code: 0 });
      expect(applied(r.log)).toEqual(['024_saml_replay_protection.sql', '031_project_test_run_settings.sql']);
      const row = await sql.query('SELECT name, python_test_extras FROM projects WHERE id = $1', [projectId]);
      expect(row.rows).toEqual([{ name: 'kept', python_test_extras: null }]);
    });

    it('a failing change stops with its name and the error, keeps nothing of itself and runs nothing after it', async () => {
      const { name, sql } = await databaseWithoutLedger();
      await c.exec(['sh', '-c', 'mkdir -p /tmp/next && cp /app/postgres/migrations/*.sql /tmp/next/']);
      await c.copyContentToContainer([
        { target: '/tmp/next/900_half.sql', content: 'BEGIN;\nCREATE TABLE half_done (id int);\nALTER TABLE no_such_table ADD COLUMN x int;\nCOMMIT;\n' },
        { target: '/tmp/next/901_after.sql', content: 'CREATE TABLE after_it (id int);\n' },
      ]);
      const env = { MIGRATIONS_DIR: '/tmp/next' };
      const r = await migrate(name, env);
      expect(r.code).toBe(1);
      expect(r.log).toContain('900_half.sql:2: ERROR:  relation "no_such_table" does not exist');
      expect(r.log).toContain('migrate: STOPPED. Migration 900_half.sql failed');
      const left = await sql.query(`SELECT to_regclass('half_done') AS half, to_regclass('after_it') AS after`);
      expect(left.rows).toEqual([{ half: null, after: null }]);
      expect(await recorded(sql)).toEqual(ALL);

      // Cause corrected: it continues with the same file.
      await sql.query('CREATE TABLE no_such_table (id int)');
      const again = await migrate(name, env);
      expect(again).toMatchObject({ code: 0 });
      expect(applied(again.log)).toEqual(['900_half.sql', '901_after.sql']);
    });

    it('an old change that is only partly there stops instead of being guessed', async () => {
      const { name, sql } = await databaseWithoutLedger();
      await sql.query('DROP INDEX idx_findings_tool_name');
      const r = await migrate(name);
      expect(r.code).toBe(1);
      expect(r.log).toContain('migrate: STOPPED. Migration 018_database_hardening.sql failed');
      expect(r.log).toContain(`VALUES ('018_database_hardening.sql', true)`);
    });

    it.each([
      ['010_dual_scoring.sql', 'ALTER TABLE finding_suppressions DROP COLUMN target_status'],
      ['010b_row_level_security.sql', 'ALTER TABLE findings DISABLE ROW LEVEL SECURITY'],
      ['010b_row_level_security.sql', 'ALTER TABLE scans NO FORCE ROW LEVEL SECURITY'],
      ['015_quality_terminology.sql', `ALTER TABLE finding_suppressions ALTER COLUMN target_status SET DEFAULT 'accepted_risk'`],
    ])('%s is not recorded as present after: %s', async (file, undo) => {
      const { name, sql } = await databaseWithoutLedger();
      await sql.query(undo);
      await c.exec(['psql', '-q', '-v', 'ON_ERROR_STOP=1', '-U', USER, '-d', name, '-f', '/app/scripts/migrations-adopt.sql']);
      const have = await recorded(sql);
      // Without the column 015 has no default to find either.
      const without = file.startsWith('010_') ? [file, '015_quality_terminology.sql'] : [file];
      expect(ALL.filter((f) => !have.includes(f))).toEqual(without);
    });

    it('a database name with a space and an equals sign works', async () => {
      const { name, sql } = await newDatabase(USER, 'my db=');
      expect(await migrate(name)).toMatchObject({ code: 0 });
      expect(await recorded(sql)).toEqual(ALL);
    });

    it('settings that cannot be read stop at once and say so', async () => {
      const r = await migrate('unused', { DATABASE_URL: 'postgresql://127.0.0.1:5432/x?no_such_setting=1' });
      expect(r.code).toBe(1);
      expect(r.log).toContain('migrate: STOPPED. The connection settings are not valid');
    });

    it('a database of something else is refused and left as it was', async () => {
      const { name, sql } = await newDatabase();
      await sql.query('CREATE TABLE someone_elses (id int)');
      const r = await migrate(name);
      expect(r.code).toBe(1);
      expect(r.log).toContain('not those of Code Hardener');
      const tables = await sql.query(`SELECT tablename FROM pg_tables WHERE schemaname = 'public'`);
      expect(tables.rows).toEqual([{ tablename: 'someone_elses' }]);
    });

    it('two runs at once apply each change once', async () => {
      const { name, sql } = await newDatabase();
      const runs = await Promise.all([migrate(name), migrate(name)]);
      expect(runs.map((r) => r.code)).toEqual([0, 0]);
      expect(runs.flatMap((r) => applied(r.log)).sort()).toEqual(NOT_IN_INIT);
      expect(await recorded(sql)).toEqual(ALL);
    });

    it('a user bound by row level security does not get it forced on, and still sees its rows', async () => {
      const user = `plain_${randomUUID().slice(0, 8)}`;
      await c.exec(['psql', '-q', '-U', USER, '-d', 'postgres', '-c', `CREATE ROLE ${user} LOGIN PASSWORD '${PASSWORD}'`]);
      const { name } = await newDatabase(user);
      const r = await migrate(name, { DATABASE_URL: `postgresql://${user}:${PASSWORD}@127.0.0.1:5432/${name}` });
      expect(r).toMatchObject({ code: 0 });
      expect(r.log).toContain('010b_row_level_security.sql skipped');
      const plain = await openRawClient(`postgres://${user}:${PASSWORD}@${c.getHost()}:${c.getMappedPort(5432)}/${name}`);
      clients.push(plain);
      await plain.query(`INSERT INTO users (email) VALUES ('p@example.test')`);
      await plain.query(`INSERT INTO projects (user_id, name) SELECT id, 'visible' FROM users`);
      expect((await plain.query('SELECT name FROM projects')).rows).toEqual([{ name: 'visible' }]);
    });
  }
);
