/**
 * Migration 031 — a project's test-run settings (python_test_extras, pytest_timeout_seconds),
 * against a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * The unit suite mocks `db/client.js`, so `UPDATE projects SET python_test_extras = ...` "succeeds"
 * whether or not the column exists, and nothing there enforces the CHECK constraints that bound
 * what a scan step can be asked to install. Only a database can show either.
 *
 * FOUR CLAIMS:
 *   1. init.sql + every migration (`pgFresh`): what the API accepts is accepted (PEP 508 names
 *      joined by commas, up to 8; 60-1800 s; NULL for both).
 *   2. The constraints refuse what the API refuses: a ninth name, a name of 65 characters, shell
 *      or list syntax, an empty string, 59 s and 1801 s.
 *   3. init.sql ALONE declares the columns and both constraints (a Helm install applies only it).
 *   4. UPGRADE: a database from before 031, with a project in it, takes 031, keeps the row with
 *      NULL settings, and 031 applies a second time without error (init-all.sh replays every
 *      migration on every start).
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Client } from 'pg';
import { openRawClient } from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const INIT_SQL_PATH = path.join(REPO_ROOT, 'postgres', 'init.sql');
const MIGRATION_031_PATH = path.join(REPO_ROOT, 'postgres', 'migrations', '031_project_test_run_settings.sql');

/** The schema before 031: its two columns and their constraints removed. */
const BEFORE_031 = `
  ALTER TABLE projects DROP CONSTRAINT chk_projects_python_test_extras;
  ALTER TABLE projects DROP CONSTRAINT chk_projects_pytest_timeout_seconds;
  ALTER TABLE projects DROP COLUMN python_test_extras;
  ALTER TABLE projects DROP COLUMN pytest_timeout_seconds;
`;

const ACCEPTED_EXTRAS = ['server', 'server,mcp,a.b_c-d', 'a,b,c,d,e,f,g,h', 'a'.repeat(64), null];
const REFUSED_EXTRAS = ['a,b,c,d,e,f,g,h,i', 'a'.repeat(65), 'server];rm', '', 'server-', 'a b', 'server,'];
const ACCEPTED_SECONDS = [60, 600, 1800, null];
const REFUSED_SECONDS = [59, 1801, 0, -1];

async function seedProject(c: Client): Promise<string> {
  const user = await c.query(`INSERT INTO users (email) VALUES ($1) RETURNING id`, [`m031-${randomUUID()}@example.test`]);
  const project = await c.query(`INSERT INTO projects (user_id, name) VALUES ($1, 'm031') RETURNING id`, [user.rows[0].id]);
  return project.rows[0].id as string;
}

/** The PostgreSQL error's constraint name, or '' when the statement was accepted. */
async function refusedBy(p: Promise<unknown>): Promise<string> {
  try { await p; return ''; } catch (e) { return (e as { constraint?: string }).constraint ?? String(e); }
}

const setExtras = (c: Client, id: string, v: string | null) => c.query(`UPDATE projects SET python_test_extras = $1 WHERE id = $2`, [v, id]);
const setSeconds = (c: Client, id: string, v: number | null) => c.query(`UPDATE projects SET pytest_timeout_seconds = $1 WHERE id = $2`, [v, id]);

/** A throwaway database on the suite's server, built from init.sql alone. */
async function initOnlyDatabase(): Promise<{ client: Client; drop: () => Promise<void> }> {
  const dbName = `ch_itest_m031_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
  const maintenanceUrl = new URL(pgFresh as string);
  maintenanceUrl.pathname = '/postgres';
  const maintenance = await openRawClient(maintenanceUrl.toString());
  await maintenance.query(`CREATE DATABASE ${dbName}`);
  const url = new URL(pgFresh as string);
  url.pathname = `/${dbName}`;
  const client = await openRawClient(url.toString());
  // The `\gexec` lines are psql meta-commands (sibling databases), not SQL; see
  // scan-coverage-schema.itest.ts for why they are dropped here.
  const initSql = readFileSync(INIT_SQL_PATH, 'utf8')
    .split('\n')
    .filter((line) => !line.includes('\\gexec'))
    .join('\n');
  await client.query(initSql);
  return {
    client,
    drop: async () => {
      await client.end();
      await maintenance.query(`DROP DATABASE IF EXISTS ${dbName}`);
      await maintenance.end();
    },
  };
}

describe.skipIf(!pgFresh)(
  `project test-run settings (migration 031) against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let raw: Client;
    let projectId: string;

    beforeAll(async () => {
      raw = await openRawClient(pgFresh as string);
      projectId = await seedProject(raw);
    });

    afterAll(async () => {
      await raw?.end();
    });

    it.each(ACCEPTED_EXTRAS)('python_test_extras accepts %s', async (v) => {
      expect(await refusedBy(setExtras(raw, projectId, v))).toBe('');
    });

    it.each(REFUSED_EXTRAS)('python_test_extras refuses %s', async (v) => {
      expect(await refusedBy(setExtras(raw, projectId, v))).toBe('chk_projects_python_test_extras');
    });

    it.each(ACCEPTED_SECONDS)('pytest_timeout_seconds accepts %s', async (v) => {
      expect(await refusedBy(setSeconds(raw, projectId, v))).toBe('');
    });

    it.each(REFUSED_SECONDS)('pytest_timeout_seconds refuses %s', async (v) => {
      expect(await refusedBy(setSeconds(raw, projectId, v))).toBe('chk_projects_pytest_timeout_seconds');
    });

    it('init.sql ALONE declares both columns and both constraints', async () => {
      const db = await initOnlyDatabase();
      try {
        const pid = await seedProject(db.client);
        expect(await refusedBy(setExtras(db.client, pid, 'server'))).toBe('');
        expect(await refusedBy(setSeconds(db.client, pid, 900))).toBe('');
        expect(await refusedBy(setExtras(db.client, pid, 'server];rm'))).toBe('chk_projects_python_test_extras');
        expect(await refusedBy(setSeconds(db.client, pid, 1801))).toBe('chk_projects_pytest_timeout_seconds');
      } finally {
        await db.drop();
      }
    });

    it('UPGRADE: a schema from before 031 takes it (twice) and keeps its project', async () => {
      const db = await initOnlyDatabase();
      try {
        await db.client.query(BEFORE_031);
        const pid = await seedProject(db.client);
        // The column is not there before 031: the setting cannot be stored.
        expect(await refusedBy(setExtras(db.client, pid, 'server'))).toMatch(/python_test_extras/);

        const migration = readFileSync(MIGRATION_031_PATH, 'utf8');
        await db.client.query(migration);
        await db.client.query(migration); // every restart replays it

        const kept = await db.client.query(`SELECT name, python_test_extras, pytest_timeout_seconds FROM projects WHERE id = $1`, [pid]);
        expect(kept.rows[0]).toEqual({ name: 'm031', python_test_extras: null, pytest_timeout_seconds: null });
        const n = await db.client.query(`SELECT count(*)::int AS n FROM pg_constraint WHERE conname IN ('chk_projects_python_test_extras', 'chk_projects_pytest_timeout_seconds')`);
        expect(n.rows[0].n).toBe(2);
        expect(await refusedBy(setExtras(db.client, pid, 'server,mcp'))).toBe('');
        expect(await refusedBy(setExtras(db.client, pid, 'a,b,c,d,e,f,g,h,i'))).toBe('chk_projects_python_test_extras');
        expect(await refusedBy(setSeconds(db.client, pid, 59))).toBe('chk_projects_pytest_timeout_seconds');
      } finally {
        await db.drop();
      }
    });
  },
);
