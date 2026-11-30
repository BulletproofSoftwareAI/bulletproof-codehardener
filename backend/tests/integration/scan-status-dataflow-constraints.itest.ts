/**
 * Migration 030 — the CHECK constraints accept the values the code writes, against
 * a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * The unit suite mocks `db/client.js`, so `UPDATE scans SET status = 'queued'` and
 * an INSERT of `dataflow_match = 'confirmed'` both "succeed" against the mock. On
 * the shipped 0.2.0 schema the first was refused by `chk_scans_status` and the
 * second by `chk_findings_dataflow`, which failed every scan whose findings had
 * been enriched. Only a database that enforces the constraints can show either.
 *
 * FOUR CLAIMS:
 *   1. init.sql + every migration (`pgFresh`): every status the controller and the
 *      worker write, and every value finding-enrichment.ts writes, is accepted.
 *   2. The constraints still refuse a value nobody declared.
 *   3. init.sql ALONE declares the same two constraints (a fresh deployment does
 *      not depend on 030 having run).
 *   4. UPGRADE: a database carrying the 0.2.0 definitions, with a legacy
 *      `dataflow_match = 'direct'` row in it, takes 030, keeps the row, accepts
 *      the new values, and 030 applies a second time without error (init-all.sh
 *      replays every migration on every start).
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
const MIGRATION_030_PATH = path.join(REPO_ROOT, 'postgres', 'migrations', '030_scan_status_and_dataflow_values.sql');

/** What scans.controller.ts and scan.queue.ts write to `scans.status`. */
const SCAN_STATUSES = ['pending', 'queued', 'running', 'completed', 'failed', 'cancelled'];
/** `DataflowMatch` in finding-enrichment.ts. */
const DATAFLOW_VALUES = ['confirmed', 'sanitized', 'no_match'];

/** The two constraints exactly as 0.2.0 shipped them (init.sql and migration 018). */
const SHIPPED_0_2_0 = `
  ALTER TABLE findings DROP CONSTRAINT chk_findings_dataflow;
  ALTER TABLE findings ADD CONSTRAINT chk_findings_dataflow
      CHECK (dataflow_match IS NULL OR dataflow_match IN ('direct', 'indirect', 'sanitized', 'none'));
  ALTER TABLE scans DROP CONSTRAINT chk_scans_status;
  ALTER TABLE scans ADD CONSTRAINT chk_scans_status
      CHECK (status IN ('pending', 'running', 'completed', 'failed', 'cancelled'));
`;

async function seedProject(c: Client): Promise<string> {
  const user = await c.query(
    `INSERT INTO users (email) VALUES ($1) RETURNING id`,
    [`constraints-${randomUUID()}@example.test`],
  );
  const project = await c.query(
    `INSERT INTO projects (user_id, name) VALUES ($1, 'constraints') RETURNING id`,
    [user.rows[0].id],
  );
  return project.rows[0].id as string;
}

async function insertScan(c: Client, projectId: string, status: string): Promise<string> {
  const r = await c.query(
    `INSERT INTO scans (project_id, status, profile) VALUES ($1, $2, 'standard') RETURNING id`,
    [projectId, status],
  );
  return r.rows[0].id as string;
}

async function insertFinding(c: Client, projectId: string, scanId: string, dataflow: string | null): Promise<string> {
  const r = await c.query(
    `INSERT INTO findings (scan_id, project_id, severity, title, dataflow_match)
     VALUES ($1, $2, 'high', 'constraint probe', $3) RETURNING id`,
    [scanId, projectId, dataflow],
  );
  return r.rows[0].id as string;
}

/** The PostgreSQL error's constraint name, or '' when the statement was accepted. */
async function refusedBy(p: Promise<unknown>): Promise<string> {
  try { await p; return ''; } catch (e) { return (e as { constraint?: string }).constraint ?? String(e); }
}

/** A throwaway database on the suite's server, built from init.sql alone. */
async function initOnlyDatabase(): Promise<{ client: Client; drop: () => Promise<void> }> {
  const dbName = `ch_itest_chk_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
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
  `scan status and dataflow CHECK constraints (migration 030) against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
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

    it.each(SCAN_STATUSES)('scans.status accepts %s', async (status) => {
      const scanId = await insertScan(raw, projectId, 'pending');
      expect(await refusedBy(raw.query(`UPDATE scans SET status = $1 WHERE id = $2`, [status, scanId]))).toBe('');
    });

    it('the controller\'s update moves pending to queued, and leaves a running scan alone', async () => {
      const pending = await insertScan(raw, projectId, 'pending');
      const running = await insertScan(raw, projectId, 'running');
      const update = `UPDATE scans SET status = 'queued' WHERE id = $1 AND status = 'pending' RETURNING id`;
      expect((await raw.query(update, [pending])).rowCount).toBe(1);
      expect((await raw.query(update, [running])).rowCount).toBe(0);
      const r = await raw.query(`SELECT id, status FROM scans WHERE id = ANY($1)`, [[pending, running]]);
      const byId = Object.fromEntries(r.rows.map((row) => [row.id, row.status]));
      expect(byId[pending]).toBe('queued');
      expect(byId[running]).toBe('running');
    });

    it.each([...DATAFLOW_VALUES, null])('findings.dataflow_match accepts %s', async (value) => {
      const scanId = await insertScan(raw, projectId, 'running');
      expect(await refusedBy(insertFinding(raw, projectId, scanId, value))).toBe('');
    });

    it('both constraints still refuse an undeclared value', async () => {
      const scanId = await insertScan(raw, projectId, 'running');
      expect(await refusedBy(raw.query(`UPDATE scans SET status = 'paused' WHERE id = $1`, [scanId])))
        .toBe('chk_scans_status');
      expect(await refusedBy(insertFinding(raw, projectId, scanId, 'maybe'))).toBe('chk_findings_dataflow');
    });

    it('init.sql ALONE accepts queued, confirmed and no_match', async () => {
      const db = await initOnlyDatabase();
      try {
        const pid = await seedProject(db.client);
        const scanId = await insertScan(db.client, pid, 'queued');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'confirmed'))).toBe('');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'no_match'))).toBe('');
      } finally {
        await db.drop();
      }
    });

    it('UPGRADE: a 0.2.0 schema refuses the values, takes 030 (twice), keeps a legacy row', async () => {
      const db = await initOnlyDatabase();
      try {
        await db.client.query(SHIPPED_0_2_0);
        const pid = await seedProject(db.client);
        const scanId = await insertScan(db.client, pid, 'pending');

        // The defect, reproduced on the shipped definitions.
        expect(await refusedBy(db.client.query(`UPDATE scans SET status = 'queued' WHERE id = $1`, [scanId])))
          .toBe('chk_scans_status');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'confirmed'))).toBe('chk_findings_dataflow');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'no_match'))).toBe('chk_findings_dataflow');
        const legacy = await insertFinding(db.client, pid, scanId, 'direct');

        const migration = readFileSync(MIGRATION_030_PATH, 'utf8');
        await db.client.query(migration);
        await db.client.query(migration); // every restart replays it

        expect(await refusedBy(db.client.query(`UPDATE scans SET status = 'queued' WHERE id = $1`, [scanId]))).toBe('');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'confirmed'))).toBe('');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'no_match'))).toBe('');
        const kept = await db.client.query(`SELECT dataflow_match FROM findings WHERE id = $1`, [legacy]);
        expect(kept.rows[0].dataflow_match).toBe('direct');
        expect(await refusedBy(insertFinding(db.client, pid, scanId, 'maybe'))).toBe('chk_findings_dataflow');
      } finally {
        await db.drop();
      }
    });
  },
);
