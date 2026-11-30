/**
 * REQ-SB-063 / INT-002 — scan coverage persisted DURABLY and QUERYABLY, against
 * a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * The unit suite mocks `db/client.js`, so a `db.execute(sql\`UPDATE scans SET
 * coverage_gap_count = ...\`)` call "succeeds" against the mock whether or not
 * `scans.coverage_gap_count` exists as a real column. That is exactly the class
 * of defect this repository's `migrations.itest.ts` was written to catch for
 * SSO (`sso_sessions.updated_at` shipped missing under 641 green unit tests).
 * This file is the same gate for migration 026.
 *
 * THREE CLAIMS, EACH REQUIRING A REAL DATABASE:
 *
 *   1. The columns exist, with the types the write path in `scan.queue.ts`
 *      relies on, on a database built from `init.sql` + every migration
 *      (`pgFresh` — see `global-setup.ts`).
 *   2. They are QUERYABLE without JSON-parsing `scanners_executed` — proven by
 *      writing a realistic `CoverageAssessment` through the same column set the
 *      completion UPDATE uses, then reading it back with a plain `WHERE
 *      coverage_gap_count > 0` predicate (the query `idx_scans_coverage_gap`
 *      exists for) rather than a JSONB operator.
 *   3. `postgres/init.sql` (a FRESH deployment) and `postgres/migrations/026_scan_coverage.sql`
 *      (a MIGRATED deployment) converge on the same column set. `pgFresh` alone
 *      cannot distinguish "init.sql supplied these columns" from "026 supplied
 *      them" — migration 026 is `ADD COLUMN IF NOT EXISTS` and therefore a
 *      no-op on `pgFresh`, where init.sql already declares them. A THIRD,
 *      throwaway database is created on the same server and bootstrapped from
 *      `init.sql` ALONE (no migrations at all) to prove the fresh path carries
 *      the columns independently of 026 ever running.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Client } from 'pg';
import {
  connectAttestationSut,
  createProject,
  createScan,
  createUser,
  uniqueEmail,
  openRawClient,
  sql,
  type AttestationSut,
} from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// backend/tests/integration -> backend/tests -> backend -> repo root
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const MIGRATION_026_PATH = path.join(REPO_ROOT, 'postgres', 'migrations', '026_scan_coverage.sql');
const INIT_SQL_PATH = path.join(REPO_ROOT, 'postgres', 'init.sql');

/** A realistic CoverageAssessment, shaped like `quality-score.ts` produces. */
function coverageAssessment(overrides: Record<string, unknown> = {}) {
  return {
    evaluated: true,
    totalScanners: 2,
    executedCount: 1,
    notApplicableCount: 0,
    gapCount: 1,
    gaps: [{ scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' }],
    ceiling: 600,
    ceilingApplied: true,
    scoreBeforeCeiling: 1000,
    explanation: '1 coverage gap(s); worst is tier "deep" — opengrep (tool_not_installed). Score capped at 600.',
    ...overrides,
  };
}

interface ColumnInfo {
  data_type: string;
  is_nullable: 'YES' | 'NO';
}

async function coverageColumns(c: Client): Promise<Record<string, ColumnInfo>> {
  const r = await c.query(
    `SELECT column_name, data_type, is_nullable
       FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'scans'
        AND column_name LIKE 'coverage_%'`
  );
  const out: Record<string, ColumnInfo> = {};
  for (const row of r.rows as Array<{ column_name: string; data_type: string; is_nullable: 'YES' | 'NO' }>) {
    out[row.column_name] = { data_type: row.data_type, is_nullable: row.is_nullable };
  }
  return out;
}

const EXPECTED_COLUMNS: Record<string, string> = {
  coverage_assessment: 'jsonb',
  coverage_evaluated: 'boolean',
  coverage_gap_count: 'integer',
  coverage_executed_count: 'integer',
  coverage_total_scanners: 'integer',
};

describe.skipIf(!pgFresh)(
  `scan coverage schema (REQ-SB-063 / INT-002) against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let sut: AttestationSut;
    let raw: Client;
    let projectId: string;

    beforeAll(async () => {
      sut = await connectAttestationSut(pgFresh as string);
      raw = await openRawClient(pgFresh as string);
      const userId = await createUser(sut as never, uniqueEmail('coverage-schema'));
      projectId = await createProject(sut as never, userId, { name: 'coverage-schema' });
    });

    afterAll(async () => {
      await raw?.end();
      await sut?.close();
    });

    // ── 1. Columns exist with the right types ────────────────────────────

    it('scans carries all five REQ-SB-063 coverage columns, nullable, with the write path types', async () => {
      const cols = await coverageColumns(raw);
      for (const [name, expectedType] of Object.entries(EXPECTED_COLUMNS)) {
        expect(cols[name], `column ${name} is missing`).toBeDefined();
        expect(cols[name].data_type, `column ${name} has the wrong type`).toBe(expectedType);
        // NULL (never a default of false/0) is how a row with no recorded
        // coverage is told apart from one that was assessed and came back
        // clean — NFR-SB-C005.
        expect(cols[name].is_nullable, `column ${name} must stay nullable`).toBe('YES');
      }
    });

    it('has the partial index that makes the gap-count filter cheap', async () => {
      const r = await raw.query(
        `SELECT indexdef FROM pg_indexes WHERE tablename = 'scans' AND indexname = 'idx_scans_coverage_gap'`
      );
      expect(r.rowCount).toBe(1);
      expect(r.rows[0].indexdef as string).toMatch(/WHERE \(coverage_gap_count > 0\)/);
    });

    // ── 2. Queryable — populated by a scan, readable by a plain predicate ──

    it('round-trips a persisted CoverageAssessment through the plain columns, queryable without JSON parsing', async () => {
      const scanId = await createScan(sut as never, projectId, { status: 'completed' });
      const assessment = coverageAssessment();

      await sut.db.execute(sql`
        UPDATE scans
        SET coverage_assessment = ${JSON.stringify(assessment)}::jsonb,
            coverage_evaluated = ${assessment.evaluated},
            coverage_gap_count = ${assessment.gapCount},
            coverage_executed_count = ${assessment.executedCount},
            coverage_total_scanners = ${assessment.totalScanners}
        WHERE id = ${scanId}
      `);

      // Queryable: a plain SQL predicate on the scalar column, no `->>`, no
      // `jsonb_path_query` — this is exactly the gap REQ-SB-063 names.
      const r = await raw.query(
        `SELECT coverage_assessment, coverage_evaluated, coverage_gap_count,
                coverage_executed_count, coverage_total_scanners
           FROM scans
          WHERE id = $1 AND coverage_gap_count > 0`,
        [scanId]
      );
      expect(r.rowCount, 'row not found via a plain coverage_gap_count > 0 predicate').toBe(1);
      const row = r.rows[0];
      expect(row.coverage_assessment).toEqual(assessment);
      expect(row.coverage_evaluated).toBe(true);
      expect(row.coverage_gap_count).toBe(1);
      expect(row.coverage_executed_count).toBe(1);
      expect(row.coverage_total_scanners).toBe(2);
    });

    it('a clean (gap_count 0) scan does NOT match the gap-count filter', async () => {
      const scanId = await createScan(sut as never, projectId, { status: 'completed' });
      const clean = coverageAssessment({ gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false });

      await sut.db.execute(sql`
        UPDATE scans
        SET coverage_assessment = ${JSON.stringify(clean)}::jsonb,
            coverage_evaluated = ${clean.evaluated},
            coverage_gap_count = ${clean.gapCount},
            coverage_executed_count = ${clean.executedCount},
            coverage_total_scanners = ${clean.totalScanners}
        WHERE id = ${scanId}
      `);

      const r = await raw.query(
        `SELECT id FROM scans WHERE id = $1 AND coverage_gap_count > 0`,
        [scanId]
      );
      expect(r.rowCount).toBe(0);
    });

    it('NFR-SB-C005: a scan with no recorded coverage reads as NULL, never as a clean zero', async () => {
      const scanId = await createScan(sut as never, projectId, { status: 'completed' });
      const r = await raw.query(
        `SELECT coverage_assessment, coverage_evaluated, coverage_gap_count
           FROM scans WHERE id = $1`,
        [scanId]
      );
      expect(r.rows[0].coverage_assessment).toBeNull();
      expect(r.rows[0].coverage_evaluated).toBeNull();
      expect(r.rows[0].coverage_gap_count).toBeNull();
    });

    // ── 3. The migration is re-appliable and self-records its ledger row ───

    it('the ledger records 026 exactly once (NFR-SB-C004)', async () => {
      const r = await raw.query(`SELECT name FROM schema_migrations WHERE version = '026'`);
      expect(r.rowCount).toBe(1);
      expect(r.rows[0].name).toBe('scan_coverage');
    });

    it('migration 026 is idempotent — re-applying the file changes nothing and does not error', async () => {
      const migrationSql = readFileSync(MIGRATION_026_PATH, 'utf8');
      // The simple query protocol (a bare string, no parameters) executes every
      // statement in the file, dollar-quoting included, exactly as psql -f would.
      await expect(raw.query(migrationSql)).resolves.toBeDefined();

      const r = await raw.query(`SELECT COUNT(*)::int AS n FROM schema_migrations WHERE version = '026'`);
      expect(r.rows[0].n).toBe(1); // ON CONFLICT DO NOTHING held
    });

    // ── 4. Fresh (init.sql alone) and migrated (init.sql + 026) converge ───

    it('a database bootstrapped from init.sql ALONE already has the same coverage columns', async () => {
      const dbName = `ch_itest_cov_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
      const maintenanceUrl = new URL(pgFresh as string);
      maintenanceUrl.pathname = '/postgres';
      const maintenance = await openRawClient(maintenanceUrl.toString());
      let freshInitOnly: Client | undefined;
      try {
        await maintenance.query(`CREATE DATABASE ${dbName}`);

        const freshUrl = new URL(pgFresh as string);
        freshUrl.pathname = `/${dbName}`;
        freshInitOnly = await openRawClient(freshUrl.toString());

        // init.sql opens with two lines ending in the psql meta-command `\gexec`
        // (conditionally creating the sibling `defectdojo`/`n8n` databases) that
        // node-postgres's simple query protocol cannot parse — psql-only syntax,
        // not SQL. They are irrelevant to the `scans` schema this test checks, so
        // the lines are dropped rather than replayed; `scripts/init-all.sh` runs
        // the real file through psql, where `\gexec` works as intended.
        const initSql = readFileSync(INIT_SQL_PATH, 'utf8')
          .split('\n')
          .filter((line) => !line.includes('\\gexec'))
          .join('\n');
        await freshInitOnly.query(initSql); // init.sql only — migration 026 never runs here

        const cols = await coverageColumns(freshInitOnly);
        for (const [name, expectedType] of Object.entries(EXPECTED_COLUMNS)) {
          expect(cols[name], `init.sql-only db is missing ${name}`).toBeDefined();
          expect(cols[name].data_type).toBe(expectedType);
        }

        // Same partial index too — not just the columns.
        const idx = await freshInitOnly.query(
          `SELECT 1 FROM pg_indexes WHERE tablename = 'scans' AND indexname = 'idx_scans_coverage_gap'`
        );
        expect(idx.rowCount).toBe(1);
      } finally {
        await freshInitOnly?.end();
        await maintenance.query(`DROP DATABASE IF EXISTS ${dbName}`);
        await maintenance.end();
      }
    });
  }
);
