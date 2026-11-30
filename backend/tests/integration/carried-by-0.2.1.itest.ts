/**
 * A dismissal that 0.2.1 copied to every line of a file is not a decision.
 *
 * 0.2.1 carried a dismissal by scanner, rule and file alone: at insert, every finding of the same
 * rule in the same file took the earlier status, on lines nobody had looked at, and the row got no
 * reason, no date, no person and no `metadata.carriedForward`. Every writer that records a decision
 * (the dismiss endpoints, suppression rules, triage, dedup, the 0.2.2 carry) sets `dismissed_at` or
 * `carriedForward`, so a dismissed row with none of them is such a copy.
 *
 * Owner's ruling, 2026-11-15, "Stop honouring them": the next scan does not look these rows up.
 * A finding only such a copy covered reopens; a line a person dismissed still carries.
 *
 * Here and not in the unit suite because the unit suite mocks `db/client.js`: the predicate has to be
 * evaluated by PostgreSQL against the real schema (`NULL` handling of `metadata->'carriedForward'`
 * included) to mean anything.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

type QueueModule = typeof import('../../src/services/queue/scan.queue.js');

describe.skipIf(!pgFresh)(
  `rows carried by 0.2.1 against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: QueueModule;
    let projectId: string;
    let scan1: string;
    let scan2: string;
    let scan3: string;

    const RULE = 'B608';
    const FILE = 'app/db.py';

    beforeAll(async () => {
      // A throwaway value for a throwaway database: the config refuses to load without one.
      const placeholder = `EXAMPLE-changeme-${randomUUID()}`;
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env['JWT_SECRET'] = placeholder;
      process.env.LOG_LEVEL = 'fatal';

      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');

      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name)
        VALUES (${`carried-${randomUUID()}@example.test`}, 'x', 'Carried Fixture')
        RETURNING id
      `);
      const userId = (user.rows[0] as { id: string }).id;
      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name) VALUES (${userId}, ${`carried-${randomUUID()}`})
        RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;

      const mkScan = async (minutesAgo: number) => {
        const r = await db.execute(sql`
          INSERT INTO scans (project_id, profile, status, branch, created_at)
          VALUES (${projectId}, 'standard', 'completed', 'main', NOW() - (${minutesAgo} || ' minutes')::interval)
          RETURNING id
        `);
        return (r.rows[0] as { id: string }).id;
      };
      scan1 = await mkScan(30);
      scan2 = await mkScan(20);
      scan3 = await mkScan(10);

      const row = (scanId: string, line: number, dated: boolean, metadata: Record<string, unknown> | null, reason: string | null = null) => db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
          dismissed_reason, dismissed_at, metadata)
        VALUES (${scanId}, ${projectId}, 'bandit', ${RULE}, 'medium', 'ignored', 'sql', ${FILE}, ${line},
          ${reason}, ${dated ? sql`NOW()` : null}, ${metadata === null ? null : JSON.stringify(metadata)}::jsonb)
      `);

      // Scan 1: a person dismissed line 10 without typing a reason (the endpoint dates it).
      await row(scan1, 10, true, {});
      // Scan 2, as 0.2.1 stored it: the same status on lines 10, 20 and 30, nothing recorded.
      await row(scan2, 10, false, {});
      await row(scan2, 20, false, {});
      await row(scan2, 30, false, null); // metadata NULL: the predicate must not turn NULL into "keep"
      // Scan 2, a row the 0.2.2 carry would write for a decision that had no reason: no date either,
      // but it says where it came from. It is a carried decision and stays one.
      await row(scan2, 40, false, { carriedForward: { fromScanId: scan1, viaScanId: scan1, fromLine: 40, match: 'same_line' } });
    });

    it('does not look up a dismissal an earlier version made by a framework rule or the dataflow tracer', async () => {
      // 0.2.1 dated these rows and gave them a reason, so the "copy" filter does not catch them. 0.2.2
      // makes neither kind of dismissal (both are notes on an open finding), so neither is carried.
      const reasons = await import('../../src/services/assurance/dismissal-reasons.js');
      const mk = async (line: number, reason: string) => db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
          dismissed_reason, dismissed_at, metadata)
        VALUES (${scan2}, ${projectId}, 'bandit', 'B610', 'medium', 'false_positive', 'sql', ${FILE}, ${line},
          ${reason}, NOW(), '{}'::jsonb)
      `);
      await mk(50, `${reasons.FRAMEWORK_REASON_PREFIX}django — Django ORM uses parameterized queries by default`);
      await mk(60, `${reasons.DATAFLOW_REASON_PREFIX}escape() between source and sink`);
      await mk(70, 'reviewed: the query is built from constants'); // a person's reason: still a decision

      const map = await queue.batchGetPriorDismissedStatuses(projectId, scan3);
      const list = map.get(queue.findingFingerprint('bandit', 'B610', FILE)!) ?? [];
      expect(list.map((d) => d.lineNumber).sort()).toEqual([70]);
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    it('looks up the dated decision and the 0.2.2-carried row, and none of the 0.2.1 copies', async () => {
      const map = await queue.batchGetPriorDismissedStatuses(projectId, scan3);
      const list = map.get(queue.findingFingerprint('bandit', RULE, FILE)!) ?? [];
      const seen = list.map((d) => `${d.lineNumber}@${d.rowScanId === scan1 ? 'scan1' : 'scan2'}`).sort();
      expect(seen).toEqual(['10@scan1', '40@scan2']);
    });

    it('the rows are still stored: nothing was deleted or rewritten', async () => {
      const r = await db.execute(sql`
        SELECT COUNT(*)::int AS n FROM findings
        WHERE project_id = ${projectId} AND status = 'ignored'
          AND dismissed_reason IS NULL AND dismissed_at IS NULL AND metadata->'carriedForward' IS NULL
      `);
      expect((r.rows[0] as { n: number }).n).toBe(3);
    });
  },
);
