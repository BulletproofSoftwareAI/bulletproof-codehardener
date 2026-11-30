/**
 * The signed `leftOut.dismissedByDefaultRule` (v3 predicate) counts every
 * default-exclusion finding the scan stored dismissed, against real PostgreSQL.
 *
 * ── The defect this file reproduces (review claim a, 2026-11-15) ────────────
 * `readDefaultExclusionDismissals` matched `dismissed_reason LIKE '[Auto]
 * Default exclusion %'`. A default-exclusion finding that matches an earlier
 * scan's dismissal is stored by `dispositionAtInsert` (scan.queue.ts) with the
 * earlier status and a reason starting `[Auto] Carried forward from scan ...`;
 * its `metadata.defaultExclusion` mark is kept. The reason match missed it, so
 * the signed count was short by every carried row. On 3f07a4b the first test
 * below read 1 for `gosec.nosec` instead of 2.
 *
 * ── Why here and not in the unit suite ──────────────────────────────────────
 * The unit suite mocks `db/client.js`: the JSONB `?` operator and the reason
 * match have to be evaluated by the real planner on the real schema.
 *
 * The rows are made the way the queue makes them: `dispositionAtInsert` gives
 * the status, the reason and the metadata it adds, merged over the finding's
 * own metadata as `scan.queue.ts` does at insert.
 */
import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

type QueueModule = typeof import('../../src/services/queue/scan.queue.js');
type LeftOutModule = typeof import('../../src/services/assurance/attested-left-out.js');

describe.skipIf(!pgFresh)(
  `signed default-exclusion dismissals against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: QueueModule;
    let leftOut: LeftOutModule;
    let projectId: string;
    let earlierScan: string;
    let scanId: string;

    const NOSEC = { rule: 'gosec.nosec', why: 'a `#nosec` comment in the source suppresses this issue', source: 'gosec\'s own default' };

    beforeAll(async () => {
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env.LOG_LEVEL = 'fatal';

      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');
      leftOut = await import('../../src/services/assurance/attested-left-out.js');

      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name)
        VALUES (${`leftout-${randomUUID()}@example.test`}, 'x', 'Left-out Fixture') RETURNING id
      `);
      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name) VALUES (${(user.rows[0] as { id: string }).id}, ${`leftout-${randomUUID()}`}) RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;
      const mkScan = async () => (await db.execute(sql`
        INSERT INTO scans (project_id, profile, status, branch) VALUES (${projectId}, 'standard', 'completed', 'main') RETURNING id
      `)).rows[0] as { id: string };
      earlierScan = (await mkScan()).id;
      scanId = (await mkScan()).id;
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    /** Insert one finding of `scanId` as the queue would, from its metadata and the carry-forward match. */
    async function insertAsQueue(line: number, metadata: Record<string, unknown>, match: Parameters<QueueModule['dispositionAtInsert']>[1]) {
      const d = queue.dispositionAtInsert({ metadata }, match);
      await db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
                              fix_available, dismissed_reason, dismissed_at, metadata)
        VALUES (${scanId}, ${projectId}, 'gosec', 'G302', 'medium', ${d.status}, ${`G302 at ${line}`}, 'x.go', ${line},
                false, ${d.dismissedReason}, ${d.dismissedReason ? new Date().toISOString() : null},
                ${JSON.stringify({ ...metadata, ...d.metadata })}::jsonb)
      `);
      return d;
    }

    const prior = (status: 'ignored' | 'fixed' | 'deferred' | 'false_positive') => ({
      status, reason: 'reviewed by the team', scanId: earlierScan, scanDate: '2026-11-01T00:00:00Z', rowScanId: earlierScan,
      lineNumber: 3, codeSnippet: null,
    });

    it('counts a carried-forward default-exclusion finding by its mark, not only by its reason', async () => {
      const marked = { defaultExclusion: NOSEC };
      // Not carried: stored `ignored` with the default-exclusion reason.
      const plain = await insertAsQueue(10, marked, null);
      expect(plain.dismissedReason?.startsWith('[Auto] Default exclusion ')).toBe(true);
      // Carried from an earlier `ignored`: the carried-forward reason, the mark kept.
      const carried = await insertAsQueue(3, marked, { prior: prior('ignored'), matchedBy: 'same_line', toLine: 3 });
      expect(carried.status).toBe('ignored');
      expect(carried.dismissedReason?.startsWith('[Auto] Carried forward')).toBe(true);
      // Not counted: a finding a person re-opened (open), and a person's dismissal of an unmarked finding.
      await db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number, fix_available, metadata)
        VALUES (${scanId}, ${projectId}, 'gosec', 'G302', 'medium', 'open', 'reopened', 'x.go', 20, false, ${JSON.stringify(marked)}::jsonb)
      `);
      await insertAsQueue(30, {}, { prior: prior('false_positive'), matchedBy: 'same_line', toLine: 30 });

      expect(await leftOut.readDefaultExclusionDismissals(scanId)).toEqual([{ scanner: 'gosec', rule: 'gosec.nosec', findings: 2 }]);
    });

    it('still counts a row with the reason and no mark, under a rule id that says so', async () => {
      await db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
                              fix_available, dismissed_reason, metadata)
        VALUES (${scanId}, ${projectId}, 'trivy', 'T1', 'low', 'ignored', 'legacy', 'y.txt', 1, false,
                '[Auto] Default exclusion trivy.x: w (s)', '{}'::jsonb)
      `);
      expect(await leftOut.readDefaultExclusionDismissals(scanId)).toEqual(expect.arrayContaining([
        { scanner: 'gosec', rule: 'gosec.nosec', findings: 2 },
        { scanner: 'trivy', rule: '(rule not recorded)', findings: 1 },
      ]));
    });
  },
);
