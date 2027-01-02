/**
 * A dismissal counts for the branch it was made on.
 *
 * Here and not in the unit suite because the unit suite mocks `db/client.js`: which
 * scans share a branch is decided by PostgreSQL.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

describe.skipIf(!pgFresh)(
  `dismissals per branch against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: typeof import('../../src/services/queue/scan.queue.js');
    let userId: string;

    const SCANNER = 'semgrep';
    const RULE = 'sql-injection';
    const FILE = 'app/db.py';

    const newProject = async (defaultBranch: string): Promise<string> => {
      const r = await db.execute(sql`
        INSERT INTO projects (user_id, name, default_branch) VALUES (${userId}, ${`branch-${randomUUID()}`}, ${defaultBranch})
        RETURNING id
      `);
      return (r.rows[0] as { id: string }).id;
    };
    let minute = 0;
    const newScan = async (projectId: string, branch: string | null): Promise<string> => {
      const r = await db.execute(sql`
        INSERT INTO scans (project_id, profile, status, branch, created_at)
        VALUES (${projectId}, 'quick', 'completed', ${branch}, NOW() + (${++minute} || ' minutes')::interval)
        RETURNING id
      `);
      return (r.rows[0] as { id: string }).id;
    };
    const insertRow = (projectId: string, scanId: string, status: string, metadata: Record<string, unknown> = {}) =>
      db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number,
          dismissed_reason, dismissed_at, dismissed_by, metadata)
        VALUES (${scanId}, ${projectId}, ${SCANNER}, ${RULE}, 'high', ${status}, 'sql', ${FILE}, 10,
          ${status === 'open' ? null : 'reviewed'}, ${status === 'open' ? null : sql`NOW()`}, ${status === 'open' ? null : userId},
          ${JSON.stringify(metadata)}::jsonb)
      `);
    /** The status the queue would store the same finding with in `scanId`. */
    const statusIn = async (projectId: string, scanId: string): Promise<string> => {
      const finding = {
        ruleId: RULE, title: 'sql', description: 'd', severity: 'high' as const, filePath: FILE, lineNumber: 10,
        columnNumber: null, codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: false,
        fixDescription: null, metadata: {},
      };
      const prior = await queue.batchGetPriorDismissedStatuses(projectId, scanId);
      const matches = queue.matchPriorDismissals(prior, [{ scanner: SCANNER, findings: [finding] }]);
      return queue.dispositionAtInsert(finding, matches.get(queue.inScanDedupKey(SCANNER, finding)) ?? null).status;
    };

    beforeAll(async () => {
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
        VALUES (${`branch-${randomUUID()}@example.test`}, 'x', 'Branch Fixture') RETURNING id
      `);
      userId = (user.rows[0] as { id: string }).id;
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    it('is carried to the next scan of the same branch and to no other', async () => {
      const project = await newProject('main');
      await insertRow(project, await newScan(project, 'feature/x'), 'ignored');
      expect(await statusIn(project, await newScan(project, 'feature/x'))).toBe('ignored');
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
      expect(await statusIn(project, await newScan(project, 'feature/y'))).toBe('open');
    });

    it('a pushed ref is the branch it names, and a tag of that name is not', async () => {
      const project = await newProject('main');
      await insertRow(project, await newScan(project, 'release'), 'ignored');
      expect(await statusIn(project, await newScan(project, 'refs/heads/release'))).toBe('ignored');
      expect(await statusIn(project, await newScan(project, 'refs/tags/release'))).toBe('open');
    });

    it('a scan without a branch is a scan of the default branch', async () => {
      const project = await newProject('develop');
      await insertRow(project, await newScan(project, null), 'ignored');
      expect(await statusIn(project, await newScan(project, 'develop'))).toBe('ignored');
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
    });

    it('a finding reopened on one branch does not reopen it on another', async () => {
      const project = await newProject('main');
      const first = await newScan(project, 'main');
      await insertRow(project, first, 'ignored');
      // Before dismissals were per branch, main's was carried to feature/x; there it was reopened.
      await insertRow(project, await newScan(project, 'feature/x'), 'open', {
        carriedForward: { fromScanId: first, viaScanId: first, status: 'ignored', fromLine: 10, toLine: 10, matchedBy: 'same_line' },
      });
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('ignored');
      expect(await statusIn(project, await newScan(project, 'feature/x'))).toBe('open');
    });
  },
);
