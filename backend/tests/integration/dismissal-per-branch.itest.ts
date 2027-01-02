/**
 * A dismissal counts for the branch it was made on.
 *
 * Here and not in the unit suite because the unit suite mocks `db/client.js`: which
 * scans share a branch is decided by PostgreSQL.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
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

    it('a scan that did not store its branch counts for none, not for the default branch', async () => {
      const project = await newProject('develop');
      await insertRow(project, await newScan(project, null), 'ignored');
      expect(await statusIn(project, await newScan(project, 'develop'))).toBe('open');
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
      await insertRow(project, await newScan(project, 'develop'), 'ignored');
      expect(await statusIn(project, await newScan(project, null))).toBe('open');
    });

    /** A row as the carry writes it: its reason, the scan of the decision, and nobody in dismissed_by. */
    const insertCopy = async (projectId: string, scanId: string, fromScanId: string, by: string | null = null, viaScanId = fromScanId) => {
      await insertRow(projectId, scanId, 'ignored', {
        carriedForward: { fromScanId, viaScanId, status: 'ignored', reason: 'reviewed', fromLine: 10, toLine: 10, matchedBy: 'same_line' },
      });
      await db.execute(sql`
        UPDATE findings SET dismissed_by = ${by}, dismissed_reason = ${`[Auto] Carried forward from scan ${fromScanId}`} WHERE scan_id = ${scanId}
      `);
    };

    it('UPGRADE: a copy an older release made from another branch is not carried on', async () => {
      const project = await newProject('main');
      const feature = await newScan(project, 'feature/x');
      await insertRow(project, feature, 'ignored');
      await insertCopy(project, await newScan(project, 'main'), feature);
      // A copy of the copy names the same first scan.
      await insertCopy(project, await newScan(project, 'main'), feature);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
      expect(await statusIn(project, await newScan(project, 'feature/x'))).toBe('ignored');
    });

    it.each(['gone', 'without a branch'])('UPGRADE: a copy whose first scan is %s is not carried on', async (first) => {
      const project = await newProject('main');
      const from = first === 'gone' ? randomUUID() : await newScan(project, null);
      await insertCopy(project, await newScan(project, 'main'), from);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
    });

    /** Dismissed on main, copied to feature/x, reopened by a person on main, copied back to main from feature/x. */
    const copiedBack = async () => {
      const project = await newProject('main');
      const first = await newScan(project, 'main');
      await insertRow(project, first, 'ignored');
      const feature = await newScan(project, 'feature/x');
      await insertCopy(project, feature, first);
      await db.execute(sql`
        UPDATE findings SET status = 'open', dismissed_by = NULL, dismissed_reason = NULL, dismissed_at = NULL WHERE scan_id = ${first}
      `);
      const back = await newScan(project, 'main');
      await insertCopy(project, back, first, null, feature);
      return { project, first, feature, back };
    };

    it('UPGRADE: a copy that came back through another branch does not hide a finding reopened here', async () => {
      const { project, first, back } = await copiedBack();
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
      // The older release went on: this copy names two scans of main, the copy it was made from does not.
      const again = await newScan(project, 'main');
      await insertCopy(project, again, first, null, back);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
      // Also when a person has reopened the copy in between.
      await db.execute(sql`UPDATE findings SET status = 'open', dismissed_reason = NULL WHERE scan_id = ${back}`);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('open');
    });

    it('a copy that came back through another branch and was dismissed again here is carried on', async () => {
      const { project, first, back } = await copiedBack();
      await db.execute(sql`UPDATE findings SET dismissed_by = ${userId} WHERE scan_id = ${back}`);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('ignored');
      await insertCopy(project, await newScan(project, 'main'), first, null, back);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('ignored');
    });

    it('a copy of a decision on the same branch is carried on', async () => {
      const project = await newProject('main');
      const first = await newScan(project, 'main');
      await insertRow(project, first, 'ignored');
      await insertCopy(project, await newScan(project, 'refs/heads/main'), first);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('ignored');
    });

    it('a copy from another branch that a person dismissed again here is carried on, also two scans later', async () => {
      const project = await newProject('main');
      const feature = await newScan(project, 'feature/x');
      await insertRow(project, feature, 'ignored');
      const confirmed = await newScan(project, 'main');
      await insertCopy(project, confirmed, feature, userId);
      const next = await newScan(project, 'main');
      const [prior] = [...(await queue.batchGetPriorDismissedStatuses(project, next)).values()].flat();
      expect(prior).toMatchObject({ status: 'ignored', reason: 'reviewed', scanId: confirmed });
      await insertCopy(project, next, prior.scanId);
      expect(await statusIn(project, await newScan(project, 'main'))).toBe('ignored');
    });

    it('the query in docs/ADMIN-GUIDE.md lists the dismissals that are not carried, and only those', async () => {
      const guide = readFileSync(new URL('../../../docs/ADMIN-GUIDE.md', import.meta.url), 'utf8');
      const query = /```sql\n(-- Dismissals that are not carried[\s\S]*?);\n```/.exec(guide)?.[1];
      expect(query).toBeDefined();
      const project = await newProject('main');
      const [main, feature, old] = [await newScan(project, 'main'), await newScan(project, 'feature/x'), await newScan(project, null)];
      for (const scan of [main, feature, old]) await insertRow(project, scan, 'ignored');
      const copies = [await newScan(project, 'main'), await newScan(project, 'main'), await newScan(project, 'main')];
      await insertCopy(project, copies[0], main);
      await insertCopy(project, copies[1], feature);
      await insertCopy(project, copies[2], old);
      const chain = await copiedBack();
      const again = await newScan(chain.project, 'main');
      await insertCopy(chain.project, again, chain.first, null, chain.back);
      const all = (await db.execute(sql.raw(query as string))).rows as Array<Record<string, unknown>>;
      const ours = new Set([main, feature, old, ...copies, chain.first, chain.feature, chain.back, again]);
      expect(all.filter((r) => ours.has(r.scan as string)).map((r) => [r.scan, r.decided_on, r.copied_from]).sort()).toEqual(
        [
          [old, 'unknown', null], [copies[1], 'feature/x', 'feature/x'], [copies[2], 'unknown', 'unknown'],
          [chain.feature, 'main', 'main'], [chain.back, 'main', 'feature/x'], [again, 'main', 'main'],
        ].sort(),
      );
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
