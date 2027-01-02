/**
 * An MCP scan stores the branch it clones, because a dismissal counts per branch.
 *
 * The tools run against a real PostgreSQL. Only the queue is replaced: it keeps the
 * job and marks the scan completed, which is what the tools wait for.
 */

import { describe, it, expect, beforeAll, afterAll, inject, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const jobs = vi.hoisted(() => [] as Array<{ scanId: string; branch?: string }>);
vi.mock('../../src/services/queue/scan.queue.js', async (original) => ({
  ...(await original<typeof import('../../src/services/queue/scan.queue.js')>()),
  addScanJob: async (job: { scanId: string; branch?: string }) => {
    jobs.push(job);
    const { db } = await import('../../src/db/client.js');
    await db.execute(sql`UPDATE scans SET status = 'completed' WHERE id = ${job.scanId}`);
  },
}));

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

describe.skipIf(!pgFresh)(
  `branch of MCP scans against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: typeof import('../../src/services/queue/scan.queue.js');
    let userId: string;
    let projectId: string;
    const repo = `https://git.example.test/${randomUUID()}.git`;

    beforeAll(async () => {
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env['JWT_SECRET'] = `EXAMPLE-changeme-${randomUUID()}`;
      process.env.LOG_LEVEL = 'fatal';
      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');
      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name)
        VALUES (${`mcp-${randomUUID()}@example.test`}, 'x', 'MCP Fixture') RETURNING id
      `);
      userId = (user.rows[0] as { id: string }).id;
      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name, repo_url, default_branch) VALUES (${userId}, 'mcp', ${repo}, 'develop') RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    const TOOLS: Array<[string, string, () => Promise<unknown>]> = [
      ['codehardener_scan', 'main', async () =>
        (await import('../../src/services/mcp/server.js')).handleMcpTool('codehardener_scan', { path: repo }, userId)],
      ['codehardener_scan_project', 'main', async () =>
        (await import('../../src/services/mcp/tools/scan-project.js')).handleScanProject({ path: repo, waitForResults: false }, userId)],
      ['codehardener_scan_file', 'main', async () =>
        (await import('../../src/services/mcp/tools/scan-targeted.js')).handleScanFile({ projectId, filePath: 'app/db.py' }, userId)],
      ['codehardener_scan_diff', 'release', async () =>
        (await import('../../src/services/mcp/tools/scan-targeted.js')).handleScanDiff({ projectId, baseBranch: 'release' }, userId)],
    ];

    it.each(TOOLS)('%s clones %s and stores it', async (_tool, branch, start) => {
      jobs.length = 0;
      await start();
      expect(jobs.map((j) => j.branch)).toEqual([branch]);
      const row = await db.execute(sql`SELECT branch FROM scans WHERE id = ${jobs[0].scanId}`);
      expect(row.rows).toEqual([{ branch }]);
    });

    it('a base branch longer than the column is stored shortened and cloned whole', async () => {
      const baseBranch = `feature/${'x'.repeat(150)}`;
      const { handleScanDiff } = await import('../../src/services/mcp/tools/scan-targeted.js');
      const { storedBranchName } = await import('../../src/services/scanners/scan-target.js');
      jobs.length = 0;
      await handleScanDiff({ projectId, baseBranch }, userId);
      expect(jobs[0].branch).toBe(baseBranch);
      const row = await db.execute(sql`SELECT branch FROM scans WHERE id = ${jobs[0].scanId}`);
      expect(row.rows).toEqual([{ branch: storedBranchName(baseBranch) }]);
    });

    it('a dismissal on the default branch does not reach an MCP scan of main, one on main does', async () => {
      const dismissedOn = async (branch: string, line: number) => {
        const scan = await db.execute(sql`
          INSERT INTO scans (project_id, profile, status, branch) VALUES (${projectId}, 'quick', 'completed', ${branch}) RETURNING id
        `);
        await db.execute(sql`
          INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number, dismissed_at, dismissed_by)
          VALUES (${(scan.rows[0] as { id: string }).id}, ${projectId}, 'semgrep', 'r', 'high', 'ignored', 't', 'app/db.py', ${line}, NOW(), ${userId})
        `);
      };
      await dismissedOn('develop', 10);
      await dismissedOn('main', 20);
      jobs.length = 0;
      await TOOLS[1][2]();
      const prior = await queue.batchGetPriorDismissedStatuses(projectId, jobs[0].scanId);
      expect([...prior.values()].flat().map((p) => p.lineNumber)).toEqual([20]);
    });
  },
);
