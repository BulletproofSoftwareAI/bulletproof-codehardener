/**
 * POST /internal/findings/import against a real PostgreSQL (0.2.2 review, defect 3).
 *
 * The unit suite stubs the database, so the stub decides what a duplicate does. Here
 * the real unique index `idx_findings_unique_per_scan` (scan, scanner, rule or '',
 * title, file or '', line or 0) refuses the copy, through the real `pg` driver and
 * drizzle, and the handler must count it and finish the import.
 *
 * Measured on the baseline route (3f07a4b, 2026-11-15) with this file: the import
 * answered 500 ('Import failed'). By reading that route: the inserts run one by one with
 * no transaction, so the findings before the copy stay stored, and the UPDATE that
 * completes the scan is never reached. With the in-memory dedup added and the old
 * `code === '23505'` check, the null-line / line-0 pair still answered 500: drizzle puts
 * the code on the error's `cause` (first test below).
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { randomUUID } from 'node:crypto';
import { sql } from 'drizzle-orm';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

describe.skipIf(!pgFresh)(
  `n8n findings import against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let db: typeof import('../../src/db/client.js')['db'];
    let closeDb: () => Promise<void>;
    let queue: typeof import('../../src/services/queue/scan.queue.js');
    let handler: (req: unknown, res: unknown) => Promise<void>;
    let projectId: string;

    beforeAll(async () => {
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env.LOG_LEVEL = 'fatal';

      const client = await import('../../src/db/client.js');
      db = client.db;
      closeDb = client.closeDbConnection;
      queue = await import('../../src/services/queue/scan.queue.js');
      const { n8nHooksRoutes } = await import('../../src/routes/n8n-hooks.routes.js');
      const layer = (n8nHooksRoutes as any).stack.find((l: any) => l.route?.path === '/findings/import' && l.route.methods.post);
      handler = layer.route.stack[layer.route.stack.length - 1].handle;

      const user = await db.execute(sql`
        INSERT INTO users (email, password_hash, name) VALUES (${`n8n-${randomUUID()}@example.test`}, 'x', 'n8n Fixture') RETURNING id
      `);
      const project = await db.execute(sql`
        INSERT INTO projects (user_id, name) VALUES (${(user.rows[0] as { id: string }).id}, ${`n8n-${randomUUID()}`}) RETURNING id
      `);
      projectId = (project.rows[0] as { id: string }).id;
    });

    afterAll(async () => {
      await queue?.scanQueue?.close().catch(() => undefined);
      await closeDb?.();
    });

    const newScan = async () => {
      const r = await db.execute(sql`
        INSERT INTO scans (project_id, profile, status, branch) VALUES (${projectId}, 'standard', 'running', 'main') RETURNING id
      `);
      return (r.rows[0] as { id: string }).id;
    };
    const finding = (over: Record<string, unknown> = {}) => ({
      ruleId: 'aws-access-key-id', title: 'Secret Detected: AWS', description: 'd', severity: 'high', filePath: 'settings.py',
      lineNumber: 3, columnNumber: 1, codeSnippet: 'Line 3: ****', cweId: 'CWE-798', owaspCategory: null,
      fixAvailable: true, fixDescription: null, metadata: {}, ...over,
    });
    async function post(scanId: string, results: unknown[]) {
      const res: any = {};
      res.status = (s: number) => { res.code = s; return res; };
      res.json = (b: unknown) => { res.body = b; return res; };
      await handler({ body: { scanId, projectId, results } }, res);
      return { status: res.code ?? 200, body: res.body };
    }

    it('a unique violation through drizzle is recognised (drizzle puts the driver\'s code on the cause)', async () => {
      const scanId = await newScan();
      const insert = () => db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, file_path, line_number)
        VALUES (${scanId}, ${projectId}, 'gitleaks', NULL, 'high', 'open', 't', 'a.py', NULL)
      `);
      await insert();
      const err = await insert().then(() => null, (e: unknown) => e as { code?: string; cause?: { code?: string } });
      expect(err).not.toBeNull();
      expect({ code: err!.code, causeCode: err!.cause?.code }).toEqual({ code: undefined, causeCode: '23505' });
      expect(queue.isUniqueViolation(err)).toBe(true);
      expect(queue.isUniqueViolation(new Error('other'))).toBe(false);
    });

    it('copies are stored once, counted in _finding_intake, and the scan completes', async () => {
      const scanId = await newScan();
      const { status } = await post(scanId, [
        { scanner: 'gitleaks', success: true, duration: 2, rawOutput: '[{}]', findings: [
          finding(),
          finding(), // an exact copy: dropped before the insert
          finding({ lineNumber: null, title: 'no line' }),
          finding({ lineNumber: 0, title: 'no line' }), // the index reads a null line as 0: refused by it
        ] },
        { scanner: 'checkov', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: 1,
          rawOutput: 'checkov NOT RUN: checkov not installed' },
      ]);
      expect(status).toBe(200);

      const rows = await db.execute(sql`SELECT line_number FROM findings WHERE scan_id = ${scanId} ORDER BY line_number NULLS FIRST`);
      expect(rows.rows.map((r) => (r as { line_number: number | null }).line_number)).toEqual([null, 3]);

      const scan = (await db.execute(sql`SELECT status, scanners_executed, findings_count FROM scans WHERE id = ${scanId}`)).rows[0] as {
        status: string; scanners_executed: Array<Record<string, any>> | null; findings_count: Record<string, any>;
      };
      expect(scan.status).toBe('completed');
      const by = Object.fromEntries((scan.scanners_executed ?? []).map((r) => [r.scanner, r]));
      expect(by.checkov).toMatchObject({ success: true, skipped: true, skipReason: 'tool_not_installed' });
      expect(by._finding_intake.evidence.leftOut[0]).toMatchObject({
        rule: 'finding-intake.in-scan-duplicate', count: 2,
        // leftOut lists its examples sorted.
        examples: ['gitleaks aws-access-key-id settings.py:0', 'gitleaks aws-access-key-id settings.py:3'],
      });
      expect(scan.findings_count).toMatchObject({ total: 2, raw: { total: 2 } });
    });
  },
);
