/**
 * Handlers that failed with HTTP 500 on a fresh install, run against a REAL
 * PostgreSQL built from postgres/init.sql + every migration.
 *
 * The unit suite mocks `db/client.js`, so SQL naming a column that does not
 * exist still passes there. Each case below did exactly that until this release:
 *
 *   - api_keys.updated_at did not exist (init.sql had created_at only), so
 *     GET /api-keys/:id, PATCH /api-keys/:id and POST /api-keys/:id/regenerate
 *     all threw. Fixed by migration 028 (+ init.sql).
 *   - registry_credentials.name was NOT NULL with no default and the API supplies
 *     no name, so creating a registry credential threw. Fixed by migration 029.
 *   - queueWebhookRetry selected webhook_deliveries.event_type; the column is
 *     `event`.
 *   - generateComplianceReport selected attestations.signed_at; there is no such
 *     column (created_at is when the attestation row is written).
 *
 * Only bullmq (no Redis here) and the logger are replaced. Everything on the data
 * path is real: pg, drizzle, the schema, argon2.
 */
import { describe, it, expect, beforeAll, afterAll, inject, vi } from 'vitest';
import { randomBytes } from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { sql } from 'drizzle-orm';
import { uniqueEmail } from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

const queued: Array<{ name: string; data: Record<string, unknown> }> = [];
vi.mock('bullmq', () => ({
  Queue: class {
    async add(name: string, data: Record<string, unknown>) { queued.push({ name, data }); return { id: `job-${queued.length}` }; }
    on() { return this; }
    async close() {}
  },
  Worker: class { on() { return this; } async close() {} },
  Job: class {},
}));
vi.mock('../../src/utils/logger.js', () => ({
  createLogger: () => ({ debug() {}, info() {}, warn() {}, error() {}, fatal() {}, trace() {} }),
  logger: { debug() {}, info() {}, warn() {}, error() {}, fatal() {}, trace() {} },
}));

interface Captured { status: number | null; body: any }
function mockRes(): { res: Response; out: Captured } {
  const out: Captured = { status: null, body: null };
  const res = {
    status(code: number) { out.status = code; return res; },
    json(b: unknown) { out.body = b; return res; },
    send(b: unknown) { out.body = b; return res; },
    end() { return res; },
  } as unknown as Response;
  return { res, out };
}

describe.skipIf(!pgFresh)(
  `fresh-install CRUD against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let mods: {
      db: typeof import('../../src/db/client.js')['db'];
      close: () => Promise<void>;
      keys: typeof import('../../src/controllers/api-keys.controller.js');
      auth: typeof import('../../src/middleware/auth.js');
      registry: typeof import('../../src/controllers/registry-credentials.controller.js');
      webhookQueue: typeof import('../../src/services/queue/webhook.queue.js');
      compliance: typeof import('../../src/services/reports/compliance-generator.js');
    };
    let user: { id: string; email: string };

    beforeAll(async () => {
      process.env.NODE_ENV = 'test';
      process.env.DATABASE_URL = pgFresh as string;
      process.env.JWT_SECRET = 'changeme-integration-test-only';
      process.env.LOG_LEVEL = 'fatal';
      // A throwaway key generated for this run only.
      process.env.CREDENTIAL_ENCRYPTION_KEY = randomBytes(32).toString('hex');
      const [client, keys, auth, registry, webhookQueue, compliance] = await Promise.all([
        import('../../src/db/client.js'),
        import('../../src/controllers/api-keys.controller.js'),
        import('../../src/middleware/auth.js'),
        import('../../src/controllers/registry-credentials.controller.js'),
        import('../../src/services/queue/webhook.queue.js'),
        import('../../src/services/reports/compliance-generator.js'),
      ]);
      mods = { db: client.db, close: () => client.closeDbConnection(), keys, auth, registry, webhookQueue, compliance };
      const email = uniqueEmail('apikeys');
      const r = await mods.db.execute(sql`INSERT INTO users (email, name, email_verified) VALUES (${email}, 'K', true) RETURNING id`);
      user = { id: (r.rows[0] as { id: string }).id, email };
    });

    afterAll(async () => {
      await mods?.close();
    });

    const asUser = (extra: Record<string, unknown>) =>
      ({ user: { id: user.id, email: user.email, name: 'K', createdAt: new Date() }, params: {}, body: {}, query: {}, ...extra }) as unknown as Request;

    async function present(key: string, method = 'GET', url = '/api/v1/scans') {
      const { res, out } = mockRes();
      const req = { method, originalUrl: url, headers: { authorization: `ApiKey ${key}` } } as unknown as Request;
      const next = vi.fn() as unknown as NextFunction;
      await mods.auth.authenticate(req, res, next);
      return { out, next: next as unknown as ReturnType<typeof vi.fn> };
    }

    it('api keys: create, read, regenerate (old key 401, new key OK), PATCH, delete', async () => {
      // create
      const c = mockRes();
      await mods.keys.createApiKey(asUser({ body: { name: 'ci', permissions: ['scans:read', 'findings:read'] } }), c.res);
      expect(c.out.status).toBe(201);
      const id = c.out.body.data.id as string;
      const first = c.out.body.data.key as string;
      expect(c.out.body.data.permissions).toEqual(['scans:read', 'findings:read']);
      expect((await present(first)).next).toHaveBeenCalledTimes(1);

      const stored = await mods.db.execute(sql`SELECT jsonb_typeof(permissions) AS t, updated_at FROM api_keys WHERE id = ${id}`);
      expect((stored.rows[0] as any).t).toBe('array');
      expect((stored.rows[0] as any).updated_at).not.toBeNull();

      // read one (reads updated_at)
      const g = mockRes();
      await mods.keys.getApiKey(asUser({ params: { id } }), g.res);
      expect(g.out.status).toBe(200);
      expect(typeof g.out.body.data.updatedAt).toBe('string');

      // list
      const l = mockRes();
      await mods.keys.listApiKeys(asUser({}), l.res);
      expect(l.out.status).toBe(200);
      expect(l.out.body.data.data.map((k: any) => k.id)).toContain(id);
      expect(l.out.body.data.pagination.total).toBeGreaterThanOrEqual(1);

      // regenerate
      const r = mockRes();
      await mods.keys.regenerateApiKey(asUser({ params: { id } }), r.res);
      expect(r.out.status).toBe(200);
      const second = r.out.body.data.key as string;
      expect(second).not.toBe(first);
      expect(typeof r.out.body.data.updatedAt).toBe('string');
      const old = await present(first);
      expect(old.out.status).toBe(401);
      expect(old.next).not.toHaveBeenCalled();
      expect((await present(second)).next).toHaveBeenCalledTimes(1);

      // PATCH: rename and narrow the permissions
      const p = mockRes();
      await mods.keys.updateApiKey(asUser({ params: { id }, body: { name: 'ci-2', permissions: ['findings:read'] } }), p.res);
      expect(p.out.status).toBe(200);
      expect(p.out.body.data.name).toBe('ci-2');
      expect(p.out.body.data.permissions).toEqual(['findings:read']);
      expect((await present(second, 'GET', '/api/v1/scans')).out.status).toBe(403);
      expect((await present(second, 'GET', '/api/v1/findings')).next).toHaveBeenCalledTimes(1);

      // PATCH: revoke
      const v = mockRes();
      await mods.keys.updateApiKey(asUser({ params: { id }, body: { isActive: false } }), v.res);
      expect(v.out.status).toBe(200);
      expect(v.out.body.data.isActive).toBe(false);
      expect((await present(second, 'GET', '/api/v1/findings')).out.status).toBe(401);

      // delete
      const d = mockRes();
      await mods.keys.deleteApiKey(asUser({ params: { id } }), d.res);
      expect(d.out.status).toBe(200);
      const gone = mockRes();
      await mods.keys.getApiKey(asUser({ params: { id } }), gone.res);
      expect(gone.out.status).toBe(404);
    }, 60_000);

    it('registry credentials: create succeeds (no name supplied) and lists', async () => {
      const c = mockRes();
      await mods.registry.createRegistryCredential(
        asUser({ body: { registry: 'ghcr.io', username: 'bot', password: 'EXAMPLE-changeme' } }), c.res);
      expect(c.out.status).toBe(201);
      expect(c.out.body.data.password).toBe('********');
      const l = mockRes();
      await mods.registry.listRegistryCredentials(asUser({}), l.res);
      expect(JSON.stringify(l.out.body)).toContain(c.out.body.data.id);
    });

    it('webhook delivery retry: reads the delivery (event column) and queues it', async () => {
      const w = await mods.db.execute(sql`INSERT INTO webhooks (user_id, name, url) VALUES (${user.id}, 'w', 'https://example.test/hook') RETURNING id`);
      const webhookId = (w.rows[0] as { id: string }).id;
      const d = await mods.db.execute(sql`INSERT INTO webhook_deliveries (webhook_id, event, payload) VALUES (${webhookId}, 'scan.completed', '{"a":1}'::jsonb) RETURNING id`);
      const deliveryId = (d.rows[0] as { id: string }).id;
      const jobId = await mods.webhookQueue.queueWebhookRetry(deliveryId, webhookId);
      expect(jobId).toBeTruthy();
      expect(queued.at(-1)!.data.event).toBe('scan.completed');
      expect(queued.at(-1)!.data.payload).toEqual({ a: 1 });
    });

    it('compliance report: generates for a project with a recent attestation', async () => {
      const p = await mods.db.execute(sql`INSERT INTO projects (user_id, name) VALUES (${user.id}, 'compliance') RETURNING id`);
      const projectId = (p.rows[0] as { id: string }).id;
      const s = await mods.db.execute(sql`INSERT INTO scans (project_id, status, profile, started_at, completed_at, duration) VALUES (${projectId}, 'completed', 'standard', NOW(), NOW(), 1) RETURNING id`);
      const scanId = (s.rows[0] as { id: string }).id;
      const a = await mods.db.execute(sql`INSERT INTO attestations (scan_id, subject_name) VALUES (${scanId}, 'x') RETURNING id`);
      const attestationId = (a.rows[0] as { id: string }).id;
      const report = await mods.compliance.generateComplianceReport(projectId, 'soc2');
      expect(JSON.stringify(report)).toContain(attestationId);
    });
  }
);
