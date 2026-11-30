/**
 * API-key permissions are enforced, fail-closed (middleware/api-key-permissions.ts).
 *
 * Before this release `requireScope` was used by no route, so a key created with
 * `scans:read` could do anything its user could, including minting new keys with
 * any permission. Now a request authenticated by an API key reaches only routes
 * mapped to a permission the key holds; every unmapped route (all API-key
 * management among them) is 403 for API keys; JWT sessions are unchanged.
 *
 * The expected map below is written out independently of the module's table, so
 * a changed mapping fails here rather than being agreed with by construction.
 * Keys are issued by createApiKey (the real argon2id hash) and presented to the
 * real authenticate(); only the database, the user lookup, the token verifier
 * and the logger are faked.
 */
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';
import type { Request, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { PgDialect } from 'drizzle-orm/pg-core';
import type { SQL } from 'drizzle-orm';

interface Row {
  id: string; user_id: string; name: string; key_prefix: string; key_hash: string;
  permissions: string[]; is_active: boolean; expires_at: Date | null; created_at: Date; updated_at: Date;
}
const table: Row[] = [];
const dialect = new PgDialect();
const norm = (s: string) => s.replace(/\s+/g, ' ').trim();

vi.mock('../db/client.js', () => ({
  db: {
    execute: async (query: SQL) => {
      const { sql: text, params } = dialect.sqlToQuery(query);
      const q = norm(text);
      if (q.startsWith('SELECT ak.id, ak.user_id, ak.permissions AS scopes, ak.key_hash, ak.expires_at FROM api_keys ak WHERE ak.key_prefix = $1 AND ak.is_active = true')) {
        return { rows: table.filter((r) => r.key_prefix === params[0] && r.is_active)
          .map((r) => ({ id: r.id, user_id: r.user_id, scopes: r.permissions, key_hash: r.key_hash, expires_at: r.expires_at })) };
      }
      if (q === 'UPDATE api_keys SET last_used_at = NOW() WHERE id = $1') return { rows: [] };
      throw new Error(`fake db.execute: unsupported statement: ${q}`);
    },
  },
  pool: {
    query: async (text: string, params: unknown[] = []) => {
      const q = norm(text);
      if (q.startsWith('INSERT INTO api_keys (user_id, name, key_prefix, key_hash, permissions, expires_at)')) {
        const now = new Date();
        const perms = typeof params[4] === 'string' ? JSON.parse(params[4] as string) : params[4];
        const row: Row = { id: crypto.randomUUID(), user_id: params[0] as string, name: params[1] as string,
          key_prefix: params[2] as string, key_hash: params[3] as string, permissions: perms as string[],
          is_active: true, expires_at: null, created_at: now, updated_at: now };
        table.push(row);
        return { rows: [{ ...row }] };
      }
      throw new Error(`fake pool.query: unsupported statement: ${q}`);
    },
    connect: vi.fn(),
  },
}));

const USER = { id: '11111111-1111-4111-8111-111111111111', email: 'u@example.com', name: 'U', createdAt: new Date() };
vi.mock('../services/auth.service.js', () => ({
  verifyToken: (t: string) => {
    if (t === 'valid-jwt') return { type: 'access', userId: USER.id };
    throw new Error('bad token');
  },
  getUserById: async (id: string) => (id === USER.id ? USER : null),
}));
vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('../config/env.js', () => ({ devHeaderAuthEnabled: false }));

import { authenticate } from './auth.js';
import { createApiKey } from '../controllers/api-keys.controller.js';
import {
  API_KEY_PERMISSIONS,
  API_KEY_ROUTES,
  apiKeyRouteDecision,
  requiredApiKeyPermission,
} from './api-key-permissions.js';

const ID = '33333333-3333-4333-8333-333333333333';
const ID2 = '44444444-4444-4444-8444-444444444444';

/** Every route an API key may reach: method, route pattern, permission. Written independently of the module. */
const EXPECTED = `
GET /api/v1/projects projects:read
POST /api/v1/projects projects:write
GET /api/v1/projects/:id projects:read
PATCH /api/v1/projects/:id projects:write
DELETE /api/v1/projects/:id projects:delete
GET /api/v1/projects/:id/stats projects:read
PUT /api/v1/projects/:id/auth-config projects:write
DELETE /api/v1/projects/:id/auth-config projects:write
GET /api/v1/scans scans:read
POST /api/v1/scans scans:write
GET /api/v1/scans/:id scans:read
POST /api/v1/scans/:id/cancel scans:write
POST /api/v1/scans/:id/retry scans:write
GET /api/v1/scans/:id/findings findings:read
GET /api/v1/scans/:id/attestation attestations:read
GET /api/v1/scans/:id/dispositions scans:read
GET /api/v1/scans/:id/report reports:read
GET /api/v1/findings findings:read
GET /api/v1/findings/stats findings:read
GET /api/v1/findings/top findings:read
GET /api/v1/findings/:id findings:read
GET /api/v1/findings/:id/patches findings:read
PATCH /api/v1/findings/:id findings:write
PATCH /api/v1/findings/:id/status findings:write
POST /api/v1/findings/bulk-status findings:write
GET /api/v1/attestations attestations:read
GET /api/v1/attestations/:id attestations:read
POST /api/v1/attestations attestations:write
POST /api/v1/attestations/:id/resign attestations:write
GET /api/v1/attestations/:id/verify attestations:read
GET /api/v1/attestations/:id/bundle attestations:read
GET /api/v1/policies policies:read
GET /api/v1/policies/:id policies:read
POST /api/v1/policies policies:write
PATCH /api/v1/policies/:id policies:write
DELETE /api/v1/policies/:id policies:delete
GET /api/v1/webhooks/events webhooks:read
GET /api/v1/webhooks webhooks:read
POST /api/v1/webhooks webhooks:write
GET /api/v1/webhooks/:id webhooks:read
PATCH /api/v1/webhooks/:id webhooks:write
DELETE /api/v1/webhooks/:id webhooks:delete
POST /api/v1/webhooks/:id/regenerate-secret webhooks:write
GET /api/v1/webhooks/:id/deliveries webhooks:read
POST /api/v1/webhooks/:id/deliveries/:deliveryId/retry webhooks:write
POST /api/v1/webhooks/:id/test webhooks:write
GET /api/v1/reports reports:read
GET /api/v1/reports/:id reports:read
POST /api/v1/reports reports:write
GET /api/v1/reports/:id/download reports:read
DELETE /api/v1/reports/:id reports:write
GET /api/v1/badges badges:read
GET /api/v1/badges/:id badges:read
GET /api/v1/badges/:id/preview badges:read
GET /api/v1/dashboard/summary dashboard:read
`.trim().split('\n').map((l) => {
  const [method, path, permission] = l.trim().split(' ') as [string, string, string];
  return { method, path, permission };
});

const concrete = (p: string) => p.replace(':deliveryId', ID2).replace(/:id\b/, ID);

/** Paths an API key must NOT reach, whatever permissions it holds (management, admin-like, unmapped, unknown). */
const DENIED: Array<[string, string]> = [
  ['GET', '/api/v1/api-keys'],
  ['GET', '/api/v1/api-keys/permissions'],
  ['POST', '/api/v1/api-keys'],
  ['GET', `/api/v1/api-keys/${ID}`],
  ['PATCH', `/api/v1/api-keys/${ID}`],
  ['DELETE', `/api/v1/api-keys/${ID}`],
  ['POST', `/api/v1/api-keys/${ID}/regenerate`],
  ['POST', '/api/v1/scans/recalculate-scores'],
  ['POST', '/api/v1/badges'],
  ['PATCH', `/api/v1/badges/${ID}`],
  ['DELETE', `/api/v1/badges/${ID}`],
  ['POST', `/api/v1/badges/${ID}/regenerate-token`],
  ['POST', '/api/v1/mcp/execute'],
  ['GET', '/api/v1/mcp/stream'],
  ['GET', '/mcp/sse'],
  ['POST', '/mcp/messages'],
  ['GET', '/api/v1/team'],
  ['POST', '/api/v1/team/invite'],
  ['GET', '/api/v1/auth/me'],
  ['GET', '/api/v1/dashboard/stats'],
  ['GET', '/api/v1/dashboard/trend'],
  ['GET', '/api/v1/dashboard/scanners'],
  ['GET', '/api/v1/dashboard/activity'],
  ['POST', '/api/v1/dashboard/summary'],
  ['GET', '/api/v1/dashboard/summary/extra'],
  ['GET', '/api/v1/dashboard'],
  ['GET', '/api/v1/registry-credentials'],
  ['POST', '/api/v1/gdpr/delete-account'],
  ['GET', '/api/v1/billing/subscription'],
  ['GET', '/api/v1/integrations'],
  ['GET', '/api/v1/notifications'],
  ['GET', '/api/v1/suppressions'],
  ['POST', '/api/v1/test-generator/analyze'],
  ['GET', '/api/v1/github/repos'],
  ['GET', '/api/v1/no-such-route'],
];

const ALL = [...API_KEY_PERMISSIONS];

function mockRes() {
  const out: { status: number | null; body: any } = { status: null, body: null };
  const res = {
    status(code: number) { out.status = code; return res; },
    json(b: unknown) { out.body = b; return res; },
  } as unknown as Response;
  return { res, out };
}

async function issue(permissions: string[]): Promise<string> {
  const { res, out } = mockRes();
  await createApiKey({ user: USER, body: { name: 'k', permissions } } as unknown as Request, res);
  expect(out.status).toBe(201);
  return out.body.data.key as string;
}

async function call(authorization: string, method: string, url: string) {
  const { res, out } = mockRes();
  const req = { method, originalUrl: url, url, headers: { authorization } } as unknown as Request;
  const next = vi.fn() as unknown as NextFunction;
  await authenticate(req, res, next);
  return { out, req, next: next as unknown as ReturnType<typeof vi.fn> };
}

const T = 120_000;
let keyScansRead: string;
let keyAll: string;
let keyAllButScansRead: string;

beforeAll(async () => {
  keyScansRead = await issue(['scans:read']);
  keyAll = await issue(ALL);
  keyAllButScansRead = await issue(ALL.filter((p) => p !== 'scans:read'));
}, T);

beforeEach(() => { vi.clearAllMocks(); });

describe('the route map (api-key-permissions.ts)', () => {
  it('maps exactly the expected routes to the expected permissions', () => {
    const got = API_KEY_ROUTES.map((r) => `${r.method} ${r.path} ${r.permission}`).sort();
    const want = EXPECTED.map((r) => `${r.method} ${r.path} ${r.permission}`).sort();
    expect(got).toEqual(want);
  });

  it('uses only permission names a key can be created with', () => {
    for (const r of API_KEY_ROUTES) expect(API_KEY_PERMISSIONS).toContain(r.permission);
  });

  it('names only routes that are declared in backend/src/routes and mounted in app.ts', () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const app = readFileSync(join(here, '../app.ts'), 'utf8');
    const mounts = new Map<string, string>();
    for (const m of app.matchAll(/app\.use\('([^']+)', (\w+)\)/g)) mounts.set(m[2]!, m[1]!);
    const declared = new Set<string>();
    const dir = join(here, '../routes');
    for (const f of readdirSync(dir).filter((x) => x.endsWith('.routes.ts'))) {
      const src = readFileSync(join(dir, f), 'utf8');
      const exported = src.match(/export \{ router as (\w+) \}|export const (\w+) = router/);
      const name = exported?.[1] ?? exported?.[2];
      const mount = name ? mounts.get(name) : undefined;
      if (!mount) continue;
      for (const m of src.matchAll(/router\.(get|post|put|patch|delete)\(\s*'([^']+)'/g)) {
        const p = m[2] === '/' ? mount : mount + m[2];
        declared.add(`${m[1]!.toUpperCase()} ${p}`);
      }
    }
    expect(declared.size).toBeGreaterThan(100);
    const missing = API_KEY_ROUTES.map((r) => `${r.method} ${r.path}`).filter((k) => !declared.has(k));
    expect(missing).toEqual([]);
  });
});

describe('apiKeyRouteDecision: every mapped route, one allowed and one denied permission set', () => {
  it.each(EXPECTED)('$method $path needs $permission', ({ method, path, permission }) => {
    const url = concrete(path);
    expect(requiredApiKeyPermission(method, url)).toBe(permission);
    expect(apiKeyRouteDecision([permission], method, url)).toEqual({ allowed: true, permission });
    const others = ALL.filter((p) => p !== permission);
    const denied = apiKeyRouteDecision(others, method, url);
    expect(denied.allowed).toBe(false);
  });

  it.each(DENIED)('%s %s is not available to API keys, even with every permission', (method, url) => {
    expect(requiredApiKeyPermission(method, url)).toBeNull();
    expect(apiKeyRouteDecision(ALL, method, url)).toEqual({ allowed: false, message: 'This endpoint is not available to API keys' });
  });

  it('matches the path only: query string ignored, one trailing slash ignored, HEAD as GET', () => {
    expect(requiredApiKeyPermission('GET', '/api/v1/scans?status=failed&limit=5')).toBe('scans:read');
    expect(requiredApiKeyPermission('GET', '/api/v1/scans/')).toBe('scans:read');
    expect(requiredApiKeyPermission('HEAD', `/api/v1/scans/${ID}`)).toBe('scans:read');
    expect(requiredApiKeyPermission('get', '/api/v1/scans')).toBe('scans:read');
  });

  it('never widens: other casing, doubled slashes, extra segments, method mismatch are refused', () => {
    for (const [m, u] of [
      ['GET', '/API/V1/SCANS'],
      ['POST', '/API/v1/api-keys'],
      ['GET', '/api/v1//scans'],
      ['GET', `/api/v1/scans/${ID}/findings/extra`],
      ['GET', '/api/v1/scans/../api-keys'],
      ['PUT', '/api/v1/scans'],
      ['OPTIONS', '/api/v1/scans'],
      ['GET', '/api/v1/projects/a/b'],
      ['GET', ''],
    ] as const) {
      expect(requiredApiKeyPermission(m, u)).toBeNull();
    }
  });
});

describe('authenticate() enforces it for API keys', () => {
  it('a scans:read key reaches GET /api/v1/scans', async () => {
    const r = await call(`ApiKey ${keyScansRead}`, 'GET', '/api/v1/scans');
    expect(r.out.status).toBeNull();
    expect(r.next).toHaveBeenCalledTimes(1);
    expect(r.req.apiKey?.scopes).toEqual(['scans:read']);
  }, T);

  it('a scans:read key is refused POST /api/v1/scans (403, names the permission)', async () => {
    const r = await call(`ApiKey ${keyScansRead}`, 'POST', '/api/v1/scans');
    expect(r.next).not.toHaveBeenCalled();
    expect(r.out.status).toBe(403);
    expect(r.out.body.error.message).toBe('API key lacks the required permission: scans:write');
    expect(r.req.user).toBeUndefined();
    expect(r.req.apiKey).toBeUndefined();
  }, T);

  it('a key holding every other permission is refused GET /api/v1/scans/:id', async () => {
    const r = await call(`ApiKey ${keyAllButScansRead}`, 'GET', `/api/v1/scans/${ID}`);
    expect(r.next).not.toHaveBeenCalled();
    expect(r.out.status).toBe(403);
  }, T);

  it('a scans:read key is refused GET /api/v1/projects (another resource)', async () => {
    const r = await call(`ApiKey ${keyScansRead}`, 'GET', '/api/v1/projects');
    expect(r.out.status).toBe(403);
    expect(r.next).not.toHaveBeenCalled();
  }, T);

  it('a key cannot mint a key: POST /api/v1/api-keys is 403 even for a key with every permission, and no key row is added', async () => {
    const before = table.length;
    const r = await call(`ApiKey ${keyAll}`, 'POST', '/api/v1/api-keys');
    expect(r.out.status).toBe(403);
    expect(r.out.body.error.message).toBe('This endpoint is not available to API keys');
    expect(r.next).not.toHaveBeenCalled();
    expect(table.length).toBe(before);
  }, T);

  it.each([
    ['POST', `/api/v1/api-keys/${ID}/regenerate`],
    ['PATCH', `/api/v1/api-keys/${ID}`],
    ['DELETE', `/api/v1/api-keys/${ID}`],
    ['GET', '/api/v1/api-keys'],
    ['POST', '/api/v1/mcp/execute'],
    ['GET', '/api/v1/no-such-route'],
  ])('a key with every permission is refused %s %s (unmapped)', async (method, url) => {
    const r = await call(`ApiKey ${keyAll}`, method, url);
    expect(r.out.status).toBe(403);
    expect(r.next).not.toHaveBeenCalled();
  }, T);

  it('a key with every permission reaches a mapped write route (DELETE /api/v1/policies/:id)', async () => {
    const r = await call(`ApiKey ${keyAll}`, 'DELETE', `/api/v1/policies/${ID}`);
    expect(r.out.status).toBeNull();
    expect(r.next).toHaveBeenCalledTimes(1);
  }, T);

  it('JWT sessions are unaffected: a Bearer token reaches API-key management and unmapped routes', async () => {
    for (const [m, u] of [['POST', '/api/v1/api-keys'], ['GET', '/api/v1/team'], ['POST', '/api/v1/scans/recalculate-scores']] as const) {
      const r = await call('Bearer valid-jwt', m, u);
      expect(r.out.status).toBeNull();
      expect(r.next).toHaveBeenCalledTimes(1);
      expect(r.req.user).toEqual(USER);
      expect(r.req.apiKey).toBeUndefined();
    }
  });
});
