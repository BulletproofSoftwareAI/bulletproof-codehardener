// @vitest-environment-options {"url": "http://localhost:3001/settings/api-keys"}
/**
 * The dashboard's API-key client against the backend's real request and
 * response shapes (backend/src/controllers/api-keys.controller.ts).
 *
 * Before this release the dashboard could not create a key: `create` sent
 * `{ name, expiresAt }` and the backend answers 400 "Name and permissions are
 * required" without a non-empty `permissions` array. `list` returned the
 * backend's `{ data, pagination }` object where the page expects an array. And
 * at `localhost` (how the shipped compose serves the dashboard) every request
 * carried the X-User-Id dev header instead of the signed-in user's token.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

import { apiKeysApi, isDevMode } from '@/lib/api';
import { API_KEY_PERMISSIONS, DEFAULT_API_KEY_PERMISSIONS } from '@/lib/api-key-permissions';

interface Call { url: string; init: RequestInit }
let calls: Call[] = [];
let reply: unknown = null;
let replyStatus = 200;

// Node 26 shadows jsdom's localStorage with its own (undefined without
// --localstorage-file), so the browser API the client reads is provided here.
function memoryStorage(): Storage {
  const m = new Map<string, string>();
  return {
    get length() { return m.size; },
    clear: () => m.clear(),
    getItem: (k: string) => (m.has(k) ? m.get(k)! : null),
    key: (i: number) => [...m.keys()][i] ?? null,
    removeItem: (k: string) => { m.delete(k); },
    setItem: (k: string, v: string) => { m.set(k, String(v)); },
  };
}

beforeEach(() => {
  calls = [];
  replyStatus = 200;
  vi.stubGlobal('localStorage', memoryStorage());
  localStorage.setItem('auth_token', 'example-jwt');
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(reply), { status: replyStatus, headers: { 'Content-Type': 'application/json' } });
  }));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const headersOf = (c: Call) => c.init.headers as Record<string, string>;

describe('apiKeysApi.create', () => {
  it('sends name, permissions and expiresAt', async () => {
    reply = { success: true, data: { id: 'k1', name: 'ci', key: 'ah_x', keyPrefix: 'ah_a1b2c3d', permissions: ['scans:read'], expiresAt: null, createdAt: '2026-11-04T00:00:00.000Z' } };
    const r = await apiKeysApi.create('ci', ['scans:read', 'findings:read'], '2027-01-01T00:00:00.000Z');
    expect(calls).toHaveLength(1);
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.url).toMatch(/\/api-keys$/);
    expect(JSON.parse(calls[0]!.init.body as string)).toEqual({
      name: 'ci',
      permissions: ['scans:read', 'findings:read'],
      expiresAt: '2027-01-01T00:00:00.000Z',
    });
    expect(r.key).toBe('ah_x');
    expect(r.keyPrefix).toBe('ah_a1b2c3d');
  });

  it('surfaces the backend 400 message instead of swallowing it', async () => {
    replyStatus = 400;
    reply = { success: false, error: { code: 'BAD_REQUEST', message: 'Name and permissions are required' } };
    await expect(apiKeysApi.create('ci', [])).rejects.toThrow('Name and permissions are required');
  });
});

describe('apiKeysApi.list', () => {
  it('returns the array from the backend shape { data: [...], pagination }', async () => {
    reply = { success: true, data: { data: [{ id: 'k1', name: 'ci', keyPrefix: 'ah_a1b2c3d', permissions: ['scans:read'], isActive: true, createdAt: '2026-11-04T00:00:00.000Z' }], pagination: { page: 1, limit: 100, total: 1, totalPages: 1 } } };
    const keys = await apiKeysApi.list();
    expect(Array.isArray(keys)).toBe(true);
    expect(keys.map((k) => k.id)).toEqual(['k1']);
    expect(keys[0]!.keyPrefix).toBe('ah_a1b2c3d');
    expect(calls[0]!.url).toContain('/api-keys?limit=100');
  });

  it('still accepts a bare array', async () => {
    reply = { success: true, data: [{ id: 'k2', name: 'x', keyPrefix: 'ah_00000000', createdAt: '2026-11-04T00:00:00.000Z' }] };
    expect((await apiKeysApi.list()).map((k) => k.id)).toEqual(['k2']);
  });

  it('returns [] (not an object) when the payload has no list', async () => {
    reply = { success: true, data: { pagination: { total: 0 } } };
    expect(await apiKeysApi.list()).toEqual([]);
  });
});

describe('authentication header', () => {
  it('at localhost without NEXT_PUBLIC_DEV_MODE, sends the signed-in token and no X-User-Id', async () => {
    expect(window.location.hostname).toBe('localhost');
    expect(isDevMode()).toBe(false);
    reply = { success: true, data: [] };
    await apiKeysApi.list();
    const h = headersOf(calls[0]!);
    expect(h.Authorization).toBe('Bearer example-jwt');
    expect(h['X-User-Id']).toBeUndefined();
  });
});

describe('permission names', () => {
  it('are exactly the backend list (backend/src/middleware/api-key-permissions.ts), in order', () => {
    // vitest runs with the dashboard directory as cwd (import.meta.url is not a file: URL under jsdom).
    const src = readFileSync(join(process.cwd(), '../backend/src/middleware/api-key-permissions.ts'), 'utf8');
    const block = src.match(/export const API_KEY_PERMISSIONS = \[([\s\S]*?)\] as const;/)![1]!;
    const backend = [...block.matchAll(/'([^']+)'/g)].map((m) => m[1]);
    expect([...API_KEY_PERMISSIONS]).toEqual(backend);
  });

  it('the form default is a subset of them and not empty', () => {
    expect(DEFAULT_API_KEY_PERMISSIONS.length).toBeGreaterThan(0);
    for (const p of DEFAULT_API_KEY_PERMISSIONS) expect(API_KEY_PERMISSIONS).toContain(p);
  });
});
