/**
 * The X-User-Id header login, with the REAL config/env.ts deciding.
 *
 * Until this release the middleware honoured `X-User-Id` whenever
 * NODE_ENV=development, and the shipped docker-compose.yml ran the backend with
 * NODE_ENV=development: anyone who could reach the backend port logged in as any
 * user, and the user was created on first use. The login now needs its own
 * opt-in, CODEHARDENER_DEV_HEADER_AUTH=1 (exact value), is off by default, is
 * never honoured in production, and a production backend asked for it refuses
 * to start.
 *
 * Each case sets process.env, re-imports env.ts and auth.ts (vi.resetModules),
 * and presents the header to authenticate(). Only the database, the token
 * service and the logger are faked; env.ts is the code under test.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { Request, Response, NextFunction } from 'express';

const executed: string[] = [];
vi.mock('../db/client.js', () => ({
  db: {
    execute: async (q: { queryChunks?: unknown[] }) => {
      executed.push(JSON.stringify(q.queryChunks ?? q).slice(0, 80));
      return { rows: [{ id: '22222222-2222-4222-8222-222222222222', email: 'dev@codehardener.local', name: 'Test User', createdAt: new Date() }] };
    },
  },
  pool: { query: vi.fn(), connect: vi.fn() },
}));
vi.mock('../services/auth.service.js', () => ({
  verifyToken: () => { throw new Error('no token in these tests'); },
  getUserById: async () => null,
}));
vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const KEYS = ['NODE_ENV', 'CODEHARDENER_DEV_HEADER_AUTH', 'JWT_SECRET', 'INTERNAL_API_KEY', 'TRUST_PROXY'] as const;
let saved: Partial<Record<(typeof KEYS)[number], string | undefined>>;

class ProcessExitCalled extends Error {
  constructor(public code: number | undefined) { super(`process.exit(${String(code)})`); }
}

beforeEach(() => {
  saved = {};
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  executed.length = 0;
  vi.resetModules();
});

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  vi.restoreAllMocks();
  vi.resetModules();
});

function setEnv(values: Partial<Record<(typeof KEYS)[number], string>>) {
  for (const [k, v] of Object.entries(values)) process.env[k] = v;
  if (process.env.NODE_ENV === 'production') {
    // Real (non-placeholder) secrets, so the placeholder refusal is not what stops a production boot.
    process.env.JWT_SECRET ??= 'fu23-test-jwt-secret-not-a-placeholder';
    process.env.INTERNAL_API_KEY ??= 'fu23-test-internal-key-not-a-placeholder';
  }
}

/** Import auth.ts (and with it the real env.ts). Returns the exit code if startup was refused. */
async function load(): Promise<{ ok: true; auth: typeof import('./auth.js'); env: typeof import('../config/env.js') } | { ok: false; code: number | undefined; message: string }> {
  const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => { throw new ProcessExitCalled(code); }) as never);
  const errors: string[] = [];
  const errSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(a.join(' ')); });
  try {
    const env = await import('../config/env.js');
    const auth = await import('./auth.js');
    return { ok: true, auth, env };
  } catch (e) {
    if (e instanceof ProcessExitCalled) return { ok: false, code: e.code, message: errors.join('\n') };
    throw e;
  } finally {
    exitSpy.mockRestore();
    errSpy.mockRestore();
  }
}

async function presentHeader(auth: typeof import('./auth.js')) {
  const out: { status: number | null; body: any } = { status: null, body: null };
  const res = {
    status(c: number) { out.status = c; return res; },
    json(b: unknown) { out.body = b; return res; },
  } as unknown as Response;
  const req = { method: 'GET', originalUrl: '/api/v1/projects', headers: { 'x-user-id': 'dev@codehardener.local' } } as unknown as Request;
  const next = vi.fn() as unknown as NextFunction;
  await auth.authenticate(req, res, next);
  return { out, req, next: next as unknown as ReturnType<typeof vi.fn> };
}

function expectIgnored(r: Awaited<ReturnType<typeof presentHeader>>) {
  expect(r.next).not.toHaveBeenCalled();
  expect(r.out.status).toBe(401);
  expect(r.out.body?.error?.message).toBe('Authorization header required');
  expect(r.req.user).toBeUndefined();
  expect(executed).toEqual([]); // no user lookup, no user created
}

describe('devHeaderAuthAllowed (pure)', () => {
  it.each([
    ['development', '1', true],
    ['test', '1', true],
    [undefined, '1', true],
    ['production', '1', false],
    ['development', undefined, false],
    ['development', '', false],
    ['development', '0', false],
    ['development', 'true', false],
    ['development', 'yes', false],
    ['development', ' 1', false],
    ['development', '1 ', false],
    ['development', '01', false],
    ['production', undefined, false],
  ] as const)('NODE_ENV=%s flag=%s -> %s', async (nodeEnv, flag, expected) => {
    setEnv({ NODE_ENV: 'test' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.devHeaderAuthAllowed(nodeEnv, flag)).toBe(expected);
  });
});

describe('X-User-Id header login through authenticate()', () => {
  it('is ignored by default (no flag): 401, no user looked up or created', async () => {
    setEnv({ NODE_ENV: 'test' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.devHeaderAuthEnabled).toBe(false);
    expectIgnored(await presentHeader(r.auth));
  });

  it('is ignored with NODE_ENV=development alone (what docker-compose.yml shipped)', async () => {
    setEnv({ NODE_ENV: 'development' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.isDev).toBe(true);
    expectIgnored(await presentHeader(r.auth));
  });

  it.each(['true', 'yes', '0', ' 1', 'on'])('is ignored in development when the flag is %j (not exactly "1")', async (flag) => {
    setEnv({ NODE_ENV: 'development', CODEHARDENER_DEV_HEADER_AUTH: flag });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expectIgnored(await presentHeader(r.auth));
  });

  it.each(['development', 'test'])('is honoured with CODEHARDENER_DEV_HEADER_AUTH=1 and NODE_ENV=%s', async (nodeEnv) => {
    setEnv({ NODE_ENV: nodeEnv, CODEHARDENER_DEV_HEADER_AUTH: '1' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const p = await presentHeader(r.auth);
    expect(p.out.status).toBeNull();
    expect(p.next).toHaveBeenCalledTimes(1);
    expect(p.req.user?.email).toBe('dev@codehardener.local');
  });

  it('is ignored in production without the flag: 401', async () => {
    setEnv({ NODE_ENV: 'production' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expectIgnored(await presentHeader(r.auth));
  });

  it('refuses to START in production when the flag is set (exit 1, names the variable)', async () => {
    setEnv({ NODE_ENV: 'production', CODEHARDENER_DEV_HEADER_AUTH: '1' });
    const r = await load();
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.code).toBe(1);
    expect(r.message).toContain('CODEHARDENER_DEV_HEADER_AUTH');
  });
});

describe('TRUST_PROXY at boot (config/env.ts)', () => {
  it('defaults to no trusted proxy', async () => {
    setEnv({ NODE_ENV: 'test' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.env.trustProxy).toBe(false);
  });

  it('accepts a hop count', async () => {
    setEnv({ NODE_ENV: 'test', TRUST_PROXY: '1' });
    const r = await load();
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.env.trustProxy).toBe(1);
  });

  it.each(['true', 'yes', 'uniquelocal'])('refuses to start with TRUST_PROXY=%s', async (v) => {
    setEnv({ NODE_ENV: 'test', TRUST_PROXY: v });
    const r = await load();
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.code).toBe(1);
      expect(r.message).toContain('TRUST_PROXY');
    }
  });
});
