/**
 * An API key sent with the JWT scheme (`Authorization: Bearer <key>`) is not an
 * API-key login: authenticate() verifies it as a JWT with the REAL verifyToken
 * (auth.service.ts, jsonwebtoken), that fails, and the answer is 401 without the
 * api_keys table ever being consulted. Only `Authorization: ApiKey <key>` looks
 * the key up.
 *
 * Why this file exists: the Node, Python and Go SDKs sent their API key as
 * `Bearer`, so every SDK call answered 401 (sdks/*; fixed to `ApiKey`). This pins
 * the backend side of that contract, so an SDK that sends `Bearer` cannot be made
 * to "work" by quietly widening the Bearer branch.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';
import type { SQL } from 'drizzle-orm';
import { PgDialect } from 'drizzle-orm/pg-core';

// A per-run random signing secret (never a literal), shared with the env mock.
const H = vi.hoisted(() => ({
  jwtSigningValue: require('node:crypto').randomBytes(32).toString('hex') as string,
}));
const KEY = 'ah_0123abcd_' + '0'.repeat(48);
const USER = { id: '11111111-1111-4111-8111-111111111111', email: 'u@example.com', name: 'U', createdAt: new Date() };

const statements: string[] = [];
const dialect = new PgDialect();

vi.mock('../db/client.js', () => ({
  db: {
    execute: async (q: SQL) => {
      const text = dialect.sqlToQuery(q).sql.replace(/\s+/g, ' ').trim();
      statements.push(text);
      if (text.startsWith('SELECT ak.id')) return { rows: [] }; // no such key
      if (/^SELECT .* FROM users WHERE id = \$1/.test(text)) {
        return { rows: [{ id: USER.id, email: USER.email, name: USER.name, created_at: USER.createdAt, createdAt: USER.createdAt }] };
      }
      throw new Error(`unexpected statement: ${text}`);
    },
  },
  pool: { query: vi.fn(), connect: vi.fn() },
}));

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug() {}, info() {}, warn() {}, error() {}, fatal() {}, trace() {} }),
}));

// env as auth.service.ts (JWT_SECRET) and auth.ts (devHeaderAuthEnabled) read it.
vi.mock('../config/env.js', () => ({
  env: { JWT_SECRET: H.jwtSigningValue, JWT_EXPIRES_IN: '15m', JWT_REFRESH_EXPIRES_IN: '7d' },
  devHeaderAuthEnabled: false,
}));

import { authenticate } from './auth.js';

interface Captured { status: number | null; body: any }
async function present(authorization: string) {
  const out: Captured = { status: null, body: null };
  const res = {
    status(code: number) { out.status = code; return res; },
    json(b: unknown) { out.body = b; return res; },
  } as unknown as Response;
  const req = { method: 'GET', originalUrl: '/api/v1/scans', headers: { authorization } } as unknown as Request;
  const next = vi.fn() as unknown as NextFunction;
  await authenticate(req, res, next);
  return { req, out, next: next as unknown as ReturnType<typeof vi.fn> };
}

beforeEach(() => {
  statements.length = 0;
});

describe('an API key presented as Bearer', () => {
  it('is 401 and never looks the key up', async () => {
    const r = await present(`Bearer ${KEY}`);
    expect(r.next).not.toHaveBeenCalled();
    expect(r.out.status).toBe(401);
    expect(r.out.body?.success).toBe(false);
    // verifyToken throws (not a JWT); authenticate's catch answers with its generic message.
    expect(r.out.body?.error?.message).toBe('Authentication failed');
    expect(r.req.apiKey).toBeUndefined();
    expect(r.req.user).toBeUndefined();
    expect(statements.filter((s) => s.includes('api_keys'))).toEqual([]);
  });

  it('the same key with the ApiKey scheme is looked up in api_keys (and, unknown here, rejected as an API key)', async () => {
    const r = await present(`ApiKey ${KEY}`);
    expect(r.out.status).toBe(401);
    expect(r.out.body?.error?.message).toBe('Invalid API key');
    expect(statements.filter((s) => s.startsWith('SELECT ak.id')).length).toBe(1);
  });

  it('control: the Bearer branch does accept a real access JWT signed with JWT_SECRET', async () => {
    const token = jwt.sign({ userId: USER.id, email: USER.email, type: 'access' }, H.jwtSigningValue, { expiresIn: '5m' });
    const r = await present(`Bearer ${token}`);
    expect(r.out.status).toBeNull();
    expect(r.next).toHaveBeenCalledTimes(1);
    expect(r.req.user?.id).toBe(USER.id);
    expect(r.req.apiKey).toBeUndefined();
  });
});
