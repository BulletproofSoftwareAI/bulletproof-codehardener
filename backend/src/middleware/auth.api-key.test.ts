/**
 * API-key authentication, end to end through the code that issues the keys.
 *
 * A key is created by the controller's own generation code (createApiKey /
 * regenerateApiKey) and then presented to the middleware (authenticate). Nothing
 * about the key is mocked: not the prefix, not the hash, not the comparison.
 * Only the database is faked, by an in-memory api_keys table that evaluates the
 * lookup's WHERE clause predicate by predicate (an unknown predicate throws, so a
 * changed query fails here instead of passing by accident).
 *
 * Why this file exists: until this test the ApiKey branch of authenticate() had
 * no test at all (auth.test.ts sends an `ApiKey` header only to optionalAuth,
 * which ignores it), so two defects that made every key fail went unnoticed:
 * the key was stored with a 10-character prefix but looked up by 8, and it was
 * hashed with argon2id but compared with bcrypt.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { Request, Response, NextFunction } from 'express';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import bcrypt from 'bcryptjs';
import { PgDialect } from 'drizzle-orm/pg-core';
import type { SQL } from 'drizzle-orm';

// ── Fake api_keys table ───────────────────────────────────────

interface Row {
  id: string;
  user_id: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  permissions: string[];
  is_active: boolean;
  last_used_at: Date | null;
  expires_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

const table: Row[] = [];
const lookups: Array<{ prefix: unknown; rows: number }> = [];
const logged: unknown[] = [];
const dialect = new PgDialect();
const norm = (s: string) => s.replace(/\s+/g, ' ').trim();

function lookupPredicate(conjunct: string, params: unknown[]): (r: Row) => boolean {
  let m: RegExpMatchArray | null;
  if ((m = conjunct.match(/^ak\.key_prefix = \$(\d+)$/))) {
    const v = params[Number(m[1]) - 1];
    return (r) => r.key_prefix === v;
  }
  if (conjunct === 'ak.is_active = true') return (r) => r.is_active === true;
  if (conjunct === '(ak.expires_at IS NULL OR ak.expires_at > NOW())') {
    return (r) => r.expires_at === null || r.expires_at.getTime() > Date.now();
  }
  throw new Error(`fake api_keys: unsupported predicate: ${conjunct}`);
}

/** db.execute(sql`...`) as used by the middleware. */
async function dbExecute(query: SQL) {
  const { sql: text, params } = dialect.sqlToQuery(query);
  const q = norm(text);
  const sel = q.match(/^SELECT ak\.id, ak\.user_id, ak\.permissions AS scopes, ak\.key_hash, ak\.expires_at FROM api_keys ak WHERE (.+)$/);
  if (sel) {
    const preds = sel[1]!.split(/ AND (?![^(]*\))/).map((c) => lookupPredicate(c.trim(), params));
    const rows = table.filter((r) => preds.every((p) => p(r)))
      .map((r) => ({ id: r.id, user_id: r.user_id, scopes: r.permissions, key_hash: r.key_hash, expires_at: r.expires_at }));
    lookups.push({ prefix: params[0], rows: rows.length });
    return { rows };
  }
  const upd = q.match(/^UPDATE api_keys SET last_used_at = NOW\(\) WHERE id = \$1$/);
  if (upd) {
    const r = table.find((x) => x.id === params[0]);
    if (r) r.last_used_at = new Date();
    return { rows: [] };
  }
  throw new Error(`fake db.execute: unsupported statement: ${q}`);
}

/** pool.query(text, params) as used by the controller. */
async function poolQuery(text: string, params: unknown[] = []) {
  const q = norm(text);
  if (q === 'INSERT INTO api_keys (user_id, name, key_prefix, key_hash, permissions, expires_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *') {
    const now = new Date();
    const row: Row = {
      id: crypto.randomUUID(),
      user_id: params[0] as string,
      name: params[1] as string,
      key_prefix: params[2] as string,
      key_hash: params[3] as string,
      // The controller sends JSON (the column is JSONB); the real database stores the array.
      permissions: JSON.parse(params[4] as string) as string[],
      is_active: true,
      last_used_at: null,
      expires_at: (params[5] as Date | null) ?? null,
      created_at: now,
      updated_at: now,
    };
    table.push(row);
    return { rows: [{ ...row }] };
  }
  if (q === 'SELECT * FROM api_keys WHERE id = $1 AND user_id = $2') {
    return { rows: table.filter((r) => r.id === params[0] && r.user_id === params[1]).map((r) => ({ ...r })) };
  }
  // regenerateApiKey. (The shipped postgres/init.sql api_keys table has no
  // updated_at column; that is a separate defect, recorded in the FU22 results.
  // This fake accepts the statement so the prefix and hash it stores can be tested.)
  if (q === 'UPDATE api_keys SET key_prefix = $1, key_hash = $2, updated_at = NOW() WHERE id = $3 RETURNING *') {
    const r = table.find((x) => x.id === params[2]);
    if (!r) return { rows: [] };
    r.key_prefix = params[0] as string;
    r.key_hash = params[1] as string;
    r.updated_at = new Date();
    return { rows: [{ ...r }] };
  }
  throw new Error(`fake pool.query: unsupported statement: ${q}`);
}

// ── Mocks (database, user lookup, logger, env only) ───────────

vi.mock('../db/client.js', () => ({
  db: { execute: (q: SQL) => dbExecute(q) },
  pool: { query: (t: string, p?: unknown[]) => poolQuery(t, p), connect: vi.fn() },
}));

const USER = { id: '11111111-1111-4111-8111-111111111111', email: 'u@example.com', name: 'U', createdAt: new Date() };
vi.mock('../services/auth.service.js', () => ({
  verifyToken: vi.fn(),
  getUserById: async (id: string) => (id === USER.id ? USER : null),
}));

vi.mock('../utils/logger.js', () => ({
  createLogger: () => {
    const rec = (...args: unknown[]) => { logged.push(args); };
    return { debug: rec, info: rec, warn: rec, error: rec, fatal: rec, trace: rec };
  },
}));

vi.mock('../config/env.js', () => ({ devHeaderAuthEnabled: false }));

import { authenticate } from './auth.js';
import { createApiKey, regenerateApiKey } from '../controllers/api-keys.controller.js';

// ── Helpers ───────────────────────────────────────────────────

const HERE = dirname(fileURLToPath(import.meta.url));
/** The key_prefix column width in the shipped schema (postgres/init.sql). */
const PREFIX_WIDTH = Number(
  readFileSync(join(HERE, '../../../postgres/init.sql'), 'utf8')
    .match(/CREATE TABLE api_keys \([^;]*?key_prefix VARCHAR\((\d+)\)/)![1],
);

interface Captured { status: number | null; body: any }
function mockRes(): { res: Response; out: Captured } {
  const out: Captured = { status: null, body: null };
  const res = {
    status(code: number) { out.status = code; return res; },
    json(b: unknown) { out.body = b; return res; },
  } as unknown as Response;
  return { res, out };
}

async function issueKey(body: Record<string, unknown> = {}): Promise<{ key: string; id: string; row: Row }> {
  const { res, out } = mockRes();
  const req = { user: USER, body: { name: 'ci', permissions: ['scans:read'], ...body } } as unknown as Request;
  await createApiKey(req, res);
  expect(out.status).toBe(201);
  const key = out.body.data.key as string;
  const id = out.body.data.id as string;
  return { key, id, row: table.find((r) => r.id === id)! };
}

async function present(key: string) {
  const { res, out } = mockRes();
  // A route the keys' scans:read permission reaches (middleware/api-key-permissions.ts).
  const req = { method: 'GET', originalUrl: '/api/v1/scans', headers: { authorization: `ApiKey ${key}` } } as unknown as Request;
  const next = vi.fn() as unknown as NextFunction;
  await authenticate(req, res, next);
  return { req, out, next: next as unknown as ReturnType<typeof vi.fn> };
}

function expectAccepted(r: Awaited<ReturnType<typeof present>>, id: string) {
  expect(r.out.status).toBeNull();
  expect(r.next).toHaveBeenCalledTimes(1);
  expect(r.req.apiKey).toEqual({ id, userId: USER.id, scopes: ['scans:read'] });
  expect(r.req.user).toEqual(USER);
}

function expectRejected(r: Awaited<ReturnType<typeof present>>) {
  expect(r.next).not.toHaveBeenCalled();
  expect(r.out.status).toBe(401);
  expect(r.out.body).toEqual({ success: false, error: { code: 'UNAUTHORIZED', message: 'Invalid API key', details: undefined } });
  expect(r.req.apiKey).toBeUndefined();
}

/** A key with the same prefix but a different secret. */
function sameprefixOtherSecret(key: string): string {
  const tail = key.slice(PREFIX_WIDTH);
  const flipped = tail.replace(/.$/, (c) => (c === '0' ? '1' : '0'));
  return key.slice(0, PREFIX_WIDTH) + flipped;
}

const realRandomBytes = crypto.randomBytes;

beforeEach(() => {
  table.length = 0;
  lookups.length = 0;
  logged.length = 0;
  vi.restoreAllMocks();
});

// argon2id with the controller's parameters (64 MiB, t=3) is deliberately slow;
// these tests assert outcomes only, never a duration.
const T = 60_000;

describe('API-key authentication through the issuing code', () => {
  it('accepts a key created by createApiKey, and records its use', async () => {
    const { key, id, row } = await issueKey();
    expect(row.key_prefix).toBe(key.slice(0, PREFIX_WIDTH));
    expect(row.key_hash.startsWith('$argon2id$')).toBe(true);
    const r = await present(key);
    expectAccepted(r, id);
    expect(lookups).toEqual([{ prefix: row.key_prefix, rows: 1 }]);
    expect(row.last_used_at).toBeInstanceOf(Date);
  }, T);

  it('rejects the right prefix with a wrong secret (401)', async () => {
    const { key } = await issueKey();
    const r = await present(sameprefixOtherSecret(key));
    expectRejected(r);
    expect(lookups[0]!.rows).toBe(1); // the candidate was found and its hash checked
  }, T);

  it('rejects a revoked key (is_active false) (401)', async () => {
    const { key, row } = await issueKey();
    row.is_active = false; // as updateApiKey({ isActive: false }) leaves the row
    expectRejected(await present(key));
  }, T);

  it('rejects an expired key (401) and accepts one that has not expired', async () => {
    const past = await issueKey({ expiresAt: new Date(Date.now() - 60_000).toISOString() });
    const future = await issueKey({ expiresAt: new Date(Date.now() + 3_600_000).toISOString() });
    expectRejected(await present(past.key));
    expectAccepted(await present(future.key), future.id);
  }, T);

  it('authenticates both of two keys that share a prefix', async () => {
    const fixedId = Buffer.from('a1b2c3d4', 'hex');
    vi.spyOn(crypto, 'randomBytes').mockImplementation(((n: number, ...rest: unknown[]) =>
      (n === 4 && rest.length === 0 ? Buffer.from(fixedId) : (realRandomBytes as any)(n, ...rest))) as typeof crypto.randomBytes);
    const a = await issueKey();
    const b = await issueKey();
    vi.restoreAllMocks();
    expect(a.row.key_prefix).toBe(b.row.key_prefix);
    expect(a.key).not.toBe(b.key);
    expectAccepted(await present(a.key), a.id); // its row is first of the two
    expectAccepted(await present(b.key), b.id); // its row is second: every candidate is checked
    expect(lookups.map((l) => l.rows)).toEqual([2, 2]);
    expectRejected(await present(sameprefixOtherSecret(b.key)));
  }, T);

  it('rejects a row holding a bcrypt-format hash (401, no throw), and it does not mask a valid key', async () => {
    const { key, id, row } = await issueKey();
    const bcryptRow: Row = { ...row, id: crypto.randomUUID(), key_hash: bcrypt.hashSync(key, 4) };
    const garbageRow: Row = { ...row, id: crypto.randomUUID(), key_hash: 'not-a-hash' };
    // Alone: the bcrypt row, then a malformed hash, each fail closed with the normal message.
    table.length = 0;
    table.push(bcryptRow);
    expectRejected(await present(key));
    table.length = 0;
    table.push(garbageRow);
    expectRejected(await present(key));
    // In front of the valid argon2id row with the same prefix: the valid key is still accepted.
    table.length = 0;
    table.push(garbageRow, bcryptRow, row);
    expectAccepted(await present(key), id);
    expect(lookups.at(-1)!.rows).toBe(3);
  }, T);

  it('fails closed for a row stored with an 8-character prefix', async () => {
    const { key, row } = await issueKey();
    row.key_prefix = key.slice(0, 8);
    expectRejected(await present(key));
  }, T);

  it('regenerateApiKey: the new key authenticates, the old one no longer does', async () => {
    const old = await issueKey();
    const { res, out } = mockRes();
    await regenerateApiKey({ user: USER, params: { id: old.id } } as unknown as Request, res);
    expect(out.status).toBe(200);
    const fresh = out.body.data.key as string;
    expect(fresh).not.toBe(old.key);
    expect(old.row.key_prefix).toBe(fresh.slice(0, PREFIX_WIDTH));
    expect(old.row.key_hash.startsWith('$argon2id$')).toBe(true);
    expectAccepted(await present(fresh), old.id);
    expectRejected(await present(old.key));
  }, T);

  it('logs neither a key nor a hash', async () => {
    const { key, row } = await issueKey();
    await present(key);
    await present(sameprefixOtherSecret(key));
    row.key_hash = 'not-a-hash';
    await present(key);
    const text = JSON.stringify(logged);
    expect(logged.length).toBeGreaterThan(0);
    expect(text).not.toContain(key.slice(PREFIX_WIDTH));
    expect(text).not.toContain('$argon2');
  }, T);
});
