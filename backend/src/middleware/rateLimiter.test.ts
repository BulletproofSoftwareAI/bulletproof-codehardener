/**
 * The general rate limiter's exemption and the client address it counts.
 *
 * Before this release the limiter skipped any address CONTAINING "172." or
 * "192.168." (rateLimiter.ts), so 10.172.0.9, 203.0.172.5 / ::ffff:203.0.172.5
 * and every client reaching the backend through Docker's networks were never
 * limited, and Express's `trust proxy` was unset, so behind a reverse proxy every
 * client was counted as the proxy. Now only exact loopback and the health paths
 * are exempt, and the client address follows TRUST_PROXY (config/trust-proxy.ts).
 *
 * These run the REAL limiter (env defaults: 100 requests per 60 s per address)
 * in a real Express app on 127.0.0.1, with the real authenticate() behind it for
 * the failed-API-key case. The test's own loopback connection is the "proxy" hop
 * when a test trusts it; each test uses its own client addresses because the
 * limiter's store lives as long as the module.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import express from 'express';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';

let lookups = 0;
vi.mock('../db/client.js', () => ({
  db: { execute: async () => { lookups++; return { rows: [] }; } },
  pool: { query: vi.fn(), connect: vi.fn() },
}));
vi.mock('../services/auth.service.js', () => ({ verifyToken: vi.fn(), getUserById: vi.fn() }));
vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

import { rateLimiter, rateLimitExempt, RATE_LIMIT_EXEMPT_ADDRESSES } from './rateLimiter.js';
import { authenticate } from './auth.js';
import { env } from '../config/env.js';
import { applyTrustProxy, parseTrustProxy } from '../config/trust-proxy.js';

const MAX = env.RATE_LIMIT_MAX_REQUESTS;
let servers: Server[] = [];

afterEach(async () => {
  await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
  servers = [];
});

async function start(trustProxy: string): Promise<string> {
  const app = express();
  applyTrustProxy(app, parseTrustProxy(trustProxy));
  app.use(rateLimiter);
  app.get('/ip', (req, res) => { res.json({ ip: req.ip }); });
  app.get('/health', (_req, res) => { res.json({ ok: true }); });
  app.get('/api/v1/scans', authenticate, (_req, res) => { res.json({ ok: true }); });
  const server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  servers.push(server);
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function hit(base: string, path: string, headers: Record<string, string> = {}, n = 1) {
  const statuses: number[] = [];
  let lastBody: any = null;
  for (let i = 0; i < n; i++) {
    const r = await fetch(base + path, { headers: typeof headers === 'function' ? (headers as any)(i) : headers });
    statuses.push(r.status);
    lastBody = await r.json();
  }
  return { statuses, lastBody };
}

const count = (xs: number[], s: number) => xs.filter((x) => x === s).length;

describe('rateLimitExempt (pure)', () => {
  it.each(['127.0.0.1', '::1', '::ffff:127.0.0.1'])('exempts exact loopback %s', (ip) => {
    expect(rateLimitExempt('/api/v1/scans', ip)).toBe(true);
  });

  it.each([
    '10.172.0.9', '203.0.172.5', '::ffff:203.0.172.5', '172.18.0.1', '172.17.0.1', '192.168.65.1',
    '192.168.1.20', '::ffff:192.168.1.20', '10.0.0.1', '127.0.0.2', '127.0.0.1.example', '::ffff:127.0.0.2', '',
  ])('does not exempt %j', (ip) => {
    expect(rateLimitExempt('/api/v1/scans', ip)).toBe(false);
  });

  it('exempts the health paths only', () => {
    for (const p of ['/health', '/live', '/ready']) expect(rateLimitExempt(p, '10.0.0.1')).toBe(true);
    for (const p of ['/healthz', '/health/x', '/api/v1/health']) expect(rateLimitExempt(p, '10.0.0.1')).toBe(false);
  });

  it('the exempt set is exactly the three loopback spellings', () => {
    expect([...RATE_LIMIT_EXEMPT_ADDRESSES].sort()).toEqual(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
  });
});

describe('the real limiter, end to end', () => {
  it.each([
    ['10.172.0.9'],
    ['::ffff:203.0.172.5'],
    ['172.18.0.1'],
    ['192.168.65.1'],
  ])('a client at %s (formerly exempt by substring) is limited after RATE_LIMIT_MAX_REQUESTS', async (client) => {
    // The test connection (127.0.0.1) is the one trusted proxy; it reports the client.
    const base = await start('127.0.0.1');
    const r = await hit(base, '/ip', { 'X-Forwarded-For': client }, MAX + 2);
    expect(r.statuses.slice(0, MAX).every((s) => s === 200)).toBe(true);
    expect(r.statuses.slice(MAX)).toEqual([429, 429]);
    expect(r.lastBody.error.code).toBe('RATE_LIMIT_EXCEEDED');
  }, 60_000);

  it('the counted address is the client the trusted proxy reports (req.ip)', async () => {
    const base = await start('127.0.0.1');
    const r = await hit(base, '/ip', { 'X-Forwarded-For': '198.51.100.7' });
    expect(r.lastBody.ip).toBe('198.51.100.7');
  });

  it('loopback stays exempt (no proxy trusted, direct 127.0.0.1 client)', async () => {
    const base = await start('0');
    const r = await hit(base, '/ip', {}, MAX + 5);
    expect(count(r.statuses, 429)).toBe(0);
    expect(r.lastBody.ip === '127.0.0.1' || r.lastBody.ip === '::ffff:127.0.0.1').toBe(true);
  }, 60_000);

  it('the health paths stay exempt for a limited client', async () => {
    const base = await start('127.0.0.1');
    const r = await hit(base, '/health', { 'X-Forwarded-For': '198.51.100.8' }, MAX + 5);
    expect(count(r.statuses, 429)).toBe(0);
  }, 60_000);

  it('X-Forwarded-For from an untrusted peer does not change the counted address', async () => {
    // Only 10.0.0.1 is a trusted proxy; the test's 127.0.0.1 connection is not.
    const base = await start('10.0.0.1');
    const r = await hit(base, '/ip', { 'X-Forwarded-For': '198.51.100.9' });
    expect(r.lastBody.ip === '127.0.0.1' || r.lastBody.ip === '::ffff:127.0.0.1').toBe(true);
  });

  it('with one trusted hop, a client cannot escape the limit by rotating its own X-Forwarded-For', async () => {
    // What nginx's $proxy_add_x_forwarded_for sends: "<whatever the client sent>, <client>".
    const base = await start('1');
    const statuses: number[] = [];
    for (let i = 0; i < MAX + 2; i++) {
      const r = await fetch(base + '/ip', { headers: { 'X-Forwarded-For': `203.0.113.${i % 250}, 198.51.100.10` } });
      statuses.push(r.status);
      if (i === 0) expect((await r.json()).ip).toBe('198.51.100.10');
      else await r.arrayBuffer();
    }
    expect(statuses.slice(0, MAX).every((s) => s === 200)).toBe(true);
    expect(statuses.slice(MAX)).toEqual([429, 429]);
  }, 60_000);

  it('failed API-key attempts are counted: after the limit, the key lookup (and argon2) no longer runs', async () => {
    const base = await start('127.0.0.1');
    lookups = 0;
    const r = await hit(base, '/api/v1/scans', {
      'X-Forwarded-For': '198.51.100.11',
      Authorization: 'ApiKey ah_00000000_000000000000000000000000000000000000000000000000',
    }, MAX + 3);
    expect(r.statuses.slice(0, MAX).every((s) => s === 401)).toBe(true);
    expect(r.statuses.slice(MAX)).toEqual([429, 429, 429]);
    expect(lookups).toBe(MAX);
  }, 60_000);
});

describe('parseTrustProxy / applyTrustProxy', () => {
  it.each([
    [undefined, false], ['', false], ['0', false], ['false', false], ['1', 1], ['2', 2],
    ['10.0.0.1', ['10.0.0.1']], ['172.18.0.0/16, ::1', ['172.18.0.0/16', '::1']],
  ] as const)('TRUST_PROXY=%j -> %j', (raw, want) => {
    expect(parseTrustProxy(raw as string | undefined)).toEqual(want);
  });

  it.each(['true', 'TRUE', 'yes', '11', '-1', '1.5', 'loopback', 'uniquelocal', '10.0.0.0/33', ',', 'example.com'])(
    'refuses TRUST_PROXY=%j', (raw) => {
      expect(() => parseTrustProxy(raw)).toThrow(/TRUST_PROXY/);
    });

  it('applyTrustProxy never sets true', () => {
    const set = vi.fn();
    expect(() => applyTrustProxy({ set }, true as never)).toThrow(/must not be true/);
    expect(set).not.toHaveBeenCalled();
    applyTrustProxy({ set }, 1);
    expect(set).toHaveBeenCalledWith('trust proxy', 1);
  });

  it('app.ts applies the configured TRUST_PROXY before any middleware', async () => {
    const { readFileSync } = await import('node:fs');
    const src = readFileSync(new URL('../app.ts', import.meta.url), 'utf8');
    const apply = src.indexOf('applyTrustProxy(app, trustProxy);');
    expect(apply).toBeGreaterThan(-1);
    expect(src.indexOf('app.use(')).toBeGreaterThan(apply);
    expect(src.match(/trust proxy/g)?.length ?? 0).toBeLessThanOrEqual(1); // no second, direct app.set
  });
});
