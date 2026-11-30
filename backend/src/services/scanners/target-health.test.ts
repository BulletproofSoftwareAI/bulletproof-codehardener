import { describe, it, expect, vi, beforeEach, afterEach, beforeAll, afterAll } from 'vitest';
import http from 'node:http';
import https from 'node:https';
import { generateKeyPairSync, sign } from 'node:crypto';
import type net from 'node:net';
import { checkTargetHealth, probeTarget } from './target-health.js';

// The real fetch, kept for the bad-port control before the global stub below.
const realFetch = globalThis.fetch;
// Mock fetch globally (checkTargetHealth still uses fetch)
const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

beforeEach(() => {
  mockFetch.mockReset();
});

describe('checkTargetHealth', () => {
  it('returns true for 200 response', async () => {
    mockFetch.mockResolvedValue({ ok: true, status: 200 });
    const result = await checkTargetHealth('http://localhost:3000');
    expect(result).toBe(true);
  });

  it('returns true for 301 redirect', async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 301 });
    const result = await checkTargetHealth('http://localhost:3000');
    expect(result).toBe(true);
  });

  it('returns false for connection refused', async () => {
    mockFetch.mockRejectedValue(new Error('fetch failed'));
    const result = await checkTargetHealth('http://localhost:9999');
    expect(result).toBe(false);
  });

  it('returns false for 500 error', async () => {
    mockFetch.mockResolvedValue({ ok: false, status: 500 });
    const result = await checkTargetHealth('http://localhost:3000');
    expect(result).toBe(false);
  });

  it('respects custom timeout', async () => {
    vi.useFakeTimers();
    mockFetch.mockImplementation(() => new Promise(() => {})); // never resolves
    const resultPromise = checkTargetHealth('http://localhost:3000', 100);
    await vi.advanceTimersByTimeAsync(150);
    const result = await resultPromise;
    expect(result).toBe(false);
    vi.useRealTimers();
  });
});

/**
 * A throwaway self-signed certificate for a loopback https server, built here
 * (DER by hand, ECDSA P-256) so no key is committed and no openssl is needed.
 */
function selfSignedCert(): { key: string; cert: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const len = (n: number) => (n < 0x80 ? Buffer.from([n]) : n < 0x100 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
  const tlv = (tag: number, ...parts: Buffer[]) => { const c = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag]), len(c.length), c]); };
  const oid = (dotted: string) => {
    const [a, b, ...rest] = dotted.split('.').map(Number);
    const bytes = [a * 40 + b];
    for (const n of rest) {
      const enc = [n & 0x7f];
      for (let v = n >> 7; v > 0; v >>= 7) enc.unshift((v & 0x7f) | 0x80);
      bytes.push(...enc);
    }
    return tlv(0x06, Buffer.from(bytes));
  };
  const name = tlv(0x30, tlv(0x31, tlv(0x30, oid('2.5.4.3'), tlv(0x0c, Buffer.from('localhost')))));
  const ecdsaSha256 = tlv(0x30, oid('1.2.840.10045.4.3.2'));
  const utc = (d: Date) => tlv(0x17, Buffer.from(`${d.toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`));
  const now = Date.now();
  const tbs = tlv(0x30,
    tlv(0xa0, tlv(0x02, Buffer.from([2]))), // v3
    tlv(0x02, Buffer.from([0x01, 0x23, 0x45, 0x67])),
    ecdsaSha256,
    name,
    tlv(0x30, utc(new Date(now - 3600_000)), utc(new Date(now + 86400_000))),
    name,
    publicKey.export({ type: 'spki', format: 'der' }) as Buffer);
  const sig = sign('sha256', tbs, privateKey);
  const der = tlv(0x30, tbs, ecdsaSha256, tlv(0x03, Buffer.from([0]), sig));
  const b64 = der.toString('base64').replace(/.{1,64}/g, '$&\n');
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, cert: `-----BEGIN CERTIFICATE-----\n${b64}-----END CERTIFICATE-----\n` };
}

describe('probeTarget (reachability for the DAST gate), real loopback servers', () => {
  // Ports undici's fetch refuses as WHATWG "bad ports". The probe must not.
  const BAD_PORTS = [6666, 6667, 6668, 6669, 6665, 6000, 10080, 5060, 5061];
  type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;
  const servers: http.Server[] = [];
  // The real fetch in this block, so a probe that went back to fetch would
  // meet the real "bad port" refusal, not the mock.
  beforeAll(() => { vi.stubGlobal('fetch', realFetch); });
  afterAll(() => { vi.stubGlobal('fetch', mockFetch); });
  const listen = (handler: Handler, port = 0) => new Promise<number>((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.once('error', reject);
    srv.listen(port, '127.0.0.1', () => { servers.push(srv); resolve((srv.address() as net.AddressInfo).port); });
  });
  afterEach(async () => { await Promise.all(servers.splice(0).map((s) => new Promise((r) => { s.closeAllConnections?.(); s.close(() => r(null)); }))); });
  beforeEach(() => { vi.useRealTimers(); });

  it('a live server on a fetch "bad port" is reachable', async () => {
    let port = 0;
    for (const p of BAD_PORTS) { try { port = await listen((_q, r) => { r.writeHead(200); r.end('ok'); }, p); break; } catch { /* in use: next */ } }
    expect(port, 'no bad port was free to bind').not.toBe(0);
    // Control: fetch itself refuses this port, which is the defect being fixed.
    await expect(realFetch(`http://127.0.0.1:${port}/`)).rejects.toThrow(/fetch failed|bad port/);
    expect(await probeTarget(`http://127.0.0.1:${port}/`)).toEqual({ answered: true, status: 200 });
  });

  it('any HTTP answer counts, 4xx and 5xx included', async () => {
    for (const status of [200, 301, 401, 404, 500]) {
      const port = await listen((_q, r) => { r.writeHead(status); r.end(); });
      expect(await probeTarget(`http://127.0.0.1:${port}/`)).toEqual({ answered: true, status });
    }
  });

  it('a closed port is not answered, with the error code', async () => {
    const port = await listen(() => {});
    await new Promise((r) => servers.pop()!.close(() => r(null)));
    expect(await probeTarget(`http://127.0.0.1:${port}/`)).toEqual({ answered: false, error: 'ECONNREFUSED' });
  });

  it('a server that drops HEAD but answers GET is reachable', async () => {
    const methods: string[] = [];
    const port = await listen((q, r) => { methods.push(q.method ?? ''); if (q.method === 'HEAD') { q.socket.destroy(); return; } r.writeHead(200); r.end(); });
    expect(await probeTarget(`http://127.0.0.1:${port}/`)).toEqual({ answered: true, status: 200 });
    expect(methods).toEqual(['HEAD', 'GET']);
  });

  it('a server that accepts and never answers is not answered (timeout)', async () => {
    const port = await listen(() => { /* hang */ });
    expect(await probeTarget(`http://127.0.0.1:${port}/`, 300)).toEqual({ answered: false, error: 'timed out' });
  });

  it('an https target with a self-signed certificate answers (TLS, not verified: the question is reachability)', async () => {
    const tls = selfSignedCert();
    const srv = https.createServer(tls, (_q, r) => { r.writeHead(204); r.end(); });
    const port = await new Promise<number>((resolve) => srv.listen(0, '127.0.0.1', () => resolve((srv.address() as net.AddressInfo).port)));
    try {
      // Controls: the certificate really is self-signed (a verifying client refuses
      // it) and the server really speaks TLS only (plain http gets no HTTP answer).
      await expect(new Promise((resolve, reject) => {
        https.get(`https://127.0.0.1:${port}/`, resolve).on('error', reject);
      })).rejects.toThrow(/self[- ]signed|unable to verify/i);
      expect((await probeTarget(`http://127.0.0.1:${port}/`, 1000)).answered).toBe(false);
      expect(await probeTarget(`https://127.0.0.1:${port}/`)).toEqual({ answered: true, status: 204 });
    } finally {
      srv.closeAllConnections?.();
      await new Promise((r) => srv.close(() => r(null)));
    }
  });

  it('an unparsable URL or a non-http scheme is not answered', async () => {
    expect((await probeTarget('not a url')).answered).toBe(false);
    expect(await probeTarget('ftp://127.0.0.1/')).toEqual({ answered: false, error: 'unsupported scheme ftp:' });
  });
});
