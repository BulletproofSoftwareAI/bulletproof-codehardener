/**
 * The repo-runner's egress proxy (egress-proxy.ts): only allow-listed host:port pairs,
 * and no built-in name that resolves to an inside address.
 */
import { describe, it, expect, afterEach } from 'vitest';
import * as http from 'node:http';
import * as net from 'node:net';
import * as tls from 'node:tls';
import type { AddressInfo } from 'node:net';
import { BUILTIN_ALLOW, allowList, createEgressProxy, decide, entryFor, isPrivateAddress, parseAllow, type Dial } from './egress-proxy.js';

const servers: Array<{ close(cb?: () => void): unknown }> = [];
afterEach(async () => { await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => { s.close(() => r()); }))); });
const listen = (s: net.Server | http.Server): Promise<number> => new Promise((r) => { servers.push(s); s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)); });

/** One request line through the proxy; resolves with the first response line and anything after the headers. */
function viaProxy(proxyPort: number, request: string, thenSend = ''): Promise<{ status: string; rest: string }> {
  return new Promise((resolve, reject) => {
    const c = net.connect(proxyPort, '127.0.0.1');
    let buf = '';
    let sent = false;
    c.on('error', reject);
    c.on('data', (d) => {
      buf += d.toString('utf8');
      if (!sent && thenSend && buf.includes('\r\n\r\n') && buf.startsWith('HTTP/1.1 200')) { sent = true; c.write(thenSend); }
    });
    c.on('close', () => resolve({ status: buf.split('\r\n')[0] ?? '', rest: buf.slice(buf.indexOf('\r\n\r\n') + 4) }));
    c.write(request);
    setTimeout(() => c.destroy(), 1500);
  });
}

describe('the allow-list', () => {
  it('the built-in entries are package indexes on 443, and only an exact host:port matches', () => {
    const allow = allowList('');
    expect(allow.map((e) => e.host).sort()).toEqual([...BUILTIN_ALLOW].sort());
    expect(allow.every((e) => e.port === 443 && !e.operator)).toBe(true);
    expect(entryFor('registry.npmjs.org', 443, allow)).not.toBeNull();
    expect(entryFor('REGISTRY.npmjs.org.', 443, allow)).not.toBeNull();
    for (const [h, p] of [['registry.npmjs.org', 80], ['evil.registry.npmjs.org', 443], ['registry.npmjs.org.evil.test', 443], ['postgres', 5432], ['redis', 6379], ['backend', 4000], ['llm-runner', 7010], ['169.254.169.254', 80], ['host.docker.internal', 5432]] as const) {
      expect(entryFor(h, p, allow), `${h}:${p}`).toBeNull();
    }
  });

  it('operator entries are exact host or host:port; anything else refuses to start', () => {
    expect(parseAllow(' app.example.test:3000, mirror.example.test ')).toEqual([
      { host: 'app.example.test', port: 3000, operator: true }, { host: 'mirror.example.test', port: 443, operator: true },
    ]);
    for (const bad of ['*.example.test', 'http://x', 'a:b', 'x:70000', 'a b', '-x']) expect(() => parseAllow(bad), bad).toThrow(/REPO_CODE_EGRESS_ALLOW/);
  });

  it('knows an inside address', () => {
    for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.65.2', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1', 'not-an-ip']) {
      expect(isPrivateAddress(ip), ip).toBe(true);
    }
    for (const ip of ['104.16.0.35', '151.101.0.223', '172.32.0.1', '2606:4700::6810:23']) expect(isPrivateAddress(ip), ip).toBe(false);
  });
});

describe('decide', () => {
  const allow = allowList('app.internal.test:3000');
  it('a host that is not listed is refused without being resolved', async () => {
    let looked = 0;
    const d = await decide('postgres', 5432, allow, async () => { looked++; return ['172.18.0.2']; });
    expect(d).toEqual({ ok: false, why: 'not on the allow-list' });
    expect(looked).toBe(0);
  });

  it('a built-in name that resolves to an inside address is refused (a poisoned or rebound name)', async () => {
    expect(await decide('pypi.org', 443, allow, async () => ['151.101.0.223', '10.0.0.5'])).toEqual({ ok: false, why: 'resolves to a private address' });
    expect(await decide('pypi.org', 443, allow, async () => ['169.254.169.254'])).toMatchObject({ ok: false });
    expect(await decide('pypi.org', 443, allow, async () => ['151.101.0.223'])).toEqual({ ok: true, address: '151.101.0.223', port: 443, host: 'pypi.org', operator: false });
  });

  it('only an entry the operator wrote may point inside, and only at its exact port', async () => {
    const inside = async () => ['192.168.65.2'];
    expect(await decide('app.internal.test', 3000, allow, inside)).toEqual({ ok: true, address: '192.168.65.2', port: 3000, host: 'app.internal.test', operator: true });
    expect(await decide('app.internal.test', 5432, allow, inside)).toMatchObject({ ok: false, why: 'not on the allow-list' });
  });
});

describe('the proxy', () => {
  it('CONNECT to an allowed host:port is tunnelled; to anything else it answers 403 and opens nothing', async () => {
    let hits = 0;
    const upstream = net.createServer((s) => { hits++; s.on('data', (d) => s.end(`echo:${d.toString()}`)); s.on('error', () => undefined); });
    const upPort = await listen(upstream);
    const other = net.createServer((s) => { hits += 100; s.end(); });
    const otherPort = await listen(other);
    const log: Array<Record<string, unknown>> = [];
    const proxy = createEgressProxy(parseAllow(`127.0.0.1:${upPort}`), (event, detail) => log.push({ event, ...detail }));
    const pPort = await listen(proxy.server);

    const ok = await viaProxy(pPort, `CONNECT 127.0.0.1:${upPort} HTTP/1.1\r\nHost: x\r\n\r\n`, 'ping');
    expect(ok.status).toBe('HTTP/1.1 200 Connection Established');
    expect(ok.rest).toBe('echo:ping');

    const no = await viaProxy(pPort, `CONNECT 127.0.0.1:${otherPort} HTTP/1.1\r\nHost: x\r\n\r\n`);
    expect(no.status).toBe('HTTP/1.1 403 Forbidden');
    const meta = await viaProxy(pPort, 'CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: x\r\n\r\n');
    expect(meta.status).toBe('HTTP/1.1 403 Forbidden');
    expect(hits).toBe(1);
    expect(log.filter((l) => l.event === 'refused').map((l) => l.host)).toEqual(['127.0.0.1', '169.254.169.254']);
  });

  it('a plain HTTP request is forwarded only to an allowed host:port', async () => {
    const upstream = http.createServer((req, res) => { res.end(`path=${req.url}`); });
    const upPort = await listen(upstream);
    const proxy = createEgressProxy(parseAllow(`127.0.0.1:${upPort}`), () => undefined);
    const pPort = await listen(proxy.server);
    const ok = await viaProxy(pPort, `GET http://127.0.0.1:${upPort}/a?b=1 HTTP/1.1\r\nHost: 127.0.0.1:${upPort}\r\nConnection: close\r\n\r\n`);
    expect(ok.status).toBe('HTTP/1.1 200 OK');
    expect(ok.rest).toContain('path=/a?b=1');
    const no = await viaProxy(pPort, 'GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n');
    expect(no.status).toBe('HTTP/1.1 403 Forbidden');
  });
});

/**
 * A tunnel to a built-in index must be TLS for that index. The upstream here is a plain
 * TCP server standing in for the content network the index sits behind: it records the
 * bytes that reached it. `dial` sends the checked public address to it.
 */
describe('a tunnel to a built-in index carries only TLS for that index', () => {
  const PUBLIC = '104.16.0.35';

  async function setup() {
    const reached: Buffer[] = [];
    const upstream = net.createServer((s) => { s.on('data', (d) => reached.push(d)); s.on('error', () => undefined); });
    const upPort = await listen(upstream);
    const dialled: string[] = [];
    const dial: Dial = (address, port) => { dialled.push(`${address}:${port}`); return net.connect(upPort, '127.0.0.1'); };
    const log: Array<Record<string, unknown>> = [];
    const proxy = createEgressProxy(allowList(''), (event, detail) => log.push({ event, ...detail }), async () => [PUBLIC], dial);
    const pPort = await listen(proxy.server);
    return { reached, dialled, log, pPort };
  }

  /** Open the tunnel, then speak TLS through it asking for `servername`. Resolves when the tunnel closes or after `ms`. */
  function tlsThroughTunnel(pPort: number, connectTo: string, servername: string, ms = 700): Promise<void> {
    return new Promise((resolve) => {
      const c = net.connect(pPort, '127.0.0.1');
      let head = '';
      const onHead = (d: Buffer) => {
        head += d.toString('latin1');
        if (!head.includes('\r\n\r\n')) return;
        c.off('data', onHead);
        if (!head.startsWith('HTTP/1.1 200')) { c.destroy(); return; }
        const t = tls.connect({ socket: c, servername });
        t.on('error', () => undefined);
      };
      c.on('data', onHead);
      c.on('error', () => undefined);
      c.on('close', () => resolve());
      c.write(`CONNECT ${connectTo} HTTP/1.1\r\nHost: ${connectTo}\r\n\r\n`);
      setTimeout(() => { c.destroy(); resolve(); }, ms);
    });
  }

  it('forwards the handshake when the TLS server name is the allowed host', async () => {
    const t = await setup();
    await tlsThroughTunnel(t.pPort, 'registry.npmjs.org:443', 'registry.npmjs.org');
    expect(t.dialled).toEqual([`${PUBLIC}:443`]);
    const sent = Buffer.concat(t.reached);
    expect(sent[0]).toBe(0x16);
    expect(sent.includes(Buffer.from('registry.npmjs.org'))).toBe(true);
    expect(t.log.filter((l) => l.event === 'refused')).toEqual([]);
  });

  it('another site on the same network: nothing is forwarded and the refusal names it', async () => {
    const t = await setup();
    await tlsThroughTunnel(t.pPort, 'registry.npmjs.org:443', 'attacker.example');
    expect(Buffer.concat(t.reached).length).toBe(0);
    expect(t.log.filter((l) => l.event === 'refused')).toEqual([
      { event: 'refused', host: 'registry.npmjs.org', port: 443, why: 'TLS server name attacker.example is not the allowed host' },
    ]);
  });

  it('bytes that are not TLS: nothing is forwarded', async () => {
    const t = await setup();
    const r = await viaProxy(t.pPort, 'CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: x\r\n\r\n', 'GET /secret HTTP/1.1\r\nHost: attacker.example\r\n\r\n');
    expect(r.status).toBe('HTTP/1.1 200 Connection Established');
    expect(Buffer.concat(t.reached).length).toBe(0);
    expect(t.log.filter((l) => l.event === 'refused').map((l) => String(l.why))).toEqual([expect.stringContaining('not TLS for this host')]);
  });

  it('bytes sent together with the CONNECT request are checked too, not forwarded unseen', async () => {
    const t = await setup();
    await viaProxy(t.pPort, 'CONNECT registry.npmjs.org:443 HTTP/1.1\r\nHost: x\r\n\r\nGET /early HTTP/1.1\r\n\r\n');
    expect(Buffer.concat(t.reached).length).toBe(0);
  });

  it('an operator entry is forwarded as it is (it need not be TLS)', async () => {
    let got = '';
    const upstream = net.createServer((s) => { s.on('data', (d) => { got += d.toString(); s.end('ok'); }); s.on('error', () => undefined); });
    const upPort = await listen(upstream);
    const proxy = createEgressProxy(allowList(`127.0.0.1:${upPort}`), () => undefined);
    const pPort = await listen(proxy.server);
    const r = await viaProxy(pPort, `CONNECT 127.0.0.1:${upPort} HTTP/1.1\r\nHost: x\r\n\r\n`, 'plain text');
    expect(r.rest).toBe('ok');
    expect(got).toBe('plain text');
  });
});
