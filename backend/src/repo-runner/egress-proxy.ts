/**
 * The repo-runner's only way out (docs/security/repo-code-isolation.md, "Egress").
 *
 * The runner's network is internal: it has no route to the internet, the host or
 * another Compose network. Dependency installs still need package indexes, so this
 * HTTP proxy, on that network and on one outbound network of its own, forwards to:
 *  - the package indexes in BUILTIN_ALLOW, on port 443 only;
 *  - the exact `host:port` entries the operator lists in REPO_CODE_EGRESS_ALLOW.
 * Everything else gets 403 and a log line naming the host (so the operator can see
 * what a build wanted). A built-in name that resolves to a private, loopback,
 * link-local or metadata address is refused: only an entry the operator wrote
 * themselves may point inside. The connection goes to the address that was checked.
 *
 * A tunnel to a built-in index must also be TLS for that index: the proxy reads the
 * server name in the client's first bytes (tls-sni.ts) and forwards only when it is the
 * host that was allowed. The indexes sit behind shared content networks, where the
 * server name, not the address, chooses the site; without this a tunnel "to the npm
 * registry" could ask that network for any other site it serves. Operator entries are
 * forwarded as they are: the operator named that exact host and port, and it need not
 * be TLS (an application under test).
 */
import * as dns from 'dns';
import * as http from 'http';
import * as net from 'net';
import { clientHelloServerName } from './tls-sni.js';

/** Package indexes the dependency-installing scanners use, port 443. */
export const BUILTIN_ALLOW: readonly string[] = Object.freeze([
  'registry.npmjs.org',
  'pypi.org', 'files.pythonhosted.org',
  'repo.maven.apache.org', 'repo1.maven.org', 'plugins.gradle.org', 'services.gradle.org',
  'rubygems.org', 'index.rubygems.org',
  'repo.packagist.org', 'packagist.org',
  'proxy.golang.org', 'sum.golang.org',
  'crates.io', 'static.crates.io', 'index.crates.io',
]);

export interface AllowEntry { host: string; port: number; operator: boolean }

const HOST = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;

/** `host` or `host:port`, comma-separated. A bare host means port 443. Throws on anything else. */
export function parseAllow(text: string): AllowEntry[] {
  const out: AllowEntry[] = [];
  for (const raw of text.split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^([^:]+)(?::(\d{1,5}))?$/.exec(raw.toLowerCase());
    const port = m && m[2] !== undefined ? Number(m[2]) : 443;
    if (!m || !HOST.test(m[1]) || port < 1 || port > 65535) throw new Error(`REPO_CODE_EGRESS_ALLOW: ${JSON.stringify(raw)} is not host or host:port`);
    out.push({ host: m[1], port, operator: true });
  }
  return out;
}

export function allowList(operatorText: string): AllowEntry[] {
  return [...BUILTIN_ALLOW.map((host) => ({ host, port: 443, operator: false })), ...parseAllow(operatorText)];
}

/** The entry that allows `host:port` exactly (no wildcard, no subdomain), or null. */
export function entryFor(host: string, port: number, allow: readonly AllowEntry[]): AllowEntry | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  return allow.find((e) => e.host === h && e.port === port) ?? null;
}

/** Loopback, private, link-local (cloud metadata), CGNAT, multicast, unspecified: not a public address. */
export function isPrivateAddress(ip: string): boolean {
  const v = net.isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  if (v === 6) {
    const x = ip.toLowerCase();
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(x);
    if (mapped) return isPrivateAddress(mapped[1]);
    return x === '::' || x === '::1' || /^f[cd]/.test(x) || /^fe[89ab]/.test(x) || /^ff/.test(x) || x.startsWith('::ffff:') || x.startsWith('64:ff9b:');
  }
  return true;
}

export type Lookup = (host: string) => Promise<string[]>;
const systemLookup: Lookup = async (host) => (await dns.promises.lookup(host, { all: true })).map((a) => a.address);

export type Decision = { ok: true; address: string; port: number; host: string; operator: boolean } | { ok: false; why: string };

/** How long a client has to send its ClientHello after the tunnel opens. */
export const CLIENT_HELLO_TIMEOUT_MS = 10000;

/** May `host:port` be reached, and at which address. */
export async function decide(host: string, port: number, allow: readonly AllowEntry[], lookup: Lookup = systemLookup): Promise<Decision> {
  const entry = entryFor(host, port, allow);
  if (!entry) return { ok: false, why: 'not on the allow-list' };
  let addresses: string[];
  try { addresses = net.isIP(entry.host) ? [entry.host] : await lookup(entry.host); } catch { return { ok: false, why: 'does not resolve' }; }
  if (addresses.length === 0) return { ok: false, why: 'does not resolve' };
  if (!entry.operator && addresses.some(isPrivateAddress)) return { ok: false, why: 'resolves to a private address' };
  return { ok: true, address: addresses[0], port, host: entry.host, operator: entry.operator };
}

export interface EgressProxy { server: http.Server }

/** Opens the outbound connection of a tunnel. A parameter so a test can stand in for a public address. */
export type Dial = (address: string, port: number) => net.Socket;
const systemDial: Dial = (address, port) => net.connect({ host: address, port });

export function createEgressProxy(allow: readonly AllowEntry[], log: (event: string, detail: Record<string, unknown>) => void, lookup: Lookup = systemLookup, dial: Dial = systemDial): EgressProxy {
  const server = http.createServer((req, res) => {
    // A plain-HTTP request (absolute URL): only an operator entry can match a port other than 443.
    let url: URL;
    try { url = new URL(req.url ?? ''); } catch { res.writeHead(400).end('repo-egress: not a proxy request\n'); return; }
    const port = Number(url.port || 80);
    if (url.protocol !== 'http:') { res.writeHead(400).end('repo-egress: http only on this method; use CONNECT for https\n'); return; }
    void decide(url.hostname, port, allow, lookup).then((d) => {
      if (!d.ok) {
        log('refused', { host: url.hostname, port, why: d.why });
        res.writeHead(403).end(`repo-egress: ${url.hostname}:${port} ${d.why}\n`);
        return;
      }
      const headers = { ...req.headers, host: url.host };
      delete (headers as Record<string, unknown>)['proxy-connection'];
      delete (headers as Record<string, unknown>)['proxy-authorization'];
      const up = http.request({ host: d.address, port: d.port, method: req.method, path: `${url.pathname}${url.search}`, headers }, (r) => {
        res.writeHead(r.statusCode ?? 502, r.headers);
        r.pipe(res);
      });
      up.on('error', () => { if (!res.headersSent) res.writeHead(502); res.end(); });
      req.pipe(up);
    });
  });
  server.on('connect', (req: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    client.on('error', () => { /* the client went away */ });
    const m = /^([^:]+):(\d{1,5})$/.exec(req.url ?? '');
    const refuse = (host: string, port: number, why: string) => {
      log('refused', { host, port, why });
      client.end(`HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nrepo-egress: ${host}:${port} ${why}\n`);
    };
    if (!m) { refuse(String(req.url).slice(0, 100), 0, 'not host:port'); return; }
    const host = m[1];
    const port = Number(m[2]);
    void decide(host, port, allow, lookup).then((d) => {
      if (!d.ok) { refuse(host, port, d.why); return; }
      const up = dial(d.address, d.port);
      up.on('error', () => client.destroy());
      const forward = (first: Buffer) => {
        if (first.length) up.write(first);
        up.pipe(client);
        client.pipe(up);
      };
      up.once('connect', () => {
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (d.operator) { forward(head); return; }
        // A built-in index: nothing reaches it until the client's TLS server name is that index.
        let seen = head;
        const drop = (why: string) => {
          log('refused', { host, port, why });
          client.destroy();
          up.destroy();
        };
        const timer = setTimeout(() => drop('no TLS ClientHello after the tunnel opened'), CLIENT_HELLO_TIMEOUT_MS);
        const check = () => {
          const r = clientHelloServerName(seen);
          if (r.state === 'need-more') return;
          clearTimeout(timer);
          client.off('data', onData);
          if (r.state === 'invalid') { drop(`not TLS for this host: ${r.why}`); return; }
          if (r.name !== d.host) { drop(`TLS server name ${r.name} is not the allowed host`); return; }
          forward(seen);
        };
        const onData = (chunk: Buffer) => { seen = Buffer.concat([seen, chunk]); check(); };
        client.on('data', onData);
        client.once('close', () => clearTimeout(timer));
        check();
      });
      client.on('close', () => up.destroy());
    });
  });
  return { server };
}
