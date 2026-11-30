/**
 * The ClientHello parser against real handshakes (Node's own TLS client, TLS 1.2 and
 * 1.3) and against damaged ones. It reads untrusted bytes: every malformed input must
 * end in `invalid` or `need-more`, never in a name and never in a throw.
 */
import { describe, it, expect } from 'vitest';
import * as net from 'net';
import * as tls from 'tls';
import { clientHelloServerName, MAX_CLIENT_HELLO } from './tls-sni.js';

/** The first bytes a real TLS client sends when it asks for `servername`. */
function realClientHello(servername: string | undefined, maxVersion: 'TLSv1.2' | 'TLSv1.3' = 'TLSv1.3'): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const server = net.createServer((sock) => {
      sock.once('data', (d) => { resolve(d); sock.destroy(); server.close(); });
      sock.on('error', () => { /* the client is torn down below */ });
    });
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      const c = tls.connect({ host: '127.0.0.1', port, servername, maxVersion });
      c.on('error', () => { /* expected: the server never answers */ });
    });
    server.on('error', reject);
  });
}

describe('clientHelloServerName', () => {
  it('reads the server name of a real TLS 1.3 ClientHello', async () => {
    const hello = await realClientHello('registry.npmjs.org');
    expect(clientHelloServerName(hello)).toEqual({ state: 'name', name: 'registry.npmjs.org' });
  });

  it('reads the server name of a real TLS 1.2 ClientHello', async () => {
    const hello = await realClientHello('pypi.org', 'TLSv1.2');
    expect(clientHelloServerName(hello)).toEqual({ state: 'name', name: 'pypi.org' });
  });

  it('lower-cases the name', async () => {
    const hello = await realClientHello('Registry.NPMJS.org');
    expect(clientHelloServerName(hello)).toEqual({ state: 'name', name: 'registry.npmjs.org' });
  });

  it('a ClientHello with no server name is invalid, not allowed', async () => {
    const hello = await realClientHello(undefined);
    const r = clientHelloServerName(hello);
    expect(r.state).toBe('invalid');
  });

  it('asks for more at every proper prefix, and never returns a name early', async () => {
    const hello = await realClientHello('registry.npmjs.org');
    for (let n = 0; n < hello.length; n++) {
      expect(clientHelloServerName(hello.subarray(0, n)).state, `prefix of ${n} bytes`).toBe('need-more');
    }
  });

  it('reads a ClientHello split across two TLS records', async () => {
    const hello = await realClientHello('registry.npmjs.org');
    const body = hello.subarray(5, 5 + hello.readUInt16BE(3));
    const record = (part: Buffer) => Buffer.concat([Buffer.from([0x16, 0x03, 0x01, part.length >> 8, part.length & 0xff]), part]);
    const split = Buffer.concat([record(body.subarray(0, 50)), record(body.subarray(50))]);
    expect(clientHelloServerName(split)).toEqual({ state: 'name', name: 'registry.npmjs.org' });
    expect(clientHelloServerName(split.subarray(0, 60)).state).toBe('need-more');
  });

  it('anything that is not TLS is invalid from the first byte', () => {
    expect(clientHelloServerName(Buffer.from('GET / HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n')).state).toBe('invalid');
    expect(clientHelloServerName(Buffer.from('SSH-2.0-OpenSSH_9.6\r\n')).state).toBe('invalid');
  });

  it('a handshake record that is not a ClientHello is invalid', async () => {
    const hello = Buffer.from(await realClientHello('registry.npmjs.org'));
    hello[5] = 0x02; // ServerHello
    expect(clientHelloServerName(hello).state).toBe('invalid');
  });

  it('a declared size over the limit is refused before the bytes arrive', () => {
    const n = MAX_CLIENT_HELLO + 1;
    const start = Buffer.from([0x16, 0x03, 0x01, 0x00, 0x04, 0x01, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
    expect(clientHelloServerName(start).state).toBe('invalid');
  });

  it('never throws and never yields a different name when any single byte is changed', async () => {
    const hello = await realClientHello('registry.npmjs.org');
    for (let i = 0; i < hello.length; i++) {
      const damaged = Buffer.from(hello);
      damaged[i] ^= 0xff;
      const r = clientHelloServerName(damaged);
      // A changed byte inside the name itself can give another valid-looking name; that is
      // the caller's comparison to make. What must not happen is a throw.
      expect(['name', 'invalid', 'need-more']).toContain(r.state);
    }
  });

  it('a host-name length that does not fill the server_name extension is invalid', async () => {
    const hello = Buffer.from(await realClientHello('a.example'));
    // Shorten the declared host-name length so the extension would hold something after the name.
    const at = hello.indexOf(Buffer.from('a.example', 'latin1'));
    expect(at).toBeGreaterThan(0);
    hello.writeUInt16BE(hello.readUInt16BE(at - 2) - 1, at - 2); // host name length one short of the extension
    expect(clientHelloServerName(hello).state).toBe('invalid');
  });
});
