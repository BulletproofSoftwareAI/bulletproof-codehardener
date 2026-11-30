/**
 * The server name a TLS client asks for, read from the first bytes it sends.
 *
 * Why the egress proxy needs it: `CONNECT registry.npmjs.org:443` only says where the
 * TCP connection goes. The package indexes sit behind shared content networks, and the
 * site such a network serves is chosen by the server name inside the TLS handshake, not
 * by the address. Without this check a step could open a tunnel "to the npm registry"
 * and ask the same network for any other site it hosts. The proxy therefore reads the
 * ClientHello and forwards only when its server name is the host that was allowed
 * (egress-proxy.ts). Nothing is decrypted: the server name is sent in the clear.
 *
 * This is a parser of untrusted bytes. It reads only what it needs, never past the
 * lengths it was given, and answers `invalid` for anything that is not a ClientHello
 * with exactly one host name.
 */

export type ServerNameResult =
  | { state: 'need-more' }
  | { state: 'name'; name: string }
  | { state: 'invalid'; why: string };

/** A ClientHello larger than this is refused (real ones are under 4 KiB, post-quantum key shares included). */
export const MAX_CLIENT_HELLO = 64 * 1024;

const invalid = (why: string): ServerNameResult => ({ state: 'invalid', why });

/** Join the handshake bytes of the leading TLS records: the ClientHello may be split across records. */
function handshakeBytes(buf: Buffer): { data: Buffer; complete: boolean } | { error: string } {
  const parts: Buffer[] = [];
  let have = 0;
  let need: number | null = null;
  let at = 0;
  for (;;) {
    if (need !== null && have >= need) return { data: Buffer.concat(parts), complete: true };
    if (buf.length - at < 5) return { data: Buffer.concat(parts), complete: false };
    if (buf[at] !== 0x16) return { error: 'not a TLS handshake record' };
    if (buf[at + 1] !== 0x03) return { error: 'not a TLS record version' };
    const len = buf.readUInt16BE(at + 3);
    if (len === 0 || len > 16384 + 256) return { error: 'TLS record length out of range' };
    if (buf.length - at - 5 < len) return { data: Buffer.concat(parts), complete: false };
    parts.push(buf.subarray(at + 5, at + 5 + len));
    have += len;
    at += 5 + len;
    if (need === null && have >= 4) {
      const head = Buffer.concat(parts);
      if (head[0] !== 0x01) return { error: 'the first handshake message is not a ClientHello' };
      need = 4 + head.readUIntBE(1, 3);
      if (need > MAX_CLIENT_HELLO) return { error: 'ClientHello too large' };
    }
  }
}

/** The one host name in the ClientHello's server_name extension, lower-cased. */
export function clientHelloServerName(buf: Buffer): ServerNameResult {
  if (buf.length > MAX_CLIENT_HELLO + 5 * 8) return invalid('ClientHello too large');
  const hs = handshakeBytes(buf);
  if ('error' in hs) return invalid(hs.error);
  if (!hs.complete) return { state: 'need-more' };
  const b = hs.data.subarray(4, 4 + hs.data.readUIntBE(1, 3));
  let p = 0;
  const take = (n: number): Buffer | null => {
    if (n < 0 || p + n > b.length) return null;
    const out = b.subarray(p, p + n);
    p += n;
    return out;
  };
  /** A field that is a length of `lenBytes` bytes followed by that many bytes. */
  const vec = (lenBytes: 1 | 2): Buffer | null => {
    const l = take(lenBytes);
    return l === null ? null : take(lenBytes === 1 ? l[0] : l.readUInt16BE(0));
  };
  if (take(2) === null || take(32) === null) return invalid('truncated ClientHello');   // version, random
  if (vec(1) === null || vec(2) === null || vec(1) === null) return invalid('truncated ClientHello'); // session id, cipher suites, compression
  const exts = vec(2);
  if (exts === null) return invalid('ClientHello without extensions');
  let q = 0;
  let found: string | null = null;
  while (q < exts.length) {
    if (q + 4 > exts.length) return invalid('truncated extension');
    const type = exts.readUInt16BE(q);
    const len = exts.readUInt16BE(q + 2);
    q += 4;
    if (q + len > exts.length) return invalid('truncated extension');
    if (type === 0) {
      if (found !== null) return invalid('two server_name extensions');
      const e = exts.subarray(q, q + len);
      // server_name_list: 2-byte length, then one entry: type (0 = host_name), 2-byte length, name.
      if (e.length < 5 || e.readUInt16BE(0) !== e.length - 2 || e[2] !== 0) return invalid('malformed server_name');
      const nameLen = e.readUInt16BE(3);
      if (nameLen === 0 || 5 + nameLen !== e.length) return invalid('server_name must hold exactly one host name');
      const name = e.subarray(5).toString('latin1');
      if (!/^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/.test(name)) return invalid('server_name is not a host name');
      found = name.toLowerCase();
    }
    q += len;
  }
  return found === null ? invalid('ClientHello without a server name') : { state: 'name', name: found };
}
