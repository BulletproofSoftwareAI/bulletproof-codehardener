import { lookup } from 'node:dns/promises';
import net from 'node:net';

/**
 * SSRF protection for outbound requests to user-supplied URLs.
 *
 * Webhook targets are registered by users and then fetched by the backend, so
 * without a check a user can point one at an internal service — container
 * networking, a database admin port, or cloud metadata on 169.254.169.254 —
 * and use this server as a proxy into the private network.
 */

const BLOCKED_V4 = [
  { net: '127.0.0.0', bits: 8 },    // loopback
  { net: '10.0.0.0', bits: 8 },     // RFC1918
  { net: '172.16.0.0', bits: 12 },  // RFC1918
  { net: '192.168.0.0', bits: 16 }, // RFC1918
  { net: '169.254.0.0', bits: 16 }, // link-local / cloud metadata
  { net: '0.0.0.0', bits: 8 },      // "this" network
  { net: '100.64.0.0', bits: 10 },  // carrier-grade NAT
];

function ipv4ToInt(ip: string): number {
  return ip.split('.').reduce((acc, oct) => (acc << 8) + Number(oct), 0) >>> 0;
}

function isBlockedV4(ip: string): boolean {
  const addr = ipv4ToInt(ip);
  return BLOCKED_V4.some(({ net: base, bits }) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (addr & mask) === (ipv4ToInt(base) & mask);
  });
}

/**
 * Extract the embedded IPv4 address of an IPv4-mapped IPv6 address
 * (`::ffff:0:0/96`), in ANY of its spellings, or null if it is not one.
 *
 * ── WHY THIS IS NOT A SINGLE REGEX FOR `::ffff:a.b.c.d` ──────────────────────
 * That is what it used to be, and it did not fire on the form that actually
 * arrives. `assertPublicUrl` reads `url.hostname`, and the WHATWG URL parser
 * NORMALISES an IPv6 literal, rewriting the embedded dotted quad into hextets:
 *
 *   new URL('http://[::ffff:169.254.169.254]/').hostname === '[::ffff:a9fe:a9fe]'
 *   new URL('http://[::ffff:192.168.1.1]/').hostname     === '[::ffff:c0a8:101]'
 *
 * So the dotted-quad regex never matched, `isBlockedV6` returned false, and
 * `http://[::ffff:169.254.169.254]/latest/meta-data/` was ALLOWED straight
 * through to cloud metadata — the exact request this module exists to refuse.
 * Registering that as a webhook target was enough to reach it.
 *
 * Found by the property test in `ssrfGuard.fuzz.test.ts`, which shrank to
 * `["::ffff:192.168.1.1", "http"]` on its first run.
 *
 * Every spelling is handled by expanding the address to eight hextets and
 * testing the `::ffff:0:0/96` prefix, rather than by adding a second regex for
 * the one other form that happens to be known today.
 */
function mappedV4(ip: string): string | null {
  const v = ip.toLowerCase();
  if (!v.includes(':')) return null;

  // A trailing dotted quad is legal in any IPv6 text form; convert it to two
  // hextets first so the rest of the function only deals with hextets.
  let text = v;
  const dotted = text.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) {
    const parts = dotted[1].split('.').map(Number);
    if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = ((parts[0] << 8) | parts[1]).toString(16);
    const lo = ((parts[2] << 8) | parts[3]).toString(16);
    text = `${text.slice(0, -dotted[1].length)}${hi}:${lo}`;
  }

  // Expand `::` into the run of zero hextets it stands for.
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 ? (halves[1] ? halves[1].split(':') : []) : [];
  let hextets: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    hextets = [...head, ...Array(fill).fill('0'), ...tail];
  } else {
    hextets = head;
  }
  if (hextets.length !== 8) return null;

  const words = hextets.map((h) => (/^[0-9a-f]{1,4}$/.test(h) ? parseInt(h, 16) : NaN));
  if (words.some(Number.isNaN)) return null;

  // ::ffff:0:0/96 — the first five hextets zero, the sixth 0xffff.
  if (words.slice(0, 5).some((w) => w !== 0) || words[5] !== 0xffff) return null;

  const hi = words[6];
  const lo = words[7];
  return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
}

function isBlockedV6(ip: string): boolean {
  const v = ip.toLowerCase();
  if (v === '::1' || v === '::') return true;          // loopback / unspecified
  if (v.startsWith('fe80')) return true;                // link-local
  if (v.startsWith('fc') || v.startsWith('fd')) return true; // unique local
  // IPv4-mapped — judge on the embedded v4 address, in every spelling.
  const mapped = mappedV4(v);
  if (mapped) return isBlockedV4(mapped);
  return false;
}

export class SsrfBlockedError extends Error {}

/**
 * Throws SsrfBlockedError unless `rawUrl` is an http(s) URL that resolves
 * only to public addresses.
 */
export async function assertPublicUrl(rawUrl: string): Promise<URL> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SsrfBlockedError(`invalid URL: ${rawUrl}`);
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SsrfBlockedError(`blocked scheme: ${url.protocol}`);
  }

  const host = url.hostname.replace(/^\[|\]$/g, '');

  // A literal IP needs no DNS round trip.
  if (net.isIP(host)) {
    const blocked = net.isIPv4(host) ? isBlockedV4(host) : isBlockedV6(host);
    if (blocked) throw new SsrfBlockedError(`blocked address: ${host}`);
    return url;
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookup(host, { all: true });
  } catch {
    throw new SsrfBlockedError(`DNS resolution failed for ${host}`);
  }

  // Every answer must be public: one internal record is enough to abuse.
  for (const { address, family } of records) {
    const blocked = family === 4 ? isBlockedV4(address) : isBlockedV6(address);
    if (blocked) {
      throw new SsrfBlockedError(`${host} resolves to internal address ${address}`);
    }
  }
  return url;
}
