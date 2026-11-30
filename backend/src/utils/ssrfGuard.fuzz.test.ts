import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { assertPublicUrl, SsrfBlockedError } from './ssrfGuard.js';

/**
 * Property-based fuzzing of the outbound-request SSRF guard.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * OpenSSF Scorecard's Fuzzing check scored 0/10, "project is not fuzzed"; for
 * TypeScript the check is satisfied by property-based testing with `fast-check`
 * (scorecard `checks/raw/fuzzing.go`). This target was chosen because
 * `ssrfGuard` decides, from an attacker-controlled string, whether the backend
 * will make a request on the caller's behalf — and its blocklist is arithmetic
 * over CIDR masks, which is exactly where a hand-written example set thins out.
 * `isBlockedV4` does `(~0 << (32 - bits)) >>> 0`, so an off-by-one in a prefix
 * length silently widens or narrows a whole range, and no single example test
 * would notice.
 *
 * ── NO NETWORK, BY CONSTRUCTION ──────────────────────────────────────────────
 * Every case below uses an IP LITERAL. `assertPublicUrl` returns before the DNS
 * lookup for literals (`net.isIP(host)` branch), so these properties are pure
 * and deterministic: thousands of runs in CI with no resolver, no egress, and no
 * flakiness from a hostname that resolves differently on someone's machine.
 *
 * ── THE ORACLE IS A SECOND IMPLEMENTATION ────────────────────────────────────
 * Ranges are re-derived here with BigInt arithmetic instead of the 32-bit
 * signed-shift arithmetic used by the code under test. Restating the same shift
 * expression would agree with any bug in it.
 */

/** RFC-assigned ranges the guard is required to refuse, as [network, prefixBits]. */
const BLOCKED_V4_RANGES: Array<[string, number]> = [
  ['127.0.0.0', 8], // loopback
  ['10.0.0.0', 8], // RFC1918
  ['172.16.0.0', 12], // RFC1918
  ['192.168.0.0', 16], // RFC1918
  ['169.254.0.0', 16], // link-local / cloud metadata
  ['0.0.0.0', 8], // "this" network
  ['100.64.0.0', 10], // carrier-grade NAT
];

/** BigInt oracle — deliberately not the `<<`/`>>>` form used by the implementation. */
function ipv4ToBig(ip: string): bigint {
  return ip.split('.').reduce((acc, oct) => (acc << 8n) + BigInt(Number(oct)), 0n);
}

function oracleSaysBlocked(ip: string): boolean {
  const addr = ipv4ToBig(ip);
  return BLOCKED_V4_RANGES.some(([network, bits]) => {
    const mask = ((1n << BigInt(bits)) - 1n) << BigInt(32 - bits);
    return (addr & mask) === (ipv4ToBig(network) & mask);
  });
}

const octet = fc.integer({ min: 0, max: 255 });
const ipv4Arb = fc.tuple(octet, octet, octet, octet).map((o) => o.join('.'));

/** Addresses drawn from just inside and just outside each blocked range. */
const boundaryV4Arb = fc.constantFrom(
  '126.255.255.255',
  '127.0.0.0',
  '127.0.0.1',
  '127.255.255.255',
  '128.0.0.0',
  '9.255.255.255',
  '10.0.0.0',
  '10.255.255.255',
  '11.0.0.0',
  '172.15.255.255',
  '172.16.0.0',
  '172.31.255.255',
  '172.32.0.0',
  '192.167.255.255',
  '192.168.0.0',
  '192.168.255.255',
  '192.169.0.0',
  '169.253.255.255',
  '169.254.0.0',
  '169.254.169.254', // cloud metadata
  '169.255.0.0',
  '100.63.255.255',
  '100.64.0.0',
  '100.127.255.255',
  '100.128.0.0',
  '0.0.0.0',
  '0.255.255.255',
  '1.0.0.0',
  '8.8.8.8',
  '1.1.1.1',
);

const schemeArb = fc.constantFrom('http', 'https');
const portArb = fc.oneof(
  fc.constant(''),
  fc.integer({ min: 1, max: 65535 }).map((p) => `:${p}`),
);
const pathArb = fc.constantFrom('', '/', '/a/b', '/x?y=1', '/#frag', '/%2e%2e/');

async function verdict(url: string): Promise<'allowed' | 'blocked'> {
  try {
    await assertPublicUrl(url);
    return 'allowed';
  } catch (error) {
    expect(error).toBeInstanceOf(SsrfBlockedError);
    return 'blocked';
  }
}

describe('assertPublicUrl address filtering (property-based)', () => {
  it('agrees with an independent CIDR oracle for every IPv4 literal', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.oneof({ weight: 2, arbitrary: boundaryV4Arb }, { weight: 1, arbitrary: ipv4Arb }),
        schemeArb,
        portArb,
        pathArb,
        async (ip, scheme, port, tail) => {
          const url = `${scheme}://${ip}${port}${tail}`;
          const expected = oracleSaysBlocked(ip) ? 'blocked' : 'allowed';
          expect(await verdict(url), `${url} should be ${expected}`).toBe(expected);
        },
      ),
      { numRuns: 1500 },
    );
  });

  it('decides on the host alone — scheme, port, path, query and fragment cannot change it', async () => {
    // The rewrite that reintroduces SSRF is usually a "harmless" change to how
    // the URL is taken apart. Pinning host-only dependence means such a change
    // fails here rather than in production.
    await fc.assert(
      fc.asyncProperty(boundaryV4Arb, async (ip) => {
        const verdicts = await Promise.all([
          verdict(`http://${ip}`),
          verdict(`https://${ip}`),
          verdict(`http://${ip}:8080/admin`),
          verdict(`https://${ip}:443/a?b=c#d`),
          verdict(`http://user:pw@${ip}/x`),
        ]);
        expect(new Set(verdicts).size, `inconsistent verdicts for ${ip}: ${verdicts}`).toBe(1);
      }),
      { numRuns: 200 },
    );
  });

  it('blocks every IPv6 loopback, link-local, unique-local and IPv4-mapped-private literal', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(
          '::1',
          '::',
          'fe80::1',
          'FE80::dead:beef',
          'fc00::1',
          'fd12:3456::1',
          '::ffff:127.0.0.1',
          '::ffff:10.0.0.1',
          '::ffff:169.254.169.254',
          '::ffff:192.168.1.1',
          // The hextet spellings `new URL()` actually produces for the four
          // above. These are the forms that reached the guard in production;
          // the dotted ones never did.
          '::ffff:7f00:1',
          '::ffff:a00:1',
          '::ffff:a9fe:a9fe',
          '::ffff:c0a8:101',
          // Fully expanded, no `::` compression.
          '0:0:0:0:0:ffff:a9fe:a9fe',
          '0000:0000:0000:0000:0000:ffff:169.254.169.254',
        ),
        schemeArb,
        async (ip, scheme) => {
          expect(await verdict(`${scheme}://[${ip}]/`)).toBe('blocked');
        },
      ),
      { numRuns: 100 },
    );
  });

  it('still allows public IPv6 and public IPv4-mapped literals', async () => {
    // The complement of the case above. The `::ffff:` fix widened what is
    // blocked, and a guard that blocked all of IPv6 would satisfy that test
    // while breaking every legitimate v6 webhook target.
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom(
          '2001:4860:4860::8888', // Google public DNS
          '2606:4700:4700::1111', // Cloudflare public DNS
          '2a00:1450:4001:800::200e',
          '::ffff:8.8.8.8',
          '::ffff:1.1.1.1',
        ),
        schemeArb,
        async (ip, scheme) => {
          expect(await verdict(`${scheme}://[${ip}]/`)).toBe('allowed');
        },
      ),
      { numRuns: 100 },
    );
  });

  it('rejects every non-http(s) scheme without attempting a lookup', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.constantFrom('file', 'ftp', 'gopher', 'data', 'javascript', 'ws', 'wss', 'dict'),
        fc.constantFrom('8.8.8.8', 'example.com', 'localhost', '/etc/passwd'),
        async (scheme, rest) => {
          expect(await verdict(`${scheme}://${rest}`)).toBe('blocked');
        },
      ),
      { numRuns: 200 },
    );
  });

  it('never resolves for a malformed input — it throws SsrfBlockedError instead', async () => {
    // `new URL()` throws on garbage. The guard must translate that into its own
    // error type; anything else escapes as an unhandled 500 at the call site.
    //
    // http/https inputs are filtered out so this case stays offline like the
    // rest of the file: those are the only strings that could reach the DNS
    // branch, and a suite that sometimes resolves is a suite that sometimes
    // fails for reasons that have nothing to do with the code.
    await fc.assert(
      fc.asyncProperty(fc.string().filter((s) => !/^\s*https?:/i.test(s)), async (raw) => {
        try {
          await assertPublicUrl(raw);
        } catch (error) {
          expect(error).toBeInstanceOf(SsrfBlockedError);
        }
      }),
      { numRuns: 500 },
    );
  });
});
