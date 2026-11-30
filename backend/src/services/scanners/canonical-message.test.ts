/**
 * REQ-SB-SEC-002 — the canonical signing string is INJECTIVE.
 *
 * This arm needs no bridge, no HTTP and no key. It tests the encoder alone, and it
 * is the arm that would have caught the first revision of the plan, which specified
 * the signing basis only as "the raw body plus a timestamp header".
 *
 * WHY THAT IS NOT ENOUGH. HMAC resists length extension; it does not resist
 * ambiguous field framing. Under naive `timestamp + body` concatenation, a holder of
 * one valid `(ts, body, sig)` can shift a digit across the boundary and obtain a
 * SECOND message with the same signed bytes that the signer never authorised:
 *
 *     ts="1700000001"  body="23…"     ->  "170000000123…"
 *     ts="170000000"   body="123…"    ->  "170000000123…"   <-- same bytes
 *
 * Length-prefixing every field makes the encoding injective, which is the property
 * that closes it. `LP(x) = <8-byte big-endian byteLength> || x`.
 */

import { describe, it, expect } from 'vitest';
import { canonicalMessage } from './claude-bridge-client.js';

const hex = (b: Buffer): string => b.toString('hex');

describe('REQ-SB-SEC-002 — canonical message framing', () => {
  it('THE DIGIT-SHIFT CASE: re-splittable inputs encode differently', () => {
    // Identical under naive concatenation; must differ under length prefixing.
    const a = canonicalMessage('POST', '/v1/complete', '1700000001', '23xyz');
    const b = canonicalMessage('POST', '/v1/complete', '170000000', '123xyz');
    expect(hex(a)).not.toBe(hex(b));
  });

  it('a boundary shift between path and timestamp is not collapsible', () => {
    const a = canonicalMessage('POST', '/v1/complete', '17', 'A');
    const b = canonicalMessage('POST', '/v1/complete1', '7', 'A');
    expect(hex(a)).not.toBe(hex(b));
  });

  it('method and path are covered — a signature is not portable across routes', () => {
    const base = canonicalMessage('POST', '/v1/complete', '1700000000000', '{}');
    expect(hex(canonicalMessage('PUT', '/v1/complete', '1700000000000', '{}'))).not.toBe(hex(base));
    expect(hex(canonicalMessage('POST', '/v1/other', '1700000000000', '{}'))).not.toBe(hex(base));
  });

  it('the scheme version is INSIDE the mac — domain separation for a future v2', () => {
    // A v1 signature must not be replayable into a v2 verifier. Asserted by pinning
    // the literal prefix: if the tag ever moves outside the signed bytes, this fails.
    const m = canonicalMessage('POST', '/p', '1', 'b');
    expect(m.subarray(0, 12).toString('utf8')).toBe('CHBRIDGE-v1\n');
  });

  it('empty fields are still framed, not elided', () => {
    // An empty body must not encode the same as an absent one. Both are length-
    // prefixed, so they differ from any non-empty value at the same position.
    expect(hex(canonicalMessage('POST', '/p', '1', ''))).not.toBe(hex(canonicalMessage('POST', '/p', '1', '0')));
    expect(hex(canonicalMessage('POST', '', '1', 'b'))).not.toBe(hex(canonicalMessage('POST', '/', '1', 'b')));
  });

  it('NON-VACUITY: identical inputs encode identically', () => {
    // Without this, an encoder returning a random value per call would satisfy every
    // arm above while making the signature scheme non-functional.
    const a = canonicalMessage('POST', '/v1/complete', '1700000000000', '{"prompt":"x"}');
    const b = canonicalMessage('POST', '/v1/complete', '1700000000000', '{"prompt":"x"}');
    expect(hex(a)).toBe(hex(b));
  });

  it('multi-byte UTF-8 is length-prefixed by BYTES, not code points', () => {
    // A code-point count would make the framing ambiguous again for non-ASCII
    // bodies, which scan-derived prompts routinely contain.
    const [method, urlPath, ts, body] = ['POST', '/p', '1', 'é'];
    const m = canonicalMessage(method, urlPath, ts, body);
    // Offset DERIVED, not hand-counted: prefix + LP(method) + LP(path) + LP(ts).
    // The first draft hand-counted it and was off by one — the encoder was fine.
    const lp = (v: string) => 8 + Buffer.byteLength(v, 'utf8');
    const at = 'CHBRIDGE-v1\n'.length + lp(method) + lp(urlPath) + lp(ts);
    expect(Number(m.subarray(at, at + 8).readBigUInt64BE()), 'body length is not a BYTE count').toBe(2);
    expect(body.length, 'the test input must actually be multi-byte to be meaningful').toBe(1);
  });
});
