import { isIP } from 'node:net';

/**
 * Express `trust proxy` value derived from TRUST_PROXY.
 *
 * `false`  : no proxy is trusted; req.ip is the TCP peer and X-Forwarded-For is
 *            ignored. The default, and what docker-compose.yml uses (clients reach
 *            the published port directly).
 * number N : the N nearest hops are proxies (docker-compose.prod.yml sets 1 for the
 *            documented nginx in front of the backend); req.ip is the address the
 *            outermost trusted proxy saw, so a client cannot choose it by sending
 *            its own X-Forwarded-For.
 * string[] : exactly these peer addresses / CIDR ranges are proxies.
 *
 * `true` (trust every hop) is refused: it makes req.ip the left-most
 * X-Forwarded-For entry, which any client writes itself, so every per-address
 * rate limit could be sidestepped by changing a header.
 */
export type TrustProxySetting = false | number | string[];

const MAX_HOPS = 10;

function validAddressOrRange(entry: string): boolean {
  const slash = entry.indexOf('/');
  if (slash === -1) return isIP(entry) !== 0;
  const addr = entry.slice(0, slash);
  const bits = entry.slice(slash + 1);
  const family = isIP(addr);
  if (family === 0 || !/^\d{1,3}$/.test(bits)) return false;
  const n = Number(bits);
  return family === 4 ? n <= 32 : n <= 128;
}

export function parseTrustProxy(raw: string | undefined): TrustProxySetting {
  const value = (raw ?? '').trim();
  if (value === '' || value === '0' || value === 'false') return false;
  if (/^\d+$/.test(value)) {
    const hops = Number(value);
    if (hops >= 1 && hops <= MAX_HOPS) return hops;
    throw new Error(`TRUST_PROXY=${value}: a hop count must be between 1 and ${MAX_HOPS}`);
  }
  const entries = value.split(',').map((e) => e.trim()).filter((e) => e !== '');
  const bad = entries.filter((e) => !validAddressOrRange(e));
  if (entries.length === 0 || bad.length > 0) {
    throw new Error(
      `TRUST_PROXY=${value}: expected 0, a hop count (1-${MAX_HOPS}) or a comma-separated list of ` +
      `IP addresses / CIDR ranges` + (bad.length > 0 ? ` (not an address or range: ${bad.join(', ')})` : '')
    );
  }
  return entries;
}

/**
 * Apply the setting to an Express app (app.ts calls this before any middleware,
 * so every rate limiter sees the resolved client address). Never `true`.
 */
export function applyTrustProxy(app: { set(name: string, value: unknown): unknown }, setting: TrustProxySetting): void {
  if ((setting as unknown) === true) {
    throw new Error('trust proxy must not be true: any client could choose its own address');
  }
  app.set('trust proxy', setting);
}
