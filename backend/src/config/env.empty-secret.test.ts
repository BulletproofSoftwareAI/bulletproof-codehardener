/**
 * Production refuses to start with an empty JWT signing secret.
 *
 * `JWT_SECRET: z.string().default(...)` applies the default only when the
 * variable is UNSET. `JWT_SECRET=` (an empty line in .env, or an empty secret
 * in an orchestrator) passed through as "", and production started and signed
 * every access and refresh token with the empty string, which anyone can
 * reproduce. Now NODE_ENV=production exits 1 when JWT_SECRET is empty or only
 * whitespace. There is still no length or strength rule: any non-blank value
 * starts (live deployments must keep starting). Development and test are
 * unchanged.
 *
 * The real env.ts is booted per case (vi.resetModules, process.exit stubbed),
 * as in env.placeholders.test.ts.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';

const real = () => `real-${crypto.randomBytes(12).toString('hex')}`;
const KEYS = ['NODE_ENV', 'JWT_SECRET', 'INTERNAL_API_KEY', 'DB_PASSWORD', 'DATABASE_URL', 'CODEHARDENER_DEV_HEADER_AUTH', 'TRUST_PROXY'] as const;
type Key = (typeof KEYS)[number];
let saved: Partial<Record<Key, string | undefined>>;

class ProcessExitCalled extends Error {
  constructor(public code: number | undefined) { super(`process.exit(${String(code)})`); }
}

beforeEach(() => {
  saved = {};
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  vi.resetModules();
});

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  vi.restoreAllMocks();
  vi.resetModules();
});

async function boot(values: Partial<Record<Key, string>>) {
  for (const [k, v] of Object.entries(values)) process.env[k] = v;
  const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => { throw new ProcessExitCalled(code); }) as never);
  const errors: string[] = [];
  const errSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(a.join(' ')); });
  try {
    const env = await import('./env.js');
    return { ok: true as const, env };
  } catch (e) {
    if (e instanceof ProcessExitCalled) return { ok: false as const, code: e.code, message: errors.join('\n') };
    throw e;
  } finally {
    exitSpy.mockRestore();
    errSpy.mockRestore();
  }
}

const others = () => ({ INTERNAL_API_KEY: real(), DB_PASSWORD: real() });
const BLANK: Array<[string, string]> = [['empty', ''], ['one space', ' '], ['spaces', '   '], ['tab and newline', '\t\n'], ['CR LF', '\r\n']];

describe('JWT_SECRET empty or whitespace', () => {
  it.each(BLANK)('NODE_ENV=production with JWT_SECRET %s refuses to start (exit 1, names it)', async (_label, value) => {
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: value, ...others() });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.code).toBe(1);
    expect(r.message).toContain('[FATAL] JWT_SECRET is empty');
  });

  it.each(BLANK.flatMap(([l, v]) => [['development', l, v], ['test', l, v]]))(
    'NODE_ENV=%s with JWT_SECRET %s still starts (unchanged)',
    async (nodeEnv, _label, value) => {
      const r = await boot({ NODE_ENV: nodeEnv, JWT_SECRET: value, ...others() });
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.env.env.JWT_SECRET).toBe(value);
    },
  );

  it('NODE_ENV unset (development by default) with an empty JWT_SECRET still starts', async () => {
    const r = await boot({ JWT_SECRET: '', ...others() });
    expect(r.ok).toBe(true);
  });

  it('NODE_ENV=production with a one-character secret starts: there is no length check', async () => {
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: 'x', ...others() });
    expect(r.ok).toBe(true);
  });

  it('NODE_ENV=production with a secret that has surrounding spaces starts (only an all-blank value is refused)', async () => {
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: `  ${real()} `, ...others() });
    expect(r.ok).toBe(true);
  });

  it('the pure check: blank values are empty, anything else is not', async () => {
    const { jwtSecretIsBlank } = (await import('./env.js')) as { jwtSecretIsBlank?: (v: string) => boolean };
    expect(typeof jwtSecretIsBlank).toBe('function');
    for (const [, v] of BLANK) expect(jwtSecretIsBlank!(v)).toBe(true);
    for (const v of ['x', ' x ', 'dev-secret-change-in-production']) expect(jwtSecretIsBlank!(v)).toBe(false);
  });
});
