/**
 * Published placeholder credentials are refused at a production start.
 *
 * Until this release env.ts refused only its own two defaults
 * (`JWT_SECRET` / `INTERNAL_API_KEY`). An operator who copied `.env.example` or
 * `backend/.env.example` got a different, equally published `JWT_SECRET`, and
 * every shipped database password, and the backend started with them. Now every
 * placeholder this repository ships (env.ts defaults, compose defaults, both
 * .env.example templates) is refused when NODE_ENV=production, and allowed in
 * development and test. No length or strength rule is added: any other value,
 * of any length, still starts.
 *
 * Three layers: the pure decision (placeholderSecretsInUse), the REAL env.ts
 * booted per case (vi.resetModules, process.exit stubbed), and a drift check that
 * reads the shipped templates and compose files so a new placeholder cannot be
 * added without being refused.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');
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

/** Boot the real env.ts with exactly these variables (others unset). */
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

/** Real values for every checked credential, so only the one under test is a placeholder. */
const realSecrets = () => ({ JWT_SECRET: real(), INTERNAL_API_KEY: real(), DB_PASSWORD: real() });

// The list under test, loaded once (the module is reset per test, the list is constant).
const { PUBLISHED_PLACEHOLDERS, placeholderSecretsInUse } = await import('./env.js');
type Name = keyof typeof PUBLISHED_PLACEHOLDERS;
const CASES: Array<[Name, string]> = (Object.keys(PUBLISHED_PLACEHOLDERS) as Name[])
  .flatMap((name) => PUBLISHED_PLACEHOLDERS[name].map((v) => [name, v] as [Name, string]));

describe('placeholderSecretsInUse (pure)', () => {
  it('has every shipped placeholder (3 JWT_SECRET, 1 INTERNAL_API_KEY, 2 DB_PASSWORD)', () => {
    expect(PUBLISHED_PLACEHOLDERS.JWT_SECRET.length).toBe(3);
    expect(PUBLISHED_PLACEHOLDERS.INTERNAL_API_KEY.length).toBe(1);
    expect(PUBLISHED_PLACEHOLDERS.DB_PASSWORD.length).toBe(2);
  });

  it.each(CASES)('%s = the placeholder %j is reported', (name, value) => {
    expect(placeholderSecretsInUse({ ...realSecrets(), [name]: value })).toEqual([name]);
  });

  it('real values are not reported, whatever their length', () => {
    expect(placeholderSecretsInUse(realSecrets())).toEqual([]);
    expect(placeholderSecretsInUse({ JWT_SECRET: 'x', INTERNAL_API_KEY: 'y', DB_PASSWORD: 'z' })).toEqual([]);
  });

  it('exact match only: a placeholder with extra characters or other casing is not a placeholder', () => {
    const v = PUBLISHED_PLACEHOLDERS.JWT_SECRET[0];
    for (const near of [` ${v}`, `${v} `, `${v}x`, v.toUpperCase(), v.slice(1)]) {
      expect(placeholderSecretsInUse({ ...realSecrets(), JWT_SECRET: near })).toEqual([]);
    }
  });

  it('reports every placeholder at once', () => {
    expect(placeholderSecretsInUse({
      JWT_SECRET: PUBLISHED_PLACEHOLDERS.JWT_SECRET[1],
      INTERNAL_API_KEY: PUBLISHED_PLACEHOLDERS.INTERNAL_API_KEY[0],
      DB_PASSWORD: PUBLISHED_PLACEHOLDERS.DB_PASSWORD[1],
    })).toEqual(['JWT_SECRET', 'INTERNAL_API_KEY', 'DB_PASSWORD']);
  });

  it('an unset DB_PASSWORD is not reported (no shipped deployment leaves it unset)', () => {
    expect(placeholderSecretsInUse({ JWT_SECRET: real(), INTERNAL_API_KEY: real() })).toEqual([]);
  });

  it.each(PUBLISHED_PLACEHOLDERS.DB_PASSWORD.map((v) => [v]))('DATABASE_URL carrying the placeholder password %j is reported', (pw) => {
    const url = `postgresql://codehardener:${encodeURIComponent(pw)}@db:5432/codehardener`;
    expect(placeholderSecretsInUse({ JWT_SECRET: real(), INTERNAL_API_KEY: real(), DATABASE_URL: url }))
      .toEqual(['DATABASE_URL (its password)']);
  });

  it('with DATABASE_URL set, DB_PASSWORD is unused and so not checked; a real URL password passes', () => {
    const url = `postgresql://codehardener:${real()}@db:5432/codehardener`;
    expect(placeholderSecretsInUse({
      JWT_SECRET: real(), INTERNAL_API_KEY: real(), DATABASE_URL: url, DB_PASSWORD: PUBLISHED_PLACEHOLDERS.DB_PASSWORD[0],
    })).toEqual([]);
  });

  it('an unparsable DATABASE_URL is not mistaken for a placeholder', () => {
    expect(placeholderSecretsInUse({ JWT_SECRET: real(), INTERNAL_API_KEY: real(), DATABASE_URL: 'not a url' })).toEqual([]);
  });
});

describe('the real env.ts at boot', () => {
  it.each(CASES)('NODE_ENV=production with %s = %j refuses to start (exit 1, names it)', async (name, value) => {
    const r = await boot({ NODE_ENV: 'production', ...realSecrets(), [name]: value });
    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.code).toBe(1);
    expect(r.message).toContain(`[FATAL] ${name} still set to a published placeholder`);
    expect(r.message).not.toContain(value); // the value itself is not echoed
  });

  it.each(CASES.flatMap(([n, v]) => [['development', n, v], ['test', n, v]] as Array<[string, Name, string]>))(
    'NODE_ENV=%s with %s = %j starts',
    async (nodeEnv, name, value) => {
      const r = await boot({ NODE_ENV: nodeEnv, ...realSecrets(), [name]: value });
      expect(r.ok).toBe(true);
    },
  );

  it('NODE_ENV=production with the env.ts defaults (JWT_SECRET and INTERNAL_API_KEY unset) refuses to start', async () => {
    const r = await boot({ NODE_ENV: 'production', DB_PASSWORD: real() });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message).toContain('JWT_SECRET, INTERNAL_API_KEY still set to a published placeholder');
  });

  it('NODE_ENV=production with DATABASE_URL carrying a placeholder password refuses to start', async () => {
    const pw = PUBLISHED_PLACEHOLDERS.DB_PASSWORD[0];
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: real(), INTERNAL_API_KEY: real(), DATABASE_URL: `postgresql://u:${pw}@db:5432/x` });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message).toContain('DATABASE_URL (its password)');
  });

  it('NODE_ENV=production with real values of any length starts (no length minimum)', async () => {
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: 'short', INTERNAL_API_KEY: 'k', DB_PASSWORD: 'p' });
    expect(r.ok).toBe(true);
  });

  it('NODE_ENV=production with DB_PASSWORD unset starts (the scanner image runs single scans without a database)', async () => {
    const r = await boot({ NODE_ENV: 'production', JWT_SECRET: real(), INTERNAL_API_KEY: real() });
    expect(r.ok).toBe(true);
  });
});

describe('drift: every placeholder the repository ships is in the list', () => {
  const FAMILY: Record<string, Name> = {
    JWT_SECRET: 'JWT_SECRET',
    INTERNAL_API_KEY: 'INTERNAL_API_KEY',
    DB_PASSWORD: 'DB_PASSWORD',
    POSTGRES_PASSWORD: 'DB_PASSWORD', // the same database password, under the Postgres image's name
  };

  /** `NAME=value` lines of a template (only the checked names). */
  function templateValues(rel: string): Array<[Name, string, string]> {
    const out: Array<[Name, string, string]> = [];
    for (const line of read(rel).split('\n')) {
      const m = line.match(/^([A-Z_]+)=(.*)$/);
      if (!m) continue;
      const fam = FAMILY[m[1]!];
      if (fam && m[2]!.trim() !== '') out.push([fam, m[2]!.trim(), `${rel} ${m[1]}`]);
      if (m[1] === 'DATABASE_URL' && m[2]!.trim() !== '') {
        out.push(['DB_PASSWORD', decodeURIComponent(new URL(m[2]!.trim()).password), `${rel} DATABASE_URL password`]);
      }
    }
    return out;
  }

  /** `${NAME:-default}` defaults in a compose file (only the checked names). */
  function composeDefaults(rel: string): Array<[Name, string, string]> {
    const out: Array<[Name, string, string]> = [];
    for (const m of read(rel).matchAll(/\$\{([A-Z_]+):-([^}]*)\}/g)) {
      const fam = FAMILY[m[1]!];
      if (fam) out.push([fam, m[2]!, `${rel} \${${m[1]}:-...}`]);
    }
    return out;
  }

  /** z.string().default('...') of the checked names in env.ts. */
  function envTsDefaults(): Array<[Name, string, string]> {
    const out: Array<[Name, string, string]> = [];
    for (const m of read('backend/src/config/env.ts').matchAll(/^\s*([A-Z_]+): z\.string\(\)\.default\('([^']*)'\)/gm)) {
      const fam = FAMILY[m[1]!];
      if (fam) out.push([fam, m[2]!, `env.ts ${m[1]} default`]);
    }
    return out;
  }

  const shipped = [
    ...templateValues('.env.example'),
    ...templateValues('backend/.env.example'),
    ...composeDefaults('docker-compose.yml'),
    ...composeDefaults('docker-compose.prod.yml'),
    ...composeDefaults('docker-compose.scanner-extended.yml'),
    ...envTsDefaults(),
  ];

  it('found the shipped values (the parsers are not silently empty)', () => {
    const names = new Set(shipped.map(([n]) => n));
    expect(names).toEqual(new Set(['JWT_SECRET', 'INTERNAL_API_KEY', 'DB_PASSWORD']));
    expect(shipped.length).toBeGreaterThanOrEqual(12);
  });

  it.each(shipped.map(([n, v, where]) => [where, n, v]))('%s is refused as a %s placeholder', (_where, name, value) => {
    expect(PUBLISHED_PLACEHOLDERS[name as Name] as readonly string[]).toContain(value);
  });

  // Every other credential the core compose files or the templates name has NO
  // published value: the n8n login password and the DefectDojo keys used to
  // default to published strings that nothing refused. A credential-named
  // `${NAME:-value}` default, or `NAME=value` template line, must be empty or a
  // value the backend refuses. (docker-compose.extended.yml, the optional tool
  // stack, is outside this rule: SECURITY.md §13.2.)
  const CREDENTIAL = /(PASSWORD|SECRET|_KEY|TOKEN)$/;
  const refused = new Set(Object.values(PUBLISHED_PLACEHOLDERS).flat() as string[]);
  it.each(['docker-compose.yml', 'docker-compose.prod.yml', 'docker-compose.scanner-extended.yml'])(
    '%s publishes no default for any other credential',
    (rel) => {
      const offenders: string[] = [];
      for (const m of read(rel).matchAll(/\$\{([A-Z0-9_]+):-([^}]*)\}/g)) {
        if (CREDENTIAL.test(m[1]!) && m[2]!.trim() !== '' && !refused.has(m[2]!)) offenders.push(m[1]!);
      }
      expect(offenders).toEqual([]);
    },
  );
  it.each(['.env.example', 'backend/.env.example'])('%s publishes no value for any other credential', (rel) => {
    const offenders: string[] = [];
    for (const l of read(rel).split('\n')) {
      const m = l.match(/^([A-Z0-9_]+)=(.*)$/);
      if (m && CREDENTIAL.test(m[1]!) && m[2]!.trim() !== '' && !refused.has(m[2]!.trim())) offenders.push(m[1]!);
    }
    expect(offenders).toEqual([]);
  });
  it('the credential rule sees the n8n and DefectDojo names it is about', () => {
    expect(read('docker-compose.yml')).toMatch(/\$\{N8N_PASSWORD:\?/);
    expect(read('docker-compose.yml')).toMatch(/\$\{DD_SECRET_KEY:\?/);
    expect(read('docker-compose.yml')).toMatch(/\$\{DD_AES_KEY:\?/);
    expect(read('.env.example')).toMatch(/^N8N_PASSWORD=$/m);
  });

  it('every listed placeholder is shipped somewhere (no stale entries)', () => {
    for (const [name, value] of CASES) {
      expect(shipped.some(([n, v]) => n === name && v === value), `${name} ${value}`).toBe(true);
    }
  });
});
