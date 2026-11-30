/**
 * ─── REQ-SB-SEC-028 (Tier-C) — THE Error-SHAPED LOG LIMB ─────────────────────
 *
 * `req-sb-sec-028-log-surface.test.ts` arms the STRING-shaped limb: a caller that
 * redacts before it logs. Its header measures that a PLAIN `new Error('boom')`
 * under a non-`err` key renders `"error":{}` and therefore leaks nothing.
 *
 * That measurement is correct and DOES NOT GENERALISE, which is the gap this file
 * exists to close. A `promisify(exec)` rejection is not a plain Error: Node attaches
 * `code`, `killed`, `signal`, `cmd`, `stdout` and `stderr` as OWN ENUMERABLE
 * properties, so `JSON.stringify` — pino's path for any key without a serializer —
 * emits every one of them. ~80 scanner catch blocks are shaped
 * `logger.error({ error }, '<tool> scan failed')`, so that was a live channel for
 * npm/.npmrc `_authToken`s, registry passwords in docker argv, and gitleaks' own
 * stderr.
 *
 * ── WHAT THIS FILE ASSERTS ON ────────────────────────────────────────────────
 * The RENDERED NDJSON of a pino built from the PRODUCTION options object
 * (`LOGGER_OPTIONS`, spread verbatim), not from a hand-rolled config and not from
 * `errorLogSerializer` called directly. Calling the function directly would pass
 * even if nobody had registered it — the registration IS the fix. Deleting the
 * `serializers` key from `utils/logger.ts` turns arm 1 red.
 *
 * Every secret below is synthetic.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import pino from 'pino';

vi.mock('../config/env.js', () => ({
  env: { LOG_LEVEL: 'trace', NODE_ENV: 'test' },
  isDev: false,
}));

const { LOGGER_OPTIONS } = await import('./logger.js');

/** The secret in the subprocess's stderr — the gitleaks/npm-audit shape. */
const STDERR_SECRET = 'SECRETVALUE1234';
/** The secret in the argv array — the docker/skopeo registry-login shape. */
const ARGV_SECRET = 'hunter2';
/** The secret in the command line Node copies into `message` AND `stack`. */
const CMD_SECRET = 'sw0rdf1sh';

const lines: string[] = [];
const capture = { write: (s: string) => { lines.push(s); } };

/**
 * Production configuration, production serializers, captured destination.
 * `transport` is forced off because a pino transport is a worker thread with its
 * own destination and would bypass the capture; production resolves it to
 * `undefined` outside dev anyway.
 */
const log = pino({ ...LOGGER_OPTIONS, level: 'trace', transport: undefined }, capture);

/**
 * The SAME destination with NO serializers — i.e. the logger as it shipped before
 * this requirement. Used only by the non-vacuity arm, to measure the leak rather
 * than assert its absence against a harness that could never have shown it.
 */
const unprotected = pino({ level: 'trace' }, capture);

/** The rendered `error` field of the single line written by the arm. */
function loggedError(): Record<string, unknown> {
  expect(lines, 'expected exactly one log line').toHaveLength(1);
  return JSON.parse(lines[0]).error as Record<string, unknown>;
}

/**
 * An `exec` rejection exactly as Node constructs one: `message` is
 * `` `Command failed: ${cmd}\n${stderr}` ``, and `cmd`/`spawnargs`/`stdout`/
 * `stderr`/`code`/`killed`/`signal` are attached as own ENUMERABLE properties.
 * That enumerability is the whole defect — it is what `JSON.stringify` walks.
 */
function execRejection(overrides: Record<string, unknown> = {}): Error {
  const cmd = `docker login -u ci -p ${CMD_SECRET} registry.internal`;
  const stderr = `Error response from daemon: TOKEN=${STDERR_SECRET}`;
  return Object.assign(new Error(`Command failed: ${cmd}\n${stderr}`), {
    code: 1,
    killed: false,
    signal: null,
    cmd,
    spawnargs: ['-e', `REGISTRY_PASSWORD=${ARGV_SECRET}`],
    stdout: '',
    stderr,
    ...overrides,
  });
}

beforeEach(() => { lines.length = 0; });

describe('errorLogSerializer — exec rejections (REQ-SB-SEC-028 Tier-C)', () => {
  it('non-vacuity: WITHOUT the serializer the same error leaks argv, stdout and stderr', () => {
    // Pins the leak this requirement measured. Without this arm, every assertion
    // below could pass because the shape never carried anything in the first place.
    unprotected.error({ error: execRejection() }, 'Docker scan failed');

    const line = lines[0];
    expect(line, 'the pre-fix logger did not leak — the arms below would be vacuous')
      .toContain(STDERR_SECRET);
    expect(line).toContain(ARGV_SECRET);
    expect(line).toContain(CMD_SECRET);
    expect(line).toContain('spawnargs');
  });

  it('redacts stderr and DROPS spawnargs/cmd through the production logger', () => {
    log.error({ error: execRejection() }, 'Docker scan failed');

    const line = lines[0];
    const err = loggedError();

    // ── the three secrets, none of which may reach the rendered line ──────────
    expect(line, 'the subprocess stderr secret reached a log line').not.toContain(STDERR_SECRET);
    expect(line, 'the argv secret reached a log line').not.toContain(ARGV_SECRET);
    expect(line, 'the command-line secret reached a log line').not.toContain(CMD_SECRET);

    // ── stderr: REDACTED, not dropped. An operator must still see what failed. ─
    expect(err.stderr).toBe('Error response from daemon: TOKEN=[REDACTED]');

    // ── argv: DROPPED ENTIRELY, both properties. Redaction is key-name- and
    //    token-shape-driven, and an argv embeds credentials mid-string with
    //    neither, so dropping is the only safe treatment. ────────────────────────
    expect(err).not.toHaveProperty('spawnargs');
    expect(err).not.toHaveProperty('cmd');

    // ── and the copy of the argv that Node buries inside `message`. Dropping
    //    `cmd` while emitting `message` verbatim would close the front door only. ─
    expect(err.message).toContain('Command failed: [argv dropped');
    expect(err.message).toContain('Error response from daemon: TOKEN=[REDACTED]');

    // ── the allowlist is exactly this, and nothing arrives by accident ─────────
    expect(Object.keys(err).sort()).toEqual(['code', 'message', 'name', 'stack', 'stderr']);
    expect(err.code).toBe(1);
    expect(err.name).toBe('Error');

    // The diagnostic survives: this is a redaction, not a suppression.
    expect(line).toContain('Docker scan failed');
  });

  it('scrubs `stack`, which repeats the command line after the `Error: ` prefix', () => {
    log.error({ error: execRejection() }, 'Docker scan failed');

    const stack = loggedError().stack as string;
    expect(stack).toContain('Command failed: [argv dropped');
    expect(stack).not.toContain(CMD_SECRET);
    // Kept rather than dropped: the six `{ err }` sites in middleware/db/billing
    // get pino's DEFAULT err serializer today, which emits `stack`. Registering
    // `err` overrides that, so omitting it would silently regress every
    // unhandled-error trace in the API.
    expect(stack).toMatch(/at /);
  });

  it('redacts BEFORE truncating — a PEM body whose END marker sits past the cap', () => {
    // THE ORDERING ARM. Truncate-then-redact would cut this block off from its
    // `-----END … PRIVATE KEY-----`, the PEM rule would stop matching, and a
    // non-matching redaction rule emits its input VERBATIM — so the first 2000
    // characters of the key body would ship. Same class of failure for a JWT, a
    // heredoc and a YAML block scalar.
    const body = `MIIEow${'B'.repeat(2500)}`;
    const stderr = `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----`;
    log.error({ error: execRejection({ stderr, cmd: 'x', spawnargs: [] }) }, 'Scan failed');

    const err = loggedError();
    expect(err.stderr).toBe('[REDACTED]');
    expect(lines[0], 'the private-key body survived truncation-before-redaction')
      .not.toContain('BBBB');
  });

  it('truncates what survives redaction, and says so', () => {
    const stderr = `TOKEN=${STDERR_SECRET}\n${'A'.repeat(3000)}`;
    log.error({ error: execRejection({ stderr }) }, 'Scan failed');

    const out = loggedError().stderr as string;
    expect(out.startsWith('TOKEN=[REDACTED]')).toBe(true);
    expect(out).toContain('chars truncated');
    expect(lines[0]).not.toContain(STDERR_SECRET);
  });

  it('fails CLOSED on a field above the sanitization budget rather than pre-slicing it', () => {
    // Scanners run `exec` with `maxBuffer: 50 * 1024 * 1024` (gitleaks.ts:56), so a
    // 50 MB stdout is legitimate. An unbounded regex pass over it on the failure
    // path is a self-inflicted stall; a pre-slice is the PEM hazard above. So the
    // field is replaced.
    const stderr = `TOKEN=${STDERR_SECRET}\n${'A'.repeat(70 * 1024)}`;
    log.error({ error: execRejection({ stderr }) }, 'Scan failed');

    const out = loggedError().stderr as string;
    expect(out).toMatch(/^\[DROPPED: \d+ chars exceeds the \d+-char sanitization budget\]$/);
    expect(lines[0]).not.toContain(STDERR_SECRET);
  });

  it('covers the `err` key too — pino\'s own errorKey, used by middleware and db', () => {
    log.error({ err: execRejection() }, 'Unhandled error');
    expect(lines[0]).not.toContain(ARGV_SECRET);
    expect(JSON.parse(lines[0]).err).not.toHaveProperty('spawnargs');
  });

  it('covers `logger.error(err)` with the error as the FIRST argument', () => {
    // pino hoists a bare Error onto its `errorKey` (default `err`), so this path
    // also runs through the serializer rather than around it.
    log.error(execRejection(), 'Unhandled error');
    expect(lines[0]).not.toContain(ARGV_SECRET);
    expect(lines[0]).not.toContain(STDERR_SECRET);
  });
});

describe('errorLogSerializer — non-Error values pass through UNCHANGED', () => {
  it('leaves a string exactly as the caller wrote it', () => {
    // Load-bearing, not a nicety: `consent-gate.ts:296` logs `{ err: redacted }`
    // where `redacted` is a STRING already through `redactSecrets`, and the four
    // stage arms in req-sb-sec-028-log-surface.test.ts assert on caller-redacted
    // strings. Rewriting them here would change what those arms measure.
    log.warn({ error: 'consent lookup failed: TOKEN=[REDACTED]' }, 'probe');
    expect(JSON.parse(lines[0]).error).toBe('consent lookup failed: TOKEN=[REDACTED]');
  });

  it('leaves an UNREDACTED string alone too — this hook is not the string limb', () => {
    // Deliberate and disclosed. The caller-side redaction obligation is a separate
    // control with its own arms; if this hook silently covered for it, those arms
    // would go green against callers that had stopped redacting.
    log.warn({ error: `raw TOKEN=${STDERR_SECRET}` }, 'probe');
    expect(lines[0]).toContain(STDERR_SECRET);
  });

  it('leaves a plain object, a number and null alone', () => {
    log.warn({ error: { status: 500, detail: 'upstream' } }, 'probe');
    expect(JSON.parse(lines[0]).error).toEqual({ status: 500, detail: 'upstream' });

    lines.length = 0;
    log.warn({ error: 42 }, 'probe');
    expect(JSON.parse(lines[0]).error).toBe(42);

    lines.length = 0;
    log.warn({ error: null }, 'probe');
    expect(JSON.parse(lines[0]).error).toBeNull();
  });
});

describe('errorLogSerializer — never throws, so a log line is never suppressed', () => {
  it('survives hostile accessors on every field it reads', () => {
    // A serializer exception propagates out of the `.error()` call and the line is
    // NEVER WRITTEN — the silent-failure class this codebase hunts, manufactured by
    // the control meant to prevent a leak. Error objects routinely come from
    // elsewhere (a library subclass, a proxy, a structured-clone survivor with a
    // lazy getter), so this is a real shape, not a contrivance.
    const hostile = new Error('placeholder');
    for (const key of ['message', 'stack', 'stderr', 'stdout', 'code', 'name']) {
      Object.defineProperty(hostile, key, {
        configurable: true,
        enumerable: true,
        get() { throw new Error(`hostile getter: ${key}`); },
      });
    }

    expect(() => log.error({ error: hostile }, 'Scanner failed')).not.toThrow();

    // The line was still WRITTEN — that is the property under test. The fields it
    // could not read are absent rather than fabricated.
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('Scanner failed');
    expect(JSON.parse(lines[0]).error).toEqual({});
  });

  it('survives an error-shaped object with no own properties at all', () => {
    const bare = Object.create(Error.prototype) as Error;
    expect(() => log.error({ error: bare }, 'Scanner failed')).not.toThrow();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain('Scanner failed');
  });

  it('treats a cross-realm Error as an Error, not as a passthrough object', () => {
    // `instanceof` alone is wrong here: the LLM scan loop runs in a
    // `worker_threads` Worker, so an Error can arrive with a different
    // `Error.prototype`. A passthrough would `JSON.stringify` it — i.e. leak.
    const crossRealm = { message: 'Command failed: x', stderr: `TOKEN=${STDERR_SECRET}` };
    Object.defineProperty(crossRealm, Symbol.toStringTag, { value: 'Error' });
    expect(Object.prototype.toString.call(crossRealm)).toBe('[object Error]');

    log.error({ error: crossRealm }, 'Scanner failed');
    expect(lines[0]).not.toContain(STDERR_SECRET);
    expect(JSON.parse(lines[0]).error.stderr).toBe('TOKEN=[REDACTED]');
  });
});

describe('targetUrl / loginUrl log fields — URL userinfo is stripped (gate (e) round 9)', () => {
  // pa11y.ts, nuclei.ts, zap.ts, backstop.ts, gatling.ts, keploy.ts, target-health.ts
  // and the pipeline's reachability probe all log the DAST target under these keys,
  // and a context reached as `https://user:pass@host` wrote the credential to every
  // line. Registered once in LOGGER_OPTIONS, so this arm goes red if the key is removed.
  const CRED_URL = 'https://admin:EXAMPLEpw@staging.example/app';

  it('non-vacuity: WITHOUT the serializer the credential reaches the line', () => {
    unprotected.info({ targetUrl: CRED_URL }, 'Running ZAP baseline scan');
    expect(lines[0]).toContain('EXAMPLEpw');
  });

  it('strips it through the production logger, keeping the host', () => {
    log.info({ targetUrl: CRED_URL, loginUrl: CRED_URL }, 'Running ZAP baseline scan');
    const line = JSON.parse(lines[0]);
    expect(lines[0]).not.toContain('EXAMPLEpw');
    expect(line.targetUrl).toBe('https://[REDACTED]@staging.example/app');
    expect(line.loginUrl).toBe('https://[REDACTED]@staging.example/app');
  });

  it('a plain URL and a null pass through unchanged', () => {
    log.info({ targetUrl: 'https://staging.example/', loginUrl: null }, 'x');
    const line = JSON.parse(lines[0]);
    expect(line.targetUrl).toBe('https://staging.example/');
    expect(line.loginUrl).toBeNull();
  });
});
