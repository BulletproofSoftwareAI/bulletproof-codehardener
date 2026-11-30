import pino, { type LoggerOptions } from 'pino';
import { env, isDev } from '../config/env.js';
import { redactSecrets } from '../services/scanners/redact-secrets.js';
import { redactUrlUserinfo } from '../services/scanners/scrub-diagnostic.js';

/**
 * ═══════════════════════════════════════════════════════════════════════════
 * REQ-SB-SEC-028 (Tier-C) — THE LOG-SERIALIZATION CHOKEPOINT
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * `docs/BRD-scanner-blindness.md:614`: "`redactSecrets` MUST be applied to stdout,
 * stderr and retained raw output before persistence, reporting **or logging**".
 *
 * ── THE MEASURED CHANNEL ────────────────────────────────────────────────────
 * ~80 scanner catch blocks are shaped exactly like `gitleaks.ts:143`:
 *
 *     } catch (error) {
 *       logger.error({ error }, 'Gitleaks scan failed');
 *
 * `req-sb-sec-028-log-surface.test.ts`'s header measures that a PLAIN
 * `new Error('boom')` under a non-`err` key renders `"error":{}`, because
 * `message` and `stack` are own but NON-ENUMERABLE. That measurement is correct
 * and it is also why this leak went unnoticed: it does not generalise. A
 * `promisify(exec)` rejection is not a plain Error. Node attaches
 * `code`, `killed`, `signal`, `cmd`, `stdout` and `stderr` as OWN ENUMERABLE
 * properties, so `JSON.stringify` — pino's path for any key without a
 * serializer — emits every one of them:
 *
 *     {"level":50,"error":{"code":1,"killed":false,"signal":null,
 *      "cmd":"npm audit --registry=https://user:hunter2@npm.internal …",
 *      "stdout":"…","stderr":"npm ERR! …//registry.npmjs.org/:_authToken=npm_xxx"},
 *      "name":"scanner-npm-audit","msg":"npm audit scan failed"}
 *
 * Live channels this closes: npm/.npmrc `_authToken` in npm's own stderr,
 * registry passwords in docker/skopeo argv, and gitleaks' stderr — which is,
 * definitionally, secret material.
 *
 * ── WHY ONE SERIALIZER AND NOT 80 EDITS ─────────────────────────────────────
 * Editing 80 catch blocks is whack-a-mole with a 100% relapse rate: the 81st
 * scanner is written by copying the 80th. A serializer is registered ONCE and
 * covers every present and future site, including sites in dependencies that
 * log through this logger. Both keys are registered: `error` (what the scanner
 * sites use) and `err` (pino's own `errorKey`, which is what `logger.error(e)`
 * and the six `{ err }` sites in middleware/db/billing use, and whose DEFAULT
 * pino serializer also copies own-enumerable props).
 *
 * ── COST ────────────────────────────────────────────────────────────────────
 * Redaction runs ONLY inside this serializer — never on `msg`, never on
 * ordinary string fields, never on a log line without an `error`/`err` key. So
 * the hot path is untouched. Worst case for one error record: at most five
 * `redactSecrets` passes (name, message, stack, stdout, stderr), each over at
 * most {@link SANITIZE_LIMIT} = 64 KB — the module's own perf arm measures
 * ~90 ms for a 100 KB pathological input, so the ceiling is a few tens of
 * milliseconds, on a path that has already failed. Fields above that budget are
 * not sanitized at all; they are replaced (see {@link scrubString}).
 *
 * ── DISCLOSED RESIDUALS ─────────────────────────────────────────────────────
 *  1. pino applies serializers to TOP-LEVEL keys only. An Error nested inside
 *     another object (`logger.error({ ctx: { error } })`) is not covered. No
 *     such site exists today; a serializer cannot reach one if it appears.
 *  2. This governs the LOG limb only. `ScannerResult.error` (e.g.
 *     `gitleaks.ts:149`) puts `error.message` — which embeds the argv, see
 *     {@link ARGV_BEARING} — on the PERSISTENCE limb, which is a different
 *     chokepoint and is not fixed here.
 *  3. Best-effort defense-in-depth, not a guarantee: it inherits exactly the
 *     coverage of `redactSecrets`, whose own residuals are documented there.
 */

/**
 * Emitted-string cap, applied AFTER redaction.
 *
 * ORDER IS LOAD-BEARING AND MUST NOT BE SWAPPED FOR SPEED. Truncating first
 * would cut a PEM block off from its `-----END … PRIVATE KEY-----`, the PEM
 * rule would stop matching, and a non-matching redaction rule emits its input
 * VERBATIM — so the first 2000 characters of the key body would ship. Same
 * class of failure for a JWT, a heredoc and a YAML block scalar. Redact the
 * whole string, then cut.
 */
const MAX_FIELD_CHARS = 2000;

/**
 * The largest field this serializer will attempt to sanitize.
 *
 * Needed because {@link MAX_FIELD_CHARS} cannot bound the redaction COST — the
 * cost is set by the raw length, and scanners run `exec` with
 * `maxBuffer: 50 * 1024 * 1024` (gitleaks.ts:56), so `stdout` can legitimately
 * be 50 MB. An unbounded regex pass over 50 MB on the failure path is a
 * self-inflicted stall.
 *
 * Above the budget the field is REPLACED, not truncated-then-redacted — that
 * would be the exact pre-slice hazard {@link MAX_FIELD_CHARS} exists to
 * prevent. Fail closed: the operator loses an oversized dump (of which only
 * 2000 chars would have survived anyway) and learns that it existed.
 */
const SANITIZE_LIMIT = 64 * 1024;

/**
 * Node builds an exec/execFile rejection's message as
 * `` `Command failed: ${cmd}\n${stderr}` ``, and the stack's first line repeats
 * it. So the ARGV — the thing `cmd` is dropped for — is also inside `message`
 * and `stack`. Dropping the `cmd` property while emitting `message` verbatim
 * would close the front door and leave the back door open: a credential
 * embedded mid-argument (`--registry=https://u:p@host`, `-e FOO=bar`) is
 * exactly the shape a key-name-driven regex is worst at.
 *
 * Global, and matched anywhere rather than anchored, because the phrase occurs
 * at position 0 of `message` and after the `Error: ` prefix in `stack`.
 * `[^\n]*` cannot cross a line, so it consumes the command and nothing else.
 */
const ARGV_BEARING = /Command failed: [^\n]*/g;
const ARGV_DROPPED = 'Command failed: [argv dropped — REQ-SB-SEC-028]';

/**
 * Cross-realm-safe Error test. `instanceof` alone is wrong here: the LLM scan
 * loop runs in a `worker_threads` Worker, and this codebase's own scanners
 * marshal errors across boundaries, so an Error can arrive from another realm
 * with a different `Error.prototype`. The brand check catches those; the
 * `instanceof` catches subclasses whose brand a library may have overwritten.
 *
 * Anything that fails BOTH is not an Error and is returned untouched — that
 * passthrough is what keeps the already-correct sites working, e.g.
 * `consent-gate.ts:296` logs `{ err: redacted }` where `redacted` is a STRING
 * that has already been through `redactSecrets`.
 */
function isErrorLike(value: unknown): boolean {
  if (value instanceof Error) return true;
  if (typeof value !== 'object' || value === null) return false;
  return Object.prototype.toString.call(value) === '[object Error]';
}

/**
 * Read one property, tolerating a throwing accessor.
 *
 * Not defensive padding: an error object is frequently NOT one this process
 * authored (a library's error subclass, a proxy, a structured-clone survivor
 * with a lazy getter). A serializer that throws is worse than one that leaks —
 * pino catches nothing here, so the exception propagates out of the `.error()`
 * call and the log line is NEVER WRITTEN. That is the silent-failure class this
 * codebase hunts, manufactured by the control meant to prevent a leak.
 */
function readProp(target: object, key: string): unknown {
  try {
    return (target as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

/** Redact, drop any argv, then cap. Returns undefined for a non-string or an empty string. */
function scrubString(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length === 0) return undefined;
  if (value.length > SANITIZE_LIMIT) {
    return `[DROPPED: ${value.length} chars exceeds the ${SANITIZE_LIMIT}-char sanitization budget]`;
  }
  const redacted = redactSecrets(value).replace(ARGV_BEARING, ARGV_DROPPED);
  if (redacted.length <= MAX_FIELD_CHARS) return redacted;
  return `${redacted.slice(0, MAX_FIELD_CHARS)}… [+${redacted.length - MAX_FIELD_CHARS} chars truncated]`;
}

/**
 * The serializer. An ALLOWLIST — a field absent from the list below is DROPPED,
 * which is what makes this safe against error shapes that do not exist yet.
 *
 *   name    → redacted, capped        (kept: distinguishes ETIMEDOUT from a parse fault)
 *   message → argv-stripped, redacted, capped
 *   stack   → argv-stripped, redacted, capped
 *   code    → verbatim if a number (an exit status carries nothing); redacted if a string
 *   stdout  → redacted, capped
 *   stderr  → redacted, capped
 *   cmd / spawnargs / env / everything else → DROPPED
 *
 * WHY `cmd`/`spawnargs`/`env` ARE DROPPED RATHER THAN REDACTED. `redactSecrets`
 * finds credentials by KEY-NAME shape and by well-known token shape. An argv
 * embeds them mid-string with neither: `--registry=https://user:pw@host`,
 * `-e REGISTRY_PASSWORD=hunter2`, `--password hunter2` (value in the NEXT
 * element, with no operator to anchor on). Redaction cannot be relied on there,
 * and an argv is recoverable from the source anyway — the scanner's identity is
 * already in the log line's `name` and `msg`. Dropping is the only treatment
 * whose failure mode is "operator reads the source" rather than "credential
 * ships to the log aggregator".
 *
 * WHY `stack` IS KEPT, against a strict reading of the field list: the six
 * `{ err }` sites (middleware/errorHandler, db/client, billing.controller) get
 * pino's DEFAULT `err` serializer today, which emits `stack`. Registering `err`
 * here overrides that, so omitting `stack` would silently regress every
 * unhandled-error trace in the API. Its only variable content is the message,
 * scrubbed by the same pass.
 */
export const errorLogSerializer = (value: unknown): unknown => {
  try {
    // Constraint: non-Error values pass through UNCHANGED. Strings, numbers,
    // already-redacted text, plain objects — none of them are this hook's
    // business, and rewriting them would break call sites that pre-redact.
    if (!isErrorLike(value)) return value;

    const err = value as object;
    const out: Record<string, unknown> = {};

    const name = scrubString(readProp(err, 'name'));
    if (name !== undefined) out.name = name;

    const message = scrubString(readProp(err, 'message'));
    if (message !== undefined) out.message = message;

    const code = readProp(err, 'code');
    if (typeof code === 'number') out.code = code;
    else {
      const codeText = scrubString(code);
      if (codeText !== undefined) out.code = codeText;
    }

    const stdout = scrubString(readProp(err, 'stdout'));
    if (stdout !== undefined) out.stdout = stdout;

    const stderr = scrubString(readProp(err, 'stderr'));
    if (stderr !== undefined) out.stderr = stderr;

    const stack = scrubString(readProp(err, 'stack'));
    if (stack !== undefined) out.stack = stack;

    return out;
  } catch {
    // Unreachable by design (every property read is already guarded), kept
    // because "unreachable" is a claim about today's code. The cost of being
    // wrong is a SUPPRESSED LOG LINE, not a bad one.
    return { name: 'Error', message: '[log serializer failed to sanitize this error]' };
  }
};

/** Strips URL userinfo from a string; anything else passes through untouched. */
export const urlLogSerializer = (value: unknown): unknown => redactUrlUserinfo(value);

/**
 * Exported as ONE object, and `logger` is built from it, so that a test
 * constructing its own destination-bound pino gets the production serializer
 * REGISTRATION and not just the production serializer FUNCTION. Deleting the
 * `serializers` key below therefore turns the log-surface arms red, which is
 * the property that makes them a real guard rather than a test of a function
 * nobody wired up.
 */
export const LOGGER_OPTIONS: LoggerOptions = {
  level: env.LOG_LEVEL,
  serializers: {
    error: errorLogSerializer,
    err: errorLogSerializer,
    // DAST target URLs are logged under these keys by ~a dozen scanners (zap,
    // nuclei, pa11y, backstop, gatling, keploy, target-health, the pipeline's
    // reachability probe). A project whose DAST context reaches staging as
    // `https://user:pass@host` wrote that credential to every log line
    // (gate (e) round 9). Registered once here rather than at each call site.
    targetUrl: urlLogSerializer,
    loginUrl: urlLogSerializer,
  },
  transport: isDev
    ? {
        target: 'pino-pretty',
        options: {
          colorize: true,
          translateTime: 'SYS:standard',
          ignore: 'pid,hostname',
        },
      }
    : undefined,
};

export const logger = pino(LOGGER_OPTIONS);

export const createLogger = (name: string) => logger.child({ name });
