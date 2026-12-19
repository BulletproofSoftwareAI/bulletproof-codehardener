import { config } from 'dotenv';
import { z } from 'zod';
import { parseTrustProxy, type TrustProxySetting } from './trust-proxy.js';
import { parseLycheeExcludeHosts } from './lychee-exclude-hosts.js';
// A leaf module (it imports nothing), so it adds no cycle here. A setting's parse error
// echoes the value it rejected; that value is redacted before it reaches the console.
import { redactSecrets } from '../services/scanners/redact-secrets.js';

// Load .env file
config();

/**
 * Compose renders an unset `${VAR:-}` as an EMPTY STRING, not as an absent variable.
 * For an optional setting those must mean the same thing: not configured.
 */
function emptyAsUnset(value: unknown): unknown {
  return typeof value === 'string' && value.trim() === '' ? undefined : value;
}

const envSchema = z.object({
  // Server
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().default(4000),
  HOST: z.string().default('0.0.0.0'),

  // Database
  DATABASE_URL: z.string().optional(),
  DB_HOST: z.string().default('localhost'),
  DB_PORT: z.coerce.number().default(5432),
  DB_NAME: z.string().default('codehardener'),
  DB_USER: z.string().default('codehardener'),
  DB_PASSWORD: z.string().default('codehardener_dev'),

  // Redis
  REDIS_URL: z.string().optional(),
  REDIS_HOST: z.string().default('localhost'),
  REDIS_PORT: z.coerce.number().default(6379),

  // JWT
  JWT_SECRET: z.string().default('dev-secret-change-in-production'),
  JWT_ACCESS_EXPIRES_IN: z.string().default('15m'),
  JWT_REFRESH_EXPIRES_IN: z.string().default('7d'),

  // CORS
  CORS_ORIGIN: z.string().default('http://localhost:3000,http://localhost:3001'),

  // Rate Limiting
  RATE_LIMIT_WINDOW_MS: z.coerce.number().default(60000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().default(100),

  // Reverse proxies in front of the backend whose X-Forwarded-For is believed
  // (Express `trust proxy`). Unset or 0 = none: the client address is the TCP
  // peer, and X-Forwarded-For is ignored. A number N = the N nearest hops; a
  // comma-separated list of IP addresses / CIDR ranges = exactly those peers.
  // Parsed by config/trust-proxy.ts; anything else (including `true`, which
  // would let any client choose its own address) refuses to start.
  TRUST_PROXY: z.string().default('0'),

  // Development-only header login: with this set to exactly "1" (and NODE_ENV
  // not production) the backend accepts an `X-User-Id` header as a login and
  // creates that user on first use. Default off. NODE_ENV=development alone does
  // NOT enable it, and NODE_ENV=production with it set refuses to start.
  CODEHARDENER_DEV_HEADER_AUTH: z.string().optional(),

  // Logging
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),

  // Scanners
  SCANNER_TIMEOUT_MS: z.coerce.number().default(720000),
  SCANNER_MAX_CONCURRENT: z.coerce.number().default(5),
  // Hostnames the link check (lychee) must not request, comma-separated; a
  // hostname also covers its subdomains. Empty = none. Parsed by
  // config/lychee-exclude-hosts.ts: hostnames only, anything else refuses to
  // start. The scan result states how many links this setting left unchecked.
  LYCHEE_EXCLUDE_HOSTS: z.string().default(''),

  // GitHub Integration
  GITHUB_CLIENT_ID: z.string().optional(),
  GITHUB_CLIENT_SECRET: z.string().optional(),
  GITHUB_CALLBACK_URL: z.string().optional(),
  GITHUB_TOKEN_ENCRYPTION_KEY: z.string().optional(), // 64 hex chars (32 bytes)
  GITHUB_WEBHOOK_BASE_URL: z.string().optional(),

  // DefectDojo
  DEFECTDOJO_URL: z.string().default('http://defectdojo:8080'),
  DEFECTDOJO_API_KEY: z.string().optional(),
  DEFECTDOJO_ENABLED: z.coerce.boolean().default(false),

  // n8n
  N8N_URL: z.string().default('http://n8n:5678'),
  N8N_ENABLED: z.coerce.boolean().default(false),
  N8N_WEBHOOK_BASE: z.string().default('http://n8n:5678/webhook'),
  N8N_API_KEY: z.string().optional(),

  // Internal API Key (for n8n -> backend communication)
  INTERNAL_API_KEY: z.string().default('dev-internal-key-change-in-production'),

  // Stripe Billing
  STRIPE_SECRET_KEY: z.string().optional(),
  STRIPE_WEBHOOK_SECRET: z.string().optional(),
  STRIPE_PRICE_PRO_MONTHLY: z.string().optional(),
  STRIPE_PRICE_TEAM_MONTHLY: z.string().optional(),

  // AI stages, route A: the operator's own Anthropic API key. Optional; empty or
  // unset means route A is not configured. docs/AI-TRANSPORTS.md.
  ANTHROPIC_API_KEY: z.string().optional(),
  // Which AI transport to use: `api-key` (ANTHROPIC_API_KEY) or `runner`
  // (CLAUDE_BRIDGE_URL, the llm-runner service). This is the operator's CHOICE and
  // nothing substitutes for it: unset = the AI stages are off, whatever credentials
  // are present (services/scanners/llm-transport.ts). A value outside the two is a boot failure,
  // because a typo here must not quietly leave the stages off or on the wrong route.
  LLM_TRANSPORT: z.preprocess(emptyAsUnset, z.enum(['api-key', 'runner']).optional()),
  // ADV-3 now applies here too. This value is forwarded to the bridge (llm-runner) and
  // becomes a `--model` argument to `claude -p`; an unconstrained string beginning
  // with `-` would be parsed as an ADDITIONAL FLAG rather than a model name. The
  // constraint was previously only on the two LLM_SCAN_* vars.
  LLM_VERIFY_MODEL: z
    .string()
    .regex(/^claude-[a-z0-9.-]+$/, 'must be an Anthropic claude-* model id')
    .default('claude-haiku-4-5-20251001'),
  LLM_VERIFY_MAX_FINDINGS: z.coerce.number().default(10),

  // AI stages, route B: the origin of the `llm-runner` service (the pinned Claude
  // Code CLI behind the authenticated bridge), normally http://llm-runner:7010.
  // Unset or EMPTY = route B is not configured. Empty must be accepted: compose
  // renders `${CLAUDE_BRIDGE_URL:-}` as "" when the operator has not set it, which
  // is the shipped default, and the regex below would otherwise refuse to boot.
  CLAUDE_BRIDGE_URL: z.preprocess(
    emptyAsUnset,
    z
      .string()
      .regex(/^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/, 'must be a bare http(s) origin, no path')
      .optional(),
  ),
  CLAUDE_BRIDGE_TOKEN: z.string().optional(),
  CLAUDE_BRIDGE_TOKEN_FILE: z.string().optional(),
  // REQ-SB-SEC-002 — the SECOND secret. Separate from the bearer because the bearer
  // travels in the Authorization header of every request, so keying the MAC with it
  // would mean a captured request also captures the signing key. Operator ruling
  // R-1, 2026-08-11. Mounted only into `scanner`.
  CLAUDE_BRIDGE_HMAC_KEY: z.string().optional(),
  CLAUDE_BRIDGE_HMAC_KEY_FILE: z.string().optional(),

  // The single directory `POST /prompts/parse-file` may read from. Defaults to
  // the `${LOCAL_CODE_DIR:-~/Code}:/repos` mount (docker-compose.yml:106), which
  // is the only path that endpoint was ever meant to serve.
  //
  // This replaced a DENYLIST (`..`, `/etc`, `/var`) that admitted everything it
  // did not name — including `/root`, `/app`, the container filesystem, and every
  // other repository in the operator's code tree. An allowlisted root is the
  // shape the handler's own comment said it should have had.
  PROMPT_PARSE_ROOT: z.string().default('/repos'),

  // LLM Assurance Scanners (defending-code-reference-harness integration)
  // ADV-3: constrain model overrides to Anthropic model ids so a hostile env can't
  // redirect LLM calls to an arbitrary model string (only the two NEW vars).
  LLM_SCAN_MODEL: z
    .string()
    .regex(/^claude-[a-z0-9.-]+$/, 'must be an Anthropic claude-* model id')
    .default('claude-sonnet-4-5-20250929'),
  LLM_THREATMODEL_MODEL: z
    .string()
    .regex(/^claude-[a-z0-9.-]+$/, 'must be an Anthropic claude-* model id')
    .default('claude-haiku-4-5-20251001'),
  // Below 1 no focus area is reviewed and the stage does no work: refused at boot, not clamped.
  LLM_SCAN_MAX_FOCUS_AREAS: z.coerce.number().min(1).default(8),
  LLM_SCAN_MAX_TOKENS_PER_AREA: z.coerce.number().default(8000),
  // ADV-2: z.coerce.boolean() treats ANY non-empty string (incl. "false") as true,
  // so the off-switch was unusable. Parse the literal token instead.
  LLM_SCAN_CONFIDENCE_PASS: z
    .enum(['true', 'false'])
    .default('true')
    .transform((v) => v === 'true'),
  // REQ-SB-SEC-052 (R2-H2). Hard, CANCELLABLE wall-clock budget for one `grep`
  // tool call, whose pattern is LLM-supplied. The scanning loop runs in a
  // worker_threads Worker so `worker.terminate()` can interrupt a hot regex — a
  // main-thread timer cannot, because a synchronous `RegExp.test` blocks the event
  // loop. This is what bounds worst-case work REGARDLESS of pattern shape; the
  // 256-char length cap and the nested-quantifier heuristic bound neither.
  // Measured motivation: `(a|aa)+$` (8 chars) against 36 bytes took 4.417 s and
  // passed both existing guards.
  LLM_GREP_TIMEOUT_MS: z.coerce.number().default(2000),
  LLM_TRIAGE_MAX_FINDINGS: z.coerce.number().default(20),
  LLM_TRIAGE_VOTES: z.coerce.number().default(3),
  LLM_PATCH_MAX_FINDINGS: z.coerce.number().default(5),
  // §11 R2 aggregate cost circuit-breaker. Raised 500k→2M: a realistic repo
  // (e.g. this 630-file codebase) needs headroom for threatmodel + fan-out
  // vuln-scan + triage + patch within a single shared budget.
  LLM_SCAN_MAX_TOTAL_TOKENS: z.coerce.number().default(2000000),
  // §11 R2 refinement: per-stage reservation. Caps the threat-model stage's
  // consumption so it cannot drain the whole shared budget and starve the
  // downstream vuln-scan / triage / patch stages. The shared budget remains the
  // hard aggregate ceiling; this only bounds one stage's slice of it.
  LLM_THREATMODEL_MAX_TOKENS: z.coerce.number().default(150000),
  // Convergence pressure for the threat-model agent: cap its tool-use round trips
  // so it cannot wander the whole tree on large repos. The agent is seeded with
  // CA-001..010 code-analysis output; ~14 iterations is enough for a handful of
  // targeted confirmation reads + synthesis, after which it MUST emit the
  // complete THREAT_MODEL.md. The aggregate token budget remains the backstop.
  LLM_THREATMODEL_MAX_ITERATIONS: z.coerce.number().default(14),
  // Per-request timeout for the threat-model agent. The final synthesis turn emits
  // the full 8-section THREAT_MODEL.md, which on large repos exceeds the default
  // 30s request timeout (inherited from llm-verifier) and aborts. 120s lets the
  // document generation complete.
  LLM_THREATMODEL_REQUEST_TIMEOUT_MS: z.coerce.number().default(120000),
  // NFR-SB-P002 / operator ruling Q8 (docs/operator-decisions-2026-08-07.md) —
  // STAGE-level wall clock for the three POST-PIPELINE LLM stages, which the
  // pipeline's own `SCANNER_TIMEOUT_MS` race never covered because they run after
  // `runScanPipeline` has returned.
  //
  // The existing ceilings bound a CALL, not a STAGE:
  // `CLAUDE_BRIDGE_TIMEOUT_MS` (scripts/claude-bridge.mjs, 180s) and
  // `LLM_THREATMODEL_REQUEST_TIMEOUT_MS` above are both per-request. A stage
  // fans out: triage alone issues up to LLM_TRIAGE_MAX_FINDINGS ×
  // LLM_TRIAGE_VOTES = 60 calls, so its unbounded worst case is 60 × 180s = 3 h
  // inside a job nothing else can interrupt. These three are the aggregate bound.
  //
  // Defaulted to the same 720000 as SCANNER_TIMEOUT_MS deliberately: Q8's ruling
  // is that the PER-ANALYZER wall clock covers these stages, and these stages are
  // analyzers (they own entries in `scanners_executed`). Kept as three separate
  // vars rather than one because their fan-out differs by an order of magnitude
  // and an operator tuning triage should not have to move the patch ceiling too.
  //
  // Expiry is a LOUD SKIP, never a silent truncation: the race rejects, the
  // stage's existing failure catch records an `llm_stage_error` entry in
  // `scanners_executed` (a GAP_REASON, so coverage drops and the score can be
  // ceilinged) carrying the real elapsed wall clock.
  LLM_TRIAGE_MAX_WALL_MS: z.coerce.number().default(720000),
  LLM_VERIFY_MAX_WALL_MS: z.coerce.number().default(720000),
  LLM_PATCH_MAX_WALL_MS: z.coerce.number().default(720000),

  // REQ-SB-SEC-027 AC-2 — how long the PROCESS-WIDE quota latch holds after the
  // 429 retry ladder has been spent, when the upstream response carried no
  // `retry-after` header to be more precise with.
  //
  // This is a fleet control, not a request control. Everything else in this block
  // bounds ONE scan; this one bounds the interval during which NO scan in this
  // process dispatches an LLM stage at all. The distinction is the whole of AC-2:
  // per-request backoff answers "how long do I wait before my next attempt",
  // which the ladder already did, and left the next BullMQ job free to walk the
  // same exhausted quota from attempt zero.
  //
  // 5 minutes because it is the shortest horizon that reliably outlives a
  // per-minute rate window (the common cause) while still being an interval an
  // operator will simply wait out rather than restart the process over. Longer
  // quota windows announce themselves via `retry-after`, which is preferred over
  // this default whenever present.
  //
  // Expiry is TIME-BASED and automatic: there is deliberately no manual reset
  // path, because a reset button is a thing that gets pressed in a loop.
  LLM_QUOTA_COOLDOWN_MS: z.coerce.number().default(300000),

  // SAML SSO
  // Kill-switch for the entire SSO surface. Defaults to OFF: an operator who has
  // never configured SSO ends up with zero SAML attack surface rather than a
  // dormant-but-reachable ACS endpoint. Deployments already using SAML SSO must
  // set SSO_ENABLED=true.
  // z.coerce.boolean() treats ANY non-empty string (including "false") as true,
  // which would make the off-switch unusable - see LLM_SCAN_CONFIDENCE_PASS above.
  SSO_ENABLED: z
    .enum(['true', 'false'])
    .default('false')
    .transform((v) => v === 'true'),
  // Clock skew tolerated when checking SAML Conditions / SubjectConfirmationData
  // time windows. -1 disables ALL timestamp checks in node-saml (saml.js:905),
  // which silently reinstates the vulnerability this setting exists to bound.
  // Reject out-of-range values at boot rather than clamping them, so a
  // misconfiguration fails loudly instead of silently.
  SAML_CLOCK_SKEW_MS: z.coerce.number().int().min(0).max(300_000).default(60_000),
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  console.error('Invalid environment variables:', parsed.error.format());
  process.exit(1);
}

export const env = parsed.data;

// Computed values
export const databaseUrl = env.DATABASE_URL ||
  `postgresql://${env.DB_USER}:${env.DB_PASSWORD}@${env.DB_HOST}:${env.DB_PORT}/${env.DB_NAME}`;

export const redisUrl = env.REDIS_URL ||
  `redis://${env.REDIS_HOST}:${env.REDIS_PORT}`;

export const corsOrigins = env.CORS_ORIGIN.split(',').map(o => o.trim());

export const isDev = env.NODE_ENV === 'development';
export const isProd = env.NODE_ENV === 'production';

// Refuse to run in production with a placeholder credential this repository
// publishes. Every value below is shipped as a default (this file,
// docker-compose.yml) or in a template (.env.example, backend/.env.example), so
// a deployment that copied the template or forgot a variable would accept
// tokens anyone can forge, an internal API key anyone can read, or a database
// password anyone can look up. Fail at startup rather than serve with a known
// secret. Exact values only: there is no length or strength check (a real
// secret of any length still starts). config/env.placeholders.test.ts checks
// this list against every template and compose default.
export const PUBLISHED_PLACEHOLDERS = {
  JWT_SECRET: [
    'dev-secret-change-in-production', // this file's default; docker-compose.yml default
    'change-this-to-a-random-string-min-32-characters', // .env.example
    'your-super-secret-jwt-key-change-in-production', // backend/.env.example
  ],
  INTERNAL_API_KEY: [
    'dev-internal-key-change-in-production', // this file's default; both .env.example files
  ],
  DB_PASSWORD: [
    'codehardener_dev', // this file's default; backend/.env.example (and docker-compose.yml's former default)
    'change-me-in-production-min-16', // .env.example
  ],
} as const satisfies Record<string, readonly string[]>;

export interface PlaceholderCheckInput {
  JWT_SECRET: string;
  INTERNAL_API_KEY: string;
  DATABASE_URL?: string;
  /** DB_PASSWORD as CONFIGURED (process.env, after .env is loaded); undefined when not set. */
  DB_PASSWORD?: string;
}

function databaseUrlPassword(url: string): string {
  try {
    return decodeURIComponent(new URL(url).password);
  } catch {
    return '';
  }
}

/**
 * The names of the credentials that hold a published placeholder (pure, so every
 * case can be tested). The database password is the one actually used to connect:
 * DATABASE_URL's password when DATABASE_URL is set (DB_PASSWORD is then unused),
 * otherwise DB_PASSWORD, and only when it was configured. An unset DB_PASSWORD is
 * not refused: no shipped deployment leaves it unset (docker-compose.yml supplies
 * its default explicitly, docker-compose.prod.yml requires it, Helm sets
 * DATABASE_URL from a Secret), and the scanner image is run without a database
 * (NODE_ENV=production in Dockerfile.scanner) by single-scan harnesses.
 */
export function placeholderSecretsInUse(input: PlaceholderCheckInput): string[] {
  const found: string[] = [];
  const is = (name: keyof typeof PUBLISHED_PLACEHOLDERS, value: string | undefined) =>
    value !== undefined && (PUBLISHED_PLACEHOLDERS[name] as readonly string[]).includes(value);
  if (is('JWT_SECRET', input.JWT_SECRET)) found.push('JWT_SECRET');
  if (is('INTERNAL_API_KEY', input.INTERNAL_API_KEY)) found.push('INTERNAL_API_KEY');
  if (input.DATABASE_URL) {
    if (is('DB_PASSWORD', databaseUrlPassword(input.DATABASE_URL))) found.push('DATABASE_URL (its password)');
  } else if (is('DB_PASSWORD', input.DB_PASSWORD)) {
    found.push('DB_PASSWORD');
  }
  return found;
}

if (isProd) {
  const unset = placeholderSecretsInUse({
    JWT_SECRET: env.JWT_SECRET,
    INTERNAL_API_KEY: env.INTERNAL_API_KEY,
    DATABASE_URL: env.DATABASE_URL,
    DB_PASSWORD: process.env.DB_PASSWORD,
  });
  if (unset.length > 0) {
    console.error(
      `[FATAL] ${unset.join(', ')} still set to a published placeholder. ` +
      'These values are published in the repository; set real secrets before running in production.'
    );
    process.exit(1);
  }
}

/**
 * Whether a JWT signing secret is empty or only whitespace (pure, so it can be
 * tested). zod applies JWT_SECRET's default only when the variable is unset, so
 * `JWT_SECRET=` reached the signer as "" and every token was signed with the
 * empty string. No length or strength rule: any non-blank value is accepted.
 */
export function jwtSecretIsBlank(value: string): boolean {
  return value.trim() === '';
}

if (isProd && jwtSecretIsBlank(env.JWT_SECRET)) {
  console.error(
    '[FATAL] JWT_SECRET is empty (or only whitespace) with NODE_ENV=production. ' +
    'Every token would be signed with an empty secret; set a real secret.'
  );
  process.exit(1);
}
export const isTest = env.NODE_ENV === 'test';

/**
 * Whether the `X-User-Id` header login may be honoured. Only the exact opt-in
 * value "1" enables it, and never in production (pure, so it can be tested for
 * every combination; the middleware reads devHeaderAuthEnabled below).
 */
export function devHeaderAuthAllowed(nodeEnv: string | undefined, flag: string | undefined): boolean {
  return flag === '1' && nodeEnv !== 'production';
}

// A production backend that was asked for the header login does not start:
// the header lets anyone who can reach the port log in as any user.
if (isProd && env.CODEHARDENER_DEV_HEADER_AUTH === '1') {
  console.error(
    '[FATAL] CODEHARDENER_DEV_HEADER_AUTH=1 is set with NODE_ENV=production. ' +
    'The X-User-Id header login is for local development only; unset it.'
  );
  process.exit(1);
}

export const devHeaderAuthEnabled = devHeaderAuthAllowed(env.NODE_ENV, env.CODEHARDENER_DEV_HEADER_AUTH);

let parsedTrustProxy: TrustProxySetting;
try {
  parsedTrustProxy = parseTrustProxy(env.TRUST_PROXY);
} catch (error) {
  console.error(`[FATAL] ${redactSecrets((error as Error).message)}`);
  process.exit(1);
}
/** The value given to Express's `trust proxy` setting (app.ts). */
export const trustProxy: TrustProxySetting = parsedTrustProxy;

let parsedLycheeExcludeHosts: string[];
try {
  parsedLycheeExcludeHosts = parseLycheeExcludeHosts(env.LYCHEE_EXCLUDE_HOSTS);
} catch (error) {
  console.error(`[FATAL] ${redactSecrets((error as Error).message)}`);
  process.exit(1);
}
/** The hostnames (and their subdomains) lychee is told not to request (scanners/lychee.ts). */
export const lycheeExcludeHosts: readonly string[] = parsedLycheeExcludeHosts;

export const ssoEnabled = env.SSO_ENABLED;
export const samlClockSkewMs = env.SAML_CLOCK_SKEW_MS;

export const stripeEnabled = !!env.STRIPE_SECRET_KEY;
// True ONLY when the operator has chosen a transport (LLM_TRANSPORT) AND that
// transport is configured. The presence of a key or a runner URL alone is NOT
// enough: Compose fills the key's default-empty substitution from the operator's
// shell as well as from the env file, so a key can be present without anyone having
// chosen to use it. False is the shipped default. The decision itself, and the
// operator-facing explanation of every "false", lives in
// services/scanners/llm-transport.ts; this constant is the same answer for callers
// that only need a boolean (token-budget creation, the queue-owned stage dispatch).
export const llmVerifyEnabled =
  (env.LLM_TRANSPORT === 'api-key' && !!env.ANTHROPIC_API_KEY)
  || (env.LLM_TRANSPORT === 'runner' && !!env.CLAUDE_BRIDGE_URL);
