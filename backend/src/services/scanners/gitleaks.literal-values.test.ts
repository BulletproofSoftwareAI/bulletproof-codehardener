/**
 * The shipped gitleaks rules that read a value after a key (helm-values-secret, jwt-secret, the four
 * connection-string rules) and the replaced built-in curl-auth-user report a LITERAL only.
 *
 * The defect (0.2.2 closure triage, 2026-11-16, CLOSURE.md "Product defects" rows 1 and 2): 86 findings
 * whose matched text was a variable reference (`${VAR:?...}`, `${VAR:-}`, `$VAR`), a read of
 * `process.env` / `os.environ`, a Helm `{{ ... }}` or `$(VAR)`, a type annotation, a zod schema call, a
 * function call or an identifier; and 4 where `[:=]\s*` (or curl's `.*[\r\n]`) ran across a line break, so
 * an empty `JWT_SECRET=` took the next line as its secret and a curl with no login was matched to a later
 * one. The lines below are the triage's rows, in the shape they had at the commit each finding names. The
 * names are kept; no literal value is written here: each one is made at run time by {@link value}.
 *
 * Two checks of the same fixtures:
 *   - the rules as JavaScript (first non-empty group = the secret, the rule's entropy, its allowlists, the
 *     shipped global allowlist): always runs;
 *   - gitleaks itself (`gitleaks detect --no-git` with the shipped config): runs where the binary is on PATH
 *     (the scanner image, and the developer machine this was written on: gitleaks 8.30.1).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tomlStringArrays } from './gitleaks.js';

const CONFIG = fileURLToPath(new URL('../../../../scanner-configs/gitleaks.toml', import.meta.url));
const TOML = readFileSync(CONFIG, 'utf8');

const RULES = [
  'helm-values-secret', 'jwt-secret', 'postgresql-connection-string', 'mysql-connection-string',
  'mongodb-connection-string', 'redis-connection-string', 'curl-auth-user',
] as const;
type RuleId = (typeof RULES)[number];

/**
 * An invented value of `n` distinct letters and digits (so its entropy is log2(n): 4 bits at 16), the same
 * for the same seed. A value, not a credential of anything; made here so that none is written in the file.
 */
function value(seed: number, n = 16): string {
  const chars = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'.split('');
  let s = seed;
  for (let i = chars.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) % 2147483648;
    const j = s % (i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.slice(0, n).join('');
}
const [A, B, C, D, E] = [1, 2, 3, 4, 5].map((s) => value(s));
const WEAK = value(7, 6).toLowerCase();

interface Fixture {
  /** The triage row (or class of rows) the fixture stands for. */
  row: string;
  file: string;
  text: string;
  /** The findings gitleaks must report, `<rule>@<line>`; any other finding of RULES is a failure. */
  expect: string[];
}

const FIXTURES: Fixture[] = [
  // ── Row 1: references and code expressions are not literals ────────────────────────────────────────────
  { row: 'compose required variable (memory 7102a57, codehardener docker-compose.yml)', file: 'docker-compose.yml', expect: [], text: [
    'services:',
    '  db:',
    '    environment:',
    '      POSTGRES_PASSWORD: ${MEMPG_PASSWORD:?MEMPG_PASSWORD is empty - run bash init/ensure-secrets.sh or set a random value in .env}',
    '      INTERNAL_API_KEY: ${INTERNAL_API_KEY:?Set INTERNAL_API_KEY in .env}',
    '      JWT_SECRET: ${JWT_SECRET:?Set JWT_SECRET in .env}',
  ].join('\n') },
  { row: 'compose empty default, bare and quoted (memory 6c4f843, completion 3e9d3c2, governance docs)', file: 'compose.yaml', expect: [], text: [
    '      QDRANT_API_KEY: ${QDRANT_API_KEY:-}',
    '      ANTHROPIC_API_KEY: ${ANTHROPIC_API_KEY:-}',
    '      QDRANT_API_KEY: "${QDRANT_API_KEY:-}"',
    '    GOVERNANCE_AUDIT_INGEST_HMAC_SECRET: "${AUDIT_INGEST_HMAC_SECRET_ECONOMICS:-}"',
  ].join('\n') },
  { row: '$VAR and ${VAR}', file: 'values.yaml', expect: [], text: [
    'db:',
    '  password: $DB_PASSWORD',
    '  apiKey: ${SERVICE_API_KEY}',
  ].join('\n') },
  { row: 'Helm template expressions (codehardener _helpers.tpl:187, 190)', file: 'secret.yaml', expect: [], text: [
    'stringData:',
    '  password: {{ .Values.postgresql.auth.password | quote }}',
    '  secret: "{{ include "codehardener.secret" . }}"',
    '- name: DATABASE_URL',
    '  value: "postgresql://{{ include "codehardener.postgresql.username" . }}:$(CH_POSTGRES_PASSWORD)@{{ include "codehardener.postgresql.host" . }}:5432/codehardener"',
    '  value: "redis://:$(CH_REDIS_PASSWORD)@{{ include "codehardener.redis.host" . }}:6379"',
  ].join('\n') },
  { row: 'process.env reads (memory tests and scripts, codehardener github-oauth.service.ts:48)', file: 'pool.ts', expect: [], text: [
    'const pool = new Pool({',
    '  user: process.env.N8N_DB_USER, database: process.env.N8N_DB_DB, password: process.env.N8N_DB_PASSWORD,',
    '  password: process.env.CLAUDE_MEMORY_PG_PASSWORD,',
    '  clientSecret: config?.clientSecret || process.env.GITHUB_CLIENT_SECRET || \'\',',
    '  password: process.env.MEMGRAPH_PASSWORD || "",',
    '  password: process.env.CLAUDE_MEMORY_PG_PASSWORD',
    '});',
  ].join('\n') },
  { row: 'os.environ reads with a type annotation', file: 'settings.py', expect: [], text: [
    'api_key: str = os.environ["SERVICE_API_KEY"]',
    'secret: str = os.environ.get("APP_SECRET", "")',
  ].join('\n') },
  { row: 'property reads (agentic-data-plane index.ts:90, memory stage-14..20 tests)', file: 'index.ts', expect: [], text: [
    '    jwtSecret: config.jwt.secret,',
    '  user: env.user, database: env.database, password: env.password,',
    '      refreshToken: tokenData.refresh_token,',
  ].join('\n') },
  { row: 'template of ${env.X} references (codehardener env.ts:132)', file: 'env.ts', expect: [], text: [
    'export const databaseUrl = env.DATABASE_URL ||',
    '  `postgresql://${env.DB_USER}:${env.DB_PASSWORD}@${env.DB_HOST}:${env.DB_PORT}/${env.DB_NAME}`;',
  ].join('\n') },
  { row: 'zod schema calls (codehardener env.ts, auth.routes.ts; memory index.ts:6435)', file: 'schema.ts', expect: [], text: [
    '  GITHUB_CLIENT_SECRET: z.string().optional(),',
    '  password: z.string().min(8, \'Password must be at least 8 characters\'),',
    '  currentPassword: z.string().min(1, \'Current password is required\'),',
    '  token: z.string().optional().describe("JSON-serialized delegation token (for verify_token)"),',
    '  STRIPE_WEBHOOK_SECRET: z.string().optional(),',
  ].join('\n') },
  { row: 'type annotations and parameters (codehardener credential-encryption.ts:47, github.types.ts:85, api.ts:174; governance audit_ingest_api.py:121)', file: 'types.ts', expect: [], text: [
    '  password: EncryptedValue;',
    '  accessToken: EncryptedData;',
    '  changePassword: (currentPassword: string, newPassword: string) =>',
    '_SERVICE_TOKEN: Optional[str] = None',
    '    password: EncryptedValue',
  ].join('\n') },
  { row: 'function calls (codehardener credential-encryption.ts:68/77, scan-context.ts:54; agent-economics vitest.config.ts:7)', file: 'crypto.ts', expect: [], text: [
    '    password: encryptCredential(password),',
    '    password: decryptCredential(password.encrypted, password.iv, password.tag),',
    '        password: decryptCredential(',
    'const testJwtSecret = randomBytes(32).toString(\'hex\');',
  ].join('\n') },
  { row: 'an identifier, as a field and ending the line (agent-economics projects-budget.test.ts:37)', file: 'fixture-object.ts', expect: [], text: [
    '  webhook_secret: FIXTURE_CREDENTIAL,',
    '  webhook_secret: FIXTURE_CREDENTIAL',
  ].join('\n') },
  { row: 'a shell variable holding a path (bulletproofsoftware firststart scripts)', file: '20-shared-secrets.sh', expect: [], text: [
    'TABLE=${BP_SHARED_SECRETS:-/opt/bp/etc/shared-secrets}',
    'SECRET=${BP_SECRET:-/opt/bp/lib/secret}',
  ].join('\n') },
  { row: 'a sentence quoting an empty default (memory CHANGELOG.md:788)', file: 'NOTES.md', expect: [], text: [
    '- **Dashboard login bypass closed.** `docker-compose.yml` passed `SESSION_SECRET: ${SESSION_SECRET:-}`',
  ].join('\n') },
  { row: 'a connection string cannot start its user part on another line', file: 'notes.ts', expect: [], text: [
    '// postgres:// URLs are parsed below',
    'const label = \'db:primary@cluster\';',
  ].join('\n') },

  // ── Row 2: the value is on the key's line ───────────────────────────────────────────────────────────
  { row: 'empty JWT secret in an env file (agent-economics .env.example:38, agentic-data-plane .env.example:18)', file: 'service.env', expect: [], text: [
    '# Generate with: openssl rand -hex 32',
    'ECONOMICS_JWT_SECRET=',
    'ECONOMICS_JWT_ISSUER=agent-economics-issuer-name',
  ].join('\n') },
  { row: 'a statement ending in `:` (governance audit_ingest_api.py:190)', file: 'audit_ingest_api.py', expect: [], text: [
    '        secret = environ.get(policy["secret_env"]) or ""',
    '        if not secret:',
    '            unusable[key_id] = "unset-policy-value"',
  ].join('\n') },
  { row: 'a curl with no login is not matched to a later curl (codehardener Makefile:362)', file: 'Makefile', expect: ['curl-auth-user@6'], text: [
    'workflows-import:',
    '\t@if curl -sf http://localhost:5678/healthz > /dev/null 2>&1; then \\',
    '\t\tfor f in n8n-workflows/*.json; do \\',
    '\t\t\tname=$$(basename "$$f" .json); \\',
    '\t\t\techo "  Importing: $$name..."; \\',
    '\t\t\tcurl -sf -X POST \\',
    `\t\t\t\t-u "$\${N8N_BASIC_AUTH_USER:-admin}:$\${N8N_BASIC_AUTH_PASSWORD:-${A}}" \\`,
    '\t\t\t\thttp://localhost:5678/api/v1/workflows; \\',
    '\t\tdone; \\',
    '\tfi',
  ].join('\n') },

  // ── Real literals stay reported (the triage's REAL-NEEDS-OWNER rows) ────────────────────────────────
  { row: 'compose literal defaults, weak ones included (codehardener docker-compose.yml at 19536cc, memory at 6c4f843)', file: 'docker-compose.dev.yml', expect: [
    'helm-values-secret@3', 'helm-values-secret@4', 'helm-values-secret@5', 'jwt-secret@5', 'helm-values-secret@6',
    'postgresql-connection-string@7',
  ], text: [
    'services:',
    '  app:',
    `      POSTGRES_PASSWORD: \${MEMPG_PASSWORD:-${WEAK}}`,
    `      DB_PASSWORD: \${DB_PASSWORD:-${WEAK}_dev}`,
    `      JWT_SECRET: \${JWT_SECRET:-dev-${WEAK}}`,
    `      N8N_BASIC_AUTH_PASSWORD: \${N8N_PASSWORD:-${WEAK}}`,
    `      DD_DATABASE_URL: postgresql://codehardener:\${DB_PASSWORD:-${WEAK}_dev}@postgres:5432/defectdojo`,
  ].join('\n') },
  { row: 'zod literal defaults (codehardener env.ts:19, 27, 64 at 19536cc)', file: 'config.ts', expect: [
    'helm-values-secret@1', 'helm-values-secret@2', 'jwt-secret@2', 'helm-values-secret@3',
  ], text: [
    `  DB_PASSWORD: z.string().default('${WEAK}_dev'),`,
    `  JWT_SECRET: z.string().default('dev-${WEAK}-in-production'),`,
    `  INTERNAL_API_KEY: z.string().min(16).default('dev-${WEAK}-key'),`,
  ].join('\n') },
  { row: 'quoted and bare literals', file: 'app.yaml', expect: [
    'helm-values-secret@2', 'helm-values-secret@3', 'helm-values-secret@4', 'jwt-secret@5',
  ], text: [
    'auth:',
    `  password: '${B}'`,
    `  apiKey: ${C}`,
    `  secret: "${D}" # rotated monthly`,
    `JWT_SECRET=${E}${A.slice(0, 4)}`,
  ].join('\n') },
  { row: 'connection strings with a literal password (codehardener docker-compose.extended.yml:394 on main)', file: 'stack.yml', expect: [
    'postgresql-connection-string@1', 'mysql-connection-string@2', 'mongodb-connection-string@3', 'redis-connection-string@4',
  ], text: [
    `      - DD_DATABASE_URL=postgresql://defectdojo:${C}@defectdojo-db:5432/defectdojo`,
    `      - MYSQL_URL=mysql://app:${C}@mysql:3306/app`,
    `      - MONGO_URL=mongodb://app:${C}@mongo:27017/app`,
    `      - REDIS_URL=redis://:${C}@cache:6379`,
  ].join('\n') },
  { row: 'curl with a literal login, on one line and across `\\` continuations (codehardener docs/n8n-workflows.md:99)', file: 'call.sh', expect: [
    'curl-auth-user@1', 'curl-auth-user@3',
  ], text: [
    `curl -X POST -u admin:${D} "http://localhost:5678/api/v1/workflows?limit=5&active=true"`,
    '',
    'curl -sf -X POST \\',
    '  -H "Content-Type: application/json" \\',
    `  -u "operator:${E}" \\`,
    '  http://localhost:5678/api/v1/workflows',
  ].join('\n') },
];

// ── The rules as JavaScript ───────────────────────────────────────────────────────────────────────────

interface Allowlist { target: 'secret' | 'match'; regexes: RegExp[] }
interface Rule { id: string; regex: RegExp; entropy: number; keywords: string[]; allowlists: Allowlist[] }

/** A gitleaks (Go RE2) pattern as JavaScript: its leading flags, `\z` and `[^]]` translated. */
function jsPattern(src: string, global = false): RegExp {
  const lead = /^\(\?([im]+)\)/.exec(src);
  const flags = lead ? lead[1]! : '';
  const body = (lead ? src.slice(lead[0].length) : src)
    .replace(/\\z/g, '(?![\\s\\S])')
    .replace(/\[\^\]\]/g, '[^\\]]');
  return new RegExp(body, `${global ? 'g' : ''}${flags}`);
}

/** The `[[rules]]` table with this id, with its `[[rules.allowlists]]`. */
function readRule(id: string): Rule {
  const start = TOML.indexOf(`[[rules]]\nid = "${id}"`);
  if (start < 0) throw new Error(`rule ${id} is not in the shipped config`);
  const ends = [TOML.indexOf('\n[[rules]]', start + 1), TOML.indexOf('\n[allowlist]', start + 1)].filter((i) => i > 0);
  const [head, ...lists] = TOML.slice(start, Math.min(...ends)).split('[[rules.allowlists]]');
  return {
    id,
    regex: jsPattern(/^regex = '''(.*)'''$/m.exec(head!)![1]!, true),
    entropy: Number(/^entropy = ([\d.]+)$/m.exec(head!)?.[1] ?? 0),
    keywords: tomlStringArrays(head!, 'keywords').map((k) => k.toLowerCase()),
    allowlists: lists.map((l) => ({
      target: /^regexTarget = "match"$/m.test(l) ? 'match' as const : 'secret' as const,
      regexes: tomlStringArrays(l, 'regexes').map((r) => jsPattern(r)),
    })),
  };
}

const GLOBAL_ALLOW = tomlStringArrays(TOML.slice(TOML.indexOf('\n[allowlist]')), 'regexes').map((r) => jsPattern(r));

/** Shannon entropy in bits per character, as gitleaks computes it. */
function shannon(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

/** What gitleaks reports for one rule on one file: `<rule>@<line>` of each kept match. */
function jsFindings(rule: Rule, text: string): string[] {
  if (!rule.keywords.some((k) => text.toLowerCase().includes(k))) return [];
  const out: string[] = [];
  for (const m of text.matchAll(rule.regex)) {
    const secret = m.slice(1).find((g) => g) ?? m[0];
    if (rule.entropy && shannon(secret) <= rule.entropy) continue;
    if (GLOBAL_ALLOW.some((r) => r.test(secret))) continue;
    if (rule.allowlists.some((a) => a.regexes.some((r) => r.test(a.target === 'match' ? m[0] : secret)))) continue;
    out.push(`${rule.id}@${text.slice(0, m.index).split('\n').length}`);
  }
  return out;
}

const RULE_TABLES = Object.fromEntries(RULES.map((id) => [id, readRule(id)])) as Record<RuleId, Rule>;

describe('shipped gitleaks rules report literal values only (0.2.2 closure triage rows 1-2)', () => {
  it.each(FIXTURES.map((f) => [f.row, f] as const))('%s', (_row, f) => {
    const found = RULES.flatMap((id) => jsFindings(RULE_TABLES[id], f.text)).sort();
    expect(found).toEqual([...f.expect].sort());
  });

  it('the fixtures hold both kinds: references that must not be reported and literals that must', () => {
    expect(FIXTURES.filter((f) => f.expect.length === 0).length).toBeGreaterThanOrEqual(15);
    expect(FIXTURES.flatMap((f) => f.expect).length).toBeGreaterThanOrEqual(20);
  });
});

const hasGitleaks = spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).status === 0;

describe.skipIf(!hasGitleaks)('the same fixtures through gitleaks itself (shipped config, --no-git)', () => {
  it('reports exactly the expected findings of these rules', () => {
    const dir = mkdtempSync(join(tmpdir(), 'gitleaks-literal-'));
    try {
      FIXTURES.forEach((f, i) => writeFileSync(join(dir, `${String(i).padStart(2, '0')}-${f.file}`), `${f.text}\n`));
      const run = spawnSync('gitleaks', ['detect', '--no-git', '--source', dir, '--config', CONFIG,
        '--report-format', 'json', '--report-path', '-', '--no-banner', '--exit-code', '0'], { encoding: 'utf8' });
      expect(run.status, run.stderr).toBe(0);
      const report = JSON.parse(run.stdout) as Array<{ RuleID: string; File: string; StartLine: number }>;
      const got = report
        .filter((r) => (RULES as readonly string[]).includes(r.RuleID))
        .map((r) => `${r.File.split('/').pop()}:${r.RuleID}@${r.StartLine}`).sort();
      const want = FIXTURES.flatMap((f, i) => f.expect.map((e) => `${String(i).padStart(2, '0')}-${f.file}:${e}`)).sort();
      expect(got).toEqual(want);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30000);
});
