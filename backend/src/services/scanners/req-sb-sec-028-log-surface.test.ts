/**
 * ─── REQ-SB-SEC-028 / control C-35 — THE LOG-LINE ARM OF THE PLANTED-SECRET CONJUNCTION
 *
 * `docs/BRD-scanner-blindness.md:614`: "`redactSecrets` MUST be applied to stdout,
 * stderr and retained raw output before persistence, reporting **or logging**".
 * Acceptance: "the secret appears in no finding, raw output, report, PDF, SARIF, API
 * response, **or log line**."
 *
 * The finding conjunct is closed at llm-vuln-scan.test.ts:728, the report conjunct at
 * markdown-generator.test.ts:399, the bridge-response conjunct at
 * claude-bridge.security.test.ts:1344, and the SARIF conjunct at
 * sarif-generator.test.ts. The 2026-08-14 adversarial pass found NO arm for the log
 * line. This file is that arm.
 *
 * ── WHY THIS FILE USES A REAL PINO INSTEAD OF `vi.fn()` LOG SPIES ─────────────
 * The obvious harness — `createLogger: () => ({ warn: vi.fn(), ... })` — asserts on
 * the OBJECT the caller handed the logger, which is NOT what ships. Measured against
 * the real library:
 *
 *   pino({level:'info'}).error({ error: new Error('boom AKIA…') }, 'Scanner failed')
 *   → {"level":50,…,"error":{},"scanner":"trivy","msg":"Scanner failed"}
 *
 * `Error.prototype.message` is non-enumerable, so pino writes `"error":{}` and a
 * PLAIN-Error-valued field leaks NOTHING. An arm asserting over the spy's argument
 * would have reported that as a redaction pass — a vacuous green. So this file
 * mounts the production logger CONFIGURATION against a captured destination and
 * asserts on the RENDERED NDJSON, which is what an operator, a log shipper and
 * anything downstream of stdout actually sees.
 *
 * ── PREMISE CHANGE, 2026-08-15 (REQ-SB-SEC-028 Tier-C) ───────────────────────
 * THIS HEADER USED TO SAY "no custom serializers — utils/logger.ts:4", and the mock
 * below built a bare `pino({level:'trace'})` to match. That premise is DEAD, and
 * anything still relying on it is now measuring a logger that does not ship.
 *
 * `utils/logger.ts` registers `serializers.error` and `serializers.err`
 * (`errorLogSerializer`). It exists because the `"error":{}` measurement above,
 * though correct, DOES NOT GENERALISE: a `promisify(exec)` rejection attaches
 * `code`/`killed`/`signal`/`cmd`/`stdout`/`stderr` as OWN ENUMERABLE properties, so
 * `JSON.stringify` emits the whole argv and both output streams. ~80 scanner catch
 * blocks are shaped `logger.error({ error }, '<tool> scan failed')`, so that was a
 * live channel for npm `_authToken`s, registry passwords in docker argv, and
 * gitleaks' own stderr.
 *
 * THE NEW PREMISE, which the arms below now guard:
 *   - the chokepoint EXISTS (`LOGGER_OPTIONS.serializers`, utils/logger.ts);
 *   - it is LOAD-BEARING — the mock below spreads `LOGGER_OPTIONS` via
 *     `importActual`, so deleting the `serializers` key from the production options
 *     turns these arms RED rather than leaving them green against a hand-rolled
 *     config;
 *   - the six arms in this file are UNCHANGED and still assert exactly what they
 *     asserted before. Every one of them logs a STRING under `error`/`err`, and the
 *     serializer passes non-Error values through untouched, so their subject —
 *     "the CALLER redacted before logging" — is unaffected by the chokepoint. That
 *     is deliberate: the chokepoint is defense in depth BEHIND these arms, not a
 *     replacement for them, and arm 5 (non-vacuity) still proves an unredacted
 *     string reaches the rendered line.
 *
 * The Error-shaped limb the serializer exists for is armed separately, at
 * `utils/logger.error-serializer.test.ts` (unit) and
 * `gitleaks.log-surface.test.ts` (one representative scanner, end to end).
 *
 * SYNTHETIC secret: the canonical AWS documentation example key. No real credential.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';

const SECRET = 'AKIAIOSFODNN7EXAMPLE';

/**
 * `vi.hoisted` and not a plain `const` — required, not stylistic. The logger mock
 * below now spreads the PRODUCTION `LOGGER_OPTIONS` via `importActual`, and
 * `utils/logger.ts` reads `env.LOG_LEVEL` at MODULE-EVALUATION time. That
 * evaluation happens while the static imports at the foot of this block are being
 * resolved — i.e. before this file's body runs — so a plain `const` is still in its
 * temporal dead zone and the env getter throws `Cannot access 'mockEnv' before
 * initialization`, taking the whole suite down before a single arm runs.
 * Hoisting initializes it ahead of the imports. Object IDENTITY is unchanged, so
 * per-test mutation of these fields still works exactly as before.
 */
const mockEnv = vi.hoisted(() => ({
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2: this fixture configures BOTH transports (the bridge values below are for
  // the client arm at the foot), so the stage arms state which one they run on.
  LLM_TRANSPORT: 'api-key' as string | undefined,
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 8,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: true,
  LLM_SCAN_MAX_TOTAL_TOKENS: 2000000,
  LLM_THREATMODEL_MAX_TOKENS: 150000,
  LLM_THREATMODEL_MAX_ITERATIONS: 14,
  LOG_LEVEL: 'trace',
  NODE_ENV: 'test',
  // For the bridge arm at the foot of this file.
  CLAUDE_BRIDGE_URL: 'http://bridge.test',
  CLAUDE_BRIDGE_TOKEN: 'test-bearer',
  CLAUDE_BRIDGE_HMAC_KEY: 'test-hmac-key',
  CLAUDE_BRIDGE_TOKEN_FILE: undefined as string | undefined,
  CLAUDE_BRIDGE_HMAC_KEY_FILE: undefined as string | undefined,
}));

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return !!mockEnv.ANTHROPIC_API_KEY; },
  isDev: false,
}));

/**
 * The captured log destination. `lines` holds one rendered NDJSON record per call,
 * exactly as `utils/logger.ts` would have written it to stdout.
 */
const sink = vi.hoisted(() => ({ lines: [] as string[] }));

vi.mock('../../utils/logger.js', async () => {
  const pino = (await import('pino')).default;
  // Same constructor and THE PRODUCTION OPTIONS OBJECT ITSELF — `LOGGER_OPTIONS`
  // carries `serializers.error`/`serializers.err`, so every serialization decision
  // under test is the shipped one. Spreading rather than hand-rolling is what makes
  // "delete the serializers key" a RED mutation here (see the premise-change note
  // in the header).
  //
  // Only two things are overridden, neither of them a serialization decision:
  //   - `level: 'trace'` captures MORE than production would, which can only make
  //     these arms stricter;
  //   - `transport: undefined` because a pino transport is a worker thread with its
  //     own destination and would bypass the capture below entirely. Production
  //     resolves it to `undefined` outside dev anyway (`isDev` is mocked false).
  const actual = await vi.importActual<typeof import('../../utils/logger.js')>(
    '../../utils/logger.js',
  );
  const real = pino(
    { ...actual.LOGGER_OPTIONS, level: 'trace', transport: undefined },
    { write: (s: string) => { sink.lines.push(s); } },
  );
  return {
    logger: real,
    createLogger: (name: string) => real.child({ name }),
    LOGGER_OPTIONS: actual.LOGGER_OPTIONS,
    errorLogSerializer: actual.errorLogSerializer,
  };
});

const dbExecute = vi.fn();
const poolQuery = vi.fn().mockResolvedValue({ rows: [] });
const poolClient = { query: (...a: unknown[]) => poolQuery(...a), release: vi.fn() };
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a) },
  pool: { connect: async () => poolClient },
}));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));
vi.mock('./code-analysis.js', () => ({ runCodeAnalysis: vi.fn().mockResolvedValue(null) }));

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

import { runLlmVulnScan, toNormalizedFindings } from './llm-vuln-scan.js';
// `ScoredFinding` is deliberately not exported by llm-vuln-scan; derive it from
// the exported function's own signature so this suite cannot drift from it.
type ScoredFinding = Parameters<typeof toNormalizedFindings>[0][number];
import { runLlmThreatmodel } from './llm-threatmodel.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'deep', branch: 'main', scanners: [],
  } as ScanJobData;
}

let fsSpies: Array<{ mockRestore: () => void }> = [];
function stubScanTargetFs() {
  fsSpies.push(vi.spyOn(fs, 'realpath').mockResolvedValue('/scan-target' as never));
  fsSpies.push(vi.spyOn(fs, 'readdir').mockResolvedValue([] as never));
}

/** Everything written to the log destination during this test, as one string. */
function logged(): string {
  return sink.lines.join('');
}

beforeEach(() => {
  sink.lines.length = 0;
  dbExecute.mockReset();
  poolQuery.mockReset().mockResolvedValue({ rows: [] });
  mockFetch.mockReset();
  fsSpies = [];
});

afterEach(() => {
  for (const s of fsSpies) s.mockRestore();
  vi.restoreAllMocks();
});

/**
 * A database fault whose message echoes a stored value back at the caller. This is
 * not a contrived shape: PostgreSQL routinely quotes the offending datum
 * (`invalid input syntax for type … : "…"`, `Key (col)=(…) already exists`), and the
 * bridge transport's own failures carry host-side stderr into the message
 * (`claude bridge error 500: ${body.error}` — claude-bridge-client.ts:198), which is
 * the `stderr` limb of REQ-SB-SEC-028 verbatim.
 */
const faultMessage = `invalid input syntax for type json: "AWS_ACCESS_KEY_ID=${SECRET}"`;

describe('REQ-SB-SEC-028 — a planted secret never reaches a log line', () => {
  it('llm-vuln-scan: a stage fault carrying a secret is redacted before it is logged', async () => {
    // Consent granted, then the threat-model read faults. `loadThreatModelContent`
    // (llm-vuln-scan.ts:236) has no catch of its own, so the fault reaches the
    // stage's terminal handler — the real production path to that log line.
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error(faultMessage));
    stubScanTargetFs();

    const result = await runLlmVulnScan(jobData());

    // The stage still reports the fault — a redaction that ate the diagnostic
    // would be a different defect, not a fix.
    expect(result.success).toBe(false);
    expect(result.skipReason).toBe('llm_stage_error');
    expect(logged(), 'the stage logged nothing — the arm would be vacuous')
      .toContain('llm-vuln-scan failed');

    // The persistence limb (already covered by the requirement's other arms) and
    // the logging limb must agree. Persistence is asserted here too because a fix
    // that redacted only one of the two would satisfy neither the requirement nor
    // its acceptance conjunction.
    expect(result.error, 'the secret reached the persisted error field').not.toContain(SECRET);
    expect(logged(), 'the secret reached a log line').not.toContain(SECRET);

    // Redacted, not dropped: the operator can still tell what failed.
    expect(logged()).toContain('invalid input syntax');
    expect(logged()).toContain('[REDACTED]');
  });

  it('llm-threatmodel: a stage fault carrying a secret is redacted before it is logged', async () => {
    // Consent granted first (the gate is the stage's first DB call), then the
    // stored-model lookup faults, so the fault reaches the STAGE's terminal
    // handler rather than the consent gate's — two different sinks, both covered.
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error(faultMessage));
    stubScanTargetFs();

    const result = await runLlmThreatmodel(jobData());

    expect(result.success).toBe(false);
    expect(logged(), 'the stage logged nothing — the arm would be vacuous')
      .toContain('llm-threatmodel failed');
    expect(result.error, 'the secret reached the persisted error field').not.toContain(SECRET);
    expect(logged(), 'the secret reached a log line').not.toContain(SECRET);
    expect(logged()).toContain('[REDACTED]');
  });

  it('llm-vuln-scan: MODEL-AUTHORED text on the drop path is redacted before it is logged', async () => {
    // §11 B2 drops a finding whose `<category>` is off-allowlist and logs the
    // rejected value so the drop is auditable. The value is model-authored — the
    // model chooses the category string — so it is exactly the class of text
    // REQ-SB-SEC-046 redacts on the persistence path. The drop path is the one
    // place that model-authored text reaches an operator surface WITHOUT passing
    // through `toNormalizedFindings`' `capRedacted` calls, because the finding is
    // discarded before it is built.
    const scored: ScoredFinding[] = [{
      id: 'F-01',
      file: 'src/config/aws.ts',
      line: 12,
      category: `not-a-real-category-${SECRET}`,
      severity: 'HIGH',
      confidence: 0.9,
      title: 'x',
      description: 'x',
      exploitScenario: '',
      recommendation: '',
    } as ScoredFinding];

    const out = toNormalizedFindings(scored, ['aws config']);

    expect(out, 'the finding was not dropped — the arm would be vacuous').toHaveLength(0);
    expect(logged(), 'the drop path logged nothing — the arm would be vacuous')
      .toContain('off-allowlist category');
    expect(logged(), 'the secret reached a log line').not.toContain(SECRET);
    expect(logged()).toContain('[REDACTED]');
  });

  it('consent gate: a lookup fault carrying a secret is redacted before it is logged', async () => {
    // `resolveConsent` (consent-gate.ts:276) is the FIRST DB call of every LLM
    // stage, so it is the first place a database fault can surface — and it is
    // reached on every transport and every profile. Its own comment already
    // states that "a DB error message can carry a connection string"; this arm
    // holds the log limb of that statement, not just the returned-value limb.
    const { resolveConsent } = await import('../consent/consent-gate.js');
    dbExecute.mockRejectedValueOnce(new Error(faultMessage));

    const decision = await resolveConsent({ by: 'projectId', id: 'proj-1' });

    expect(logged(), 'the gate logged nothing — the arm would be vacuous')
      .toContain('consent lookup failed');
    expect(JSON.stringify(decision), 'the secret reached the returned decision')
      .not.toContain(SECRET);
    expect(logged(), 'the secret reached a log line').not.toContain(SECRET);
    expect(logged()).toContain('[REDACTED]');
  });

  it('non-vacuity: the harness DOES capture a secret when one is logged unredacted', async () => {
    // Pins the capture mechanism itself. Without this, every assertion above could
    // pass because nothing was ever written to `sink` in a form that could carry a
    // string — which is precisely how the `vi.fn()` harness this file rejects would
    // have produced a false green (see the header note on `"error":{}`).
    const { createLogger } = await import('../../utils/logger.js');
    createLogger('probe').warn({ error: `boom ${SECRET}` }, 'probe line');
    expect(logged()).toContain(SECRET);
  });
});

/**
 * ═════════════════════════════════════════════════════════════════════════════
 * THE BRIDGE-STDERR ARM — WAS A TRIPWIRE, IS NOW COVERAGE (INC-N B6, 2026-08-15)
 * ═════════════════════════════════════════════════════════════════════════════
 *
 * `claude-bridge-client.ts` logs the bridge's error text:
 *
 *     log.warn({ status: res.status, error: body.error, partial: … },
 *              'claude bridge call failed');
 *
 * `body.error` is HOST-SIDE OUTPUT — the `claude` CLI's stderr, relayed by the
 * bridge. REQ-SB-SEC-028 names stderr in its first clause, so this is the
 * requirement's own example of what must be redacted before logging. Until B6 it
 * was logged VERBATIM: the site's comment ("it is host-side output and has no
 * business re-entering a model context") reasons only about the PROMPT limb, and
 * the LOG limb was open.
 *
 * The block that stood here asserted `.toContain(SECRET)` — the leak measured
 * rather than read — because the fix was structural: `redactSecrets` was exported
 * from `llm-agent.ts`, and `llm-agent.ts` imports `./claude-bridge-client.js`, so
 * the obvious import closed a cycle (llm-agent → claude-bridge-client →
 * llm-agent). The tripwire named the two honest ways out; the first was taken.
 *
 * WHAT CHANGED. `redactSecrets` now lives in `./redact-secrets.ts`, moved
 * byte-for-byte and importing NOTHING, so both `llm-agent.ts` and the transport
 * import it downward and no cycle exists. `llm-agent.ts` re-exports it, so every
 * prior import path still resolves and the redaction rules themselves are
 * untouched (`llm-agent.test.ts` exercises them unchanged).
 *
 * This arm is now a REGRESSION TEST in the same shape as the four above it: it
 * goes RED if `body.error` is ever logged raw again.
 */
describe('REQ-SB-SEC-028 — bridge stderr is redacted before it reaches a log line', () => {
  it('bridgeComplete redacts body.error (host CLI stderr) before logging it', async () => {
    const { bridgeComplete } = await import('./claude-bridge-client.js');
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 500,
      json: async () => ({ ok: false, error: `claude exited 1: AWS_ACCESS_KEY_ID=${SECRET}` }),
    });

    await expect(bridgeComplete('review this')).rejects.toThrow(/claude bridge error 500/);

    expect(logged(), 'the bridge did not log — the arm would be vacuous')
      .toContain('claude bridge call failed');

    // Was `.toContain(SECRET)` while the leak was open. Inverted by INC-N B6.
    expect(logged(), 'the secret reached a log line').not.toContain(SECRET);

    // Redacted, not dropped: the operator can still see WHICH failure this was.
    // A fix that logged nothing would pass the line above and lose the diagnostic.
    expect(logged()).toContain('claude exited 1');
    expect(logged()).toContain('[REDACTED]');
  });
});
