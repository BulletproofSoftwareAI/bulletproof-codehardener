import { describe, it, expect, vi, beforeEach } from 'vitest';

// ═══════════════════════════════════════════════════════════════════════════════
// §18.6 REQ-SB-SEC-054 (R2-K3 / D2) — the llm-verifier privacy bypass
//
// TODO/INC1-07-round2-remediation.md §13. Before this change the ONLY gate on this
// path was the `llmVerifyEnabled` ENV flag: the per-project `llm_analysis_enabled`
// opt-in the whole consent architecture rests on was never consulted, so raw target
// source (`code_snippet`, populated by 77 scanners) transited to api.anthropic.com
// with no project opt-in — and model-authored `reasoning`/`exploitSteps` were
// persisted unredacted into `findings.metadata`, reaching markdown, PDF, SARIF,
// REST and MCP.
//
// Every assertion below is BEHAVIOURAL: it executes the real exported function and
// asserts on the captured prompt, the fetch call count, or the persisted metadata.
// No assertion is a source-text grep.
// ═══════════════════════════════════════════════════════════════════════════════

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2. This file keeps the API transport configured in every arm and switches the
  // bridge on per arm with `bridgeOn`. Through 0.2.1 the verifier simply tried the
  // bridge first; under the shared rule (llm-transport.ts) a transport is used ONLY
  // when LLM_TRANSPORT names it, so by default this fixture models an operator who
  // chose the transport the arm is about: the runner when the arm turns the bridge
  // on, otherwise route A. The "0.2.2" block at the foot of this file overrides both
  // values to assert the cases that default cannot express (no choice made; the
  // runner chosen but down).
  get LLM_TRANSPORT(): string | undefined {
    if (transportSetting !== 'follow-bridgeOn') return transportSetting;
    return bridgeOn ? 'runner' : (this.ANTHROPIC_API_KEY ? 'api-key' : undefined);
  },
  // A configured runner always has its URL set; the client mock below answers for it.
  get CLAUDE_BRIDGE_URL(): string | undefined {
    return (runnerUrlSet ?? bridgeOn) ? 'http://llm-runner.test:7010' : undefined;
  },
  LLM_VERIFY_MODEL: 'claude-haiku-test',
  LLM_VERIFY_MAX_FINDINGS: 10,
  // REQ-SB-011 §budget. Read by the stage's mint-own fallback
  // (`sharedBudget ?? new ScanTokenBudget(env.LLM_SCAN_MAX_TOTAL_TOKENS)`). Without it
  // the fallback budget's limit is `undefined`, `remaining()` is NaN, and every
  // pre-existing test in this file would exercise a budget whose arithmetic is
  // meaningless — passing, but for no reason.
  LLM_SCAN_MAX_TOTAL_TOKENS: 2_000_000,
};
let verifyEnabled = true;
/** `follow-bridgeOn` = the default described on `mockEnv.LLM_TRANSPORT` above. */
let transportSetting: 'follow-bridgeOn' | 'api-key' | 'runner' | undefined = 'follow-bridgeOn';
/** `null` = the runner URL is set exactly when `bridgeOn` is. */
let runnerUrlSet: boolean | null = null;

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return verifyEnabled; },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  // INC-H: models drizzle's real splicing of nested SQL fragments. See the
  // helper's header for why the previous flat mock became wrong.
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

// REQ-SB-SEC-046 precedent: `redactSecrets` is the REAL exported function, never a
// stub. A stub would make every redaction assertion below vacuous — they must
// exercise the shipped rule set.
vi.mock('./llm-agent.js', async () => {
  const actual = await vi.importActual<typeof import('./llm-agent.js')>('./llm-agent.js');
  // REQ-SB-011 §budget: the REAL `ScanTokenBudget`, not a stand-in. The budget arms
  // below assert that `remaining()` fell by an exact number, which is a statement
  // about the shipped accounting class; a fake with a hand-written `consume()` would
  // make those assertions about the fake. Same principle as `redactSecrets` above.
  return { redactSecrets: actual.redactSecrets, ScanTokenBudget: actual.ScanTokenBudget };
});

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

// INC-D: the bridge is the ONLY transport in the whole assurance stack that
// `llm_bridge_unavailable` is reachable through today (llm-verifier is the sole
// `bridgeComplete` consumer; the other four stages go through `runBoundedAgent`,
// which has no bridge awareness until INC-Q). Mocked with deferred reads, matching
// the `verifyEnabled` getter pattern above, so each test can choose its transport.
// DEFAULTS ARE OFF: with `bridgeOn = false` every pre-existing test keeps taking the
// metered-API path through `mockFetch` exactly as before.
let bridgeOn = false;
let bridgeError: Error | null = null;
let bridgeText = JSON.stringify({ verified: true, reasoning: 'clean', confidence: 0.9, exploitSteps: ['s'] });
/**
 * REQ-SB-011 §budget. FIXED usage, so a budget assertion can name an exact number
 * instead of re-deriving the estimator's arithmetic inside the test (which would
 * assert the test's own copy of the formula, not the transport's report).
 */
let bridgeUsage = { inputTokens: 123, outputTokens: 45 };
/**
 * REQ-SB-SEC-026. Whether the failure `bridgeError` models was the bridge's OUTPUT
 * BYTE CAP firing rather than the transport dying.
 *
 * A separate switch from `bridgeError` on purpose: the whole defect being closed is
 * that the two were indistinguishable downstream, so a fixture that could not
 * express one without the other would be unable to test the discrimination.
 *
 * An ARRAY drives a MIXED set — one value per call, in call order — because the
 * classifier's `every` predicate and its unconditional count clause behave
 * differently on a set that is only partly truncated, and a single boolean can only
 * produce all-or-nothing.
 */
let bridgeTruncated: boolean | boolean[] = false;
/** Every `bridgeCompleteAsOutcome` call, so an arm can assert calls were NOT issued. */
const bridgeCalls: string[] = [];
vi.mock('./claude-bridge-client.js', async () => {
  const actual = await vi.importActual<typeof import('./claude-bridge-client.js')>(
    './claude-bridge-client.js',
  );
  return {
    bridgeConfigured: async () => bridgeOn,
    // REQ-SB-SEC-026. The REAL class, not a stand-in: llm-verifier discriminates a
    // truncation with `instanceof`, so a locally-declared lookalike here would make
    // the arms pass against a build whose production `instanceof` can never match.
    BridgeTruncationError: actual.BridgeTruncationError,
    // The REAL estimator: llm-verifier uses it for the API path's missing-usage
    // fallback, and stubbing it would make that fallback untestable.
    estimateTokens: actual.estimateTokens,
    // REQ-SB-011: llm-verifier moved from `bridgeComplete` (bare string, throws, no
    // usage) to `bridgeCompleteAsOutcome` (never throws, REPORTS USAGE) — that report
    // is the only thing on this transport that can be charged to a budget. The mock
    // models the real contract: an error comes back as `error` on the outcome, NOT as
    // a throw, and the input is charged even then.
    bridgeCompleteAsOutcome: async (prompt: string) => {
      bridgeCalls.push(prompt);
      if (bridgeError) {
        return {
          finalText: '',
          inputTokens: bridgeUsage.inputTokens,
          outputTokens: 0,
          usageEstimated: true,
          // REQ-SB-SEC-026 — the real wrapper reports this on every terminal state.
          // `bridgeCalls` was pushed above, so its length is this call's 1-based index.
          truncated: Array.isArray(bridgeTruncated)
            ? bridgeTruncated[bridgeCalls.length - 1] ?? false
            : bridgeTruncated,
          error: bridgeError.message,
        };
      }
      return {
        finalText: bridgeText,
        inputTokens: bridgeUsage.inputTokens,
        outputTokens: bridgeUsage.outputTokens,
        usageEstimated: true,
        truncated: false,
      };
    },
  };
});

import { verifyFindingWithLLM, verifyTopFindingsForScan } from './llm-verifier.js';
import type { VerifierFailureSink } from './llm-verifier.js';
// REQ-SB-011 §budget. Both resolve to the REAL implementations through the mocks
// above (`actual.ScanTokenBudget`, `actual.estimateTokens`) — the arms below assert
// on the shipped accounting, not on a test-local imitation of it.
import { ScanTokenBudget } from './llm-agent.js';
import { estimateTokens } from './claude-bridge-client.js';

// SYNTHETIC probe value. No real credential.
const SECRET = 's3cr3tp4ssw0rd';

function sqlText(q: { strings: readonly string[] }): string {
  // INC-H: whitespace is COLLAPSED. Joining the template chunks around a spliced
  // fragment yields `SELECT  p.llm_analysis_enabled` (two spaces), and the
  // multi-line gate query adds newlines and indentation, so exact-substring
  // matchers written against a single-line query silently stop matching. A
  // matcher that stops matching routes the query to the fallback, the gate reads
  // zero rows, and every test downstream fails for a reason unrelated to what it
  // is testing. Normalising here keeps the matchers about SQL, not formatting.
  return q.strings.join(' ').replace(/\s+/g, ' ').trim();
}

/** The model's verification response, in the shape `callAnthropicAPI` parses. */
function apiVerdict(reasoning: string, exploitSteps: string[]) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      content: [{
        type: 'text',
        text: JSON.stringify({ verified: true, reasoning, confidence: 0.9, exploitSteps }),
      }],
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

interface FindingRow { [k: string]: unknown }

/** Captured `UPDATE findings` metadata payloads. */
let persisted: Array<Record<string, unknown>> = [];

/**
 * Route db.execute.
 * `optIn` is the value of `projects.llm_analysis_enabled` the JOIN returns;
 * `rows: []` models a missing project row, and `throws` models a query error.
 */
function setupDb(opts: {
  finding?: FindingRow;
  optIn?: unknown;
  noRows?: boolean;
  throws?: boolean;
  scanFindingIds?: string[];
}) {
  persisted = [];
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const t = sqlText(q);
    if (opts.throws) return Promise.reject(new Error('db exploded'));

    // The batch wrapper's opt-in probe (scans -> projects).
    if (t.includes('SELECT p.llm_analysis_enabled')) {
      return Promise.resolve({ rows: opts.noRows ? [] : [{ llm_analysis_enabled: opts.optIn }] });
    }
    // The batch wrapper's candidate list. Checked BEFORE the finding read so its
    // `FROM findings` does not fall into that branch.
    if (t.includes('SELECT id FROM findings')) {
      return Promise.resolve({ rows: (opts.scanFindingIds ?? []).map((id) => ({ id })) });
    }
    // The single-finding read.
    //
    // BOTH SHAPES ARE ROUTED DELIBERATELY: the post-fix read is `FROM findings f`
    // (JOINed to projects for the opt-in), the PRE-FIX read was
    // `FROM findings WHERE id = …`. Routing only the post-fix shape would starve the
    // pre-fix query, which would return zero rows and make `verifyFindingWithLLM`
    // bail early — so `R2-T50`/`R2-T52` would pass on an UNFIXED build for a reason
    // that has nothing to do with the opt-in gate. That was measured: with only the
    // post-fix shape routed, both tests passed pre-fix and therefore discriminated
    // NOTHING. Routing both makes the gate itself the only thing under test.
    if (t.includes('FROM findings f') || t.includes('FROM findings WHERE id')) {
      if (opts.noRows) return Promise.resolve({ rows: [] });
      return Promise.resolve({
        rows: [{ ...opts.finding, llm_analysis_enabled: opts.optIn }],
      });
    }
    if (t.includes('UPDATE findings')) {
      const meta = q.values.find((v) => typeof v === 'string' && v.startsWith('{'));
      if (typeof meta === 'string') persisted.push(JSON.parse(meta));
      return Promise.resolve({ rows: [] });
    }
    return Promise.resolve({ rows: [] });
  });
}

function finding(over: FindingRow = {}): FindingRow {
  return {
    title: 'SQL injection',
    severity: 'high',
    scanner: 'opengrep',
    rule_id: 'R1',
    cwe_id: 'CWE-89',
    file_path: 'src/db.ts',
    line_number: 42,
    description: 'Unparameterized query',
    code_snippet: 'const q = "SELECT 1";',
    metadata: {},
    exploitability: 'confirmed',
    ...over,
  };
}

/** The prompt body actually sent to api.anthropic.com. */
function sentPrompts(): string[] {
  return mockFetch.mock.calls.map((c) => {
    const body = JSON.parse((c[1] as { body: string }).body) as {
      messages: Array<{ content: unknown }>;
    };
    return JSON.stringify(body.messages);
  });
}

beforeEach(() => {
  mockFetch.mockReset();
  dbExecute.mockReset();
  verifyEnabled = true;
  bridgeOn = false;
  transportSetting = 'follow-bridgeOn';
  runnerUrlSet = null;
  bridgeError = null;
  bridgeTruncated = false;
  bridgeUsage = { inputTokens: 123, outputTokens: 45 };
  bridgeCalls.length = 0;
  mockFetch.mockResolvedValue(apiVerdict('clean', ['step']));
});

describe('§18.6 REQ-SB-SEC-054 (a) — the per-project opt-in gate, failing CLOSED', () => {
  it('R2-T50: verifyTopFindingsForScan returns 0 and makes ZERO fetch calls when opt-in is false', async () => {
    // `finding` MUST be supplied. Without it the per-finding read returns a row with
    // no `exploitability`, and an UNFIXED build bails on the confirmed/likely check
    // before ever reaching `fetch` — so the test would pass pre-fix for a reason that
    // has nothing to do with the opt-in gate. That was measured. With a genuinely
    // verifiable finding, the ONLY thing standing between this call and
    // api.anthropic.com is the gate under test.
    setupDb({ finding: finding(), optIn: false, scanFindingIds: ['f1'] });
    // INC-D: the stage returns a VerifierStageResult, not a bare count. `verified`
    // carries what `toBe(0)` used to assert; the coverage assertion is NEW and is
    // the half that was missing — before it, "correctly refused" and "silently died"
    // were the same observable value.
    const r = await verifyTopFindingsForScan('scan-1');
    expect(r.verified).toBe(0);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_not_opted_in');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('R2-T51: fails closed for null, a missing project row, a query error, and a non-boolean', async () => {
    // All four negative cases must behave identically — no source transits.
    // INC-D: they are NO LONGER identical in the record, and that is the point. The
    // three consent-negative cases report `llm_not_opted_in`; the query-error case
    // reports `llm_stage_error` with success:false, because failing closed on a
    // BROKEN consent check is a different operator action from honouring a consent
    // answer that was successfully read. All four still transit nothing.
    setupDb({ finding: finding(), optIn: null, scanFindingIds: ['f1'] });
    const rNull = await verifyTopFindingsForScan('scan-1');
    expect(rNull.verified).toBe(0);
    expect(rNull.coverage.skipReason).toBe('llm_not_opted_in');

    // INC-H CHANGED THIS CASE, DELIBERATELY. Zero rows used to be folded into
    // `llm_not_opted_in` here (`rows.length > 0 && … === true`), i.e. a missing
    // scan-or-project row was reported as a CUSTOMER PREFERENCE. It is not one:
    // this query is `FROM scans s JOIN projects p WHERE s.id = $1`, so zero rows
    // means the scan or its project does not exist — a data-integrity fault on a
    // scanId the pipeline just created.
    //
    // The consent gate classifies it as `no_row → unknown`, per the fail-closed
    // table in the INC-H readback §3, which makes it a fault
    // (`llm_stage_error`, success:false) rather than an opt-out. This is the
    // same correction as the two `success:false`-without-`skipReason` fixes and
    // matches what scan.queue.ts:823-825 already said: "a missing project row
    // means we could not determine consent".
    //
    // SCORE-AFFECTING: success:false applies the coverage ceiling where
    // success:true did not. Unreachable for a well-formed scan.
    setupDb({ finding: finding(), noRows: true, scanFindingIds: ['f1'] });
    const rNoRows = await verifyTopFindingsForScan('scan-1');
    expect(rNoRows.verified).toBe(0);
    expect(rNoRows.coverage.success).toBe(false);
    expect(rNoRows.coverage.skipReason).toBe('llm_stage_error');

    setupDb({ finding: finding(), throws: true, scanFindingIds: ['f1'] });
    const rThrows = await verifyTopFindingsForScan('scan-1');
    expect(rThrows.verified).toBe(0);
    expect(rThrows.coverage.success).toBe(false);
    expect(rThrows.coverage.skipReason).toBe('llm_stage_error');

    // A truthy non-boolean (e.g. the string 'true') must NOT be accepted.
    setupDb({ finding: finding(), optIn: 'true', scanFindingIds: ['f1'] });
    const rStr = await verifyTopFindingsForScan('scan-1');
    expect(rStr.verified).toBe(0);
    expect(rStr.coverage.skipReason).toBe('llm_not_opted_in');

    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('R2-T52: verifyFindingWithLLM gates INDEPENDENTLY when called directly', async () => {
    // The function is exported, so gating only the batch wrapper is insufficient.
    setupDb({ finding: finding(), optIn: false });
    await expect(verifyFindingWithLLM('f1')).resolves.toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();

    setupDb({ finding: finding(), optIn: null });
    await expect(verifyFindingWithLLM('f1')).resolves.toBeNull();
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('R2-T57 (GUARD): the ENV gate is not weakened by adding the project gate', async () => {
    verifyEnabled = false;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    await expect(verifyFindingWithLLM('f1')).resolves.toBeNull();
    const r = await verifyTopFindingsForScan('scan-1');
    expect(r.verified).toBe(0);
    // INC-D: the ENV gate now leaves a record too, in the same vocabulary every
    // other LLM stage uses for this condition.
    expect(r.coverage.skipReason).toBe('no_llm_api_key');
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('§18.6 REQ-SB-SEC-054 (b) — the INPUT is redacted before prompt construction', () => {
  it('R2-T53: a secret planted in code_snippet never reaches the prompt', async () => {
    setupDb({ finding: finding({ code_snippet: `DB_PASSWORD=${SECRET}` }), optIn: true });
    await verifyFindingWithLLM('f1');
    const prompts = sentPrompts();
    expect(prompts).toHaveLength(1);
    expect(prompts[0], 'target source transited to the API unredacted').not.toContain(SECRET);
    expect(prompts[0]).toContain('[REDACTED]');
  });

  it('R2-T54: same for description and for metadata.enrichment.sanitizationEvidence', async () => {
    setupDb({ finding: finding({ description: `leak DB_PASSWORD=${SECRET}` }), optIn: true });
    await verifyFindingWithLLM('f1');
    expect(sentPrompts()[0]).not.toContain(SECRET);

    mockFetch.mockClear();
    setupDb({
      finding: finding({
        metadata: { enrichment: { sanitizationEvidence: `API_KEY=${SECRET}` } },
      }),
      optIn: true,
    });
    await verifyFindingWithLLM('f1');
    expect(sentPrompts()[0], 'dataflowContext transited unredacted').not.toContain(SECRET);
  });
});

describe('§18.6 REQ-SB-SEC-054 (c) — the OUTPUT is redacted before persistence', () => {
  it('R2-T55: persisted llmVerification.reasoning carries no secret the model echoed', async () => {
    setupDb({ finding: finding(), optIn: true });
    mockFetch.mockResolvedValue(apiVerdict(`the value DB_PASSWORD=${SECRET} is inline`, ['ok']));
    await verifyFindingWithLLM('f1');
    expect(persisted).toHaveLength(1);
    const v = (persisted[0].llmVerification as Record<string, unknown>);
    expect(JSON.stringify(v), 'model-echoed secret persisted into findings.metadata')
      .not.toContain(SECRET);
    expect(String(v.reasoning)).toContain('[REDACTED]');
  });

  it('R2-T56: EACH element of exploitSteps is redacted', async () => {
    setupDb({ finding: finding(), optIn: true });
    mockFetch.mockResolvedValue(apiVerdict('clean', [
      'step one is fine',
      `step two uses DB_PASSWORD=${SECRET}`,
      `step three uses API_TOKEN=${SECRET}`,
    ]));
    await verifyFindingWithLLM('f1');
    const v = (persisted[0].llmVerification as Record<string, unknown>);
    const steps = v.exploitSteps as string[];
    expect(steps).toHaveLength(3);
    for (const s of steps) expect(s, `unredacted step: ${s}`).not.toContain(SECRET);
    expect(steps[0]).toBe('step one is fine'); // untouched where there is nothing to redact
    expect(steps[1]).toContain('[REDACTED]');
    expect(steps[2]).toContain('[REDACTED]');
  });
});

// ─── INC-D defect 1 — llm-verifier leaves a durable record on EVERY path ──────
//
// MEASURED PRE-FIX STATE (F-B deep-scan capture, scan cb4be413, opted-in project,
// bridge healthy): `llm-verifier` was ABSENT from `scanners_executed` entirely —
// not on success, not on failure. The stage was unobservable in both directions.
//
// The plan's brief said to fix this by pushing a record from scan.queue's
// `catch (llmError)`. That catch is DEAD for the failure it targets:
// `verifyFindingWithLLM` catches every per-finding error and returns `null`, and
// `verifyTopFindingsForScan` counted `null` as "not verified". A transport outage
// therefore never threw. The tests below pin BOTH halves — the returned stage
// record, and the fact that a swallowed failure now reaches it.
describe('INC-D — llm-verifier emits a coverage record on every path', () => {
  it('a CLEAN run records success with no skip (D3: clean runs count too)', async () => {
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2'] });

    const r = await verifyTopFindingsForScan('scan-1');

    // PRE-FIX: returned the number 2 and pushed nothing, so a WORKING verifier got
    // no coverage credit and looked identical to one that never ran.
    expect(r.verified).toBe(2);
    expect(r.attempted).toBe(2);
    expect(r.failed).toBe(0);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipped).toBe(false);
    expect(r.coverage.skipReason).toBeUndefined();
    // It reads findings, not files — claiming measured file coverage would inflate
    // the coverage denominator with work that did not happen.
    expect(r.coverage.evidence?.filesAnalyzed).toBeUndefined();
    expect(r.coverage.evidence?.scanScope).toContain('2 confirmed/likely finding(s)');
  });

  it('NO candidate findings is NOT_APPLICABLE, not a gap', async () => {
    setupDb({ finding: finding(), optIn: true, scanFindingIds: [] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.attempted).toBe(0);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('no_verifiable_findings');
    // Classified NOT_APPLICABLE in quality-score.ts. If it were ever moved to
    // GAP_REASONS, fail-closed would cap EVERY spotless repo at 899 (llm-verifier
    // tiers `supporting`) for the crime of having nothing to verify. The
    // classification itself is pinned in skip-reason-table-completeness.test.ts.
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('a BRIDGE outage is attributed to the bridge, not blamed on the stage (Q12)', async () => {
    bridgeOn = true;
    bridgeError = new Error('claude bridge error 502: upstream gone');
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    // The failure was SWALLOWED by verifyFindingWithLLM's catch and returned as
    // `null`. Pre-fix that was the end of it: a log line, a zero, and no record.
    expect(r.verified).toBe(0);
    expect(r.attempted).toBe(1);
    expect(r.failed).toBe(1);
    expect(r.failures[0].transport).toBe('bridge');

    expect(r.coverage.success).toBe(false);
    // Q12: NOT `llm_stage_error`. Conflating a transport outage with a stage bug
    // sends the operator to debug the wrong thing — the same attribution failure
    // fixed in grype and scancode on 2026-08-07.
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');
    expect(r.coverage.skipHint).toMatch(/check the bridge is running/i);
    // The hint must not let anyone read "unverified" as "confirmed safe".
    expect(r.coverage.skipHint).toMatch(/NOT confirmed non-exploitable/);
  });

  it('a NON-bridge failure stays llm_stage_error (the discriminator is real)', async () => {
    // Guard: if the classifier just returned `llm_bridge_unavailable` whenever
    // anything failed, the test above would pass and the vocabulary would be a lie.
    bridgeOn = false; // metered API transport
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: false, status: 500, text: async () => 'api exploded' });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.failed).toBe(1);
    expect(r.failures[0].transport).toBe('api');
    expect(r.coverage.success).toBe(false);
    expect(r.coverage.skipReason).toBe('llm_stage_error');
  });

  /**
   * REQ-SB-SEC-026 — "truncation MUST be recorded as a partial-result state, never
   * as a clean result", accepted by "an oversized output yields a partial state with
   * THE TRUNCATION FLAGGED IN THE REPORT".
   *
   * The bridge half has held since the cap landed: `{ok:false, truncated:true}`, 502,
   * body discarded. The client dropped `truncated`, so the scan record said
   * `llm_bridge_unavailable` — "check the bridge is running and reachable" — about a
   * bridge that is running, reachable, and behaving exactly as specified. That is not
   * a fail-open (the score still degraded); it is a misattribution that sends the
   * operator to fix the one component that is working.
   *
   * These two arms are the REPORT half. `coverage` is the ScannerResult this stage
   * contributes; `skipReason` and `skipHint` are persisted by `toExecutedEntry` into
   * `scanners_executed` and are what the dashboard and the reports render.
   */
  it('REQ-SB-SEC-026: an over-cap response is reported as a TRUNCATION, not an outage', async () => {
    bridgeOn = true;
    bridgeTruncated = true;
    bridgeError = new Error(
      'REQ-SB-SEC-026: the host response exceeded the bridge\'s output cap and was discarded',
    );
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.failed).toBe(1);
    expect(r.failures[0].transport).toBe('bridge');
    expect(r.failures[0].truncated, 'the truncation fact did not survive the throw').toBe(true);
    expect(r.coverage.success).toBe(false);
    expect(r.coverage.skipReason).toBe('llm_output_truncated');
    // THE FLAG IN THE REPORT, in the operator's own words.
    expect(r.coverage.skipHint).toMatch(/OUTPUT SIZE CAP/);
    expect(r.coverage.skipHint).toMatch(/CLAUDE_BRIDGE_MAX_OUTPUT_BYTES/);
    // And the counter-advice, because the wrong remediation IS the defect.
    expect(r.coverage.skipHint).toMatch(/do NOT restart it/);
    expect(r.coverage.skipHint, 'the outage prose survived onto a healthy bridge')
      .not.toMatch(/check the bridge is running/i);
    // Unchanged and non-negotiable: an unverified finding is never a safe one.
    expect(r.coverage.skipHint).toMatch(/NOT confirmed non-exploitable/);
  });

  it('REQ-SB-SEC-026: ONE truncation among ordinary bridge failures is still flagged, but does not rename the reason', async () => {
    // THE `every` DISCIPLINE, matching `allBridge`'s own note: one over-cap response
    // among unrelated bridge failures does not make this stage's terminal state
    // "truncated", and naming it so would send the operator to raise a byte cap that
    // is not the problem.
    //
    // The other half is the control that keeps this from being a silent drop: the
    // count clause is UNCONDITIONAL, so the truncation is still named in the report.
    // The row asks for "the truncation flagged in the report" — not "flagged when it
    // is the only thing that went wrong".
    bridgeOn = true;
    bridgeTruncated = [true, false];
    bridgeError = new Error('bridge failure');
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.failed).toBe(2);
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');
    expect(r.coverage.skipHint).toMatch(/1 of those failure\(s\) were the llm-runner bridge's OUTPUT SIZE CAP/);
    // The transport advice is still given, because on a mixed set it is still the
    // right next step for the OTHER failure.
    expect(r.coverage.skipHint).toMatch(/check the bridge is running/i);
  });

  it('REQ-SB-SEC-026: an ordinary bridge failure mentions no cap (the negative control)', async () => {
    // NON-VACUITY. Without this, appending the truncation prose unconditionally —
    // or classifying every bridge failure as a truncation — passes both arms above
    // and puts "raise CLAUDE_BRIDGE_MAX_OUTPUT_BYTES" on every transport outage.
    bridgeOn = true;
    bridgeTruncated = false;
    bridgeError = new Error('claude bridge error 502: upstream gone');
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.failures[0].truncated).toBe(false);
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');
    expect(r.coverage.skipHint).not.toMatch(/OUTPUT SIZE CAP/);
    expect(r.coverage.skipHint).not.toMatch(/CLAUDE_BRIDGE_MAX_OUTPUT_BYTES/);
  });

  it('a MIXED failure set is not called a bridge outage', async () => {
    // `every`, not `some`. One bridge hiccup among unrelated stage errors is not a
    // bridge outage, and naming it one would send the operator to restart a healthy
    // bridge while the real fault goes unexamined.
    bridgeOn = false;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2'] });
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({ ok: false, status: 500, text: async () => 'api exploded' });

    const r = await verifyTopFindingsForScan('scan-1');
    expect(r.failed).toBe(2);
    expect(r.coverage.skipReason).toBe('llm_stage_error');
  });

  it('the failure sink is OPTIONAL — direct callers are unaffected', async () => {
    // verifyFindingWithLLM is exported and callable directly. Adding a required
    // parameter would have churned every existing caller and test; the sink is
    // opt-in and the `null` return is unchanged.
    bridgeOn = true;
    bridgeError = new Error('claude bridge error 502: upstream gone');
    setupDb({ finding: finding(), optIn: true });

    await expect(verifyFindingWithLLM('f1')).resolves.toBeNull();

    const sink: VerifierFailureSink = [];
    await expect(verifyFindingWithLLM('f1', sink)).resolves.toBeNull();
    expect(sink).toHaveLength(1);
    expect(sink[0]).toMatchObject({ findingId: 'f1', transport: 'bridge' });
  });

  it('a secret in the transport error never reaches the coverage record', async () => {
    // REQ-SB-SEC-046: the failure reason travels into scanners_executed and from
    // there into the markdown report and SARIF. It is redacted at capture.
    bridgeOn = true;
    bridgeError = new Error(`claude bridge error 500: DB_PASSWORD=${SECRET}`);
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    // Length FIRST, deliberately. `expect(r.failures[0].reason)` as the opening
    // assertion throws a TypeError on a pre-fix build — a failing test, but the WEAK
    // mode (the shape does not exist) rather than a refuted assertion. Asserting the
    // length first yields "expected undefined to have a length of 1", a real
    // refutation with a real diff. Same reasoning as scripts/inc1-negative-control.sh.
    expect(r.failures?.length ?? 0).toBe(1);
    expect(r.failures[0].reason).not.toContain(SECRET);
    expect(JSON.stringify(r.coverage)).not.toContain(SECRET);
  });
});

// ─── REQ-SB-011 (budget clause) — the SECOND metered call site pays into the ────
//     shared per-scan ceiling
//
// MEASURED PRE-FIX STATE (2026-08-15 adversarial pass): `grep -c budget
// llm-verifier.ts` → 0. `verifyTopFindingsForScan(scanId)` took no budget handle, and
// its bridge branch called `bridgeComplete`, which reports no usage at all. The stage
// issued up to LLM_VERIFY_MAX_FINDINGS completions per scan and charged them to
// nothing, so the "single per-scan ceiling" llm-vuln-scan, llm-threatmodel, llm-triage
// and llm-patch all share was, in aggregate, not a ceiling.
//
// The requirement's own acceptance clause is "verifier token usage appears in the
// scan's aggregate budget accounting", so every arm below asserts on the BUDGET
// OBJECT's arithmetic — `remaining()` before vs after — never on a source grep and
// never on a log line.
describe('REQ-SB-011 §budget — llm-verifier debits the shared ScanTokenBudget', () => {
  it('API transport: the budget falls by the usage the TRANSPORT REPORTED, not an estimate', async () => {
    // REQ-SB-006: "non-zero input+output tokens sourced from the transport's own
    // usage report (not an estimate)". `apiVerdict` reports usage {10, 5}; the drop
    // must be exactly 15. An estimate over this prompt would be in the hundreds, so
    // this number also discriminates the real-usage path from the fallback.
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    const budget = new ScanTokenBudget(1000);
    const before = budget.remaining();

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.verified).toBe(1);
    expect(before - budget.remaining()).toBe(15);
  });

  it('BRIDGE transport: the budget falls by the outcome usage, on the estimated path too', async () => {
    // The shipped default transport. Its counts are estimates and say so
    // (`usageEstimated`), but an estimate restores the BOUND — charging zero here
    // would leave the ceiling nominally present and actually absent, which is the
    // exact state this clause closes.
    bridgeOn = true;
    bridgeUsage = { inputTokens: 123, outputTokens: 45 };
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    const budget = new ScanTokenBudget(1000);
    const before = budget.remaining();

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.verified).toBe(1);
    expect(bridgeCalls).toHaveLength(1);
    expect(before - budget.remaining()).toBe(168);
  });

  it('the debit ACCUMULATES across the loop — three findings, three charges', async () => {
    // A single-call arm cannot tell "charged once per call" from "charged once per
    // stage", and the whole failure mode being closed is a per-finding loop that
    // spends N times against a ceiling it never touches.
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2', 'f3'] });
    const budget = new ScanTokenBudget(1000);
    const before = budget.remaining();

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.verified).toBe(3);
    expect(before - budget.remaining()).toBe(45); // 3 × 15
  });

  it('a FAILED call still charges what it sent (a failing prompt cannot be retried for free)', async () => {
    bridgeOn = true;
    bridgeError = new Error('claude bridge error 502: upstream gone');
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    const budget = new ScanTokenBudget(1000);
    const before = budget.remaining();

    const r = await verifyTopFindingsForScan('scan-1', budget);

    // Still recorded as a failure — the debit did not launder the outage into a
    // success (the bridge wrapper never throws, so the stage re-throws its error).
    expect(r.failed).toBe(1);
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');
    // Input charged, output zero: the host consumed the prompt before it broke.
    expect(before - budget.remaining()).toBe(123);
  });

  it('a response with NO usage block falls back to the estimator rather than to zero', async () => {
    // A transport that stops reporting usage must not silently become free.
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        content: [{ type: 'text', text: JSON.stringify({ verified: false, reasoning: 'no', confidence: 0.2 }) }],
        // no `usage`
      }),
    });
    const budget = new ScanTokenBudget(100_000);
    const before = budget.remaining();

    await verifyTopFindingsForScan('scan-1', budget);

    const body = JSON.parse((mockFetch.mock.calls[0][1] as { body: string }).body) as {
      messages: Array<{ content: string }>;
    };
    const expected =
      estimateTokens(body.messages[0].content)
      + estimateTokens(JSON.stringify({ verified: false, reasoning: 'no', confidence: 0.2 }));
    expect(before - budget.remaining()).toBe(expected);
    expect(before - budget.remaining()).toBeGreaterThan(0);
  });

  it('the shared budget is OPTIONAL — a caller that passes none behaves exactly as before', async () => {
    // scan.queue.ts still calls `verifyTopFindingsForScan(scanId)` with one argument
    // until the call-site line is applied. That path must keep working, mint its own
    // budget, and report no gap.
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.verified).toBe(2);
    expect(r.unattempted).toBe(0);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipped).toBe(false);
  });
});

describe('REQ-SB-011 §budget — exhaustion degrades the way triage does: loud, recorded, never silent', () => {
  it('exhausted MID-STAGE: the un-run findings are COUNTED and reported, not dropped', async () => {
    // The budget affords exactly one 15-token call, so findings 2 and 3 are never
    // reached. Triage's rule (llm-triage.ts:696-719) and patch's (llm-patch.ts:347)
    // are the same rule: stop calling, COUNT what was skipped, and say so in the
    // coverage record with `llm_budget_exhausted` — which is a member of GAP_REASONS,
    // so the scan is scored as having a coverage gap.
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2', 'f3'] });
    const budget = new ScanTokenBudget(15);

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.attempted).toBe(3);
    expect(r.verified).toBe(1);
    expect(r.failed).toBe(0);
    // NOT SILENT: the two findings that were never assessed are on the record.
    expect(r.unattempted).toBe(2);
    // NOT ISSUED: the guard runs BEFORE the call, so an exhausted budget costs nothing.
    expect(mockFetch).toHaveBeenCalledTimes(1);

    // RECORDED, in the same vocabulary triage and patch use for this condition.
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_budget_exhausted');
    // `success: true` deliberately — `llm_budget_exhausted` is in GAP_REASONS and
    // classifyCoverage reaches that lookup precisely because success is true, which
    // is how triage and patch already price this. `false` would additionally apply
    // the coverage ceiling and make this stage punish an exhausted budget harder than
    // the stages that exhausted it.
    expect(r.coverage.success).toBe(true);
    // LOUD: the hint must forbid reading "unverified" as "confirmed safe".
    expect(r.coverage.skipHint).toMatch(/never verified/i);
    expect(r.coverage.skipHint).toMatch(/NOT confirmed non-exploitable/);
    expect(r.coverage.skipHint).toContain('2 of 3');
  });

  it('arrives ALREADY exhausted (a prior stage drained it): zero calls, everything counted', async () => {
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2'] });
    const budget = new ScanTokenBudget(0);

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.verified).toBe(0);
    expect(r.attempted).toBe(2);
    expect(r.unattempted).toBe(2);
    expect(mockFetch).not.toHaveBeenCalled();
    expect(r.coverage.skipReason).toBe('llm_budget_exhausted');
  });

  it('a HARD failure outranks the budget in the reason code, and the budget gap survives in the hint', async () => {
    // Reason precedence, matching triage's stated rule: "a vote that ERRORED is a
    // harder failure than one that was never affordable". The budget casualties must
    // not vanish just because something else broke first — that would under-report
    // the gap the operator has to close.
    bridgeOn = false;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1', 'f2', 'f3'] });
    mockFetch.mockReset();
    // Fails, but the failure branch still charges the estimated input, and 30 tokens
    // of ceiling is nowhere near enough for a second finding.
    mockFetch.mockResolvedValue({ ok: false, status: 500, text: async () => 'api exploded' });
    const budget = new ScanTokenBudget(30);

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.failed).toBe(1);
    expect(r.unattempted).toBe(2);
    expect(r.coverage.skipReason).toBe('llm_stage_error');
    expect(r.coverage.skipHint).toMatch(/A further 2 finding\(s\) were never attempted/);
  });

  it('GUARD: an empty failure set is never reported as "every failure was on the bridge"', async () => {
    // `failures.every(...)` is vacuously true on an empty array. Before the budget
    // branch existed nothing could reach the classifier with zero failures; now the
    // budget path can, and mislabelling it `llm_bridge_unavailable` would send the
    // operator to restart a bridge that never failed.
    bridgeOn = true;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });
    const budget = new ScanTokenBudget(0);

    const r = await verifyTopFindingsForScan('scan-1', budget);

    expect(r.failed).toBe(0);
    expect(r.coverage.skipReason).toBe('llm_budget_exhausted');
    expect(r.coverage.skipReason).not.toBe('llm_bridge_unavailable');
    expect(bridgeCalls).toHaveLength(0);
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 0.2.2 — the verifier chooses its transport by the ONE shared rule (llm-transport.ts)
// ═══════════════════════════════════════════════════════════════════════════════
//
// Through 0.2.1 this file's subject tried the bridge FIRST and `llm-agent.ts` tried
// the API key FIRST, so with both configured one scan split across two transports.
// The API transport is configured in every arm here (`mockEnv` above); these arms
// vary what the operator said about the runner.

describe('0.2.2 — transport precedence in the verifier', () => {
  it('both configured, NO choice: a loud skip, and NOTHING is sent on either transport', async () => {
    bridgeOn = true;              // the runner is up and its secrets are readable
    transportSetting = undefined; // ...and LLM_TRANSPORT says nothing
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.verified).toBe(0);
    expect(r.attempted).toBe(0);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_transport_misconfigured');
    expect(r.coverage.skipHint).toContain('LLM_TRANSPORT');
    expect(mockFetch, 'the verifier picked the API transport by itself').not.toHaveBeenCalled();
    expect(bridgeCalls, 'the verifier picked the runner by itself').toHaveLength(0);
    // Reported BEFORE any project or finding is read: no query ran either.
    expect(dbExecute).not.toHaveBeenCalled();
  });

  it('both configured, LLM_TRANSPORT=api-key: the API is used and the runner is NOT (the reverse of 0.2.1)', async () => {
    // In 0.2.1 a configured bridge always won here. An operator who says `api-key`
    // must get the API transport even with a healthy runner beside it.
    bridgeOn = true;
    transportSetting = 'api-key';
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.attempted).toBe(1);
    expect(mockFetch).toHaveBeenCalledTimes(1);
    expect(String(mockFetch.mock.calls[0][0])).toBe('https://api.anthropic.com/v1/messages');
    expect(bridgeCalls).toHaveLength(0);
  });

  it('both configured, LLM_TRANSPORT=runner: the runner is used and the API is NOT', async () => {
    bridgeOn = true;
    transportSetting = 'runner';
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.attempted).toBe(1);
    expect(bridgeCalls).toHaveLength(1);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('runner chosen but NOT usable, API transport also configured: no fallback to it', async () => {
    // LLM_TRANSPORT=runner and the URL is set, but the runner's token and HMAC key are
    // not readable (the service was never started). The API transport is configured
    // and working one line away, and must not be touched.
    bridgeOn = false;
    transportSetting = 'runner';
    runnerUrlSet = true;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.verified).toBe(0);
    expect(mockFetch, 'the verifier fell back to the API transport').not.toHaveBeenCalled();
    expect(bridgeCalls).toHaveLength(0);
    // And the failure is on the record, not silent.
    expect(r.failed).toBe(1);
    expect(r.coverage.success).toBe(false);
  });

  it('LLM_TRANSPORT names a transport that is not configured: a loud skip, nothing sent', async () => {
    bridgeOn = false;
    transportSetting = 'runner';   // ...but no runner URL, only the API transport
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.coverage.skipReason).toBe('llm_transport_misconfigured');
    expect(r.coverage.skipHint).toMatch(/not used as a fallback/);
    expect(mockFetch).not.toHaveBeenCalled();
    expect(bridgeCalls).toHaveLength(0);
  });

  it('F1: a key that is merely PRESENT, with no LLM_TRANSPORT, is not used', async () => {
    // The shell-export case: Compose passed a key into the container and nobody chose
    // a transport. No runner anywhere. The verifier must not treat presence as choice.
    bridgeOn = false;
    transportSetting = undefined;
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.attempted).toBe(0);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_transport_misconfigured');
    expect(r.coverage.skipHint).toMatch(/configured but none is chosen/);
    expect(r.coverage.skipHint).toContain('LLM_TRANSPORT');
    expect(mockFetch, 'the verifier used a key nobody chose').not.toHaveBeenCalled();
    expect(bridgeCalls).toHaveLength(0);
    expect(dbExecute).not.toHaveBeenCalled();
  });

  it('NON-VACUITY: with the API transport configured AND chosen the same call DOES go out', async () => {
    // Every arm above asserts that something was NOT called. This is the control that
    // those assertions are not simply true of a harness that never calls anything.
    transportSetting = 'api-key';
    setupDb({ finding: finding(), optIn: true, scanFindingIds: ['f1'] });

    const r = await verifyTopFindingsForScan('scan-1');

    expect(r.attempted).toBe(1);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });
});
