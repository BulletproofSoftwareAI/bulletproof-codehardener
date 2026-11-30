/**
 * REQ-SB-SEC-037 — THE CALLER-WIRING HALF: a live audit record becomes COMPLETE.
 *
 * ── WHAT WAS STILL BROKEN AFTER THE TRANSPORT HALF ───────────────────────────
 * `20c43501` closed the transport: `claude-bridge-client.ts` serialises
 * `context: {scanId, projectId, consent}` into the ONE `rawBody` the HMAC covers,
 * and OMITS the key entirely when the caller supplies nothing. The bridge's
 * receiving half is older still — it validates, control-strips, length-caps and
 * labels the group `contextSource: 'caller_asserted'`.
 *
 * NEITHER PRODUCTION CALLER SENT ONE. `runViaBridge` (llm-agent.ts) and
 * `callAnthropicAPI` (llm-verifier.ts) both called without a context, so every
 * record a scan actually produced carried `scanId: null, projectId: null,
 * consent: null`, and the row's first acceptance clause — "after a scan the record
 * exists and is COMPLETE" — was unsatisfiable no matter what the bridge did. The
 * commit that landed the transport said so in `BridgeAuditContext`'s RESIDUAL
 * rather than claiming the row. This suite is the increment that pays it off.
 *
 * ── WHY THESE ARMS ASSERT ON BYTES, NOT ON CALL ARGUMENTS ────────────────────
 * Every arm below drives the REAL `claude-bridge-client` with a captured `fetch`
 * and reads `JSON.parse(request.body)`. Asserting that `runViaBridge` passed some
 * object to a MOCKED `bridgeCompleteAsOutcome` would pass against a client that
 * accepted the context and dropped it — which is the exact class of defect the
 * transport half existed to close, and would leave this row green with the record
 * still three-nulls. What the operator reads is written from the bytes; so is this.
 *
 * ── AND WHY THE OMISSION ARM IS NOT OPTIONAL ─────────────────────────────────
 * Those bytes are the signed bytes. A caller with no scan context must keep
 * sending exactly what it sent before, or every existing caller's signature input
 * changes for a field that completes nothing (the bridge already records absence
 * explicitly). Completeness and byte-identity are one requirement with two arms;
 * an increment that proves only the first has moved the defect rather than fixed
 * it.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createHmac } from 'node:crypto';
import { promises as fs } from 'node:fs';

const HMAC_KEY = 'test-hmac-key';

/**
 * ANTHROPIC_API_KEY IS EMPTY, DELIBERATELY. That is the shipped configuration
 * (`docker-compose.yml` pins it to `""`), and it is the ONLY configuration in
 * which these call sites reach the bridge at all — with a key present both take
 * the direct-API path, which writes no host audit record for a context to
 * complete. A fixture with a key would exercise the one transport this
 * requirement does not govern.
 */
const mockEnv: Record<string, unknown> = {
  ANTHROPIC_API_KEY: '',
  // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it. This whole file
  // is about the runner (bridge) limb, so the fixture's operator chose it.
  LLM_TRANSPORT: 'runner',
  CLAUDE_BRIDGE_URL: 'http://host.docker.internal:7010',
  CLAUDE_BRIDGE_TOKEN: 'test-bearer',
  CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY,
  LLM_VERIFY_MODEL: 'claude-haiku-test',
  LLM_VERIFY_MAX_FINDINGS: 10,
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_THREATMODEL_MAX_ITERATIONS: 14,
  LLM_THREATMODEL_MAX_TOKENS: 150_000,
  LLM_THREATMODEL_REQUEST_TIMEOUT_MS: 120_000,
  LLM_SCAN_MAX_TOTAL_TOKENS: 2_000_000,
  // The two post-pipeline stages. `LLM_TRIAGE_VOTES: 3` is the shipped default and
  // is load-bearing for section D: the per-vote arm only means something if the
  // round issues more than one bridge call.
  LLM_TRIAGE_VOTES: 3,
  LLM_TRIAGE_MAX_FINDINGS: 20,
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_PATCH_MAX_FINDINGS: 5,
  LOG_LEVEL: 'silent',
  NODE_ENV: 'test',
};
vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  // "LLM_TRANSPORT names a configured transport" in the real module — true here on
  // the bridge limb, which is the point of the fixture.
  get llmVerifyEnabled() { return true; },
  isDev: false,
}));

vi.mock('../../utils/logger.js', () => ({
  logger: { child: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }) },
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
const poolQuery = vi.fn().mockResolvedValue({ rows: [] });
const poolClient = { query: (...a: unknown[]) => poolQuery(...a), release: vi.fn() };
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a) },
  pool: { connect: async () => poolClient },
}));
vi.mock('drizzle-orm', async () => ({
  // The SPLICING mock, not the flat one: `CONSENT_SELECT` is a nested fragment and
  // the flat mock drops its text out of `strings`, so the router below would stop
  // recognising the consent queries and the gate would silently read `undefined`.
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

vi.mock('./code-analysis.js', () => ({ runCodeAnalysis: vi.fn().mockResolvedValue(null) }));

const fetchMock = vi.fn();
vi.stubGlobal('fetch', fetchMock);

/** REQ-SB-SEC-039 / -018 — the verdicts a HEALTHY bridge returns. A body without
 * them is a distinct test case (an old bridge) that the client REFUSES, so they
 * are stated rather than defaulted. */
const CLEAN_CONTAINMENT = { checked: true, violation: false, scratchRemoved: true };
const CLEAN_ISOLATION = { checked: true, verified: true, deviation: false, reasonCode: null };
const okBridge = (text: string) => ({
  ok: true,
  status: 200,
  json: async () => ({
    ok: true, text, containment: CLEAN_CONTAINMENT, isolation: CLEAN_ISOLATION,
  }),
});

const sqlText = (q: { strings: readonly string[] }): string =>
  q.strings.join(' ').replace(/\s+/g, ' ').trim();

/** The request `fetch` was called with, as the bridge would have buffered it. */
const rawBodyOf = (call = 0): string => fetchMock.mock.calls[call][1].body as string;
const headersOf = (call = 0): Record<string, string> =>
  fetchMock.mock.calls[call][1].headers as Record<string, string>;
const sentContext = (call = 0): Record<string, unknown> | undefined =>
  (JSON.parse(rawBodyOf(call)) as { context?: Record<string, unknown> }).context;

beforeEach(() => {
  vi.clearAllMocks();
  fetchMock.mockResolvedValue(okBridge('BRIDGE TEXT'));
  poolQuery.mockResolvedValue({ rows: [] });
  dbExecute.mockResolvedValue({ rows: [] });
});
afterEach(() => vi.restoreAllMocks());

// ═════════════════════════════════════════════════════════════════════════════
// A. `runViaBridge` — the transport four of the five assurance stages ride on
// ═════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-SEC-037 — runViaBridge threads the audit context onto the wire', () => {
  const OPTS = {
    systemPrompt: 'SYS',
    userPrompt: 'USER',
    model: 'claude-haiku-test',
    targetDir: '/tmp',
  };

  it('a scan-supplied context reaches the signed rawBody COMPLETE — no field null', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');

    await runBoundedAgent({
      ...OPTS,
      auditContext: { scanId: 'scan-abc-123', projectId: 'proj-xyz', consent: 'granted' },
    } as never);

    // THE CLAUSE. Not "a context key exists" — the record is COMPLETE, which is
    // the word the acceptance criterion uses and the thing that was false.
    const ctx = sentContext();
    expect(ctx, 'runViaBridge sent no audit context at all').toBeDefined();
    expect(ctx).toEqual({
      scanId: 'scan-abc-123', projectId: 'proj-xyz', consent: 'granted',
    });
    for (const [k, v] of Object.entries(ctx!)) {
      expect(v, `${k} reached the record as null/undefined — the pre-fix state`).not.toBeNull();
      expect(v, `${k} reached the record as null/undefined — the pre-fix state`).toBeDefined();
    }
  });

  it('the context is COVERED BY the signature, not merely carried beside it', async () => {
    // An unsigned context is one whoever captured the request can rewrite, and a
    // rewritable audit record is not an audit record. The differential below is
    // what makes this an assertion rather than a restatement: a client that signed
    // a context-free body and appended the context to the sent bytes would satisfy
    // the first `expect` and fail the second.
    const { runBoundedAgent } = await import('./llm-agent.js');
    const mod = await import('./claude-bridge-client.js');

    await runBoundedAgent({
      ...OPTS,
      auditContext: { scanId: 'scan-abc-123', projectId: 'proj-xyz', consent: 'granted' },
    } as never);

    const h = headersOf();
    const body = rawBodyOf();
    const expected = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage('POST', '/v1/complete', h['x-bridge-ts'], body, h['x-bridge-nonce']))
      .digest('hex');
    expect(h['x-bridge-sig']).toBe(expected);

    const withoutContext = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage(
        'POST', '/v1/complete', h['x-bridge-ts'],
        JSON.stringify({ prompt: 'SYS\n\nUSER', model: 'claude-haiku-test' }),
        h['x-bridge-nonce'],
      ))
      .digest('hex');
    expect(withoutContext, 'the context contributes nothing to the mac').not.toBe(h['x-bridge-sig']);
  });

  it('a context-free call sends BYTE-IDENTICAL bytes — the regression guard', async () => {
    // The other half of the requirement. These bytes are the signed bytes and are
    // what `claude-bridge.security.test.ts` drives the real bridge with. A caller
    // that genuinely has no scan context (a standalone or exported entry point)
    // must send an unchanged request: an empty `context: {}` shell would alter
    // every such request while completing nothing, because the bridge already
    // records absence as explicit nulls plus `contextSource: 'caller_asserted'`.
    const { runBoundedAgent } = await import('./llm-agent.js');

    await runBoundedAgent({ ...OPTS } as never);

    expect(rawBodyOf()).toBe(JSON.stringify({
      prompt: 'SYS\n\nUSER', model: 'claude-haiku-test',
    }));
    expect(JSON.parse(rawBodyOf())).not.toHaveProperty('context');
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// B. The STAGE supplies it — this is the arm about LIVE records
// ═════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-SEC-037 — a scan-initiated bridge call carries the scan it belongs to', () => {
  /**
   * `llm-threatmodel` is the pre-pass: the FIRST bridge call any deep/full scan
   * makes, and one of the two production sites named in the residual. Driving the
   * real stage (not `runBoundedAgent` directly) is the whole point — the defect was
   * never that the agent could not carry a context, it was that no stage handed it
   * one. An arm that constructed the context itself would prove nothing.
   */
  const jobData = () => ({
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'deep', branch: 'main', scanners: [],
  });

  beforeEach(() => {
    // /scan-target does not exist in the test environment; the inventory walk and
    // the agent's realpath are stubbed exactly as llm-threatmodel.test.ts does it.
    vi.spyOn(fs, 'readdir').mockResolvedValue([] as never);
    vi.spyOn(fs, 'realpath').mockResolvedValue('/scan-target' as never);

    dbExecute.mockImplementation(async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      // The consent gate: GRANTED, so the stage proceeds to the transport. The
      // audit context's `consent` must be this decision projected, not a literal.
      if (text.includes('llm_analysis_enabled')) {
        return { rows: [{ llm_analysis_enabled: true }] };
      }
      // No stored threat model ⇒ the regenerate path ⇒ a bridge call.
      return { rows: [] };
    });
  });

  it('llm-threatmodel sends this scan\'s ids and the RESOLVED consent', async () => {
    const { runLlmThreatmodel } = await import('./llm-threatmodel.js');

    await runLlmThreatmodel(jobData() as never);

    // The stage's own terminal state is irrelevant here (the bridge returns junk,
    // so generation fails validity and rolls back). What is asserted is the record
    // the HOST wrote while it ran — which is the artifact the requirement is about.
    expect(fetchMock, 'the stage never reached the bridge').toHaveBeenCalled();
    expect(sentContext()).toEqual({
      scanId: 'scan-1', projectId: 'proj-1', consent: 'granted',
    });
  });

  it('the consent it sends is the GATE\'S decision, not a hardcoded \'granted\'', async () => {
    // The mutation this arm defends against is the plausible one: writing
    // `consent: 'granted'` at the call site because the deny branch returned three
    // lines up. That literal keeps reading `granted` after any reordering that makes
    // it false — an audit record echoing the code's intent instead of the decision.
    //
    // Driven through the ONE knob the gate reads. A non-boolean `true` is an
    // ANSWERED question whose answer is no (`classifyConsentRow`), so the stage must
    // deny and issue NO bridge call at all — there is no state in which this
    // transport runs and the record may say something other than what was decided.
    dbExecute.mockImplementation(async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      if (text.includes('llm_analysis_enabled')) {
        return { rows: [{ llm_analysis_enabled: 'true' }] };
      }
      return { rows: [] };
    });

    const { runLlmThreatmodel } = await import('./llm-threatmodel.js');
    const result = await runLlmThreatmodel(jobData() as never);

    expect(result.skipReason).toBe('llm_not_opted_in');
    expect(fetchMock, 'a denied project still reached the bridge').not.toHaveBeenCalled();
  });

  it('llm-vuln-scan\'s FIRST dispatch carries it too — the stage makes three', async () => {
    // The other stage named in the residual, and the one where partial threading is
    // the live risk: it dispatches three times (recon, focus-area fan-out,
    // confidence pass) through two helpers with their own parameter lists. A record
    // that is complete for some of a scan's invocations and three-nulls for others
    // is worse than uniformly absent — it makes a wiring gap look like a bridge
    // fault. This drives the recon dispatch, the first one a scan without a usable
    // threat model reaches.
    const { runLlmVulnScan } = await import('./llm-vuln-scan.js');

    await runLlmVulnScan(jobData() as never);

    expect(fetchMock, 'the stage never reached the bridge').toHaveBeenCalled();
    expect(sentContext()).toEqual({
      scanId: 'scan-1', projectId: 'proj-1', consent: 'granted',
    });
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// C. `callAnthropicAPI` — the second production site named in the residual
// ═════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-SEC-037 — llm-verifier completes the record from the row it already reads', () => {
  const VERDICT = JSON.stringify({
    verified: true, reasoning: 'clean', confidence: 0.9, exploitSteps: [],
  });

  beforeEach(() => {
    fetchMock.mockResolvedValue(okBridge(VERDICT));
    dbExecute.mockImplementation(async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      // The per-finding co-fetch. `scan_id` and `project_id` are SELECTED off the
      // joins that were already there for the consent column — the ids are read,
      // never inferred, and never invented when the row lacks them.
      if (text.includes('FROM findings f')) {
        return {
          rows: [{
            title: 'SQL injection', severity: 'high', scanner: 'semgrep',
            rule_id: 'r1', cwe_id: 'CWE-89', file_path: 'a.ts', line_number: 3,
            description: 'unsanitised input', code_snippet: 'db.query(x)',
            metadata: {}, exploitability: 'confirmed',
            scan_id: 'scan-77', project_id: 'proj-88',
            llm_analysis_enabled: true,
          }],
        };
      }
      return { rows: [] };
    });
  });

  it('sends scanId, projectId and consent for a scan-issued verification', async () => {
    const { verifyFindingWithLLM } = await import('./llm-verifier.js');

    await verifyFindingWithLLM('finding-1');

    expect(fetchMock, 'the verifier never reached the bridge').toHaveBeenCalled();
    expect(sentContext()).toEqual({
      scanId: 'scan-77', projectId: 'proj-88', consent: 'granted',
    });
  });

  it('omits — never fabricates — an id the row does not carry', async () => {
    // A finding whose row cannot supply the ids is a REAL state (a direct call, a
    // reshaped projection), and the honest record for it is the bridge's explicit
    // null plus `caller_asserted`. Inventing an id here would be worse than the
    // three nulls this increment removes: a complete-looking record that joins to
    // nothing.
    dbExecute.mockImplementation(async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      if (text.includes('FROM findings f')) {
        return {
          rows: [{
            title: 'SQL injection', severity: 'high', scanner: 'semgrep',
            rule_id: 'r1', cwe_id: 'CWE-89', file_path: 'a.ts', line_number: 3,
            description: 'unsanitised input', code_snippet: 'db.query(x)',
            metadata: {}, exploitability: 'confirmed',
            scan_id: null, project_id: null,
            llm_analysis_enabled: true,
          }],
        };
      }
      return { rows: [] };
    });

    const { verifyFindingWithLLM } = await import('./llm-verifier.js');
    await verifyFindingWithLLM('finding-1');

    const ctx = sentContext();
    expect(ctx?.scanId).toBeUndefined();
    expect(ctx?.projectId).toBeUndefined();
    // The one thing that IS known stays known: consent was resolved, so it is sent.
    expect(ctx?.consent).toBe('granted');
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// D. The two POST-PIPELINE stages — the residual `b6cbedf6` left open
// ═════════════════════════════════════════════════════════════════════════════

/**
 * `llm-triage` and `llm-patch` reach the bridge through `runBoundedAgent` exactly
 * as the three stages above do, and were the two the previous commit's RESIDUAL
 * named: three of five stages sent a complete context, and any scan running a
 * `deep`/`full` profile still produced records with three nulls from these two.
 *
 * THEY SEND TWO FIELDS, NOT THREE, AND THAT IS THE HONEST ANSWER. Neither entry
 * point holds a `ScanJobData` (both take a bare `scanId`), and neither has a query
 * that already joins `scans` at the point the context is built — `loadCandidates`
 * and `loadPatchCandidates` both select `FROM findings` unjoined, so the verifier's
 * precedent (read `s.project_id` off a join the co-fetch already had) has nothing
 * to attach to. The rule the whole requirement turns on is that an id which is not
 * held is OMITTED, never invented: a complete-looking record whose `projectId`
 * joins to nothing is worse than the nulls this work removes. The omission arms
 * below are therefore not filler — they are the half of the clause that says these
 * stages did not close the gap by guessing.
 */
describe('REQ-SB-SEC-037 — llm-triage completes the record on EVERY vote', () => {
  /** One open critical finding — enough to reach Step 3's vote loop. */
  const CANDIDATE = {
    id: 'finding-9', scanner: 'semgrep', severity: 'critical', status: 'open',
    title: 'SQL injection', description: 'unsanitised input',
    file_path: 'src/db.ts', line_number: 12, cwe_id: 'CWE-89', rule_id: 'r1',
    metadata: {},
  };

  /** `llm_analysis_enabled` decides the gate; everything else is stage plumbing. */
  const routeTriage = (consentRow: Record<string, unknown>) =>
    async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      if (text.includes('llm_analysis_enabled')) return { rows: [consentRow] };
      if (text.includes('FROM findings')) return { rows: [CANDIDATE] };
      // UPDATE findings … and the Step 4 threat-model read.
      return { rows: [] };
    };

  beforeEach(() => {
    dbExecute.mockImplementation(routeTriage({ llm_analysis_enabled: true }));
  });

  it('sends this scan\'s id and the RESOLVED consent on every one of the N votes', async () => {
    const { runTriageStage } = await import('./llm-triage.js');

    await runTriageStage('scan-tri-1');

    // THREE calls, one per vote (`LLM_TRIAGE_VOTES`). A context threaded onto the
    // first dispatch and dropped from the rest would satisfy a `sentContext()` with
    // no index and leave two-thirds of this stage's live records at three nulls —
    // which reads as an intermittent bridge fault rather than as a wiring gap.
    expect(fetchMock, 'the stage never reached the bridge').toHaveBeenCalledTimes(3);
    for (let i = 0; i < 3; i++) {
      expect(sentContext(i), `vote ${i + 1} carried no audit context`).toEqual({
        scanId: 'scan-tri-1', consent: 'granted',
      });
    }
  });

  it('OMITS projectId rather than inventing one — the id it does not hold', async () => {
    const { runTriageStage } = await import('./llm-triage.js');

    await runTriageStage('scan-tri-1');

    const ctx = sentContext();
    // Not `toBeUndefined()` alone: the key must be ABSENT FROM THE BYTES, because
    // those bytes are what the HMAC covers and what the bridge stores. A shell key
    // would change every request while completing nothing.
    expect(Object.keys(ctx!)).toEqual(['scanId', 'consent']);
    expect(rawBodyOf(), 'a projectId key reached the wire').not.toContain('projectId');
    // And the omission is not a wholesale failure to send: the two ids the stage
    // genuinely holds are on the wire.
    expect(ctx!.scanId).toBe('scan-tri-1');
    expect(ctx!.consent).toBe('granted');
  });

  it('the consent it sends is the GATE\'S decision, not a hardcoded \'granted\'', async () => {
    // The same knob as the threatmodel arm: a non-boolean column is an ANSWERED
    // question whose answer is no, so the stage must deny and issue NO bridge call.
    // There is no state in which this transport runs and the record may say
    // something other than what the gate decided.
    dbExecute.mockImplementation(routeTriage({ llm_analysis_enabled: 'true' }));

    const { runTriageStage } = await import('./llm-triage.js');
    const result = await runTriageStage('scan-tri-1');

    expect(result.coverage.skipReason).toBe('llm_not_opted_in');
    expect(fetchMock, 'a denied project still reached the bridge').not.toHaveBeenCalled();
  });
});

describe('REQ-SB-SEC-037 — llm-patch completes the record for every candidate', () => {
  const CANDIDATE = {
    id: 'finding-4', scanner: 'semgrep', severity: 'critical',
    title: 'SQL injection', description: 'unsanitised input',
    file_path: 'src/db.ts', line_number: 12, cwe_id: 'CWE-89',
    fix_description: null,
  };

  const routePatch = (consentRow: Record<string, unknown>) =>
    async (q: { strings: readonly string[] }) => {
      const text = sqlText(q);
      if (text.includes('llm_analysis_enabled')) return { rows: [consentRow] };
      if (text.includes('FROM findings')) return { rows: [CANDIDATE] };
      return { rows: [] };
    };

  beforeEach(() => {
    dbExecute.mockImplementation(routePatch({ llm_analysis_enabled: true }));
  });

  it('sends this scan\'s id and the RESOLVED consent', async () => {
    const { generateCandidatePatches } = await import('./llm-patch.js');

    await generateCandidatePatches('scan-pat-1');

    // The stage's own outcome is irrelevant here — the bridge returns junk, so the
    // parse fails and the generation is counted as a failure. What is asserted is
    // the record the HOST wrote while it ran.
    expect(fetchMock, 'the stage never reached the bridge').toHaveBeenCalled();
    expect(sentContext()).toEqual({ scanId: 'scan-pat-1', consent: 'granted' });
  });

  it('OMITS projectId rather than inventing one — the id it does not hold', async () => {
    const { generateCandidatePatches } = await import('./llm-patch.js');

    await generateCandidatePatches('scan-pat-1');

    const ctx = sentContext();
    expect(Object.keys(ctx!)).toEqual(['scanId', 'consent']);
    expect(rawBodyOf(), 'a projectId key reached the wire').not.toContain('projectId');
    expect(ctx!.scanId).toBe('scan-pat-1');
    expect(ctx!.consent).toBe('granted');
  });

  it('the consent it sends is the GATE\'S decision, not a hardcoded \'granted\'', async () => {
    dbExecute.mockImplementation(routePatch({ llm_analysis_enabled: 'true' }));

    const { generateCandidatePatches } = await import('./llm-patch.js');
    const result = await generateCandidatePatches('scan-pat-1');

    expect(result.coverage.skipReason).toBe('llm_not_opted_in');
    expect(fetchMock, 'a denied project still reached the bridge').not.toHaveBeenCalled();
  });
});
