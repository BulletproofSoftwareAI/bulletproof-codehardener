/**
 * INC-Q (α) — `runBoundedAgent`'s bridge transport.
 *
 * WHAT THIS INCREMENT ACTUALLY CHANGES, and why it needs its own suite:
 *
 * Before INC-Q, `runBoundedAgent` opened with an unconditional
 * `if (!apiKey) throw new NoApiKeyError()` and contained ZERO references to the
 * bridge. So "no metered key as the scan transport" — the operator's standing
 * hard limit, REQ-SB-002 — was enforced by a COMPOSE VALUE: remove the pin from
 * docker-compose and metered transport silently resumes, with nothing in the code
 * to notice, and no test anywhere that would fail.
 *
 * These arms are that missing test. The load-bearing one is
 * "the keyless configuration RUNS rather than throws", because that is the shipped
 * configuration and it was previously a guaranteed exception.
 *
 * SCOPE (operator ruling 2026-08-10, reading α): the bridge serves SINGLE-SHOT
 * calls only. It does not carry the tool loop — `claude -p` runs its own agent
 * loop with its own file tools, which must never be pointed at a scan target
 * (CR-03, CR-08). The INC-Q design gate re-examined and UPHELD that rejection.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';

const bridgeConfigured = vi.fn();
const bridgeCompleteAsOutcome = vi.fn();

vi.mock('./claude-bridge-client.js', () => ({
  bridgeConfigured: (...a: unknown[]) => bridgeConfigured(...a),
  bridgeCompleteAsOutcome: (...a: unknown[]) => bridgeCompleteAsOutcome(...a),
  estimateTokens: (t: string) => Math.ceil(t.length / 4),
}));

const mockEnv: Record<string, unknown> = { ANTHROPIC_API_KEY: '' };
vi.mock('../../config/env.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../config/env.js')>();
  return {
    ...actual,
    env: new Proxy(actual.env, {
      // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it. Unless an arm
      // sets it, this fixture models an operator who chose the transport the arm
      // configures: route A when a key is set, otherwise the runner.
      get: (t, k: string) => {
        if (k === 'LLM_TRANSPORT' && !('LLM_TRANSPORT' in mockEnv)) return mockEnv.ANTHROPIC_API_KEY ? 'api-key' : 'runner';
        return k in mockEnv ? mockEnv[k] : (t as Record<string, unknown>)[k];
      },
    }),
    llmVerifyEnabled: true,
  };
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const OPTS = {
  systemPrompt: 'SYS',
  userPrompt: 'USER',
  model: 'claude-haiku-4-5-20251001',
  targetDir: '/tmp',
};

describe('INC-Q (α) — runBoundedAgent uses the bridge when there is no API key', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnv.ANTHROPIC_API_KEY = '';
    bridgeConfigured.mockResolvedValue(true);
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: 'BRIDGE TEXT', inputTokens: 3, outputTokens: 4, usageEstimated: true,
    });
  });

  it('RUNS instead of throwing — the shipped keyless configuration', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');

    // THE REGRESSION THIS EXISTS TO PREVENT. Pre-INC-Q this threw NoApiKeyError
    // unconditionally, so every assurance stage terminated as "no API key" even
    // with a working bridge in front of it.
    const r = await runBoundedAgent({ ...OPTS } as never);

    expect(r.finalText).toBe('BRIDGE TEXT');
    expect(r.stopReason).toBe('end_turn');
    expect(r.iterations).toBe(1);
    expect(bridgeCompleteAsOutcome).toHaveBeenCalledTimes(1);
  });

  it('sends the system and user prompts as one single-shot payload', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    await runBoundedAgent({ ...OPTS } as never);

    const [prompt, opts] = bridgeCompleteAsOutcome.mock.calls[0];
    expect(prompt).toContain('SYS');
    expect(prompt).toContain('USER');
    // The model choice must survive: three stages deliberately pick different
    // models, and the bridge's allowlist is keyed on exactly this value.
    expect(opts.model).toBe('claude-haiku-4-5-20251001');
  });

  it('reports filesRead: [] — honest for a transport that offers no tools', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    const r = await runBoundedAgent({ ...OPTS } as never);

    // REQ-SB-060 makes this field REQUIRED so "a future transport cannot silently
    // omit it and reintroduce coverage-unknown-by-accident". A single-shot call
    // surfaced no files, and saying so is the point.
    expect(r.filesRead).toEqual([]);
  });

  it('a bridge FAILURE is a terminal state, never an exception', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: '', inputTokens: 3, outputTokens: 0, usageEstimated: true,
      error: 'bridge 502',
    });

    // INC-Q constraint 5. `bridgeComplete` returns a bare string and THROWS;
    // AgentResult specifies the opposite. Wiring the throwing function in would
    // turn a transport failure into an exception at a call site whose design is
    // that failures are DATA — which is how a dead stage gets reported as a
    // crashed pipeline, or swallowed by a catch that predates it.
    const r = await runBoundedAgent({ ...OPTS } as never);

    expect(r.stopReason).toBe('error');
    expect(r.error).toBe('bridge 502');
    expect(r.filesRead).toEqual([]);
  });
});

describe('INC-Q (α) — the bridge does not change behaviour where a key exists', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    bridgeConfigured.mockResolvedValue(true);
  });

  it('prefers the API key when one is configured', async () => {
    mockEnv.ANTHROPIC_API_KEY = 'sk-ant-real-key';
    const { runBoundedAgent } = await import('./llm-agent.js');

    // Not asserting on the API path's result — it would try to reach the network.
    // The assertion is that the BRIDGE was not consulted, which is what makes this
    // increment a no-op for an operator who has a key.
    await runBoundedAgent({ ...OPTS } as never).catch(() => undefined);
    expect(bridgeCompleteAsOutcome).not.toHaveBeenCalled();
  });

  it('still throws NoApiKeyError when there is NO key AND no bridge', async () => {
    mockEnv.ANTHROPIC_API_KEY = '';
    bridgeConfigured.mockResolvedValue(false);
    // 0.2.2 (F1): "no key and no bridge" is the unconfigured install, which has no
    // LLM_TRANSPORT either. Set explicitly so the fixture default does not choose one.
    mockEnv.LLM_TRANSPORT = undefined;
    const { runBoundedAgent, NoApiKeyError } = await import('./llm-agent.js');

    // The stages' `no_llm_api_key` skip vocabulary depends on this throw. INC-Q
    // narrows when it fires; it must not remove it, or a genuinely unconfigured
    // deployment would look like a working one that found nothing.
    try {
      await expect(runBoundedAgent({ ...OPTS } as never)).rejects.toBeInstanceOf(NoApiKeyError);
      expect(bridgeCompleteAsOutcome).not.toHaveBeenCalled();
    } finally {
      delete mockEnv.LLM_TRANSPORT;
    }
  });
});

describe('INC-Q (α) — constraint 4: the transport stays inside the budget', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnv.ANTHROPIC_API_KEY = '';
    bridgeConfigured.mockResolvedValue(true);
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: 'x'.repeat(400), inputTokens: 25, outputTokens: 100, usageEstimated: true,
    });
  });

  it('charges the shared scan budget', async () => {
    const { runBoundedAgent, ScanTokenBudget } = await import('./llm-agent.js');
    const budget = new ScanTokenBudget(1_000_000);

    await runBoundedAgent({ ...OPTS, budget } as never);

    // Wiring agentic stages onto a transport that reports NO token consumption
    // converts a bounded system into an unbounded one. The bridge cannot report
    // real usage until INC-J lands the JSON output format, so an ESTIMATE is
    // charged — approximately right beats a ceiling that is nominally present and
    // actually absent.
    expect(budget.remaining()).toBe(1_000_000 - 125);
  });

  it('does not call the bridge at all once the budget is exhausted', async () => {
    const { runBoundedAgent, ScanTokenBudget } = await import('./llm-agent.js');
    const budget = new ScanTokenBudget(10);
    budget.consume(10);

    const r = await runBoundedAgent({ ...OPTS, budget } as never);

    expect(r.stopReason).toBe('budget_exhausted');
    // Checked BEFORE the call, so an exhausted budget costs nothing.
    expect(bridgeCompleteAsOutcome).not.toHaveBeenCalled();
  });

  it('honours an abort signal without spending anything', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    const ac = new AbortController();
    ac.abort();

    const r = await runBoundedAgent({ ...OPTS, signal: ac.signal } as never);

    expect(r.stopReason).toBe('error');
    expect(r.error).toBe('aborted');
    expect(bridgeCompleteAsOutcome).not.toHaveBeenCalled();
  });
});

/**
 * NFR-SB-O001 — the resolved model reaches the AGENT RESULT, which is what the
 * per-invocation log line reads.
 *
 * `pipeline.ts`'s `scannerModel()` reads `evidence.modelUsed` and NOTHING ELSE — the
 * regex over `evidence.configuration` it replaced reported the CONFIGURED model as if
 * it had run, and `pipeline-observability.test.ts` has guard arms that fail if that
 * fallback is wired back in. So the only route from the host's observation to the log
 * is: bridge envelope → `BridgeAgentOutcome.resolvedModel` → `AgentResult.resolvedModel`
 * → a stage's `evidence.modelUsed`. This is the middle link.
 *
 * The absence arm is the one that matters most: `opts.model` is RIGHT THERE in this
 * function, and substituting it when the transport reported nothing is the single
 * most likely "fix" a future reader will apply. It would be a false record.
 */
describe('NFR-SB-O001 — the observed model reaches AgentResult', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnv.ANTHROPIC_API_KEY = '';
    bridgeConfigured.mockResolvedValue(true);
  });

  it('carries the model the HOST resolved, not the one this container requested', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: 'T', inputTokens: 1, outputTokens: 1, usageEstimated: false,
      resolvedModel: 'host-resolved-model-x', resolvedModelReason: 'observed_on_init_frame',
    });

    const r = await runBoundedAgent({ ...OPTS } as never);

    expect(r.resolvedModel).toBe('host-resolved-model-x');
    expect(r.resolvedModel, 'the REQUESTED model was recorded as the observation')
      .not.toBe(OPTS.model);
  });

  it('leaves the field ABSENT — never opts.model — when the transport observed none', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: 'T', inputTokens: 1, outputTokens: 1, usageEstimated: true,
      resolvedModelReason: 'not_reported_by_this_bridge',
    });

    const r = await runBoundedAgent({ ...OPTS } as never);

    // ABSENT, not `undefined`-valued: a stage spreads this into an evidence object,
    // and a present-but-undefined key serialises as a field that was asked and
    // answered with nothing.
    expect(Object.prototype.hasOwnProperty.call(r, 'resolvedModel')).toBe(false);
    expect(r.finalText, 'the call itself must still succeed on an older bridge').toBe('T');
  });

  it('records the observation even when the call FAILED — a failed stage still ran a model', async () => {
    const { runBoundedAgent } = await import('./llm-agent.js');
    bridgeCompleteAsOutcome.mockResolvedValue({
      finalText: '', inputTokens: 3, outputTokens: 0, usageEstimated: true,
      error: 'bridge 502',
      resolvedModel: 'host-resolved-model-x', resolvedModelReason: 'observed_on_init_frame',
    });

    const r = await runBoundedAgent({ ...OPTS } as never);

    expect(r.stopReason).toBe('error');
    expect(r.resolvedModel, 'a failure discarded a real observation').toBe('host-resolved-model-x');
  });
});
