/**
 * REQ-SB-SEC-027 AC-2 — "quota or rate exhaustion MUST back off GLOBALLY rather
 * than per-scan", acceptance criterion "simulated quota exhaustion does not spawn
 * further runners".
 *
 * WHAT WAS REFUTED, AND WHAT THESE ARMS PIN
 *
 * AC-1 (the per-invocation ceiling) was already met and tested — `ScanTokenBudget`.
 * AC-2 was not. `callMessages` walked `[1000, 2000, 4000]` and threw; the throw
 * became one stage's `stopReason: 'error'`; the next BullMQ job dispatched all five
 * LLM stages into the same shut quota and re-walked the ladder from attempt zero.
 * That is per-request backoff, which is the thing the requirement names as
 * insufficient. Nothing in the tree simulated it.
 *
 * THREE PROPERTIES, IN THE ORDER THEY MATTER:
 *   (a) spending the ladder SETS a latch that outlives the request,
 *   (b) while it holds, `runBoundedAgent` spawns NOTHING — asserted against the
 *       transport mocks, not against the return value, because "did not spawn" is
 *       a statement about calls made, and
 *   (c) the latch clears on the clock alone, so a quota outage costs a cooldown
 *       rather than a restart.
 *
 * The suite also covers the two IN-PIPELINE stages (`llm-threatmodel`,
 * `llm-vuln-scan`) that `scan.queue.ts` never dispatches: they reach the API only
 * through `runBoundedAgent`, so arm (b) is what stops them.
 *
 * TIME IS FAKE THROUGHOUT, and every test opens by jumping the clock a day
 * forward. The latch is module state with deliberately no reset path (see
 * `llm-quota-latch.ts`), so jumping the clock is BOTH the test isolation mechanism
 * and a continuous re-assertion of property (c).
 */

import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';

const bridgeConfigured = vi.fn();
const bridgeCompleteAsOutcome = vi.fn();

vi.mock('./claude-bridge-client.js', () => ({
  bridgeConfigured: (...a: unknown[]) => bridgeConfigured(...a),
  bridgeCompleteAsOutcome: (...a: unknown[]) => bridgeCompleteAsOutcome(...a),
  estimateTokens: (t: string) => Math.ceil(t.length / 4),
}));

const mockEnv: Record<string, unknown> = {
  ANTHROPIC_API_KEY: 'sk-ant-test',
  LLM_QUOTA_COOLDOWN_MS: 300000,
};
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

import { runBoundedAgent } from './llm-agent.js';
import {
  checkQuotaLatch,
  latchQuotaExhausted,
  parseRetryAfterMs,
  LlmQuotaExhaustedError,
} from './llm-quota-latch.js';

const OPTS = {
  systemPrompt: 'SYS',
  userPrompt: 'USER',
  model: 'claude-haiku-4-5-20251001',
  targetDir: '/tmp',
};

const COOLDOWN_MS = 300000;

/** Every test starts a day after the last, which clears any latch it inherited. */
let clock = Date.parse('2026-08-15T00:00:00.000Z');

const realFetch = globalThis.fetch;
const mockFetch = vi.fn();

/** A 429 the ladder will retry, then finally give up on. */
function rateLimited(headers: Record<string, string> = {}) {
  return {
    ok: false,
    status: 429,
    headers: new Headers(headers),
    text: async () => '{"type":"error","error":{"type":"rate_limit_error"}}',
  };
}

function ok200() {
  return {
    ok: true,
    status: 200,
    headers: new Headers(),
    json: async () => ({
      content: [{ type: 'text', text: 'DONE' }],
      stop_reason: 'end_turn',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

/**
 * Pump the fake clock until `promise` settles, then return it.
 *
 * The ladder sleeps 1000 + 2000 + 4000 ms between its four attempts, and under
 * fake timers those sleeps never resolve on their own. One big advance is not
 * enough: `runBoundedAgent` first does a REAL `fs.realpath`, so at the instant the
 * promise is created no timer exists yet to advance past.
 *
 * The clock is therefore pumped in slices UNTIL THE CALL SETTLES — never for a
 * fixed number of slices. Each `advanceTimersByTimeAsync` yields a real
 * event-loop turn, which is what lets the realpath (libuv threadpool) and each
 * `fetch` settle and schedule the next rung. How many turns that takes depends
 * on how loaded the threadpool is: the previous fixed 40-slice pump finished
 * before the realpath did on a busy GitHub Actions runner, left the first 429
 * parked in a fake sleep nothing would ever advance, and the test hung to its
 * 10 s timeout. A fixed cap measures the machine, not the code. Extra fake time
 * is harmless here: every latch assertion is stated against `latchedAt`.
 */
async function settle<T>(promise: Promise<T>): Promise<T> {
  let settled = false;
  promise.then(
    () => { settled = true; },
    () => { settled = true; },
  );
  while (!settled) {
    await vi.advanceTimersByTimeAsync(500);
  }
  return promise;
}

/** Drive a call that walks the retry ladder to its end. */
async function runLadderToExhaustion() {
  return settle(runBoundedAgent({ ...OPTS }));
}

describe('REQ-SB-SEC-027 AC-2 — the process-scoped quota exhaustion latch', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // clearAllMocks keeps queued mockResolvedValueOnce values. Reset the transport
    // so a test that stopped early cannot hand its leftover 429s to the next one
    // (that leak is how one hung test used to take the next one down with it).
    mockFetch.mockReset();
    vi.useFakeTimers();
    clock += 24 * 60 * 60 * 1000;
    vi.setSystemTime(clock);
    // Precondition for every arm: whatever the previous test latched has expired.
    expect(checkQuotaLatch()).toBeNull();

    mockEnv.ANTHROPIC_API_KEY = 'sk-ant-test';
    bridgeConfigured.mockResolvedValue(false);
    globalThis.fetch = mockFetch as unknown as typeof fetch;
  });

  afterAll(() => {
    vi.useRealTimers();
    globalThis.fetch = realFetch;
  });

  // ── (a) exhausting the ladder SETS the latch ────────────────────────────────

  it('spending the 429 retry ladder sets the latch (default cooldown horizon)', async () => {
    mockFetch.mockResolvedValue(rateLimited());

    const result = await runLadderToExhaustion();

    // Four attempts: the initial one plus one per backoff rung. Unchanged by this
    // work — pinned so a latch cannot be mistaken for a shortened ladder.
    expect(mockFetch).toHaveBeenCalledTimes(4);
    // The request still fails the way it always did. The latch is ADDITIVE; it does
    // not replace the per-request outcome.
    expect(result.stopReason).toBe('error');

    const latch = checkQuotaLatch();
    expect(latch, 'the ladder was spent and nothing latched — this is the refuted state').not.toBeNull();
    // Stated against `latchedAt` rather than the test's own clock: pumping the fake
    // timers through the ladder's 7s of sleeps moves the clock by an amount that is
    // an artefact of the pump, and `until === latchedAt + cooldown` is the actual
    // invariant.
    expect(latch!.until).toBe(latch!.latchedAt + COOLDOWN_MS);
    expect(latch!.horizonSource).toBe('cooldown');
  });

  it("prefers the provider's retry-after header over the configured cooldown", async () => {
    mockFetch.mockResolvedValue(rateLimited({ 'retry-after': '90' }));

    await runLadderToExhaustion();

    const latch = checkQuotaLatch();
    expect(latch!.horizonSource).toBe('retry-after');
    expect(latch!.until).toBe(latch!.latchedAt + 90_000);
  });

  it('a 429 that the ladder RECOVERS from does not latch', async () => {
    // The distinction the requirement turns on: rate limiting that the backoff
    // absorbed is not quota exhaustion, and latching on it would take the fleet
    // down for a blip the ladder already handled.
    mockFetch
      .mockResolvedValueOnce(rateLimited())
      .mockResolvedValueOnce(rateLimited())
      .mockResolvedValue(ok200());

    const result = await settle(runBoundedAgent({ ...OPTS }));

    expect(mockFetch).toHaveBeenCalledTimes(3);
    expect(result.stopReason).toBe('end_turn');
    expect(checkQuotaLatch()).toBeNull();
  });

  it('a non-429 failure does not latch', async () => {
    mockFetch.mockResolvedValue({
      ok: false, status: 500, headers: new Headers(), text: async () => 'boom',
    });

    // Settled under the pump so an unexpected retry fails the call-count assertion
    // below instead of hanging in a fake backoff sleep.
    const result = await settle(runBoundedAgent({ ...OPTS }));

    expect(result.stopReason).toBe('error');
    expect(mockFetch).toHaveBeenCalledTimes(1); // 500 is not retried by the ladder
    expect(checkQuotaLatch()).toBeNull();
  });

  // ── (b) while latched, NOTHING is spawned ───────────────────────────────────

  it('a latched process spawns no API runner — the transport is never called', async () => {
    latchQuotaExhausted(null);
    mockFetch.mockResolvedValue(ok200());

    await expect(runBoundedAgent({ ...OPTS })).rejects.toBeInstanceOf(LlmQuotaExhaustedError);

    // THE ACCEPTANCE CRITERION, stated against calls rather than return values.
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('a latched process spawns no BRIDGE runner either — the keyless default is covered', async () => {
    // The shipped configuration has no API key and routes to the host `claude`
    // CLI. A latch check placed after the transport branch would let this path
    // start a host process against a quota already known to be shut.
    mockEnv.ANTHROPIC_API_KEY = '';
    bridgeConfigured.mockResolvedValue(true);
    latchQuotaExhausted(null);

    await expect(runBoundedAgent({ ...OPTS })).rejects.toBeInstanceOf(LlmQuotaExhaustedError);

    expect(bridgeCompleteAsOutcome).not.toHaveBeenCalled();
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('the thrown error names the horizon, so the in-pipeline stages can report it', async () => {
    // `llm-threatmodel` and `llm-vuln-scan` are dispatched by pipeline.ts, not by
    // scan.queue.ts. Each has an outer catch that turns a throw into a loud
    // `llm_stage_error` skip carrying this message — so this string is the only
    // channel by which an operator learns WHY those two stages did not run.
    latchQuotaExhausted(null);

    const err = await runBoundedAgent({ ...OPTS }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(LlmQuotaExhaustedError);
    expect((err as Error).message).toContain('LLM quota exhausted');
    expect((err as Error).message).toContain(new Date(clock + COOLDOWN_MS).toISOString());
    expect((err as LlmQuotaExhaustedError).latch.until).toBe(clock + COOLDOWN_MS);
  });

  it('the throw escapes runBoundedAgent rather than becoming stopReason "error"', async () => {
    // If the check sat inside the try, the catch would bury a FLEET-level condition
    // as one stage's bad day — and callers would keep dispatching the next stage
    // because a returned AgentResult reads as "it ran and went badly".
    latchQuotaExhausted(null);

    await expect(runBoundedAgent({ ...OPTS })).rejects.toThrow(/quota exhausted/i);
  });

  // ── (c) the latch clears on the clock ───────────────────────────────────────

  it('expires after the horizon and stages run again', async () => {
    latchQuotaExhausted(null);
    expect(checkQuotaLatch()).not.toBeNull();

    // One millisecond short: still latched. Pins the boundary, so an off-by-one
    // that released early could not pass.
    vi.setSystemTime(clock + COOLDOWN_MS - 1);
    expect(checkQuotaLatch()).not.toBeNull();

    vi.setSystemTime(clock + COOLDOWN_MS);
    expect(checkQuotaLatch()).toBeNull();

    mockFetch.mockResolvedValue(ok200());
    const result = await runBoundedAgent({ ...OPTS });

    expect(result.stopReason).toBe('end_turn');
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it('the horizon only ever extends — a later, shorter latch cannot shorten it', async () => {
    // Two stages racing into the same exhausted quota both land in
    // `latchQuotaExhausted`. Concurrency must not be able to shrink the backoff it
    // is itself evidence we need.
    latchQuotaExhausted(600_000);
    const longHorizon = checkQuotaLatch()!.until;

    latchQuotaExhausted(1000);

    expect(checkQuotaLatch()!.until).toBe(longHorizon);
  });

  it('clamps an absurd retry-after so the process cannot latch itself out forever', async () => {
    // There is no manual reset path by design, so an unbounded horizon would be
    // unrecoverable short of a restart.
    latchQuotaExhausted(999_999_999_999);

    expect(checkQuotaLatch()!.until).toBe(clock + 24 * 60 * 60 * 1000);
  });

  // ── retry-after parsing ─────────────────────────────────────────────────────

  it('parses both RFC 7231 retry-after forms and rejects the useless ones', () => {
    expect(parseRetryAfterMs('30')).toBe(30_000);
    expect(parseRetryAfterMs('  30  ')).toBe(30_000);
    expect(parseRetryAfterMs(new Date(clock + 45_000).toUTCString())).toBeGreaterThan(44_000);

    // Absent, empty, unparseable, or already elapsed — all fall back to the
    // configured cooldown rather than to a horizon that expires on arrival.
    expect(parseRetryAfterMs(null)).toBeNull();
    expect(parseRetryAfterMs('')).toBeNull();
    expect(parseRetryAfterMs('soon')).toBeNull();
    expect(parseRetryAfterMs('12abc')).toBeNull();
    expect(parseRetryAfterMs('0')).toBeNull();
    expect(parseRetryAfterMs('-5')).toBeNull();
    expect(parseRetryAfterMs(new Date(clock - 60_000).toUTCString())).toBeNull();
  });
});
