import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { createHmac } from 'node:crypto';

const mockEnv: Record<string, string | undefined> = {};
vi.mock('../../config/env.js', () => ({ env: mockEnv, llmVerifyEnabled: true }));

/**
 * A STABLE warn spy, not a fresh `vi.fn()` per `createLogger()` call.
 *
 * The client binds its logger once at module scope, and `vi.resetModules()` in
 * `beforeEach` re-imports it — so a factory that minted a new spy each time would
 * hand the module under test a different object from the one an assertion holds.
 * REQ-SB-SEC-039's scratch-dir limb WARNS rather than refusing, and a warning that
 * cannot be observed is indistinguishable from silence.
 */
const { warnSpy } = vi.hoisted(() => ({ warnSpy: vi.fn() }));
vi.mock('../../utils/logger.js', () => ({
  logger: { child: () => ({ warn: warnSpy, info: vi.fn(), error: vi.fn() }) },
  createLogger: () => ({ warn: warnSpy, info: vi.fn(), error: vi.fn() }),
}));

const fetchMock = vi.fn();
vi.stubGlobal('fetch', fetchMock);

/**
 * REQ-SB-SEC-039 — the containment verdict a HEALTHY bridge returns.
 *
 * Every `ok:true` body in this file carries it, and that is not boilerplate: since
 * the client began refusing responses it cannot show to have run contained, a body
 * WITHOUT this field is a distinct test case (an old bridge) that gets refused. The
 * arms below that exercise signing, aborts and nonces are not about containment, so
 * they state the clean verdict explicitly rather than relying on a default — a
 * default would hide which of them are asserting a pass and which a refusal.
 */
const CLEAN_CONTAINMENT = { checked: true, violation: false, scratchRemoved: true };

/**
 * REQ-SB-SEC-018 (INC-J) — the isolation verdict a healthy bridge returns.
 *
 * Everything the note above says about `CLEAN_CONTAINMENT` applies verbatim: the
 * client refuses an `ok:true` response that carries no isolation verdict, so a body
 * WITHOUT this field is a distinct test case (a bridge older than INC-J) that gets
 * refused, not a neutral one.
 */
const CLEAN_ISOLATION = { checked: true, verified: true, deviation: false, reasonCode: null };

/** A successful bridge response: containment-clean AND isolation-verified. */
const okBridge = (text: string, extra: Record<string, unknown> = {}) => ({
  ok: true,
  status: 200,
  json: async () => ({
    ok: true, text, containment: CLEAN_CONTAINMENT, isolation: CLEAN_ISOLATION, ...extra,
  }),
});

let mod: typeof import('./claude-bridge-client.js');

beforeEach(async () => {
  for (const k of Object.keys(mockEnv)) delete mockEnv[k];
  fetchMock.mockReset();
  warnSpy.mockReset();
  vi.resetModules();
  mod = await import('./claude-bridge-client.js');
});
afterEach(() => vi.restoreAllMocks());

describe('claude bridge client', () => {
  it('is not configured without a URL', async () => {
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    // REQ-SB-SEC-002: two secrets now. A bearer without the signing key cannot
    // produce a request the bridge accepts, so the client reports NOT configured.
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
    expect(await mod.bridgeConfigured()).toBe(false);
  });

  it('is not configured without a token', async () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    expect(await mod.bridgeConfigured()).toBe(false);
  });

  it('is configured with both', async () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    // REQ-SB-SEC-002: two secrets now. A bearer without the signing key cannot
    // produce a request the bridge accepts, so the client reports NOT configured.
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
    expect(await mod.bridgeConfigured()).toBe(true);
  });

  it('throws NoBridgeError rather than calling out when unconfigured', async () => {
    await expect(mod.bridgeComplete('hi')).rejects.toBeInstanceOf(mod.NoBridgeError);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends the bearer token and returns text', async () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 'secret-token';
    // REQ-SB-SEC-002: two secrets now. A bearer without the signing key cannot
    // produce a request the bridge accepts, so the client reports NOT configured.
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
    fetchMock.mockResolvedValue(okBridge('RESULT'));
    const out = await mod.bridgeComplete('prompt text', { model: 'claude-haiku-4-5-20251001' });
    expect(out).toBe('RESULT');
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe('http://host.docker.internal:7010/v1/complete');
    expect((init.headers as Record<string, string>).authorization).toBe('Bearer secret-token');
    expect(JSON.parse(init.body as string)).toMatchObject({ prompt: 'prompt text', model: 'claude-haiku-4-5-20251001' });
  });

  it('NEVER falls back to api.anthropic.com on bridge failure', async () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    // REQ-SB-SEC-002: two secrets now. A bearer without the signing key cannot
    // produce a request the bridge accepts, so the client reports NOT configured.
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
    fetchMock.mockResolvedValue({ ok: false, status: 502, json: async () => ({ ok: false, error: 'boom' }) });
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/claude bridge error 502/);
    for (const [url] of fetchMock.mock.calls) {
      expect(String(url)).not.toContain('api.anthropic.com');
    }
  });

  it('strips a trailing slash from the configured origin', async () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010/';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    // REQ-SB-SEC-002: two secrets now. A bearer without the signing key cannot
    // produce a request the bridge accepts, so the client reports NOT configured.
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p');
    expect(fetchMock.mock.calls[0][0]).toBe('http://host.docker.internal:7010/v1/complete');
  });
});

/**
 * REQ-SB-009 — "MUST NOT discard partial output on timeout", at the TS boundary.
 *
 * The bridge now returns `{ok:false, error, partialText, partial:true}` when a
 * timeout interrupts a model that had already produced output. That is only worth
 * anything if the client stops dropping it: before 2026-08-15 `bridgeComplete`
 * threw a plain Error and `bridgeCompleteAsOutcome` hardcoded `finalText: ''`, so
 * the salvaged text died one layer above the fix.
 *
 * The invariant these arms hold is the PAIR: the partial rides along AND the call
 * still reports failure. `stopReason` upstream is derived from `error`, so a
 * partial can never be read as a completed analysis (the SEC-026 lesson).
 */
describe('REQ-SB-009 — partial output survives the client boundary', () => {
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  };

  it('bridgeComplete throws a BridgePartialError CARRYING the partial text', async () => {
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 504,
      json: async () => ({ ok: false, error: 'claude -p exceeded 1200ms', partial: true, partialText: 'HALF AN ANSWER' }),
    });
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.toMatchObject({ partialText: 'HALF AN ANSWER' });
  });

  it('bridgeCompleteAsOutcome returns the partial AS finalText, still flagged as an error', async () => {
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 504,
      json: async () => ({ ok: false, error: 'claude -p exceeded 1200ms', partial: true, partialText: 'HALF AN ANSWER' }),
    });
    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.finalText, 'partial output was discarded at the client boundary').toBe('HALF AN ANSWER');
    // BOTH halves. An outcome with text and no error would be read upstream as
    // stopReason 'end_turn' — a timed-out call reported as a completed one.
    expect(outcome.error, 'a partial must still report the failure').toMatch(/exceeded/);
    // Charged for what actually came back; the host produced those tokens.
    expect(outcome.outputTokens).toBeGreaterThan(0);
  });

  it('a NON-partial failure still yields empty text (the negative control)', async () => {
    // Without this, hardcoding `finalText: partialText ?? 'HALF AN ANSWER'` would
    // pass the arm above. A plain 502 carries nothing and must stay empty.
    configure();
    fetchMock.mockResolvedValue({ ok: false, status: 502, json: async () => ({ ok: false, error: 'boom' }) });
    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.finalText).toBe('');
    expect(outcome.outputTokens).toBe(0);
    expect(outcome.error).toMatch(/boom/);
  });
});

/**
 * REQ-SB-008 — "the transport MUST remain cancellable. An abort from the
 * pipeline's per-scanner timeout MUST terminate the in-flight host process."
 *
 * REFUTED by the wave-10 adversarial pass on 2026-08-15: `runViaBridge` accepted
 * `opts.signal` and never forwarded it, and this client bound only
 * `AbortSignal.timeout`. So a pipeline abort could not reach the socket; the
 * host `claude` ran to completion for a result nobody would read, holding one of
 * the two concurrency slots the whole time.
 *
 * The host-side half already worked and was already tested — the bridge treats a
 * closed socket as a client disconnect and kills the process GROUP
 * (claude-bridge.security.test.ts, SEC-025). The missing link was purely this
 * one: nobody closed the socket.
 */
describe('REQ-SB-008 — the caller abort reaches the wire', () => {
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  };

  it('composes the caller signal into the fetch, so aborting it aborts the request', async () => {
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    const ac = new AbortController();
    await mod.bridgeComplete('p', { signal: ac.signal });

    const init = fetchMock.mock.calls[0][1] as { signal?: AbortSignal };
    expect(init.signal, 'no signal reached fetch at all').toBeDefined();
    expect(init.signal!.aborted).toBe(false);
    // THE PROPERTY THAT MATTERS: aborting the CALLER's controller must abort the
    // signal the request is actually bound to. Asserting merely that some signal
    // exists would pass on the pre-fix code, which bound a bare timeout.
    ac.abort();
    expect(init.signal!.aborted, 'the caller abort did not reach the request signal').toBe(true);
  });

  it('still bounds the request when the caller passes NO signal (negative control)', async () => {
    // Without this, "always use opts.signal" would pass the arm above while
    // silently dropping the timeout bound for every existing caller.
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p');
    const init = fetchMock.mock.calls[0][1] as { signal?: AbortSignal };
    expect(init.signal).toBeDefined();
    expect(init.signal!.aborted).toBe(false);
  });

  it('bridgeCompleteAsOutcome forwards the signal too', async () => {
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    const ac = new AbortController();
    await mod.bridgeCompleteAsOutcome('p', { signal: ac.signal });
    const init = fetchMock.mock.calls[0][1] as { signal?: AbortSignal };
    ac.abort();
    expect(init.signal!.aborted, 'the outcome wrapper dropped the signal').toBe(true);
  });
});

/**
 * REQ-SB-SEC-004 — "Bridge requests MUST carry a single-use nonce with a short expiry."
 *
 * The host-side half (a captured request is accepted once) is measured against the real
 * bridge in `claude-bridge.security.test.ts`. These arms hold the CLIENT's half: that a
 * nonce is minted per call, that it is unpredictable, and — the part that makes the
 * store meaningful — that it is inside the signed bytes rather than merely alongside
 * them. A header-only nonce is re-mintable by whoever captured the request.
 */
describe('REQ-SB-SEC-004 — the client mints a signed, per-request nonce', () => {
  const HMAC_KEY = 'k';
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = HMAC_KEY;
  };
  const headersOf = (call: number): Record<string, string> =>
    fetchMock.mock.calls[call][1].headers as Record<string, string>;

  it('sends x-bridge-nonce, 32 hex characters, DIFFERENT on every call', async () => {
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p');
    await mod.bridgeComplete('p');

    const first = headersOf(0)['x-bridge-nonce'];
    const second = headersOf(1)['x-bridge-nonce'];
    expect(first, 'no nonce header — the bridge will 401 every call').toMatch(/^[0-9a-f]{32}$/);
    // A per-PROCESS nonce would satisfy "the header exists" and be consumed by the
    // bridge on the first call, breaking every call after it. It must be per-REQUEST.
    expect(second, 'the nonce is not per-request').not.toBe(first);
  });

  it('the nonce is COVERED BY the signature, not just carried beside it', async () => {
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p', { model: 'claude-haiku-4-5-20251001' });

    const h = headersOf(0);
    const body = fetchMock.mock.calls[0][1].body as string;
    const withNonce = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage('POST', '/v1/complete', h['x-bridge-ts'], body, h['x-bridge-nonce']))
      .digest('hex');
    expect(h['x-bridge-sig'], 'the signature does not match the message the bridge will reconstruct').toBe(withNonce);

    // THE DIFFERENTIAL. Without it, the assertion above would also pass on a client
    // that signed the four old fields and appended the nonce as decoration — which is
    // the version an attacker can strip.
    const withoutNonce = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage('POST', '/v1/complete', h['x-bridge-ts'], body))
      .digest('hex');
    expect(withoutNonce, 'the nonce contributes nothing to the mac — it can be swapped freely').not.toBe(withNonce);
  });
});

/**
 * REQ-SB-SEC-039 — the client REFUSES a response it cannot show to have run contained.
 *
 * ── WHAT WAS BROKEN ──────────────────────────────────────────────────────────
 * The bridge has measured containment on every exit path since SEC-039 and returns
 * `containment{checked,violation,scratchRemoved}` on every response, deliberately
 * ALWAYS PRESENT so a caller can fail closed on absence. This client destructured
 * `ok`/`text`/`error`/`partialText`/`partial` and threw the fifth key away. A
 * transcript-residue violation detected DURING the invocation therefore arrived, was
 * discarded, and the stage recorded a clean, fully-covered run scoring 1000. The
 * bridge did the work; the container binned the answer. Reproduced end-to-end as
 * FM-13 in `fault-injection-matrix.test.ts`.
 *
 * ── WHAT THESE ARMS HOLD ─────────────────────────────────────────────────────
 * The predicate is four conditions, not one, and the failure modes differ enough
 * that a test covering only `violation` would pass against a client that fails OPEN
 * on absence — the same bug one layer in. Each limb gets its own arm, plus a clean
 * control so "refuse everything" cannot masquerade as a fix.
 *
 * POSITION IS PART OF THE CONTRACT. The refusal sits AFTER the `!res.ok || !body.ok`
 * throw, so REQ-SB-009's partial-output path is untouched: a timed-out call that
 * salvaged text still throws `BridgePartialError` carrying that text. The last arm
 * pins that ordering, because a containment gate hoisted above the failure branch
 * would silently swallow every partial.
 */
describe('REQ-SB-SEC-039 — containment refusal at the client boundary', () => {
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  };

  /** A 200 verdict carrying whatever containment envelope the arm is about. */
  // `isolation` is pinned CLEAN on every arm in this block (INC-J): these arms are
  // about the SEC-039 containment verdict, and without the isolation field the
  // SEC-018 refusal would fire first — so the two passing arms below would go red and
  // the four refusing arms would pass for the wrong requirement.
  const respondWith = (containment: unknown) =>
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, text: 'VERDICT', containment, isolation: CLEAN_ISOLATION }),
    });

  it('REFUSES containment.violation:true, naming REQ-SB-SEC-039', async () => {
    configure();
    respondWith({ checked: true, violation: true, scratchRemoved: true });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);
    // The message is an operator surface and the requirement id is how they find the
    // control. Asserting only "it threw" would pass on a refusal for any other reason.
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/REQ-SB-SEC-039/);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/VIOLATION/);
    // THE POINT OF THE WHOLE CHANGE: the model's answer does not come back. A refusal
    // that threw and still returned the text somewhere would be theatre.
    await expect(mod.bridgeComplete('p')).rejects.not.toThrow(/VERDICT/);
  });

  it('REFUSES an ABSENT containment envelope — an old bridge fails CLOSED', async () => {
    // The pre-SEC-039 bridge exactly: a 200, a verdict, no envelope. This is the limb
    // most likely to be written the wrong way round, because treating a missing field
    // as "nothing to report" reads as reasonable and is INC-I R2's silent fail-open.
    configure();
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, text: 'VERDICT' }),
    });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/REQ-SB-SEC-039/);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/no containment verdict/);
  });

  it('REFUSES checked:false even when violation is false — UNMONITORED is not CLEAN', async () => {
    // `violation:false` beside `checked:false` is the default of a measurement that
    // never ran, not a finding of no residue. A predicate of `if (violation === true)`
    // alone accepts this and is wrong.
    configure();
    respondWith({ checked: false, violation: false, scratchRemoved: true });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/containment\.checked/);
  });

  it('REFUSES a malformed envelope (non-object, or checked missing entirely)', async () => {
    // Strict `!== true` rather than `=== false`, so a truncated or hostile shape lands
    // in the refusal rather than slipping past a falsy check.
    configure();
    respondWith({ violation: false, scratchRemoved: true });
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);

    respondWith('checked');
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);

    respondWith(null);
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeContainmentError);
  });

  it('PASSES a clean envelope — the refusal is not simply "always refuse"', async () => {
    // The control. Without it every arm above would pass against a client that threw
    // unconditionally, which is a dead transport rather than a fixed one.
    configure();
    respondWith(CLEAN_CONTAINMENT);

    await expect(mod.bridgeComplete('p')).resolves.toBe('VERDICT');
    expect(warnSpy, 'a clean call should not warn').not.toHaveBeenCalled();
  });

  it('WARNS but PASSES on scratchRemoved:false — hygiene is not a verdict', async () => {
    /**
     * The deliberate asymmetry, pinned so it is not "tidied" into a fourth refusal.
     * A surviving `mkdtemp` cwd is residue left behind, not evidence that this call
     * escaped confinement or that its output is untrustworthy — and discarding the
     * answer would not delete the directory. So it is loud on an operator surface,
     * which is where the fix actually happens, and the analysis still counts.
     */
    configure();
    respondWith({ checked: true, violation: false, scratchRemoved: false });

    await expect(mod.bridgeComplete('p')).resolves.toBe('VERDICT');

    // BOTH halves. "Passes" alone would also describe a client that ignored the flag.
    expect(warnSpy, 'the surviving scratch dir was silent').toHaveBeenCalledTimes(1);
    const [ctx, msg] = warnSpy.mock.calls[0];
    expect(ctx).toMatchObject({ scratchRemoved: false });
    expect(String(msg)).toMatch(/REQ-SB-SEC-039/);
    expect(String(msg)).toMatch(/scratch/i);
  });

  it('bridgeCompleteAsOutcome reports the refusal as an ERROR with NO text', async () => {
    // The wrapper never throws, so the refusal has to survive as data — otherwise the
    // gate exists in `bridgeComplete` and evaporates for every real caller, since both
    // `llm-verifier` and `runViaBridge` consume the outcome, not the throw.
    configure();
    respondWith({ checked: true, violation: true, scratchRemoved: true });

    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.error, 'the refusal did not survive into the outcome').toMatch(/REQ-SB-SEC-039/);
    // Empty, not the model's answer. `finalText` is what upstream parses into a
    // verdict; a refusal that populated it would score the very run it rejected.
    expect(outcome.finalText).toBe('');
    expect(outcome.outputTokens).toBe(0);
    // Still charged for the prompt: the host did the work regardless.
    expect(outcome.inputTokens).toBeGreaterThan(0);
  });

  it('ORDERING: a failed call with a partial is still a BridgePartialError, not a containment refusal', async () => {
    /**
     * REQ-SB-009 is not collateral damage. A `{ok:false}` timeout carries no
     * containment envelope in this arm — which, on the success path, would be a
     * refusal. It must NOT be one here: the failure branch throws first, so the
     * salvaged text still rides along. Hoisting the containment gate above that
     * branch would turn every partial into a refusal with empty text, silently
     * re-opening REQ-SB-009 one layer up from where it was fixed.
     */
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 504,
      json: async () => ({
        ok: false, error: 'claude -p exceeded 1200ms', partial: true, partialText: 'HALF AN ANSWER',
      }),
    });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.not.toBeInstanceOf(mod.BridgeContainmentError);
    await expect(mod.bridgeComplete('p')).rejects.toMatchObject({ partialText: 'HALF AN ANSWER' });
  });
});

/**
 * ── INC-J — the client half of REQ-SB-006 and REQ-SB-SEC-018 ───────────────────
 *
 * The bridge suite (`claude-bridge.streamjson.test.ts`) proves the HOST parses the
 * stream, verifies the init frame and reports real usage. These arms prove the
 * CONTAINER acts on what it is told — which is a separate failure, and the one this
 * codebase has actually shipped: FM-13 was exactly a bridge that measured
 * containment on every exit path while this client destructured four keys and threw
 * the fifth away. A verdict nobody reads is a verdict that does not exist.
 */
describe('INC-J — the client consumes real usage and the isolation verdict', () => {
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  };

  const REAL_USAGE = {
    inputTokens: 1234, outputTokens: 567, cacheCreationInputTokens: 89, cacheReadInputTokens: 10,
  };

  it('REQ-SB-006: reported usage is charged VERBATIM and flagged as measured', async () => {
    /**
     * The row's acceptance clause, at the boundary that debits the budget: *"a run
     * consumes non-zero input+output tokens sourced from the transport's own usage
     * report (not an estimate)."*
     *
     * The prompt is 40 characters, so the estimate would charge 10 input tokens and
     * the text's own chars/4 for output. The frame says 1234/567. Both are asserted
     * against the estimate explicitly rather than merely against the literal, so the
     * arm names the defect it closes instead of pinning two magic numbers.
     */
    configure();
    const PROMPT = 'a'.repeat(40);
    fetchMock.mockResolvedValue(okBridge('SHORT', { usage: REAL_USAGE, usageReported: true }));

    const outcome = await mod.bridgeCompleteAsOutcome(PROMPT);

    expect(outcome.inputTokens).toBe(1234);
    expect(outcome.outputTokens).toBe(567);
    expect(outcome.usageEstimated, 'measured counts were still labelled an estimate').toBe(false);
    expect(outcome.inputTokens, 'the chars/4 estimate is still what is being charged')
      .not.toBe(mod.estimateTokens(PROMPT));
    expect(outcome.outputTokens).not.toBe(mod.estimateTokens('SHORT'));
  });

  it('REQ-SB-006: NO usage report falls back to the estimate, and SAYS so', async () => {
    /**
     * The fallback is deliberate, not leftover. Three real cases reach it — a bridge
     * older than INC-J, a result frame with no usage block, and a call that failed
     * before any result frame — and in each the tokens were still spent host-side.
     * Charging zero would leave `ScanTokenBudget`'s ceiling nominally in place and
     * actually absent, which is the unbounded-transport hole the estimate was
     * introduced to close in the first place.
     */
    configure();
    fetchMock.mockResolvedValue(okBridge('SHORT'));

    const outcome = await mod.bridgeCompleteAsOutcome('a'.repeat(40));
    expect(outcome.inputTokens).toBe(10);
    expect(outcome.usageEstimated, 'an estimate was presented as a measurement').toBe(true);
  });

  it('REQ-SB-006: DEFENCE IN DEPTH — a half usage block on the wire is refused wholesale', async () => {
    /**
     * HONEST SCOPE, because this arm previously overstated itself and was called out
     * for it at CISO gate 3 (B1): the shape below — `{inputTokens: 1234}` with no
     * output — is one THE CURRENT BRIDGE CANNOT EMIT. Since the B1 fix, the bridge
     * requires both fields to be finite and non-negative before it populates `usage`
     * at all, so a half block never reaches this client.
     *
     * That makes this a defence-in-depth guard against a FUTURE bridge or a
     * middlebox, not the coverage for the half-block case. The real coverage is
     * bridge-side, driving the actual binary:
     * `claude-bridge.streamjson.test.ts` → "a HALF usage block falls back to the
     * LABELLED estimate" and "a GARBAGE usage block …". Cite those, not this, when
     * asking whether B1 is closed.
     *
     * It is kept rather than deleted because the property it states is still the
     * right one at this boundary — a partial block must yield NO usage rather than
     * one real number beside one invented zero, since a silently-halved charge is
     * worse for a budget than a labelled estimate: wrong AND labelled correct.
     */
    configure();
    fetchMock.mockResolvedValue(okBridge('SHORT', {
      usage: { inputTokens: 1234 }, usageReported: true,
    }));

    const outcome = await mod.bridgeCompleteAsOutcome('a'.repeat(40));
    expect(outcome.usageEstimated).toBe(true);
    expect(outcome.inputTokens).toBe(10);
  });

  it('REQ-SB-SEC-018: a DEVIATION is refused, and as its OWN error class', async () => {
    /**
     * The class matters as much as the refusal. The bridge answers a deviation with
     * `ok:false`, so a client that checked isolation only after the failure branch
     * would report it as a generic `BridgePartialError` — the transport-hiccup
     * channel — and SEC-018's "aborts the scan and records a skip" would be
     * indistinguishable from a timeout. The last two assertions are what pin that.
     */
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 502,
      json: async () => ({
        ok: false,
        error: 'isolation verification failed: mcp_servers_present',
        isolation: { checked: true, verified: false, deviation: true, reasonCode: 'mcp_servers_present' },
      }),
    });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeIsolationError);
    await expect(mod.bridgeComplete('p')).rejects.not.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/REQ-SB-SEC-018/);
  });

  it('REQ-SB-SEC-018: an ABSENT verdict on a SUCCESS is refused — a pre-INC-J bridge fails CLOSED', async () => {
    // The limb that is easiest to get wrong, so it is asserted explicitly. Treated as
    // clean, an absent field is indistinguishable from a new bridge reporting no
    // deviation — INC-I R2's silent fail-open with a green dashboard.
    configure();
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ok: true, text: 'VERDICT', containment: CLEAN_CONTAINMENT }),
    });
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeIsolationError);
  });

  it('REQ-SB-SEC-018: checked:false on a SUCCESS is refused — unverified is not clean', async () => {
    configure();
    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({
        ok: true,
        text: 'VERDICT',
        containment: CLEAN_CONTAINMENT,
        // `deviation:false` is the HONEST report when nothing was observed, which is
        // exactly why the refusal cannot key on `deviation` alone.
        isolation: { checked: false, verified: false, deviation: false, reasonCode: 'no_init_frame' },
      }),
    });
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeIsolationError);
  });

  it('REQ-SB-SEC-018: a clean verdict PASSES — the refusal is not simply "always refuse"', async () => {
    // The control. Without it every arm above passes against a dead transport.
    configure();
    fetchMock.mockResolvedValue(okBridge('VERDICT'));
    await expect(mod.bridgeComplete('p')).resolves.toBe('VERDICT');
  });

  it('ORDERING: a plain transport failure is STILL a partial-carrying error, not an isolation refusal', async () => {
    /**
     * REQ-SB-009 is not collateral damage, restated for the second gate. A timeout
     * reports `isolation.checked:false` because no session was ever described — and
     * if the deviation gate keyed on `checked` instead of on `deviation`, this would
     * become an isolation refusal with empty text, discarding the salvaged output and
     * re-opening REQ-SB-009 through the fix for a different row.
     */
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 504,
      json: async () => ({
        ok: false,
        error: 'claude -p exceeded 1200ms',
        partial: true,
        partialText: 'HALF AN ANSWER',
        isolation: { checked: false, verified: false, deviation: false, reasonCode: null },
      }),
    });

    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.not.toBeInstanceOf(mod.BridgeIsolationError);
    await expect(mod.bridgeComplete('p')).rejects.toMatchObject({ partialText: 'HALF AN ANSWER' });
  });

  it('an isolation refusal reaches the OUTCOME wrapper as a failure with no text', async () => {
    // `runViaBridge` and `llm-verifier` consume the outcome, not the throw. This is
    // where the refusal becomes a scored skip rather than a silent 1000.
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 502,
      json: async () => ({
        ok: false,
        error: 'isolation verification failed: tool_set_deviation',
        isolation: { checked: true, verified: false, deviation: true, reasonCode: 'tool_set_deviation' },
      }),
    });

    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.finalText).toBe('');
    expect(outcome.error).toMatch(/REQ-SB-SEC-018/);
    expect(outcome.outputTokens).toBe(0);
  });
});

/**
 * REQ-SB-SEC-026 — the OUTPUT BYTE CAP is a terminal state of its own.
 *
 * ── WHAT WAS BROKEN ──────────────────────────────────────────────────────────
 * The bridge has capped both streams since SEC-026 landed and NEVER returns
 * `{ok:true}` on a truncated body — it kills the child, discards the bytes, and
 * answers 502 with `truncated: true` (`claude-bridge.mjs`, MAX_OUTPUT_BYTES). That
 * half was tested end-to-end against the real bridge
 * (`claude-bridge.security.test.ts`, "oversized output is a FAILURE").
 *
 * This client destructured `ok`/`text`/`error`/`partialText`/`partial`/`containment`
 * /`isolation`/`usage` and threw `truncated` away — the same shape of loss SEC-039
 * had one increment earlier, with a different consequence. Not a fail-open: the call
 * still failed and the score still degraded. A MISATTRIBUTION. The scan record got
 * `llm_bridge_unavailable`, whose own remediation prose is "check the bridge is
 * running and reachable", for a bridge that is running, reachable, and doing exactly
 * what it was built to do. And the row does not stop at "never a clean result": it
 * requires the truncation to be "recorded as a partial-result state" with "the
 * truncation flagged in the report", which a dropped field cannot be.
 *
 * ── WHAT THESE ARMS HOLD ─────────────────────────────────────────────────────
 * The class is DISTINCT (not `BridgePartialError`), the fact survives into the
 * outcome as DATA rather than as prose in `error`, and — the control that stops the
 * fix becoming "everything is a truncation" — an ordinary failure is untouched.
 */
describe('REQ-SB-SEC-026 — a truncated response is its own terminal state', () => {
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  };
  /** The bridge's own over-cap reply, verbatim in shape. */
  const overCap = () => ({
    ok: false,
    status: 502,
    json: async () => ({
      ok: false,
      error: 'output exceeded 4194304 bytes and was discarded',
      truncated: true,
    }),
  });

  it('throws BridgeTruncationError, NOT the generic partial-failure class', async () => {
    configure();
    fetchMock.mockResolvedValue(overCap());
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgeTruncationError);
    // THE DIFFERENTIAL. `BridgeTruncationError extends Error`, deliberately not
    // `BridgePartialError`: every `instanceof BridgePartialError` upstream treats its
    // subject as salvaged evidence, and there is no salvage here — the bridge
    // discarded the body rather than shipping the prefix.
    await expect(mod.bridgeComplete('p')).rejects.not.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.toMatchObject({ truncated: true });
    // Names the requirement AND the remediation, because the wrong remediation is
    // the entire defect this closes.
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/REQ-SB-SEC-026/);
    await expect(mod.bridgeComplete('p')).rejects.toThrow(/CLAUDE_BRIDGE_MAX_OUTPUT_BYTES/);
  });

  it('the outcome wrapper carries `truncated` as DATA, with no salvaged text', async () => {
    // `runViaBridge` and `llm-verifier` consume the outcome, not the throw, and both
    // flatten `error` to a string. Without a first-class boolean the distinction dies
    // at this boundary and every consumer is back to pattern-matching prose.
    configure();
    fetchMock.mockResolvedValue(overCap());
    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.truncated, 'the truncation fact did not survive into the outcome').toBe(true);
    expect(outcome.error).toMatch(/REQ-SB-SEC-026/);
    // A fragment of an answer that parses is the thing being refused, not evidence
    // about it — the same rule REQ-SB-SEC-018 follows.
    expect(outcome.finalText).toBe('');
    expect(outcome.outputTokens).toBe(0);
  });

  it('an ORDINARY failure is untouched: truncated stays false and the class is unchanged', async () => {
    // NON-VACUITY. Without this, `truncated: true` hardcoded on every failure — or a
    // predicate keyed on `!res.ok` rather than on the flag — passes both arms above
    // and reclassifies every timeout and disconnect as an over-cap response.
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 502,
      json: async () => ({ ok: false, error: 'spawn failed: spawn ENOENT' }),
    });
    await expect(mod.bridgeComplete('p')).rejects.toBeInstanceOf(mod.BridgePartialError);
    await expect(mod.bridgeComplete('p')).rejects.not.toBeInstanceOf(mod.BridgeTruncationError);
    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.truncated).toBe(false);
    expect(outcome.error).toMatch(/spawn failed/);
  });

  it('a SUCCESSFUL call reports truncated:false — never undefined', async () => {
    // `false`, not absent. A reader cannot distinguish a missing key from "nobody
    // asked", which is the NOT_RECORDED discipline this codebase applies everywhere
    // else; on a boolean the honest answer is available, so absence is never right.
    configure();
    fetchMock.mockResolvedValue(okBridge('a whole answer'));
    const outcome = await mod.bridgeCompleteAsOutcome('p');
    expect(outcome.truncated).toBe(false);
    expect(outcome.finalText).toBe('a whole answer');
  });

  it('a truncation is DISTINGUISHABLE from a timeout that salvaged text', async () => {
    // The two nearest neighbours in the vocabulary, side by side. REQ-SB-009's
    // timeout carries evidence and must keep riding `BridgePartialError`; SEC-026's
    // cap carries none. A single class for both would have made one of the two lie.
    configure();
    fetchMock.mockResolvedValue({
      ok: false,
      status: 504,
      json: async () => ({
        ok: false, error: 'claude -p exceeded 1200ms', partial: true, partialText: 'HALF',
      }),
    });
    const timedOut = await mod.bridgeCompleteAsOutcome('p');
    expect(timedOut.truncated).toBe(false);
    expect(timedOut.finalText).toBe('HALF');

    fetchMock.mockResolvedValue(overCap());
    const capped = await mod.bridgeCompleteAsOutcome('p');
    expect(capped.truncated).toBe(true);
    expect(capped.finalText).toBe('');
  });
});

/**
 * REQ-SB-SEC-037 — the client SENDS the caller-asserted audit context.
 *
 * ── WHAT WAS BROKEN ──────────────────────────────────────────────────────────
 * The bridge's receiving half has existed and been tested since 2026-08-15:
 * `auditContext` validates `body.context`, control-strips it, length-caps it, fails
 * closed to `null`, and writes it into the append-only record labelled
 * `contextSource: 'caller_asserted'` (`claude-bridge.security.test.ts`, "caller-
 * asserted scan context is echoed, labelled, capped and control-stripped").
 *
 * Nothing ever sent it. This client serialised `{prompt, model}` and stopped, so on
 * every real invocation the record carried `scanId: null, projectId: null,
 * consent: null` and the row's acceptance clause — "after a scan the record exists
 * and is COMPLETE" — was unsatisfiable no matter what the bridge did.
 *
 * ── WHAT THESE ARMS HOLD, AND WHAT THEY DELIBERATELY DO NOT ──────────────────
 * They hold the TRANSPORT: the values reach the wire and are covered by the request
 * signature, so they cannot be stripped or rewritten in flight by whoever captured
 * the request. Composed with the bridge-side arm named above, that is the full path
 * from a caller's value to a line in `audit.jsonl`.
 *
 * They do NOT claim a production caller supplies one. Neither `runViaBridge` nor
 * `callAnthropicAPI` passes `context` today — see the RESIDUAL on
 * `BridgeAuditContext` — so live records are unchanged. An arm asserting otherwise
 * would be the fake this requirement has already been reported as once.
 */
describe('REQ-SB-SEC-037 — audit context reaches the wire, signed', () => {
  const HMAC_KEY = 'k';
  const configure = () => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = HMAC_KEY;
  };
  const bodyOf = (call: number): string => fetchMock.mock.calls[call][1].body as string;

  it('sends scanId, projectId and consent in the request body', async () => {
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p', {
      context: { scanId: 'scan-abc-123', projectId: 'proj-xyz', consent: 'granted' },
    });
    const sent = JSON.parse(bodyOf(0));
    expect(sent.context, 'the audit context never reached the wire').toEqual({
      scanId: 'scan-abc-123', projectId: 'proj-xyz', consent: 'granted',
    });
    // NO PATH FIELD, and there must never be one: NFR-SB-S002's SIGNED disposition
    // rests on this transport having no path parameter, guarded statically by
    // bridge-static-clauses.test.ts. Asserted here too because the guard reads the
    // BRIDGE, and this is the other end of the same contract.
    for (const k of ['scanPath', 'targetDir', 'path', 'cwd', 'target']) {
      expect(sent[k], `the request grew a path-shaped field (${k})`).toBeUndefined();
      expect(sent.context[k]).toBeUndefined();
    }
  });

  it('the context is COVERED BY the signature, not merely carried beside it', async () => {
    // An unsigned context is a context whoever captured the request can rewrite —
    // and the whole value of this record is that it is tamper-evident. The signature
    // is computed over the raw bytes, so this is really an assertion that ONE
    // serialisation is both signed and sent.
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p', { context: { scanId: 'scan-abc-123' } });

    const h = fetchMock.mock.calls[0][1].headers as Record<string, string>;
    const body = bodyOf(0);
    expect(body, 'the signed bytes do not contain the context').toContain('scan-abc-123');
    const expected = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage('POST', '/v1/complete', h['x-bridge-ts'], body, h['x-bridge-nonce']))
      .digest('hex');
    expect(h['x-bridge-sig']).toBe(expected);

    // THE DIFFERENTIAL: a signature computed over the body WITHOUT the context must
    // not match. Without this the arm above passes on a client that signs a
    // context-free body and appends the context to the sent bytes.
    const withoutContext = createHmac('sha256', HMAC_KEY)
      .update(mod.canonicalMessage(
        'POST', '/v1/complete', h['x-bridge-ts'],
        JSON.stringify({ prompt: 'p' }), h['x-bridge-nonce'],
      ))
      .digest('hex');
    expect(withoutContext, 'the context contributes nothing to the mac').not.toBe(h['x-bridge-sig']);
  });

  it('a caller that supplies NO context sends byte-identical bytes to before', async () => {
    // THE REGRESSION GUARD. This body is what the HMAC covers and what
    // claude-bridge.security.test.ts drives the real bridge with. An empty
    // `context: {}` shell would change every existing caller's request while adding
    // nothing to the record — the bridge already writes explicit nulls plus
    // `contextSource: 'caller_asserted'` for absence.
    configure();
    fetchMock.mockResolvedValue(okBridge('x'));
    await mod.bridgeComplete('p', { model: 'claude-haiku-4-5-20251001' });
    expect(bodyOf(0)).toBe(JSON.stringify({ prompt: 'p', model: 'claude-haiku-4-5-20251001' }));
    expect(JSON.parse(bodyOf(0))).not.toHaveProperty('context');
  });
});

/**
 * NFR-SB-O001 — the resolved model at the CLIENT boundary.
 *
 * The bridge half (does the model cross? is the exception still one string wide?) is
 * proven against the real bridge process in `claude-bridge.streamjson.test.ts` and
 * `claude-bridge.security.test.ts`. THESE arms are about what this reader does with
 * the field, and the load-bearing one is the OLD BRIDGE: a container running a newer
 * image than the operator's host bridge must keep scanning.
 *
 * WHY IT DOES NOT FAIL CLOSED, when `containment` and `isolation` do. Those two gate
 * the ANSWER — an unverified session must never be scored as a completed analysis, so
 * an absent verdict is a refusal. This one is OBSERVABILITY: a bridge that reports no
 * model still ran an isolated, contained call whose findings are good. Refusing here
 * would trade real analysis for a log field, which is the opposite trade from the one
 * SEC-018/SEC-039 make. It degrades to `not_recorded` instead — loudly, via
 * `resolvedModelReason`, which is the INC-J convention: `usageReported` /
 * `usageEstimated` label a fallback rather than hiding it, and a missing key is
 * required to read as "an older bridge is running", not as "nobody asked".
 */
describe('NFR-SB-O001 — the resolved model at the client boundary', () => {
  beforeEach(() => {
    mockEnv.CLAUDE_BRIDGE_URL = 'http://host.docker.internal:7010';
    mockEnv.CLAUDE_BRIDGE_TOKEN = 't';
    mockEnv.CLAUDE_BRIDGE_HMAC_KEY = 'k';
  });

  it('carries the observed model onto the outcome, alongside MEASURED usage', async () => {
    fetchMock.mockResolvedValue(okBridge('TEXT', {
      resolvedModel: 'host-resolved-model-x',
      resolvedModelReason: 'observed_on_init_frame',
      usage: { inputTokens: 11, outputTokens: 7, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
      usageReported: true,
    }));

    const out = await mod.bridgeCompleteAsOutcome('p', { model: 'claude-haiku-4-5-20251001' });

    // NOT the requested model — that is the false record the row exists to remove.
    expect(out.resolvedModel).toBe('host-resolved-model-x');
    expect(out.resolvedModelReason).toBe('observed_on_init_frame');
    expect(out.usageEstimated, 'the usage limb regressed — the arm would be reading a fallback').toBe(false);
  });

  it('an observation survives a call whose USAGE was unreadable (the two are independent)', async () => {
    // Coupling them would drop the model record on exactly the fallback path
    // REQ-SB-006 already labels — a stage would then report an estimate AND an
    // unknown model for a call that plainly named one.
    fetchMock.mockResolvedValue(okBridge('TEXT', {
      resolvedModel: 'host-resolved-model-x',
      usage: { inputTokens: 5 },
      usageReported: true,
    }));

    const out = await mod.bridgeCompleteAsOutcome('p');
    expect(out.usageEstimated, 'a half usage block must still fall back').toBe(true);
    expect(out.resolvedModel).toBe('host-resolved-model-x');
  });

  it('an OLD BRIDGE (no field at all) degrades to not-recorded — it does NOT fail closed', async () => {
    fetchMock.mockResolvedValue(okBridge('TEXT'));

    const out = await mod.bridgeCompleteAsOutcome('p', { model: 'claude-haiku-4-5-20251001' });

    // The call SUCCEEDS. This is the backwards-compatibility clause: a container
    // newer than the host bridge keeps producing findings.
    expect(out.error, 'an absent model field failed the call closed').toBeUndefined();
    expect(out.finalText).toBe('TEXT');
    // Absent, and never substituted with the requested id.
    expect(out.resolvedModel).toBeUndefined();
    expect(out.resolvedModelReason).toBe('not_reported_by_this_bridge');
  });

  it('an EMPTY or wrong-typed value reads as not-observed, never as a model called ""', async () => {
    for (const bad of ['', '   ', 42, null, {}]) {
      fetchMock.mockResolvedValue(okBridge('TEXT', { resolvedModel: bad }));
      const out = await mod.bridgeCompleteAsOutcome('p');
      expect(out.resolvedModel, `coerced ${JSON.stringify(bad)} into a model id`).toBeUndefined();
    }
  });

  it('a FAILED call observes nothing, and says so rather than going silent', async () => {
    fetchMock.mockResolvedValue({
      ok: false, status: 502,
      json: async () => ({ ok: false, error: 'boom', resolvedModel: 'host-resolved-model-x' }),
    });

    const out = await mod.bridgeCompleteAsOutcome('p');
    expect(out.error).toBeTruthy();
    // The throw happened before a body was accepted as usable, so the honest answer
    // is "not observed" WITH the reason — not a model id lifted off a refused response.
    expect(out.resolvedModel).toBeUndefined();
    expect(out.resolvedModelReason).toBe('not_observed_call_failed');
  });
});
