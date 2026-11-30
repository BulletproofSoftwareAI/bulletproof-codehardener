/**
 * REQ-SB-SEC-027 AC-2 — the PROCESS-SCOPED quota exhaustion latch.
 *
 * ── What was refuted ────────────────────────────────────────────────────────
 * The requirement reads "quota or rate exhaustion MUST back off GLOBALLY rather
 * than per-scan", and its acceptance criterion is "simulated quota exhaustion
 * does not spawn further runners". What shipped was the `[1000, 2000, 4000]`
 * ladder in `llm-agent.ts` `callMessages`: entirely in-process, entirely
 * in-REQUEST. When it was spent it threw, `runBoundedAgent` turned the throw into
 * one stage's `stopReason: 'error'`, and that was the end of it. The next BullMQ
 * scan job dispatched all five LLM stages into the same exhausted quota and
 * re-walked the ladder from attempt zero — four more requests per stage, per job,
 * for as long as the quota stayed shut. Per-scan backoff is what the BRD says is
 * NOT sufficient, stated in code.
 *
 * ── What this is ────────────────────────────────────────────────────────────
 * One piece of module-scoped state — a horizon timestamp — that outlives the
 * request that set it and is consulted before anything spawns a runner. SET when
 * the ladder is spent; CLEARED by the clock alone.
 *
 * ── Why a leaf module ───────────────────────────────────────────────────────
 * It has two consumers on opposite sides of the pipeline: `llm-agent.ts` (which
 * SETS it, and checks it at the point every in-pipeline stage funnels through)
 * and `queue/scan.queue.ts` (which checks it before each of the three
 * post-pipeline stages). `scan.queue.ts` already imports `llm-agent.js` for a
 * TYPE only; putting the latch in `llm-agent.ts` would promote that to a value
 * import and drag the whole agent loop — worker threads, the tool surface, the
 * bridge client — into the queue module's graph for the sake of one boolean.
 * This file imports `config/env.js` and nothing else, so it cannot be half of a
 * cycle with anything. Same reasoning, and same shape, as `redact-secrets.ts`.
 *
 * ── Why module scope is the honest scope ────────────────────────────────────
 * "Global" here means the process: one Node process runs one BullMQ worker over
 * many jobs, so process scope is exactly the unit across which the ladder failed
 * to carry. It is NOT cluster-wide. A multi-replica deployment latches each
 * replica independently, the first time each one hits a 429 — so the fleet-wide
 * cost of an exhausted quota falls from (jobs × stages × 4 requests) to
 * (replicas × 4 requests) per cooldown, which is the reduction AC-2 asks for.
 * Making it cluster-wide means a shared store (Redis is already here) and a
 * decision about what a stale latch owned by a dead replica means; that is a
 * different requirement and is recorded here rather than silently assumed.
 */

import { env } from '../../config/env.js';

/**
 * Ceiling on a horizon derived from a `retry-after` header.
 *
 * The header comes from the upstream API, not from a scan target, so this is not
 * an untrusted-input defense in the REQ-SB-SEC-0xx sense. It is a liveness
 * defense: a malformed, misconfigured or proxy-injected `retry-after` of
 * `999999999` would otherwise latch this process out of LLM analysis for
 * thirty-one years with no reset path — and "no reset path" is a deliberate
 * property of this latch (see the env doc), so an absurd horizon would be
 * unrecoverable short of a restart. 24 h is far past any real quota window while
 * still being finite.
 */
const MAX_HORIZON_MS = 24 * 60 * 60 * 1000;

/** Epoch ms at which the latch stops holding. 0 = never latched. */
let latchedUntil = 0;
/** Epoch ms at which the latch was last SET, for the operator-facing record. */
let latchedAt = 0;
/** Where the horizon came from, so the skip hint can say which. */
let horizonSource: 'retry-after' | 'cooldown' = 'cooldown';

/** The latch's observable state while it holds. */
export interface QuotaLatchState {
  /** Epoch ms at which the ladder was spent and the latch was set. */
  latchedAt: number;
  /** Epoch ms at which this latch stops holding. */
  until: number;
  /** Milliseconds left, measured at the moment of the check. */
  remainingMs: number;
  /**
   * Whether the horizon came from the upstream `retry-after` header or from the
   * `LLM_QUOTA_COOLDOWN_MS` default. An operator asked to "wait it out" is
   * entitled to know whether the wait is the provider's number or ours.
   */
  horizonSource: 'retry-after' | 'cooldown';
}

/**
 * Thrown at `runBoundedAgent`'s entry when the latch holds.
 *
 * A THROW, not a returned `AgentResult`, for two reasons. It follows the contract
 * `NoApiKeyError` already established at that same entry point — "this transport
 * will not run at all" propagates, where "this run produced little" returns. And
 * every caller of `runBoundedAgent` sits under an outer catch that converts a
 * throw into a loud, GAP-classified skip carrying this message
 * (`llm-vuln-scan.ts`, `llm-threatmodel.ts`), so the quota horizon reaches the
 * operator through machinery that already exists.
 *
 * The alternative — a new `AgentResult.stopReason` member — was rejected:
 * `llm-threatmodel.ts` holds a hardcoded set of stop reasons it treats as
 * incomplete, and a member absent from that set would be read as COMPLETE. A new
 * terminal state that defaults to "fine" is worse than no new terminal state.
 */
export class LlmQuotaExhaustedError extends Error {
  constructor(readonly latch: QuotaLatchState) {
    super(
      `LLM quota exhausted; no runner will be spawned until ${new Date(latch.until).toISOString()} `
      + `(${Math.ceil(latch.remainingMs / 1000)}s remaining, horizon from ${latch.horizonSource})`,
    );
    this.name = 'LlmQuotaExhaustedError';
  }
}

/**
 * Parse an upstream `retry-after` into ms, or null when it is absent or unusable.
 *
 * Both RFC 7231 forms are accepted: delta-seconds (what Anthropic sends) and an
 * HTTP-date. A value that parses to <= 0 — a date already in the past, a literal
 * `0` — returns null rather than 0, so the caller falls back to the configured
 * cooldown instead of setting a horizon that has already expired. A latch that
 * clears the instant it is set is indistinguishable from no latch, which is the
 * defect this whole module exists to remove.
 */
export function parseRetryAfterMs(headerValue: string | null | undefined): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;

  // delta-seconds. `Number()` rather than `parseInt` so `"12abc"` is rejected
  // rather than silently read as 12.
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds)) {
    const ms = Math.round(seconds * 1000);
    return ms > 0 ? ms : null;
  }

  // HTTP-date.
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return null;
  const delta = at - Date.now();
  return delta > 0 ? delta : null;
}

/**
 * SET the latch: the 429 ladder has been spent, so this process stops dispatching
 * LLM work until the horizon passes.
 *
 * `retryAfterMs` is the upstream's own number when it gave one; otherwise the
 * horizon is `LLM_QUOTA_COOLDOWN_MS` from now.
 *
 * The horizon only ever EXTENDS. Two stages racing into the same exhausted quota
 * both land here, and the second must not be able to shorten the first's horizon
 * by arriving with a smaller number — that would let concurrency shrink the very
 * backoff it is evidence we need.
 */
export function latchQuotaExhausted(retryAfterMs?: number | null): QuotaLatchState {
  const now = Date.now();
  const fromHeader = typeof retryAfterMs === 'number' && retryAfterMs > 0;
  const requested = Math.min(
    fromHeader ? retryAfterMs! : env.LLM_QUOTA_COOLDOWN_MS,
    MAX_HORIZON_MS,
  );
  const candidate = now + Math.max(0, requested);

  if (candidate > latchedUntil) {
    latchedUntil = candidate;
    horizonSource = fromHeader ? 'retry-after' : 'cooldown';
  }
  // `latchedAt` tracks the MOST RECENT exhaustion, not the first: it answers "when
  // did we last actually get told no", which is what an operator reads to decide
  // whether the quota is still being hit or the latch is just running out.
  latchedAt = now;

  return {
    latchedAt,
    until: latchedUntil,
    remainingMs: Math.max(0, latchedUntil - now),
    horizonSource,
  };
}

/**
 * The predicate. Returns the latch state while it holds, `null` once it does not.
 *
 * Clearing is the comparison itself — there is no timer, no reset call, and no
 * way for a caller to clear it early. A latch whose release is a function someone
 * can call is a latch that gets called in a retry loop.
 */
export function checkQuotaLatch(): QuotaLatchState | null {
  const now = Date.now();
  if (latchedUntil <= now) return null;
  return {
    latchedAt,
    until: latchedUntil,
    remainingMs: latchedUntil - now,
    horizonSource,
  };
}

/**
 * Operator-facing sentence for a stage that did not run because of the latch.
 *
 * Shared by every skip site so the wording cannot drift between the three
 * post-pipeline stages, and so the fix instruction is stated once. It names the
 * horizon, its provenance and `LLM_QUOTA_COOLDOWN_MS` explicitly, because the
 * `skipReason` these records carry is `llm_budget_exhausted` — reused rather than
 * minted — and without this text an operator would reasonably go and raise
 * `LLM_SCAN_MAX_TOTAL_TOKENS`, which is a different ceiling and would change
 * nothing here.
 */
export function quotaLatchHint(latch: QuotaLatchState): string {
  return (
    'The LLM provider refused this process with 429 until its retry ladder was spent, '
    + 'so a process-wide quota latch is holding and no runner was spawned '
    + `(REQ-SB-SEC-027). It releases at ${new Date(latch.until).toISOString()} `
    + `(~${Math.ceil(latch.remainingMs / 1000)}s), a horizon taken from `
    + `${latch.horizonSource === 'retry-after'
      ? "the provider's retry-after header"
      : 'the LLM_QUOTA_COOLDOWN_MS default'}. `
    + 'This is provider quota, NOT the per-scan token ceiling — raising '
    + 'LLM_SCAN_MAX_TOTAL_TOKENS will not help. Re-scan after the horizon, or raise the '
    + 'account quota.'
  );
}
