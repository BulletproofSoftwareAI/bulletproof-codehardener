/**
 * Scanner-side client for the `claude -p` bridge (WS1 / INC-3).
 *
 * WHY. This is the runner transport (0.2.2, docs/AI-TRANSPORTS.md): when the operator
 * sets LLM_TRANSPORT=runner, single-shot completions go to `scripts/claude-bridge.mjs`
 * in the optional `llm-runner` container, which runs the pinned `claude -p` on the
 * operator's own Claude subscription. (Through 0.2.1 the bridge ran on the host under
 * launchd and the API key was pinned empty in docker-compose.yml; neither is true
 * any more. "The bridge" below means the same protocol wherever it runs.)
 *
 * SCOPE — READ THIS BEFORE WIRING ANOTHER SCANNER.
 * This replaces SINGLE-SHOT prompt-to-text calls only. It is NOT a drop-in for
 * {@link runBoundedAgent}. That is a tool-use loop whose tools (`read_file`,
 * `list_files`, `grep`) are path-confined to the scan target and whose results pass
 * through the `dispatchTool` redaction chokepoint. `claude -p` runs its OWN agent
 * loop with its OWN file tools, which is precisely what must never be pointed at a
 * scan target (CR-03: a target's `.claude/settings.json` achieved host RCE; CR-08:
 * the target volume is not host-visible anyway). Converting an agentic scanner means
 * either feeding content inline with no tools, or building a tool protocol over the
 * bridge. Neither is done here, and neither should be done by analogy with this file.
 *
 * The caller MUST have redacted anything derived from the scan target before it
 * reaches here. The bridge does not redact, and neither does this client.
 */
import { env } from '../../config/env.js';
import { readFile } from 'node:fs/promises';
import { createHmac, randomBytes } from 'node:crypto';
import { createLogger } from '../../utils/logger.js';
// A LEAF module by construction (it imports nothing), which is what makes this
// import legal: `redactSecrets` used to live in `llm-agent.ts`, and `llm-agent.ts`
// imports THIS file, so importing it from there would have closed a cycle. That
// cycle is why REQ-SB-SEC-028's log limb sat open here behind a tripwire.
import { redactSecrets } from './redact-secrets.js';

// `createLogger`, not `logger.child` — the codebase convention, and the one the
// existing test mocks provide. `logger.child` at module scope crashed every suite
// that mocks utils/logger.js the moment this file entered their import graph.
const log = createLogger('claude-bridge-client');

/** Thrown when no transport is configured at all. Callers skip, they do not crash. */
export class NoBridgeError extends Error {
  constructor(message = 'claude bridge not configured') {
    super(message);
    this.name = 'NoBridgeError';
  }
}

let cachedToken: string | undefined;

/**
 * The token is read from a file the compose stack mounts read-only, so it can be
 * rotated by restarting the bridge without rebuilding the image. Cached after the
 * first successful read — the bridge writes it once at startup.
 */
async function bridgeToken(): Promise<string | undefined> {
  if (cachedToken) return cachedToken;
  if (env.CLAUDE_BRIDGE_TOKEN) {
    cachedToken = env.CLAUDE_BRIDGE_TOKEN;
    return cachedToken;
  }
  if (!env.CLAUDE_BRIDGE_TOKEN_FILE) return undefined;
  try {
    const t = (await readFile(env.CLAUDE_BRIDGE_TOKEN_FILE, 'utf8')).trim();
    if (t) cachedToken = t;
    return cachedToken;
  } catch {
    return undefined;
  }
}

let cachedHmacKey: string | undefined;

/**
 * REQ-SB-SEC-002 — the SECOND secret, read on the same terms as the bearer.
 *
 * Operator ruling R-1 (2026-08-11): two secrets, not one. Keying the MAC with the
 * bearer would be literally compliant and nearly worthless — the bearer travels in
 * the `Authorization` header of every request below, so capturing a request would
 * capture the key. A key that never crosses the wire means a captured request
 * yields one signature and no ability to forge another body.
 */
async function bridgeHmacKey(): Promise<string | undefined> {
  if (cachedHmacKey) return cachedHmacKey;
  if (env.CLAUDE_BRIDGE_HMAC_KEY) {
    cachedHmacKey = env.CLAUDE_BRIDGE_HMAC_KEY;
    return cachedHmacKey;
  }
  if (!env.CLAUDE_BRIDGE_HMAC_KEY_FILE) return undefined;
  try {
    const k = (await readFile(env.CLAUDE_BRIDGE_HMAC_KEY_FILE, 'utf8')).trim();
    if (k) cachedHmacKey = k;
    return cachedHmacKey;
  } catch {
    return undefined;
  }
}

/**
 * REQ-SB-SEC-002 — canonical signing string, byte-identical to the bridge's.
 *
 *   "CHBRIDGE-v1\n" || LP(method) || LP(path) || LP(timestamp) || LP(rawBody) || LP(nonce)
 *   LP(x) = <8-byte big-endian byteLength> || x
 *
 * Length-prefixed because a naive `timestamp + body` concatenation is re-splittable:
 * shifting a digit across the boundary yields a second valid message the signer
 * never authorised. HMAC resists length extension, not ambiguous framing.
 *
 * REQ-SB-SEC-004 added the fifth field. The nonce is signed, not merely sent: a
 * header-only nonce is re-mintable by whoever captured the request, so the single-use
 * store on the bridge would be checking a value the replayer controls. Signed, the
 * pair (nonce, signature) is inseparable — change one and the MAC fails.
 *
 * It is APPENDED after the body rather than placed next to the timestamp because
 * `canonical-message.test.ts` derives the body field's offset from the three fields
 * before it. Under length prefixing the position carries no security meaning; the
 * ORDER agreeing on both sides is the only requirement. `nonce` defaults to '' for
 * that suite's 4-argument callers — unreachable from the wire, because the bridge
 * refuses any request whose `x-bridge-nonce` is not 32 hex characters.
 *
 * This MUST stay byte-identical to `canonicalMessage` in `scripts/claude-bridge.mjs`.
 * The two are separate implementations because one is an ESM script and one is
 * compiled TypeScript; `claude-bridge.security.test.ts` drives the real bridge with
 * this client's output, so a divergence fails there rather than in production.
 */
const SIG_ALG = 'CHBRIDGE-v1';

function lp(value: string): Buffer {
  const buf = Buffer.from(value, 'utf8');
  const len = Buffer.alloc(8);
  len.writeBigUInt64BE(BigInt(buf.length));
  return Buffer.concat([len, buf]);
}

export function canonicalMessage(
  method: string, urlPath: string, timestamp: string, rawBody: string, nonce = '',
): Buffer {
  return Buffer.concat([
    Buffer.from(`${SIG_ALG}\n`, 'utf8'),
    lp(method), lp(urlPath), lp(timestamp), lp(rawBody), lp(nonce),
  ]);
}

/** Is the bridge transport usable? Callers use this to decide skip-vs-run. */
export async function bridgeConfigured(): Promise<boolean> {
  // Both secrets are required now: a bearer without the signing key cannot produce
  // a request the bridge will accept, so reporting "configured" would make every
  // stage fail at call time instead of skipping cleanly.
  return Boolean(env.CLAUDE_BRIDGE_URL) && Boolean(await bridgeToken()) && Boolean(await bridgeHmacKey());
}

/**
 * One single-shot completion through the bridge (the `llm-runner` service).
 *
 * `model` is forwarded, but the bridge is responsible for refusing anything that is
 * not a plain model name — a value beginning with `-` would otherwise become an
 * extra CLI flag. Do not rely on this client to sanitise it.
 *
 * That control now EXISTS and is named: `validateModel` / `MODEL_RE` in
 * `scripts/claude-bridge.mjs`, enforced before any spawn, returning 400. Until
 * 2026-08-07 it did not — this comment asserted the bridge's responsibility while
 * the bridge accepted `body.model` on a bare `typeof === 'string'`. Both sides
 * delegated the check to the other and neither performed it, and this very comment
 * is what made the gap read as covered. Cite the implementation, not the intent:
 * `claude-bridge.security.test.ts` drives the real bridge with hostile values
 * (`--add-dir=/`, `--tools=bash`, `--setting-sources=project`) and asserts 400 plus
 * zero spawns.
 */
/**
 * REQ-SB-006 — the counts the HOST measured, as they cross the wire.
 *
 * Present only when the bridge parsed a `result` frame. Absent is not zero and not
 * an estimate: it means this call produced no usage report, and the caller must
 * fall back deliberately rather than silently charge nothing.
 */
export interface BridgeUsage {
  inputTokens: number;
  outputTokens: number;
  cacheCreationInputTokens: number;
  cacheReadInputTokens: number;
}

/**
 * INC-J — everything one bridge call yields, beyond the text.
 *
 * `bridgeComplete` still returns a bare string (its callers and its contract are
 * unchanged); this is the shape `bridgeCompleteAsOutcome` needs so that real usage
 * reaches the budget instead of being recomputed from character counts.
 */
interface BridgeCallResult {
  text: string;
  usage?: BridgeUsage;
  usageReported: boolean;
  /**
   * ── RESIDUAL, DISCLOSED (REQ-SB-009 clause 1, CISO gate 3 finding R6) ─────────
   *
   * Parsed here and read by NO PRODUCTION CONSUMER. Saying so is the point: an
   * undisclosed unused field reads as "wired up" to the next person, and the row's
   * first clause — "the transport MUST emit a progress signal" — would then look
   * more closed than it is.
   *
   * WHERE THE CLAUSE IS ACTUALLY MET: on the wire (`progressEvents` /
   * `firstProgressMs` in the bridge's envelope, asserted in
   * `claude-bridge.streamjson.test.ts`) and in the host audit record, which is where
   * an operator reconstructing a slow scan looks. That is a real signal with a real
   * reader; it is simply not a container-side one.
   *
   * WHY NOT WIRED FURTHER, TODAY: the only consumer that could use it is
   * `runViaBridge` in `llm-agent.ts`, and `AgentResult` has no progress field —
   * adding one means touching the agent contract and every stage that returns it,
   * which is outside this increment's file set and would be a change made for a
   * field nothing yet displays. Wire it when a surface (scanner-coverage UI, or a
   * heartbeat on the scan record) actually consumes it.
   */
  progressEvents: number;
  /**
   * NFR-SB-O001 — the model the HOST CLI actually ran, as the host observed it.
   *
   * NOT `opts.model`. That is what this container ASKED FOR (and is often absent, in
   * which case the host chose); this is `frame.model` off the CLI's own init frame,
   * relayed under the SEC-028 §4(d.2) model-only exception signed by the operator on
   * 2026-08-17. Recording the requested value as if it were this one is the exact
   * false-record class the row exists to remove.
   *
   * `undefined` means NOT OBSERVED, and it must stay distinguishable from a value:
   * every consumer maps it to the `not_recorded` sentinel rather than substituting
   * the requested model. Three real cases reach it — a bridge older than this
   * exception (no key on the wire at all), a call that died before any init frame,
   * and an init frame that named no model. `resolvedModelReason` says which.
   */
  resolvedModel?: string;
  /**
   * Why {@link resolvedModel} is absent, or `observed_on_init_frame` when it is not.
   *
   * ABSENCE WITH A REASON, never bare absence — the INC-J discipline this client
   * already applies to usage (`usageReported`/`usageEstimated`) and to containment
   * (`checked` present-and-false rather than an omitted key). A missing key reads as
   * "nobody asked"; `not_reported_by_this_bridge` reads as "an older bridge is
   * running", which is an operator-actionable statement rather than a shrug.
   */
  resolvedModelReason: string;
}

/**
 * REQ-SB-SEC-037 — the caller-asserted half of the host audit record.
 *
 * The row mandates a per-invocation record carrying, among twelve fields, scanId,
 * projectId and consent state. The bridge cannot DERIVE any of the three: it
 * receives a prompt, not a job, and the consent decision is taken container-side
 * against `projects.llm_analysis_enabled`. It therefore accepts them as an echo,
 * validates them (control characters stripped, length-capped, fail-closed to null)
 * and labels the whole group `contextSource: 'caller_asserted'` so the record never
 * presents an assertion as bridge-derived fact.
 *
 * That receiving half has existed and been tested since 2026-08-15
 * (`claude-bridge.mjs` `auditContext`, `claude-bridge.security.test.ts` "caller-
 * asserted scan context is echoed, labelled, capped and control-stripped"). THIS
 * client never sent it, so every field landed `null` on every real invocation and
 * the acceptance clause "after a scan the record exists and is COMPLETE" could not
 * pass no matter what the bridge did. This is the sending half.
 *
 * NO PATH FIELD, and it must not grow one. NFR-SB-S002's SIGNED disposition rests
 * on this transport having no path parameter at all; its clause-3 revival condition
 * is exactly "the bridge grew a path parameter", guarded statically by
 * `bridge-static-clauses.test.ts`. The scan-side audit trail carries the target and
 * `scanId` is what joins the two records.
 *
 * ── RESIDUAL, DISCLOSED: NO PRODUCTION CALLER SUPPLIES THIS YET ───────────────
 * Both call sites that reach the bridge in the shipped stack — `runViaBridge`
 * (llm-agent.ts) and `callAnthropicAPI` (llm-verifier.ts) — still call without a
 * `context`, so live audit records continue to carry `scanId: null`,
 * `projectId: null`, `consent: null` with `contextSource: 'caller_asserted'`.
 * Saying so is the point: an unused-but-present parameter reads as "wired up" to
 * the next person, and REQ-SB-SEC-037 would then look closed when the record an
 * operator actually reads is unchanged. Wiring it means threading scanId/projectId
 * from `ScanJobData` through `RunAgentOptions` and through `callAnthropicAPI`'s
 * parameter list — a change across files owned by other in-flight increments.
 * What IS closed here and asserted below: the transport can carry it, the values
 * are covered by the request signature, and a caller that supplies them gets them
 * into the host record.
 */
export interface BridgeAuditContext {
  /** The scan this invocation belongs to. Joins to the scan-side audit trail. */
  scanId?: string;
  projectId?: string;
  /** The container-side consent decision, e.g. `'granted'`. Never inferred here. */
  consent?: string;
}

export interface BridgeCallOptions {
  model?: string;
  timeoutMs?: number;
  signal?: AbortSignal;
  /** REQ-SB-SEC-037 — see {@link BridgeAuditContext}, including its residual. */
  context?: BridgeAuditContext;
}

export async function bridgeComplete(
  prompt: string,
  opts: BridgeCallOptions = {},
): Promise<string> {
  return (await bridgeCompleteDetailed(prompt, opts)).text;
}

async function bridgeCompleteDetailed(
  prompt: string,
  opts: BridgeCallOptions = {},
): Promise<BridgeCallResult> {
  const url = env.CLAUDE_BRIDGE_URL;
  const token = await bridgeToken();
  const hmacKey = await bridgeHmacKey();
  if (!url || !token || !hmacKey) throw new NoBridgeError();

  // ONE stringify, held in a const. The signature covers the EXACT bytes sent — a
  // second serialisation could differ in key order or unicode escaping, and the
  // bridge verifies over the raw bytes it buffered, before JSON.parse.
  const PATH = '/v1/complete';
  // REQ-SB-SEC-037. OMITTED ENTIRELY when the caller supplied nothing, rather than
  // sent as an object of three undefineds. Two reasons, both concrete: the request
  // bytes of every existing caller stay byte-identical (this body is what the HMAC
  // covers, and `claude-bridge.security.test.ts` drives the real bridge with it),
  // and the bridge's `auditContext` already records absence as an explicit
  // `null` + `contextSource: 'caller_asserted'` — so an empty shell would add a key
  // to the wire while changing nothing in the record it is meant to complete.
  const context = opts.context && (opts.context.scanId ?? opts.context.projectId ?? opts.context.consent) !== undefined
    ? { scanId: opts.context.scanId, projectId: opts.context.projectId, consent: opts.context.consent }
    : undefined;
  const rawBody = JSON.stringify({ prompt, model: opts.model, context });
  const ts = String(Date.now());
  // REQ-SB-SEC-004 — 16 CSPRNG bytes, fresh per call, signed AND sent. The bridge
  // accepts each value once inside its timestamp window, so a captured request is
  // no longer a re-runnable token for a host process. `randomBytes`, not
  // `Math.random`/a counter: a predictable nonce lets an attacker who can delay the
  // legitimate request burn the value first and turn single-use into a denial of
  // the real call.
  const nonce = randomBytes(16).toString('hex');
  const sig = createHmac('sha256', hmacKey)
    .update(canonicalMessage('POST', PATH, ts, rawBody, nonce))
    .digest('hex');

  const res = await fetch(`${url.replace(/\/+$/, '')}${PATH}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      'x-bridge-sig-alg': SIG_ALG,
      'x-bridge-ts': ts,
      'x-bridge-nonce': nonce,
      'x-bridge-sig': sig,
    },
    body: rawBody,
    // REQ-SB-008 — the transport MUST remain cancellable. `AbortSignal.timeout`
    // alone bounds the REQUEST; it cannot express "the pipeline gave up". The
    // caller's signal is composed in, so a scanner-timeout abort closes this
    // socket — which the bridge reads as a client disconnect and answers by
    // killing the host process GROUP (claude-bridge.mjs onAbort/killTree).
    // Without the compose, an abort could only stop the NEXT call while the
    // current `claude` kept running to completion, holding a concurrency slot.
    signal: opts.signal
      ? AbortSignal.any([opts.signal, AbortSignal.timeout(opts.timeoutMs ?? 180_000)])
      : AbortSignal.timeout(opts.timeoutMs ?? 180_000),
  });

  const body = (await res.json().catch(() => ({}))) as {
    ok?: boolean; text?: string; error?: string; partialText?: string; partial?: boolean;
    // REQ-SB-SEC-039 — see the refusal below. Every field is optional HERE and
    // required THERE: the wire shape must be describable for a bridge that predates
    // the check, precisely so the reader can tell that case apart and refuse it.
    containment?: { checked?: boolean; violation?: boolean; scratchRemoved?: boolean };
    // INC-J. Optional HERE and always-present THERE, on exactly the same terms as
    // `containment` above: the wire shape must be describable for a bridge that
    // predates the check, precisely so the reader can tell that case apart.
    isolation?: { checked?: boolean; verified?: boolean; deviation?: boolean; reasonCode?: string | null };
    usage?: Partial<BridgeUsage>;
    usageReported?: boolean;
    progressEvents?: number;
    /**
     * NFR-SB-O001 — the resolved model, under the SEC-028 §4(d.2) model-only
     * exception (operator ruling 2026-08-17). Optional HERE and always-present
     * THERE, on exactly the terms `containment` and `isolation` above set out: the
     * wire shape must be describable for a bridge that predates the exception,
     * precisely so this reader can tell that case apart and SAY so.
     *
     * ABSENCE IS NOT A REFUSAL, and the asymmetry with `containment`/`isolation` is
     * deliberate. Those two gate the ANSWER: an unverified session must not produce
     * a scored result. This one is observability — a bridge that reports no model
     * still ran an isolated, contained call whose findings are good. Failing closed
     * here would convert an old bridge into a dead transport and lose real
     * analysis to gain a log field. It degrades to `not_recorded` instead, loudly:
     * `resolvedModelReason` carries `not_reported_by_this_bridge` all the way to the
     * consumer.
     *
     * `null` is a shape the bridge itself sends (init frame observed, no model
     * named); a non-string of any kind reads as not-observed rather than being
     * coerced, because a coerced `"undefined"` in a telemetry field is worse than an
     * honest gap.
     */
    resolvedModel?: string | null;
    resolvedModelReason?: string | null;
    /**
     * REQ-SB-SEC-026 — the byte cap fired and the body was DISCARDED.
     *
     * The bridge has emitted this since the cap landed (`claude-bridge.mjs`
     * MAX_OUTPUT_BYTES → `finish({ok:false, truncated:true})` → 502) and this
     * reader threw it away, so an over-cap response arrived here indistinguishable
     * from a spawn failure or a dead socket. Optional HERE and always-present-on-
     * that-path THERE, on the same terms as `containment`/`isolation` above: the
     * wire shape must be describable for a bridge that predates the flag.
     *
     * ABSENCE IS NOT A REFUSAL for this one, and the asymmetry is deliberate. A
     * missing `truncated` on a failure means "this failure was not a truncation",
     * which is the overwhelmingly common case and is exactly what every other
     * failure mode already reports. Failing closed here would reclassify every
     * timeout and disconnect as an over-cap response — the opposite of the
     * discrimination REQ-SB-SEC-026 asks for.
     */
    truncated?: boolean;
  };

  // ── REQ-SB-SEC-018 STAGE A: A DEVIATION DOMINATES EVERY OTHER OUTCOME ────────
  //
  // BEFORE the failure branch, and the ordering is the opposite of FM-13's for a
  // reason that has to be read rather than pattern-matched.
  //
  // FM-13 puts the containment check AFTER the failure throw because a failed call
  // has already degraded the score by its own route, and because gating failures
  // there too would let a containment refusal shadow a REQ-SB-009 partial and drop
  // the salvaged evidence. Both still hold — and neither applies to a DEVIATION.
  //
  // A deviation is not a call that failed; it is a call that ran in a session which
  // is not the one the bridge asked for. The bridge answers it with `ok:false`, so
  // if this sat below the failure branch it would be reported as a generic
  // `BridgePartialError` — the transport-hiccup channel — and REQ-SB-SEC-018's
  // "aborts the scan and records a skip" would be indistinguishable from a timeout.
  // The distinction is the requirement.
  //
  // Keyed on `deviation === true` ONLY, never on `checked`/`verified`. A genuine
  // transport failure (spawn error, timeout, disconnect) also reports
  // `checked:false` because no session was ever described, and tripping here on
  // that would mask the real error AND discard the partial text — reopening
  // REQ-SB-009 through the fix for a different row. Absence and non-verification on
  // a SUCCESSFUL response are caught by stage B below, where they belong.
  if (body.isolation?.deviation === true) {
    log.error(
      { status: res.status, reasonCode: body.isolation.reasonCode ?? null },
      'REQ-SB-SEC-018: bridge reported an isolation DEVIATION — refusing the call',
    );
    throw new BridgeIsolationError(
      'REQ-SB-SEC-018: the host session the CLI built is not the session the bridge '
      + `asked for (${body.isolation.reasonCode ?? 'unspecified'}) — refusing this call. `
      + 'The invocation was aborted host-side and produced no result. Host-side detail '
      + '(which tool, which MCP server, which path) is deliberately not transmitted; '
      + 'see the bridge audit log and stderr.',
    );
  }

  if (!res.ok || !body.ok) {
    // The error is logged but NOT interpolated into any prompt: it is host-side
    // output and has no business re-entering a model context.
    //
    // REQ-SB-SEC-028 — "…applied to stdout, STDERR and retained raw output before
    // persistence, reporting OR LOGGING". `body.error` IS the runner's `claude` CLI's
    // stderr, relayed by the bridge, so this is the requirement's own worked
    // example. The reasoning above covers only the PROMPT limb; the log limb was
    // open, and a log line is an operator surface, a log shipper's input, and
    // stdout — every place the requirement's acceptance clause names.
    //
    // Redacted at the LOG SITE rather than at the top of the branch: the thrown
    // message below is the caller's diagnostic and is redacted by each consumer
    // before IT persists or logs (e.g. llm-vuln-scan.ts `redactSecrets(message)`),
    // so redacting the value in place here closes this surface without changing
    // the error contract any consumer already relies on.
    log.warn(
      {
        status: res.status,
        error: body.error === undefined ? undefined : redactSecrets(body.error),
        partial: body.partial === true,
        // REQ-SB-SEC-026 — on the operator surface as well as in the thrown class,
        // because the log line is where a truncation is diagnosed and "restart the
        // bridge" is the wrong action for it.
        truncated: body.truncated === true,
      },
      'claude bridge call failed',
    );

    // ── REQ-SB-SEC-026 — A TRUNCATED RESPONSE IS ITS OWN TERMINAL STATE ─────────
    //
    // BEFORE the generic `BridgePartialError` below, because that class is the
    // transport-hiccup channel and its message reaches the operator as
    // `llm_bridge_unavailable` — "check the bridge is running and reachable". For
    // an over-cap response the bridge IS running and IS reachable; it did exactly
    // what it was built to do. The remediation is the opposite direction (raise
    // CLAUDE_BRIDGE_MAX_OUTPUT_BYTES, or narrow what the stage asks for), so
    // reporting an outage sends the operator to fix a healthy component.
    //
    // The bridge's half of this requirement has held since the cap landed: it never
    // returns `{ok:true}` on a truncated body, because a half response that parses
    // looks like a whole one. THIS is the half that was missing — the row does not
    // stop at "never a clean result", it requires the truncation to be "recorded as
    // a partial-result state" and "flagged in the report", and a flag the client
    // drops cannot reach any report.
    //
    // NO SALVAGED TEXT, deliberately, and it is not an oversight that `partialText`
    // is absent here. The bridge DISCARDS the over-cap body rather than shipping the
    // prefix (`error: '…exceeded N bytes and was discarded'`), for the same reason
    // REQ-SB-SEC-018 carries none: a fragment of an answer that parses is the thing
    // being refused, not evidence about it. If a future bridge starts shipping a
    // prefix, it must arrive as `partialText`/`partial` — the REQ-SB-009 channel —
    // and this class must keep meaning "the cap fired".
    if (body.truncated === true) {
      throw new BridgeTruncationError(
        `REQ-SB-SEC-026: the host response exceeded the bridge's output cap and was `
        + `discarded (${res.status}: ${body.error ?? 'unknown'}). This analyzer produced `
        + 'NO usable output — the absence of findings is a truncation artefact, not a '
        + 'clean result. Raise CLAUDE_BRIDGE_MAX_OUTPUT_BYTES on the llm-runner service, or '
        + 'narrow what this stage asks the model to return.',
      );
    }

    // REQ-SB-009 — "MUST NOT discard partial output on timeout". The failure is
    // still a failure (this still throws, and the outcome wrapper still reports
    // `error`), but output the model DID produce before the timeout rides along
    // on the error rather than dying at this boundary. Dropping it here would
    // re-open the requirement one layer above the fix.
    throw new BridgePartialError(
      `claude bridge error ${res.status}: ${body.error ?? 'unknown'}`,
      body.partial === true ? body.partialText ?? '' : '',
    );
  }

  // ── REQ-SB-SEC-039 — THE CONTAINMENT VERDICT IS READ, AND IT CAN REFUSE ───────
  //
  // Deliberately AFTER the failure throw above, and only reachable on a response
  // that already said `ok`. Two reasons, both load-bearing:
  //
  //   1. REQ-SB-009's partial-output handling is untouched. A timed-out call that
  //      salvaged text still throws `BridgePartialError` carrying that text, on
  //      exactly the path it always did. Gating failures here too would have made
  //      a containment refusal shadow a partial and silently drop the evidence.
  //   2. A FAILED call has already degraded the score by its own route. It is the
  //      SUCCESSFUL one that is dangerous: that is the shape that returns text a
  //      caller parses into a verdict and scores 1000 on.
  //
  // WHY THIS EXISTS AT ALL. The bridge has measured containment on every exit path
  // since SEC-039 (`scripts/claude-bridge.mjs` finish(), the `containment` key) and
  // this client destructured four keys and threw the fifth away. So a transcript
  // residue violation detected DURING the invocation arrived, was discarded, and
  // the stage recorded a clean, fully-covered run — the bridge did the work and the
  // container binned the answer. Reproduced as FM-13 in `fault-injection-matrix.test.ts`.
  //
  // ── THE PREDICATE, AND WHY EACH LIMB FAILS CLOSED ────────────────────────────
  const c = body.containment;
  if (c === undefined || c === null || typeof c !== 'object') {
    // ABSENCE IS A REFUSAL. This is the one limb that is easy to get wrong, so it
    // is first. A missing field means an OLD BRIDGE that has never heard of the
    // check — indistinguishable, if treated as clean, from a new bridge reporting
    // no violation. That is INC-I R2's silent fail-open with a green dashboard, the
    // shape this programme has been bitten by twice, and it is why the bridge emits
    // the flags PRESENT-AND-FALSE rather than absent-unless-violated
    // (`claude-bridge.mjs`, "Present-and-false lets a caller fail CLOSED on absence").
    // This is the caller taking it up on that offer.
    //
    // OPERATIONAL CONSEQUENCE, STATED: a bridge older than SEC-039 now has every
    // response refused. That is the correct direction — an unverifiable host is a
    // skipped analyzer, not a passing one — but it means the bridge must be
    // restarted onto the current file BEFORE this client ships.
    throw new BridgeContainmentError(
      'REQ-SB-SEC-039: the bridge returned no containment verdict — refusing the '
      + 'response. The bridge predates the isolation check, or the field was '
      + 'stripped in transit; either way this call cannot be shown to have run '
      + 'contained. Restart the bridge onto the current scripts/claude-bridge.mjs.',
    );
  }
  if (c.checked !== true) {
    // UNMONITORED IS NOT CLEAN. `checked:false` means the observer did not run, so
    // `violation:false` beside it carries no information — it is the default of a
    // measurement that never happened, not a finding of no residue. Strict `!== true`
    // rather than `=== false` so a missing or non-boolean `checked` lands here too.
    throw new BridgeContainmentError(
      'REQ-SB-SEC-039: the bridge could not verify containment for this call '
      + '(containment.checked !== true) — refusing the response. UNMONITORED is not '
      + 'the same as clean and must never be scored as a completed analysis.',
    );
  }
  if (c.violation === true) {
    // THE POSITIVE DETECTION. New transcript residue appeared under the host
    // projects dir DURING this invocation. The answer is discarded: the isolation
    // the analysis depends on demonstrably did not hold while it was produced.
    //
    // No host detail is available to name here even if it were wanted — §4(d.2) /
    // SEC-028 restrict the container to the three booleans, and the slug names live
    // host-side in `containmentAudit`, stripped before the response is written.
    throw new BridgeContainmentError(
      'REQ-SB-SEC-039: the bridge reported a containment VIOLATION during this call '
      + '(containment.violation === true) — refusing the response. Host-side detail is '
      + 'deliberately not transmitted; see the bridge audit log for which path changed.',
    );
  }
  if (c.scratchRemoved !== true) {
    // WARN, DO NOT REFUSE — and the asymmetry is reasoned, not squeamish. A
    // surviving `mkdtemp` cwd is host HYGIENE: it is residue left behind, not
    // evidence that this call escaped its confinement or that its output is
    // untrustworthy. Discarding the answer would not delete the directory, so
    // refusing would buy nothing and would convert a janitorial problem into a
    // coverage gap that degrades the score. It is loud on an operator surface
    // instead, which is where the fix actually happens.
    log.warn(
      { scratchRemoved: false },
      'REQ-SB-SEC-039: bridge scratch dir was not removed — host hygiene issue, '
      + 'response accepted',
    );
  }

  // ── REQ-SB-SEC-018 STAGE B — A SUCCESS MUST BE POSITIVELY VERIFIED ───────────
  //
  // Reachable only on a response that already said `ok`, exactly like FM-13's
  // containment limbs above, and fail-closed on the same three shapes for the same
  // reasons — restated rather than cross-referenced, because the failure mode this
  // guards is a reader assuming one of them is covered elsewhere:
  //
  //   ABSENT          an OLD BRIDGE that never heard of the check. Treated as clean,
  //                   it is indistinguishable from a new bridge reporting no
  //                   deviation — INC-I R2's silent fail-open with a green dashboard.
  //                   The bridge emits the flags present-and-false precisely so this
  //                   limb can exist.
  //   checked!==true  no init frame was observed, so the session was never described.
  //                   `verified:false` beside it is the default of a measurement that
  //                   never happened, not a finding.
  //   verified!==true observed but not clean. In practice stage A caught this; the
  //                   limb stays because "stage A already handles it" is exactly the
  //                   kind of reasoning that leaves a hole when stage A is edited.
  //
  // OPERATIONAL CONSEQUENCE, STATED: a bridge older than INC-J has every response
  // refused. That is the correct direction — an unverifiable host is a skipped
  // analyzer, not a passing one — but the bridge (llm-runner) MUST be restarted onto the
  // current `scripts/claude-bridge.mjs` before this client ships.
  const iso = body.isolation;
  if (iso === undefined || iso === null || typeof iso !== 'object') {
    throw new BridgeIsolationError(
      'REQ-SB-SEC-018: the bridge returned no isolation verdict — refusing the '
      + 'response. The bridge predates the stream-json init-frame check, or the '
      + 'field was stripped in transit; either way this call cannot be shown to have '
      + 'run in an isolated session. Restart the bridge onto the current '
      + 'scripts/claude-bridge.mjs.',
    );
  }
  if (iso.checked !== true || iso.verified !== true) {
    throw new BridgeIsolationError(
      'REQ-SB-SEC-018: the bridge could not positively verify isolation for this call '
      + `(checked=${String(iso.checked)}, verified=${String(iso.verified)}) — refusing `
      + 'the response. UNVERIFIED is not the same as clean and must never be scored as '
      + 'a completed analysis.',
    );
  }

  // ── REQ-SB-006 — the host's own counts, shape-checked before use ─────────────
  //
  // `usageReported` is the discriminator, NOT the presence of the object: a bridge
  // could emit `usage: null` beside `usageReported: false`, and a truthiness test on
  // the object would then be reading absence as an answer. Each number is validated
  // independently — a partial usage block yields no usage at all rather than a half
  // charge, because a silently-halved count is worse for a budget than a labelled
  // estimate.
  const u = body.usage;
  const num = (v: unknown): number | undefined =>
    (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined);
  const inputTokens = num(u?.inputTokens);
  const outputTokens = num(u?.outputTokens);
  const usage: BridgeUsage | undefined =
    body.usageReported === true && inputTokens !== undefined && outputTokens !== undefined
      ? {
        inputTokens,
        outputTokens,
        cacheCreationInputTokens: num(u?.cacheCreationInputTokens) ?? 0,
        cacheReadInputTokens: num(u?.cacheReadInputTokens) ?? 0,
      }
      : undefined;

  // ── NFR-SB-O001 — the resolved model, shape-checked before it is believed ────
  //
  // Trimmed and required non-empty for the same reason `llm-verifier` guards its
  // API-side equivalent: a transport that starts sending `''` must degrade to
  // `not_recorded`, not to an empty string that renders as a model called nothing.
  //
  // The REASON is derived here rather than trusted verbatim when the value is
  // usable, and taken from the bridge otherwise, so the two can never disagree —
  // and a bridge that sends no key at all gets the one reason it cannot send for
  // itself.
  const rawResolved = body.resolvedModel;
  const resolvedModel = typeof rawResolved === 'string' && rawResolved.trim()
    ? rawResolved.trim()
    : undefined;
  const resolvedModelReason = resolvedModel
    ? 'observed_on_init_frame'
    : (typeof body.resolvedModelReason === 'string' && body.resolvedModelReason.trim()
      ? body.resolvedModelReason.trim()
      : 'not_reported_by_this_bridge');

  return {
    text: body.text ?? '',
    usage,
    usageReported: usage !== undefined,
    progressEvents: num(body.progressEvents) ?? 0,
    resolvedModel,
    resolvedModelReason,
  };
}

/**
 * REQ-SB-SEC-018 / REQ-SB-SEC-016 — the session was not the session we asked for.
 *
 * A THIRD error class, and the reason it is not folded into the two that already
 * exist is the same reason `BridgeContainmentError` is not folded into
 * `BridgePartialError`:
 *
 *   BridgePartialError    "the call failed; here is what survived."
 *   BridgeContainmentError "the call succeeded and the answer is discarded because
 *                          the host leaked a transcript while producing it."
 *   BridgeIsolationError  "the session that produced this was not isolated —
 *                          it advertised tools, or an MCP server, or ran somewhere
 *                          other than the scratch dir. The call was aborted."
 *
 * Conflating the third with the first would let an isolation failure ride the
 * partial-output channel and hand a caller text produced inside a session with an
 * MCP server attached to it. It carries no salvaged text, deliberately: on this path
 * there is no such thing, because the bridge kills the child at the init frame.
 *
 * `bridgeCompleteAsOutcome` therefore reports `finalText: ''` with `error` set, which
 * upstream (`llm-verifier.ts`, `runViaBridge`) is a failed call over the `bridge`
 * transport — a scored, loud skip, never a silent 1000.
 */
export class BridgeIsolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BridgeIsolationError';
  }
}

/**
 * REQ-SB-SEC-039 — a response REFUSED because containment could not be shown to hold.
 *
 * Distinct from `BridgePartialError` on purpose. That one means "the call failed and
 * here is what survived"; this one means "the call SUCCEEDED and the answer is being
 * thrown away anyway". Conflating them would have let a containment refusal ride the
 * partial-output channel and hand a caller text it must not use.
 *
 * It carries no salvaged text for the same reason: on this path there is no such
 * thing. `bridgeCompleteAsOutcome` therefore reports `finalText: ''` with `error`
 * set, which upstream (`llm-verifier.ts`, `runViaBridge`) is a failed call over the
 * `bridge` transport — a scored `llm_bridge_unavailable` skip, not a silent 1000.
 */
export class BridgeContainmentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BridgeContainmentError';
  }
}

/**
 * A bridge failure that carries whatever the model had already emitted.
 *
 * REQ-SB-009. `partialText` is EVIDENCE, not an answer: every consumer that
 * receives it also receives the error, and `stopReason` stays `'error'` all the
 * way up (`runViaBridge`), so a partial can never be mistaken for a completed
 * analysis. That distinction is the whole reason SEC-026 refuses `{ok:true}` on
 * a truncated body, and it is preserved here rather than re-litigated.
 */
export class BridgePartialError extends Error {
  constructor(message: string, readonly partialText: string) {
    super(message);
    this.name = 'BridgePartialError';
  }
}

/**
 * REQ-SB-SEC-026 — the host response hit the bridge's byte cap and was discarded.
 *
 * A FOURTH class, and it is a SIBLING of `BridgePartialError` rather than a
 * subclass of it, for the reason the three-way note above gives:
 *
 *   BridgePartialError     "the call failed; here is what survived."
 *   BridgeContainmentError "the call succeeded and the answer is discarded because
 *                          the host leaked a transcript while producing it."
 *   BridgeIsolationError   "the session that produced this was not isolated."
 *   BridgeTruncationError  "the host had more to say than the cap allows, so
 *                          NOTHING was returned. The transport is healthy."
 *
 * Subclassing `BridgePartialError` would have been the lazy shape and is wrong on
 * both limbs: there is no `partialText` on this path (the bridge discards the body,
 * it does not ship the prefix), and every `instanceof BridgePartialError` check
 * upstream would then treat a truncation as salvaged evidence.
 *
 * `truncated` is a literal-typed instance field, not just a class identity, so a
 * consumer can key on the FACT without importing the class — which matters because
 * the fact has to cross into `BridgeAgentOutcome`, whose contract is that every
 * terminal state is DATA rather than a throw.
 */
export class BridgeTruncationError extends Error {
  readonly truncated = true as const;
  constructor(message: string) {
    super(message);
    this.name = 'BridgeTruncationError';
  }
}

/**
 * INC-Q (α) — a bridge completion shaped as an `AgentResult`, which NEVER THROWS.
 *
 * `bridgeComplete` above returns a bare `string` and throws on any failure.
 * `AgentResult` (llm-agent.ts:214) specifies the opposite contract: every terminal
 * state, including errors, comes back as a value with a `stopReason`. Wiring the
 * throwing function into `runBoundedAgent` would have converted a transport
 * failure into an exception at a call site whose whole design is that failures are
 * DATA — which is how a dead stage gets reported as a crashed pipeline, or worse,
 * swallowed by a catch that predates it. INC-Q constraint 5 names this gap
 * explicitly; this is it, closed.
 *
 * ── TOKEN ACCOUNTING IS NOW MEASURED, AND THE ESTIMATE IS THE FALLBACK ───────
 * INC-Q constraint 4 requires usage accounting to land WITH the wiring, because
 * "wiring agentic stages onto a transport that reports no token consumption
 * converts a bounded system into an unbounded one".
 *
 * THE HISTORY MATTERS, because the shape of the fix is a response to it. Under
 * `--output-format text` the bridge emitted no token counts at all, so this
 * function charged a DETERMINISTIC ESTIMATE (~4 chars per token) and labelled it
 * `usageEstimated: true`. That was the right call at the time — an estimate
 * restores the BOUND `ScanTokenBudget` exists to provide, and charging zero would
 * have left the ceiling nominally in place and actually absent — but REQ-SB-006
 * asks for something the estimate cannot be: "real usage from the transport's own
 * usage report (NOT an estimate)".
 *
 * INC-J switched the transport to `--output-format stream-json`, whose `result`
 * frame carries `usage.input_tokens` / `usage.output_tokens`. Those counts are now
 * what the budget is debited with, and `usageEstimated` is `false` on that path.
 *
 * THE ESTIMATE SURVIVES AS A FALLBACK, and that is deliberate rather than
 * leftover. Three real cases reach it: a call that failed before any result frame
 * (timeout, disconnect, isolation abort), a result frame carrying no usage block,
 * and a bridge older than INC-J. In each the tokens were still spent host-side, and
 * charging zero for them would reopen the unbounded-transport hole this whole
 * paragraph exists to close. `usageEstimated` stays in the interface and stays
 * honest about which of the two happened — llm-verifier reads it, and an operator
 * reading a budget report must be able to tell a measurement from a guess.
 */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

export interface BridgeAgentOutcome {
  finalText: string;
  inputTokens: number;
  outputTokens: number;
  /**
   * `false` when the counts came from the host's own result frame (REQ-SB-006),
   * `true` when they are the chars/4 fallback. Do not drop it: a caller that cannot
   * tell a measurement from a guess will eventually report the guess as a fact.
   */
  usageEstimated: boolean;
  error?: string;
  /**
   * REQ-SB-SEC-026 — this call died on the bridge's output cap, not on the transport.
   *
   * Present on the value rather than left to string-matching `error`, because the
   * message is prose an operator reads and prose is exactly what a classifier must
   * not depend on. A consumer that keys on this can report the truncation as its own
   * skip state (`llm_output_truncated`) instead of folding it into
   * `llm_bridge_unavailable`, which would send the operator to restart a bridge that
   * is working correctly.
   *
   * `false` on every other terminal state INCLUDING success — never `undefined`, so
   * a reader cannot mistake "not truncated" for "nobody asked".
   */
  truncated: boolean;
  /**
   * NFR-SB-O001 — the model the host CLI actually ran. See {@link BridgeCallResult}.
   *
   * `undefined` on every failure path, and that is the honest answer rather than an
   * omission: a call that threw did so before this reader could accept a body, so
   * nothing about the serving model was observed. Consumers record `not_recorded`.
   */
  resolvedModel?: string;
  /** Why {@link resolvedModel} is absent. Always present. See {@link BridgeCallResult}. */
  resolvedModelReason: string;
}

export async function bridgeCompleteAsOutcome(
  prompt: string,
  opts: BridgeCallOptions = {},
): Promise<BridgeAgentOutcome> {
  const inputTokens = estimateTokens(prompt);
  try {
    const call = await bridgeCompleteDetailed(prompt, opts);
    // REQ-SB-006. The host's numbers when the host reported them, ours when it did
    // not — never a blend of the two, because a mixed input/output pair would be
    // labelled with one `usageEstimated` value that is wrong about half of it.
    if (call.usage) {
      return {
        finalText: call.text,
        inputTokens: call.usage.inputTokens,
        outputTokens: call.usage.outputTokens,
        usageEstimated: false,
        truncated: false,
        // NFR-SB-O001 — carried on BOTH success shapes. A model observed on a call
        // whose usage block was unreadable is still an observed model; coupling the
        // two would drop the record for the exact fallback case the row cares about.
        resolvedModel: call.resolvedModel,
        resolvedModelReason: call.resolvedModelReason,
      };
    }
    return {
      finalText: call.text,
      inputTokens,
      outputTokens: estimateTokens(call.text),
      usageEstimated: true,
      truncated: false,
      resolvedModel: call.resolvedModel,
      resolvedModelReason: call.resolvedModelReason,
    };
  } catch (e) {
    // REQ-SB-009: carry salvaged output instead of the hardcoded '' that used to
    // sit here. `error` is still set, so `runViaBridge` still maps this to
    // stopReason 'error' — the caller sees a FAILED call that happens to have
    // partial evidence, never a successful one. Output tokens are charged for
    // what actually came back, since the host produced it.
    const partial = e instanceof BridgePartialError ? e.partialText : '';
    // The input was still sent and still consumed budget on the host, so it is
    // charged even on failure. Not charging it would let a stage retry a failing
    // prompt indefinitely against a ceiling that never moves.
    return {
      finalText: partial,
      inputTokens,
      outputTokens: estimateTokens(partial),
      usageEstimated: true,
      // REQ-SB-SEC-026. The one fact this wrapper must carry beyond the message:
      // `runViaBridge` and `llm-verifier` both flatten `error` to a string, so
      // without this the distinction dies here and every consumer is back to
      // pattern-matching prose.
      truncated: e instanceof BridgeTruncationError,
      // NFR-SB-O001. No `resolvedModel` on this path, stated rather than implied:
      // the throw happened before a body was accepted, so nothing was observed. The
      // reason names the class so a consumer's telemetry says WHY it is recording
      // `not_recorded` on a failed stage.
      resolvedModelReason: 'not_observed_call_failed',
      error: e instanceof Error ? e.message : 'bridge call failed',
    };
  }
}
