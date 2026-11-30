# NFR-SB-O001 — the `model` clause, and the SEC-028 §4(d.2) model-only transmit exception

**Status**: **EXCEPTION GRANTED, RESIDUAL CLOSED — Product Owner, 2026-08-17**. Signed below. This
record is unusual for this directory: it does **not** accept a standing risk. It records a **narrow,
signed exception to another control** (`REQ-SB-SEC-028` / §4(d.2)) taken deliberately to close the
last open clause of `NFR-SB-O001`, and it records the exception's exact width so a later reader
cannot mistake it for a general relaxation.

**Drafted**: 2026-08-17 · **Requirement**: `NFR-SB-O001` · **Increment**: INC-N · **Ruling**:
`docs/operator-decisions-2026-08-17.md` §Q25 (B.4)

## Requirement, verbatim

> Every analyzer invocation MUST log its terminal state, coverage, model, and token usage at a level
> that is on by default.

Evidence: *"Structured log per invocation"*; method *"Log assertion test"*
(`docs/BRD-scanner-blindness.md:751`). Paired with `NFR-SB-O002`, which forbids logging being the
**only** surface — see `docs/analysis/phase1-critic-gate.md:613`; the pair must not be split.

## What was open, and why it was open for a reason

Three of the four named fields — terminal state, coverage, token usage — have been satisfied since
INC-J. **`model` was not**, on every bridge-transport stage, and the wave-4 adversarial pass recorded
the row as **PARTIAL** on exactly that (`docs/analysis/inc-n-wave4-adversarial-pass-2026-08-14.md:661`).

The reason was structural, not neglect:

| | |
|---|---|
| **OBSERVED?** | Yes, host-side. `claude-bridge.mjs` reads `frame.model` off the CLI's stream-json `init` frame. |
| **RECORDED?** | Yes, host-side, in the SEC-037 audit record under `tripwire.isolation.model`. |
| **TRANSMITTED?** | **No.** `containmentAudit` is deleted at the send site under SEC-028 §4(d.2), and the model rode in that envelope. |

So the container could not observe it, and `not_recorded` was the **true** statement rather than a
missing feature. `pipeline.ts` `scannerModel()` reads `evidence.modelUsed` and nothing else — the
regex over `evidence.configuration` it replaced reported the **configured** model as if it had run,
a false record, and `pipeline-observability.test.ts` has guard arms that fail if that fallback is
wired back in. Closing the clause therefore required a **disclosure decision**, not more code.

Two comments in the tree had predicted the gap would close on its own when the transport started
reporting usage. INC-J landed and the prediction was falsified — the model was observed and kept
host-side. Both comments were corrected before this exception, and the corrections are kept.

## The exception, exactly

**Granted**: the bridge may transmit **the resolved model name**, and nothing else, across the
host/container envelope.

- **Wire shape**: top-level `resolvedModel` (string or `null`) plus `resolvedModelReason`, present on
  **every** exit path — `scripts/claude-bridge.mjs` `finish()`. Always-present is load-bearing: an
  absent-unless-known field cannot be told apart from an older bridge.
- **Never the requested model.** `body.model` is the container's own input; echoing it would be the
  false-record class this row exists to remove. The only source is `frame.model`.
- **`containmentAudit` is still deleted**, including **its own copy of the same model**. The
  exception is one string wide, not "the isolation audit is disclosable now"
  (`claude-bridge.mjs`, send site).

## The risk, concretely

An attacker who controls a scanned project, and who can read a scan's telemetry, learns **which
Anthropic model the operator's host CLI resolved to** — for example that an unpinned request was
served by a dated Sonnet id. They cannot learn any host path, tool, MCP server, plugin, project slug
or key coverage: those remain in the host-only envelope.

Judged low: a model id is an Anthropic-**published product name**, not a fact about the operator's
machine. §4(d.2) exists to stop a container *"enumerating the operator's configuration one scan at a
time"*; a product identifier is not that configuration. The model the container **asked for** was
already container-side knowledge — only the host-substituted default was new.

## What the exception buys

`NFR-SB-O001`'s `model` clause becomes satisfiable on the shipped keyless transport instead of
permanently `not_recorded`. Wired end to end this increment:

- `scripts/claude-bridge.mjs` — `finish()` emits `resolvedModel` / `resolvedModelReason`.
- `backend/src/services/scanners/claude-bridge-client.ts` — parsed, shape-checked, carried on
  `BridgeCallResult` and `BridgeAgentOutcome`.
- `backend/src/services/scanners/llm-agent.ts` — `AgentResult.resolvedModel`, populated by
  `runViaBridge`.
- `backend/src/services/scanners/llm-verifier.ts` — the bridge branch now contributes to
  `modelsOut`, so `evidence.modelUsed` carries an observation.
- `backend/src/services/scanners/llm-threatmodel.ts` — `evidence.modelUsed` on the stage result,
  which is what `pipeline.ts` reads for the per-invocation log line.

## Compensating controls

| Control | Evidence |
|---|---|
| The exception's **width** is a key allowlist, not a denylist | `claude-bridge.security.test.ts` — *"SEC-028 §4(d.2): the model is the ONLY host-side fact that crosses"*. A second host-only key in the response fails it and names the key. **Mutation-proven 2026-08-17** with `mcpConfigPath: MCP_CONFIG_FILE`. |
| The residual arm was **narrowed, not deleted** | Same file — the prior *"observed model is RECORDED host-side and NOT transmitted (residual pin)"* arm is now *"the RESOLVED model crosses the envelope and is recorded host-side"* + the tripwire above. |
| The value is an **observation**, provably not an echo | `claude-bridge.streamjson.test.ts` — the request names a different model from the init frame's, and the envelope must return the frame's. |
| **Absence stays honest** | Same file — a frame naming no model yields `init_frame_carried_no_model`; a call with no frame yields `no_init_frame_on_this_call`. `claude-bridge-client.test.ts` — an old bridge yields `not_reported_by_this_bridge`, and `''`/non-strings never coerce into a model id. |
| **No configured-model fallback** anywhere on the path | `llm-agent.bridge.test.ts` — the field is left **absent**, never `opts.model`; `pipeline-observability.test.ts` guard arms fail if a configured-model fallback returns. |
| Nothing else in the envelope widened | `containmentAudit` still deleted at the send site; `isolation` / `containment` sub-keys allowlisted in the same tripwire. |

## What would change this

- **A request to widen the exception.** Any second host-side field is a **new** §4(d.2) decision and
  a new signature. The allowlist in the tripwire is where that would be recorded — it is not a line
  to edit so a suite goes green.
- **A multi-tenant or hosted deployment.** Every residual here is scoped to a single-tenant operator
  workstation scanning the operator's own code (README rule 1). Hosted, the calculus for disclosing
  anything host-side changes and this acceptance lapses.
- **A CLI that puts more than a product name in `frame.model`.** The field is relayed verbatim; if it
  ever carries a path, an account hint or a deployment id, this exception no longer describes what
  crosses.

## Known adjacent, NOT covered by this exception

The response envelope also carries **`argv`** on both success and failure, and `argv` contains
`MCP_CONFIG_FILE` — an **absolute host path**. That crossing **predates** this exception and is
outside its scope; it is allowlisted in the tripwire so the arm fails for *new* crossings rather than
an old one. Recorded here rather than silently blessed: it is an open §4(d.2) question for the
operator, not a decided one.

## Not yet wired (honest gap, not part of the exception)

`llm-vuln-scan`, `llm-triage` and `llm-patch` route through `runBoundedAgent` and therefore already
*receive* `AgentResult.resolvedModel`, but do not yet write it into their stage `evidence.modelUsed`
— those stages fan out over several agent calls and need the same sorted-join collapse
`llm-verifier`'s `observedModel()` uses. They continue to record `not_recorded`, which remains true
rather than false. The **direct-API** path in `llm-agent.ts` likewise leaves the field undefined:
`api.anthropic.com` does echo a model per response, but that loop's eight return sites do not thread
one. Both are mechanical follow-ups; neither is a disclosure question.

## Review date

**2026-11-17** (3 months), or immediately on any request to add a second field to the envelope.

## Operator signature

> I grant a narrow exception to `REQ-SB-SEC-028` §4(d.2): the host bridge may transmit the
> **resolved model name** across the host/container envelope, and nothing else. I accept the
> disclosure that creates — a container, and therefore a scanned project's telemetry, learns which
> Anthropic model the host CLI resolved to. I direct that the residual arm be **narrowed, not
> removed**: it must permit that one field and stay RED on any other host-config crossing. Widening
> this exception requires a new signature here.

```
Name:      Product Owner

Date:      2026-08-17

Accepted:  [x] yes    [ ] no — leave NFR-SB-O001's model clause permanently `not_recorded`
```

**How this signature was taken**: put to the operator as decision **B.4** in the INC-N section-B
batch, with the recommendation, the rationale (the model the container *asked for* is already
container-side; only the host-substituted default is host config) and the alternative (decline, and
accept `NFR-SB-O001` as permanently PARTIAL) stated. The operator answered explicitly — *"EXCEPTION
GRANTED — model name only … the residual arm/tripwire is narrowed to permit the model field, not
removed; any other host-config crossing stays RED"* — recorded verbatim at
`docs/operator-decisions-2026-08-17.md` §Q25. The decision is the operator's; this record is the
transcription plus the implementation it authorised. Evidence at signing time: branch
`wip/inc-n-clause-closure-20260811` at `1cc029b9`.
