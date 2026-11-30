# REQ-SB-002 — "no metered key" as written vs. the two-transport design that was adopted

**Status**: **ACCEPTED (premise not adopted) — Product Owner, 2026-08-15**. Signed below. A
**premise-not-adopted disposition**, the third kind alongside *satisfied* and *accepted residual*
(see this directory's README note on `-029`/`S002`): the row forbids something the operator-adopted
INC-Q design deliberately does. Nothing here asks to weaken a control — it asks to record which of
two conflicting artifacts governs.

**Drafted**: 2026-08-15 · **Requirement**: `REQ-SB-002` · **Increment**: INC-N (wave 10)

## Requirement, verbatim

> No metered Anthropic API key may be required by, read by, or used as the transport for any LLM
> analyzer stage.

Acceptance: *"Static assertion test: zero occurrences of `api.anthropic.com` remain in
`backend/src/services/scanners/`…"* (`docs/BRD-scanner-blindness.md:321`).

## The conflict, concretely

The shipped design is **two transports**, and it is the one the operator adopted:

- **Bridge (the shipped default).** `ANTHROPIC_API_KEY` is pinned to `""` in `docker-compose.yml`,
  so stages route to the host `claude` CLI under the operator's own subscription. No metered key.
- **Direct API (only if an operator sets `ANTHROPIC_API_KEY`).** The key is then **read** and
  **preferred** as the transport (`llm-agent.ts`, the direct-API branch), and
  `api.anthropic.com` call sites remain — `llm-agent.ts:36`, `llm-verifier.ts:209`.

So the row's literal text is false of the shipped code, and the acceptance test it names could never
pass while the second transport exists. This is **not a defect discovered in the code** — it is the
design INC-Q gated, `REQ-SB-073` discloses in `CLAUDE.md`, and `llm-agent.bridge.test.ts:129`
asserts as CORRECT behaviour. Two artifacts disagree; the BRD row was never amended.

## The risk, concretely

Nothing changes about what the product does. The risk is **register integrity**: a MUST-level row
that shipped code contradicts will either be marked PASS on a strained reading (which is how this
programme's original defects hid) or sit permanently REFUTED, making the register noisy enough to
stop being read. Both outcomes cost the same thing — the register stops being evidence.

The residual exposure the row was written to prevent — silent metered spend — is bounded elsewhere
and is not what this record accepts: the key is empty by default, `bridgeConfigured()` gates the
path, and `REQ-SB-073`'s disclosure states exactly what each transport transmits and under whose
credentials.

## Why this disposition rather than a fix

Three options were considered; this is the third.

1. **Amend the BRD row** to describe two transports. Rejected for now: the BRD is the artifact
   reviews are graded against, and rewriting a MUST row is a larger act than dispositioning it.
2. **Converge the code** — delete the direct-API transport entirely. That is a real option, not a
   strawman, but it removes the only path with real token accounting and container-side file tools,
   and it is a design change, not a clause closure.
3. **Record the conflict, signed** (this record). The register then says something true, and the
   amendment decision stays open on its own merits rather than being forced by a status field.

## What would change this

1. **The BRD row being amended** — this record closes, superseded.
2. **The direct-API transport being removed** — the row becomes literally true; this record closes.
3. **`ANTHROPIC_API_KEY` becoming set in a shipped default** — the "empty by default" premise
   lapses and the exposure the row names becomes live.
4. **A hosted/multi-tenant deployment** — "the operator sets their own key" stops being the whole
   story.

## Review date

**On any change to transport selection or the shipped compose defaults**, otherwise **2026-11-15**.

## Operator signature

> I accept that `REQ-SB-002` as written is contradicted by the two-transport design I adopted in
> INC-Q, that the contradiction is recorded rather than resolved by a strained PASS, and that the
> amendment-versus-convergence decision remains open and mine to make.

```
Name:      Product Owner

Date:      2026-08-15

Accepted:  [x] yes    [ ] no — amend the BRD row, or converge the code, instead
```

**How this signature was taken**: recorded by Claude on 2026-08-15 at the operator's explicit
instruction, after the four remaining unsigned records were walked through individually and the
operator selected "Sign — accept" for this one, with "amend the BRD row" and "converge the code"
presented as the alternatives. The decision is the operator's; the transcription is not a
substitute for it. Evidence at signing time: branch `wip/inc-n-clause-closure-20260811` at
`e3917e3d`, suite green (1898 unit / 128 integration) per the 2026-08-15 session-restart handoff.
