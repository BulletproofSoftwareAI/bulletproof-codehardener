# REQ-SB-015 — the second transport `llm-verifier` still owns

**Status**: **ACCEPTED (held) — Product Owner, 2026-08-15**. Signed below. Unlike its two siblings
(`REQ-SB-002`, `REQ-SB-005`), this one is **not** merely a wording conflict. The row is violated as written *and* as intended: a second LLM
transport genuinely exists, and the row's own static test — "exactly one module issues the
invocation" — would fail today if it had ever been written. This record exists to make that legible
and to hold the convergence decision, **not** to accept the violation indefinitely.

**Drafted**: 2026-08-15 · **Requirement**: `REQ-SB-015` · **Increment**: INC-N (wave 10)

## Requirement, verbatim

> Every LLM analyzer stage MUST route through the single shared transport. No stage may open its own.

Acceptance: *"Static test: exactly one module issues the host-process invocation; grep asserts no
other module spawns `claude` or calls an LLM HTTP endpoint."* (`docs/BRD-scanner-blindness.md:334`.)

## The violation, concretely

`llm-verifier.ts` keeps its **own** `callAnthropicAPI` (`:170`) issuing
`await fetch('https://api.anthropic.com/v1/messages')` (`:209`) — a second LLM HTTP transport
alongside the shared one at `llm-agent.ts:1669`. The row's grep would return two hits. **No such
static test exists**, which is why this survived: `llm-verifier.test.ts:177` mocks `fetch` precisely
because the path is live.

Note the contrast with `REQ-SB-SEC-014`, its host-side sibling, which DOES have that static test
(`inc-a-claude-exec-containment.test.ts`) and is enforced repository-wide. The CLI-spawn half is
guarded; the HTTP half never was.

## The risk, concretely

A second transport is a second place for every transport-level control to be absent. Concretely, the
controls proven on the shared path do not automatically hold on this one: budget accounting,
`stopReason` semantics, abort/cancellation (fixed on the shared path 2026-08-15 under REQ-SB-008),
partial-output preservation (REQ-SB-009), and the disclosure in `CLAUDE.md` that describes what each
transport transmits. Every future transport fix must be remembered twice, and the second copy has no
test asserting it exists.

It is also the mechanism by which `REQ-SB-002`'s exposure stays reachable: this is one of the
`api.anthropic.com` call sites that row forbids.

## Why it is recorded rather than fixed tonight

Converging `llm-verifier` onto `runBoundedAgent` is real work with real risk — it touches the
verifier's whole call path, its N-vote loop, and its usage accounting — and it is a design change,
not a clause closure. Doing it unattended, at the end of a long run, on a MUST-level control, is
exactly the shape of change this project's gates exist to prevent. **This record is the honest
holding position, not the answer.**

## Compensating controls

| Control | Evidence |
|---|---|
| The CLI-spawn half of the same rule IS enforced repository-wide | `inc-a-claude-exec-containment.test.ts` (REQ-SB-SEC-014) |
| The metered key is empty in the shipped default, so this path is inert unless an operator sets it | `docker-compose.yml`, `bridgeConfigured()` |
| `llm-verifier`'s own gate is fail-closed on consent | `llm-verifier.ts` consent gate, REQ-SB-071's shared implementation |
| The disclosure names the direct-API transport explicitly | `CLAUDE.md` REQ-SB-073 §, `llm-agent.ts:1658` |

## What would change this

1. **`llm-verifier` routed through the shared transport** — the row becomes true; this record
   closes. **This is the intended end state.**
2. **The row's static test being written** — it will fail, loudly, which is preferable to the
   current silence and is the smallest honest step available.
3. **Any new transport-level control landing on the shared path only** — the divergence widens and
   this record's risk section understates it.
4. **A hosted or multi-tenant deployment** — a second unmetered-by-assumption path stops being
   acceptable.

## Review date

**On the next transport-level change to either path**, otherwise **2026-11-15**.

## Operator signature

> I accept that `REQ-SB-015` is currently VIOLATED — `llm-verifier` owns a second Anthropic HTTP
> transport — that this is recorded rather than fixed tonight because convergence is a design change
> needing its own gate, and that the intended end state is convergence, not permanent acceptance.

```
Name:      Product Owner

Date:      2026-08-15

Accepted:  [x] yes, hold it as recorded    [ ] no — commission the convergence now
```

**How this signature was taken**: recorded by Claude on 2026-08-15 at the operator's explicit
instruction. The convergence question was put to the operator TWICE in the same session — once as
a standalone decision ("converge llm-verifier onto the shared transport, or keep holding?") and
once as this record's signature — and the operator chose "keep holding" both times, with
"commission the convergence now" presented as the alternative each time. The decision is the
operator's; the transcription is not a substitute for it. Evidence at signing time: branch
`wip/inc-n-clause-closure-20260811` at `e3917e3d`, suite green (1898 unit / 128 integration) per
the 2026-08-15 session-restart handoff.

**Scope addendum, 2026-08-15** (cross-reference only; nothing above is altered): the second
transport this record holds is the same fact that refutes `REQ-SB-011`'s "no independent
transport" clause and `REQ-SB-SEC-043`'s "no metered-transport fallback path exists" static AC.
This record — and the Q20 hold it transcribes — governs all three rows' transport clause; none of
the three may be marked PASS on that clause while the hold stands, and all three close together
when convergence lands. `REQ-SB-011`'s budget clause and `SEC-043`'s fault-matrix clause are NOT
covered here and remain open on their own merits.
