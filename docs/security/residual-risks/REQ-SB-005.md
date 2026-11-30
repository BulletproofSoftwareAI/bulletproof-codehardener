# REQ-SB-005 — "MUST NOT throw" vs. the fail-closed `NoApiKeyError` the code asserts as correct

**Status**: **ACCEPTED (narrow deviation) — Product Owner, 2026-08-15**. Signed below. A
**premise-not-adopted disposition**, and a narrow one: most of this row is satisfied. One clause is
contradicted by a deliberate design choice, and one is simply untested.

**Drafted**: 2026-08-15 · **Requirement**: `REQ-SB-005` · **Increment**: INC-N (wave 10)

## Requirement, verbatim

> The replacement transport MUST preserve the `AgentResult` contract exactly, including all five
> `stopReason` values (`end_turn`, `max_iterations`, `max_tokens`, `budget_exhausted`, `error`), and
> MUST NOT throw.

(`docs/BRD-scanner-blindness.md:324`.)

## What the 2026-08-15 pass found

| Clause | State |
|---|---|
| Preserve the `AgentResult` shape | Satisfied — `llm-agent.ts:215-238`, and `runViaBridge` returns the full shape on every path |
| `end_turn`, `budget_exhausted`, `error` | Satisfied and exercised |
| `max_iterations` | Satisfied |
| `max_tokens` | **Untested** — `grep -rn "max_tokens" src/services/scanners/*.test.ts` returns zero |
| **MUST NOT throw** | **CONTRADICTED** — `runBoundedAgent` throws `NoApiKeyError` (`llm-agent.ts:1779-1781`) when neither transport is configured, and `llm-agent.bridge.test.ts:148` asserts that throw as the CORRECT behaviour |

## The conflict, concretely

The throw is not an oversight. "Neither transport configured" is a **configuration fault, not an
analysis outcome**, and the codebase deliberately fails closed on it: returning
`{stopReason: 'error'}` would make an unconfigured install indistinguishable from a stage that ran
and failed — which is the entire defect class this programme exists to remove. The
`CLAUDE.md` disclosure states the same thing ("the stages terminate with `NoApiKeyError` and
transmit nothing").

So the row's "MUST NOT throw" and the code's fail-closed throw encode two different judgements about
one case. The row was written before the two-transport design existed.

## The risk, concretely

An exception crossing a stage boundary can be swallowed by a catch that predates it and reported as
a generic failure — the very hazard "MUST NOT throw" guards against. That hazard is **real but
contained here**: the throw happens at one site, on one condition (no transport at all), before any
work begins, and `runViaBridge`'s failures are DATA exactly as the row demands. What is accepted is
the narrow deviation, not the general principle.

The `max_tokens` gap is a plain untested clause, recorded so it is not mistaken for a covered one.

## What would change this

1. **The BRD row being amended** to permit a fail-closed configuration throw — this record closes.
2. **The throw being converted to a value** (e.g. a `not_configured` stopReason) — the row becomes
   literally true; this record closes.
3. **A second throw site appearing** on any path that has begun work — the containment argument
   lapses immediately.
4. **`max_tokens` gaining a test** — that half closes independently of the rest.

## Review date

**2026-11-15**, or immediately on any trigger above.

## Operator signature

> I accept that `REQ-SB-005` is satisfied except for two recorded items: the `MUST NOT throw` clause
> is deliberately deviated from by a fail-closed `NoApiKeyError` on the no-transport-configured
> case, which the suite asserts as correct; and the `max_tokens` stopReason is untested.

```
Name:      Product Owner

Date:      2026-08-15

Accepted:  [x] yes    [ ] no — convert the throw to a value, or amend the row
```

**How this signature was taken**: recorded by Claude on 2026-08-15 at the operator's explicit
instruction, after the four remaining unsigned records were walked through individually and the
operator selected "Sign — accept" for this one, with "convert the throw to a value" and "hold
until `max_tokens` gains a test" presented as the alternatives. The decision is the operator's;
the transcription is not a substitute for it. Evidence at signing time: branch
`wip/inc-n-clause-closure-20260811` at `e3917e3d`, suite green (1898 unit / 128 integration) per
the 2026-08-15 session-restart handoff.
