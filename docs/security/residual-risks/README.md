# Accepted residual risks — the convention

**Established**: 2026-08-10, by operator decision, to close Q14.
**Why it exists**: `REQ-SB-SEC-019`, `-022` and `-029` each require *"accepted residual risk"* to be
**recorded**, and `-022` requires an **operator signature**. Before this directory, no such artifact
or convention existed anywhere in the repository — so three MUST-level requirements were
unsatisfiable for want of a place to put the answer.

---

## What a residual risk is here

A risk the project has decided **not** to eliminate, where that decision is deliberate, reasoned,
and owned by a named human.

It is **not**:

- a bug that is not fixed yet — that is a defect, and belongs in the plan;
- a control that is believed to work — that belongs in a CISO gate;
- a risk nobody has noticed — that is the thing this format exists to make impossible to claim
  afterwards.

The distinction that matters: **an accepted residual risk is a claim about a decision, not a claim
about the system.** It says a human looked, understood the exposure, and chose it.

## Format

One file per risk, `REQ-SB-SEC-NNN.md`, with these sections. All of them are required; "none" is an
acceptable answer, silence is not.

| Section | What goes in it |
|---|---|
| **Requirement** | The ID and its verbatim text. Not a paraphrase — paraphrase is how a residual quietly widens. |
| **The risk, concretely** | What can actually happen, in terms of an attacker and an outcome. If it cannot be written as "an attacker who X can Y", it is not yet understood well enough to accept. |
| **Why it is accepted** | The trade. What eliminating it would cost, and why that cost is judged worse than the exposure. |
| **Compensating controls** | What reduces it, with file:line evidence. This is the section that goes stale first. |
| **What would change this** | The conditions under which acceptance must be revisited — a deployment shape, a version, a scale. A residual with no revisit condition is a permanent blind spot. |
| **Review date** | When it must be re-examined regardless. |
| **Operator signature** | Name, date, and an explicit statement of acceptance. **Unsigned means not accepted.** |

## Rules

1. **A residual is scoped to a configuration.** Most of these are accepted *because* this is a
   single-tenant developer workstation scanning the operator's own code. That premise is written
   into each record, and if it stops being true the acceptance lapses — it does not carry over.
2. **Unsigned records are drafts.** A drafted record with no signature satisfies nothing. The
   requirement text says "recorded", and a record nobody accepted is not a record of acceptance.
3. **Evidence rots.** Every `file:line` in a compensating-controls section is a claim about code
   that changes. The review date exists for that as much as for the risk itself.
4. **Do not accept a risk to avoid work.** If the honest reason is "this is expensive and we would
   rather ship", write that. It may still be the right call, but it must be legible as that call —
   a residual dressed as a technical impossibility is worse than no record.

## Index

| Risk | Requirement | Status |
|---|---|---|
| [`REQ-SB-SEC-019`](./REQ-SB-SEC-019.md) | Config isolation vs subscription auth are not simultaneously achievable | **ACCEPTED — Product Owner, 2026-08-11** (measured on 2.1.227) |
| [`REQ-SB-SEC-022`](./REQ-SB-SEC-022.md) | No dedicated non-operator OS user for the runner | **ACCEPTED — Product Owner, 2026-08-11** |
| [`REQ-SB-SEC-029`](./REQ-SB-SEC-029.md) | Redaction/framing not implementable under `--add-dir` | **NOT APPLICABLE — accepted Product Owner, 2026-08-11** |
| [`NFR-SB-S002`](./NFR-SB-S002.md) | Bridge auth, loopback binding, and a `targetDir` allowlist | **SPLIT — accepted Product Owner, 2026-08-11**; mTLS declined on cost |
| [`REQ-SB-SEC-003`](./REQ-SB-SEC-003.md) | Bridge reachability is credential-scoped, not network-scoped | **ACCEPTED (split) — Product Owner, 2026-08-14** |
| [`REQ-SB-SEC-014`](./REQ-SB-SEC-014.md) | Ratification of the measurement-harness spawn exemption | **ACCEPTED — Product Owner, 2026-08-14** |
| [`REQ-SB-SEC-021`](./REQ-SB-SEC-021.md) | `CLAUDE_CONFIG_DIR` isolation: DO NOT ADOPT (conditional did not fire) | **DO NOT ADOPT — ratified Product Owner, 2026-08-14** (measured on 2.1.227 and 2.1.233) |
| [`REQ-SB-SEC-038`](./REQ-SB-SEC-038.md) | Post-scan tripwires: the unattributable part of `~/.claude` | **SPLIT — accepted Product Owner, 2026-08-14**; not closed while `-018` is open |
| [`REQ-SB-SEC-023`](./REQ-SB-SEC-023.md) | CLI version pin: warn mode as the accepted shape of "fail loudly" | **ACCEPTED — Product Owner, 2026-08-14**; pin re-armed at 2.1.233 |
| [`REQ-SB-SEC-040`](./REQ-SB-SEC-040.md) | The sequencing breach: violated, harm not realized, closed by `-071` | **BREACH DISPOSITIONED — Product Owner, 2026-08-14** |
| [`REQ-SB-SEC-069`](./REQ-SB-SEC-069.md) | Heredoc redaction: the four disclosed pass-through classes | **ACCEPTED — Product Owner, 2026-08-14** |
| [`NFR-SB-D005`](./NFR-SB-D005.md) | Coverage determinism above the file-inventory cap | **ACCEPTED — Product Owner, 2026-08-15** |
| [`REQ-SB-002`](./REQ-SB-002.md) | "No metered key" as written vs. the adopted two-transport design | **ACCEPTED (premise not adopted) — Product Owner, 2026-08-15** |
| [`REQ-SB-005`](./REQ-SB-005.md) | "MUST NOT throw" vs. the fail-closed `NoApiKeyError` | **ACCEPTED (narrow deviation) — Product Owner, 2026-08-15** |
| [`REQ-SB-015`](./REQ-SB-015.md) | `llm-verifier`'s second Anthropic transport | **ACCEPTED (held) — Product Owner, 2026-08-15** |
| [`NFR-SB-O001`](./NFR-SB-O001.md) | SEC-028 §4(d.2) model-only transmit exception — the `model` clause | **EXCEPTION GRANTED, RESIDUAL CLOSED — Product Owner, 2026-08-17** |
| [`C7-inc-l-a-gate`](./C7-inc-l-a-gate.md) | INC-L(a)'s three disclosure artifacts, signed as a set | **GATE PASSED — Product Owner, 2026-08-11** |

**Status at 0.2.2 (2026-11-30).** These records were signed in August 2026 for the host
bridge: `scripts/claude-bridge.mjs` run by launchd on the operator's machine, bound to
`127.0.0.1` and reached at `host.docker.internal:7010`, with `ANTHROPIC_API_KEY` pinned to
`""` in `docker-compose.yml`. 0.2.2 changed that configuration. No AI transport is on by
default; `LLM_TRANSPORT` chooses `api-key` or `runner`; the runner is the `llm-runner`
container, where the same bridge binds `0.0.0.0` inside the container on the private
`llm_runner` network, shared only with `scanner`
([`docs/AI-TRANSPORTS.md`](../../AI-TRANSPORTS.md)). The host bridge is legacy and
unsupported (CHANGELOG, 0.2.2, "Deprecated"). Under rule 1, the records whose premise is
the host bridge (`NFR-SB-S002`, `REQ-SB-SEC-003`, `REQ-SB-SEC-022`, `REQ-SB-SEC-023`,
`REQ-SB-002`, `REQ-SB-015`) describe that configuration and have not been re-signed for the
container runner. Under rule 3, their `file:line` citations are as of signing and many
have moved. Links in the records to `docs/analysis/`, `docs/completion-plan-*` and
`docs/operator-decisions-*` point at working papers that are not in this repository.

One record here (`NFR-SB-O001`) is a **signed exception to a control**, not an accepted risk: it
records that the operator deliberately narrowed `REQ-SB-SEC-028` §4(d.2) by exactly one field so
another requirement could close. It lives here because it needs the same things an acceptance needs —
a named human, a stated width, a revisit condition — and because the place to look for "what was
deliberately allowed through" must be one place, not two.

Three records here are **not** acceptances (`REQ-SB-SEC-029`, `NFR-SB-S002`, `REQ-SB-SEC-021`). Each says a requirement's
premise describes a design that was not adopted. That is a third disposition alongside *satisfied*
and *accepted residual*, and it needs a signature for the same reason the others do: the alternative
is a requirement silently marked PASS on the strength of a control that was never built because
nothing needed it.

INC-I's CISO gate also carries five residuals (R1-R5) that are *not* in this format. They are
implementation caveats inside one increment rather than standing acceptances; if any of them
outlives INC-I it should be promoted to a record here.
