# REQ-SB-SEC-040 — the sequencing breach, dispositioned

**Status**: **BREACH DISPOSITIONED — Product Owner, 2026-08-14**. Signed below.
A **breach disposition**, not an acceptance of an ongoing risk:
the requirement's sequencing discipline **was violated**, the violation is now closed, and this
record is the named-human acknowledgment of both — so the breach cannot later be re-narrated as
either "never happened" or "consent was never enforced", both of which prior drafts of the
completion plan got wrong in one direction or the other.

**Drafted**: 2026-08-14 · **Requirement**: `REQ-SB-SEC-040` · **Increment**: INC-N

## Requirement, verbatim

> **REQ-SB-070/071 (the D2 bypass and the single consent gate) MUST land before any host-side
> execution is enabled.** Until the bypass is closed, the consent guarantee is not honoured on any
> path and no consent decision — including this ruling — is meaningful.

Priority Must; acceptance *"Sequencing assertion in the architect's plan: no P5 task may be marked
ready while REQ-SB-070/071 are open."*; P-2 (`docs/BRD-scanner-blindness.md:631`).

## What actually happened

| Fact | Evidence |
|---|---|
| The bridge shipped **enabled by default** (`CLAUDE_BRIDGE_URL` a default, not an opt-in) while `-071` was still open with six re-derivations of the consent check | `docs/completion-plan-2026-08-07.md` SEC-040 row: `env.ts:218`, `llm-verifier.ts:80-84`, `docker-compose.yml:96,165` |
| That violated the requirement's ordering — `-070` **and** `-071` before enablement | same row; `-070` had landed (`llm-verifier.ts:204`), `-071` had not |
| The BRD's stated harm — "the consent guarantee is not honoured on any path" — was **not realized** | CISO rev-2 C6: the bridge had exactly one consumer, whose gate failed closed on both entry points (`:204`, `:330`), so consent **was** enforced on the one live host-side path |
| `-071` has since landed; INC-H closed it, with a zero-movement result as the evidence for the discipline/harm distinction | `docs/analysis/inc-h-ciso-gate-2026-08-10.md` §9.7 |
| The stricter re-statement of the ordering now binds future work | C6, ADOPTED: INC-H before INC-J **and before any change adding a consumer to, or increasing call volume on, the bridge path** — including INC-Q |

## What this record is, precisely

Two claims, both needed, kept distinct because collapsing them is how the record rots:

1. **The sequencing discipline was violated.** Enablement preceded `-071`. That is a process
   failure and it was real — this signature does not launder it.
2. **The consent guarantee was not violated.** The single consumer's fail-closed gate held on the
   one live path throughout the window. The breach's *realized* harm was zero — established by
   measurement (INC-H's zero-movement result), not by assertion.

## Why it is closed rather than open

The violated precondition (`-071` open) no longer exists, and the guard against recurrence is no
longer a plan sentence: the C6 stricter ordering is adopted, and any new consumer of, or volume
increase on, the bridge path re-triggers it. There is no ongoing exposure to accept — what is being
signed is the *history* and the *rule that prevents its repetition*.

## What would change this

1. **A new bridge consumer or volume increase landing without the C6 ordering check** — the same
   breach, second occurrence; this disposition does not cover it and a repeat converts a process
   slip into a pattern.
2. **Evidence that the window's harm analysis was wrong** — e.g. a second consumer or a gate bypass
   during the window surfacing later. The "harm not realized" claim is falsifiable and dated.
3. **A consent-gate refactor** that reintroduces multiple derivations of the check — `-071`'s
   closure is a premise here.

## Review date

**On any change to bridge consumers or the consent gate**, and otherwise **2026-11-14**.

## Operator signature

> I acknowledge that `REQ-SB-SEC-040`'s sequencing discipline was violated — host-side execution
> was enabled before `REQ-SB-071` landed — and that the consent guarantee itself held on the one
> live path throughout, per the C6 analysis and INC-H's measurement. I accept the breach as closed
> by `-071`'s landing, under the stricter C6 ordering now binding all future bridge-path changes.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — the breach analysis is disputed; keep SEC-040 open
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
approval, after the operator had earlier the same day selected "signed disposition record" from the
presented options (record / plan-note-only / leave-open) with the two-claims framing — discipline
violated, guarantee held — stated. The decision is the operator's; the transcription is not a
substitute for it. Evidence at signing time: `-071`'s closure record stands
(`docs/analysis/inc-h-ciso-gate-2026-08-10.md` §9.7, the zero-movement result), and the shared
consent gate the closure rests on exists and is mutation-tested (2026-08-14: `mayTransmitSource`
forced true → 59 arms red across both consent suites).
