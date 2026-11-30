# C7 — INC-L(a) gate: the three disclosure artifacts, signed as a set

**Status**: **GATE PASSED — Product Owner, 2026-08-11**. Signed below; the gate no longer blocks INC-J.
**Drafted**: 2026-08-11 · **Gate**: C7 (`docs/completion-plan-2026-08-07.md`) · **Blocks**: INC-J,
and through it INC-K, INC-M, INC-L(b), INC-O, INC-P

## The gate, verbatim

> Before INC-J stage 1: (a) `REQ-SB-072` exposure count, (b) operator's recorded disclosure decision,
> (c) `REQ-SB-073` corrected text — all three existing and operator-signed

## Why this record exists at all

All three artifacts have existed since 2026-08-11. The gate stayed shut on the second half of its own
sentence: **"and operator-signed"**. None of the three carries a signature block, and none sensibly
could — (a) and (b) are analysis documents, and (c) is a code change plus documentation, where a
signature block would be meaningless.

So C7 was never blocked on a missing keystroke. It was blocked on an undecided question: *what form
does an operator signature on these three take?* Presented to the operator on 2026-08-11, who chose a
**single combined gate record naming all three by commit**, rather than bolting signature blocks onto
documents not written to carry one, and rather than ruling that the recorded decisions inside them
already satisfy the wording.

That third option was available and was declined deliberately. Reinterpreting a gate's own words is
the pattern that produced ruling Q10 and the `REQ-SB-073` deferral — both taken against a design that
was subsequently not adopted. One more reinterpretation was not worth the precedent.

**A correction is recorded alongside this.** An earlier revision of the C7 row in the completion plan
stated the gate was unsigned "because none of the residual-risk records carry one". The conclusion was
right and the reasoning named the wrong artifacts: `docs/security/residual-risks/`'s four records
(`REQ-SB-SEC-019`, `-022`, `-029`, `NFR-SB-S002`) are a **different set**, they were signed on
2026-08-11, and they close `REQ-SB-SEC-019/-022/-029` under Q14/R13 without advancing C7 at all.

## Artifact (a) — `REQ-SB-072` historical exposure count

**Delivered `ecbae9ff`** · `docs/analysis/req-sb-072-historical-exposure-2026-08-10.md`

What it establishes, measured against the live database:

| | |
|---|---|
| Findings processed by `llm-verifier` while the owning project was **not** opted in | **423** |
| Distinct scans | **70** |
| Distinct projects | **26** |
| Distinct account holders | **2** — `dev@codehardener.local`, `dev@bulletproof.local` |
| Exposure window | 2026-06-09 → 2026-07-24 |
| Exposure after the D2 fix (2026-07-30) | **0** |
| Third-party / customer data subjects | **none** |

The two numbers that carry the weight point in opposite directions: 423 findings is not small, and
every affected project is the operator's own.

## Artifact (b) — the operator's recorded disclosure decision

**Recorded** · `docs/analysis/sec-041-disclosure-decision-2026-08-10.md`

> **No notification is required. No third-party data subject exists for the D2 exposure.**

Basis: all 26 affected projects across all 70 scans and 423 findings belong to two development
accounts; the complete user table on the measured instance is six development or test identities.

**Scope limit, and it is load-bearing.** This conclusion holds *because* the instance is
single-tenant with operator-owned targets. It does not survive a hosted deployment, a second human,
or a non-operator-owned scan target — the same premise `REQ-SB-SEC-022`'s acceptance rests on, and it
lapses the same way.

## Artifact (c) — `REQ-SB-073`'s corrected disclosure text

**Delivered `918911a3`** · pinned by `backend/src/services/scanners/llm-disclosure.test.ts`

Corrected at seven sites — the five the plan listed, plus two the list did not have
(`llm-threatmodel.ts` and `llm-vuln-scan.ts` carried the superseded sentence as a duplicated literal
that renders **user-facing** in Scanner Coverage). `SECURITY.md`, named as an artifact by the
requirement, had no LLM disclosure at all and now carries a per-transport table. Migration `025`
re-issues the column comment so already-migrated databases converge; `023`'s line is preserved and
marked superseded rather than rewritten.

Acceptance is a doc test — 21 arms pinning the shipped string at each site and coupling it to the
code, with four mutations measured. Two integration arms prove the text reaches the database, where
an operator actually reads it.

**What the corrected text says**, in one line: under the shipped keyless configuration no file
*contents* leave the container, because the bridge transport is single-shot with no file tools; what
leaves is prompt metadata, under the host operator's own Claude credentials.

## What signing this gate does NOT assert

Stated explicitly, because a gate record that reads as a blanket approval is worse than none:

1. **It does not assert the exposure was harmless** — it asserts it was characterised, and that the
   characterisation found no third-party data subject *on this instance*.
2. **It does not close `REQ-SB-SEC-035`.** That requirement extends `REQ-SB-073` to *consent UI* text
   with four required disclosures. There is no consent UI — `llm_analysis_enabled` has zero
   references in `dashboard/src`. That is a build, not a text fix, and it remains open.
3. **It does not certify INC-J.** It satisfies C7, which is a precondition of INC-J stage 1. INC-J's
   own gates are unaffected.
4. **It does not survive a change of deployment shape.** Artifact (b)'s conclusion is scoped to a
   single-tenant instance with operator-owned targets.

## What would reopen this

1. A third-party or customer data subject appearing on any instance — artifact (b)'s basis fails and
   the notification question is live again.
2. A hosted or multi-user deployment.
3. Any change to the LLM transport that makes `REQ-SB-073`'s text inaccurate. `llm-disclosure.test.ts`
   is designed to fail first in that case — in particular if `runViaBridge` gains a tool surface.
4. Evidence that the 423/70/26 figures were undercounted.

## Review date

**On any change to the LLM transport**, and otherwise **2026-11-11**.

## Operator signature

> I have read the three artifacts named above. I accept them as satisfying gate C7 — the historical
> exposure is characterised, my decision that no notification is required is recorded with its
> single-tenant basis stated, and the corrected disclosure text is delivered and pinned by a test. I
> understand this satisfies C7 only, that `REQ-SB-SEC-035`'s consent UI remains open, and that the
> no-notification conclusion lapses if this instance stops being single-tenant with operator-owned
> scan targets.

```
Name:      Product Owner

Date:      2026-08-11

Accepted:  [x] yes    [ ] no — C7 remains blocked
```

**How this signature was taken**: recorded by Claude on 2026-08-11 at the operator's explicit
instruction. The gate's three artifacts were summarised with their measured figures, the
"what signing does NOT assert" section was presented, and the alternative — walking through (a), (b)
and (c) individually before signing — was offered and declined. The decision is the operator's.

**Artifacts verified present at signing time**: `ecbae9ff` and `918911a3` both resolve in this
repository; `sec-041-disclosure-decision-2026-08-10.md` carries the no-notification decision at its
§"The decision"; `llm-disclosure.test.ts` passes 21 arms.

**C7 is now PASSED.** INC-J stage 1 is unblocked, and with it the increments that sit behind it —
INC-K, INC-M, INC-L(b), INC-O, INC-P. `REQ-SB-SEC-035` remains open and is not part of this gate.
