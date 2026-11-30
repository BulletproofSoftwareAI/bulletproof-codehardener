# REQ-SB-SEC-029 — NOT APPLICABLE as written, and that is the finding

**Status**: **NOT APPLICABLE — accepted Product Owner, 2026-08-11**. Recorded as **not applicable to
the adopted design**, with a revival condition, rather than as an accepted risk.
**Drafted**: 2026-08-10 · **Requirement**: `REQ-SB-SEC-029` · **Increment**: INC-N

## Requirement, verbatim

> **NFR-SB-S003 and REQ-SB-010 MUST be corrected**: secret redaction and untrusted-data framing of
> **model-visible** content are not implementable under `--add-dir`. The BRD MUST record this as
> accepted residual risk rather than assert a control that cannot exist, and the user-facing consent
> text MUST disclose it.

## Why this is not an accepted residual

The requirement's premise is `--add-dir`: if the CLI is given the scan target as a readable root, it
reads files **itself**, so nothing in the container can redact or frame what the model sees. That
reasoning is correct — **and the architecture does not do it.**

Verified 2026-08-10:

- **`--add-dir` is never passed.** It appears in `claude-bridge.mjs` only in comments explaining its
  absence, and the security suite asserts it in *any* spelling — including the equals-form that
  defeated an earlier containment check.
- **The bridge receives content, not paths.** CR-08 made the path route impossible anyway: the
  `scan_targets` Docker volume has no host mountpoint.
- **Redaction and framing therefore ARE implementable, and are implemented**, at
  `llm-agent.ts:1512` — `UNTRUSTED_FRAME + redactSecrets(result.text)`, applied before any content
  leaves the container.

So the control this requirement says "cannot exist" **does exist**, because the design it was
written against was not adopted. Recording it as an accepted residual would be recording acceptance
of an exposure the product does not have — which is its own kind of false statement, and exactly the
class of error (`asserting a control's status without checking`) this programme keeps finding.

## The correction the requirement asks for still applies, differently

`NFR-SB-S003` and `REQ-SB-010` should be corrected **to scope their claim to the transport actually
in use**, rather than to record a residual. The honest text is: redaction and framing are
implementable and implemented *because* content is assembled container-side; they would not be under
a path-granting transport.

The consent-text half is **superseded and already owed elsewhere**: `REQ-SB-073`'s corrected
disclosure text is deferred to INC-Q by operator decision (2026-08-10), and the flow it must describe
is the content-inline one — not `--add-dir`.

## Revival condition — this is the part that matters

**This record flips to a live accepted residual the moment any transport grants the CLI a readable
root over scan-target content.** Concretely:

1. `--add-dir` appearing in the bridge argv in any spelling.
2. MCP-registered tools reading the scan target host-side (design (b) — rejected 2026-08-10, INC-Q
   design gate, recommendation upheld).
3. `--resume`, which persists scan-derived transcript content into host session state under `$HOME`
   outside the ephemeral cwd. INC-I's `--no-session-persistence` and INC-N's forbidden-flag denylist
   both block it today.

All three are currently blocked by controls with tests. If one is unblocked, `REQ-SB-SEC-005`,
`-006`, `-009` and `-010` revive alongside this (plan R3), and this file must be rewritten as a real
acceptance with a real signature.

## Review date

**On any change to the bridge transport**, and otherwise **2026-11-10**.

## Operator signature

> I accept that `REQ-SB-SEC-029` is recorded as NOT APPLICABLE to the adopted design rather than as
> an accepted residual risk, on the basis that `--add-dir` is never passed and redaction/framing are
> implemented container-side. I understand this record revives if the transport changes.

```
Name:      Product Owner

Date:      2026-08-11

Accepted:  [x] yes    [ ] no — record it as a live residual instead
```

**How this signature was taken**: recorded by Claude on 2026-08-11 at the operator's explicit
instruction, after the alternative — recording it as a live accepted residual, taking the
requirement at its word — was presented and declined. The decision is the operator's.

**Evidence re-verified at signing time (2026-08-11)**: `--add-dir` appears in `scripts/` and
`backend/src` only inside comments explaining its absence; `UNTRUSTED_FRAME + redactSecrets(...)` is
live at `llm-agent.ts:1513`. Both load-bearing claims still hold.
