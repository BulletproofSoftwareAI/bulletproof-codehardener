# NFR-SB-S002 — two clauses SATISFIED, one NOT APPLICABLE as written

**Status**: **SPLIT — accepted Product Owner, 2026-08-11**; mTLS declined on cost. Clauses 1 and 2 are
satisfied in code with evidence; clause 3 is recorded as **not applicable to the adopted design**,
with a revival condition, rather than as an accepted risk.
**Drafted**: 2026-08-11 · **Requirement**: `NFR-SB-S002` · **Increments**: INC-B (verdict), INC-Q (design)

## Requirement, verbatim

> The bridge MUST be authenticated and loopback-only, and MUST reject any `targetDir` outside the
> allowlisted scan-target root.

Source: `docs/BRD-scanner-blindness.md:716`. Verification column reads *"Negative tests per
REQ-SB-004"*.

## Why this is not one verdict

The sentence carries three obligations, and they do not share a fate. Filing the requirement as a
single PASS would assert an allowlist that does not exist; filing it as a single FAIL would report a
missing control on a product that has nothing for it to control. Both are false in the way this
programme keeps catching.

| Clause | Disposition | Evidence |
|---|---|---|
| authenticated | **SATISFIED** | `claude-bridge.mjs:341` `authOk()` — constant-time `timingSafeEqual`, length mismatch treated as mismatch. Token minted at startup into a `0600` file, read and written through `O_NOFOLLOW` (`:231`, `:255`) so a planted symlink cannot feed the bridge a chosen token |
| loopback-only | **SATISFIED** | `claude-bridge.mjs:64` `const HOST = '127.0.0.1'`; bound at `:844` `server.listen(PORT, HOST, …)`. Not `0.0.0.0`, not an env-supplied interface — the constant is the whole surface |
| reject `targetDir` outside the allowlisted root | **NOT APPLICABLE as written** | see below |

## Clause 3 — the premise did not ship

**The bridge has no `targetDir`.** Verified 2026-08-11:

- The request body is parsed at `claude-bridge.mjs:745-755` and reads exactly two fields: `prompt`
  (string, required) and `model` (validated against a pin). `targetDir` appears **nowhere in the
  file**, in any spelling.
- The CLI is spawned with `cwd` set to a fresh `mkdtempSync` directory, created per call and removed
  after (`:547`, passed at `:601`, cleaned at `:638`). The comment on that line states the intent
  directly: *"Not the scan target, not the repo, not `$HOME`."*
- CWD is the vector the CR-03 measurements identified — arm 1 (`cwd` = hostile target, no flags)
  **executed**. The neutral-`mkdtemp` design exists precisely so no client-supplied path can reach
  it.

There is therefore no path parameter to validate against an allowlist, and no allowlist. Writing one
would be writing a guard over an input that does not exist — an always-vacuous check, which is the
failure mode INC-N's `.ssh` clause was reworked to avoid.

## This is exactly what Q10 said would happen

Operator ruling Q10 (`docs/operator-decisions-2026-08-07.md`) reads:

> **NO — it becomes BINDING**, as a precondition INC-Q must satisfy before it ships.
> Coupled to Q16: **with a content-only bridge there would be no `targetDir` to reject**, but the
> operator chose the tool protocol, so the clause is live.

The ruling is not wrong. **Its antecedent did not occur.** INC-Q shipped reading (α), which
re-examined and **upheld** the rejection of a tool protocol over the bridge
(`llm-agent.ts:1652-1653`) — so what shipped is the content-only bridge, the branch under which Q10
itself says there is no `targetDir` to reject.

The same broken premise sits under the `REQ-SB-073` deferral
(`docs/analysis/sec-041-disclosure-decision-2026-08-10.md`), which deferred the disclosure text on
the grounds that *"Q16 chose a tool protocol over the bridge"*. Two decisions were taken against a
design that was subsequently not adopted. That is the finding worth carrying forward, and it is why
this record exists rather than a line in a tracker.

## Revival condition — the part that matters

**Clause 3 becomes live and binding the moment the bridge accepts a path from its client, or derives
`cwd` from anything a client supplies.** Concretely:

1. Any new field in the `/v1/complete` body naming a filesystem location.
2. `runClaude` taking `cwd` from an argument rather than `mkdtempSync`.
3. A tool protocol over the bridge (design (b) / reading (β)) — rejected 2026-08-10 at the INC-Q
   design gate, recommendation upheld.
4. `--add-dir` in the argv in any spelling — currently blocked, and shares this trigger with
   [`REQ-SB-SEC-029`](./REQ-SB-SEC-029.md).

If any of these lands, this file must be rewritten as a real requirement with a real allowlist and
the negative tests `NFR-SB-S002` already specifies — not as an acceptance.

## What is NOT claimed here

Clauses 1 and 2 are satisfied **by the bridge**. This record says nothing about whether the token
file's mount is correctly scoped in compose (`REQ-SB-003`, Q1), which is a separate verdict owned by
INC-B.

## Review date

**On any change to the bridge's request schema or `cwd` handling**, and otherwise **2026-11-11**.

## Operator signature

> I accept that `NFR-SB-S002` is recorded as a split disposition — authentication and loopback
> binding satisfied in code, and the `targetDir` allowlist clause NOT APPLICABLE to the adopted
> content-only transport rather than failed or accepted as residual. I understand clause 3 revives,
> with its negative tests, if the bridge ever takes a path from its client.

```
Name:      Product Owner

Date:      2026-08-11

Accepted:  [x] yes    [ ] no — record clause 3 as a live gap instead
```

**How this signature was taken**: recorded by Claude on 2026-08-11 at the operator's explicit
instruction, after the alternative — signing the split but reopening mTLS as a live decision — was
presented and declined. The decision is the operator's.

**Evidence re-verified at signing time (2026-08-11)**: `targetDir` occurs **zero** times in
`scripts/claude-bridge.mjs`; `cwd` is still a per-call `mkdtempSync` at `:547`. Both clauses' evidence
holds.

## mTLS — declined on cost, not unavailable (CISO gate C-6)

The CISO gate required this be written as a trade rather than a law of nature, because an unexplored
alternative omitted from a NOT-APPLICABLE record is exactly how a cost decision reads as an
impossibility (README rule 4).

**mTLS with a client certificate mounted only into `scanner` would satisfy this clause's intent.** It
provides cryptographically attested caller identity over TCP — which is what "OS peer credential"
was reaching for and what NAT denies. It would collapse both this record's clause 3 and
`REQ-SB-SEC-002`'s peer-credential clause from NOT-APPLICABLE to SATISFIED.

**It is declined on cost.** On 2026-08-11 the operator ruled `REQ-SB-SEC-002`'s HMAC keying question
(R-1) in favour of **two secrets in the `scanner` service**, with mTLS presented alongside as the
third option and its stronger properties stated — attested caller identity, closing token-file read
as well as log capture — against its cost of certificate generation, rotation and a CA on a
single-tenant developer workstation. That ruling IS this decision, made knowingly.

What the accepted position does **not** close, stated plainly: any container that obtains the bearer
token can reach the bridge and spawn `claude` on the host. The token is static, long-lived and
host-mounted. The second HMAC secret closes log capture; it does not close a token-file read.
