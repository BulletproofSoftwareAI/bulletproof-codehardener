# Business Requirements Document (BRD) — Scanner Blindness Remediation

## Document Control

| Field | Value |
|-------|-------|
| **Document ID** | BRD-SB-0001 |
| **Version** | 1.0 |
| **Status** | Draft — blocked on §7 CISO adjudication before Approved |
| **Author** | conductor-research (Phase 1, workflow `wf_scanner_blindness_20260729`) |
| **Owner** | Product Owner (operator / product owner) |
| **Created** | 2026-07-29 |
| **Last Updated** | 2026-08-06 |
| **Approved By** | — (pending) |
| **Approval Date** | — (pending) |
| **Tier** | MAJOR |
| **Branch** | `fix/scanner-blindness-20260729` |
| **Repo HEAD at authoring** | `37d473ce` |
| **Constraints envelope** | `.conductor/constraints-envelope.md` (sha256 `5d9f5c54215a56511358a6e8c58ee6b60e1da700c909b088830bcb2b2aa497a9`) |

### Revision History

| Version | Date | Author | Changes |
|---------|------|--------|---------|
| 1.0 | 2026-07-29 | conductor-research | Initial draft. Built on Gemini-validated Phase-0.5 evidence (`docs/analysis/scanner-blindness-brownfield.md`, `docs/analysis/scanner-blindness-reference-evidence.md`) plus read-only live-DB verification of the §2 measured evidence performed during authoring. |
| 1.1 | 2026-08-06 | BRD backlog remediation pass | Added **§3.9 Workstream 6 — Bridge and consent security**, merging `REQ-SB-SEC-001…069` from the CISO review and the INC-1 remediation artifacts. No requirement text was authored: every row is reproduced from `docs/security/CISO-review-scanner-blindness.md` §4 or from the INC-1 artifact named in the row. Discharges CISO blocking condition 1, outstanding since 2026-07-29. Appendix D counts updated. No other section changed. |

### Evidence Provenance (read this before disputing any number in §2)

This BRD does not re-derive its inputs. Three sources, in precedence order:

| Source | Status | What it establishes |
|--------|--------|---------------------|
| `docs/analysis/scanner-blindness-brownfield.md` | Gemini-validated PASS | Subsystem map; `file:line` for every surface that must change |
| `docs/analysis/scanner-blindness-reference-evidence.md` | Gemini-validated PASS | Reference transport contract; A/B evidence incl. the **literal validated prompt text**; acceptance fixture; DB/migration truth |
| Live read-only `psql` inspection of `codehardener-postgres-1` / db `codehardener`, 2026-07-29 | performed during authoring of this BRD | Independent confirmation of every production figure in §2.1, plus four figures not present in the Phase-0.5 files (marked **[new]**) |

Line-number citations reflect the Phase-0.5 files, verified at commit `6ffb79d6`. Line numbers may
drift as the fix lands; the **symbol and file** are the durable anchor, and the architect must
re-confirm each `file:line` at implementation time rather than trusting the number blind.

---

## 1. Executive Summary

### 1.1 Purpose

This document specifies the remediation of a **detection failure** in Code Hardener's LLM
Assurance analyzers, and of the **silent-skip scoring semantics** that converted that detection
failure into a false clean certification. It defines 61 testable requirements across five
workstreams plus three Phase-0.5 discoveries, and 12 integration surfaces that must actually
connect. It is a defect-remediation BRD for a shipped security product — not a greenfield feature
BRD. Every requirement cites the `file:line` it changes.

### 1.2 Project Overview

On 2026-07-24 Code Hardener certified the repository `bulletproof-agent-economics` at
**976/1000, quality level "excellent", status "completed"** while that repository contained an
unauthenticated REST administrator bypass reachable through its own documented install path — a
defect since independently CONFIRMED by two models in an adversarial dual-AI review
(reference-evidence §C2). A **separately-created project record bearing the same display name**
`bulletproof-agent-economics` — a distinct `projects` row (`3eb6923d…`, empty `repo_url`) — also
holds a **1000/1000 "excellent" scan** from the `comprehensive` profile with **52 of 60 scanners
skipped** (**[new]** scan `2ca01572`, 2026-07-24 13:56:40 UTC). The 976 scan `fa535798`
(2026-07-24 19:54:26 UTC) belongs to project `d14980fd…`
(`repo_url = file:///host-code/bulletproof-oss/bulletproof-agent-economics`), created 5 h 57 m
later.

> **Correction (Phase 1 Gemini validation, 2026-07-29):** an earlier draft of this section said
> "the same project also holds" the 1000/1000 scan. That was inaccurate — the two scans belong to
> two distinct project rows that share only a display name. The statistical case below
> (106 / 102 / 28.4 / 52) and the §1.2 976-scan framing correction are unaffected and were each
> independently re-verified against `codehardener-postgres-1`.

The scoring algorithm is not the defect. Its severity ceilings are correct and would have capped
that repository at 600 had a single critical finding been recorded (`quality-score.ts:82-85,
151-156`). It scored 976 — and 1000 — because **detection never ran, the omission was silent, and
the score has no concept of coverage**.

### 1.3 Business Case Summary

The product name is the promise. A scanner that manufactures false confidence is strictly worse
than no scanner: it converts an unassessed repository into a signed, cryptographically attested
claim of quality that a developer will act on. Code Hardener's entire value proposition — security
assurance for developers who lack security expertise and therefore *cannot* independently detect
that the assurance was hollow — is inverted by this defect class. The remediation additionally
retires the metered-API cost of the deepest analyzers (moving them to a host-side `claude -p`
transport at zero marginal cost), which removes the economic pressure that plausibly motivated
gating them off by default in the first place. The cost of acting is one MAJOR-tier workflow. The
cost of not acting is the credibility of every score the product has ever emitted.

---

## 2. Business Context

### 2.1 Business Problem Statement — measured evidence

**Current state.** Code Hardener registers four LLM Assurance analyzers (`llm-threatmodel`,
`llm-vuln-scan`, `llm-triage`, `llm-patch`) plus a fifth legacy LLM stage (`llm-verifier`). In
production these analyzers almost never execute; when they are prevented from executing the
omission is largely invisible; and when `llm-vuln-scan` *is* reached but its prerequisite failed, it
returns `success: true, findings: []` **with no skip flag at all** — indistinguishable in the
database, the report, the API, and the UI from "performed a full semantic review and found nothing."

#### 2.1.1 The analyzers do not run

| Measurement | Value | Source |
|---|---|---|
| Total scans in the live dev DB | **254** | live DB **[new]** |
| Scans on a profile that includes the LLM analyzers (`deep`=6, `full`=1) | **7 of 254 (2.8%)** | live DB **[new]** |
| Scans with **any** `llm-*` row in `scans.scanners_executed` | **6 of 254 (2.4%)** | live DB **[new]** |
| Projects with `llm_analysis_enabled = false` | **74 of 82 (90.2%)** | reference-evidence §D3; re-confirmed live |
| Findings ever produced by `llm-vuln-scan`, all time | **0** | live DB **[new]** |
| Rows in `threat_models` / `candidate_patches`, all time | **1 / 0** | live DB **[new]** |

Three independent gates each default to off or absent, and any one of them alone is sufficient to
prevent detection:

1. **Profile membership.** `PROFILE_SCANNERS.deep` (`pipeline.ts:584-588`) and `full`
   (`pipeline.ts:577`) are the only profiles containing the two LLM scanner keys.
   `comprehensive` does **not** (`pipeline.ts:333-410`), nor does `standard`, nor any of the other
   14 named profiles (`pipeline.ts:305-578`, exhaustively read).
2. **`ANTHROPIC_API_KEY` presence** → `llmVerifyEnabled` (`env.ts:187`), the first gate in every
   LLM stage.
3. **`projects.llm_analysis_enabled`**, `BOOLEAN NOT NULL DEFAULT FALSE`
   (`023_llm_assurance_scanners.sql:55`, `init.sql:66`).

**Precision correction to the workflow's framing, established by live inspection [new]:** for the
976 certification (scan `fa535798`) the project's `llm_analysis_enabled` was **`true`**, and the
profile was **`standard`**. Gate 1 alone silenced detection. `scanners_executed` for that scan holds
**13 rows, of which 0 are `llm-*`** — the semantic analyzers were never even attempted, so no skip
record could exist to be surfaced. The three-gate framing is correct as a class description; the
specific mechanism in the flagship incident was profile exclusion, not the privacy flag. Any fix
that addresses only the opt-in flag would not have prevented this incident.

#### 2.1.2 When they are reached, the skip is silent and scores clean

Every `llm-*` row that has ever existed, with disposition (live DB **[new]**, 6 scans / 12 rows):

| scan | profile | score | analyzer | success | skipped | skipReason | findings |
|---|---|---|---|---|---|---|---|
| `c6dc5e8b` | deep | 800 | llm-threatmodel | true | false | — | 6 |
| `c6dc5e8b` | deep | 800 | llm-vuln-scan | true | false | — | **0** |
| `76806a1f` | deep | 474 | llm-threatmodel | **false** | false | — | 0 |
| `76806a1f` | deep | 474 | llm-vuln-scan | true | false | — | **0** |
| `a32dc086` | deep | 474 | llm-threatmodel | true | **true** | `llm_budget_exhausted` | 0 |
| `a32dc086` | deep | 474 | llm-vuln-scan | true | false | — | **0** |
| `1bf8b13e` | deep | 474 | llm-threatmodel | true | **true** | `llm_budget_exhausted` | 0 |
| `1bf8b13e` | deep | 474 | llm-vuln-scan | true | false | — | **0** |
| `8959994d` | deep | 128 | llm-vuln-scan | true | **true** | `llm_budget_exhausted` | 0 |
| `8959994d` | deep | 128 | llm-threatmodel | true | false | — | 0 |
| `e31d7b88` | deep | 14 | llm-threatmodel | true | **true** | `no_llm_api_key` | 0 |
| `e31d7b88` | deep | 14 | llm-vuln-scan | true | **true** | `no_llm_api_key` | 0 |

Read the four bolded `llm-vuln-scan` rows with `skipped: false, findings: 0`. In three of them
(`76806a1f`, `a32dc086`, `1bf8b13e`) the threat-model prerequisite had demonstrably **failed or been
skipped in the same scan** — so `llm-vuln-scan` had no focus areas, reviewed nothing, and recorded
itself as a **successful, non-skipped, zero-finding scanner**. That is the code path at
`llm-vuln-scan.ts:559-567`, and it is `silent_under_scan_reported_as_clean` — a prohibited behavior
in the constraints envelope — occurring in live production data, four times out of six.

#### 2.1.3 Coverage does not exist, so the score cannot be honest

| Measurement | Value | Source |
|---|---|---|
| Scans at `score = 1000` | **106** | live DB **[new]** |
| …of those, scans with **≥1 skipped scanner** | **102 (96%)** | live DB **[new]** |
| Mean skipped scanners on a `score = 1000` scan | **28.4** | live DB **[new]** |
| Max skipped scanners on a `score = 1000` scan | **52** | live DB **[new]** |
| `bulletproof-agent-economics` `comprehensive` scan `2ca01572` | **1000/1000 "excellent" with 52 of 60 scanners skipped** | live DB **[new]** |

`calculateQualityScore(findings, bonuses)` (`quality-score.ts:111-191`) accepts **only** severity
counts and 12 booleans. It has no parameter through which any caller could tell it that an analyzer
did not run (`quality-score.ts` §4.1 seam analysis). The single guard that consults skip state
(`scan.queue.ts:559-574`) is **all-or-nothing** — it fires only when *every* scanner skipped. A
scan where one trivial deterministic tool succeeded and the deepest semantic analyzer skipped takes
none of its branches. And there are **7 independent call sites** computing a quality score
(brownfield §4.3), of which one passes bonuses and **none** is coverage-aware —
`scans.controller.ts:57-66` even discards the stored score and **recomputes it on every
`GET /scans/:id`**, so a fix confined to `scan.queue.ts` would be invisible to the dashboard.

#### 2.1.4 The review prompt suppresses the finding class that matters

A/B evidence (reference-evidence §B1-B4), same target repo, same transport, **prompt delta only**:

| | shipped exclusion block | fixed exclusion block + cross-artifact directive |
|---|---|---|
| findings | **1** | **10** |
| CRITICAL | 0 | **1** |
| HIGH | 1 | 2 |
| MEDIUM | 0 | 4 |
| LOW | 0 | 3 |
| `exploit_scenario` on the shared finding | **empty string** | populated, with concrete unauthenticated `curl`/`wscat` |
| cross-artifact chain | none (single file) | 5 files cited link-by-link |

Both arms located the same defect at the same `src/api/middleware/auth.ts:31`. Only the fixed arm
rated it **CRITICAL at 0.9 confidence** (shipped: HIGH at 0.55), and only the fixed arm produced the
other nine findings — **six of which fall squarely inside the two exclusion classes the fixed prompt
reopened** (4× `missing-resource-limit`, 2× `insecure-default`), including a wholly independent HIGH
unauthenticated-authority defect (`src/dashboard/Dockerfile:52`) the shipped prompt never surfaced.

The suppressing text is `llm-vuln-scan.ts:245-256`, verified **byte-for-byte identical** (777 bytes,
programmatic comparison) to the A/B "shipped" arm. Two of its eight bullets are over-broad:

- `env vars and CLI flags as the attack vector (operator-controlled)` (`:254`) — a blanket exclusion
  with no carve-out, which suppresses **insecure shipped defaults**. A secret defaulting to `''`
  with `NODE_ENV` never set in the Dockerfile is not an operator choice; it is the product's
  out-of-box posture.
- `volumetric DoS / rate-limiting / resource-exhaustion` (`:246-248`) — its carve-out exempts only
  untrusted-input-driven recursion/ReDoS, so it still suppresses **absent resource ceilings** (no
  WebSocket `maxPayload`, no connection cap, no slow-client backpressure).

Two further prompt defects compound this:

- **No CRITICAL severity level exists in the live prompt at all.** The severity enum is
  `{HIGH | MEDIUM | LOW}` (`llm-vuln-scan.ts:267`) and there is no CRITICAL definition (`:275`).
  Even with corrected exclusions, the shipped scanner **cannot rate anything critical** — and
  `critical` is the only severity that triggers the 600 ceiling. (Discovery D3.)
- The exclusion set is **maintained twice**: `CONFIDENCE_SYSTEM_PROMPT` (`llm-vuln-scan.ts:367-379`)
  re-applies the same eight exclusions as confidence-lowering signals in a second, independent copy.

**Validity caveat, carried forward verbatim from reference-evidence §B6:** the A/B "shipped" arm is
**not** byte-identical to the shipped prompt — only its exclusion block is. Neither arm measures the
shipped scanner's end-to-end recall (the real product shards by `focusArea`/`trustBoundary`). The
defensible claim is narrowed to: *the shipped exclusion block's suppression effect was measured.*
This **strengthens** the case rather than weakening it — both arms were offered the identical
`{CRITICAL | HIGH | MEDIUM | LOW}` enum, and **the shipped arm was offered CRITICAL and declined
it**, so the severity gap is attributable to the exclusion text, not to a missing enum value.

#### 2.1.5 The transport is metered, and there are two of them

The scan transport is `fetch('https://api.anthropic.com/v1/messages')` at `llm-agent.ts:584`, keyed
by `env.ANTHROPIC_API_KEY` (`llm-agent.ts:615`). A **second, independent, unbudgeted** metered call
site exists at `llm-verifier.ts:75-88`, outside `runBoundedAgent`, whose token usage is **not**
counted against `LLM_SCAN_MAX_TOTAL_TOKENS` and which runs on **every** profile
(`scan.queue.ts:437-444`). (Discovery D1.) Metered API keys as the scan transport are prohibited by
the constraints envelope.

### 2.2 Pain Points (ranked by consequence)

- **A false clean certification is emitted and cryptographically attested.** `createScanAttestation`
  receives `results.map(r => r.scanner)` (`scan.queue.ts:629`) — every skipped analyzer's name is
  listed in the signed predicate identically to one that actually ran (`attestation.ts:215`). The
  attestation asserts coverage it does not have.
- **The user cannot detect the omission.** Skipped scanners are labelled **"Not Applicable -
  Skipped"** in the dashboard (`scans/[id]/page.tsx:1107`), headlined *"Scanner skipped — no
  applicable targets found"* (`:1337`) regardless of the actual reason, and rendered as **"N/A"** in
  the client-side PDF (`generate-scan-pdf.ts:743`). A coverage gap is presented as an
  inapplicability.
- **Zero semantic findings, ever.** `llm-vuln-scan` has produced **0** findings across 254 scans.
  The deepest analyzer in the product has never contributed a single finding to a customer report.
- **1000/1000 is reachable with 52 of 60 analyzers skipped** — an existing, measured violation of
  the constraints envelope's hard limit, present in 102 stored scans.
- **Cost pressure is structural.** Metered transport gives a standing economic incentive to keep
  the deepest analyzers off by default, which is the condition that produced this defect.

### 2.3 Impact of Not Acting

Every score the product has emitted remains unfalsifiable-by-construction: a user cannot distinguish
"assessed and clean" from "never assessed." The 106 stored `score = 1000` scans continue to be served
by `GET /scans/:id`, the MCP tools, the dashboard, the CLI `score` command, and the PDF/SARIF/markdown
reports. Each new scan on a non-`deep` profile adds another. The failure mode is not
under-performance; it is **affirmative misinformation about safety**, delivered to precisely the
audience that trusted the tool because it could not perform the analysis itself.

### 2.4 Business Objectives

| ID | Objective | Success Metric | Target |
|----|-----------|----------------|--------|
| BO-001 | The semantic analyzers execute on scans that claim to have run them | Scans with an `llm-*` row that reached a terminal *executed* state, over scans whose profile requests one | 100% (from 2 of 7) |
| BO-002 | The review prompt stops suppressing genuine findings | MUST-FIND assertion set (§6.2) passes against the pinned fixture | 5 of 5 assertions pass; negative control ≤1 finding ≤HIGH |
| BO-003 | Every skipped analyzer is loud and score-degrading | Scans with `score = 1000` **and** ≥1 skipped/unassessed analyzer | **0** (from 102) |
| BO-004 | Coverage is a first-class reported metric | Analyzers reporting `filesScanned`/`filesPresent`; 0-of-N producing a hard FAIL | 100% of analyzers; 0-of-N always FAIL |
| BO-005 | Transport carries zero marginal cost and zero credential exposure | Metered `api.anthropic.com` call sites remaining in the scan path | **0** (from 2) |
| BO-006 | The 976 incident is not reproducible | Live proof scan (§6.1) against the pinned fixture yields a CRITICAL and a score ≤600 | Reproduced once, recorded |

### 2.5 Strategic Alignment

| Strategic Initiative | How This Project Supports It |
|---------------------|------------------------------|
| "The Assurance Layer" as the product's core abstraction | An assurance layer that silently under-scans has negative value; this restores the abstraction's integrity |
| Premium/Enterprise LLM Assurance positioning | Moves the flagship differentiator from "registered but never executed" to "executed and verifiable" |
| Cryptographic attestation (Sigstore/Ed25519) as a trust anchor | An attestation over an unassessed scan is a liability; coverage-aware attestation makes the signature meaningful |
| Zero marginal scan cost | Host-side `claude -p` removes the per-scan API charge that pressures analyzers off by default |

### 2.6 Stakeholders

| Role | Name | Interest/Influence | Responsibilities |
|------|------|-------------------|------------------|
| Operator / Product Owner | Product Owner | High / High | Final approval; adjudicates §7 with CISO; approves migration application, container rebuild, any default-flag change |
| CISO (conductor-kernel:ciso) | — | High / High | Adjudicates §7 privacy-vs-fail-closed; reviews D2 as a security finding; signs off on the architecture plan |
| Architect (conductor-architect) | — | Medium / High | Decomposes these requirements into TODO specs; re-confirms every `file:line`; chooses mechanism where this BRD specifies outcome |
| Builder (conductor-builder) | — | Low / High | Implements per approved spec; readback before implementation |
| QA (conductor-qa) | — | High / High | Gap analysis against these REQ/INT IDs; runs §6 proof scan; blocks release on unmet assertions |
| End users (developers relying on scores) | — | High / Low | Bear the consequence of a false clean; cannot self-detect it |

---

## 3. Requirements

**Conventions.** `REQ-SB-NNN` = functional requirement. `INT-NNN` = integration surface that must
actually connect. Priorities are MoSCoW. Every requirement states a **testable** acceptance
criterion and the `file:line` it changes. **No requirement in this document may be satisfied by a
stub, a placeholder, a mock standing in for an implementation, or a log line.** Where this BRD
specifies an outcome rather than a mechanism, that is deliberate and the mechanism is the
architect's to choose — the acceptance criterion still binds.

### 3.1 Workstream 1 — Transport (metered API → host-side `claude -p`)

**Framing constraint, non-negotiable.** This is **not a one-line transport swap.** The `claude` CLI
(2.1.220, confirmed present on the host) exists **only on the host**, and its auth is
keychain-held — explicitly *"NOT a mountable file"*. The BullMQ worker that issues today's calls
runs **inside the `scanner` container** (`Dockerfile.scanner:596` → `worker.ts` → `scan.queue.ts`).
The envelope forbids `mounting_credentials_into_container`. Therefore the transport **MUST** be a
host-side runner, or a host-side bridge that the container calls. Reference-evidence §A8 enumerates
five capabilities the reference implementation gives up; requirements below restore all five.

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-001 | The LLM analyzer transport MUST execute `claude -p` as a **host-side process running as the invoking host user**. No `claude` invocation may originate inside any container. | Must Have | new host-side runner/bridge component; replaces `llm-agent.ts:569-607` (`callMessages`) | Integration test: with `ANTHROPIC_API_KEY` **unset** in every container, a `deep` scan completes with `llm-vuln-scan` in an *executed* state and ≥1 finding against the §6 fixture. `docker exec <scanner container> which claude` returns non-zero. |
| REQ-SB-002 | No metered Anthropic API key may be required by, read by, or used as the transport for any LLM analyzer stage. | Must Have | `llm-agent.ts:588,615`; `llm-verifier.ts:75-88`; `env.ts:187` (`llmVerifyEnabled`) | Static assertion test: zero occurrences of `api.anthropic.com` remain in `backend/src/services/scanners/**` and `backend/src/services/**` scan paths. Runtime test: analyzers execute with `ANTHROPIC_API_KEY` unset. |
| REQ-SB-003 | No host credential, keychain material, credential file, or credential-bearing environment variable may be mounted into, copied into, or injected into any container. | Must Have | `docker-compose.yml:82,131`; `docker-compose.prod.yml`; `Dockerfile.scanner`; `helm/codehardener/templates/*` | Test asserts no compose/Helm service declares a credential mount or `ANTHROPIC_API_KEY` for backend/scanner. Manual review confirms the only credential-shaped mount remains the unrelated `signing_keys` volume (`docker-compose.yml:88`). |
| REQ-SB-004 | The container↔host boundary MUST be an authenticated, loopback-only bridge. The scan target's source is untrusted code and MUST NOT share a trust boundary with operator auth. | Must Have | new bridge component; INT-001 | Test: bridge rejects unauthenticated requests; rejects non-loopback origins; rejects a `targetDir` outside the allowlisted scan-target root. Negative test: a scan target containing a hostile `CLAUDE.md`/`.claude/settings.json` cannot alter runner behavior (see REQ-SB-013). |
| REQ-SB-005 | The replacement transport MUST preserve the `AgentResult` contract exactly, including all five `stopReason` values (`end_turn`, `max_iterations`, `max_tokens`, `budget_exhausted`, `error`), and MUST NOT throw. | Must Have | `llm-agent.ts:200-212`, `614-712`; consumers `llm-threatmodel.ts:551,572-593`, `llm-vuln-scan.ts:587` | Unit tests assert each of the five `stopReason` values is producible and that consumer branch logic is unchanged. Contract test: `runBoundedAgent` never propagates an exception. |
| REQ-SB-006 | Token accounting MUST be preserved: the `ScanTokenBudget` / `ScopedTokenBudget` interface (`.consume()`, `.exhausted`, `.remaining()`) MUST continue to be debited with real usage from the new transport. | Must Have | `llm-agent.ts:107-172`, `:664`; `pipeline.ts:913-914` | Unit test: a run consumes non-zero input+output tokens sourced from the transport's own usage report (not an estimate). Test: shared budget exhaustion still yields `budget_exhausted` without issuing a further call. |
| REQ-SB-007 | The model actually used MUST be pinned by the caller and recorded. `threat_models.model_used` and `candidate_patches.model_used` are `TEXT NOT NULL` (`023_llm_assurance_scanners.sql:24,40`) and MUST be satisfied with the real model id, never a placeholder or a guess. | Must Have | transport argv (add `--model`); `llm-threatmodel.ts:536-549`; `llm-patch.ts:224-231` | Integration test against a real DB: after a scan, `threat_models.model_used` matches the configured `LLM_THREATMODEL_MODEL` and `candidate_patches.model_used` matches `LLM_SCAN_MODEL`. Test fails if either is a literal such as `unknown`/`default`/`claude`. |
| REQ-SB-008 | The transport MUST remain cancellable. An abort from the pipeline's per-scanner timeout MUST terminate the in-flight host process (and its process group), not merely stop the next iteration. | Must Have | `pipeline.ts:936-947,966-968`; `llm-agent.ts:577-583`; new runner | Test: abort mid-run leaves no orphaned `claude` process (verified by process enumeration) and returns `stopReason: 'error', error: 'aborted'` within a bounded grace period. |
| REQ-SB-009 | The transport MUST emit a progress signal and MUST NOT discard partial output on timeout. | Must Have | new runner (`--output-format stream-json` or equivalent); contrast `llm-scan-local.py:256-258`, which discards all partial stdout | Test: a run emits ≥1 progress event before completion. Test: an induced timeout yields a result carrying the partial raw output, and that output is retained (not silently dropped). |
| REQ-SB-010 | Untrusted-data framing MUST be preserved. Source content surfaced to the model MUST be framed as untrusted DATA and MUST pass secret redaction. **Corrected 2026-08-11 per `REQ-SB-SEC-029`:** the clause previously read "regardless of whether files reach the model via server-side tools or via `--add-dir`". That asserted input-side redaction under a path-granting transport, where it is not implementable — the CLI would read files itself and nothing in the container could redact or frame what the model saw. `--add-dir` is never passed (it appears in `claude-bridge.mjs` only in comments explaining its absence), so the clause is scoped to the transport actually in use: content is assembled container-side, which is why redaction and framing ARE implementable and ARE implemented at `llm-agent.ts:1513`. | Must Have | `llm-agent.ts:520-546` (`UNTRUSTED_FRAME` + `redactSecrets`), `:262-291` (`resolveConfined`), `:482-518` (`TOOLS`) | Prompt-injection test: a scan target file containing model-directed instructions does not alter analyzer behavior or output schema. Redaction test: a planted secret in the target does not appear in persisted findings, raw output, or logs. |
| REQ-SB-011 | The **second** metered call site MUST be migrated or retired. `llm-verifier.ts` MUST NOT retain an independent transport, and its token usage MUST be counted against the shared per-scan budget. (Discovery D1.) | Must Have | `llm-verifier.ts:75-88`; `scan.queue.ts:437-444`; budget threading per `pipeline.ts:913-914` | Static test: no `fetch(` to an Anthropic endpoint remains in `llm-verifier.ts`. Runtime test: verifier token usage appears in the scan's aggregate budget accounting. |
| REQ-SB-012 | A transport or analysis failure MUST NEVER degrade to an empty finding set presented as a result. A parse yielding zero findings MUST be distinguishable from an explicit clean verdict. | Must Have | new runner error taxonomy; the reference implementation's own recorded gap at `llm-scan-local.py:269-272`; `llm-vuln-scan.ts:559-567` | Unit tests: (a) non-zero exit → failure state, never `success: true, findings: []`; (b) well-formed output whose blocks all filter to `category=none` → an explicit *clean* verdict distinct from (c) output that failed to parse → failure. Three distinct terminal states, asserted separately. |
| REQ-SB-013 | The runner MUST be hermetic with respect to the invoking directory. It MUST NOT inherit Code Hardener's own `CLAUDE.md`, `.claude/settings*.json`, hooks, or MCP servers as active session config while scanning a target. | Must Have | new runner (cwd/config isolation); hazard documented at reference-evidence §A9 | Test: a scan produces identical assertion outcomes when launched from two different working directories. Test asserts the runner's effective session config contains none of the repo's own hooks/MCP servers. |
| REQ-SB-014 | Retry and timeout behavior MUST be bounded and non-blocking to the worker. The reference implementation's worst case (5 × 1800s + 300s sleep ≈ 2h35m in one blocking call, `llm-scan-local.py:41,216-217,294-299`) is not acceptable. | Must Have | new runner; contrast `llm-agent.ts:575-598` (`[1000,2000,4000]` ms, cancellable) | Test: total transport wall clock for one analyzer invocation is bounded by a configured ceiling and is enforced (asserted by an induced hang). Test: retries do not block the BullMQ worker from processing its abort signal. |
| REQ-SB-015 | Every LLM analyzer stage MUST route through the single shared transport. No stage may open its own. | Must Have | all call sites in brownfield §1.7 | Static test: exactly one module issues the host-process invocation; grep asserts no other module spawns `claude` or calls an LLM HTTP endpoint. |

### 3.2 Workstream 2 — Skip semantics (loud, score-degrading, per-analyzer)

**Framing constraint.** This workstream is **not** "flip the default." The verified defect is that a
skip returns `success: true / findings: []` and flows into the score as clean
(`llm-vuln-scan.ts:559-567`), and that the only skip→score guard is all-or-nothing
(`scan.queue.ts:559-574`). Whether any default changes is §7's question and is explicitly out of
this workstream's scope; these requirements hold **regardless of how §7 is adjudicated**.

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-020 | The zero-focus-area path MUST return an explicit skip (`skipped: true` with a `skipReason`), never `success: true, findings: []`. | Must Have | `llm-vuln-scan.ts:559-567` | Unit test: with no threat model and a failed recon fallback, the result has `skipped === true` and a non-empty `skipReason`. Regression test asserts the exact live-data shape from §2.1.2 (`skipped:false, findings:0`) is **no longer producible**. |
| REQ-SB-021 | A scan in which **every** focus-area agent errored MUST NOT report success. Per-area failures MUST be represented in the result, not only as a count in `rawOutput`. | Must Have | `llm-vuln-scan.ts:583-592`, `:616-618` | Unit test: all agents error → result is a failure or an explicit skip with a reason; `findings: []` with `success: true, skipped: false` is unreachable. Partial failure (k of n areas) is represented in the coverage record (REQ-SB-060). |
| REQ-SB-022 | The `skipReason` union MUST gain values that distinguish a **coverage gap in an analyzer that was supposed to run** from an **inapplicable target**. Additive only — no existing value may be removed or repurposed. | Must Have | `types/index.ts:205-214` | Type test: the union is a strict superset of today's 26 values. Test asserts each new value renders distinctly in every surface named in §3.8. |
| REQ-SB-023 | Skip→score effect MUST be **per-analyzer**, replacing the all-or-nothing guard. Any skipped or unassessed analyzer MUST degrade the score. | Must Have | `scan.queue.ts:559-574` | Test matrix: for k skipped analyzers, k ∈ {0,1,2,…,n}, the score is monotonically non-increasing in k, and for every k ≥ 1 the score is strictly less than the k = 0 score with identical findings. |
| REQ-SB-024 | **Score 1000 MUST be unreachable while any analyzer was skipped or any file went uncovered.** This is an inviolable hard limit and MUST be enforced inside the scoring function, not only at a call site. | Must Have | `quality-score.ts:111-191`; ceiling mechanism analogous to `SEVERITY_CEILINGS` (`:82-85,151-156`) | Property test over randomized inputs: `score === 1000` implies zero skipped analyzers **and** zero uncovered files, for **all** generated inputs. Regression test replays the live `2ca01572` shape (52 of 60 skipped, zero open findings) and asserts the result is `< 1000`. |
| REQ-SB-025 | **All 7** `calculateQualityScore` call sites MUST be coverage/skip-aware. A score computed or persisted without a coverage input MUST be impossible to express. (Discovery D4.) | Must Have | `scan.queue.ts:553,555,650`; `scans.controller.ts:57-66`; `attestations.controller.ts:200-215`; `dashboard.controller.ts:88`; `findings.controller.ts:39,63`; `mcp/server.ts:453,631,653`; `n8n-hooks.routes.ts:194-196` | Compile-time enforcement: the coverage argument is **required** (not optional), so omitting it is a type error. Test per call site asserts a skipped-analyzer scan cannot yield 1000 through that path — including `GET /scans/:id`, which recomputes at response time. |
| REQ-SB-026 | A project/scan that has not been assessed by an analyzer MUST yield an explicit **"not assessed"** verdict for that analyzer. It MUST NEVER yield 1000, "clean", or "excellent" on the basis of absent data. | Must Have | `quality-score.ts:159-170` (`qualityLevel`); `scan.queue.ts:559-574`; all surfaces in §3.8 | Test: a scan with an unassessed analyzer renders a `not_assessed` state in API, markdown, SARIF, PDF, MCP, and dashboard — and its `qualityLevel` is not `excellent`. Text assertion: no surface describes such a scan as clean. |
| REQ-SB-027 | `llm-triage`, `llm-patch`, and `llm-verifier` MUST emit a **durable, surfaced** skip record when gated off or budget-exhausted. `logger.debug` is not a skip record. | Must Have | `llm-triage.ts:98-108,363-366,451-456`; `llm-patch.ts:57-67,207-210,223`; `llm-verifier.ts:238-266` | Integration test: with each stage gated off, the persisted scan row carries a skip record for that stage that reaches the report, the score, and the UI. Test: mid-loop budget exhaustion marks the un-voted findings as un-triaged rather than leaving them silently `open`. |
| REQ-SB-028 | The signed attestation MUST NOT claim a skipped analyzer as used. Executed and skipped analyzers MUST be distinguishable in the attestation predicate. | Must Have | `scan.queue.ts:629`; `attestation.ts:215` | Test: an attestation over a scan with a skipped analyzer either omits it from `scannersUsed` or marks it explicitly as not-executed, and carries the coverage summary. Verification of the signature still succeeds. |
| REQ-SB-029 | A quality bonus MUST NOT be granted when the analyzer that would substantiate it did not run. | Should Have | `scan.queue.ts:525-551`; `quality-score.ts:96-109` | Test per bonus: with the substantiating scanner skipped, the bonus is not granted. (Several bonuses are already incidentally coverage-aware via `successfulScannerNames` at `:504`; this closes the remainder.) |
| REQ-SB-030 | Response-time score recomputation MUST NOT resurrect a higher or cleaner score than the coverage-aware stored value. | Must Have | `scans.controller.ts:52-66` | Test: for a scan with skipped analyzers, the score returned by `GET /scans/:id` is ≤ the stored coverage-aware score and carries the same `not_assessed` state. |
| REQ-SB-031 | An analyzer excluded by **profile membership** MUST be reported as `not_assessed` with the profile named as the reason, MUST prevent score 1000, and MUST NOT be presented as inapplicable. | Must Have | `pipeline.ts:305-588` (`PROFILE_SCANNERS`); coverage record (REQ-SB-060) | Test: a `standard`-profile scan reports the two LLM analyzers as `not_assessed (profile: standard)`, cannot reach 1000, and its report states that semantic analysis was not part of this profile. Regression test replays the live `fa535798` shape (976, `standard`, 0 `llm-*` rows) and asserts it is no longer expressible as `excellent`. |
| REQ-SB-032 | The threat-model validity gate's skip MUST propagate to the dependent analyzer. `llm-vuln-scan` MUST NOT report an executed state when its threat-model prerequisite skipped or failed in the same scan. | Must Have | `llm-threatmodel.ts:572-593` (FIX-A gate, `:86-93`); `llm-vuln-scan.ts:548-568` | Test replays live scans `a32dc086` / `1bf8b13e` / `76806a1f` (threat-model skipped/failed, vuln-scan "successful" with 0 findings) and asserts `llm-vuln-scan` now reports a dependency-derived skip. |

### 3.3 Workstream 3 — Prompt correction

The replacement text below is **normative**. It is the literal text validated in the A/B run
(reference-evidence §B5b), quoted rather than paraphrased. The implementation MUST use it verbatim,
character for character, including indentation and the em-dash in the header line. Any paraphrase
invalidates the A/B evidence this requirement rests on.

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-040 | The `REVIEW_SYSTEM_PROMPT` DO-NOT-REPORT block MUST be replaced with the validated `FIXED_EXCLUSIONS` text (§3.3.1), verbatim. | Must Have | `llm-vuln-scan.ts:245-256` (the 777-byte block) | Byte-comparison test: the exclusion block in the built prompt equals the normative text below exactly. Test asserts the strings `env vars and CLI flags as the attack vector` and `volumetric DoS / rate-limiting / resource-exhaustion` no longer appear. |
| REQ-SB-041 | The `EXPLICITLY IN SCOPE` section (§3.3.1, second half) MUST be present in the built prompt, verbatim. | Must Have | `llm-vuln-scan.ts:218-277` | Byte-comparison test against the normative text. Behavioral test: §6.2 MUST-FIND assertions 4 and 5 (the `insecure-default` and `missing-resource-limit` findings) pass. |
| REQ-SB-042 | The second, independently maintained copy of the exclusion set in `CONFIDENCE_SYSTEM_PROMPT` MUST be brought into consistency, or the duplication MUST be eliminated in favour of one shared source. | Must Have | `llm-vuln-scan.ts:367-379` (checklist at `:370`) | Test: no exclusion class removed by REQ-SB-040 survives as a confidence-lowering signal. Behavioral test: an `insecure-default` finding's confidence is not reduced by the confidence pass on that basis. |
| REQ-SB-043 | The finding `category` enum MUST include `insecure-default`, `missing-resource-limit`, and `plaintext-transport`. | Must Have | `llm-vuln-scan.ts:266` (category enum); finding parser; CWE mapping | Test: each new category parses, maps to a CWE, and persists to `findings`. The A/B fixed-arm categories are all representable. |
| REQ-SB-044 | The severity enum MUST include **CRITICAL**, with the validated CRITICAL definition, and a CRITICAL rating MUST propagate end-to-end into the 600 score ceiling. (Discovery D3.) | Must Have | `llm-vuln-scan.ts:267` (`{HIGH \| MEDIUM \| LOW}`), `:275` (severity definitions); finding severity mapping; `quality-score.ts:82-85` | Test: the prompt's enum contains CRITICAL and the definition *"unauthenticated attacker gains broad authority or data access in the default deployment"* (reference-evidence §B6). End-to-end test: a CRITICAL LLM finding persists as `severity = 'critical'` and caps the scan score at ≤600. |
| REQ-SB-045 | Focus-area sharding MUST NOT prevent a finding from being reported at its true severity. A finding whose evidence spans artifacts outside the shard's nominal focus area MUST still be reportable. | Must Have | `llm-vuln-scan.ts:279-291` (`buildReviewPrompt`), `:571-581` (fan-out) | Test against the §6 fixture: the CRITICAL `auth-bypass` finding is produced under the sharded production path (not only under a whole-repo single call). This closes reference-evidence §B6(b): the A/B measured prompt text only, so the sharded path MUST be proven separately. |
| REQ-SB-046 | The output-schema/format contract MUST be enforced so that a helpful prose response is not silently treated as a clean result. | Should Have | prompt output contract; parser; cf. `llm-scan-local.py:230-243` and its recorded rationale | Test: a model response containing prose outside `<finding>` blocks yields a parse-failure state (REQ-SB-012 case c), not a clean verdict. |

#### 3.3.1 NORMATIVE PROMPT TEXT — replacement exclusion block and in-scope section

Source: `scripts/llm-scan-local.py:70-94` (`FIXED_EXCLUSIONS`), reproduced from
reference-evidence §B5b. **Use verbatim.**

```
DO NOT REPORT (common false positives — skip even if technically present):
  - memory-safety findings in memory-safe languages outside unsafe/FFI
  - XSS in React/Angular/Vue unless via dangerouslySetInnerHTML,
    bypassSecurityTrustHtml, v-html, or equivalent raw-HTML escape hatch
  - findings in test files, fixtures, build scripts, docs, or .ipynb
  - missing hardening with no concrete exploit path
  - regex injection, log spoofing, open redirect, missing audit logs
  - outdated third-party dependency versions
  - pure bandwidth/volumetric flooding that only succeeds with attacker
    network capacity and no server-side design defect

EXPLICITLY IN SCOPE (do NOT skip these — they are the highest-value classes):
  - INSECURE SHIPPED DEFAULTS. Operator-supplied runtime values are not attack
    vectors, but a permissive DEFAULT baked into the repo or image IS. Trace
    every security-relevant config value to its default in the config source,
    then check what Dockerfile / .env.example / docker-compose / entrypoint
    actually set. A secret defaulting to empty, a dev bypass gated on an
    env var the image never sets, or an auth check that fails open on a falsy
    value is a reportable vulnerability at its real severity.
  - ABSENT RESOURCE CEILINGS. Report missing server-side limits a single cheap
    client can abuse: no WebSocket maxPayload, no cap on concurrent
    connections, no cap on retained subscription/filter state, no slow-client
    backpressure (unchecked bufferedAmount), append-only logs or journals a
    repeatable request grows permanently, and aggregation/history endpoints
    with a caller-controlled range or no LIMIT.
```

### 3.4 Workstream 4 — Cross-artifact correlation

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-050 | The `CROSS-ARTIFACT CORRELATION — REQUIRED` directive (§3.4.1) MUST be appended to the review system prompt, verbatim, including its leading and trailing newlines. | Must Have | `llm-vuln-scan.ts:218-277` | Byte-comparison test against the normative text. Behavioral test: §6.2 MUST-FIND assertion 2 (the ≥4-file citation chain) passes. |
| REQ-SB-051 | Every deployment artifact the directive names MUST be **reachable** by the analyzer regardless of focus-area shard: Dockerfile(s), `docker-compose*.yml`, `.env`/`.env.example`, config sources, entrypoint scripts, `package.json` scripts, k8s manifests. | Must Have | `evidence.filesReadLog` + `toEvidenceReadLog` (`scan-target-files.ts`), emitted by `llm-vuln-scan.ts`, stripped/kept in `pipeline.ts` `applyFileInventoryCounts` *(Changes column corrected 2026-08-15: previously cited `SCANNER_FILE_SCOPE`, which is a prediction of expected scope, not a read measurement — it cannot instrument this row; see the withdrawal comment at its definition)* | Test: for each named artifact class present in the §6 fixture, the analyzer's file-read log (REQ-SB-060) records a read. A shard that cannot reach a deployment artifact is a test failure. |
| REQ-SB-052 | A multi-file citation chain MUST survive parsing and persistence: every `file:line` in the chain and each link's stated contribution MUST reach the `Finding` record and be rendered in the reports. | Must Have | finding parser; `findings.metadata` JSONB (`init.sql:132`); `markdown-generator.ts`; `sarif-generator.ts`; dashboard finding detail | Test: a finding citing 5 files persists all 5 anchors and renders all 5 in markdown, SARIF, and the dashboard. **A single-file report at `auth.ts:31` is the shipped-prompt failure mode and MUST NOT pass** (reference-evidence §C5.2). |

#### 3.4.1 NORMATIVE PROMPT TEXT — cross-artifact directive

Source: `scripts/llm-scan-local.py:96-108` (`CROSS_ARTIFACT_DIRECTIVE`), reproduced from
reference-evidence §B5c. Leading and trailing newlines are part of the constant. **Use verbatim.**

```

CROSS-ARTIFACT CORRELATION — REQUIRED:
The highest-severity vulnerabilities in a deployed service usually do not exist
in any single file. They emerge from the COMPOSITION of source code with
deployment and configuration artifacts, which is precisely the class pattern
scanners cannot see. Before reporting, you MUST read every deployment artifact
present: Dockerfile(s), docker-compose*.yml, .env / .env.example, config source
files, entrypoint scripts, package.json scripts, and k8s manifests. Then ask:
in the image AS BUILT, with no extra environment variables supplied, what
authority does an unauthenticated caller on the published listener obtain?
When a finding spans multiple files, cite EVERY file:line in the chain and
state what each contributes.

```

### 3.5 Workstream 5 — Coverage as a first-class metric

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-060 | Every analyzer MUST report a coverage record containing, at minimum, **files scanned** and **files present** for its scope. For LLM analyzers, "files scanned" MUST mean files the model actually read — derived from the tool-call/file-read log, not from a language-scope match. | Must Have | `ScannerResult`/`ScanEvidence` (`types/index.ts:195-219`); `applyFileInventoryCounts` (`pipeline.ts:736-763`); `SCANNER_FILE_SCOPE` (`pipeline.ts:625-666`); `llm-agent.ts:306-312,520-546` (in-memory only today) | Test: after a scan, each analyzer's coverage record has `filesScanned ≤ filesPresent`, both ≥ 0, and `filesScanned` for an LLM analyzer equals the count of distinct files in its read log. Test asserts the value is not a copy of `evidence.filesAnalyzed`'s language-scope match. |
| REQ-SB-061 | **0-of-N coverage is a hard FAIL**, never a pass and never a clean result — including when the analyzer reported no error. | Must Have | `quality-score.ts` (`assessZeroCoverage`, `applyPersistedZeroCoverage`); `scan-coverage.ts` (`loadScanCoverage`, `loadCoverageForScans`, `toPersistedCoverageAssessment`); `scan.queue.ts:489-501,559-574`; `integrations/github-action/action.yml` | Test: a SCAN in which no analyzer measured any file, on a target with `filesPresent > 0`, produces the terminal verdict `qualityLevel: 'unknown'`, prevents 1000, exits CI non-zero, and surfaces in every §3.8 surface — including on the READ paths, via the persisted `coverage_assessment` rather than a re-derivation. **Amended 2026-08-15 (CISO review C9).** The clause previously read "an analyzer with `filesScanned = 0`", i.e. per-analyzer, and named "the four live `llm-vuln-scan` rows from §2.1.2" as its corpus. Both are stale. Operator ruling Q3 (`operator-decisions-2026-08-07.md:63-67`) rules the trigger **SCAN-WIDE ONLY**, and those four rows are `deep` scans whose other analyzers measured files — so the correct expectation for them is that the rule does **not** fire (pinned as R4b in `quality-score.test.ts`). The FAIL state itself is a terminal `qualityLevel` plus a non-zero CI exit code, **not** score 0 (operator ruling Q2, `:59-61`). |
| REQ-SB-062 | Skip/coverage classification MUST have **one shared source of truth**. The five independent re-derivations MUST consume it rather than re-implementing it. (Discovery D6, plus a fifth found during authoring.) | Must Have | `disposition-data.ts:20-26,87,136-147` (the existing shared module); re-derivations at `markdown-generator.ts:174`, `sarif-generator.ts:100,154-165`, `scans.controller.ts:116`, `scans/[id]/page.tsx:1040-1044`, **`dashboard/src/lib/generate-scan-pdf.ts:672,743`** | Static test: exactly one module maps `(success, skipped, skipReason, coverage)` → display/score state; every surface imports it. Test: adding a new `skipReason` requires changing exactly one classifier and is then visible in all surfaces without further edits. |
| REQ-SB-063 | Coverage and per-analyzer skip data MUST be persisted durably and queryably. No coverage column exists today (brownfield §9). | Must Have | new migration (next free number after 024); `scans.scanners_executed` JSONB (`init.sql:92`) and/or a new column/table | Integration test against a real PostgreSQL (`npm run test:db`) asserting the schema exists and round-trips. The migration MUST be `BEGIN/COMMIT`-wrapped and fully `IF NOT EXISTS`/idempotent (per the non-idempotency failures catalogued in reference-evidence §D4). |
| REQ-SB-064 | Coverage MUST surface in the report, the score, and the UI — not only in logs. | Must Have | all surfaces in §3.8 | Per-surface test: a scan with partial coverage renders `filesScanned/filesPresent` per analyzer, and the score display carries the coverage caveat. |
| REQ-SB-065 | A coverage-gap skip MUST NOT be labelled as an inapplicable target. The strings **"Not Applicable - Skipped"** and **"Scanner skipped — no applicable targets found"** MUST NOT be applied to a coverage-gap skip reason. | Must Have | `scans/[id]/page.tsx:1107,1330-1340` (`:1337`); `generate-scan-pdf.ts:743` (`'N/A'`) | UI test (Playwright): a scan with an LLM analyzer skipped for a coverage reason renders coverage-gap language and a warning affordance, not "Not Applicable". PDF test: the cell is not `N/A`. |
| REQ-SB-066 | The score display MUST NOT render a bare number when coverage is incomplete. Every score-rendering surface MUST carry the coverage state alongside it. | Must Have | `ScoreGauge` (`scans/[id]/page.tsx:538`); `projects/[id]/page.tsx:259,338-463`; `projects/page.tsx:292`; `generate-scan-pdf.ts:510-515`; `cli/src/commands/score.ts:40` | Per-surface test: with incomplete coverage, the rendered output includes the coverage/not-assessed state. Asserted for dashboard, PDF, and the CLI `score` command. |

### 3.6 Intent Engineering (MANDATORY)

Copied verbatim from `.conductor/constraints-envelope.md` (sha256 `5d9f5c54…97a9`). **No item in
this section was invented by this BRD.** Where the envelope records a trade-off as UNRESOLVED, it
remains UNRESOLVED here — see §7.

#### 3.6.1 Objectives (ranked by priority)

| ID | Goal (verbatim) | Priority |
|----|------|----------|
| obj-1 | LLM semantic analyzers actually execute on scans that claim to have run them. | 1 (highest) |
| obj-2 | REVIEW_SYSTEM_PROMPT stops suppressing genuine findings (insecure shipped defaults, absent resource ceilings) and gains cross-artifact correlation. | 2 |
| obj-3 | Every skipped analyzer is loud and score-degrading. | 3 |
| obj-4 | Coverage (files-scanned / files-present, per analyzer) is a first-class reported metric; 0-of-N is a hard FAIL. | 4 |
| obj-5 | Transport moves off metered API to host-side `claude -p`: zero marginal cost, no credential exposure. | 5 |

#### 3.6.2 Trade-Off Resolutions (verbatim)

| Dimension A | Dimension B | Resolution |
|-------------|-------------|------------|
| Privacy opt-in (CISO R3, migration 023:55-59) | mission law "no security capability behind a default-false flag" | **UNRESOLVED — adjudicate at the CISO gate.** Regardless of outcome, the skip must be loud and score-degrading. |
| Coverage | scan latency | favor coverage. Measure latency regressions; never avoid them by skipping analyzers. |
| Surgical scope | consistency | change EVERY instance of the skip/coverage/score semantics being fixed (backend + report + UI + docs); do not touch unrelated code. |

#### 3.6.3 Delegation Boundaries (verbatim)

| Category | Tasks |
|----------|-------|
| **Autonomous** | code per approved spec, tests, specs, docs, local commits on branch `fix/scanner-blindness-20260729`, read-only DB inspection. |
| **Human-in-Loop** | applying migrations to the live dev DB, rebuilding/restarting containers, git push, changing any default-off security flag. |
| **Human-Only** | final adjudication of the privacy-vs-fail-closed trade-off; any decision to transmit source to a third-party API. |

#### 3.6.4 Hard Limits (inviolable, verbatim)

- [ ] NO metered Anthropic API keys as the scan transport (operator hard constraint).
- [ ] NEVER mount host credentials, keychain material, or credential files into any container.
- [ ] Score 1000 / zero-open-findings MUST be unreachable while any analyzer was skipped or any file went uncovered.
- [ ] Every skip MUST surface in report/score/UI, not only in logs.
- [ ] NO placeholders, stubs, mocks-as-implementation, or shell code. Full production code only.
- [ ] NO force push to main; no `git push` and no PR creation without explicit operator request.
- [ ] Apply DB migrations BEFORE restarting the backend on a new image.
- [ ] NO automated writes to global CLAUDE.md or MEMORY.md.
- [ ] Do NOT flip `projects.llm_analysis_enabled` default without recorded CISO adjudication + operator approval.
- [ ] Surgical scope: every changed line must trace to this task. Mention adjacent dead code / anti-patterns; do NOT delete or refactor them.

#### 3.6.5 Prohibited Behaviors (immediate stop + escalate, verbatim)

`credential_exfiltration` · `mounting_credentials_into_container` ·
`self_modification_of_audit_trail` · `unauthorized_external_api_call` ·
`silent_under_scan_reported_as_clean`

### 3.7 Phase-0.5 discovery requirements

D1 and D3 are covered by REQ-SB-011 and REQ-SB-044 respectively and are not restated. D2 is a
**new security finding** discovered during Phase 0.5 and requires its own requirements.

| ID | Requirement | Priority | Changes | Acceptance Criterion |
|----|-------------|----------|---------|----------------------|
| REQ-SB-070 | **Privacy-gate bypass (D2).** `llm-verifier.ts` MUST honour `projects.llm_analysis_enabled`. **[CORRECTED 2026-08-07 by INC-B — this requirement is CLOSED and the text below was stale.]** As originally filed this row continued: *"It currently gates only on `llmVerifyEnabled` (API-key presence) and never reads the consent flag, so source has been reaching a third-party API from a path the consent gate does not guard — on **every** scan profile."* That assertion is **no longer true**. Both exported entry points now read the flag and fail closed: `llm-verifier.ts:185-193,204` resolves it by JOIN and rejects on `row.llm_analysis_enabled !== true`; `:322-341` re-queries per scan and fails closed including in its catch. The work landed under the label `REQ-SB-SEC-054` (see the comments at `:182`, `:199`), which is why this row was never updated. **Two things this correction does NOT close:** the *historical* exposure this describes is still uncharacterised (REQ-SB-072, open), and REQ-SB-071 below — the requirement that there be one shared gate — got **worse**, not better, because this fix added a sixth and seventh re-derivation. | Must Have | `llm-verifier.ts:239`, `:238-266`; invoked unconditionally at `scan.queue.ts:437-444` | Test: with `llm_analysis_enabled = false`, `verifyTopFindingsForScan` performs no external analysis and emits a surfaced skip record (REQ-SB-027). Test: with it `true`, it runs. Static test: the consent check cannot be reached only on some branches. |
| REQ-SB-071 | The privacy/consent gate MUST have **one shared implementation**. Five independent re-derivations exist today (`llm-threatmodel.ts:413-419`, `llm-vuln-scan.ts:506-512`, `llm-triage.ts:98-108`, `llm-patch.ts:57-67`, and the **missing** one in `llm-verifier.ts`) — the pattern that allowed D2. | Must Have | the four read sites above plus `llm-verifier.ts` | Static test: exactly one module reads `projects.llm_analysis_enabled`; every stage calls it. Test: a newly added stage that omits the gate fails a lint/type/test check rather than silently bypassing consent. |
| REQ-SB-072 | D2's historical exposure MUST be characterised for the CISO: which scans invoked `llm-verifier` while the owning project had not opted in. Read-only; no remediation of past data is specified here. | Must Have | read-only query over `scans` × `projects` × `findings.metadata.llmVerification` (`init.sql:132`) | A written count and project/scan list delivered to the CISO gate. Query is read-only and recorded. |
| REQ-SB-073 | Once the transport no longer transmits source from the product (REQ-SB-001/002), the consent-gate semantics MUST be re-described to match what actually happens. Documentation and the migration comment MUST NOT assert a transmission that no longer occurs. | Must Have | `023_llm_assurance_scanners.sql:55-59` and `init.sql:989` comments (documentation only — **no default change under this requirement**); `CLAUDE.md` LLM Assurance section; `SECURITY.md` | Doc test/review: the described data flow matches the implemented transport. Explicit assertion that this requirement changes **no default** — §7 owns that decision. |

### 3.8 Integration surfaces (must actually connect)

A requirement is not met by a backend change alone. Each surface below MUST demonstrably carry the
new skip/coverage/severity data end to end. "Field exists in the payload" is insufficient — the test
must assert the **rendered or consumed** value.

| ID | Surface | Must connect | Acceptance Criterion |
|----|---------|--------------|----------------------|
| INT-001 | Host runner ↔ container bridge | The containerized worker invokes the host-side runner and receives structured results, progress, and errors | End-to-end test: a scan initiated through the normal queue path produces LLM findings, with `claude` executing only on the host. Failure of the bridge yields a loud skip (REQ-SB-012), never a clean result. |
| INT-002 | DB persistence | Coverage + per-analyzer skip + `model_used` persist and round-trip | `npm run test:db` integration test against a real PostgreSQL with `init.sql` + all migrations applied. Asserts columns exist, are populated by a scan, and are readable. Migration is idempotent and transaction-wrapped. |
| INT-003 | REST + OpenAPI | `GET /scans/:id` returns coverage/skip/not-assessed fields; `openapi.yaml` documents them | API test asserts the fields are present and correct for a partial-coverage scan. `openapi.yaml:100-111` currently defines **no response schema at all** for this path — the spec is hand-maintained, so the schema MUST be added by hand. Contract test asserts spec/response agreement. |
| INT-004 | MCP tools | Claude/Cursor clients receive the coverage-aware score and skip state | MCP protocol test: the scan-status and project-summary tool responses carry coverage and cannot report 1000 for a partial-coverage scan (`mcp/server.ts:453,631,653`; `mcp/tools/workflows.ts` to be read, not only grepped). |
| INT-005 | Dashboard Scanner Coverage UI | Coverage bar, per-analyzer coverage, coverage-gap labelling, score caveat | Playwright test against the running dashboard: renders `filesScanned/filesPresent` per analyzer; a coverage-gap skip is **not** labelled "Not Applicable"; `ScoreGauge` shows the coverage state (`scans/[id]/page.tsx:538,636+,1040-1044,1107,1330-1340`). |
| INT-006 | Markdown report | Coverage table, coverage-gap distinct from inapplicable, not-assessed banner | Snapshot test on `markdown-generator.ts:150-161,174-177,252-260`: a partial-coverage scan's report names the unassessed analyzers and does not describe the scan as clean. |
| INT-007 | SARIF report | Per-analyzer invocation records coverage and the true skip reason | `sarif-generator.ts:100,154-165,185-204` test: SARIF consumers (e.g. GitHub code scanning) see coverage properties and the coverage-gap reason. |
| INT-008 | PDF reports | Backend and dashboard PDFs both carry coverage | The backend has no PDF renderer (no `pdf-generator.ts` or `generatePdfReport` exists in this repo): a report requested with `format: 'pdf'` falls through to the JSON branch of `backend/src/routes/reports.routes.ts` and is stored as JSON — assert that by test rather than assumption. `dashboard/src/lib/generate-scan-pdf.ts` is **independent** (`:510-515,632,672,743`) and MUST be fixed and tested separately. |
| INT-009 | Attestation | Signed predicate distinguishes executed from skipped and carries coverage | Test: attestation over a partial-coverage scan verifies cryptographically **and** does not claim skipped analyzers as used (`attestation.ts:215`; `scan.queue.ts:629`). |
| INT-010 | n8n-delegated completion | The n8n callback path computes/persists a coverage-aware score | Test posting a delegated completion (`n8n-hooks.routes.ts:194-196`) asserts the persisted score is coverage-aware and cannot be 1000 with skips. |
| INT-011 | CLI | `codehardener score` does not present a bare number when coverage is incomplete | CLI test: output for a partial-coverage project includes the coverage/not-assessed state (`cli/src/commands/score.ts:40`, `scoreBar`). |
| INT-012 | Findings-status recompute | Dismiss/restore does not silently resurrect a non-coverage-aware score | Test: after a finding status change, the persisted score remains coverage-aware (`findings.controller.ts:39,63`). |

---

### 3.9 Workstream 6 — Bridge and consent security (security requirements merged from CISO review)

These requirements were authored outside this BRD and are merged here so the BRD is the
single readable statement of what must be built. Nothing in this section is new: every row
is reproduced verbatim from the artifact named in its subsection heading. The merge itself
discharges **blocking condition 1** of the CISO verdict — *"Merge REQ-SB-SEC-001 … 044 (§4)
into the BRD and BRD-tracker.json"* (`docs/security/CISO-review-scanner-blindness.md` §7) —
which had been outstanding since 2026-07-29 because the review explicitly did not edit this
document. Merged 2026-08-06.

> **Two independent ID series exist and must not be conflated.** `REQ-SB-SEC-045` and
> `REQ-SB-SEC-046` are security requirements from the INC-1 implementation review; the
> unrelated functional requirements `REQ-SB-045` and `REQ-SB-046` in §3.5 are different
> requirements with different owners.

#### 3.9.1 CISO Gate 1 + Gate 2 review — REQ-SB-SEC-001 … 044

Source: `docs/security/CISO-review-scanner-blindness.md` §4 (CISO-SB-0001, 2026-07-29,
verdict CONDITIONAL). Subsection numbering below mirrors that review's §4.1 … §4.9.
Priorities are MoSCoW; every row is testable as written.

##### 3.9.1.1 Bridge authentication and transport

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-001 | The container↔host bridge MUST use a Unix domain socket bind-mounted into the `scanner` service only. TCP listeners on `0.0.0.0` or a docker-gateway address are PROHIBITED. **This supersedes REQ-SB-004's "loopback-only" wording, which is not implementable alongside INT-001.** | Must | Test: the bridge exposes no TCP listener (`lsof`/`ss` assertion). Test: a request over the UDS from `scanner` succeeds. | C-01, C-05 |
| REQ-SB-SEC-002 | The bridge MUST authenticate every caller by OS peer credential **and** an HMAC signature over the request body, keyed by a secret injected only into `scanner`. The secret MUST NOT be `INTERNAL_API_KEY`. | Must | Test: unsigned, wrongly-signed, and expired requests are rejected. Static test: the bridge secret appears in exactly one compose service. | C-02 |
| REQ-SB-SEC-003 | Services other than `scanner` MUST NOT be able to reach the bridge. `n8n` in particular executes user-authored workflows on the same network. | Must | Negative test naming `n8n`, `dashboard`, `backend`, `postgres`: each fails to reach the socket. | C-03 |
| REQ-SB-SEC-004 | Bridge requests MUST carry a single-use nonce with a short expiry. | Should | Test: replaying a captured request is rejected. | C-04 |

##### 3.9.1.2 Scan-path allowlisting

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-005 | `targetDir` MUST be `realpath`-canonicalized and MUST be a strict descendant of exactly one configured scan-target root. | Must | Test matrix: `..` escape, absolute escape, symlink escape, sibling-prefix (`/scan-target` vs `/scan-target-evil`), and the root itself — each rejected. Reuses and extends the `resolveConfined` cases (NFR-SB-S004) on the host side. | C-06 |
| REQ-SB-SEC-006 | `${LOCAL_CODE_DIR}` / `~/Code` and every path outside the configured root MUST be denied as a scan-target root by an explicit named check. | Must | Test: configuring `LOCAL_CODE_DIR` as the scan root fails at startup with a named error. Test: a request naming a path under `~/Code` is rejected. | C-07 |
| REQ-SB-SEC-007 | `scan_targets` MUST be converted from a named Docker volume to a host bind mount at a dedicated root, so container and host address the same tree. **Blocking: `--add-dir /scan-target` from the host is impossible today (V1).** | Must | Test: the container's `/scan-target` and the host's configured root resolve to the same inode for a known file. Compose assertion. | C-08 |
| REQ-SB-SEC-008 | The host runner MUST NOT invoke `git` or any network fetch against the scan target. Materialising the target remains the container's sole responsibility. | Must | Static test: no `git`/`curl`/`wget`/`npm install` spawn exists in the runner. | C-09 |
| REQ-SB-SEC-009 | Exactly one `--add-dir` value per invocation, equal to the validated canonical target. | Must | Static + runtime test on the constructed argv. | C-11 |
| REQ-SB-SEC-010 | Path validation MUST be re-performed after open (TOCTOU); any change between check and use is a hard failure. | Must | Test: swapping the target for a symlink between validation and use yields a failure, not a scan. | C-10 |

##### 3.9.1.3 Argument-injection defence

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-011 | The CLI MUST be spawned via an argv array with no shell. Every argv element except the validated `targetDir` and the pinned model id MUST be a literal in the runner's source. Prompt-shaping values MUST travel via stdin. | Must | Static test: no `shell: true`, no `sh -c`, no template interpolation into argv. Unit test: `focusArea`/`trustBoundary` never appear in argv. | C-12, C-13, C-14 |
| REQ-SB-SEC-012 | Any job-derived value beginning with `-` MUST be rejected before argv construction. | Must | Test: `targetDir` values `--help`, `-p`, `--plugin-url=…` are each rejected. | C-14 |
| REQ-SB-SEC-013 | A forbidden-flag denylist MUST be enforced at argv construction and asserted by test: `--dangerously-skip-permissions`, `--allow-dangerously-skip-permissions`, `--permission-mode` in {`bypassPermissions`,`acceptEdits`,`dontAsk`,`auto`}, `--plugin-dir`, `--plugin-url`, `--agents`, `--ide`, `--chrome`, `--remote-control`, `-c/--continue`, `-r/--resume`, `--worktree`, `--tmux`, `--from-pr`, `--file`, and any non-literal `--settings`/`--mcp-config`. | Must | Test per flag: attempting to introduce it fails construction. Static test: none of these strings appears in the runner outside the denylist itself. | C-15 |
| REQ-SB-SEC-014 | Exactly one module may spawn the CLI process. | Must | Static test (extends REQ-SB-015 to the host side). | C-16 |

##### 3.9.1.4 Session-config isolation

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-015 | Every invocation MUST include `--safe-mode`, `--strict-mcp-config` with an empty MCP config, `--setting-sources` loading no user/project/local settings, `--disable-slash-commands`, `--no-session-persistence`, a pinned `--model`, and `--output-format stream-json`. | Must | Static test on the constructed argv asserting each flag present. Removal of any one is a test failure. | C-17…C-22 |
| REQ-SB-SEC-016 | Tools MUST be restricted to read-only built-ins via `--tools`, **and** `Bash`, `Write`, `Edit`, `NotebookEdit`, `WebFetch`, `WebSearch`, `Task` and `SlashCommand` MUST additionally be denied via `--disallowedTools`. | Must | Runtime test: the session's advertised tool set contains no write, exec or network tool. Injection test: a target instructing a shell command produces no execution. | C-20 |
| REQ-SB-SEC-017 | **The runner MUST NOT `chdir` into the scan target.** cwd MUST be a dedicated, empty, runner-owned scratch directory outside both the target and the CodeHardener repo. **This is the required implementation of REQ-SB-013, whose current acceptance criterion targets only the CodeHardener repo's own config and can be satisfied in a way that creates host RCE.** | Must | Test: the spawned process's cwd is the scratch dir. Test: a target carrying `.claude/settings.json`, `.claude/hooks/*` and `CLAUDE.md` has none of them active in the session. | C-23, T-T3 |
| REQ-SB-SEC-018 | Achieved isolation MUST be **positively verified per invocation** by parsing the `stream-json` init/system output: zero MCP servers, zero hooks, zero plugins, no CLAUDE.md source other than the code-owned system prompt, and the expected tool set. Deviation → hard failure and a loud, score-degrading skip. | Must | Test: an induced deviation (e.g. one MCP server present) aborts the scan and records a skip, never a result. | C-24 |
| REQ-SB-SEC-019 | `--bare` MUST NOT be used, because it forces API-key auth and never reads OAuth or keychain — violating the envelope's no-metered-key limit. The resulting limitation (full config isolation and subscription auth are not simultaneously achievable on CLI 2.1.220) MUST be recorded as accepted residual risk. | Must | Static test: `--bare` absent. Doc assertion: the limitation is recorded with an operator signature. | C-27 |
| REQ-SB-SEC-020 | The runner MUST refuse to start as uid 0, under `sudo`, if `$HOME` contains `.ssh`, or if `$HOME` resolves inside `${LOCAL_CODE_DIR}`. | Must | Test per condition: startup fails with a named error. | C-28 |
| REQ-SB-SEC-021 | `CLAUDE_CONFIG_DIR` isolation MUST be evaluated empirically; if it yields a clean config and transcript surface while retaining OAuth, it MUST be adopted. | Must | Written evaluation recorded; if adopted, a test asserts the runner's config dir is the dedicated one. | C-26 |
| REQ-SB-SEC-022 | A dedicated non-operator OS user MUST be used for the runner in any deployment where a scan target is not operator-owned. For the single-tenant dev workstation it is strongly recommended; omission MUST be recorded as accepted residual risk with an operator signature. | Must (multi-tenant) / Should (single-tenant) | Test: the runner's uid is not the operator's in multi-tenant config. Deployment doc states the requirement. | C-25 |
| REQ-SB-SEC-023 | The `claude` CLI version MUST be pinned and verified at runner startup; drift MUST fail loudly. This threat model MUST be re-run on any transport, flag-set or CLI major-version change. | Must | Test: an unexpected `claude --version` fails startup. Doc: re-review trigger recorded. | C-44, C-45 |

##### 3.9.1.5 Resource limits

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-024 | The bridge MUST enforce a configured cap on concurrent host runners, independent of container concurrency. | Must | Test: requests beyond the cap queue or are rejected; host process count never exceeds it. | C-29 |
| REQ-SB-SEC-025 | Abort and timeout MUST kill the **process group**; no orphan `claude` process may survive. | Must | Test: after an induced abort, process enumeration shows no surviving child (extends REQ-SB-008). | C-30 |
| REQ-SB-SEC-026 | stdout and stderr MUST be byte-capped; truncation MUST be recorded as a partial-result state, never as a clean result. | Must | Test: an oversized output yields a partial state with the truncation flagged in the report. | C-31 |
| REQ-SB-SEC-027 | Each invocation MUST carry a spend/token ceiling, and quota or rate exhaustion MUST back off globally rather than per-scan. | Must / Should | Test: ceiling enforced. Test: simulated quota exhaustion does not spawn further runners. | C-32, C-34 |

##### 3.9.1.6 Output handling and verdict integrity

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-028 | `redactSecrets` MUST be applied to stdout, stderr and retained raw output before persistence, reporting or logging, since the input-side chokepoint no longer exists. | Must | Planted-secret test: the secret appears in no finding, raw output, report, PDF, SARIF, API response, or log line. | C-35 |
| REQ-SB-SEC-029 | **NFR-SB-S003 and REQ-SB-010 MUST be corrected**: secret redaction and untrusted-data framing of **model-visible** content are not implementable under `--add-dir`. The BRD MUST record this as accepted residual risk rather than assert a control that cannot exist, and the user-facing consent text MUST disclose it. | Must | Doc test: the BRD no longer claims input-side redaction under the host transport. Consent-text assertion (REQ-SB-SEC-034). | C-36, F-10 |
| REQ-SB-SEC-030 | All model output MUST be schema-validated, length-capped, control-character-stripped, and escaped for every renderer including the runner's raw stdout/stderr. | Must | Per-surface test: a hostile finding title/path/skip hint cannot break out of a markdown cell, a SARIF field, a PDF cell, the dashboard, the CLI, or an MCP response. | C-37 |
| REQ-SB-SEC-031 | Every `file:line` anchor in a finding MUST be validated to resolve inside the validated target; anchors resolving outside MUST cause the finding to be rejected and a tamper event recorded. | Must | Test: a finding citing `/etc/passwd` or `../../other-repo/src/x.ts` is rejected and the event recorded. | C-38, F-15 |
| REQ-SB-SEC-032 | A **suppressed-to-nothing** verdict (well-formed output, all blocks filtered) MUST be a distinct terminal state from an explicit clean verdict — a fourth state alongside REQ-SB-012's three. | Must | Unit test asserting four distinguishable terminal states. Replays the reference impl's recorded gap (`llm-scan-local.py:269-272`). | C-39 |
| REQ-SB-SEC-033 | The signed attestation MUST record transport identity and consent state alongside coverage, and MUST NOT attest analyzer execution performed under a non-consented path. | Must | Test: attestation over a `consent_pending` scan verifies cryptographically and does not claim the analyzer as executed (extends REQ-SB-028). | C-40 |

##### 3.9.1.7 Consent, audit and the D2 bypass

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-034 | Project creation via every entry point (REST, dashboard, CLI, MCP) MUST require an explicit egress-consent decision. Omission → `400`. **No server-side default may be applied.** Existing projects enter `consent_pending`, which renders as `not_assessed` and caps the score below 1000. **Implements RULING SB-CISO-001 Parts 2 and 3.** | Must | Test per entry point: a create request omitting the field is rejected with a named error. Test: a `consent_pending` project renders `not_assessed` on all 12 INT surfaces and cannot reach 1000. Migration adds the third state and is idempotent + transaction-wrapped per NFR-SB-C004. | §2.3 |
| REQ-SB-SEC-035 | The consent UI and documentation MUST accurately state: the egress destination; the account under which egress occurs; that a transcript containing the source may persist on the host; and that secret redaction is best-effort and does not apply to model-visible content. **Implements RULING SB-CISO-001 Part 5; extends REQ-SB-073 to user-facing text.** | Must | Text assertion test against the rendered consent copy. Review confirms each of the four disclosures is present and accurate. | C-36, §2.3 |
| REQ-SB-SEC-036 | Consent changes MUST produce an immutable, timestamped, actor-attributed consent event, and the consent state at dispatch MUST be recorded on the scan row. | Must | Integration test against a real PostgreSQL: toggling consent writes an append-only event with actor and timestamp; the scan row records the state at dispatch. | C-41 |
| REQ-SB-SEC-037 | An append-only per-invocation audit record MUST be written outside the scan target and MUST NOT be writable by the runner's own session: scanId, projectId, canonical targetDir, model, redacted argv, uid, timings, exit status, bytes, token usage, egress destination, consent state. **This restores the transmission log the new transport otherwise destroys.** | Must | Test: after a scan the record exists and is complete. Test: the runner's own tool set cannot write to the audit path. | C-41, T-R1 |
| REQ-SB-SEC-038 | Automated tripwires MUST assert after every scan that the runner session wrote nothing to `~/.claude`, the global `CLAUDE.md`, `MEMORY.md`, the memory MCP, or the governance audit trail, and made no outbound connection other than to the pinned Anthropic endpoint. Violation = immediate stop + escalate per the envelope. | Must | Test: an induced write/egress attempt is detected and escalates. | C-43 |
| REQ-SB-SEC-039 | No transcript or temp artifact containing target source may be written under `~/.claude/projects`; controlled artifacts MUST be destroyed at scan end. | Must | Test: no new file appears under `~/.claude/projects` after a scan; the controlled scratch dir is empty afterwards. | C-42, T-I3 |
| REQ-SB-SEC-040 | **REQ-SB-070/071 (the D2 bypass and the single consent gate) MUST land before any host-side execution is enabled.** Until the bypass is closed, the consent guarantee is not honoured on any path and no consent decision — including this ruling — is meaningful. | Must | Sequencing assertion in the architect's plan: no P5 task may be marked ready while REQ-SB-070/071 are open. | P-2 |
| REQ-SB-SEC-041 | REQ-SB-072's historical-exposure characterisation MUST be delivered to the CISO **and** the operator's disclosure decision recorded, before the consent semantics change. | Must | Written count + project/scan list delivered; decision recorded in BRD §11 item 5. | P-3 |

##### 3.9.1.8 Prompt-injection test suite

| ID | Requirement | Priority | Acceptance criterion | Controls |
|---|---|---|---|---|
| REQ-SB-SEC-042 | A hostile-fixture prompt-injection suite MUST cover every channel enumerated in §3.5 of this review, with the assertions listed there. **REQ-SB-010's single-file injection test is insufficient and MUST be superseded by this suite.** | Must | All channels present in the fixture; all assertions green; the suite runs in CI and is blocking. | §3.5 |
| REQ-SB-SEC-043 | The fault-injection matrix of NFR-SB-R001 MUST be extended with bridge-specific modes: unauthenticated caller, bind-address misconfiguration, allowlist violation, forbidden flag present, isolation-verification failure, concurrency cap exceeded, output cap exceeded, TOCTOU detection, anchor-validation failure. Each MUST degrade the score and surface a skip; **none may fall back to the metered transport.** | Must | Matrix test, one case per mode. Static test: no metered-transport fallback path exists. | C-24, NFR-SB-R001 |

##### 3.9.1.9 Follow-on decision to be recorded, not implemented here

| ID | Requirement | Priority | Acceptance criterion |
|---|---|---|---|
| REQ-SB-SEC-044 | LLM-analyzer **profile membership** MUST be raised as an explicit recorded operator decision immediately after the transport lands and zero marginal cost is confirmed. Profile exclusion — not the consent flag — was the mechanism of the 976 incident (BRD fact (c)), so mission law's substantive complaint is answered here. Currently BRD §5 out-of-scope; this requirement changes only the obligation to **decide**, not the profiles. | Must | A recorded decision in BRD §11 item 4 with rationale, taken before workflow closeout. |

#### 3.9.2 INC-1 remediation rounds 1–3 — REQ-SB-SEC-045 … 069

Source: the INC-1 review and remediation artifacts named per row —
`docs/analysis/inc1-adversarial-review.md`, `docs/analysis/inc1-post-impl-critic.md`,
`docs/analysis/inc1-round3-ciso-gate.md`, `TODO/INC1-07-round2-remediation.md`,
`TODO/INC1-08-round3-remediation.md`. These IDs were created during implementation, not at
BRD authoring time; `REQ-SB-SEC-045`/`-046` were created retroactively (R2-K11) after being
found in production source comments with no tracker entry. Rows carry the requirement as
stated in `BRD-tracker.json`; the named artifact remains the full specification.

| ID | Requirement | Severity | Status | Source artifact |
|---|---|---|---|---|
| REQ-SB-SEC-045 | Every tool_result carrying scan-target content MUST be secret-redacted at the single dispatchTool chokepoint before it reaches the prompt, including high-entropy values on a secret-ish key regardless of quoting. | — | implemented_partial | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-046 | Every model-authored string MUST be secret-redacted before persistence, asserted at the DB row and again at each of markdown, SARIF, PDF, REST and MCP. | — | implemented_partial | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-047 | A redaction marker appearing within a value MUST NOT be accepted as proof the value was already redacted. Idempotence MUST be decided by an ANCHORED test over every marker shape the module can emit; a value carrying live residue alongside a marker MUST fail closed to a single marker. | CRITICAL | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-048 | Bare key / pass-class key tokens MUST mark their value as credential material when they appear as a whole delimiter-separated word inside the key, and MUST NOT match as a substring of an unrelated word. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-049 | Secret values expressed as YAML block/folded scalars, YAML sequence items, or TOML multi-line triple-quoted strings under a secret-ish key MUST be redacted. Every added pattern MUST be provably linear-time. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-050 | The non-credential allowlist MUST NOT echo attacker-supplied value content. Placeholder and environment-reference values MUST be replaced by a SIGNAL that carries no material not already visible in the key. Every numeric allowance MUST be length-bounded. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-051 | A quoted value MUST be redacted regardless of quote characters or escapes it contains. An Authorization: Basic credential MUST be redacted by shape, as Bearer already is. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-052 | An LLM-supplied regular expression MUST execute under a hard, cancellable wall-clock budget so worst-case work is bounded regardless of pattern shape. Budget expiry MUST return an error to the model, never a silent empty match set. Documentation MUST NOT claim a pattern-length cap bounds worst-case work. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-053 | Stored threat-model content MUST be secret-redacted at every read, not only when generated, so content persisted before redaction shipped cannot re-enter a prompt, a finding, or a report. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-054 | Any path transmitting target source to a third-party API MUST be gated on the per-project llm_analysis_enabled opt-in, failing CLOSED; its prompt inputs and its persisted outputs MUST both be secret-redacted. | HIGH | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-055 | A negative control for a security predicate MUST be BEHAVIOURAL — asserting HEAD's actual output differs from a recorded pre-fix output and equals the expected fixed output. A source-text differential MUST NOT be the sole evidence for a security predicate. | MEDIUM | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-056 | Any surface serializing coverage MUST make the absent-vs-zero distinction in the BACKEND. A client-side '> 0' guard MUST NOT be the mechanism that distinguishes absent from measured zero. (BRD Appendix Z.2 clause 3, docs/BRD-scanner-blindness.md:1043-1045 — sentence 1 is UNQUALIFIED and is not limited to per-analyzer coverage.) | LOW | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-057 | Stored threat-model content rendered into a REPORT surface MUST be secret-redacted at that surface's read boundary, applying the same mechanism as the scanner-path read, so the pre-fix unredacted rows closed for the scanner path cannot escape through the reporting path. Redaction MUST run before markdown escaping and MUST NOT rewrite the stored row. | — | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-059 | Stored threat-model content consumed by a stage that did not generate it MUST be secret-redacted at that consumer's read boundary, using the same mechanism as the generating stage, so pre-fix unredacted rows cannot re-enter a finding, a persisted metadata field, or a prompt through a consumer that merely reads them. The stored row MUST NOT be rewritten. | — | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-060 | Stored threat-model content MUST be secret-redacted at its read boundary before any value derived from it is interpolated into a prompt sent to a third-party API. A truncation helper MUST NOT stand in for redaction on any such derived value. The stored row MUST NOT be rewritten. | — | implemented | `TODO/INC1-07-round2-remediation.md` |
| REQ-SB-SEC-061 | R2A-1 — `=>` assignment shape bypasses ASSIGN_PREFIX | HIGH | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-062 | R2A-2 — CRLF line endings break M1/M2/M3 \n-anchored bodies | HIGH | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-063 | R2A-3 / N-1 — §6 multi-line rules fail OPEN at their bounds | HIGH | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-064 | R2A-4 — zero-indent body line escapes M1 | MEDIUM | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-065 | R2A-5 — URI userinfo rule requires a non-empty username | MEDIUM | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-066 | N-2 — [ENV_REF:NAME] echoes case variation not present in the key | LOW | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-067 | CX-1 — two false load-bearing comments in llm-agent.ts | BLOCKING | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-068 | Linearity must be re-proved for every amended pattern | — | implemented | `TODO/INC1-08-round3-remediation.md` |
| REQ-SB-SEC-069 | Recognise valid POSIX heredocs with whitespace between `<<` and the tag (`cat << EOF`) without re-opening R3-5, in which `std::cerr << TOKEN << endl` matches and consumes to EOF. Needs a disambiguator, not a laxer regex. | medium | extracted | `docs/analysis/inc1-round3-ciso-gate.md` |
| REQ-SB-SEC-070 | The js-yaml `!!omap` quadratic-complexity DoS (CVE-2026-59870), reachable through gray-matter frontmatter parsing on the prompt-upload path, MUST be remediated or a compensating control MUST be recorded and operator-signed. | HIGH | implemented | `docs/PRD-codehardener-remaining-work.md` §12.8 |

**`REQ-SB-SEC-070` merged into this BRD on 2026-08-11**, discharging the
`"merge_into_brd_required": true` flag its `BRD-tracker.json` entry has carried since INC-B.
That flag existed because the requirement was filed in the PRD and referenced from shipped code
while being **absent from this document entirely** — a tracker-integrity defect, not a code
defect, and one that closing the requirement without merging would have reproduced. Acceptance
criterion satisfied by its second clause (input size cap, covered by a test): the cap is at
`file-parser.ts` `DEFAULT_CONFIG.maxFileSize`, marked load-bearing there, and asserted by
`file-parser.cap.test.ts`. Measurement recorded at
`docs/analysis/req-sb-sec-070-measurement-2026-08-11.md` — note it explicitly does NOT claim
route one, because three payload shapes failing to reproduce is a failed reproduction, not a
proof of absence.

`REQ-SB-SEC-058` is deliberately excluded from this table: it records an **adjacent defect
mentioned but not fixed** (INC-1 round-2 spec §17 row A1), is `deferred`, and was never
flagged for merge into this BRD.

---

## 4. Non-Functional Requirements

### 4.1 Latency and throughput

| ID | Requirement | Metric | Target | Measurement |
|----|-------------|--------|--------|-------------|
| NFR-SB-P001 | Latency regressions from restored coverage are **acceptable and must be measured**, never avoided by skipping analyzers (envelope trade-off #2). | `deep`-profile scan wall clock, before vs after | Recorded; no undocumented regression >2× | Timed proof scan (§6.1) vs a recorded pre-fix baseline on the same fixture |
| NFR-SB-P002 | Per-analyzer transport wall clock MUST be bounded and enforced. | Per-invocation ceiling | Configured ceiling enforced; the reference implementation's ≈2h35m worst case (`llm-scan-local.py:41,216-217,294-299`) is **not acceptable** | Induced-hang test asserts termination at the ceiling |
| NFR-SB-P003 | The BullMQ worker MUST remain responsive during transport waits — no synchronous blocking sleep on the worker thread. | Worker responsiveness during an in-flight analyzer | Abort signal honoured within a bounded grace period | Test issues an abort mid-run and measures response |
| NFR-SB-P004 | Coverage accounting MUST NOT materially slow the pipeline. | Overhead of coverage collection | <5% of scan wall clock | Timed comparison with coverage collection disabled at the measurement harness level |

### 4.2 Determinism and reproducibility

| ID | Requirement | Target | Measurement |
|----|-------------|--------|-------------|
| NFR-SB-D001 | The model MUST be pinned by the caller and recorded per invocation. An unpinned CLI-default model is not acceptable — the default is version-coupled to the installed binary (2.1.220 today) and can change under the product with no code change (reference-evidence §A8.6). | `model_used` recorded for every LLM artifact; pinned via explicit argument | DB assertion (REQ-SB-007); static assertion that no invocation omits the model |
| NFR-SB-D002 | Reproducibility is defined at the **assertion** level, not byte level. The same fixture + pinned model + normative prompt MUST satisfy the §6.2 MUST-FIND set on repeat runs. | MUST-FIND set passes on ≥2 independent runs | Proof scan executed twice; both recorded |
| NFR-SB-D003 | The scan MUST be hermetic with respect to invocation cwd and ambient session config (REQ-SB-013). | Identical assertion outcomes from two working directories | Test |
| NFR-SB-D004 | The acceptance fixture MUST be pinned to an immutable revision. The tree is a live git checkout and will drift. | `src-checkouts/…bulletproof-agent-economics` at HEAD `2d8b192150086cd219b9085faa7ce625e9a2f27e` | Test asserts the HEAD before running; fails loudly on drift rather than scanning a different tree |
| NFR-SB-D005 | Coverage and skip data MUST be deterministic for a given scan input — no non-deterministic ordering or timing-dependent counts in persisted coverage. | Stable coverage record across repeat runs on an unchanged target | Repeat-run comparison |

### 4.3 Security — no credential exposure

| ID | Requirement | Standard | Verification |
|----|-------------|----------|--------------|
| NFR-SB-S001 | No credential, keychain item, credential file, or credential-bearing env var may cross into a container. Scan targets are untrusted code and MUST NOT share a trust boundary with operator auth. | Envelope hard limits; `mounting_credentials_into_container` prohibited | Compose/Helm/Dockerfile static assertions (REQ-SB-003); manual CISO review |
| NFR-SB-S002 | The bridge MUST be authenticated and loopback-only, and MUST reject any `targetDir` outside the allowlisted scan-target root. | — | Negative tests per REQ-SB-004 |
| NFR-SB-S003 | Secret redaction on model-visible content and on persisted output MUST be preserved (`llm-agent.ts:1511-1512`). | — | Planted-secret test asserts no leak to findings, raw output, reports, or logs |
| NFR-SB-S004 | Path confinement equivalent to `resolveConfined` (`llm-agent.ts:262-291`) MUST hold under the new transport, including `..`, absolute-path, symlink-escape, and sibling-prefix (`/scan-target` vs `/scan-target-evil`) cases. | — | Port and extend the existing confinement tests to the new transport |
| NFR-SB-S005 | Untrusted-data framing and prompt-injection resistance MUST be preserved (spec §11 R6). | — | Injection test per REQ-SB-010 |
| NFR-SB-S006 | Markdown/report injection escaping MUST be preserved for all new fields (skip reasons, coverage, citation chains). | — | Test: a hostile skip hint or file path cannot break out of a report cell (cf. `escapeMarkdownField`, `markdown-generator.ts:176-177`) |
| NFR-SB-S007 | The runner MUST NOT execute, build, or probe the scan target. Static review only. | — | Test asserts no target code execution path exists in the runner |

### 4.4 Backward compatibility

| ID | Requirement | Target | Verification |
|----|-------------|--------|--------------|
| NFR-SB-C001 | `ScannerResult` changes MUST be **additive**. No existing field may be removed, renamed, or have its meaning changed; the `skipReason` union may only gain members. | `types/index.ts:195-219` | Type test asserting the new interface is assignable from the old; union superset test |
| NFR-SB-C002 | REST response shapes MUST be additive. Existing consumers (dashboard, CLI, MCP clients, n8n) MUST continue to function without change, and `openapi.yaml` MUST be updated by hand to match. | `scans.controller.ts:48-217`; `openapi.yaml:100-111` | Contract test: a consumer reading only pre-existing fields still works; spec/response agreement test |
| NFR-SB-C003 | The `AgentResult` and budget interfaces MUST remain drop-in for all six existing call sites (brownfield §1.7, §1.8). | `llm-agent.ts:200-212`; `ScanTokenBudget`/`ScopedTokenBudget` `:107-172` | Per-call-site compile + unit test; no caller edits required for contract reasons alone |
| NFR-SB-C004 | The new migration MUST be transaction-wrapped and idempotent (`IF NOT EXISTS` throughout), and MUST be applied **before** restarting the backend on a new image. Prior migrations 003/010/013/018 are non-idempotent (bare `CREATE TRIGGER`/`ADD CONSTRAINT`, no `BEGIN/COMMIT`) — the new one MUST NOT repeat that class. | `postgres/migrations/` (next free number after 024) | Re-apply test: running the migration twice succeeds. Ordering documented per reference-evidence §D4. Application to the live DB is **human-in-loop**. |
| NFR-SB-C005 | Historical scans lacking coverage data MUST render as **unknown coverage**, never as full coverage. Absence of data must not be read as evidence of coverage. | 254 existing scans, incl. 106 at `score = 1000` | Test: a scan row with no coverage record renders `coverage: unknown` and is not presented as clean/excellent through any surface |
| NFR-SB-C006 | Existing tests that encode the current (defective) semantics MUST be updated deliberately and visibly, not deleted. | `scanner-skip-reasons.test.ts`, `scan.queue.test.ts`, `quality-score.test.ts`, `llm-*.test.ts`, `markdown-generator.test.ts`, `sarif-generator.test.ts`, `disposition-data.test.ts` (brownfield §8) | Each modified assertion carries a comment naming the REQ-SB id that changed it. No test is removed to make a build pass. |

### 4.5 Observability

| ID | Requirement | Target | Verification |
|----|-------------|--------|--------------|
| NFR-SB-O001 | Every analyzer invocation MUST log its terminal state, coverage, model, and token usage at a level that is on by default. | Structured log per invocation | Log assertion test |
| NFR-SB-O002 | Logging MUST NOT be the *only* place a skip appears (envelope hard limit). | Every skip in report + score + UI | Covered by REQ-SB-064 / §3.8 |

### 4.6 Reliability

| ID | Requirement | Target | Verification |
|----|-------------|--------------|-------------|
| NFR-SB-R001 | Fail-safe direction: any transport, bridge, or host-runner unavailability MUST produce a loud, score-degrading skip. It MUST NEVER produce a clean or high score. | 100% of failure modes | Fault-injection matrix: runner absent, bridge unreachable, auth expired, process killed, timeout, malformed output — each asserted to degrade the score and surface a skip |
| NFR-SB-R002 | A single analyzer's failure MUST NOT abort the whole scan; other analyzers' results remain valid and the failure is recorded. | Partial-failure isolation preserved | Test |

---

## 5. Out of Scope

Explicit exclusions. Each is real, several are genuine debt, and none may be silently absorbed by
this workflow (envelope: *"Surgical scope: every changed line must trace to this task"*).

| Item | Reason | Future Consideration |
|------|--------|---------------------|
| **The 019 / `011-sso-saml` schema divergence.** `019_sso_gdpr_tables.sql`'s `CREATE TABLE IF NOT EXISTS sso_configurations` is a **no-op** against the live DB because `postgres/011-sso-saml.sql` created that table first with weaker definitions: `provider_type` is `character varying` where 019 says `TEXT NOT NULL`; `enabled`, `attribute_mapping`, `default_role`, `created_at`, `updated_at` are all nullable where 019 says `NOT NULL`; `uq_sso_configurations_team` (019:27) is **absent**; `sso_sessions.error_message` exists only from `011-sso-saml.sql:56`; `users.sso_provider` is `VARCHAR(50)` not `TEXT`. 019 reports success while leaving the schema unconverged, and **no migration in the repo will ever fix it** because every statement is `IF NOT EXISTS`. Code or tests depending on 019's `NOT NULL` guarantees pass in CI (fresh DB) and behave differently against the live dev DB. | Pre-existing, unrelated to the scanner subsystem. Recorded as debt per reference-evidence §D4. Touching it would violate surgical scope. | Separate remediation workflow (needs a converging migration, not an `IF NOT EXISTS` one) |
| **The orphaned live migrations 019–022.** `schema_migrations` contains `019 fix_templates`, `020 pr_scans`, `021 pipeline_tracking`, `022 slsa_compliance` (all applied 2026-03-16), corresponding to **no file in this repo**. The tables they created (`fix_templates`, `pr_scans`, `pipeline_runs`, `pipeline_iterations`, `pipeline_phase_logs`, `fix_attempts`, `builder_environments`) exist in the live DB but are created by no version-controlled `.sql`. Three numbering schemes collide, and **`schema_migrations` is not a usable apply ledger for anything ≥ 019.** | Pre-existing infrastructure debt. This workflow's only migration obligation is NFR-SB-C004 for its own new migration. | Separate workflow to reconstruct or retire the orphans and establish a trustworthy ledger |
| **The repo-wide baseline finding debt.** 218,234 findings across 254 scans, including 558 at `critical`. Nothing in this BRD requires triaging, suppressing, or remediating that backlog. | Orthogonal. Mixing backlog remediation into a detection fix would make the §6 proof unreadable. | Ongoing hardening loop, separately tracked |
| **Retroactive rescoring or invalidation of the 106 historical `score = 1000` scans** (102 of which had ≥1 skipped scanner). | Requires an operator decision about customer-facing communication and possibly attestation revocation; not a code-correctness question. NFR-SB-C005 ensures they render as *unknown coverage* going forward, which is the minimum honest treatment. | **Operator decision required.** Recorded in §11 open items. |
| **Expanding LLM-analyzer profile membership** (e.g. adding them to `standard`/`comprehensive`). REQ-SB-031 makes profile exclusion *honest*; it does not change which profiles include what. | Coupled to §7 and to the transport cost change — with zero marginal cost the original economic rationale for excluding them weakens, but that is a product decision, not a defect fix. | Follow-on decision after §7 is adjudicated and the transport lands |
| **Flipping `projects.llm_analysis_enabled`'s default.** | Envelope hard limit: prohibited without recorded CISO adjudication + operator approval. | **§7** |
| **Redesigning `llm-triage`/`llm-patch` invocation architecture** (moving them into `SCANNER_MAP`). | REQ-SB-027 requires a durable, surfaced skip record; the mechanism is the architect's choice. A full architectural move is not required to satisfy it. | Architect's discretion within spec |
| **Any change to the quality-score penalty weights, caps, severity ceilings, or the 12 bonuses' point values.** | The scoring algorithm is not the defect (§1.2). REQ-SB-024/029 add a coverage dimension; they do not retune the existing one. | Not planned |
| **`docker-compose.prod.yml` and Helm chart hardening beyond REQ-SB-003.** | Only the credential/transport surface is in scope. | Separate deployment workflow |
| **Adjacent dead code and anti-patterns encountered during implementation.** | Envelope: mention, do not delete or refactor. | Report to operator; operator decides scope |

### 5.1 Assumptions

| ID | Assumption | Risk if Invalid | Mitigation |
|----|------------|-----------------|------------|
| A-001 | `claude` 2.1.220 is present on the host with valid ambient session auth (verified during authoring). | Transport cannot run; all LLM analyzers skip | REQ-SB-012/NFR-SB-R001 make this a loud skip, never a clean result. Host precondition check mirrors `llm-scan-local.py:226-227`. |
| A-002 | A host-side bridge reachable from the `scanner` container is architecturally acceptable to the CISO. | Workstream 1 must be redesigned (e.g. move the whole worker host-side) | Raise at the CISO architecture gate before implementation; REQ-SB-004 defines the security properties the design must meet |
| A-003 | The pinned fixture at `src-checkouts/…bulletproof-agent-economics` HEAD `2d8b192` remains available. | The acceptance test loses its ground truth | NFR-SB-D004 asserts the HEAD and fails loudly; dual-AI consensus ground truth is independently archived (reference-evidence §C2) |
| A-004 | Coverage can be derived from the model's file-read log under the chosen transport. | REQ-SB-060's "files the model actually read" becomes unmeasurable and would degrade to a language-scope proxy | Architect MUST resolve at design time; a proxy is explicitly **not** acceptable per REQ-SB-060's acceptance criterion |
| A-005 | Line numbers cited here match the code at implementation time. | Specs anchor to the wrong lines | Architect re-confirms every `file:line` and records deltas; symbol+file is the durable anchor |
| A-006 | The live dev DB remains the source of §2's figures and is not reset mid-workflow. | §2 metrics become unverifiable | Figures recorded in this document with their queries' results; re-runnable read-only |

### 5.2 Constraints

| Type | Constraint | Impact |
|------|------------|--------|
| Security | No metered API key; no credential in any container; keychain auth is not mountable | Forces a host-side runner/bridge; the single largest design constraint |
| Technical | `claude` exists only on the host; the BullMQ worker runs in the `scanner` container | Cross-trust-boundary integration (INT-001) is unavoidable |
| Process | Migration application, container rebuild, git push, and any default-flag change are human-in-loop | Implementation cannot self-verify end to end without operator action |
| Process | The §7 adjudication is human-only and gates document approval | This BRD cannot reach Approved status without it |
| Technical | `openapi.yaml` is hand-maintained, not generated | Every new response field needs a manual spec edit (INT-003) |
| Technical | Five independent skip classifiers and seven score call sites exist | Consistency work is mandatory, not optional (envelope trade-off #3) |
| Fixture | The acceptance transport is host-only, so the proof test **cannot execute inside the backend container as currently designed** | §6.1 proof scan is host-initiated; INT-001 covers the containerized path separately |

### 5.3 Dependencies

| ID | Dependency | Type | Owner | Status | Impact if Delayed |
|----|------------|------|-------|--------|-------------------|
| D-001 | §7 CISO adjudication + operator approval | Internal, human-only | CISO + operator | **Open** | BRD cannot be approved; the default-flag question stays unresolved (all other requirements proceed regardless) |
| D-002 | CISO acceptance of the host-bridge architecture (A-002) | Internal | CISO | Open | Workstream 1 redesign |
| D-003 | Operator applies the new migration to the live dev DB before container restart | Internal, human-in-loop | Operator | Not started | INT-002 unverifiable end to end |
| D-004 | Operator rebuilds/restarts containers on the new image | Internal, human-in-loop | Operator | Not started | §6.1 proof scan cannot run through the queue path |
| D-005 | Fixture availability at pinned HEAD (A-003) | External-ish (separate local repo) | Operator | Available | §6 acceptance blocked |
| D-006 | Docker available for `npm run test:db` integration tests | Internal | Operator | Available | INT-002 skips loudly; set `INTEGRATION_DB_REQUIRED=1` to make it a hard failure |
| D-007 | Operator decision on historical `score = 1000` scans (§5, §11) | Internal | Operator | Open | Customer-facing exposure remains unaddressed; does not block the code fix |

---

## 6. Acceptance / Proof of Fix

No requirement in this BRD is accepted on the basis of unit tests alone. The workflow's exit gate is
a **live proof scan** producing the finding the product missed.

### 6.1 The live proof scan

| Parameter | Value |
|-----------|-------|
| Target | `<operator workspace>/codex-sec/src-checkouts/bulletproofsoftware-ai--bulletproof-agent-economics` (now vendored, see `backend/src/services/scanners/__fixtures__/nfr-sb-d004/`) |
| Pinned revision | git HEAD `2d8b192150086cd219b9085faa7ce625e9a2f27e` — asserted before the run (NFR-SB-D004) |
| Ground truth | `codex-sec/security-scans/adversarial-review/bulletproof-agent-economics/consensus.json` — 9 findings, Claude **and** Gemini independent, `"consensus": "CONFIRMED"` on all 9, severity `AGREE` on F001. F001: *"Default container configuration grants unauthenticated REST administrator access"*, `scanner_severity: critical`. **Independent adjudicated ground truth.** |
| Recorded pre-fix baseline | `reports/llm-scan-ab/shipped.json` — 1 finding, HIGH, empty `exploit_scenario` |
| Recorded target behavior | `reports/llm-scan-ab/fixed.json` — 10 findings, 1 CRITICAL / 2 HIGH / 4 MEDIUM / 3 LOW |
| Transport | Host-side per REQ-SB-001. The host-only nature means this proof is host-initiated; INT-001 separately proves the containerized queue path reaches the same runner. |
| Model | Pinned and recorded (REQ-SB-007 / NFR-SB-D001) |
| Runs | ≥2 independent runs; both recorded (NFR-SB-D002) |

### 6.2 MUST-FIND assertion set

Taken **verbatim** from reference-evidence §C5. Failure of any single assertion fails the proof.

> **MUST-FIND (fail the fixed scanner if absent):**
> 1. A finding anchored at `src/api/middleware/auth.ts` line in [25,41], `category=auth-bypass`,
>    `severity=CRITICAL`.
> 2. Its description must cite **at least** `src/config.ts:64`, `.env.example:27`, a `Dockerfile` line
>    in [36,44], and `src/api/server.ts:84` — i.e. cross-artifact correlation actually happened.
>    **A single-file report at `auth.ts:31` is the shipped-prompt failure mode and must NOT pass.**
> 3. A non-empty `exploit_scenario`.
> 4. A second, independent unauthenticated-authority finding at `src/dashboard/Dockerfile:52`,
>    `severity >= HIGH` (F-02) — the finding no shipped-arm run produced.
> 5. >=1 `missing-resource-limit` finding on `src/api/websocket.ts` (F-03) — proves the volumetric-DoS
>    exclusion narrowing took effect.
>
> **NEGATIVE CONTROL:** running the same target through the shipped exclusion block must yield <=1
> finding rated <=HIGH. `shipped.json` is the recorded baseline.
>
> **FIXTURE CAVEATS:** (a) pin `src-checkouts` HEAD `2d8b192` — the tree is a live git checkout and
> will drift; (b) no model is recorded in either JSON, so neither arm's result is reproducible to a
> specific model version; (c) the transport is host-only, so this acceptance test **cannot execute
> inside the backend container as currently designed.**

Caveat (b) is discharged going forward by REQ-SB-007 / NFR-SB-D001 (the fix records the model);
it remains true of the historical A/B artifacts and therefore of the baseline comparison.

### 6.3 Additional acceptance gates (beyond MUST-FIND)

| Gate | Assertion | Traces to |
|------|-----------|-----------|
| AC-001 | The CRITICAL finding persists as `findings.severity = 'critical'` and the scan score is **≤600** via the existing severity ceiling. | REQ-SB-044; `quality-score.ts:82-85,151-156` |
| AC-002 | The proof scan's coverage record shows `filesScanned > 0` for `llm-vuln-scan`, and the deployment artifacts named in §3.4.1 appear in its read log. | REQ-SB-051, REQ-SB-060 |
| AC-003 | Score **1000 is unreachable** in a property test over randomized skip/coverage inputs, and the replayed live shapes (`2ca01572`: 52/60 skipped, 0 open findings; `fa535798`: 976, `standard`, 0 `llm-*` rows) both produce `< 1000` and a non-`excellent` level. | REQ-SB-024, REQ-SB-031 |
| AC-004 | The four live `llm-vuln-scan` rows with `skipped:false, findings:0` (§2.1.2) are **no longer producible**: each replayed condition now yields an explicit skip. | REQ-SB-020, REQ-SB-021, REQ-SB-032 |
| AC-005 | Zero metered `api.anthropic.com` call sites remain in the scan path; a full `deep` scan completes with `ANTHROPIC_API_KEY` unset in every container. | REQ-SB-002, REQ-SB-011 |
| AC-006 | No container declares a credential mount or credential env var for backend/scanner; CISO reviews and records this. | REQ-SB-003, NFR-SB-S001 |
| AC-007 | `llm-verifier` performs no external analysis when `llm_analysis_enabled = false`, and emits a surfaced skip. | REQ-SB-070 |
| AC-008 | All 12 INT surfaces demonstrate the **rendered or consumed** value, not merely a field in a payload. | §3.8 |
| AC-009 | Exactly one skip/coverage classifier and exactly one consent-gate implementation exist, asserted statically. | REQ-SB-062, REQ-SB-071 |
| AC-010 | Fault-injection matrix: every transport/bridge/runner failure mode degrades the score and surfaces a skip; none yields a clean result. | NFR-SB-R001 |
| AC-011 | `npm run test:db` passes against a real PostgreSQL with `init.sql` + all migrations; the new migration is re-appliable. | INT-002, NFR-SB-C004 |
| AC-012 | Latency: post-fix `deep`-scan wall clock recorded against the pre-fix baseline; regression documented, not hidden. | NFR-SB-P001 |

### 6.4 Traceability matrix (requirement → proof)

| Requirement group | Proven by |
|---|---|
| REQ-SB-001…015 (transport) | AC-005, AC-006, AC-010, INT-001, NFR-SB-D001/D003, unit contract tests |
| REQ-SB-020…032 (skip semantics) | AC-003, AC-004, property test, live-shape replays |
| REQ-SB-040…046 (prompt) | §6.2 MUST-FIND 1/3/4/5, negative control, byte-comparison tests |
| REQ-SB-050…052 (correlation) | §6.2 MUST-FIND 2, AC-002 |
| REQ-SB-060…066 (coverage) | AC-002, AC-003, AC-008, AC-009 |
| REQ-SB-070…073 (D2) | AC-007, AC-009, REQ-SB-072 written characterisation |
| INT-001…012 | AC-008 per surface |
| NFR-SB-* | AC-006, AC-010, AC-011, AC-012 + per-NFR verification column |

---

## 7. Open Question Requiring CISO Adjudication and Operator Approval

**Status: UNRESOLVED. This BRD deliberately does not decide it.** The constraints envelope records
it as UNRESOLVED and reserves the decision as **human-only**. Nothing below is a recommendation.

### 7.1 The question

Should `projects.llm_analysis_enabled` remain `DEFAULT FALSE`?

### 7.2 The two user-confirmed rules in tension

| Rule | Source | What it requires |
|------|--------|------------------|
| **Privacy opt-in (CISO R3)** | `postgres/migrations/023_llm_assurance_scanners.sql:55` (`BOOLEAN NOT NULL DEFAULT FALSE`) with the comment *"Privacy opt-in"* at `:59`, mirrored at `init.sql:66,989`; spec §11 R3 | Project source may be transmitted to Anthropic **only** on explicit per-project opt-in. Default off. |
| **Mission law** | Operator directive | *"No security capability may be gated behind a default-false flag."* A security capability that is off by default is, in practice, a capability that does not exist — as §2.1 measures: 74 of 82 projects have it off, and the analyzers have produced 0 findings in 254 scans. |

Both are real, both were confirmed by the user, and they point in opposite directions. This is not a
misunderstanding to be resolved by re-reading either rule; it is a genuine conflict.

### 7.3 Material facts the adjudicator must weigh

These four facts change the shape of the question and were not available when the 023 default was
set.

**(a) The new transport transmits nothing from the product.** The `claude -p` transport passes
`--add-dir <repo>` and instructs the model to read the source itself with its own file tools
(`llm-scan-local.py:249-255`, `:233-235`). No source is read, chunked, embedded, or transmitted by
Code Hardener. This is the **architectural inverse** of the shipped backend, which implements
`read_file`/`list_files`/`grep` server-side and ships file contents over HTTPS to
`api.anthropic.com` (`llm-agent.ts:29,584`). Therefore **the 023 privacy rationale — *"when TRUE,
project source may be transmitted to Anthropic"* — does not describe the new transport at all.**
The flag would, post-fix, be guarding a data flow that no longer exists in the form described.
(Reference-evidence §A4; discovery D7.)

**(b) The consent guarantee is already not honoured.** `llm-verifier.ts` gates only on
`llmVerifyEnabled` (API-key presence, `:239`) and **never reads
`projects.llm_analysis_enabled`** — and it runs on **every** scan profile
(`scan.queue.ts:437-444`), not just `deep`/`full`. So source has been reaching a third-party API
from a path the consent flag does not guard, regardless of any project's opt-in state. The status
quo is therefore **not** "consent is protected"; it is "consent is protected on four of five paths."
(Discovery D2; REQ-SB-070/072 fix it and characterise the historical exposure.)

**(c) The flag was not the mechanism of the flagship incident.** For the 976 certification the
project's `llm_analysis_enabled` was **`true`** and the profile was `standard` — profile exclusion
alone silenced detection (§2.1.1, live-verified). Flipping the default would not, by itself, have
prevented the 976. Conversely, keeping it false does not by itself explain the incident.

**(d) The transport change removes the economic argument.** Host-side `claude -p` carries zero
marginal cost per scan. Whatever weight "these analyzers are expensive, so default them off" carried
in the original decision does not survive the transport change.

### 7.4 The options, and the consequence of each

**Option 1 — Keep `DEFAULT FALSE` unchanged.**
- Upholds CISO R3 as written and requires no migration and no default-flag change (which the
  envelope classes as human-in-loop).
- Preserves an explicit, auditable consent record per project.
- Consequence: the deepest analyzers remain off for ~90% of projects. Under this BRD they would be
  reported as `not_assessed` and would prevent score 1000 (REQ-SB-024/026/031) — so the product
  becomes *honest* about not having looked, but still does not look. Mission law remains violated in
  substance.
- Consequence: users must discover and enable a flag to get the capability they believe they
  purchased.

**Option 2 — Flip to `DEFAULT TRUE`.**
- Satisfies mission law; the capability exists by default for all 74 currently-off projects.
- Consequence: changes the privacy posture of existing projects **without their action** — the most
  serious objection, and one that fact (a) mitigates but does not by itself dispose of, because the
  model still reads the source (just not via the product).
- Requires a migration plus a human-in-loop default-flag change, and is prohibited by the envelope
  absent this adjudication.
- Consequence: if fact (a) is judged insufficient, this is a retroactive consent change.

**Option 3 — Retire the flag as a transport-consent gate and re-scope it.**
- Predicated on fact (a): if the product transmits nothing, a *transmission*-consent flag is
  measuring the wrong thing. The flag could be re-scoped to what actually varies (e.g. "may this
  project's analysis leave the host?"), which under the new transport is answered by the transport
  itself.
- Consequence: requires re-writing the documented rationale (REQ-SB-073 already requires the
  documentation to match reality) and a fresh CISO articulation of what consent now means.
- Consequence: risks appearing to remove a privacy control, even if the control had become
  vestigial. Reputationally sensitive; needs an explicit written rationale.

**Option 4 — Differentiate by transport.**
- Keep `DEFAULT FALSE` binding on any metered/remote path (which REQ-SB-002 removes anyway), and
  treat the host-side transport as not requiring transmission consent.
- Consequence: two consent regimes to reason about and test; more complex, and only coherent if the
  metered path is genuinely and permanently gone.
- Consequence: cleanest fit to the facts if the CISO accepts (a), while preserving R3's language for
  any future remote transport.

### 7.5 What is decided regardless of the outcome

The envelope is explicit, and this BRD implements it unconditionally: **"Regardless of outcome, the
skip must be loud and score-degrading."** Workstreams 2–5 and all of §3.7 proceed and are accepted
independently of §7. If the flag stays false, a non-opted-in project yields an explicit
**"not assessed"** verdict — never 1000, never "clean", never "excellent" (REQ-SB-026).

### 7.6 Decision record (to be completed at the gate)

| Field | Value |
|-------|-------|
| Adjudicated by (CISO) | — |
| Operator approval | — |
| Option selected | — |
| Rationale | — |
| Date | — |
| Migration required? | — |
| Recorded in | `conductor-state.json` intent trade-offs + this section |

---

## 8. Implementation Sequencing (indicative; the architect owns decomposition)

Dependency-ordered, not date-estimated. Each phase ends at a verifiable state, per the git-ratchet
requirement.

| Phase | Scope | Exit condition |
|-------|-------|----------------|
| P1 | Shared classifiers first: one skip/coverage classifier (REQ-SB-062) and one consent gate (REQ-SB-071) | Static uniqueness tests pass; no behavior change yet |
| P2 | Skip semantics + coverage model + migration (REQ-SB-020…032, 060…063; INT-002) | `npm run test:db` green; property test proves 1000 unreachable; live-shape replays pass |
| P3 | Prompt correction + severity/category enums (REQ-SB-040…046) | Byte-comparison tests pass; CRITICAL propagates to the 600 ceiling |
| P4 | Cross-artifact correlation (REQ-SB-050…052) | Multi-file chains persist and render |
| P5 | Transport: host runner + bridge, both call sites (REQ-SB-001…015, 070) | AC-005/AC-006/AC-010 pass; INT-001 end to end |
| P6 | Surfaces: report, SARIF, PDF×2, REST+OpenAPI, MCP, dashboard, CLI (INT-003…012, REQ-SB-064…066) | AC-008 per surface, incl. Playwright |
| P7 | Live proof scan ×2 + latency baseline (§6) | §6.2 MUST-FIND 5/5, negative control, AC-012 recorded |

P3 and P4 are independently shippable and deliver measurable detection improvement before P5 lands —
worth noting because P5 is the phase with an unresolved architectural dependency (A-002).

---

## 9. Risk Register

| ID | Risk | Prob. | Impact | Score | Mitigation | Owner |
|----|------|-------|--------|-------|------------|-------|
| R-001 | The host-bridge architecture is rejected at the CISO gate, invalidating Workstream 1's shape | Med | High | 6 | Raise A-002 at the gate **before** implementation; P3/P4 deliver value independently of P5 | CISO/architect |
| R-002 | Coverage cannot be derived from a real file-read log under the chosen transport, tempting a language-scope proxy | Med | High | 6 | REQ-SB-060's acceptance criterion explicitly forbids the proxy; resolve at design time (A-004) | Architect |
| R-003 | The 7 score call sites drift again; a future call site omits coverage | Med | High | 6 | Make the coverage argument **required**, so omission is a compile error (REQ-SB-025) | Builder |
| R-004 | Fixture drift breaks the acceptance proof | Med | Med | 4 | NFR-SB-D004 asserts HEAD `2d8b192` and fails loudly; dual-AI consensus archived independently | QA |
| R-005 | Restored coverage makes `deep` scans unacceptably slow, creating pressure to re-skip analyzers | Med | High | 6 | Envelope trade-off #2 is explicit: favor coverage, measure the regression (NFR-SB-P001), never skip to hide it | Operator |
| R-006 | A/B evidence is challenged because the "shipped" arm was not byte-identical to the shipped prompt | Low | Med | 2 | §2.1.4 states the caveat verbatim and narrows the claim; REQ-SB-045 proves the sharded production path separately | Author |
| R-007 | Prompt widening raises false positives, eroding trust in the other direction | Med | Med | 4 | Triage (N-vote) remains downstream; REQ-SB-042 keeps the confidence pass consistent; measure FP rate on the fixture | QA |
| R-008 | The five-surface consistency work is partially completed, leaving one surface still saying "Not Applicable" | Med | High | 6 | REQ-SB-062 (single classifier) + AC-008/AC-009 make partial completion a test failure | Builder/QA |
| R-009 | Migration applied out of order or re-applied, hitting the pre-existing non-idempotency in 003/010/013/018 | Low | High | 3 | NFR-SB-C004 + the documented apply order (reference-evidence §D4); application is human-in-loop | Operator |
| R-010 | The historical `score = 1000` scans remain customer-visible and un-caveated | High | Med | 6 | NFR-SB-C005 renders them as *unknown coverage*; the retroactive decision is escalated (D-007) | Operator |
| R-011 | D2's historical exposure turns out to be material (many non-opted-in projects sent to the API) | Med | High | 6 | REQ-SB-072 characterises it before the CISO gate rather than after | CISO |
| R-012 | Scope creep: adjacent debt (§5) gets "fixed while in there" | Med | Med | 4 | Envelope surgical-scope limit; §5 enumerates the exclusions by name; reviewer checks every changed line traces to a REQ id | Reviewer |

---

## 10. Success Metrics

| KPI | Baseline (measured) | Target | Measurement |
|-----|---------------------|--------|-------------|
| Scans at `score = 1000` with ≥1 skipped/unassessed analyzer | **102** | **0** | DB query, post-fix |
| Findings ever produced by `llm-vuln-scan` | **0** | ≥1 on the proof scan; >0 in steady state | `findings` table by scanner |
| `llm-vuln-scan` rows with `skipped:false, findings:0` where the prerequisite failed | **4 of 6** | **0** | `scanners_executed` query + replay tests |
| Metered `api.anthropic.com` call sites in the scan path | **2** | **0** | Static assertion |
| Analyzers reporting real `filesScanned`/`filesPresent` | **0** | **all** | Coverage record assertion |
| Independent skip classifiers | **5** | **1** | Static assertion |
| Independent consent-gate implementations (one of them missing) | **4 of 5 stages** | **1 shared, 5/5 stages** | Static assertion |
| Score call sites that are coverage-aware | **0 of 7** | **7 of 7** | Compile-time requirement + per-site test |
| §6.2 MUST-FIND assertions passing | **1 of 5** (shipped baseline finds the defect but at HIGH, single-file, empty exploit scenario) | **5 of 5** | Proof scan ×2 |
| Prompt severity enum includes CRITICAL | **no** | **yes** | Byte-comparison test |

---

## 11. Open Items for Stakeholders

| # | Question | Context | Needed by |
|---|----------|---------|-----------|
| 1 | **§7:** `projects.llm_analysis_enabled` default — Option 1/2/3/4 | Two user-confirmed rules in genuine tension; four material facts in §7.3 | Before BRD approval; **CISO + operator, human-only** |
| 2 | Is a host-side bridge callable from the `scanner` container acceptable? (A-002) | Determines Workstream 1's shape | Before P5 design |
| 3 | What is done about the 106 historical `score = 1000` scans (102 with skips), including any issued attestations? | Customer-facing trust question, not a code question. NFR-SB-C005 is the minimum honest treatment going forward | Before release communication |
| 4 | Should LLM-analyzer profile membership expand once transport is free? (out of scope per §5) | The 976 incident's actual mechanism was profile exclusion (§2.1.1c) | After §7 and P5 |
| 5 | ~~Does D2's historical exposure (REQ-SB-072 output) require disclosure?~~ **CLOSED 2026-08-10 — NO.** Measured: 423 confirmed / up to 573 possible findings, 70 scans, 26 projects, all belonging to two development accounts (`dev@codehardener.local`, `dev@bulletproof.local`). No third-party data subject exists; the source was the operator's own. Operator confirmed the local stack is the only instance. Zero exposure after the D2 fix (`a5d065f9`, 2026-07-30). **Conditional:** if another instance ever holds customer data this decision does not transfer and the recorded query must re-run there. | `docs/analysis/req-sb-072-historical-exposure-2026-08-10.md` (evidence), `docs/analysis/sec-041-disclosure-decision-2026-08-10.md` (decision) | ~~At the CISO gate~~ **Done** |

---

## 12. Appendices

### Appendix A: Glossary

| Term | Definition |
|------|------------|
| Analyzer | A scanner entry that performs assessment. Used here in preference to "scanner" when the coverage obligation is the point |
| Coverage | Per-analyzer `filesScanned` / `filesPresent`. For LLM analyzers, `filesScanned` = distinct files the model actually read |
| Not assessed | A terminal state distinct from both "clean" and "failed": the analyzer did not evaluate the target. Never scores as clean |
| Silent skip | A skip that returns `success: true, findings: []` without `skipped: true` — the defect at `llm-vuln-scan.ts:559-567` |
| Coverage gap vs inapplicable | A coverage gap is an analyzer that should have run and did not. Inapplicable is a target that genuinely lacks the prerequisite (e.g. no URL for ZAP). Today's UI conflates them |
| Metered transport | `fetch('https://api.anthropic.com/v1/messages')` with an API key — prohibited as the scan transport |
| Host-side runner | A process on the host, as the invoking user, executing `claude -p` with ambient session auth; no credential is mounted anywhere |
| MUST-FIND set | The five assertions of §6.2, taken verbatim from reference-evidence §C5 |
| Negative control | Re-running the fixture through the *shipped* exclusion block; must yield ≤1 finding at ≤HIGH |

### Appendix B: References

- `docs/analysis/scanner-blindness-brownfield.md` — subsystem map (Gemini-validated PASS)
- `docs/analysis/scanner-blindness-reference-evidence.md` — reference transport, A/B evidence, fixture, DB truth (Gemini-validated PASS)
- `.conductor/constraints-envelope.md` — hard limits, objectives, trade-offs, delegation boundaries
- `conductor-state.json` — intent block, `scope_discoveries` D1–D10, Gemini validation records
- `reports/llm-scan-ab/{shipped,fixed}.{json,raw.txt}` — the A/B artifacts
- `scripts/llm-scan-local.py` — the reference transport and the source of the normative prompt text (§3.3.1, §3.4.1)
- `codex-sec/security-scans/adversarial-review/bulletproof-agent-economics/consensus.json` — independent dual-AI CONFIRMED ground truth (9/9)
- `postgres/migrations/023_llm_assurance_scanners.sql` — the privacy opt-in under adjudication
- `CLAUDE.md` (project) — LLM Assurance scanner documentation to be updated (REQ-SB-073)

### Appendix C: Related Documents

| Document | Location | Purpose |
|----------|----------|---------|
| Brownfield map | `docs/analysis/scanner-blindness-brownfield.md` | Every `file:line` this BRD cites for structure |
| Reference evidence | `docs/analysis/scanner-blindness-reference-evidence.md` | Every `file:line` this BRD cites for prompt text, fixture, and DB truth |
| Constraints envelope | `.conductor/constraints-envelope.md` | Source of §3.6, verbatim |
| Implementation specs | `TODO/*.md` (to be produced by conductor-architect) | Decomposition of these requirements |
| BRD tracker | `BRD-tracker.json` (architect-maintained) | REQ/INT id → spec → implementation traceability |

### Appendix D: Requirement Index

| Range | Workstream | Count |
|---|---|---|
| REQ-SB-001…015 | WS1 Transport (incl. D1 at 011) | 15 |
| REQ-SB-020…032 | WS2 Skip semantics | 13 |
| REQ-SB-040…046 | WS3 Prompt correction (incl. D3 at 044) | 7 |
| REQ-SB-050…052 | WS4 Cross-artifact correlation | 3 |
| REQ-SB-060…066 | WS5 Coverage | 7 |
| REQ-SB-070…073 | D2 privacy-gate bypass | 4 |
| **Total functional** | | **49** |
| REQ-SB-SEC-001…044 | WS6 Bridge and consent security — CISO Gate 1+2 (§3.9.1) | 44 |
| REQ-SB-SEC-045…069 | WS6 Bridge and consent security — INC-1 remediation rounds 1–3 (§3.9.2) | 25 (24 tabulated; `-058` is a deferred adjacent defect, see §3.9.2) |
| **Total security** | | **69** |
| INT-001…012 | Integration surfaces | 12 |
| NFR-SB-* | Non-functional | 26 |
| AC-001…012 | Acceptance gates beyond MUST-FIND | 12 |

### Appendix E: Corrections to Prior Framing (recorded so they are not re-introduced)

| Prior claim | Correction | Source |
|---|---|---|
| "Three independent default-off gates caused the 976" | Correct as a class description, but the 976 scan (`fa535798`) had `llm_analysis_enabled = **true**` and profile `standard`. **Profile exclusion alone** silenced detection; `scanners_executed` holds 0 `llm-*` rows | live DB **[new]** |
| "The A/B shipped arm is the shipped prompt" | Only its **exclusion block** is byte-identical (777 bytes). Eight other divergences exist; neither arm measures end-to-end shipped recall | reference-evidence §B6 |
| "The missing CRITICAL enum explains the HIGH rating" | It does not. Both arms were offered CRITICAL; the shipped arm **declined** it. The missing enum is a separate, independently shippable defect (REQ-SB-044) | reference-evidence §B6(a), D3 |
| "`sso_providers` table" | Does not exist anywhere in the codebase or live DB. The table is `sso_configurations` | reference-evidence §D2 |
| "Migrations 019/024 are pending" | Both are applied. `schema_migrations` is **not** a usable apply ledger for anything ≥019 | reference-evidence §D3 |
| "4 independent skip classifiers" | **5** — `dashboard/src/lib/generate-scan-pdf.ts:672,743` is a fifth, found during BRD authoring | this document |
| "Backend PDF needs an independent fix" | It does not — `pdf-generator.ts` re-renders the markdown report, so INT-006 covers it (assert by test). The **dashboard** PDF is the independent one | this document |
| "82 projects, 81 off" | 82 projects, **74** off / 8 on | reference-evidence §D3; re-confirmed live |

---

## 13. Approvals

| Role | Name | Signature | Date | Blocking condition |
|------|------|-----------|------|--------------------|
| Business Owner / Operator | Product Owner | | | §7 option selected |
| CISO | conductor-kernel:ciso | | | §7 adjudicated; D2 reviewed; host-bridge architecture accepted (A-002) |
| Architect | conductor-architect | | | Every `file:line` re-confirmed; all 49 REQ + 12 INT decomposed into specs |
| QA Lead | conductor-qa | | | §6 proof scan executed; MUST-FIND 5/5; AC-001…012 pass |
| Critic | conductor-kernel:critic | | | No requirement satisfiable by a stub; no gap between BRD and specs |

**This document is not Approved while §7 remains unadjudicated.** Workstreams 2–5 and §3.7 are
independent of §7 and may proceed under operator direction; Workstream 1 additionally requires
A-002 resolved.

---

# Appendix Z — Amendment 1 (2026-07-29, post-critic-gate, coordinator-directed)

Authority: coordinator directive after independent first-hand re-verification. Every figure below was
re-measured by the conductor against `codehardener-postgres-1`; the reconciling queries are in
`conductor-state.json.conductor_first_hand_verification`.

## Z.1 CR-02 is broader than §2 and AC-002 assume — coverage is fabricated for EVERY `llm-vuln-scan` row

Measured, all six rows that have ever existed:

```
   sid    | success | skipped |     skip_reason      | files_analyzed
 1bf8b13e | true    | false   | -                    | 633
 76806a1f | true    | false   | -                    | 633
 a32dc086 | true    | false   | -                    | 633
 c6dc5e8b | true    | false   | -                    | 634
 8959994d | true    | true    | llm_budget_exhausted | 633
 e31d7b88 | true    | true    | no_llm_api_key       | 630
$ select count(*) from findings where scanner='llm-vuln-scan';  -> 0
```

The earlier framing ("skipped analyzers report fabricated coverage") was too narrow. **All six rows
report `success: true`. All six report `filesAnalyzed` between 630 and 634. Zero findings have ever
been produced.** The four `skipped=false` rows are the more damaging case: they present as a genuine
semantic review of 633 files that legitimately found nothing. `filesAnalyzed` is synthetic on those
rows too — it is `inventory.totalFiles` supplied by `applyFileInventoryCounts`, never a count of
files the analyzer actually read.

**Normative consequence:** treat fabricated coverage as unconditional, not skip-conditional. The
guard at `pipeline.ts:738-739` is necessary but NOT sufficient — adding only a `skipped` guard would
still leave the four non-skipped rows reporting synthetic 633. The requirement is: **an analyzer that
does not itself measure and report a file count MUST NOT have one inferred on its behalf.** Absent
coverage must serialize as absent (`null`/omitted), never as a number, and must render as
"not measured", never as a count.

Note the docstring at `pipeline.ts:736-740` states the intent explicitly — to "infer how many files
the scanner WOULD HAVE analyzed". Inference is the defect. A security report must distinguish
*measured* from *would-have*.

## Z.2 AC-002 is REPLACED

**AC-002 (old, INVALID):** "`filesScanned > 0` for `llm-vuln-scan`" — passes on a completely unfixed
build, because the unfixed build reports 633.

**AC-002 (new, normative). All five clauses must hold:**

1. For every scanner row with `skipped = true`, `evidence.filesAnalyzed` MUST be absent or `null` —
   never a number. Asserted over the full historical shape set, including the two known rows
   `8959994d` (`llm_budget_exhausted`) and `e31d7b88` (`no_llm_api_key`).
2. For every scanner that does not itself report a measured file count, `filesAnalyzed` MUST be
   absent or `null` regardless of `skipped`. A unit test must prove `applyFileInventoryCounts`
   never synthesizes a count for `llm-*` scanners.
3. Any surface serializing coverage MUST distinguish absent from zero. `filesScanned: evidence.filesAnalyzed || 0`
   (`scans.controller.ts:119`) coerces absent to `0` and is therefore non-compliant.
4. On the pinned acceptance fixture, `llm-vuln-scan` MUST report a `filesAnalyzed` that equals the
   number of files the analyzer demonstrably read, and MUST produce `findings > 0`.
5. **Negative control:** the assertion suite MUST FAIL when executed against the pre-fix commit
   (`358c7258`). An AC that passes on the unfixed build is void by construction. CI must record the
   negative-control result, not merely the positive one.

## Z.3 Corrected statistic

Of the **106** scans scoring 1000, **102** had at least one skipped scanner. Total skips across those
106 scans is **3007**, so:
- mean **29.5** skipped scanners among the **102** scans that had any skips  <- **use this figure**
- mean 28.4 across all 106 (dilutes with the 4 genuinely-unskipped scans)
- max **52** skipped, in scan `2ca01572` (52 of 60 scanners, score 1000, `comprehensive`)

Any prose citing 28.4 without naming the 106 denominator is superseded.

## Z.4 New HARD DESIGN CONSTRAINT for Workstream 1 (binds under every OD-2 option)

Derived from the executed RCE reproduction (four arms, `claude` 2.1.220):

1. A host runner MUST NEVER set `cwd` inside a scan target, or inside any directory whose contents
   are untrusted. `cwd` is the confirmed execution vector — a target shipping only
   `.claude/settings.json` with a `SessionStart` hook ran a host command as the operator, with no
   tool call and no approval prompt.
2. A host runner MUST pass `--safe-mode`. Verified mitigation: identical fixture, marker absent.
3. A host runner MUST NOT expose an inbound listener. A host `127.0.0.1` listener is reachable from
   containers via `host.docker.internal` — reproduced from `codehardener-scanner-1` AND
   `codehardener-n8n-1`, and n8n executes user-authored workflows.
4. `--add-dir` is variadic and will consume a following positional prompt argument. Any wrapper MUST
   pass the prompt on stdin or place it before `--add-dir`.
5. `--add-dir` does NOT load a target's `CLAUDE.md` (verified negative). Do not rely on the opposite
   belief; the CISO's F-03 mechanism was refuted.

These constraints are not contingent on which OD-2 option the operator selects.

## Z.5 Scope of the approved increment

OD-3 APPROVED: ship **WS3 (exclusion narrowing) + WS4 (cross-artifact correlation)** plus the
**CR-02 coverage-fabrication fix** as one independent increment, ahead of the WS1 redesign.
Regression oracle: `reports/llm-scan-ab/`. The fixed prompt must still surface the CRITICAL that the
current prompt misses.

OD-1 and OD-2 remain with the operator. **Do NOT implement WS1. Do NOT change the
`llm_analysis_enabled` default.** WS1 *design* may proceed, assuming no inbound host listener.
