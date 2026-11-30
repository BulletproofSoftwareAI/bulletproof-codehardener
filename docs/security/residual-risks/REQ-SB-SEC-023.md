# REQ-SB-SEC-023 — CLI version pin: warn mode is the accepted shape of "fail loudly"

**Status**: **ACCEPTED — Product Owner, 2026-08-14**. Signed below.
An acceptance with one **narrow deviation**: the pin exists,
is armed, and has already caught real drift once — but on this deployment "drift MUST fail loudly"
is implemented as **warn-and-serve**, not refuse-to-start. Refusal remains the code default whenever
a pin is set; `warn` is an explicit per-deployment opt-down
(`CLAUDE_BRIDGE_VERSION_MODE=warn` in the launchd plist).

**Drafted**: 2026-08-14 · **Requirement**: `REQ-SB-SEC-023` · **Increment**: INC-N

## Requirement, verbatim

> The `claude` CLI version MUST be pinned and verified at runner startup; drift MUST fail loudly.
> This threat model MUST be re-run on any transport, flag-set or CLI major-version change.

Priority Must; acceptance *"Test: an unexpected `claude --version` fails startup. Doc: re-review
trigger recorded."*; CISO conditions C-44, C-45 (`docs/BRD-scanner-blindness.md:599`).

## What is satisfied outright

| Clause | Evidence |
|---|---|
| Pinned and verified at startup | TOFU pin `~/.claude-bridge/claude-version.pin` (0600), compared every start (`claude-bridge.mjs` `verifyClaudeVersion`) |
| Unexpected version fails startup (default) | `claude-bridge.security.test.ts` — *"a pinned version that does not match REFUSES to start"* |
| Probe runs in a neutral cwd | same suite, dedicated arm |
| Unpinned starts and says so | same suite — drift must not become an outage by default |
| Re-review trigger recorded | this record, and the pin warning text itself instructs re-running the threat model before re-pinning |

## The deviation, and its live history

This deployment runs `CLAUDE_BRIDGE_VERSION_MODE=warn`: on drift the bridge prints a prominent
warning — including that the CR-03/F-4 controls are of **UNVERIFIED status on the drifted build** —
and keeps serving.

The pin has already worked once, end to end:

| Date | Event |
|---|---|
| 2026-08-11 | Pin armed via TOFU at 2.1.227 (installer stopped shipping it unset) |
| by 2026-08-14 | CLI auto-updated to 2.1.233; every bridge start warned — drift was **detected**, which is precisely what the unarmed pin could not do |
| 2026-08-14 | Binding measurements re-run on 2.1.233 before re-pinning: `CLAUDE_CONFIG_DIR` still breaks OAuth (the `-021` DO-NOT-ADOPT basis holds) and the full hardening flag set still authenticates (`CONTROL_OK`) — see `REQ-SB-SEC-021.md` |
| 2026-08-14 | Operator ruled: **re-pin to 2.1.233, stay in warn mode**. Pin file updated, bridge restarted, startup log reads `claude version: 2.1.233 (Claude Code) (pinned, matches)` |

## The risk, concretely

An attacker cannot exploit warn mode directly — it changes no control. The exposure is temporal: a
CLI release that changes what `--safe-mode`, `--setting-sources user` or `--tools ''` mean would
leave the bridge **serving on an unverified build** for the window between the auto-update and the
operator acting on the warning. Under refuse mode that window is zero and the cost is an outage;
under warn mode the window is bounded by how often startup logs are read.

## Why it is accepted

The CLI auto-updates in the background — measured twice now (2.1.220 → 2.1.227 inside one session
on 2026-08-10; 2.1.227 → 2.1.233 by 2026-08-14). Refusal converts every background update into a
dead LLM path, and a control armed at the price of availability is a control that gets turned off.
Warn mode has now demonstrated the alternative: drift was caught, the measurements were re-run on
the new build, and the pin was consciously moved. That loop — detect, re-verify, re-pin — is the
requirement's intent, and it happened.

## Compensating controls

| Control | Evidence |
|---|---|
| The warning is loud and self-explanatory, naming the unverified controls | `claude-bridge.mjs` drift branch |
| Refuse remains the default for any armed pin; warn is an explicit opt-down | `CLAUDE_BRIDGE_VERSION_MODE` check |
| The re-pin discipline requires re-measurement first — exercised 2026-08-14 | `REQ-SB-SEC-021.md` re-run table |
| Every invocation is audited regardless of pin state | `~/.claude-bridge/audit.jsonl` (SEC-037) |

## What would change this

1. **A drift warning ignored across a re-review trigger** — if a transport, flag-set or
   major-version change ships and the pin is moved without re-measurement, warn mode has failed and
   refuse becomes mandatory.
2. **Any deployment that is not a single-operator workstation** — unattended servers have nobody
   reading startup logs; refuse mode there.
3. **A CLI major-version bump** (3.x) — the requirement's own re-run trigger, regardless of mode.
4. **The bridge gaining a second consumer** — the availability argument weakens as blast radius
   grows.

## Review date

**On every re-pin**, and otherwise **2026-11-14**.

## Operator signature

> I accept that on this workstation the version pin warns and serves rather than refusing to start,
> that the drifted-build window is bounded by my attention to the warning, and that the re-pin
> discipline — re-run the binding measurements, then move the pin — was followed for 2.1.233 and is
> required for every future re-pin.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — set CLAUDE_BRIDGE_VERSION_MODE=refuse and take the outage
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
approval, after the operator had earlier the same day selected "re-pin to 2.1.233, stay warn" from
the presented options (warn / refuse / leave-stale) with the temporal-window trade-off stated. The
decision is the operator's; the transcription is not a substitute for it. Evidence re-verified at
signing time: pin file reads `2.1.233 (Claude Code)`, live bridge (launchd pid 25731) startup log
reads `claude version: 2.1.233 (Claude Code) (pinned, matches)`.
