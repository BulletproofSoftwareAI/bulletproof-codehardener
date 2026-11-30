# REQ-SB-SEC-021 — `CLAUDE_CONFIG_DIR` isolation: DO NOT ADOPT, and what that leaves behind

**Status**: **DO NOT ADOPT — ratified, Product Owner, 2026-08-14**. Signed below.
This is a **conditional-did-not-fire disposition** (the third kind
alongside *satisfied* and *accepted residual* — see the README's note on `-029`/`S002`): the
requirement mandates adoption only if both of its clauses hold, one measurably does not, so the
requirement discharges **without** the control being built. The signature ratifies that reading and
accepts what not adopting leaves behind. Pre-committed in the INC-N architecture §3(d) precisely so
a DO-NOT-ADOPT outcome could not silently drop a MUST clause.

**Drafted**: 2026-08-14 · **Requirement**: `REQ-SB-SEC-021` · **Increment**: INC-N

## Requirement, verbatim

> `CLAUDE_CONFIG_DIR` isolation MUST be evaluated empirically; if it yields a clean config and
> transcript surface while retaining OAuth, it MUST be adopted.

Priority Must; acceptance *"Written evaluation recorded; if adopted, a test asserts the runner's
config dir is the dedicated one"*; CISO condition C-26 (`docs/BRD-scanner-blindness.md:597`).

## The evaluation — measured twice, on two CLI versions

Full method and controls: `docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md`.
The requirement is a **conjunction**; the results:

| Clause | 2.1.227 (2026-08-11) | 2.1.233 (2026-08-14, re-run) |
|---|---|---|
| Clean config and transcript surface | **YES** — redirect total, `~/.claude` untouched | **YES** — isolated dir gained `backups/ projects/ sessions/` |
| Retains OAuth | **NO** — `Not logged in` | **NO** — `Not logged in`, exit 0 |
| **Therefore adopt?** | **NO** | **NO** |

The confound was controlled both times: the full hardening flag set
(`--safe-mode --setting-sources user --strict-mcp-config`) **without** `CLAUDE_CONFIG_DIR`
authenticates (`CONTROL_OK`, both versions); `CLAUDE_CONFIG_DIR` alone breaks auth. The variable is
`CLAUDE_CONFIG_DIR`: the CLI resolves account linkage through the config directory even though the
OAuth secret itself lives in the login keychain. The 2.1.233 re-run matters because the
`REQ-SB-SEC-023` pin (established 2.1.227) had already drifted — the evidence below is current for
the installed CLI, not just the pinned one.

## The risk, concretely — what not adopting leaves behind

The runner shares `~/.claude` with the operator's own sessions. An attacker who achieves code
execution in the bridge's `claude` process can read and write the operator's real config, plugin
state, and transcripts — and writes **outside** `~/.claude/projects/<slug>` are unattributable
(operator sessions churn `~/.claude` continuously), so a tripwire over that remainder would fire on
ambient activity, get disabled, and be worse than no control.

That exposure is **not accepted here** — it is recorded, itemised, and signed (or refused) in
`REQ-SB-SEC-038.md`, which carries the pre-committed residual for the `~/.claude` remainder plus the
carve-out this same evaluation measured: `~/.claude/projects/<slug>` **is** attributable today and
gets a real tripwire. This record and that one are deliberately separate signatures: this one says
"the conditional did not fire, so the control was correctly not built"; that one says "and here is
the exposure that leaves, accepted or not".

## Why this disposition is right

Adopting despite the measurement would run the bridge unauthenticated — and `claude -p` **exits 0
when not logged in** (measured, both versions), so the failure mode is a silently dead LLM path, not
an outage. The requirement's own condition exists because adoption only makes sense if OAuth
survives; it does not.

## Compensating controls

| Control | Evidence |
|---|---|
| Neutral `mkdtemp` cwd per invocation — the config dir is shared, the working dir never is | `claude-bridge.mjs` `runClaude` |
| Bridge containment flag set, pinned by deep-equal | `EXPECTED_ARGV`, `claude-bridge.security.test.ts` |
| `~/.claude/projects/<slug>` tripwire (the attributable subtree) | `REQ-SB-SEC-038` carve-out; `REQ-SB-SEC-039` demands the same check |
| CLI version drift is detected, so "the CLI changed under the evaluation" is loud | `REQ-SB-SEC-023` TOFU pin, warn mode — already fired once (2.1.227 → 2.1.233) |

## What would change this

1. **A CLI release that decouples credential resolution from the config directory** — re-run the
   three-run matrix; if both clauses hold, adoption becomes mandatory again and
   `claude-bridge.security.test.ts:768` (which encodes today's pass-through) goes red on adoption.
2. **A `REQ-SB-SEC-023` pin change** — each re-pin is a new CLI under the evaluation; re-run before
   signing off the new version.
3. **API-key authentication for the bridge path** — OAuth retention stops being the binding clause.
4. **`REQ-SB-SEC-038`'s status changing** — the two records are coupled; if its residual is refused,
   this disposition's "recorded elsewhere" premise lapses.

## Review date

**On any `REQ-SB-SEC-023` pin change**, and otherwise **2026-11-14**.

## Operator signature

> I have read the evaluation and both measurements. I ratify DO NOT ADOPT: the requirement's
> conditional did not fire, `CLAUDE_CONFIG_DIR` is not set for the runner, and the adoption-side
> test is correctly not written. I understand the `~/.claude` exposure this leaves is dispositioned
> separately in `REQ-SB-SEC-038.md`.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — adopt isolation anyway and accept an unauthenticated bridge
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
instruction, after both measurement rounds (2.1.227 and the same-day 2.1.233 re-run, each with its
authenticated control) and the coupling to `REQ-SB-SEC-038` were presented and the operator selected
"SEC-021 (DO NOT ADOPT)" for signature. The decision is the operator's; the transcription is not a
substitute for it. Evidence re-verified at signing time: run 1 on 2.1.233 returned
`Not logged in · Please run /login` (exit 0) with the surface fully redirected; control A returned
`CONTROL_OK` authenticated.
