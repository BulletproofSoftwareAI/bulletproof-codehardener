# REQ-SB-SEC-019 — config isolation and subscription auth are not simultaneously achievable

**Status**: **ACCEPTED — Product Owner, 2026-08-11** (measured on 2.1.227). Held once at presentation;
the hold was resolved the same day — see below.
**Drafted**: 2026-08-10 · **Requirement**: `REQ-SB-SEC-019` · **Increment**: INC-N

> **HELD 2026-08-11, HOLD RESOLVED THE SAME DAY.** Presented for signature and declined *for now*, on
> the grounds that `REQ-SB-SEC-021`'s empirical `CLAUDE_CONFIG_DIR` evaluation — revival condition 2
> below — had not been performed and could retire this record entirely.
>
> **It was then performed, and it does not.**
> `docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md`: `CLAUDE_CONFIG_DIR` yields a
> **totally clean** surface but **loses OAuth** (`Not logged in · Please run /login`). Controlled
> against the obvious confound — the hardening flags authenticate fine without it (control A), and it
> fails auth with no flags at all (control B) — so the variable is `CLAUDE_CONFIG_DIR` itself.
> Keychain-backed credentials did not save it: the CLI resolves account linkage through
> `.claude.json`.
>
> The limitation this record describes is therefore **measured, not asserted**, and the requirement's
> conditional ("if it yields a clean surface *while retaining OAuth*, it MUST be adopted") did not
> fire. The record returns for signature substantially as drafted.
>
> Also noted at presentation time: `REQ-SB-SEC-023`'s version pin is code-complete but **NOT ARMED**
> in the deployed configuration — the running bridge logs
> `(UNPINNED — set CLAUDE_BRIDGE_EXPECTED_VERSION)`. Revival condition 1 below is therefore not
> currently detectable.

## Requirement, verbatim

> `--bare` MUST NOT be used, because it forces API-key auth and never reads OAuth or keychain —
> violating the envelope's no-metered-key limit. The resulting limitation (full config isolation and
> subscription auth are not simultaneously achievable on CLI 2.1.220) MUST be recorded as accepted
> residual risk.

## The prohibition is satisfied — this record is about the *consequence*

`--bare` appears **nowhere** in `scripts/` or `backend/src` (verified 2026-08-10, non-test paths).
The MUST NOT holds. What needs recording is what obeying it costs.

## The risk, concretely

Because the CLI must read the operator's real OAuth/keychain credentials to use the subscription, it
also reads the operator's real configuration surface. The bridge cannot hand `claude` a completely
empty world and still authenticate as the subscriber.

**An attacker who can write to the operator's own user-level Claude configuration influences what
the bridge's child process does** — not via the scan target (that is CR-03, blocked by cwd
neutrality and `--setting-sources user`), but via `~/.claude` itself.

The exposure is narrower than it was:

- `--setting-sources user` already excludes project- and local-scope settings, so a scan target
  cannot contribute.
- INC-I added `--disable-slash-commands`, so commands defined in user settings cannot be invoked by
  prompt text.
- INC-I paired `--strict-mcp-config` with an **empty** MCP config, so user-configured MCP servers
  are not reachable.
- `--tools ''` plus `--disallowedTools` removes the built-in tool surface.

What remains is the residue of user-scope configuration that none of those flags neutralise, on a
process that must read `$HOME` to authenticate at all.

## Why it is accepted

The alternative is `--bare`, which the envelope prohibits outright: it forces API-key auth, which is
the metered transport this entire workstream exists to eliminate. Accepting a narrow configuration
surface is strictly better than reintroducing metered billing as the scan transport.

There is no third option on the CLI as it exists. **Full isolation and subscription auth are
mutually exclusive**, which is the limitation the requirement asks to be recorded rather than
papered over.

## What would change this

1. **A CLI release that separates credential loading from configuration loading.** The requirement
   pins CLI **2.1.220**; the bridge observed **2.1.227** on 2026-08-10 — it auto-updated during a
   single working session. **This limitation has not been re-verified against 2.1.227.**
2. ~~**`REQ-SB-SEC-021`'s empirical `CLAUDE_CONFIG_DIR` evaluation.**~~ **PERFORMED 2026-08-11 —
   DO NOT ADOPT.** This condition is spent: a separate config dir gives a clean surface but loses
   OAuth, so it cannot retire this residual. It revives only if a future CLI decouples credential
   resolution from the config directory, which is condition 1.
3. An operator-writable `~/.claude` becoming reachable by an untrusted party.

## Review date

**Immediately after `REQ-SB-SEC-021`'s evaluation**, which is the work that would retire this. Failing
that, **2026-11-10**.

## Operator signature

> I accept that the bridge's child process reads my user-scope Claude configuration, because the
> only alternative on this CLI reintroduces the metered API key the envelope forbids. I acknowledge
> that the requirement pins CLI 2.1.220 and the limitation has now been **measured on 2.1.227**
> (`REQ-SB-SEC-021` evaluation, 2026-08-11), where full config isolation and subscription auth are
> confirmed mutually exclusive. I further acknowledge that `REQ-SB-SEC-023`'s version pin is
> **not armed** in the deployed configuration, so revival condition 1 is not currently detectable.

```
Name:      Product Owner

Date:      2026-08-11

Accepted:  [x] yes    [ ] no — run REQ-SB-SEC-021's evaluation first
```

**How this signature was taken**: recorded by Claude on 2026-08-11 at the operator's explicit
instruction. The record was presented once and **HELD** by the operator pending `REQ-SB-SEC-021`'s
evaluation, which was then run; it returned DO NOT ADOPT, so the record was re-presented with
measured rather than asserted support and accepted. The decision is the operator's.

**Offered and declined at signing**: arming `CLAUDE_BRIDGE_EXPECTED_VERSION` to make revival
condition 1 detectable. The operator selected plain acceptance, having been told the trade — on a
version mismatch the bridge REFUSES TO START, so a CLI auto-update becomes an outage until the pin is
bumped. The pin remains unarmed **by choice**, not by oversight.
