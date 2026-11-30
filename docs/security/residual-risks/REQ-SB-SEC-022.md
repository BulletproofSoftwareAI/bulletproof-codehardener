# REQ-SB-SEC-022 — no dedicated non-operator OS user for the runner

**Status**: **ACCEPTED — Product Owner, 2026-08-11**. Signed below (see the convention).
**Drafted**: 2026-08-10 · **Requirement**: `REQ-SB-SEC-022` · **Increment**: INC-N

## Requirement, verbatim

> A dedicated non-operator OS user MUST be used for the runner in any deployment where a scan target
> is not operator-owned. For the single-tenant dev workstation it is strongly recommended; omission
> MUST be recorded as accepted residual risk with an operator signature.

## The risk, concretely

The bridge runs as the operator's own login account — verified 2026-08-10 (pid 46012) and **re-verified 2026-08-11 after
the `/health` fix restarted the agent (pid 79329)**, `ps -o user=`. It executes `claude -p` with that
user's credentials, driven by text assembled from scan targets.

**An attacker who achieves code execution in the `claude` process gets the operator's whole account**:
`~/.ssh`, the Claude credentials, every repository under `~/Code`, the keychain, and anything else
the operator's own login account can reach. A dedicated user would bound that to the runner's own home.

This is not theoretical for this codebase. **CR-03 was confirmed by execution, twice**: a scan target
containing only `.claude/settings.json` with a `hooks.SessionStart` entry executed a host command as
the operator, with no tool call and no model involvement. The controls that block it are measured
and layered — but the blast radius *if they fail* is set entirely by which user the process runs as,
and nothing in INC-I or INC-N changed that.

## Why it is accepted

Single-tenant developer workstation, scanning the operator's own code. The `REQ-SB-072`
characterisation measured it: **all 26 projects that reached the LLM path belong to two development
accounts** (`dev@codehardener.local`, `dev@bulletproof.local`), and the entire user table is six
development identities. There is no third-party scan target on this instance today.

A dedicated OS user costs a separate Claude authentication (the subscription is tied to a user
account), a second `~/.claude`, launchd running as that user, and file-permission plumbing for the
token and audit paths. On a machine where the scan targets and the operator are the same person, it
buys separation between two things that are not actually separate.

**The honest framing**: this is accepted because of *who owns the code being scanned*, not because
the control is unnecessary. The moment that premise changes, so does the answer.

## Compensating controls

| Control | Evidence |
|---|---|
| Never runs as root, and refuses under `sudo` | `claude-bridge.mjs` `assertSafeExecutionContext()` (INC-I, SEC-020) |
| Refuses if `$HOME` is inside `LOCAL_CODE_DIR`, or `LOCAL_CODE_DIR` contains `.ssh` | same, INC-N ruling 2026-08-10 |
| CWD is never scan-derived — a fresh `mkdtemp` per call, and for the version probe | `runClaude`, `verifyClaudeVersion` |
| `--safe-mode`, `--setting-sources user`, `--tools ''`, `--disallowedTools`, empty MCP config | argv, pinned by `EXPECTED_ARGV` deep-equal |
| Loopback-only bind plus bearer token, with auth **before** route dispatch | `HOST = '127.0.0.1'`, `authOk`. Strengthened 2026-08-11 (`f1871be3`): the gate used to sit below the route checks, so `GET /health` answered any container unauthenticated with the host binary path. Loopback is not single-tenant — every container resolves `host.docker.internal`. |
| Every invocation audited | `~/.claude-bridge/audit.jsonl`, SEC-037 |

Layered and measured — but all of them are *prevention*. None of them **contains** a failure, which
is precisely what a dedicated user would do.

## What would change this

Acceptance **lapses immediately** on any of:

1. **A scan target that is not operator-owned.** The requirement's own trigger. Includes scanning a
   client repository, an open-source project, or anything a third party can write to.
2. **A second human using this instance.** "Single-tenant" is load-bearing.
3. **Any hosted or multi-user deployment.** `REQ-SB-072`'s scope limit says the same thing about its
   disclosure conclusion.
4. **A confirmed bypass of any CR-03 control.** If prevention is shown to fail, containment stops
   being optional.

## Review date

**2026-11-10** (three months), or immediately on any trigger above.

## Operator signature

> I have read the risk above. I accept that the bridge runs as my own user account, and that a
> compromise of the `claude` process would therefore reach everything that account can reach. I
> confirm this instance is single-tenant and that all scan targets are my own.

```
Name:      Product Owner

Date:      2026-08-11

Accepted:  [x] yes    [ ] no — implement a dedicated runner user
```

**How this signature was taken**: recorded by Claude on 2026-08-11 at the operator's explicit
instruction, after the risk, the compensating controls, the "prevention, not containment" limitation
and the four lapse triggers were presented and the operator selected "Accept — record my signature".
The decision is the operator's; the transcription is not a substitute for it. Evidence re-verified at
signing time: bridge running as the operator's own login account, pid 79329.
