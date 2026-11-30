# REQ-SB-SEC-003 — credential-scoped, not network-scoped

**Status**: **ACCEPTED (split) — Product Owner, 2026-08-14**. Signed below.
A **split disposition**: the requirement's named threat is closed
in code; its literal "MUST NOT be able to reach" is not achievable on this transport.
**Drafted**: 2026-08-11 · **Requirement**: `REQ-SB-SEC-003` · **Increment**: INC-N

## Requirement, verbatim

> Services other than `scanner` MUST NOT be able to reach the bridge. `n8n` in particular executes
> user-authored workflows on the same network.

Acceptance: *"Negative test naming `n8n`, `dashboard`, `backend`, `postgres`: each fails to reach the
socket."*

## What was done

| | |
|---|---|
| `backend`'s bridge token mount and `CLAUDE_BRIDGE_TOKEN_FILE` | **REMOVED** |
| `CLAUDE_BRIDGE_HMAC_KEY_FILE` + mount | added to **`scanner` only** |
| Services declaring any bridge credential | **exactly one — `scanner`** |
| `n8n`, `dashboard`, `postgres` | never had one |

`backend` retains `CLAUDE_BRIDGE_URL` deliberately — it signs `bridgeUrlConfigured` into
attestations, and deleting it would make the on-demand attestation path disagree with the worker path
about the same scan. It knows a bridge exists and cannot authenticate to it.

That `backend` never needed the credential is not an assumption: `createScanWorker()` is called only
in `worker.ts`, which is `Dockerfile.scanner`'s CMD; `backend` runs `dist/index.js`, and no route or
controller imports `llm-agent`, `llm-verifier` or `claude-bridge-client`.

## Verified live, 2026-08-11 — not only in tests

Deployed bridge-first (a new bridge with a stale scanner is a loud 401; the reverse is a silent
fail-open, because an old bridge ignores unknown headers and returns 200):

| Check | Result |
|---|---|
| Bridge restarted, HMAC key minted | pid 77320, `~/.claude/bridge/hmac-key` `0600` |
| UNSIGNED request to the live bridge | `401` — was `200` before this change |
| Correctly signed request | `200 {"ok":true,"text":"HMAC_OK\n"}` |
| `scanner` container credentials | `token` **and** `hmac-key`, both `0600` |
| `backend` container credentials | `/run/claude-bridge/` **does not exist** |
| `scanner` real client | `bridgeConfigured: true`, `bridgeComplete -> "CONTAINER_OK\n"` |
| `backend` real client | `bridgeConfigured: false`, refused: *"claude bridge not configured"* |

**The `bridgeUrlConfigured` divergence is now demonstrated rather than predicted.** In `backend`,
`bridgeConfigured()` returns **false** while `CLAUDE_BRIDGE_URL` is set — so the attested field is
**true** in a container where the capability check is false. That is exactly the collision R-4's
rename exists to make legible, and it is why the field is named for the environment it measures
rather than for the transport a scan used.

## Why the literal clause is NOT met

**Under Docker Desktop NAT, every container presents to the host as the same gateway address.** There
is no source identity to key a network rule on. `backend`, `n8n`, `dashboard` and `postgres` retain
full TCP reachability to `host.docker.internal:7010` and receive a `401`.

So reachability is **credential-scoped, not network-scoped**. The acceptance criterion's noun —
"fails to reach **the socket**" — is inherited from `REQ-SB-SEC-001`, the unix-domain-socket bridge,
which was **not adopted because it was measured infeasible**: a host UDS bind-mounted into a container
is *"visible but NOT connectable — `ConnectionRefusedError [Errno 111]`"*
(`docs/analysis/phase1-critic-gate.md:126`). CISO control C-05, which prohibited the alternatives that
work, was waived by the operator on 2026-07-31 (`claude-bridge.mjs:36-40`).

**This record exists because of a consistency failure caught by review.** `REQ-SB-SEC-002`'s
peer-credential clause and this requirement's "socket" noun die of the *identical* unadopted
`REQ-SB-SEC-001` premise. The architecture plan gave the first a signed disposition record and the
second a sentence in a completion note. Same premise, two treatments, is not defensible — the
convention exists so that "a requirement silently marked PASS on the strength of a control that was
never built" is impossible.

## The residual, stated plainly

**Any container that obtains the bearer token can reach the bridge and spawn `claude` on the host.**

- The token is **static, long-lived, and host-mounted**. There is no rotation on a schedule; rotating
  means stopping the bridge, deleting the file, restarting, then restarting the stack.
- `n8n` runs user-authored workflows and can make outbound HTTP to `host.docker.internal`.
- **Nothing in this increment bounds token leakage.** A token that reaches a scan result, a log, or an
  LLM prompt is a token any container can use.
- The second HMAC secret (operator ruling R-1) closes **log capture** — a captured request yields the
  bearer and one signature but not the signing key. It does **not** close a read of the key file.

## Why it is accepted

The requirement's *named* threat is closed: `n8n` holds no credential, and the sentence singles it out
for exactly that reason. What remains is a gap between the threat the requirement describes and the
literal wording it was given, on a transport whose intended mechanism was measured non-functional.

The alternative that would close it properly is **mTLS with a client certificate mounted only into
`scanner`** — attested caller identity over TCP. It was presented at ruling R-1 alongside the
two-secret option, with its stronger properties stated, and **declined on cost** for a single-tenant
developer workstation. That trade is recorded in
[`NFR-SB-S002`](./NFR-SB-S002.md) and is the same decision, seen from the other side.

## What would change this

1. **A hosted or multi-tenant deployment** — "every container is ours" stops being true.
2. **Any container running third-party or user-authored code gaining the token**, by mount or by leak.
3. **mTLS or per-service credentials being adopted** — this record closes.
4. **A transport that carries source identity** (UDS becoming workable, or a dedicated network with
   host-firewall rules keyed on it) — the literal clause becomes achievable and binding.

## Review date

**On any change to the bridge transport or the compose network topology**, and otherwise
**2026-11-11**.

## Operator signature

> I accept that `REQ-SB-SEC-003` is discharged by CREDENTIAL scope rather than NETWORK scope: only
> `scanner` holds bridge credentials, while `backend`, `n8n`, `dashboard` and `postgres` retain TCP
> reachability and receive a 401, because Docker Desktop NAT presents every container identically to
> the host. I understand the residual is that any container obtaining the token can spawn `claude` on
> my machine, that the token is static and long-lived, and that nothing in this increment bounds its
> leakage.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — record the network-scope gap as a live failure instead
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
instruction, after the credential-vs-network scope split, the static-token residual, and the
declined-mTLS trade were presented and the operator selected "SEC-003 (bridge reachability, split)"
for signature. The decision is the operator's; the transcription is not a substitute for it.
Evidence re-verified at signing time: `backend` container has no `/run/claude-bridge`; `scanner`
holds `token` and `hmac-key`, both `0600` (mounted 2026-08-12); host key
`~/.claude/bridge/hmac-key` present, `0600`.
