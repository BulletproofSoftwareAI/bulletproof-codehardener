# REQ-SB-SEC-014 — ratification of the measurement-harness spawn exemption

**Status**: **ACCEPTED — Product Owner, 2026-08-14**. Exemption ratified; signed below.
This record ratifies **one existing exemption** to a
repository-wide MUST control. It was demanded by the suite that enforces the control:
`inc-a-claude-exec-containment.test.ts` T-A2c was **red by design** until this record was signed or
the exemption withdrawn. The exemption had been in force since INC-A on the strength of a code
comment ("a judgement call … flagged for ratification") — this file exists so that judgement is a
signed human decision instead.

**Drafted**: 2026-08-14 · **Requirement**: `REQ-SB-SEC-014` · **Increment**: INC-N

## Requirement, verbatim

> Exactly one module may spawn the CLI process.

Priority Must; acceptance *"Static test (extends REQ-SB-015 to the host side)"*; CISO condition
C-16 (`docs/BRD-scanner-blindness.md:585`).

## The exemption being ratified

The static test exists and is repository-wide (`inc-a-claude-exec-containment.test.ts`). The one
sanctioned module is `scripts/claude-bridge.mjs`, allowlisted by path and held to its measured
mitigations by T-A2. But a **second** file also spawns the host binary and is exempted from the
`claude-binary-spawn` rule:

- `backend/src/services/scanners/claude-bridge.security.test.ts` — the measurement harness.

Read literally, "exactly one module" outlaws it. The narrow reading implemented by the exemption is
that an **env-gated, self-created, confinement-checked test fixture is not a product code path**:
the harness is the apparatus that *measures* the containment controls the requirement exists to
protect. Whether that reading is right is an operator call, not the suite's — which is why T-A2c
asserts only the conditional: *if* the exemption is in force, a signed decision must exist.

## The risk, concretely

The exemption is **by path**. An attacker (or a careless refactor) that lands code in
`claude-bridge.security.test.ts` inherits it: a spawn added to that file will not be flagged by the
repository-wide walk as an unsanctioned module. The file runs under `vitest` on a developer
machine, as the operator, with the operator's Claude credentials reachable — the same blast radius
`REQ-SB-SEC-022` records.

## Why it is accepted

Without the harness there is no measurement. CR-03 was **confirmed by execution** through this
apparatus, and the signed records in this directory (`-019`, `-021`, `-022`) cite runs it produced.
Withdrawing the exemption converts every "measured" claim in this directory back into an assertion.
The alternative — moving the spawns into `scripts/claude-bridge.mjs` — would put test scaffolding
inside the one sanctioned production spawner, widening the surface the allowlist protects.

## Compensating controls

The exemption is not unconditioned. The same suite that demands this record holds the harness to
three invariants (`inc-a-claude-exec-containment.test.ts` T-A2c span checks):

| Control | Evidence |
|---|---|
| No spawn in the file may pass the directory-add flag | span assertion, line ~609 |
| Ungated spawns are presence probes only — they must not set a `cwd` | span assertion, line ~614 |
| Gated hostile-`cwd` spawns must be immediately preceded by `assertFixtureConfined(…)` | span assertion, line ~623; guard at `claude-bridge.security.test.ts:265` |
| Real-CLI arms are opt-in: `RUN_CLAUDE_BRIDGE_TESTS === '1'` and `describe.skipIf(!REAL_CLI)` | `inc-a-claude-exec-containment.test.ts:603-605` |
| Fixtures are fresh `mkdtemp` directories, never scan targets | harness construction, asserted by confinement guard |

## What would change this

1. **A spawn in the harness that fails any span invariant** — the suite goes red on its own; the
   exemption does not cover it.
2. **Any additional file needing an exemption.** This record ratifies exactly one path. A second
   exempted module requires its own signed record; it does not ride this one.
3. **The requirement's text or C-16 changing.**
4. **The harness acquiring a production caller.** The "not a product code path" premise is
   load-bearing; if anything under `src/` imports it, the acceptance lapses.

## Review date

**2026-11-14**, or immediately on any trigger above.

## Operator signature

> I have read the exemption and the risk above. I ratify the narrow reading: the env-gated,
> confinement-checked measurement harness at
> `backend/src/services/scanners/claude-bridge.security.test.ts` may spawn the host CLI, held to the
> span invariants listed here, and `scripts/claude-bridge.mjs` remains the only sanctioned product
> spawner.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — withdraw the exemption and delete the harness spawns
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
instruction, after the exemption, its by-path inheritance risk, the five compensating span
invariants, and the four lapse triggers were presented and the operator selected
"SEC-014 (harness exemption)" for signature. The decision is the operator's; the transcription is
not a substitute for it. Evidence at signing time: T-A2c failing on exactly the blank-signature arm
(record present, file and requirement named, section present), 1747 other tests green.
