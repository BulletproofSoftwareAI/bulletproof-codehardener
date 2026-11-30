# REQ-SB-SEC-038 — post-scan tripwires: one clause carved out, one residual, two deferred

**Status**: **SPLIT — accepted Product Owner, 2026-08-14**. Signed below. A **four-way split**, not a
single verdict; not reportable as closed while `REQ-SB-SEC-018` is open.
**Drafted**: 2026-08-11 · **Requirement**: `REQ-SB-SEC-038` · **Increment**: INC-N

## Requirement, verbatim

> Automated tripwires MUST assert after every scan that the runner session wrote nothing to
> `~/.claude`, the global `CLAUDE.md`, `MEMORY.md`, the memory MCP, or the governance audit trail, and
> made no outbound connection other than to the pinned Anthropic endpoint. Violation = immediate stop
> + escalate per the envelope.

Acceptance: *"Test: an induced write/egress attempt is detected and escalates."*

## Why this is four dispositions and not one

The sentence lists five write targets and one egress condition. They do not share a fate, and a
single verdict would have to be wrong about most of them.

| Clause | Disposition |
|---|---|
| `~/.claude/projects/<slug>` | **IMPLEMENTABLE NOW** — carved out, see below |
| rest of `~/.claude` | **RESIDUAL** — unattributable, see below |
| global `CLAUDE.md`, `MEMORY.md` | **IMPLEMENTABLE** — belongs in the `-038` build |
| memory MCP | **DEFERRED TO `REQ-SB-SEC-018` (OPEN)** |
| governance audit trail | **BLOCKED ON `-021`** — folds into the `~/.claude` residual |
| egress to non-pinned endpoints | **IMPLEMENTABLE** — belongs in the `-038` build |

## The carve-out — `~/.claude/projects/<slug>` is attributable TODAY

The architecture plan originally deferred the **entire** `~/.claude` clause to `REQ-SB-SEC-021`, on
the argument that the operator's own Claude Code sessions write there continuously, so a before/after
diff fires on ambient activity and a tripwire with a near-100% false-positive rate gets disabled.

That argument is correct for `~/.claude` as a whole and **overbroad for this subtree**. Measured
2026-08-11 (`docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md`, control A):

```
~/.claude/projects: 204 -> 205 after one bridge-shaped invocation
new entry: -private-tmp-...-scratchpad-ctl-a3CN
```

Exactly one new directory, named from that invocation's cwd. The runner's cwd is a fresh
`mkdtempSync` per call (`claude-bridge.mjs:547`) and Claude Code slugs the projects directory from
cwd, so **the runner's slug is unmistakably its own** — the operator's concurrent sessions write
their own, differently-named, slugs.

`REQ-SB-SEC-039` (`BRD-scanner-blindness.md:630`) already demands exactly this test — *"no new file
appears under `~/.claude/projects` after a scan"* — so the repo's own requirement set treats it as
feasible. It is. This arm builds.

## The residual — the rest of `~/.claude`

**This is the CISO gate's C-7 DO-NOT-ADOPT branch firing.** It was pre-committed on 2026-08-11
*before* the `-021` measurement ran, precisely so that this outcome could not silently drop a MUST
clause.

`REQ-SB-SEC-021` returned **DO NOT ADOPT**: `CLAUDE_CONFIG_DIR` yields a totally clean surface but
loses OAuth, controlled against the obvious confound. So the runner shares `~/.claude` with the
operator, and there is no dedicated config directory to make its writes attributable.

**The risk, concretely.** An attacker who achieves execution in the `claude` child could write to
`~/.claude` — settings, plugin caches, agent definitions — and influence the operator's *own* later
sessions. A tripwire would be the detection for that. Outside the `projects/` subtree there is no
attribution, so the tripwire cannot be built without a false-positive rate that guarantees it gets
turned off.

**Why it is accepted.** The alternatives are all worse or unavailable:
- A dedicated config dir — **measured unavailable**, it breaks subscription auth.
- Per-PID filesystem attribution (`fs_usage`/DTrace) — needs root, which `REQ-SB-SEC-020` forbids.
- A whole-`~/.claude` diff — fires on the operator's own concurrent activity, near-100% false
  positives, gets disabled. A disabled control is worse than a recorded gap.
- A dedicated OS user — would give attribution, and is itself an accepted residual
  (`REQ-SB-SEC-022`, signed 2026-08-11) declined on cost.

**Compensating controls** (all preventive; none contains a failure):

| Control | Evidence |
|---|---|
| The `projects/` subtree IS asserted | this record's carve-out, `REQ-SB-SEC-039` |
| `--tools ''` + `--disallowedTools` remove the write surface | argv, pinned by `EXPECTED_ARGV` |
| cwd never scan-derived | `claude-bridge.mjs:547` |
| `--safe-mode`, `--setting-sources user` | argv; each independently blocked CR-03 |
| Egress arm | built under this requirement — a write via the memory MCP would surface there |

## The two deferrals

**Memory MCP → `REQ-SB-SEC-018`, which is OPEN.** Relabelled from the architecture plan's
"NOT APPLICABLE" on the CISO gate's C-8, and the relabel matters. The plan's reasoning was that
`--strict-mcp-config` with a zero-server config plus `--tools ''` means there is no MCP client to
write with, so a tripwire is vacuous. **That collapses detection into prevention.** A post-hoc
assertion exists precisely because it does not trust the ex-ante flags — and this repo already knows
those flags are not self-guaranteeing: `verifyClaudeVersion()` exists because CLI semantics drift
(`REQ-SB-SEC-023`), INC-Q recorded `--tools` as **last-wins** with an appended `--tools bash` silently
reopening F-4, and INC-I's R2 recorded that four of these flags had only ever been seen by a stub.

`NOT APPLICABLE` would extinguish the obligation. `DEFERRED TO -018 (OPEN)` does not. **`-038` is not
reportable as closed while `-018` is open.**

**Governance audit trail → blocked on `-021`.** The architecture plan had this both
`NOT APPLICABLE as written` *and* "fold into the `~/.claude` clause once -021 lands", which cannot
both be true. Resolved to the second: it is a filesystem write like any other, reachable by any
execution in the child (which inherits `HOME` and runs as the operator), and it inherits the same
attribution problem. It folds into the residual above.

## What would change this

1. **A dedicated runner OS user** — reverses `REQ-SB-SEC-022`'s acceptance and makes every write
   attributable by owner. This residual would close.
2. **A CLI that decouples credential resolution from the config directory** — `-021`'s condition 1;
   `CLAUDE_CONFIG_DIR` becomes adoptable and the attribution problem disappears.
3. **`REQ-SB-SEC-018` landing** — closes the memory-MCP deferral.
4. **A confirmed write to `~/.claude` traced to a scan** — prevention shown to have failed, and
   detection stops being optional at any false-positive rate.

## Review date

**On `-018` or `-021` status change**, and otherwise **2026-11-11**.

## Operator signature

> I accept that post-scan tripwires cover `~/.claude/projects`, the global `CLAUDE.md`/`MEMORY.md`,
> and egress — and that the remainder of `~/.claude`, including the governance audit trail, is
> recorded as an unattributable residual because `CLAUDE_CONFIG_DIR` was measured to break
> subscription auth and per-PID attribution needs root. I understand the memory-MCP clause is
> deferred to `REQ-SB-SEC-018`, which is open, and that `REQ-SB-SEC-038` is therefore not closed.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — record the ~/.claude clause as a live gap instead
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
instruction, after the four dispositions, the attribution argument for the `~/.claude` residual, and
the open `-018` deferral were presented and the operator selected "SEC-038 (4-way split)" for
signature. The decision is the operator's; the transcription is not a substitute for it. Evidence at
signing time: the coupled `REQ-SB-SEC-021` DO-NOT-ADOPT basis was re-measured the same day on CLI
2.1.233 with the verdict unchanged.
