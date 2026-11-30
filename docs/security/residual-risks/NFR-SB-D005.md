# NFR-SB-D005 — coverage determinism holds at or under the file cap, not above it

**Status**: **ACCEPTED — Product Owner, 2026-08-15**. Signed below. A **disclosed and accepted** gap:
the code comments and the acceptance suite state it plainly. Drafted 2026-08-15 during the INC-N
wave-7 pass, which found the requirement met below the cap and unmet above it, and withdrew a
prior comment that had called the gap technically impossible to close.

**Drafted**: 2026-08-15 · **Requirement**: `NFR-SB-D005` · **Increment**: INC-N

## Requirement, verbatim

> Coverage and skip data MUST be deterministic for a given scan input — no non-deterministic
> ordering or timing-dependent counts in persisted coverage.

Acceptance: *"Stable coverage record across repeat runs on an unchanged target"*; method
*"Repeat-run comparison"* (`docs/BRD-scanner-blindness.md:722`).

## What is met, and what is not

| Case | State |
|---|---|
| Target at or under `FILE_INVENTORY_LIMIT` | **MET.** Paths are sorted by code unit before persistence; repeat runs give identical paths and identical counts. Non-vacuously tested (`file-inventory-truncation.test.ts`; removing the sort fails 4 arms). |
| Target **above** the cap | **UNMET.** Which files land in the retained set is chosen by the filesystem walk order, so two runs of an unchanged over-cap target can retain different sets. |

## The risk, concretely

This is not confined to an in-memory list. For an over-cap target, `byExtension` / `byLanguage` are
tallies **of the filesystem-chosen set**, and they become the **persisted** `checksPerformed` /
`targetsAnalyzed` (`pipeline.ts:1281-1287`) — the exact noun the requirement names. Two scans of an
unchanged repository can therefore persist *different coverage records while reporting the same
`totalFiles`*, so an operator diffing the headline number sees nothing wrong.

No attacker is required. The realistic harm is an audit one: a coverage record that does not
reproduce cannot support "this scan covered X", which is what the determinism requirement exists to
make possible.

## Why it is not closed (and the honest correction)

The prior code comment claimed a deterministic truncated set was **NOT CLOSEABLE** and that bounded
enumeration and determinism were mutually exclusive. **That was false and has been withdrawn.** An
in-process sorted-DFS walk that stops at N is deterministic *without* enumerating the whole tree.
Per this directory's README rule 4, a residual dressed as a technical impossibility is worse than no
record at all.

The real reason it is not closed is a **trade**, stated as one:

- The cap is applied by the shell (`find … | head -${LIMIT + 1}`), so the process never sees a file
  past the cut.
- Inserting `| LC_ALL=C sort |` before `head` was rejected and conductor-ratified on 2026-08-07: the
  pipeline's exit status becomes `head`'s, so a died `sort` yields `{paths: [], status: 'ok'}` — a
  silent "target has no files", which is scanner blindness. It also blocks until EOF, enumerating
  the whole tree anyway.
- Replacing `find` with an in-process sorted walk **works**, but must reproduce the `-not -path`
  globs, `findExcludeArgs`, `-type f` symlink treatment and `2>/dev/null` unreadable-directory
  tolerance **exactly** — because that count is the corroboration ceiling every scanner's
  `filesAnalyzed` is checked against, and the number `gitleaks.ts` is hand-synced to. Trading a
  disclosed gap on over-cap targets for silent coverage-denominator drift on **all** targets is the
  worse trade, and it is a rewrite rather than a surgical change.

## Compensating controls

| Control | Evidence |
|---|---|
| Determinism at or under the cap is real and mutation-tested | `scan-target-files.ts` sort; `file-inventory-truncation.test.ts` |
| The set is sorted **before** the cut, so the retained set is a function of the walk rather than of arrival order within it | same suite |
| `totalFiles` is clamped to the limit and truncation is explicit, never silent | truncation-boundary arms |
| The gap is asserted, not assumed — an assertion fails if the behaviour changes in either direction | `RESIDUAL:` arm in the same suite |

## What would change this

1. **The cap being removed or raised past realistic target sizes** — the gap's whole scope is
   above it.
2. **An in-process sorted walk landing** (with the exclusion semantics reproduced and pinned) —
   this record closes.
3. **A coverage record cited in an audit or attestation dispute for an over-cap target** — the
   theoretical harm becomes a real one.
4. **Any change making `byExtension`/`byLanguage` load-bearing beyond reporting.**

## Review date

**2026-11-15**, or immediately on any trigger above.

## Operator signature

> I have read the gap above. I accept that for targets exceeding the file-inventory cap, the
> retained set — and therefore the persisted per-extension/per-language coverage tallies — is chosen
> by walk order and may differ between repeat runs of an unchanged target, while `totalFiles` stays
> stable. I accept that the closure is available but was declined as the worse trade.

```
Name:      Product Owner

Date:      2026-08-15

Accepted:  [x] yes    [ ] no — commission the in-process sorted walk instead
```

**How this signature was taken**: recorded by Claude on 2026-08-15 at the operator's explicit
instruction, after the four remaining unsigned records were walked through individually — the
over-cap non-determinism, the persisted-tally consequence, and the declined sorted-walk closure
were each presented — and the operator selected "Sign — accept", with "commission the in-process
sorted walk" presented as the alternative. The decision is the operator's; the transcription is
not a substitute for it. Evidence at signing time: branch `wip/inc-n-clause-closure-20260811` at
`e3917e3d`, suite green (1898 unit / 128 integration) per the 2026-08-15 session-restart handoff.
