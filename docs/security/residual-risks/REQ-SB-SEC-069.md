# REQ-SB-SEC-069 — heredoc redaction: the four disclosed pass-through classes

**Status**: **ACCEPTED — Product Owner, 2026-08-14**. Signed below.
An **accepted-residual** record for the redaction boundary the
code already discloses. The requirement's core — valid POSIX `cat << EOF` recognised via a
disambiguator, not a laxer regex — is **satisfied and tested**. What this record makes signable is
the frozen residual corpus around it: four input classes that pass through unredacted, each kept
open because its obvious fix was **tried or derived and measured to cause the worse failure**
(over-redaction = scanner blindness produced by the anti-blindness control).

**Drafted**: 2026-08-14 · **Requirement**: `REQ-SB-SEC-069` · **Increment**: INC-N

## Requirement, verbatim

> (`docs/BRD-scanner-blindness.md`, REQ-SB-SEC-069): whitespace-separated heredoc forms must be
> recognised without re-opening the R3-5 false-arm — "needs a disambiguator, not a laxer regex".

Satisfied by the positional terminator index in `llm-agent.ts` `redactMultilineBlocks`
(built once per pass — the R4-1 quadratic cost is not reintroduced; scaling asserted in
`inc1-round3-multiline.test.ts`).

## The residual classes, and why each stays open

All four are **asserted, not silent** — the FROZEN CORPUS block in
`inc1-round3-multiline.test.ts` fails if any of them starts redacting, forcing a conscious
disclosure update rather than a silent boundary shift.

| # | Class | Why its fix was refused |
|---|---|---|
| 1 | Bare lowercase tag: `cat <<eof` | A bare lowercase token is indistinguishable from an ordinary identifier; admitting it arms shift-expressions and generics repo-wide. Quoted lowercase (`<<'eof'`) IS recognised. |
| 2 | No secret-ish key anywhere on the opening line | With neither a key nor a shaped value there is no signal at all; redacting keyless heredocs redacts every shell tutorial. |
| 3 | Space-indented closer for a spaced opener (`cat <<- EOF` … `␣␣EOF`) | Space tolerance was granted once and **measured red**: `enum Kind {\n  TOKEN\n};` after `std::cerr << TOKEN << endl;` armed heredoc consumption and swallowed 3–4 lines of real source into `[REDACTED]` — the analyzer never saw that code and the scan read CLEAN. POSIX agrees with the refusal: `<<-` strips tabs only, so a space-indented closer does not close a real heredoc either. |
| 4 | Heredoc inside a space-indented markdown code block | Same mechanism as class 3 — every line carries the block's space indent, so no valid closer exists at column 0 or under tab rules. Realistic exposure: `redactSecrets` runs on `read_file` output, so documentation reproducing a credentialed heredoc example leaks it. Closing it needs an indent-context signal (e.g. markdown-aware de-indenting) that this pass does not have; adding one is a redaction design change that per project history (R3-5, R4-1, C-10) requires a CISO-gated design round, not a patch. |

## The risk, concretely

An attacker cannot *cause* these shapes to leak someone else's secret — the leak requires the
secret to already sit in one of these four shapes inside a file the direct-API agent loop reads.
The realized risk: a credential embedded in a lowercase-tagged, keyless, or space-indented heredoc
(class 4 being the likeliest: docs with embedded examples) is transmitted unredacted to
`api.anthropic.com` **on the direct-API transport only**. The default bridge transport gives the
model no file tools, so no file contents traverse it at all (`CLAUDE.md` REQ-SB-073 disclosure).

## Why it is accepted

The failure direction is chosen deliberately. Over-redaction here is not cosmetic — it was measured
to produce **scanner blindness**: real source replaced by `[REDACTED]` before analysis, findings
suppressed, scan reads CLEAN. A redaction control that hides code from the scanner is a worse
security outcome than a bounded, disclosed pass-through class on a non-default transport. Each
class's fix was refused on evidence, not effort (README rule 4 considered).

## Compensating controls

| Control | Evidence |
|---|---|
| The classes are pinned by failing-on-improvement assertions — the boundary cannot move silently in either direction | FROZEN CORPUS block, `inc1-round3-multiline.test.ts` |
| Default transport transmits no file contents at all | bridge transport, `CLAUDE.md` REQ-SB-073 §, `llm-agent.ts:1658` |
| Single-line redaction still applies to shaped values inside the leaked block | `redactedValueOrNull` pass |
| The abutting heredoc form fails CLOSED (unterminated → consume to EOF and redact) | `redactMultilineBlocks` design comment |

## What would change this

1. **A markdown/indent-context signal designed and CISO-gated** — closes class 4 (and most of 3).
2. **Multi-tenant or hosted deployment with direct-API transport** — the "operator's own docs" premise lapses.
3. **A measured leak of a real third-party credential through any class** — acceptance lapses,
   the design round stops being deferrable.
4. **The frozen-corpus assertions being deleted or weakened** — the disclosure this record relies
   on would be gone; the record lapses with it.

## Review date

**2026-11-14**, or immediately on any trigger above.

## Operator signature

> I accept the four disclosed heredoc pass-through classes as bounded residuals of the redaction
> boundary, chosen to avoid measured over-redaction (scanner blindness), effective only on the
> non-default direct-API transport, and pinned by assertions that fail if the boundary moves in
> either direction.

```
Name:      Product Owner

Date:      2026-08-14

Accepted:  [x] yes    [ ] no — commission the CISO-gated indent-context design round now
```

**How this signature was taken**: recorded by Claude on 2026-08-14 at the operator's explicit
approval of the drafted record, whose content consolidates the frozen-corpus disclosures already in
force. The decision is the operator's; the transcription is not a substitute for it. Evidence
re-verified at signing time: the frozen-corpus and REQ-SB-SEC-069 suites are green (65/65 in
`inc1-round3-multiline.test.ts`), so all four classes remain asserted-not-silent and the boundary
has not moved in either direction since drafting.
