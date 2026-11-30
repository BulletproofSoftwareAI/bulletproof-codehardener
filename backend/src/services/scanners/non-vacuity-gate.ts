/**
 * REQ-SB-078 — the non-vacuity gate (pipeline-level backstop).
 *
 * ── What it is for ──────────────────────────────────────────────────────────
 * A scanner that crashes and reports `success: true` with zero findings does
 * not merely fail to degrade the verdict — it *inflates* it. `types/index.ts:333`
 * already states the governing principle: **every skip must be LOUD and must
 * degrade the verdict.** A vacuous success violates that law more severely than
 * any skip does, because downstream it is indistinguishable from a clean scan.
 *
 * ── It is a BACKSTOP, not the primary control ───────────────────────────────
 * `runTool()`'s exit-code classifier is the primary control, and it reaches only
 * the four scanners converted in this increment. This gate is pipeline-level, so
 * it *reaches* the ~56 unconverted scanners — but reaching is not protecting: it
 * sees only the KNOWN degenerate shapes. A `catch` that synthesizes
 * `{"results":[],"errors":[]}` produces a populated envelope, passes the
 * predicate, and still reads as a clean scan. A diagnostic misrouted to stdout
 * is likewise invisible — `nuclei`'s `flag provided but not defined: -json`
 * fatal is 37 bytes of error text, and its `[WRN] Loading N unsigned templates`
 * line gives it a permanent 63-byte stdout floor, so NEITHER predicate can ever
 * fire on that scanner. Its template count off stderr is its only usable signal
 * (REQ-SB-075). Do not read this gate as closing the fabricated-frame class.
 */
import type { ScannerResult } from '../../types/index.js';

/**
 * Ruling Q35: the exact set of frames that carry no information about whether a
 * scan ran.
 *
 * **Closed set — do NOT extend it to "any JSON with no entries".** A tool that
 * returns `{"results":[]}` has told us it ran; a tool that returns `{}` has told
 * us nothing. The predicate tests the *frame*, not emptiness of findings —
 * findings-emptiness is already the gate's other condition, and conflating the
 * two turns "degenerate" into "empty-ish" and starts failing clean scans.
 */
export const DEGENERATE_FRAMES: ReadonlySet<string> = new Set([
  '', // empty, and — after `.trim()` — whitespace-only. Needs no separate entry.
  '{}',
  '[]',
  // DEFENCE IN DEPTH — no producer of this frame exists in the tree today.
  // Do NOT re-attach a citation to it. An earlier revision read
  // `restler.ts:84 fabricates exactly this`, which is false: the shell strips
  // the quotes before `echo` ever sees them, so `|| echo ""` yields a NEWLINE,
  // which trims to the '' member above. A tree-wide sweep found no other
  // producer. Kept because a JSON `""` is a real shape a future tool — or a
  // `JSON.stringify('')` — could emit; kept as a *prediction*, not a
  // *measurement*, and labelled so it can never be mistaken for one.
  '""',
  'null',
]);

/**
 * Is this the frame of a tool that told us nothing?
 *
 * `undefined` is deliberately NOT degenerate. Absent `rawOutput` is the D2 case
 * ({@link ABSENT_RAWOUTPUT_SCANNERS}) — "structurally emits nothing" — and
 * routing it here would make it indistinguishable from "emitted nothing this
 * run", which is the exact distinction D2 exists to preserve.
 */
export function isDegenerateFrame(raw: string | undefined): boolean {
  if (raw === undefined) return false; // ABSENT is the D2 case, not this one.
  return DEGENERATE_FRAMES.has(raw.trim());
}

/**
 * Scanners the gate does not fire on, because a degenerate frame is their
 * MEASURED correct clean output.
 *
 * This records a **measurement**, and it is kept strictly separate from
 * {@link VACUITY_EXEMPT}, which records a **ruling**. Merging them would let a
 * ruling be mistaken for a measurement, which is the one substitution this
 * separation exists to prevent.
 *
 * Adding an entry requires a cited in-container measurement of BOTH axes — what
 * the tool prints when clean, *and* what the scanner then assigns to
 * `rawOutput`. A scanner that substitutes a sentence on its clean path is
 * *safe*, not *exempt*, and does not belong here. Anything that fires without a
 * measured entry is **reported, not exempted** (rulings Q30/Q31/Q34).
 */
export const DEGENERATE_CLEAN: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  // Measured in `codehardener-scanner-1`, 2026-08-23:
  //   gitleaks detect --source /tmp/cleanB --report-format json
  //            --report-path /dev/stdout --no-banner --redact
  //   over a repo with no secrets -> exit 0, stdout `[]`, 3 B.
  // Re-measured 2026-11-13 with the argv gitleaks.ts now sends (`--report-path -`),
  // spawned from node as the worker does: same frame, `[]`, 3 B.
  // `gitleaks.ts:128` assigns bare `stdout`, so that frame reaches the gate
  // unmodified. A clean secrets scan is this tool's commonest correct outcome;
  // without this entry the gate would fail every clean repo.
  ['gitleaks', new Set(['[]'])],
  // Measured, same container and date:
  //   ruff check --output-format json .
  //   over clean Python -> exit 0, stdout `[]`, 2 B.
  // `ruff.ts:110` assigns bare `stdout` (`ruff.ts:69`'s `if (stdout.trim())`
  // lets `[]` fall through to it). Same shape as gitleaks.
  ['ruff', new Set(['[]'])],
  // Measured in `codehardener-scanner-1`, 2026-08-23, using the exact
  // `chromeLaunchConfig()` this increment writes (`pa11y.ts:62-67` —
  // `executablePath: /usr/bin/chromium`, `--no-sandbox`,
  // `--disable-dev-shm-usage`):
  //   pa11y file:///tmp/clean.html --reporter json --standard WCAG2AA
  //         --config <cfg>
  //   clean page     -> exit 0, stdout `[]`, 2 B
  //   page with an H37 violation -> exit 2, stdout 290 B of real findings
  //
  // Added AFTER the REQ-SB-076 conversion, by measurement, because the
  // conversion is what made this reachable: pa11y produced NOTHING at all
  // before it (Chromium sandbox death), so it had no clean frame to exempt.
  // Without this entry every clean accessibility scan reports
  // `vacuous_success` — a false positive on the commonest correct outcome,
  // which is precisely the harm this list exists to prevent.
  //
  // Exempting it costs nothing here, and that is NOT true of every entry:
  // `pa11y` is one of the four scanners CONVERTED to `runTool()`, so its
  // crash paths are caught by the exit-code classifier — the primary
  // control — and never depended on this backstop. `gitleaks` and `ruff`
  // are unconverted and rely on the gate alone, so their entries are the
  // load-bearing ones to re-examine if this list is ever revisited.
  ['pa11y', new Set(['[]'])],
]);

/**
 * Scanners exempted from the gate by RULING rather than by measurement.
 *
 * **It ships EMPTY, and the emptiness is a deliberate operator ruling (Q31,
 * confirmed Q34) — not an unfinished list.** Do not read it as a TODO and do not
 * fill it in.
 *
 * The architect pass proposed `spectral` as the sole exemption. It must not be
 * exempted: measured, `spectral lint --format json` over a clean OpenAPI 3.0
 * document exits **2** with **zero bytes stdout** and 151 bytes stderr
 * ("No ruleset has been found"), all of it destroyed by `spectral.ts:110`'s
 * `2>/dev/null || true`. Spectral is a dead scanner, and it is this gate's one
 * demonstrable true detection. Exempting it would have suppressed the only
 * thing the new control actually caught.
 *
 * The precedent, from ruling Q30: **let the gate fire, report only, do not
 * exempt.** A scanner that is broken stays broken — it just stops being
 * *silently* broken.
 */
export const VACUITY_EXEMPT: ReadonlySet<string> = new Set<string>([]);

/**
 * D2 — scanners that never populate `rawOutput` at all.
 *
 * Verified: zero `rawOutput` references in each of these files. Under a naive
 * gate they pass by *accident* — there is no output to be vacuous — so they are
 * enumerated here explicitly. An accidental pass and a justified pass must not
 * look identical in the source.
 *
 * This list is documentation and a test anchor, NOT a branch: absence is handled
 * by {@link isDegenerateFrame} returning `false` for `undefined`. It exists so
 * that "structurally cannot report output" stays distinguishable from "exempted
 * on purpose" ({@link VACUITY_EXEMPT}) and from "quietly broken".
 */
export const ABSENT_RAWOUTPUT_SCANNERS: readonly string[] = [
  'falco',     // runtime-security daemon driver; reports via its own event sink
  'flyway',    // migration runner; reports through parsed findings only
  'gatling',   // load-test harness; reports through parsed findings only
  'toxiproxy', // fault-injection driver; reports through parsed findings only
  'wiremock',  // mock-server driver; reports through parsed findings only
];

/**
 * Apply the gate to ONE scanner result.
 *
 * The conjunction, in full — all four conjuncts are required:
 *
 *   `success === true` AND `findings.length === 0`
 *     AND `isDegenerateFrame(rawOutput)` AND `skipped !== true`
 *
 * `skipped !== true` is load-bearing. It is the sole reason `spectral.ts:97`
 * (`rawOutput: ''` riding `skipped: true, skipReason: 'no_api_spec'`) stays
 * silent: that is a DECLARED skip, already loud in the existing vocabulary, and
 * firing on it would make the gate fail every project without an API spec. It
 * is also why that site has no detection at all and can only be removed by hand
 * — "out of scope, but the gate catches it" would be a false reassurance there.
 *
 * Returns the result UNCHANGED unless the gate fires. When it fires, the record
 * shape is operator ruling Q29's: `success: false` + `skipped: true` +
 * `skipReason: 'vacuous_success'`.
 */
export function applyNonVacuityGate(result: ScannerResult): ScannerResult {
  if (result.success !== true) return result;
  if (result.findings.length !== 0) return result;
  if (result.skipped === true) return result;
  if (!isDegenerateFrame(result.rawOutput)) return result;

  // Opt-outs are checked LAST so that a mis-scoped exemption cannot mask a
  // condition that would not have fired anyway, and so the two collections are
  // never consulted for a result the predicate already cleared.
  // Frame-SCOPED, not scanner-scoped. Each entry exempts only the exact frame
  // measured as that tool's legitimate clean output. Exempting the whole
  // scanner would also exempt shapes nobody measured — `pa11y`'s crash frame
  // is `{}` (`pa11y.ts:86`'s `cat ... || echo "{}"`) while its clean frame is
  // `[]`, and a scanner-level entry would silently swallow the first to
  // permit the second. That is the "accidental pass and justified pass look
  // identical" failure the D2 pattern forbids.
  if (DEGENERATE_CLEAN.get(result.scanner)?.has((result.rawOutput ?? '').trim())) return result;
  if (VACUITY_EXEMPT.has(result.scanner)) return result;

  const frame = JSON.stringify(result.rawOutput?.trim() ?? '');

  return {
    ...result,
    success: false,
    skipped: true,
    skipReason: 'vacuous_success',
    skipHint:
      'This analyzer reported a clean scan while emitting a frame that carries no evidence it '
      + 'ran at all. Treat the result as unknown, not as clean, and check the analyzer.',
    error:
      `${result.scanner} reported success with zero findings and a degenerate output frame `
      + `(${frame}). A frame that carries no information about whether the scan ran cannot `
      + 'support a clean verdict, so this result is reported as a coverage gap rather than as '
      + 'a pass.',
  };
}
