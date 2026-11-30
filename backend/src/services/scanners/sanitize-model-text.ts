/**
 * ─── REQ-SB-SEC-030 — THE CONTROL-CHARACTER STRIP AT THE MODEL-OUTPUT BOUNDARY ──
 *
 * "All model output MUST be schema-validated, length-capped, control-character-
 * stripped, and escaped for every renderer including the runner's raw stdout/stderr."
 *
 * THREE OF THOSE FOUR ALREADY EXISTED. Length caps: `cap()`/`MAX_FIELD_CHARS` in
 * llm-vuln-scan.ts. Redaction: `capRedacted`. Markdown escaping:
 * `escapeMarkdownField` + `collapseToCell` + `neutralizeFences`, hostile-tested.
 * The strip did not exist ANYWHERE, in any stage, on any path — `tag()` returned
 * `m[1].trim()` and an ESC byte the model emitted travelled unchanged into
 * `findings.title`, into `metadata.exploitScenario`, and out through six renderers.
 *
 * WHY THE PRODUCER AND NOT THE RENDERERS. Six surfaces render a finding, and they
 * do not agree on escaping — deliberately:
 *
 *   - markdown escapes (markdown-generator.ts:34), and is hostile-tested;
 *   - SARIF does NOT, and that is a RECORDED decision, not an oversight
 *     (sarif-generator.test.ts:652-653: "SARIF is JSON: applying
 *     `escapeMarkdownField` here would be cargo-cult — it would corrupt the value
 *     while defending nothing"; finding-anchors.ts:33-38 says the same);
 *   - the dashboard uses DOMPurify client-side;
 *   - the PDF (dashboard/src/lib/generate-scan-pdf.ts) has no escaper at all;
 *   - the CLI prints raw fields amid its own ANSI colour codes;
 *   - MCP returns raw DB columns to a client that renders them however it likes.
 *
 * There is NO renderer-side fix that reaches all six, and the two with no escaper
 * are the two with no test runner. But every one of them reads a value that passed
 * through THIS boundary first. A control byte removed here is removed from all six
 * at once, and it does not disturb any of the four escaping decisions above:
 * JSON-escaping stops a byte breaking the DOCUMENT; it does nothing whatsoever
 * about that byte reaching the TERMINAL that cats the document. The two controls
 * are complementary and this one is strictly upstream.
 *
 * WHAT THIS IS DEFENDING AGAINST, concretely:
 *   - CSI `ESC [ 2 J` + `ESC [ H` in a finding title clears the operator's terminal;
 *   - OSC `ESC ] 0 ; ... BEL` retitles their window, and OSC 52 writes their
 *     clipboard on terminals that honour it;
 *   - a bare CR overwrites the line just printed, so finding N can erase the
 *     rendering of finding N-1;
 *   - U+202E RIGHT-TO-LEFT OVERRIDE reverses the rendered order of everything
 *     after it, so a path can be made to display an extension it does not have
 *     (Trojan Source) — the CISO prompt-injection concern, and the reason the bidi
 *     class is in scope and not just the C0/C1 byte ranges;
 *   - U+200B/U+200D inside a token defeat `redactSecrets`' value-shape rules while
 *     rendering invisibly, which is why sanitisation must run BEFORE redaction.
 *
 * ─── ReDoS ────────────────────────────────────────────────────────────────────
 *
 * EVERY pattern below is a single non-overlapping character class under a
 * constant-bounded quantifier. There is no nesting, no alternation between classes
 * that can match the same character at the same position, and no backreference —
 * so each pattern is DFA-expressible and runs in O(n) with a constant factor
 * bounded by its largest quantifier (512). No input shape reaches super-linear
 * backtracking. This matters because the input is MODEL-AUTHORED text inside the
 * scan worker, and the model can be persuaded by a prompt-injected source file to
 * echo any string at all.
 *
 * ─── Every pattern is written with \u / \x escapes, and that is deliberate ─────
 *
 * The first cut of this file spelled the bidi and C1 characters LITERALLY inside
 * their character classes. It worked, and it made this module — the one whose job
 * is to remove Trojan Source characters — a file containing raw Trojan Source
 * characters, invisible in every editor and every diff, in a repository that scans
 * for exactly that. Escapes only. Do not paste literals back in.
 *
 * ─── This module has NO imports, deliberately ─────────────────────────────────
 *
 * Four stages call it (llm-vuln-scan, llm-triage, llm-patch, llm-threatmodel) and
 * two of them are on the redaction path. A leaf with no dependencies cannot
 * develop an import cycle with the stages it protects, and it can be unit-tested
 * without mocking a database, a logger or an env module.
 */

/**
 * Pass 1 — CSI sequences, INCLUDING their payload.
 *
 * BOTH INTRODUCERS. `ESC [` is the 7-bit form; U+009B is the single-character
 * 8-bit form, and a strip that knows only the first leaves the second fully
 * functional on any terminal in 8-bit mode. The two alternatives begin with
 * different characters, so the alternation is disjoint and adds no backtracking.
 *
 * The final byte is OPTIONAL so that a sequence truncated at end-of-string still
 * loses its introducer and parameters here, rather than leaving `[31m` behind as
 * literal text once pass 3 removes the bare ESC.
 */
const CSI_RE = /(?:\x1B\[|\u009B)[0-9;:<=>?]{0,32}[\x20-\x2F]{0,8}[\x40-\x7E]?/g;

/**
 * Pass 2 — OSC sequences, the remaining escape sequences, and a dangling ESC.
 *
 * OSC is `ESC ]` … terminated by BEL (\x07) or ST (`ESC \`). The body class
 * EXCLUDES both terminators and ESC, so a match cannot run past its own terminator
 * or swallow a following sequence; the terminator itself is optional so an
 * UNTERMINATED OSC — the interesting case, since it would otherwise consume the
 * rest of the operator's line — is still removed.
 *
 * `\x1B[\x20-\x2F]{0,4}[\x30-\x7E]` is the general two-or-more-byte escape:
 * optional intermediate bytes then a final byte. It has to be this wide — the
 * first cut used `[@-Z\\-_]`, which covers the Fe escapes but NOT `ESC c` (RIS,
 * full terminal reset) or `ESC 7`/`ESC 8`, because those finals are lowercase and
 * numeric. The intermediate and final ranges do not overlap, so there is still no
 * ambiguity to backtrack over.
 *
 * The trailing bare `\x1B` catches an ESC that introduces nothing.
 */
const OSC_RE = /\x1B\][^\x07\x1B]{0,512}(?:\x07|\x1B\\)?|\x1B[\x20-\x2F]{0,4}[\x30-\x7E]|\x1B/g;

/**
 * Pass 3 — bare C0 and C1 control characters.
 *
 * KEPT: \x09 (tab) and \x0A (newline). They are legitimate content in a
 * description, an exploit scenario and a patch diff, and every consumer already
 * handles them (markdown's `collapseToCell` folds newlines for table cells; the
 * PDF's `splitTextToSize` wraps them).
 *
 * REMOVED, and worth naming because it reads like an oversight and is not: \x0D
 * (carriage return). A CR is not whitespace on a terminal, it is a
 * cursor-to-column-zero primitive — one CR lets a finding overwrite the line
 * printed before it. CRLF input therefore normalises to LF, which is what all six
 * surfaces want anyway. The range is \x0B-\x1F precisely so \x0D is inside it.
 *
 * \x7F (DEL) and the whole C1 range \x80-\x9F are removed: C1 is where the 8-bit
 * forms of the escape sequences live, and no C1 byte is ever legitimate content in
 * UTF-8 text.
 */
const CONTROL_RE = /[\x00-\x08\x0B-\x1F\x7F-\x9F]/g;

/**
 * Pass 4 — bidi overrides and zero-width / invisible formatting characters.
 *
 * THE CLASS THE CISO ASKED FOR, and the one a C0/C1 strip alone would miss
 * entirely because every character here is a perfectly ordinary printable
 * codepoint as far as any byte-range check is concerned.
 *
 *   U+061C          ARABIC LETTER MARK
 *   U+180E          MONGOLIAN VOWEL SEPARATOR (zero-width in practice)
 *   U+200B-U+200F   ZWSP, ZWNJ, ZWJ, LRM, RLM
 *   U+202A-U+202E   LRE, RLE, PDF, LRO, RLO      <- the Trojan Source overrides
 *   U+2060-U+2064   word joiner, invisible operators
 *   U+2066-U+2069   LRI, RLI, FSI, PDI           <- the isolate form of the same attack
 *   U+FEFF          ZWNBSP / BOM
 *
 * U+2065 is unassigned and is deliberately left out of the range rather than
 * swept in, so this class says exactly what it means.
 */
const INVISIBLE_RE =
  /[\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;

/**
 * Strip control characters, ANSI escape sequences and bidi/zero-width overrides
 * from one model-authored string. Pure; never throws; returns `''` for nullish.
 *
 * ORDER IS LOAD-BEARING AND IS ASSERTED IN THE TESTS. Sequences (passes 1-2) must
 * go before bare controls (pass 3): strip the bare ESC first and `[31m` survives
 * as literal text in the operator's finding title — the byte is gone, the garbage
 * remains, and a test that only looked for a stray ESC passes anyway.
 *
 * NOT DONE HERE, deliberately: length capping (the callers own their own bounds —
 * `MAX_FIELD_CHARS` differs per stage, and is 20000 for a patch diff), redaction
 * (`redactSecrets` is a separate control with its own ordering rule), and renderer
 * escaping (see the header: the six renderers do not agree, and must not be made
 * to).
 */
export function sanitizeModelText(s: string | null | undefined): string {
  if (!s) return '';
  return s
    .replace(CSI_RE, '')
    .replace(OSC_RE, '')
    .replace(CONTROL_RE, '')
    .replace(INVISIBLE_RE, '');
}

/**
 * True when `sanitizeModelText` would change the input — i.e. the string carries
 * at least one character this module removes.
 *
 * Exists for the ASSERTIONS, not for the production path: a test that says "the
 * parsed title is clean" is only meaningful next to one that says "the fixture
 * that produced it was dirty". Without this, a fixture that lost its escape bytes
 * to an editor or a copy-paste would make the whole suite vacuously green.
 */
export function hasUnsafeControlChars(s: string | null | undefined): boolean {
  if (!s) return false;
  return sanitizeModelText(s) !== s;
}
