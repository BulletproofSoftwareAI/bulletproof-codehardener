/**
 * ─── REQ-SB-SEC-030 — the strip's semantics, char class by char class ────────
 *
 * The per-surface hostile tests live in `model-output-boundary.test.ts`. THIS file
 * pins the primitive they all depend on, because a strip that is "mostly right" is
 * the failure mode that survives a surface test: a hostile fixture that happens to
 * use CSI passes even when OSC and the bidi class are unhandled. Three real bugs
 * in the first implementation were caught here and by nothing else — a missing
 * 8-bit CSI introducer, an `ESC c` (full terminal reset) that fell outside the
 * two-byte escape class, and a `\x0B-\x0C` range that accidentally spared CR.
 *
 * EVERY INVISIBLE CHARACTER IS BUILT WITH `u()`, NEVER PASTED. A test file about
 * Trojan Source characters that contains Trojan Source characters is unreadable in
 * review, undiffable, and would itself trip the scanner this repository ships.
 * `u(0x202e)` says what the fixture is; a pasted U+202E says nothing at all.
 */
import { describe, it, expect } from 'vitest';
import { sanitizeModelText, hasUnsafeControlChars } from './sanitize-model-text.js';

/** One codepoint, spelled out. See the file header for why nothing is pasted. */
const u = (cp: number): string => String.fromCodePoint(cp);

const ESC = u(0x1b);
const BEL = u(0x07);
/** U+009B — the single-character 8-bit CSI introducer. */
const C1_CSI = u(0x9b);
/** U+202E RIGHT-TO-LEFT OVERRIDE — the Trojan Source primitive. */
const RLO = u(0x202e);
/** U+200B ZERO WIDTH SPACE — the redaction-evasion primitive. */
const ZWSP = u(0x200b);

describe('REQ-SB-SEC-030 — sanitizeModelText: what is removed', () => {
  it('CSI sequences go WITH their payload, not just the ESC byte', () => {
    // The failure this pins: strip ESC alone and the operator's finding title
    // reads `[31mSQL injection[0m`. The byte is gone; the garbage is not.
    expect(sanitizeModelText(`${ESC}[31mSQL injection${ESC}[0m`)).toBe('SQL injection');
    expect(sanitizeModelText(`${ESC}[2J${ESC}[Hcleared your screen`)).toBe('cleared your screen');
    // Parameterised, with a private-use parameter byte.
    expect(sanitizeModelText(`${ESC}[38;2;255;0;0mred${ESC}[m`)).toBe('red');
    expect(sanitizeModelText(`${ESC}[?25lhidden cursor`)).toBe('hidden cursor');
  });

  it('the 8-bit C1 CSI introducer is stripped with its payload too', () => {
    // U+009B is CSI as a SINGLE character. A strip that only knows `ESC [` leaves
    // this fully functional on any terminal in 8-bit mode — and leaves `31m`
    // behind as visible garbage even after the C1 byte itself is removed. This
    // case failed the first implementation.
    expect(sanitizeModelText(`${C1_CSI}31mstill red`)).toBe('still red');
  });

  it('OSC sequences go, terminated by BEL, by ST, or not at all', () => {
    expect(sanitizeModelText(`${ESC}]0;retitled${BEL}after`)).toBe('after');
    expect(sanitizeModelText(`${ESC}]0;retitled${ESC}\\after`)).toBe('after');
    // Unterminated is the interesting case: on a real terminal it eats the rest
    // of the line. OSC 52 is the clipboard-write sequence.
    expect(sanitizeModelText(`${ESC}]52;c;cGF5bG9hZA==`)).toBe('');
  });

  it('an unterminated OSC cannot swallow the text after a following sequence', () => {
    // The body class excludes BEL and ESC precisely so a match cannot run past its
    // own terminator into unrelated content.
    expect(sanitizeModelText(`${ESC}]0;title${BEL}keep me${ESC}[31mand me`))
      .toBe('keep meand me');
  });

  it('non-CSI escape sequences go — including the lowercase and numeric finals', () => {
    // `ESC c` is RIS, a FULL TERMINAL RESET, and its final byte is lowercase. The
    // first implementation used `[@-Z\\-_]` for this class and let RIS straight
    // through; this assertion is the one that caught it.
    expect(sanitizeModelText(`${ESC}cfull reset`)).toBe('full reset');
    expect(sanitizeModelText(`${ESC}7saved cursor`)).toBe('saved cursor');
    // With an intermediate byte (charset designation).
    expect(sanitizeModelText(`${ESC}(Bascii`)).toBe('ascii');
    expect(sanitizeModelText(`trailing${ESC}`)).toBe('trailing');
  });

  it('bare C0 controls go — including DEL and NUL', () => {
    expect(sanitizeModelText(`a${u(0x00)}b${u(0x07)}c${u(0x08)}d${u(0x7f)}e`)).toBe('abcde');
  });

  it('the whole C1 range goes', () => {
    expect(sanitizeModelText(`a${u(0x80)}b${u(0x9f)}c`)).toBe('abc');
  });

  it('bidi overrides go — Trojan Source, the CISO prompt-injection concern', () => {
    // Renders with a reversed tail on any bidi-aware terminal, browser or PDF, so
    // the operator reads a filename that is not the filename.
    expect(sanitizeModelText(`src/report${RLO}gnp.txt`)).toBe('src/reportgnp.txt');
    // LRE, RLE, PDF, LRO, RLO | LRM, RLM | LRI, RLI, FSI, PDI | ALM
    const bidi = [0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
                  0x200e, 0x200f,
                  0x2066, 0x2067, 0x2068, 0x2069,
                  0x061c];
    for (const cp of bidi) {
      expect(sanitizeModelText(`a${u(cp)}b`), `bidi U+${cp.toString(16)}`).toBe('ab');
    }
  });

  it('zero-width characters go — the redaction-evasion vector', () => {
    // ZWSP, ZWNJ, ZWJ | word joiner, invisible plus | BOM | Mongolian vowel sep
    for (const cp of [0x200b, 0x200c, 0x200d, 0x2060, 0x2064, 0xfeff, 0x180e]) {
      expect(sanitizeModelText(`a${u(cp)}b`), `zero-width U+${cp.toString(16)}`).toBe('ab');
    }
  });

  it('a zero-width character planted mid-token is removed, restoring the token', () => {
    // WHY the strip must run before `redactSecrets`, asserted at the primitive
    // level: the value-shape rules can only match once the token is whole again.
    // The literal below is the canonical AWS documentation example key, split.
    const broken = `AKIA${ZWSP}IOSFODNN7EXAMPLE`;
    expect(sanitizeModelText(broken)).toBe('AKIAIOSFODNN7EXAMPLE');
  });
});

describe('REQ-SB-SEC-030 — sanitizeModelText: what is KEPT', () => {
  it('newline and tab survive — they are legitimate content', () => {
    expect(sanitizeModelText('line one\nline two\tcolumn')).toBe('line one\nline two\tcolumn');
  });

  it('carriage return does NOT survive, and CRLF normalises to LF', () => {
    // A bare CR lets finding N overwrite the rendering of finding N-1. It is a
    // cursor primitive, not whitespace — the one C0 exclusion that reads like an
    // oversight and is not. The first implementation's `\x0B-\x0C` range spared
    // CR by accident; this assertion caught it.
    expect(sanitizeModelText('a\r\nb')).toBe('a\nb');
    expect(sanitizeModelText('overwrite\rme')).toBe('overwriteme');
  });

  it('ordinary text, punctuation and non-ASCII are untouched', () => {
    const s = 'SQL injection in `db.raw()` - user->sink; 90% confidence. Unicode: café 中文 ✓';
    expect(sanitizeModelText(s)).toBe(s);
  });

  it('markdown and XML metacharacters are NOT touched — that is the renderers\' job', () => {
    // Escaping stays per-renderer (markdown escapes; SARIF deliberately does not,
    // sarif-generator.test.ts:652-653). This strip must not pre-empt either, or it
    // would corrupt the SARIF value while defending nothing.
    const s = '| a | b | <script>alert(1)</script> ```js\nx\n``` [l](u) \\| esc';
    expect(sanitizeModelText(s)).toBe(s);
  });

  it('nullish and empty inputs return empty, never throw', () => {
    expect(sanitizeModelText(null)).toBe('');
    expect(sanitizeModelText(undefined)).toBe('');
    expect(sanitizeModelText('')).toBe('');
  });
});

describe('REQ-SB-SEC-030 — sanitizeModelText: properties', () => {
  it('is idempotent — which is what licenses applying it twice on the redact path', () => {
    // `capRedacted` sanitizes, redacts, then calls `cap`, which sanitizes again.
    // That is only safe because the strip removes characters and introduces none.
    const hostile = `${ESC}[31m${RLO}a${u(0x00)}b${ESC}]0;t${BEL}${ZWSP}c`;
    const once = sanitizeModelText(hostile);
    expect(sanitizeModelText(once)).toBe(once);
  });

  it('ORDER: sequences before bare controls, or the payload is left behind', () => {
    // The inverse-ordered implementation returns '[31m[0m' here. Asserted
    // explicitly because a test that only checked `not.toContain(ESC)` passes
    // against that broken implementation.
    expect(sanitizeModelText(`${ESC}[31m${ESC}[0m`)).toBe('');
  });

  it('a pathological adversarial input completes in linear time (no ReDoS)', () => {
    // A smoke assertion on the ReDoS claim in the module header, not a benchmark.
    // The shapes chosen are the ones that WOULD backtrack under a
    // nested-quantifier implementation: unterminated OSC introducers, bare CSI
    // introducers, and a maximal parameter run.
    const evil = `${ESC}]`.repeat(2000) + `${ESC}[`.repeat(2000) + ';'.repeat(20000);
    const started = Date.now();
    const out = sanitizeModelText(evil);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(out).not.toContain(ESC);
  });
});

describe('REQ-SB-SEC-030 — hasUnsafeControlChars guards the fixtures', () => {
  it('is true for hostile text and false for clean text', () => {
    // Its only job: stop a hostile fixture that lost its control bytes to an
    // editor from making a whole surface suite vacuously green.
    expect(hasUnsafeControlChars(`${ESC}[31mred`)).toBe(true);
    expect(hasUnsafeControlChars(`src/a${RLO}b.ts`)).toBe(true);
    expect(hasUnsafeControlChars('a clean\nfinding\ttitle')).toBe(false);
    expect(hasUnsafeControlChars('')).toBe(false);
    expect(hasUnsafeControlChars(null)).toBe(false);
  });
});
