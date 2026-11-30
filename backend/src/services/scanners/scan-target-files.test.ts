import { describe, it, expect } from 'vitest';
import {
  sanitizeScanPath,
  toEvidenceReadLog,
  READ_LOG_MAX_PATHS,
  READ_LOG_MAX_CHARS,
} from './scan-target-files.js';
import { escapeMarkdownField, collapseToCell } from '../reports/markdown-generator.js';

/**
 * CISO C11 -- handling of the path list produced by `enumerateScanTargetFiles`.
 *
 * A scan-target path list IS scan-target-derived data: filenames are written by
 * whoever wrote the repository, i.e. by an attacker in this platform's threat
 * model. INC-C is the moment to fix this boundary precisely because INC-C has
 * ZERO consumers. INC-J and INC-F are the first two; retrofitting a handling
 * rule across six consumers costs an order of magnitude more than stating it now.
 *
 * These tests exercise the sanitizer rather than a consumer, because there is not
 * yet a consumer to exercise. They pin the contract consumers must compose with.
 *
 * This file deliberately does NOT import pipeline.ts. `markdown-generator` drags
 * in `db/client` and `drizzle-orm`, and mocking those inside
 * `file-inventory-truncation.test.ts` -- which imports the entire scanner graph --
 * would risk breaking that graph's own `sql`/`db` usage for reasons unrelated to
 * anything under test. Separate file, separate import graph.
 *
 * Every control character below is written as a unicode escape. None appears
 * literally in this source.
 */

/**
 * One path carrying every class C11 names.
 *
 *  - `|`              -- terminates a markdown table cell
 *  - ESC `[31m`       -- ANSI SGR; passes through every existing escaper intact
 *  - newline          -- terminates a markdown table ROW, not merely a cell
 *  - line-leading `#` -- forges a heading on the line that newline creates
 */
const HOSTILE = '/scan-target/pipe|cell/\u001b[31mred/x\n#not-a-heading/f.ts';

/** Control characters only, plus a legitimate extension (conductor addition). */
const CONTROL_ONLY = '/scan-target/\u0000\u0007\u001b\u007f\u009f.ts';

/** C0 + DEL + C1: the class no downstream escaper in this repo handles. */
const CONTROL_CLASS = /[\u0000-\u001f\u007f-\u009f]/;

describe('CISO C11 -- sanitizeScanPath neutralizes what no downstream escaper covers', () => {
  it('removes every C0, DEL and C1 code point from the output', () => {
    for (const input of [HOSTILE, CONTROL_ONLY]) {
      expect(input).toMatch(CONTROL_CLASS);
      expect(sanitizeScanPath(input)).not.toMatch(CONTROL_CLASS);
    }
  });

  it('renders the ANSI escape inert as text rather than dropping it', () => {
    const out = sanitizeScanPath(HOSTILE);
    expect(out).toContain('\\x1b[31m');
    expect(out).not.toContain('\u001b');
    // Dropping would be lossy, and lossy is how two files become one -- see the
    // injectivity block below.
    expect(out).toContain('red');
  });

  it('a control-only basename survives with its extension legible', () => {
    expect(sanitizeScanPath(CONTROL_ONLY)).toBe('/scan-target/\\x00\\x07\\x1b\\x7f\\x9f.ts');
    expect(sanitizeScanPath(CONTROL_ONLY).endsWith('.ts')).toBe(true);
  });
});

describe('CISO C11 -- sanitization is INJECTIVE, so no consumer can lose a file', () => {
  /**
   * The failure this prevents: a consumer that dedupes or keys on the sanitized
   * value silently drops one of two distinct files and still reports success.
   * That is a coverage lie, which is the entire subject of REQ-SB-SEC-074.
   */
  it('a real ESC and the literal four characters backslash-x-1-b do not collide', () => {
    const withEsc = '/scan-target/a\u001bb.ts';
    const withText = '/scan-target/a\\x1bb.ts'; // backslash, x, 1, b -- no control char
    expect(withEsc).not.toBe(withText);
    expect(sanitizeScanPath(withEsc)).not.toBe(sanitizeScanPath(withText));
  });

  it('escapes the escape character, which is what makes the mapping injective', () => {
    expect(sanitizeScanPath('/scan-target/a\\b.ts')).toBe('/scan-target/a\\\\b.ts');
  });

  it('no two distinct paths in a hostile corpus share a sanitized form', () => {
    const corpus = [
      '/scan-target/a\u001bb.ts',    // real ESC
      '/scan-target/a\\x1bb.ts',  // the text a real ESC sanitizes TO
      '/scan-target/a\\\\x1bb.ts', // the text THAT sanitizes to
      '/scan-target/a\nb.ts',     // real newline
      '/scan-target/a\\x0ab.ts',  // the text a real newline sanitizes to
      '/scan-target/a\u007fb.ts',
      '/scan-target/a\u009fb.ts',
      CONTROL_ONLY,
      HOSTILE,
    ];
    expect(new Set(corpus).size).toBe(corpus.length); // the inputs really are distinct
    expect(new Set(corpus.map(sanitizeScanPath)).size).toBe(corpus.length);
  });
});

describe('CISO C11 -- the hostile path round-trips through every sink', () => {
  it('markdown: does not break out of its table cell or its table row', () => {
    const cell = escapeMarkdownField(collapseToCell(sanitizeScanPath(HOSTILE), 200));
    const row = `| ${cell} | ok |`;

    // A row is one line; a leaked newline splits the table.
    expect(row.split('\n')).toHaveLength(1);
    // Three delimiters -- two borders and one real column separator. The `|` in
    // the filename did not become a fourth.
    expect(row.replace(/\\\|/g, '').match(/\|/g)).toHaveLength(3);
    // No raw escape survived to reach a renderer or a terminal.
    expect(row).not.toMatch(CONTROL_CLASS);
  });

  it('markdown: no line-leading marker survives, in a table cell or in prose', () => {
    // collapseToCell is a table-only concern, so the leading-marker defense has
    // to hold without it too.
    const prose = escapeMarkdownField(sanitizeScanPath(HOSTILE));
    expect(prose.split('\n')).toHaveLength(1);
    expect(prose).not.toMatch(/^\s*[#>*-][^\\\\]/m);
    // The pre-existing escaper handles a leading `#` on its own; asserted here so
    // a regression there is attributed to markdown-generator, not to this module.
    expect(escapeMarkdownField(HOSTILE)).toMatch(/\\#not-a-heading/);
  });

  it('SARIF: serializes and parses back byte-identically', () => {
    const artifact = { location: { uri: sanitizeScanPath(HOSTILE) } };
    const json = JSON.stringify(artifact);

    // SARIF is JSON, so the property is that the document carries no raw control
    // character and survives a round trip unchanged.
    expect(json).not.toMatch(CONTROL_CLASS);
    expect(JSON.parse(json)).toEqual(artifact);
    expect(JSON.parse(json).location.uri).toBe(sanitizeScanPath(HOSTILE));
  });

  it('log line: stays one line and carries no terminal control sequence', () => {
    // pino serializes to JSON, but a sanitized value must also be safe if some
    // future call site interpolates it into a plain string.
    const line = `inventory path=${sanitizeScanPath(HOSTILE)}`;
    expect(line.split('\n')).toHaveLength(1);
    expect(line).not.toMatch(CONTROL_CLASS);
  });

  it('the UNSANITIZED path breaks the row and the log line -- which is why this exists', () => {
    // Non-vacuity control for this whole block. If these ever start passing, the
    // assertions above have stopped proving anything.
    expect(`| ${escapeMarkdownField(HOSTILE)} | ok |`.split('\n').length).toBeGreaterThan(1);
    expect(`log path=${HOSTILE}`.split('\n').length).toBeGreaterThan(1);
    expect(JSON.stringify({ uri: HOSTILE })).toContain('\\u001b');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-051 — `toEvidenceReadLog`: the shaping the read log gets on its way into
// persisted evidence.
//
// The requirement is that every deployment artifact the cross-artifact directive
// names be REACHABLE by the analyzer regardless of shard, and its acceptance
// criterion is "the analyzer's file-read log records a read". Before this, only
// `filesAnalyzed: filesRead.size` escaped the analyzer, so the criterion could not
// be evaluated at all — a cardinality answers "how many", never "which".
//
// This block pins the SHAPING (order, dedup, sanitization, bounds, truncation
// visibility). The end-to-end arm — the seven artifact classes surviving a real
// `runLlmVulnScan` into `evidence.filesReadLog` — lives in llm-vuln-scan.test.ts.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-051 -- toEvidenceReadLog shapes the read log for persistence', () => {
  it('R1: sorts by code unit and deduplicates', () => {
    const out = toEvidenceReadLog(['src/z.ts', 'Dockerfile', 'src/a.ts', 'Dockerfile']);
    // Uppercase sorts before lowercase under UTF-16 code units -- the SAME total
    // order the file walk uses, deliberately not localeCompare (NFR-SB-D005).
    expect(out).toEqual(['Dockerfile', 'src/a.ts', 'src/z.ts']);
  });

  it('R2: every entry is sanitized -- a hostile filename cannot ride into the record raw', () => {
    const out = toEvidenceReadLog([HOSTILE]);
    expect(out).toHaveLength(1);
    expect(out[0]).toBe(sanitizeScanPath(HOSTILE));
    expect(out[0]).not.toMatch(CONTROL_CLASS);
    // Non-vacuity: the raw input DOES carry the class being removed.
    expect(HOSTILE).toMatch(CONTROL_CLASS);
  });

  it('R2b: sanitization is applied exactly ONCE -- a second pass would rename files', () => {
    // `sanitizeScanPath` is injective but not idempotent. Nothing downstream may
    // re-apply it, and this pins the difference so a "defensive" second call is
    // visibly wrong rather than invisibly corrupting.
    const once = toEvidenceReadLog(['a\\b.ts'])[0];
    expect(once).toBe('a\\\\b.ts');
    expect(sanitizeScanPath(once)).not.toBe(once);
  });

  it('R3: bounded at READ_LOG_MAX_PATHS entries', () => {
    // Zero-padded so code-unit order is also numeric order, making the retained
    // prefix predictable rather than merely countable.
    const many = Array.from({ length: READ_LOG_MAX_PATHS + 200 }, (_, i) =>
      `src/f${String(i).padStart(5, '0')}.ts`);
    const out = toEvidenceReadLog(many);
    expect(out).toHaveLength(READ_LOG_MAX_PATHS);
    expect(out[0]).toBe('src/f00000.ts');
    expect(out[READ_LOG_MAX_PATHS - 1]).toBe(`src/f${String(READ_LOG_MAX_PATHS - 1).padStart(5, '0')}.ts`);
  });

  it('R4: bounded at READ_LOG_MAX_CHARS even when the entry count is small', () => {
    // 40 paths of 4000 characters each = 160k characters in 40 entries: the entry
    // cap does not bind, and without the character cap this would be the ~16 MB
    // pathological case the constant exists to stop.
    const long = Array.from({ length: 40 }, (_, i) => `src/${String(i).padStart(2, '0')}/${'d'.repeat(4000)}.ts`);
    const out = toEvidenceReadLog(long);
    expect(out.length).toBeLessThan(40);
    expect(out.join('').length).toBeLessThanOrEqual(READ_LOG_MAX_CHARS);
    // Nothing is stored in a SHORTENED form -- a clipped path names a file that
    // does not exist, which is the opposite of what this list is for.
    for (const p of out) expect(long).toContain(p);
  });

  it('R5: truncation is DETECTABLE against the true cardinality, never silent', () => {
    // The invariant every consumer reads by: `filesReadLog.length < filesAnalyzed`
    // means the list is a prefix. This is the record; there is no separate boolean
    // that could drift out of agreement with these two numbers.
    const many = Array.from({ length: READ_LOG_MAX_PATHS + 1 }, (_, i) => `src/f${String(i).padStart(5, '0')}.ts`);
    const filesAnalyzed = new Set(many).size;
    expect(toEvidenceReadLog(many).length).toBeLessThan(filesAnalyzed);

    // ... and an UNtruncated log reports equality, or the check above would flag
    // every ordinary scan as truncated.
    const few = ['Dockerfile', 'src/a.ts'];
    expect(toEvidenceReadLog(few)).toHaveLength(new Set(few).size);
  });

  it('R6: an empty read log yields an empty list, not an absent one', () => {
    // "The analyzer read nothing" is a measurement. It is `filesAnalyzed: 0`'s
    // partner, and the two must agree rather than one going absent.
    expect(toEvidenceReadLog([])).toEqual([]);
    expect(toEvidenceReadLog(new Set<string>())).toEqual([]);
  });
});
