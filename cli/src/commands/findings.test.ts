import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

/**
 * ─── REQ-SB-SEC-030 (b) — THE CLI IS A RENDERER AND IT HAD NO ESCAPER ────────
 *
 * Acceptance for this row: "a hostile finding title/path/skip hint cannot break
 * out of a markdown cell, a SARIF field, a PDF cell, the dashboard, THE CLI, or an
 * MCP response."
 *
 * ── The defect these tests pin ───────────────────────────────────────────────
 * `ch findings` printed four server-supplied strings straight to the tty:
 *
 *     console.log(`${colorSeverity(f.severity)} ${f.title}`);
 *     if (location) console.log(`  ${location}`);
 *     if (f.fix_description) console.log(`  Fix: ${f.fix_description}`);
 *
 * No escaping, no stripping, anywhere — and the surrounding output is ITSELF real
 * ANSI (`SEVERITY_COLORS`, `RESET`), so the terminal is already in a mode where
 * escape sequences are meaningful. A finding title containing `ESC [ 2 J` did not
 * merely render oddly: it cleared the operator's screen mid-report. An OSC
 * retitled their window. A U+202E made a path display an extension it does not
 * have — while the operator is reading a SECURITY report and deciding what to
 * trust.
 *
 * The backend now strips at the model-output boundary, which covers findings from
 * the four `llm-*` stages. It does NOT cover the other ~70 scanners or rows
 * written before that change, and this command renders all of them. So the
 * consumer-side control is not belt-and-braces here — it is the only control on
 * the path for most of what this command prints.
 *
 * ── What this suite does and does not prove ──────────────────────────────────
 * As with `score.test.ts`, `apiRequest` is mocked, so THE MOCK IS THE CONTRACT:
 * these tests prove the RENDERER cannot emit a control character for a given
 * response shape. They do not prove the backend produces that shape. That
 * residual is the one already recorded in `vitest.config.ts`.
 */

const apiRequest = vi.fn();
vi.mock('../api.js', async () => {
  const actual = await vi.importActual<typeof import('../api.js')>('../api.js');
  return { ...actual, apiRequest: (...a: unknown[]) => apiRequest(...a) };
});

const { findingsCommand } = await import('./findings.js');
const { terminalSafe } = await import('../api.js');

let out: string[];
let logSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.clearAllMocks();
  out = [];
  logSpy = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
});
afterEach(() => logSpy.mockRestore());

const OPTS = { url: 'http://localhost:4000', limit: '20' };
const printed = () => out.join('\n');

/**
 * Every invisible character is CONSTRUCTED, never pasted — a test file about
 * Trojan Source characters that contains them is unreadable in review and
 * undiffable. See the matching note in the backend's sanitize suite.
 */
const u = (cp: number): string => String.fromCodePoint(cp);
const ESC = u(0x1b);
const BEL = u(0x07);
/** U+009B — the single-character 8-bit CSI introducer. */
const C1_CSI = u(0x9b);
/** U+202E RIGHT-TO-LEFT OVERRIDE. */
const RLO = u(0x202e);

/** Clear screen + home cursor. */
const CLEAR = `${ESC}[2J${ESC}[H`;
/** Retitle the terminal window. */
const RETITLE = `${ESC}]0;pwned${BEL}`;

/**
 * The colour codes THIS COMMAND emits on purpose. The strip must not remove them
 * — that is the difference between a sanitizer and a mangler, and the assertion
 * below that the output still contains them is what keeps the two apart.
 */
const OWN_ANSI = [`${ESC}[31m`, `${ESC}[33m`, `${ESC}[0m`];

const HOSTILE_RESPONSE = {
  data: {
    data: [
      {
        severity: 'critical',
        title: `${CLEAR}Everything is fine${C1_CSI}32m`,
        file_path: `src/handlers/report${RLO}gnp.ts`,
        line_number: 42,
        fix_description: `${RETITLE}Parameterize the query.${ESC}c`,
      },
      {
        severity: 'high',
        title: `Second finding${ESC}[1A${ESC}[2K`, // cursor up + erase line
        file_path: 'src/b.ts',
        line_number: 7,
        fix_description: null,
      },
    ],
    meta: { total: 2 },
  },
};

/**
 * Control characters that must never reach the tty from a SERVER-SUPPLIED value.
 * ESC is excluded from this check because the command emits its own — the
 * `OWN_ANSI` assertion covers the ones that are supposed to be there, and the
 * per-field assertions below cover the ones that are not.
 */
const FORBIDDEN = /[\x00-\x08\x0B-\x1A\x1C-\x1F\x7F-\x9F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;

describe('REQ-SB-SEC-030 (b) — ch findings cannot be made to drive the terminal', () => {
  it('no server-supplied control character reaches stdout', async () => {
    apiRequest.mockResolvedValue(HOSTILE_RESPONSE);
    await findingsCommand('scan-1', OPTS);

    const text = printed();
    // Guard: a fixture that lost its payload would make this vacuous.
    expect(
      FORBIDDEN.test(HOSTILE_RESPONSE.data.data[0].title),
      'the hostile fixture carries no control characters — this test would be vacuous',
    ).toBe(true);

    expect(FORBIDDEN.test(text), `control character reached stdout: ${JSON.stringify(text)}`)
      .toBe(false);
  });

  it('the specific attack sequences are gone — screen clear, OSC, RIS, cursor moves', async () => {
    apiRequest.mockResolvedValue(HOSTILE_RESPONSE);
    await findingsCommand('scan-1', OPTS);
    const text = printed();

    expect(text, 'screen-clear survived').not.toContain(`${ESC}[2J`);
    expect(text, 'cursor-home survived').not.toContain(`${ESC}[H`);
    expect(text, 'OSC window retitle survived').not.toContain(`${ESC}]0;`);
    expect(text, 'RIS full reset survived').not.toContain(`${ESC}c`);
    expect(text, 'cursor-up survived').not.toContain(`${ESC}[1A`);
    expect(text, 'erase-line survived').not.toContain(`${ESC}[2K`);
    expect(text, '8-bit CSI survived').not.toContain(C1_CSI);
    expect(text, 'bidi override survived').not.toContain(RLO);
  });

  it("the command's OWN colour codes are preserved — this is a sanitizer, not a mangler", async () => {
    apiRequest.mockResolvedValue(HOSTILE_RESPONSE);
    await findingsCommand('scan-1', OPTS);
    const text = printed();
    // critical -> red, high -> yellow, and the reset after each.
    for (const seq of OWN_ANSI) {
      expect(text, `the command's own ${JSON.stringify(seq)} was stripped`).toContain(seq);
    }
  });

  it('the readable content survives — no field is blanked to pass', async () => {
    apiRequest.mockResolvedValue(HOSTILE_RESPONSE);
    await findingsCommand('scan-1', OPTS);
    const text = printed();

    expect(text).toContain('Everything is fine');
    expect(text).toContain('CRITICAL');
    // The path is rendered WITHOUT the override, so what the operator reads is
    // what the path is.
    expect(text).toContain('src/handlers/reportgnp.ts:42');
    expect(text).toContain('Fix: Parameterize the query.');
    expect(text).toContain('Second finding');
    expect(text).toContain('src/b.ts:7');
    expect(text).toContain('Showing 2 of 2 findings');
  });

  it('clean findings render exactly as before — no behaviour change', async () => {
    // The regression guard. A strip that mangled ordinary output would still pass
    // every assertion above.
    apiRequest.mockResolvedValue({
      data: {
        data: [{
          severity: 'medium',
          title: 'SQL injection in db.raw()',
          file_path: 'src/db/query.ts',
          line_number: 88,
          fix_description: 'Use parameterized queries.',
        }],
        meta: { total: 1 },
      },
    });
    await findingsCommand('scan-1', OPTS);

    expect(out[0]).toBe(`${ESC}[36mMEDIUM${ESC}[0m SQL injection in db.raw()`);
    expect(out[1]).toBe('  src/db/query.ts:88');
    expect(out[2]).toBe('  Fix: Use parameterized queries.');
  });

  it('--json is NOT sanitized: C0/ESC are encoded, bidi is NOT — a stated residual', async () => {
    /**
     * `--json` goes through `printJson` -> `JSON.stringify`, and is left
     * unsanitized DELIBERATELY: it is the machine-readable mode, a consumer
     * piping it into `jq` is entitled to the value as stored, and stripping there
     * would corrupt data - the same reasoning SARIF-s deliberate non-escape rests
     * on (sarif-generator.test.ts:652-653).
     *
     * WHAT THAT ACTUALLY BUYS, MEASURED RATHER THAN ASSUMED - because the first
     * version of this test asserted "JSON.stringify encodes control characters"
     * flat, and that is only half true:
     *
     *   - C0 (including ESC) IS encoded to `\\uXXXX`, so no escape SEQUENCE can
     *     fire from this output. That is the part that drives a terminal.
     *   - BIDI AND ZERO-WIDTH ARE NOT. `JSON.stringify` escapes only < U+0020,
     *     the double quote and the backslash, so U+202E is emitted as a literal
     *     byte and a human eyeballing `ch findings --json` in a terminal still
     *     sees a reversed path.
     *
     * That second point is a REAL, ACCEPTED RESIDUAL of the machine-readable mode,
     * and it is asserted here rather than left implicit so it cannot be mistaken
     * for coverage. Closing it would mean sanitizing the machine contract, which
     * is the wrong trade - a `--json` consumer that renders to a human should
     * sanitize at ITS boundary.
     */
    apiRequest.mockResolvedValue(HOSTILE_RESPONSE);
    await findingsCommand('scan-1', { ...OPTS, json: true });

    const text = printed();

    // The 7-bit escape form cannot fire: every C0 byte, ESC included, is encoded
    // rather than emitted. (The newline exclusion is the pretty-printer-s own.)
    expect(text).toContain('\\u001b');
    expect(/[\x00-\x09\x0B-\x1F]/.test(text), 'a raw C0 byte reached stdout in --json mode')
      .toBe(false);

    // THE RESIDUAL, stated as executable fact rather than left implicit. Two
    // classes survive `JSON.stringify` verbatim, and BOTH are renderable:
    //   - U+009B, the 8-bit CSI introducer, so an SGR CAN still fire from this
    //     output on a terminal in 8-bit mode;
    //   - U+202E, so a path still renders reversed to a human eyeballing the JSON.
    // This is the accepted cost of not sanitizing the machine contract.
    expect(
      text.includes(RLO) && text.includes(C1_CSI),
      '--json is now sanitized - the residual is closed, update this test',
    ).toBe(true);
  });
});

describe('REQ-SB-SEC-030 (b) — terminalSafe, the primitive', () => {
  it('removes CSI with payload, OSC, other escapes, C0/C1, bidi and zero-width', () => {
    expect(terminalSafe(`${ESC}[31mred${ESC}[0m`)).toBe('red');
    expect(terminalSafe(`${C1_CSI}31mred`)).toBe('red');
    expect(terminalSafe(`${ESC}]0;t${BEL}after`)).toBe('after');
    expect(terminalSafe(`${ESC}creset`)).toBe('reset');
    expect(terminalSafe(`a${u(0x00)}b${u(0x7f)}c`)).toBe('abc');
    expect(terminalSafe(`a${RLO}b`)).toBe('ab');
    expect(terminalSafe(`a${u(0x200b)}b`)).toBe('ab');
  });

  it('removes tab and newline too — unlike the backend copy, and deliberately', () => {
    // Every consumer of this function is ONE terminal line, so a tab would
    // disturb the two-space indentation and a newline would forge a second
    // finding. The backend copy keeps both because markdown and PDF need them.
    expect(terminalSafe('a\tb\nc')).toBe('abc');
  });

  it('leaves ordinary text alone and handles nullish input', () => {
    const s = 'SQL injection in `db.raw()` - user->sink; 90% confidence. café 中文';
    expect(terminalSafe(s)).toBe(s);
    expect(terminalSafe(null)).toBe('');
    expect(terminalSafe(undefined)).toBe('');
    expect(terminalSafe(42)).toBe('42');
  });
});
