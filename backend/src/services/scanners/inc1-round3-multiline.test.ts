import { describe, it, expect } from 'vitest';
import { redactSecrets } from './llm-agent.js';
import { cpuMs } from '../../../tests/helpers/timing.js';

const S = 'Zq7mKw3nRt9vBx2c';
const gone = (s: string) => expect(s).not.toContain(S);

describe('R3 batch 2 — 062 CRLF', () => {
  it('R3-T05 M1 block scalar, CRLF throughout, endings preserved', () => {
    const out = redactSecrets(`password: |\r\n  ${S}\r\n`);
    gone(out);
    expect(out).toContain('\r\n');
    expect(out).not.toMatch(/[^\r]\n/);
  });
  it('R3-T06 sequence, CRLF', () => { gone(redactSecrets(`password:\r\n  - ${S}\r\n`)); });
  it('R3-T07 TOML triple, CRLF', () => { gone(redactSecrets(`password = """\r\n${S}\r\n"""\r\n`)); });
  it('R3-T08 mixed CRLF/LF, both blocks redacted', () => {
    const out = redactSecrets(`password: |\r\n  ${S}\r\nother: 1\napi_key: |\n  ${S}\n`);
    gone(out);
  });
  it('R3-T09 LF-only regression guard', () => { gone(redactSecrets(`password: |\n  ${S}\n`)); });
});

describe('R3 batch 2 — 063 fail closed at every bound', () => {
  const pad = (n: number) => Array.from({ length: n }, (_, i) => `  filler${i}`).join('\n');
  it('R3-T10 secret at body line 71', () => { gone(redactSecrets(`password: |\n${pad(70)}\n  ${S}\n`)); });
  it('R3-T11 secret at body line 5000', () => { gone(redactSecrets(`password: |\n${pad(4999)}\n  ${S}\n`)); });
  it('R3-T12 sequence item 71', () => {
    const items = Array.from({ length: 70 }, (_, i) => `  - item${i}`).join('\n');
    gone(redactSecrets(`password:\n${items}\n  - ${S}\n`));
  });
  it('R3-T13 TOML, 70 lines then secret', () => {
    gone(redactSecrets(`password = """\n${pad(70)}\n${S}\n"""\n`));
  });
  it('R3-T14 body line 4000 chars', () => {
    gone(redactSecrets(`password: |\n  ${'x'.repeat(4000)}${S}\n`));
  });
  it('R3-T15 key indent 45', () => { gone(redactSecrets(`${' '.repeat(45)}password: |\n${' '.repeat(47)}${S}\n`)); });
  it('R3-T16 10001-line block fully redacted, JSON structure preserved', () => {
    const out = redactSecrets(`password: |\n${pad(10000)}\n  ${S}\n`);
    gone(out);
    // C-2: the old §4.3(4) overflow path redacted "the remainder", which broke
    // JSON.parse(redactSecrets(raw)) in llm-triage.ts. There is no overflow path now.
    const json = JSON.stringify({ threats: [{ note: `password: |\n${pad(10000)}\n  ${S}\n` }] });
    expect(() => JSON.parse(redactSecrets(json))).not.toThrow();
  });
  it('R3-T17 sibling key at lower indent preserved', () => {
    const out = redactSecrets(`db:\n  password: |\n    ${S}\n  host: dbhost\n  port: 5432\n`);
    gone(out);
    expect(out).toContain('host: dbhost');
    expect(out).toContain('port: 5432');
  });
  it('R3-T18 linear on a 1MB pathological block', () => {
    const big = `password: |\n${Array.from({ length: 20000 }, () => `  ${'y'.repeat(50)}`).join('\n')}\n`;
    const t0 = performance.now();
    redactSecrets(big);
    expect(performance.now() - t0).toBeLessThan(3000);
  });
});

describe('R3 batch 2 — 064 zero-indent body', () => {
  it('R3-T19 key indent 0, body indent 0', () => { gone(redactSecrets(`password: |\n${S}\n`)); });
  it('R3-T20 key indent 2, body indent 0', () => { gone(redactSecrets(`  password: |\n${S}\n`)); });
  it('R3-T21 trailing comment after the indicator', () => {
    gone(redactSecrets(`password: | # trailing comment\n  ${S}\n`));
  });
});

describe('CISO C-4 — detector bypasses that measured leaking', () => {
  it('python raw triple-quote', () => { gone(redactSecrets(`PASSWORD = r"""\n${S}\n"""\n`)); });
  it('python f-string triple-quote', () => { gone(redactSecrets(`PASSWORD = f"""\n${S}\n"""\n`)); });
  it('shell heredoc', () => { gone(redactSecrets(`PASSWORD=<<EOF\n${S}\nEOF\n`)); });
  it('php heredoc', () => { gone(redactSecrets(`$password = <<<EOT\n${S}\nEOT\n`)); });
  it('JS template literal', () => { gone(redactSecrets(`const password = \`\n${S}\n\`;\n`)); });
});

describe('CISO R-5 — no over-redaction of prose on the objective-2 path', () => {
  it('a prose line beginning with a secret-ish word does not open a block', () => {
    const doc = `## Session handling\nauth: > see RFC 6749 for the flow\n  debug=true\n  binds 0.0.0.0\nnext_section: ok\n`;
    const out = redactSecrets(doc);
    expect(out).toContain('debug=true');
    expect(out).toContain('binds 0.0.0.0');
    expect(out).toContain('next_section: ok');
  });
});

/**
 * FROZEN CORPUS — the acceptance criterion for INC-1 round 3.
 *
 * Every shape named across CISO reviews 1..4 (docs/analysis/inc1-round3-ciso-gate.md),
 * frozen. The redactor must pass 100% of this set. Anything a FUTURE review finds is a
 * backlog ticket, not a merge blocker — secret redaction by shape recognition is
 * unbounded, so an open-ended adversarial gate cannot be passed by construction.
 *
 * Provenance of each row is the review that found it. These were verified non-vacuous
 * by differential: run against the pre-fix baselines, 10 rows go RED at `4f41786b`
 * and 9 at `5ab7b553`. A row that cannot fail is not evidence — that is the F-1
 * failure mode this repo already shipped once.
 *
 * MANDATORY (§0.2): the sentinel is shape-neutral. A secret carrying an AWS/JWT/PEM/
 * GitHub/Slack prefix is caught by a shape rule INDEPENDENTLY of the key-driven rules
 * and masks every bypass under test — that is how an earlier probe read "0 of 6
 * leaked" when 4 of 7 actually leaked.
 */
describe('FROZEN CORPUS — every shape from CISO reviews 1..4', () => {
  // -- Review 2 --------------------------------------------------------------
  it('NEW-1 zero/same-indent YAML sequence (docker-compose idiom)', () => {
    gone(redactSecrets(`password:\n- ${S}\n`));
  });
  it('NEW-1b same-indent sequence, multiple items', () => {
    gone(redactSecrets(`secrets:\n- ${S}\n- other\n`));
  });
  it('NEW-2 heredoc fast path — line carries no :/=/backtick', () => {
    gone(redactSecrets(`read -r PASSWORD <<EOF\n${S}\nEOF\n`));
  });
  it('NEW-2b arbitrary shell between key and redirection', () => {
    gone(redactSecrets(`PASSWORD=$(cat <<EOF\n${S}\nEOF\n)\n`));
  });
  it('NEW-3 base64 "=" padding must not pose as a sibling key on body line 1', () => {
    gone(redactSecrets(`password: |\n  ${S}==\n  more\n`));
  });
  it('NEW-3b [blob] first body line', () => {
    gone(redactSecrets(`api_key: |\n  [blob]\n  ${S}\n`));
  });

  // -- Review 3 --------------------------------------------------------------
  it('R3-1 sequence items 2..n at key indent (regression created by the NEW-1 fix)', () => {
    gone(redactSecrets(`secrets:\n- name: a\n- password: ${S}\n`));
  });
  it('R3-2 YAML 1.2 indent-before-chomp |2- / |2+ / >2-', () => {
    gone(redactSecrets(`password: |2-\n  ${S}\n`));
    gone(redactSecrets(`password: |2+\n  ${S}\n`));
    gone(redactSecrets(`token: >2-\n  ${S}\n`));
  });
  it('R3-3 quoted key — SECRET_KEY KEY_CHAR excludes quotes', () => {
    gone(redactSecrets(`"password": |\n  ${S}\n`));
  });
  it('R3-4 sequence-open with block scalar', () => {
    gone(redactSecrets(`- password: |\n    ${S}\n`));
  });
  it('R3-6 pure base64 after a blank line', () => {
    gone(redactSecrets(`api_key: |\n\n  ${S}\n`));
  });

  // -- Review 4: all 15 leaks were CREATED by the R3-5 fix --------------------
  it('R4-1a PHP canonical closer EOT; (the "covering" test used bare EOT, invalid PHP)', () => {
    gone(redactSecrets(`$password = <<<EOT\n${S}\nEOT;\n`));
  });
  it('R4-1b unterminated heredoc — the terminator-existence gate was fail-OPEN', () => {
    gone(redactSecrets(`PASSWORD=<<EOF\n${S}\n`));
  });
  it('R4-1c closer as a call argument, EOT)', () => {
    gone(redactSecrets(`$password = <<<EOT\n${S}\nEOT)\n`));
  });
  it('R4-2a secret-ish key in the redirect target, not left of <<', () => {
    gone(redactSecrets(`cat <<EOF > .env.password\n${S}\nEOF\n`));
  });
  it('R4-2b secret-ish key in the tee target', () => {
    gone(redactSecrets(`cat <<EOF | tee /run/secrets/db_password\n${S}\nEOF\n`));
  });
  it('NEW-2c cat <<-TOKEN (a DISCHARGED finding that R3-5 re-opened)', () => {
    gone(redactSecrets(`cat <<-TOKEN\n${S}\nTOKEN\n`));
  });

  // -- C-4 detector bypasses -------------------------------------------------
  it('C-4 python r""" and f""" raw/format triple quotes', () => {
    gone(redactSecrets(`password = r"""\n${S}\n"""\n`));
    gone(redactSecrets(`password = f"""\n${S}\n"""\n`));
  });
});

/**
 * FAIL-OPEN DIRECTION GUARDS.
 *
 * The module's stated invariant is that degradation is to OVER-redaction and never to
 * pass-through. R3-5 inverted it: the split heredoc detector fired on `std::cerr <<
 * sessionToken` and consumed to EOF — 502 lines in, 3 out, silent scanner blindness,
 * the exact defect class INC-1 exists to remove. Both rows go RED at `4f41786b`.
 */
describe('FROZEN CORPUS — C++ stream shifts must not be eaten as heredocs', () => {
  const survives = (input: string, ...markers: string[]) => {
    const out = redactSecrets(input);
    for (const m of markers) expect(out).toContain(m);
  };
  it('R3-5 std::cerr << sessionToken does not consume to EOF', () => {
    survives(
      'std::cerr << sessionToken;\nLINE_A\nLINE_B\nLINE_C\nLINE_D\n',
      'LINE_A', 'LINE_B', 'LINE_C', 'LINE_D',
    );
  });
  it('R4-4 tokens << value does not consume to EOF', () => {
    survives('tokens << value;\nLINE_A\nLINE_B\n', 'LINE_A', 'LINE_B');
  });
});

/**
 * DISCLOSED RESIDUALS — negative controls, asserted as they CURRENTLY behave.
 *
 * These are known gaps, published in the consent text, which already says best-effort.
 * They are asserted so that (a) nobody mistakes them for covered, and (b) a future
 * change that closes one FAILS here and forces a conscious update rather than silently
 * shifting the disclosed boundary.
 *
 * If one of these starts redacting, that is an IMPROVEMENT — update the assertion and
 * the disclosure on `redactMultilineBlocks`, do not revert the fix.
 */
describe('FROZEN CORPUS — disclosed residuals (known gaps, not merge blockers)', () => {
  const leaks = (s: string) => expect(redactSecrets(s)).toContain(S);

  it('RESIDUAL: lowercase unquoted heredoc tag <<eof is not recognised', () => {
    leaks(`cat <<eof\n${S}\neof\n`);
  });
  // NOTE: the whitespace-after-`<<` residual moved OUT of this corpus and is now
  // CLOSED — see 'REQ-SB-SEC-069' below. Per this block's own instruction, an
  // improvement updates the assertion rather than reverting the fix.
  it('RESIDUAL: a heredoc with no secret-ish key anywhere on the line', () => {
    // Recognition requires BOTH a heredoc tag and a secret-ish key on the same line
    // (llm-agent.ts). With neither a key nor a shaped value there is no signal.
    leaks(`cat <<EOF\n${S}\nEOF\n`);
    leaks(`$x = <<<EOT\n${S}\nEOT;\n`);
  });
  it('RESIDUAL: a SPACE-indented closer does not arm the spaced heredoc form', () => {
    // NARROWED BY the REQ-SB-SEC-069 arming fix, so it is asserted rather than left
    // silent. The arming index classifies the terminator's indent instead of trimming
    // it: column 0 for every form, leading TABS additionally for `<<-`/`<<~`, and
    // SPACES for none. POSIX agrees — `<<-` strips tabs only, so neither line below
    // closes its heredoc in a real shell either.
    //
    // Space tolerance cannot be granted back. Measured, by flipping exactly that
    // branch: `std::cerr << TOKEN << endl;` + code + `enum Kind {\n  TOKEN\n};` — a
    // LAST enum member, which carries no trailing comma — goes back to
    // `[REDACTED]` with `LINE_A survives: false`. Punctuation cannot separate a
    // comma-less enum member from a closer; only the indent can.
    //
    // WHAT THIS COSTS, stated plainly: a heredoc reproduced inside a space-indented
    // markdown code block, and a shell script whose closer is space-indented, pass
    // through unredacted. Closing it needs a signal this pass does not have.
    leaks(`cat <<- EOF > .env.password\n${S}\n  EOF\n`);
    leaks(`    cat << EOF > .env.password\n    ${S}\n    EOF\n`);
  });
  it('RESIDUAL: plain `key:` + indented body is not a multi-line construct', () => {
    // Only the five detectors (block scalar, sequence, triple-quote, heredoc,
    // template literal) open a block. A bare mapping with an indented plain value
    // does not, so single-line rules alone apply.
    leaks(`password:\n    ${S}\n`);
  });
});

describe('idempotence (C-7) — re-running yields the same string', () => {
  for (const [name, input] of Object.entries({
    blockScalar: `password: |\n  ${S}\n`,
    zeroIndent: `password: |\n${S}\n`,
    sequence: `password:\n  - ${S}\n`,
    triple: `password = """\n${S}\n"""\n`,
    heredoc: `PASSWORD=<<EOF\n${S}\nEOF\n`,
    crlf: `password: |\r\n  ${S}\r\n`,
  })) {
    it(name, () => {
      const once = redactSecrets(input);
      expect(redactSecrets(once)).toBe(once);
    });
  }
});

/**
 * REQ-SB-SEC-069 — valid POSIX `cat << EOF`, without re-opening R3-5.
 *
 * THE TENSION THE REQUIREMENT NAMES. `HEREDOC_TAG` requires the tag to ABUT `<<`,
 * so `cat << EOF` — legal POSIX, and common — was not recognised and its body
 * leaked. Simply allowing whitespace re-opens R3-5: `std::cerr << TOKEN << endl`
 * carries a secret-ish key AND an uppercase tag, so a relaxed regex matches it and
 * consumes to EOF. The requirement is explicit that this "needs a disambiguator,
 * not a laxer regex".
 *
 * THE DISAMBIGUATOR is a terminator index, and two properties of it are
 * load-bearing:
 *
 *  1. POSITIONAL. The bare terminator must appear AFTER the opening line. An
 *     unqualified "has this tag ever appeared bare?" map would let an EARLIER bare
 *     `TOKEN` line arm redaction on a LATER `std::cerr << TOKEN`, consuming to EOF
 *     — R3-5 by another route. Caught by the CISO gate (C-10), not by a test.
 *  2. BUILT ONCE PER PASS. The pre-scan removed at R4-1 was O(remaining) PER
 *     heredoc-shaped line, making the whole pass quadratic: 100 KB of ordinary
 *     C++ cost 1266ms against 6.3ms, and 32k lines took 12.4s. A fix that
 *     reintroduces that cost is not a fix. The scaling arm below is the guard.
 *
 * The abutting form is UNTOUCHED — it still requires no terminator at all and
 * still consumes to EOF when unterminated, because that path fails CLOSED and
 * changing it would trade over-redaction for pass-through.
 */
describe('REQ-SB-SEC-069 — whitespace heredoc, disambiguated', () => {
  const gone069 = (s: string) => expect(redactSecrets(s)).not.toContain(S);
  const kept = (s: string, ...markers: string[]) => {
    const out = redactSecrets(s);
    for (const m of markers) expect(out, `consumed past the construct: ${m}`).toContain(m);
  };

  it('recognises `cat << EOF` when a bare terminator follows', () => {
    gone069(`cat << EOF > .env.password\n${S}\nEOF\n`);
  });

  it('recognises the quoted and dash forms', () => {
    gone069(`cat <<- EOF > .env.password\n${S}\nEOF\n`);
    gone069(`cat << "EOF" > .env.password\n${S}\nEOF\n`);
  });

  it('R3-5 STAYS CLOSED: `std::cerr << TOKEN << endl` does not consume to EOF', () => {
    // The whole reason the requirement demands a disambiguator. No bare `TOKEN`
    // line follows, so the spaced form is not armed.
    kept(`std::cerr << TOKEN << endl;\nLINE_A\nLINE_B\n`, 'LINE_A', 'LINE_B');
  });

  it('R3-5 stays closed even when a bare TOKEN appears EARLIER', () => {
    // The positional half. A non-positional index would arm redaction here and
    // swallow the rest of the file.
    kept(`TOKEN\nstd::cerr << TOKEN << endl;\nLINE_A\nLINE_B\n`, 'LINE_A', 'LINE_B');
  });

  /**
   * THE OTHER HALF OF THE POSITIONAL PROPERTY, which had no arm until now.
   *
   * The arm above covers a bare terminator appearing EARLIER. The LATER position was
   * never covered: the index matched a TRIMMED line with trailing `[;),.]*`, so an
   * ordinary `  TOKEN,` — a C++/Rust enum member, a Go embedded field, an argument on
   * its own line — satisfied "a bare terminator closes later" and armed the spaced
   * form on a PRECEDING shift expression. Measured before the fix:
   *   in:  `std::cerr << TOKEN << endl;` + 3 lines of code + `enum Kind { TOKEN, … };`
   *   out: `std::cerr << TOKEN << endl;\n[REDACTED]\n  TOKEN,`
   * Three lines of real source replaced by `[REDACTED]` — the analyser never sees them
   * and the scan reads clean, which is the scanner blindness this workstream removes.
   * Asserted as SURVIVAL of the intervening code, not merely as a changed output.
   */
  it('R3-5 stays closed when a bare-terminator-SHAPED token appears LATER (C++ enum)', () => {
    kept(
      'std::cerr << TOKEN << endl;\nconst int LINE_A = 1;\nvoid computeChecksum() {}\nint LINE_C = 3;\nenum Kind { TOKEN, OTHER };\n  TOKEN,\n',
      'const int LINE_A = 1;', 'void computeChecksum() {}', 'int LINE_C = 3;',
    );
  });

  it('… and for a Rust enum variant', () => {
    kept(
      'let mask = (1 << TOKEN) | flags;\nfn LINE_A() {}\nlet LINE_B = 2;\nenum Kind {\n    TOKEN,\n    Other,\n}\n',
      'fn LINE_A() {}', 'let LINE_B = 2;',
    );
  });

  it('… and for a tab-indented Go embedded struct field, which carries no comma at all', () => {
    // Not overfitted to the trailing `,`: an embedded field is a BARE identifier. The
    // indent is what disqualifies it, so dropping the comma alone would not close this.
    kept(
      'x := 1 << TOKEN\nLINE_A := compute()\nLINE_B := 2\ntype Server struct {\n\tTOKEN\n\tName string\n}\n',
      'LINE_A := compute()', 'LINE_B := 2',
    );
  });

  /**
   * THE COST OF THE ARMING NARROWING, BOUNDED — and why it is not symmetric.
   *
   * The fix above requires the arming terminator at column 0. Applied bluntly that
   * breaks `<<-`, whose ENTIRE PURPOSE is to strip leading TABS from the body and the
   * closer so a heredoc can sit inside a function, `if` or loop — the normal shape in
   * the shell scripts where heredoc secrets actually live. That trade is the wrong
   * direction: over-redaction costs scan fidelity, under-redaction puts a live secret
   * in front of the model and into the logs. So the POSIX rule is applied instead of a
   * blanket one — plain `<<` demands column 0, `<<-`/`<<~` also accept TABS.
   * Spaces are still refused for `<<-`, which is POSIX: `<<-` strips tabs only, so a
   * space-indented closer does not close a real `<<-` heredoc either.
   */
  it('a genuine `cat <<- EOF` with a TAB-indented closer is still redacted', () => {
    gone069(`deploy() {\n\tcat <<- EOF > /run/secrets/db_password\n\t${S}\n\tEOF\n}\n`);
  });

  it('… and `<<-` tab-indentation does NOT leak back to plain `<<`', () => {
    // The narrowing that closes the enum/struct false-arm survives: a plain `<<`
    // shift still requires its terminator at the margin, so a tab-indented one
    // does not arm it.
    kept('x := 1 << TOKEN\nLINE_A := compute()\ntype Server struct {\n\tTOKEN\n}\n', 'LINE_A := compute()');
  });

  it('a PHP spaced heredoc closed by the canonical `EOT;` still redacts', () => {
    // The punctuation the arming index keeps, so narrowing it to `;)` is not a
    // silent removal of the PHP form.
    gone069(`$password = <<< EOT\n${S}\nEOT;\n`);
  });

  it('the spaced form is NOT armed without a following terminator', () => {
    // Deliberate asymmetry with the abutting form, which needs no terminator.
    // Here the terminator IS the disambiguator, so absent it there is no signal
    // distinguishing a heredoc from a shift expression.
    kept(`cat << EOF > .env.password\nLINE_A\nLINE_B\n`, 'LINE_A', 'LINE_B');
  });

  it('stays linear — the R4-1 quadratic must not come back', () => {
    // 8k lines of heredoc-SHAPED C++ with no terminators: the exact input that
    // made the removed pre-scan quadratic. Asserted as a ratio against a 1k-line
    // baseline rather than a wall-clock threshold, which is stable across machines.
    const mk = (n: number) => Array.from({ length: n }, (_, k) => `std::cerr << TOKEN_${k} << endl;`).join('\n');
    const small = mk(1000);
    const large = mk(8000);
    // CPU time (cpuMs), the fastest of 5 runs of each size, the two sizes
    // interleaved. A single wall-clock timing failed a fresh-clone run in an
    // independent check, and the fastest of 5 wall-clock runs per size still
    // failed one at a load average of 45-86 (3.6 ms -> 96.8 ms) with nothing
    // wrong: time spent waiting for a CPU is not the computation's cost.
    const t = (s: string) => cpuMs(() => redactSecrets(s));
    t(small); t(large); // warm
    let b1 = Infinity;
    let b8 = Infinity;
    for (let i = 0; i < 5; i++) { b1 = Math.min(b1, t(small)); b8 = Math.min(b8, t(large)); }
    const ms1 = Math.max(b1, 0.5);
    const ms8 = b8;
    // 8x the input. Linear would be ~8x; quadratic ~64x. 20x leaves generous
    // headroom for noise while still failing a genuine reintroduction.
    expect(ms8 / ms1, `scaling looks super-linear: ${ms1.toFixed(1)}ms -> ${ms8.toFixed(1)}ms`).toBeLessThan(20);
  });
});
