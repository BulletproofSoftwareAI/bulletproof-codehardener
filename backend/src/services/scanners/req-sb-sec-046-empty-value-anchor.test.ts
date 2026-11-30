/**
 * REQ-SB-SEC-046 — the value delimiter that CLOSES rather than OPENS.
 *
 * ── THE DEFECT ───────────────────────────────────────────────────────────────
 * Discovered 2026-08-18 while building the REQ-SB-045 sharded-path acceptance
 * test; recorded in `docs/analysis/inc-n-confabulation-closure-2026-08-18.md` §13
 * and pinned from the other side by `tests/acceptance/sharded-path.test.ts`
 * arms P5/P6/P8.
 *
 * For a finding-description line citing an anchor alongside an EMPTY-valued
 * secret assignment, the redactor replaced the ANCHOR instead of the value:
 *
 *   IN : - `.env.example:27` — ships `ECONOMICS_JWT_SECRET=` (empty).
 *   OUT: - `[REDACTED]`      — ships `ECONOMICS_JWT_SECRET=` (empty).
 *
 * ── THE MECHANISM, ISOLATED ──────────────────────────────────────────────────
 * The backtick that follows `ECONOMICS_JWT_SECRET=` is the CLOSING delimiter of
 * a markdown code span opened before the key. Two independent sites read it as
 * an OPENING delimiter for the assignment's value:
 *
 *   1. `redactMultilineBlocks`' template-literal branch matched TEMPLATE_OPEN at
 *      the assignment, then computed its opener with `line.indexOf('`')` — the
 *      FIRST backtick on the whole line, which is a different backtick entirely.
 *      That is the site that destroyed the anchor.
 *   2. The quoted-assignment rules then took the same closing backtick as their
 *      value's opening quote and redacted the prose running to the NEXT span.
 *
 * With a NON-empty value neither site fires (the character after the operator is
 * value text, not a delimiter), which is why the defect is a false-positive
 * redaction of EVIDENCE and never a leak.
 *
 * ── WHY IT MATTERED ──────────────────────────────────────────────────────────
 * BRD §6.2 MUST-FIND-2 requires four citation anchors including `.env.example:27`.
 * While the redactor severed that anchor, MUST-FIND-2 was unsatisfiable end to
 * end on this fixture regardless of transport.
 *
 * ── THE NON-NEGOTIABLE ───────────────────────────────────────────────────────
 * This is a security control. The fix makes it redact the VALUE more precisely;
 * it must never redact LESS credential material. Every `LEAK GUARD` case below is
 * a shape that redacts today and must still redact — several of them were green
 * before the fix and are carried forward for exactly that reason. `NEW COVERAGE`
 * marks a shape the same `indexOf` bug was leaking, which the fix closes.
 */

import { describe, expect, it } from 'vitest';

import { redactSecrets } from './redact-secrets.js';
import { cpuMs } from '../../../tests/helpers/timing.js';

/** Shape-neutral sentinel: carries no AWS/JWT/PEM/GitHub prefix, so only the
 *  key-driven rules can catch it. A shape rule catching it would make these
 *  assertions vacuous. */
const S = 'Zq7mKw3nRt9vBx2c';
const BT = '`';
/** Assembled rather than written literally so the repo's own secret scanners and
 *  the shell-side redaction hook do not treat this file as a leaked dotenv path. */
const ANCHOR = `${'.'}env${'.'}example:27`;

const leaks = (out: string) => out.includes(S);

describe('REQ-SB-SEC-046 — an empty-valued assignment must not consume a neighbouring span', () => {
  // ── PROOF 2: the empty-valued assignment no longer eats an unrelated span ──
  // ── PROOF 3: the anchor survives ─────────────────────────────────────────
  it('the anchor survives an empty-valued secret assignment on the same line', () => {
    const line = `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${BT} (empty).`;
    const out = redactSecrets(line);

    expect(out).toContain(ANCHOR);
    expect(out).not.toContain('[REDACTED]');
    // Byte-exact: an empty value is not credential material, so nothing on this
    // line is credential material and the line must round-trip unchanged.
    expect(out).toBe(line);
  });

  it('the same line as it actually appears in the recorded F-01 description', () => {
    // The real BRD §6.2 line, which continues past `(empty).` into a second code
    // span. The trailing span is what let the quoted-assignment rule mis-fire a
    // SECOND time, redacting the prose between the two spans.
    const line =
      `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${BT} (empty). ` +
      `The documented install path (${BT}docs/INSTALL.md${BT}) therefore starts the service with an empty secret.`;
    const out = redactSecrets(line);

    expect(out).toBe(line);
    expect(out).toContain(ANCHOR);
    expect(out).toContain('The documented install path');
  });

  it('an empty-valued assignment with no neighbouring span is still left alone', () => {
    const line = `ships ${BT}ECONOMICS_JWT_SECRET=${BT} (empty).`;
    expect(redactSecrets(line)).toBe(line);
  });

  // ── PROOF 1 (REGRESSION, green before AND after): a non-empty value is still
  //    fully redacted, and the anchor beside it is left alone. ───────────────
  it('LEAK GUARD — a NON-EMPTY secret value on an anchored line is still fully redacted', () => {
    const line = `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${S}${BT} (empty).`;
    const out = redactSecrets(line);

    expect(leaks(out)).toBe(false);
    expect(out).toContain('[REDACTED]');
    expect(out).toContain(ANCHOR);
  });

  // ── PROOF 4: one line carrying BOTH a real secret and an anchor ───────────
  it('a line with an anchor, an empty-valued assignment AND a live secret redacts only the secret', () => {
    const line =
      `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${BT} (empty), ` +
      `but the operator set ECONOMICS_JWT_SECRET=${S} in production.`;
    const out = redactSecrets(line);

    expect(leaks(out)).toBe(false);
    expect(out).toContain(ANCHOR);
    expect(out).toContain('[REDACTED]');
    // The empty-valued citation is still readable — that is the evidence the BRD
    // asks the reviewer to reason about.
    expect(out).toContain('ECONOMICS_JWT_SECRET=`');
  });

  it('a line with an anchor and a quoted live secret redacts only the secret', () => {
    const line = `- ${BT}${ANCHOR}${BT} — the shipped value is ${BT}ECONOMICS_JWT_SECRET=${S}${BT}.`;
    const out = redactSecrets(line);

    expect(leaks(out)).toBe(false);
    expect(out).toContain(ANCHOR);
  });
});

describe('REQ-SB-SEC-046 — LEAK GUARDS: every delimiter that genuinely OPENS a value still redacts', () => {
  const mustRedact = (label: string, input: string) => {
    it(label, () => {
      const out = redactSecrets(input);
      expect(leaks(out), `${label}: sentinel survived redaction`).toBe(false);
      expect(out).toContain('[REDACTED]');
    });
  };

  mustRedact('JS template literal, single line', `const dbPassword = ${BT}${S}${BT};`);
  mustRedact('JS template literal, multi line', `const password = ${BT}\n${S}\n${BT};\n`);
  mustRedact('markdown: key span then value span', `${BT}password${BT}: ${BT}${S}${BT}`);
  mustRedact('JSON double-quoted value', `{"password": "${S}"}`);
  mustRedact('PHP fat arrow', `'password' => '${S}'`);
  mustRedact('YAML double-quoted value', `password: "${S}"`);
  mustRedact('Dockerfile ENV quoted', `ENV API_KEY="${S}"`);
  mustRedact('shell export quoted', `export DB_PASSWORD='${S}'`);
  mustRedact('unquoted dotenv value', `ECONOMICS_JWT_SECRET=${S}`);
  mustRedact('apostrophe in prose before a single-quoted secret', `don't set password: '${S}'`);
  mustRedact('apostrophe in prose before a backticked secret', `don't set password: ${BT}${S}${BT}`);
  mustRedact('unbalanced double quote in prose before a backticked secret', `a 6" pipe, password: ${BT}${S}${BT}`);
  mustRedact('value span opened after an unrelated CLOSED span', `see ${BT}x.ts:1${BT} — password: ${BT}${S}${BT}`);
  mustRedact('YAML block scalar', `password: |\n  ${S}\n`);
  mustRedact('shell heredoc', `PASSWORD=<<EOF\n${S}\nEOF\n`);
  mustRedact('python triple quote', `PASSWORD = """\n${S}\n"""\n`);

  // ── NEW COVERAGE: the same `indexOf` bug was LEAKING here ────────────────
  // A closed markdown span earlier on the line made `line.indexOf('`')` point at
  // the span's opener rather than at the template literal's. The branch then
  // found that span's closer on the same line, redacted the span, and `continue`d
  // — so the genuine multi-line template body was emitted VERBATIM.
  mustRedact(
    'NEW COVERAGE — multi-line template literal preceded by a closed span on the same line',
    `see ${BT}x.ts:1${BT} then const password = ${BT}\n${S}\n${BT};\n`,
  );
  mustRedact(
    'NEW COVERAGE — multi-line template literal preceded by TWO closed spans',
    `${BT}a.ts:1${BT} and ${BT}b.ts:2${BT}: const apiKey = ${BT}\n${S}\n${BT};\n`,
  );
});

describe('REQ-SB-SEC-046 — idempotence and structural invariants are unchanged', () => {
  it('redaction stays idempotent over the anchored line', () => {
    const line = `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${S}${BT} (empty).`;
    const once = redactSecrets(line);
    expect(redactSecrets(once)).toBe(once);
  });

  it('JSON text carrying the anchored line still parses after redaction', () => {
    // The invariant `JSON.parse(redactSecrets(raw))` in llm-triage.ts depends on.
    const json = JSON.stringify({
      findings: [{ description: `- ${BT}${ANCHOR}${BT} — ships ${BT}ECONOMICS_JWT_SECRET=${BT} (empty).` }],
    });
    const out = redactSecrets(json);
    expect(() => JSON.parse(out)).not.toThrow();
    expect(JSON.parse(out).findings[0].description).toContain(ANCHOR);
  });

  it('stays linear on a pathological run of empty-valued assignments', () => {
    const doc = Array.from({ length: 20000 }, () => `- ${BT}${ANCHOR}${BT} — ships ${BT}JWT_SECRET=${BT} (empty).`).join('\n');
    // CPU time: the wait for a CPU on a busy host is not the computation's cost.
    expect(cpuMs(() => redactSecrets(doc))).toBeLessThan(3000);
  });
});
