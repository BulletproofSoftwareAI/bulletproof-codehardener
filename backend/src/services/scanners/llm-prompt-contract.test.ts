/**
 * INC-1 prompt contract — T1-T12, T26-T28.
 *
 * Proof obligations for REQ-SB-040, -041, -042 (INC1-01), REQ-SB-050 (INC1-02) and
 * REQ-SB-043, -044 (INC1-03). Specified in TODO/INC1-01-ws3-prompt-exclusions.md §8,
 * TODO/INC1-02-ws4-cross-artifact-directive.md §7, and
 * TODO/INC1-03-severity-critical-and-categories.md §10.2.
 *
 * THE ORACLE IS `scripts/llm-scan-local.py`, READ FROM DISK AT TEST TIME.
 * See INC1-01 §8.1. A byte comparison against a literal pasted into this file would
 * be worthless: an implementer who copies the constant out of the TypeScript they
 * just wrote satisfies both the equality assertion and the byte-length check while
 * proving nothing. The Python script is the transport that produced the A/B evidence
 * this whole increment is graded against (reports/llm-scan-ab/fixed.json vs
 * shipped.json), so it is the source of truth; the TypeScript is the artefact under
 * test.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

import {
  REVIEW_SYSTEM_PROMPT,
  CONFIDENCE_SYSTEM_PROMPT,
  FIXED_EXCLUSIONS,
  CROSS_ARTIFACT_DIRECTIVE,
  parseFindings,
} from './llm-vuln-scan.js';

/**
 * `__dirname` under vitest: precedent `llm-patch.test.ts:172` already uses it in
 * this same directory. From `backend/src/services/scanners/`, four levels up is the
 * repo root.
 */
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const ORACLE_PATH = path.join(REPO_ROOT, 'scripts', 'llm-scan-local.py');

/** Extract a Python triple-quoted constant body, verbatim, from the oracle script. */
function oracleConstant(name: 'FIXED_EXCLUSIONS' | 'CROSS_ARTIFACT_DIRECTIVE'): string {
  const src = readFileSync(ORACLE_PATH, 'utf8');
  const m = src.match(new RegExp(`${name} = """([\\s\\S]*?)"""`));
  if (!m) {
    throw new Error(
      `INC-1 prompt oracle broken: could not extract ${name} from ${ORACLE_PATH}. ` +
        'This suite refuses to fall back to an in-test literal — see INC1-01 §8.1.',
    );
  }
  return m[1];
}

const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

// FAIL LOUDLY, never skip. If the oracle is missing or the regex misses, the helper
// throws and this suite goes red. There is no in-test-literal fallback and no
// skip-if-absent branch — a silent fallback would restore exactly the tautology
// INC1-01 §8.1 removes.

describe('INC1-01 / REQ-SB-040 + REQ-SB-041 — the exclusion block is the validated text', () => {
  it('T1: FIXED_EXCLUSIONS is byte-identical to the A/B oracle', () => {
    const oracle = oracleConstant('FIXED_EXCLUSIONS');
    expect(FIXED_EXCLUSIONS).toBe(oracle); // primary: disk oracle
    expect(Buffer.byteLength(FIXED_EXCLUSIONS, 'utf8')).toBe(1675); // secondary guard
    expect(sha256(FIXED_EXCLUSIONS)).toBe(
      '9eea351c92943d98dc6f308c8eb1857a5ae4be5aa91b91f23414aa315b0fd065',
    ); // secondary guard
    expect(FIXED_EXCLUSIONS.split('\n')).toHaveLength(25);
  });

  it('T1b: the em dash (U+2014) is the only non-ASCII codepoint, and it survived', () => {
    // A single em-dash -> hyphen substitution by an editor or formatter would change
    // the digest above. This names the hazard explicitly so a failure is diagnosable.
    const nonAscii = new Set(
      [...FIXED_EXCLUSIONS].filter((c) => c.codePointAt(0)! > 127).map((c) => c.codePointAt(0)),
    );
    expect([...nonAscii]).toEqual([0x2014]);
    expect(FIXED_EXCLUSIONS).toContain('(common false positives — skip even if technically present)');
  });

  it('T2: REVIEW_SYSTEM_PROMPT contains the block verbatim', () => {
    expect(REVIEW_SYSTEM_PROMPT.includes(FIXED_EXCLUSIONS)).toBe(true);
  });

  it('T3: the over-broad env-var bullet is gone from the prompt', () => {
    expect(REVIEW_SYSTEM_PROMPT).not.toContain('env vars and CLI flags as the attack vector');
  });

  it('T4: the over-broad volumetric-DoS bullet is gone from the prompt', () => {
    expect(REVIEW_SYSTEM_PROMPT).not.toContain('volumetric DoS / rate-limiting / resource-exhaustion');
  });

  it('T5: the replaced missing-hardening wording is gone from the prompt', () => {
    expect(REVIEW_SYSTEM_PROMPT).not.toContain(
      'missing hardening / best-practice gaps with no concrete exploit',
    );
  });

  it('T6: the EXPLICITLY IN SCOPE section and both reopened classes are present', () => {
    expect(REVIEW_SYSTEM_PROMPT).toContain(
      'EXPLICITLY IN SCOPE (do NOT skip these — they are the highest-value classes):',
    );
    expect(REVIEW_SYSTEM_PROMPT).toContain('INSECURE SHIPPED DEFAULTS.');
    expect(REVIEW_SYSTEM_PROMPT).toContain('ABSENT RESOURCE CEILINGS.');
  });
});

describe('INC1-01 / REQ-SB-042 — no reopened class survives as a confidence-lowering signal', () => {
  it('T7: CONFIDENCE_SYSTEM_PROMPT names neither reopened class as a false-positive pattern', () => {
    expect(CONFIDENCE_SYSTEM_PROMPT).not.toContain('volumetric DoS');
    expect(CONFIDENCE_SYSTEM_PROMPT).not.toContain('env-var vector');
  });

  it('T8: CONFIDENCE_SYSTEM_PROMPT carries the explicit non-penalty sentence', () => {
    expect(CONFIDENCE_SYSTEM_PROMPT).toContain(
      "Do NOT lower confidence because a finding's vector is a configuration default " +
        'or a missing server-side resource ceiling — insecure shipped defaults and ' +
        'absent resource ceilings are explicitly in scope.',
    );
  });

  it('T8b: the narrowed replacements are present, so the class was narrowed rather than deleted', () => {
    expect(CONFIDENCE_SYSTEM_PROMPT).toContain(
      'pure bandwidth flooding with no server-side design defect',
    );
    expect(CONFIDENCE_SYSTEM_PROMPT).toContain('missing-hardening-with-no-exploit-path');
  });
});

describe('INC1-02 / REQ-SB-050 — the cross-artifact directive, verbatim and correctly positioned', () => {
  it('T9: CROSS_ARTIFACT_DIRECTIVE is byte-identical to the A/B oracle', () => {
    const oracle = oracleConstant('CROSS_ARTIFACT_DIRECTIVE');
    expect(CROSS_ARTIFACT_DIRECTIVE).toBe(oracle); // primary
    expect(Buffer.byteLength(CROSS_ARTIFACT_DIRECTIVE, 'utf8')).toBe(762); // secondary
    expect(sha256(CROSS_ARTIFACT_DIRECTIVE)).toBe(
      'dfc46f7ab98d00e9758e11b872ecf1cd08ff8ab250b8b664fc2d2970efce3479',
    ); // secondary
    expect(CROSS_ARTIFACT_DIRECTIVE.startsWith('\n')).toBe(true);
    expect(CROSS_ARTIFACT_DIRECTIVE.endsWith('\n')).toBe(true);
  });

  it('T10: position and surrounding newlines, in one assertion', () => {
    // The single most likely builder error is getting this wrong by one newline.
    // The reference composes `{exclusions}\n{extra}\nFor each...`; this asserts the
    // TypeScript template produces byte-for-byte the same sequence.
    expect(
      REVIEW_SYSTEM_PROMPT.includes(
        FIXED_EXCLUSIONS + '\n' + CROSS_ARTIFACT_DIRECTIVE + '\n' + 'For each finding you DO report,',
      ),
    ).toBe(true);
  });

  it('T11: the directive precedes the OUTPUT contract', () => {
    expect(REVIEW_SYSTEM_PROMPT.indexOf('CROSS-ARTIFACT CORRELATION')).toBeGreaterThan(-1);
    expect(REVIEW_SYSTEM_PROMPT.indexOf('CROSS-ARTIFACT CORRELATION')).toBeLessThan(
      REVIEW_SYSTEM_PROMPT.indexOf('OUTPUT — one block per finding'),
    );
  });
});

// ─── T11b — pin TERMINALITY, not merely relative order (INC1-02 §7.1) ──────────
//
// T11 forbids one specific mis-insertion (the directive landing inside the output
// contract). It does NOT forbid appending the directive — or any other instruction
// text — AFTER the terminal region, which is the failure mode ref-evidence §A3
// actually warns about: the format-compliance appendix is "placed last
// deliberately", because without a terminal output contract the model "reliably
// returns a helpful human-readable report instead of the machine-readable blocks,
// which the parser cannot consume." Recency dominates format compliance, so the
// property to assert is LAST, not AFTER.

const TERMINAL_TAIL =
  'If you find nothing reportable in your area after a thorough read, emit a single <finding> ' +
  'with category=none and a one-line note of what you covered.';

describe('INC1-02 §7.1 — the output-contract appendix is terminal', () => {
  it('T11b-i: the output-contract appendix is the LAST thing in the prompt (ref-evidence §A3)', () => {
    // If a later increment adds REQ-SB-046's appendix, THIS is the assertion that
    // must be updated deliberately; T11b-ii and T11b-iii keep holding. Do not
    // silently relax it.
    expect(REVIEW_SYSTEM_PROMPT.trimEnd().endsWith(TERMINAL_TAIL)).toBe(true);
  });

  it('T11b-ii: no instruction-body text appears after the OUTPUT contract begins', () => {
    // The load-bearing one: this is what makes appending the directive at the end of
    // the prompt a test failure rather than a silent regression.
    const i = REVIEW_SYSTEM_PROMPT.indexOf('OUTPUT — one block per finding');
    expect(i).toBeGreaterThan(-1);
    const terminalRegion = REVIEW_SYSTEM_PROMPT.slice(i);
    for (const forbidden of [
      'CROSS-ARTIFACT CORRELATION',
      'DO NOT REPORT',
      'EXPLICITLY IN SCOPE',
      'For each finding you DO report',
    ]) {
      expect(terminalRegion).not.toContain(forbidden);
    }
  });

  it('T11b-iii: the terminal region keeps its internal order', () => {
    const at = (s: string) => REVIEW_SYSTEM_PROMPT.indexOf(s);
    expect(at('OUTPUT — one block per finding')).toBeLessThan(at('SEVERITY: '));
    expect(at('SEVERITY: ')).toBeLessThan(at('If you find nothing reportable'));
  });

  it('T11b-iv: the whole prompt is in strictly increasing document order', () => {
    const at = (s: string) => REVIEW_SYSTEM_PROMPT.indexOf(s);
    const order = [
      'DO NOT REPORT (common false positives',
      'EXPLICITLY IN SCOPE',
      'CROSS-ARTIFACT CORRELATION',
      'For each finding you DO report',
      'OUTPUT — one block per finding',
      'SEVERITY: ',
      'If you find nothing reportable',
    ].map(at);
    expect(order.every((v) => v > -1)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });
});

describe('INC1-02 / REQ-SB-050 — a multi-file citation chain survives the field cap', () => {
  it('T12: a description citing five distinct file:line anchors parses with all five intact', () => {
    const anchors = [
      'src/api/middleware/auth.ts:31',
      'src/config.ts:64',
      '.env.example:27',
      'Dockerfile:41',
      'src/api/server.ts:84',
    ];
    const description =
      `The default deployment fails open. ${anchors[0]} reads a bypass flag; ` +
      `${anchors[1]} defaults that flag to an empty string; ${anchors[2]} never sets it; ` +
      `${anchors[3]} builds the image without it; ${anchors[4]} publishes the listener.`;
    const block = `<finding>
<id>F-01</id>
<file>src/api/middleware/auth.ts</file>
<line>31</line>
<category>auth-bypass</category>
<severity>CRITICAL</severity>
<confidence>0.9</confidence>
<title>Unauthenticated admin authority in the default deployment</title>
<description>${description}</description>
<exploit_scenario>An unauthenticated caller reaches /admin on the published listener.</exploit_scenario>
<recommendation>Fail closed when the bypass flag is unset.</recommendation>
</finding>`;

    const [f] = parseFindings(block);
    expect(f).toBeDefined();
    // MAX_FIELD_CHARS = 2000; a realistic 5-file chain must fit with room to spare,
    // so the directive's output is not silently truncated.
    expect(description.length).toBeLessThan(2000);
    expect(f.description.length).toBeLessThanOrEqual(2000);
    for (const a of anchors) expect(f.description).toContain(a);
  });
});

describe('INC1-03 / REQ-SB-044 + REQ-SB-043 — the prompt offers CRITICAL and the three categories', () => {
  it('T26: the severity enum offers CRITICAL, and the old three-value enum is gone', () => {
    expect(REVIEW_SYSTEM_PROMPT).toContain('<severity>{CRITICAL | HIGH | MEDIUM | LOW}</severity>');
    expect(REVIEW_SYSTEM_PROMPT).not.toContain('<severity>{HIGH | MEDIUM | LOW}</severity>');
  });

  it('T27: the exact normative CRITICAL definition is present', () => {
    expect(REVIEW_SYSTEM_PROMPT).toContain(
      'CRITICAL = unauthenticated attacker gains broad authority or data access in the default deployment.',
    );
  });

  it('T27b: the CRITICAL clause matches the oracle line, and the HIGH clause U+2192 survived', () => {
    // The whole SEVERITY line is byte-copied from scripts/llm-scan-local.py:154, so
    // the arrow is never retyped. Re-derive the oracle line here rather than trusting
    // the edit.
    const oracleSrc = readFileSync(ORACLE_PATH, 'utf8');
    const oracleSeverityLine = oracleSrc
      .split('\n')
      .find((l) => l.startsWith('SEVERITY: CRITICAL = unauthenticated attacker'));
    expect(oracleSeverityLine).toBeDefined();
    expect(REVIEW_SYSTEM_PROMPT).toContain(oracleSeverityLine!);
    expect(REVIEW_SYSTEM_PROMPT).toContain('→ RCE, data breach, auth bypass');
  });

  it('T28: the category enum offers all three reopened categories, before the trailing ellipsis', () => {
    expect(REVIEW_SYSTEM_PROMPT).toContain(
      'insecure-default | missing-resource-limit | plaintext-transport | ...}</category>',
    );
    for (const c of ['insecure-default', 'missing-resource-limit', 'plaintext-transport']) {
      expect(REVIEW_SYSTEM_PROMPT).toContain(c);
    }
  });
});
