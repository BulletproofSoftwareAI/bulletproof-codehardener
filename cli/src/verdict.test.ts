import { describe, it, expect } from 'vitest';
import { evaluateGate, totalFindings, VALID_FAIL_ON } from './verdict.js';

/**
 * These execute the gate rather than grepping for it.
 *
 * The defect class this whole change addresses is "a control that is present in
 * the source and cannot fire", so a test that only asserts the control is
 * PRESENT reproduces the defect at the test layer. Every assertion below calls
 * `evaluateGate` and reads the exit code it actually returns.
 */
describe('CLI verdict gate — REQ-SB-061 / operator ruling Q22', () => {
  const clean = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  it("fails on the terminal 'unknown' verdict even with zero findings", () => {
    const gate = evaluateGate('unknown', clean, 'high');
    expect(gate.exitCode).toBe(1);
    expect(gate.messages.join(' ')).toContain('could not assess this code');
  });

  it("is NOT suppressible by --fail-on never — the whole point of the ordering", () => {
    // `never` opts out of the SEVERITY gate. It cannot opt out of "nothing was
    // assessed", because that is the absence of a result rather than a result.
    expect(evaluateGate('unknown', clean, 'never').exitCode).toBe(1);
    expect(evaluateGate('unknown', clean, 'none').exitCode).toBe(1);
  });

  it('fires BEFORE the --fail-on validation, so a bad value cannot mask it', () => {
    const gate = evaluateGate('unknown', clean, 'not-a-severity');
    expect(gate.exitCode).toBe(1);
    // The not-assessed message, not the unsupported-value message.
    expect(gate.messages.join(' ')).toContain('could not assess this code');
    expect(gate.messages.join(' ')).not.toContain('unsupported --fail-on');
  });

  it('treats an absent or null riskLevel as unknown — fails closed', () => {
    expect(evaluateGate(undefined, clean, 'never').exitCode).toBe(1);
    expect(evaluateGate(null, clean, 'never').exitCode).toBe(1);
  });

  it('passes a genuinely clean, genuinely assessed scan', () => {
    const gate = evaluateGate('excellent', clean, 'high');
    expect(gate.exitCode).toBe(0);
    expect(gate.messages).toEqual([]);
  });
});

describe('CLI --fail-on severity arms', () => {
  const counts = { critical: 0, high: 0, medium: 2, low: 5, info: 9 };

  it('refuses an unrecognised value rather than passing ungated', () => {
    const gate = evaluateGate('good', counts, 'HIGH');
    expect(gate.exitCode).toBe(1);
    expect(gate.messages.join(' ')).toContain('unsupported --fail-on');
  });

  it('accepts every advertised value', () => {
    for (const level of VALID_FAIL_ON) {
      const gate = evaluateGate('good', { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, level);
      expect(gate.exitCode, `'${level}' should be accepted`).toBe(0);
    }
  });

  it('each arm fails on its own severity AND everything above it', () => {
    // 2 medium + 5 low present, nothing higher.
    expect(evaluateGate('good', counts, 'critical').exitCode).toBe(0);
    expect(evaluateGate('good', counts, 'high').exitCode).toBe(0);
    expect(evaluateGate('good', counts, 'medium').exitCode).toBe(1);
    expect(evaluateGate('good', counts, 'low').exitCode).toBe(1);
  });

  it("'never' and 'none' are the same opt-out, and neither blocks on findings", () => {
    const loud = { critical: 9, high: 9, medium: 9, low: 9, info: 9 };
    expect(evaluateGate('critical', loud, 'never').exitCode).toBe(0);
    expect(evaluateGate('critical', loud, 'none').exitCode).toBe(0);
  });

  it('info findings alone never block — no arm counts them', () => {
    expect(evaluateGate('good', { critical: 0, high: 0, medium: 0, low: 0, info: 40 }, 'low').exitCode).toBe(0);
  });
});

describe('totalFindings sums the severity MAP', () => {
  it('sums rather than rendering the object', () => {
    expect(totalFindings({ critical: 1, high: 2, medium: 3, low: 4, info: 5 })).toBe(15);
  });

  it('is 0 for null/undefined rather than NaN or "[object Object]"', () => {
    expect(totalFindings(null)).toBe(0);
    expect(totalFindings(undefined)).toBe(0);
  });

  it('an empty map is 0 — the value the old truthiness check got wrong', () => {
    // `if (scan.findingsCount)` was true for `{}`, so `status` printed
    // "Findings: [object Object]" for a scan with none.
    expect(totalFindings({})).toBe(0);
  });
});
