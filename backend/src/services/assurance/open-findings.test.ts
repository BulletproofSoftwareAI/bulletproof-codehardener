/**
 * "Zero open" counts open findings of severity low and above; open info findings are
 * counted separately (operator ruling 2026-11-29, "Exclude info from done").
 */
import { describe, it, expect } from 'vitest';
import {
  ACTIONABLE_SEVERITIES,
  INFORMATIONAL_SEVERITY,
  isActionableSeverity,
  splitOpenCounts,
} from './open-findings.js';

describe('open-findings: the definition', () => {
  it('low and above need work; info does not', () => {
    expect([...ACTIONABLE_SEVERITIES]).toEqual(['critical', 'high', 'medium', 'low']);
    expect(INFORMATIONAL_SEVERITY).toBe('info');
    for (const s of ['critical', 'high', 'medium', 'low']) expect(isActionableSeverity(s)).toBe(true);
    expect(isActionableSeverity('info')).toBe(false);
  });

  it('an unknown or missing severity is not counted as work', () => {
    for (const s of ['', 'INFO', 'Low', 'none', null, undefined, 3]) expect(isActionableSeverity(s)).toBe(false);
  });
});

describe('open-findings: splitOpenCounts', () => {
  it('info-only counts are zero open, with the info counted beside it', () => {
    expect(splitOpenCounts({ critical: 0, high: 0, medium: 0, low: 0, info: 7 }))
      .toEqual({ actionable: 0, informational: 7 });
  });

  it('negative control: one low finding is one open finding', () => {
    expect(splitOpenCounts({ critical: 0, high: 0, medium: 0, low: 1, info: 7 }))
      .toEqual({ actionable: 1, informational: 7 });
  });

  it('sums every severity from low up, and ignores total and raw', () => {
    expect(splitOpenCounts({ critical: 1, high: 2, medium: 3, low: 4, info: 5, total: 15, raw: { low: 99 } } as never))
      .toEqual({ actionable: 10, informational: 5 });
  });

  it('reads the numeric strings COUNT(*) returns', () => {
    expect(splitOpenCounts({ critical: '2', high: '0', medium: '1', low: '1', info: '3' }))
      .toEqual({ actionable: 4, informational: 3 });
  });

  it('absent, non-object and malformed counts read as zero, never as NaN', () => {
    expect(splitOpenCounts(null)).toEqual({ actionable: 0, informational: 0 });
    expect(splitOpenCounts(undefined)).toEqual({ actionable: 0, informational: 0 });
    expect(splitOpenCounts('{"low":1}' as never)).toEqual({ actionable: 0, informational: 0 });
    expect(splitOpenCounts({ low: 'x', high: -3, medium: Number.NaN, info: Infinity }))
      .toEqual({ actionable: 0, informational: 0 });
    expect(splitOpenCounts({ low: 2 })).toEqual({ actionable: 2, informational: 0 });
  });
});
