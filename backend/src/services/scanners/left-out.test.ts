/**
 * The shapes that make a default exclusion visible (left-out.ts): what a scanner left out of a
 * scan, and the mark on a finding a default rule set aside.
 */
import { describe, it, expect } from 'vitest';
import {
  LEFT_OUT_MAX_EXAMPLES, DEFAULT_EXCLUSION_REASON_PREFIX,
  leftOutFiles, leftOutByCap, leftOutCounted, leftOutUncounted, leftOutList,
  withDefaultExclusion, defaultExclusionOf, defaultExclusionReason,
} from './left-out.js';
import type { NormalizedFinding } from '../../types/index.js';

const RULE = { rule: 'tool.skip-vendor', what: 'files under vendor/', why: 'third-party code', source: '--exclude-dir=vendor' };

function finding(metadata?: Record<string, unknown>): NormalizedFinding {
  return {
    ruleId: 'R1', severity: 'high', title: 't', description: 'd', filePath: 'tests/a.py', lineNumber: 3, columnNumber: null,
    codeSnippet: null, cweId: null, owaspCategory: null, fixAvailable: false, fixDescription: null, ...(metadata ? { metadata } : {}),
  } as NormalizedFinding;
}

describe('what a scanner left out', () => {
  it('a path rule counts the files of this target it leaves out and names some of them', () => {
    const files = ['src/a.go', 'vendor/x/b.go', 'vendor/y/c.go', 'pkg/vendor/d.go'];
    expect(leftOutFiles(RULE, files, (f) => f.startsWith('vendor/'))).toEqual({
      ...RULE, count: 2, unit: 'files', examples: ['vendor/x/b.go', 'vendor/y/c.go'],
    });
  });

  it('a path rule that matched nothing is still listed, with a measured 0 and no examples', () => {
    expect(leftOutFiles(RULE, ['src/a.go'], (f) => f.startsWith('vendor/'))).toEqual({ ...RULE, count: 0, unit: 'files' });
  });

  it(`at most ${LEFT_OUT_MAX_EXAMPLES} examples are kept, sorted, without repeats; the count is of all of them`, () => {
    const files = Array.from({ length: 50 }, (_, i) => `vendor/f${String(49 - i).padStart(2, '0')}.go`);
    const got = leftOutFiles(RULE, [...files, files[0]], () => true);
    expect(got.count).toBe(51);
    expect(got.examples).toHaveLength(LEFT_OUT_MAX_EXAMPLES);
    expect(got.examples?.[0]).toBe('vendor/f00.go');
    expect(new Set(got.examples).size).toBe(LEFT_OUT_MAX_EXAMPLES);
  });

  it('a cap that cut results says how many; a cap that did not bite left nothing out', () => {
    expect(leftOutByCap(RULE, 250, 200)).toEqual({ ...RULE, count: 50, unit: 'findings' });
    expect(leftOutByCap(RULE, 200, 200)).toBeNull();
    expect(leftOutByCap(RULE, 3, 200)).toBeNull();
    expect(leftOutByCap(RULE, 12, 10, 'mutants')).toEqual({ ...RULE, count: 2, unit: 'mutants' });
  });

  it('a counted rule carries its count and examples; an uncounted one carries null, never a number', () => {
    expect(leftOutCounted(RULE, 4, 'commits')).toEqual({ ...RULE, count: 4, unit: 'commits' });
    expect(leftOutCounted(RULE, 2, 'rules', ['G115', 'G701'])).toEqual({ ...RULE, count: 2, unit: 'rules', examples: ['G115', 'G701'] });
    expect(leftOutUncounted(RULE, 'findings')).toEqual({ ...RULE, count: null, unit: 'findings' });
  });

  it('carries the kind of a count a rule gives, and none on an uncounted rule (a kind describes a number)', () => {
    expect(leftOutCounted({ ...RULE, countKind: 'upper-bound' }, 3, 'fingerprints')).toEqual({ ...RULE, countKind: 'upper-bound', count: 3, unit: 'fingerprints' });
    expect(leftOutFiles({ ...RULE, countKind: 'partial' }, ['a/x'], () => true).countKind).toBe('partial');
    expect('countKind' in leftOutUncounted({ ...RULE, countKind: 'lower-bound' }, 'files')).toBe(false);
  });

  it('the list keeps the entries that are there and is absent when there are none', () => {
    const a = leftOutCounted(RULE, 1, 'files');
    expect(leftOutList(a, null, undefined, leftOutByCap(RULE, 1, 5))).toEqual([a]);
    expect(leftOutList(null, leftOutByCap(RULE, 1, 5))).toBeUndefined();
    expect(leftOutList()).toBeUndefined();
  });
});

describe('a finding a default rule set aside', () => {
  const EX = { rule: 'gitleaks.allowlist-tests', why: 'test fixtures hold made-up credentials', source: 'scanner-configs/gitleaks.toml [allowlist] paths' };

  it('is still the finding, with the rule in its metadata and its other metadata kept', () => {
    const marked = withDefaultExclusion(finding({ scanSource: 'filesystem' }), EX);
    expect(marked.ruleId).toBe('R1');
    expect(marked.metadata).toEqual({ scanSource: 'filesystem', defaultExclusion: EX });
    expect(defaultExclusionOf(marked)).toEqual(EX);
  });

  it('a finding without the mark, or with a malformed one, has none', () => {
    expect(defaultExclusionOf(finding())).toBeNull();
    expect(defaultExclusionOf(finding({ defaultExclusion: 'yes' }))).toBeNull();
    expect(defaultExclusionOf(finding({ defaultExclusion: { rule: 'x', why: '' , source: 's' } }))).toBeNull();
    expect(defaultExclusionOf(finding({ defaultExclusion: { rule: 'x', why: 'y' } }))).toBeNull();
  });

  it('its dismissal reason names the rule, the reason and where the rule lives', () => {
    const reason = defaultExclusionReason(EX);
    expect(reason.startsWith(DEFAULT_EXCLUSION_REASON_PREFIX)).toBe(true);
    expect(reason).toBe('[Auto] Default exclusion gitleaks.allowlist-tests: test fixtures hold made-up credentials (scanner-configs/gitleaks.toml [allowlist] paths)');
  });
});
