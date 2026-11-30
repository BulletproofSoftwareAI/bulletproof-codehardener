/**
 * The one reader of stored `evidence.leftOut` (left-out-rows.ts): which rows it
 * reads, what it keeps, what it counts as malformed, and how it reads a count's
 * kind. Every consumer (scan API, Markdown/SARIF/GitLab reports, the signed v3
 * predicate) goes through it, so these rules are tested once, here.
 *
 * Shapes are the stored rows `scan.queue.ts toExecutedEntry` writes. The gosec
 * row is gosec.ts's partial-run result (2026-11-15, read from the adapter at
 * 3f07a4b): `success: true, skipped: true, skipReason: 'analysis_incomplete'`,
 * its findings stored, and `evidence.leftOut` with `gosec.exclude-dirs` and
 * `gosec.nosec`. The independent review (claim 8) printed `report/API rows: 0`
 * and `signed entries: []` for that row.
 */
import { describe, it, expect } from 'vitest';
import {
  leftOutRowsOf,
  leftOutRowsAndDropsOf,
  leftOutOfRow,
  narrowLeftOut,
  formatLeftOutCount,
  rowProducedResult,
} from './left-out-rows.js';

const entry = (o: Record<string, unknown> = {}) => ({ rule: 'x.r', what: 'w', why: 'y', source: 's', count: 1, unit: 'files', ...o });

const gosecPartial = {
  scanner: 'gosec', success: true, skipped: true, skipReason: 'analysis_incomplete', findings: 3,
  evidence: { leftOut: [
    entry({ rule: 'gosec.exclude-dirs', count: 12, unit: 'files', countKind: 'partial' }),
    entry({ rule: 'gosec.nosec', count: 2, unit: 'findings' }),
  ] },
};

describe('which stored rows are read (claim 8)', () => {
  it('reads a partial run (skipped, analysis_incomplete): it ran and its findings are stored', () => {
    expect(leftOutRowsOf([gosecPartial]).map((r) => r.rule)).toEqual(['gosec.exclude-dirs', 'gosec.nosec']);
    expect(leftOutOfRow(gosecPartial).map((e) => e.rule)).toEqual(['gosec.exclude-dirs', 'gosec.nosec']);
  });

  it('does not read a row that did not run (any other skip reason) or failed', () => {
    const notRun = { ...gosecPartial, skipReason: 'no_matching_files' };
    const failed = { ...gosecPartial, success: false, skipped: false, skipReason: null };
    const failedPartial = { ...gosecPartial, success: false };
    for (const row of [notRun, failed, failedPartial]) {
      expect(rowProducedResult(row)).toBe(false);
      expect(leftOutRowsOf([row])).toEqual([]);
      expect(leftOutOfRow(row)).toEqual([]);
    }
  });

  it('reads a completed run', () => {
    expect(rowProducedResult({ success: true, skipped: false })).toBe(true);
    expect(rowProducedResult({ success: true })).toBe(true);
  });
});

describe('a malformed count is malformed (claim b)', () => {
  it('drops an entry whose count is negative, fractional, a string or absent, and counts each drop', () => {
    const row = { scanner: 'x', success: true, evidence: { leftOut: [
      entry({ rule: 'x.ok', count: 2 }),
      entry({ rule: 'x.neg', count: -3 }),
      entry({ rule: 'x.frac', count: 2.5 }),
      entry({ rule: 'x.str', count: '4' }),
      entry({ rule: 'x.absent', count: undefined }),
      entry({ rule: 'x.null', count: null }),
    ] } };
    const { rows, dropped } = leftOutRowsAndDropsOf([row]);
    expect(rows.map((r) => [r.rule, r.count])).toEqual([['x.ok', 2], ['x.null', null]]);
    expect(dropped).toEqual([{ scanner: 'x', entries: 4 }]);
  });

  it('drops an entry whose countKind is not one of the kinds', () => {
    expect(narrowLeftOut([entry({ countKind: 'about' })])).toEqual([]);
    expect(leftOutRowsAndDropsOf([{ scanner: 'x', success: true, evidence: { leftOut: [entry({ countKind: 7 })] } }]).dropped)
      .toEqual([{ scanner: 'x', entries: 1 }]);
  });
});

describe('the kind of a count (claim 9)', () => {
  it('keeps the kind an adapter set', () => {
    expect(narrowLeftOut([
      entry({ count: 0, countKind: 'partial' }),
      entry({ count: 5, countKind: 'lower-bound' }),
      entry({ count: 3, countKind: 'upper-bound' }),
      entry({ count: 9, countKind: 'exact' }),
    ]).map((e) => e.countKind)).toEqual(['partial', 'lower-bound', 'upper-bound', 'exact']);
  });

  it('reads a count without a kind as exact unless `what` says it is not the whole effect', () => {
    expect(narrowLeftOut([entry({ count: 4 })])[0]).toMatchObject({ count: 4 });
    expect(narrowLeftOut([entry({ count: 4 })])[0].countKind).toBeUndefined();
  });

  it('reads a count with no kind as not counted when `what` qualifies it (never a number that reads as exact)', () => {
    for (const what of [
      'Go files under vendor/ and testdata/. The count is of testdata/; files under vendor/ are NOT counted',
      'Configs other than the one run. The file listing was cut at its limit, so this is a lower bound.',
      'files under node_modules. At least this many: the listing stopped at 50,000 files.',
    ]) {
      const [e] = narrowLeftOut([entry({ count: 12, what })]);
      expect(e.count, what).toBeNull();
      expect(e.countKind, what).toBeUndefined();
    }
  });

  it('an explicit kind wins over the words in `what`', () => {
    const [e] = narrowLeftOut([entry({ count: 2, countKind: 'exact', what: 'the directories present are counted; the files in them are NOT counted' })]);
    expect(e).toMatchObject({ count: 2, countKind: 'exact' });
  });

  it('drops the kind of an entry that is not counted', () => {
    expect(narrowLeftOut([entry({ count: null, countKind: 'lower-bound' })])[0].countKind).toBeUndefined();
  });

  it('says the kind in the count label', () => {
    expect(formatLeftOutCount({ count: 12, unit: 'files' })).toBe('12 files');
    expect(formatLeftOutCount({ count: 12, unit: 'files', countKind: 'exact' })).toBe('12 files');
    expect(formatLeftOutCount({ count: 12, unit: 'files', countKind: 'lower-bound' })).toBe('at least 12 files');
    expect(formatLeftOutCount({ count: 0, unit: 'files', countKind: 'partial' })).toBe('at least 0 files (only part counted)');
    expect(formatLeftOutCount({ count: 3, unit: 'fingerprints', countKind: 'upper-bound' })).toBe('at most 3 fingerprints');
    expect(formatLeftOutCount({ count: null, unit: 'files' })).toBe('not counted');
  });
});
