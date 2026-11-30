/**
 * The v3 predicate's `leftOut` section, built from a realistic stored
 * `scans.scanners_executed`.
 *
 * ── The fixture (`__fixtures__/scanners-executed-full-profile.json`) ────────
 * Built 2026-11-15 by a script outside the repository, from:
 *  - the left-out rule texts the adapters emit: every `{ rule, what, why,
 *    source }` literal in backend/src/services/{scanners,queue} at 2a6cda4
 *    (96 rules over 31 scanners; TypeScript AST extraction, an interpolated
 *    value replaced by a number so each text has the length of a real one);
 *  - the REAL `inventoryLeftOut` (scan-target-files.ts) run on this repository's
 *    checkout with `backend/node_modules` installed: 12 `_file_inventory`
 *    entries, node_modules counted at 19,034 files;
 *  - the row projection of scan.queue.ts `toExecutedEntry`, for a `full` profile
 *    scan of 69 analyzers of which 26 report the skips a repository scan with no
 *    DAST context and no LLM consent reports, plus the `_file_inventory` and
 *    `_finding_intake` rows. Skipped rows carry no `leftOut` (the contract).
 * 98 left-out entries survive (24 of them not counted); the stored array is
 * 82,024 bytes of JSON. One entry, `scancode.ignore-minified`, was given
 * `"countKind": "lower-bound"` on 2026-11-15, as scancode.ts now writes it (its
 * `what` says the count is a lower bound; review claim 9).
 *
 * ── Size, measured on that fixture (the test "size" below re-measures it) ───
 * canonicalJson of the whole v3 predicate built from it:
 *   without `what`/`why` (what ships):     32,241 bytes
 *   with `why` added to each entry:        41,036 bytes
 *   with `what` and `why` added:           59,539 bytes
 * of which the `leftOut` section alone is 19,999 / 28,794 / 47,297 bytes, and the
 * v2 part of the predicate (analyzers, coverage, ...) is 12,231 bytes. (Before
 * `countKind` was signed, 2026-11-15, review claim 9: 30,294 / 39,089 / 57,592,
 * section 18,105; the kind adds 1,894 bytes over the 98 entries. The predicate
 * type moved to its GitHub URI on 2026-11-30, adding 34 bytes to each whole
 * predicate and to the v2 part; the `leftOut` section is unchanged.) `what` and
 * `why` would more than double the section and `what` carries per-scan text, so
 * they are not carried (attestation.ts, AttestedLeftOutEntry).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => mockDbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

import {
  toAttestedLeftOut,
  readDefaultExclusionDismissals,
  compareAttestedLeftOutEntries,
} from './attested-left-out.js';
import {
  canonicalJson,
  createScanAttestation,
  type AttestedLeftOut,
  type ScanPredicateV3,
} from './attestation.js';
import { toAttestedAnalyzers } from './scan-coverage.js';
import { leftOutRowsOf } from '../reports/left-out-rows.js';

const FIXTURE: unknown[] = JSON.parse(readFileSync(
  fileURLToPath(new URL('./__fixtures__/scanners-executed-full-profile.json', import.meta.url)), 'utf8'));

type Row = { scanner: string; skipped: boolean; success: boolean; evidence?: { leftOut?: Array<Record<string, unknown>> } };
const rows = () => structuredClone(FIXTURE) as Row[];

/** Deterministic shuffle (the order the scanners happened to finish in). */
function shuffled<T>(items: T[], seed: number): T[] {
  const out = [...items];
  let s = seed;
  for (let i = out.length - 1; i > 0; i--) {
    s = (s * 1103515245 + 12345) % 2147483648;
    const j = s % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/** A v3 predicate as the queue builds it from this fixture. */
async function predicateFrom(scannersExecuted: unknown, leftOut: AttestedLeftOut = toAttestedLeftOut(scannersExecuted, [])) {
  const analyzers = toAttestedAnalyzers(scannersExecuted);
  const attestation = await createScanAttestation('scan-full', 'proj-1', 'demo', {
    profile: 'full',
    analyzers,
    coverage: {
      evaluated: true, totalScanners: analyzers.length, executedCount: 43, notApplicableCount: 20, gapCount: 6,
      gaps: [], ceiling: 749, ceilingApplied: true, scoreBeforeCeiling: 912, explanation: '6 coverage gap(s).',
    },
    transport: { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false },
    consent: { llmAnalysis: 'not_granted', source: 'projects.llm_analysis_enabled', mechanics: 'pre-consent-record', observedAt: '2026-11-15T10:00:00.000Z' },
    startTime: new Date('2026-11-15T09:50:00Z'),
    endTime: new Date('2026-11-15T10:00:00Z'),
    duration: 600000,
    findings: { critical: 0, high: 3, medium: 11, low: 20, info: 4, total: 38 },
    score: 749,
    qualityLevel: 'moderate',
    leftOut,
  });
  return attestation.predicate as ScanPredicateV3;
}

const bytes = (v: unknown) => Buffer.byteLength(canonicalJson(v), 'utf8');

beforeEach(() => {
  vi.clearAllMocks();
});

describe('toAttestedLeftOut — from a realistic stored scanners_executed', () => {
  it('attests every entry the scan API and the reports show, with its scanner, and nothing else', () => {
    const attested = toAttestedLeftOut(rows(), []);
    const shown = leftOutRowsOf(rows());

    expect(attested.recorded).toBe(true);
    expect(attested.entries).toHaveLength(98);
    expect(attested.entries).toHaveLength(shown.length);
    // Same (scanner, rule, count, unit, source) set as the readers that show it.
    const key = (e: { scanner: string; rule: string; count: number | null; unit: string; source: string }) =>
      JSON.stringify([e.scanner, e.rule, e.count, e.unit, e.source]);
    expect(attested.entries.map(key).sort()).toEqual(shown.map(key).sort());
    expect(attested.malformedDropped).toEqual([]);
    expect(attested.dismissedByDefaultRule).toEqual([]);
  });

  it('carries rule, count, unit and source per entry, never examples, what or why', () => {
    const attested = toAttestedLeftOut(rows(), []);
    for (const e of attested.entries) expect(Object.keys(e).sort()).toEqual(['count', 'countKind', 'rule', 'scanner', 'source', 'unit']);
    // The fixture has examples (scan-target paths) on the stored rows; none reach the predicate.
    expect(JSON.stringify(rows())).toContain('backend/node_modules');
    expect(JSON.stringify(attested)).not.toContain('backend/node_modules');
  });

  it('one real entry, as attested', () => {
    const entry = toAttestedLeftOut(rows(), []).entries.find((e) => e.rule === 'file-inventory.skip-dir-node-modules');
    expect(entry).toEqual({
      scanner: '_file_inventory',
      rule: 'file-inventory.skip-dir-node-modules',
      count: 19034,
      countKind: 'exact',
      unit: 'files',
      source: 'backend/src/services/scanners/file-walk.ts DEFAULT_EXCLUDED_DIRS, applied by '
        + 'scan-target-files.ts enumerateScanTargetFiles (find -not -path */<name>/*) with the tracked-file rule of tracked-files.ts',
    });
  });

  it('keeps "not counted" as null, never 0', () => {
    const attested = toAttestedLeftOut(rows(), []);
    expect(attested.entries.filter((e) => e.count === null)).toHaveLength(24);
    expect(attested.entries.find((e) => e.rule === 'trivy.secret-allow-rules')?.count).toBeNull();
    // ...with no kind: a kind describes a number.
    expect(attested.entries.filter((e) => e.countKind === null)).toHaveLength(24);
  });

  // Review claim 9 (2026-11-15): the qualifier that made a count true was only in
  // the unsigned `what`. gosec.ts counts testdata/ files only (vendor/ is NOT
  // counted); measured on a git checkout with 300 tracked vendor/*.go files
  // (probe gosec-vendor-probe.mts, scratch dir of the review fix), the signed
  // entry on 3f07a4b was {count: 0} with nothing saying it was not the whole effect.
  it('signs the kind of every count: as stored, `exact` when none was stored, null when not counted', () => {
    const r = rows();
    const signed = (rule: string) => toAttestedLeftOut(r, []).entries.find((e) => e.rule === rule);
    expect(signed('scancode.ignore-minified')).toMatchObject({ count: 16, countKind: 'lower-bound' });
    r.find((x) => x.scanner === 'bandit')!.evidence!.leftOut!.push(
      { rule: 'gosec.exclude-dirs', what: 'Go files under vendor/ and testdata/; files under vendor/ are NOT counted', why: 'y', source: 's', count: 0, countKind: 'partial', unit: 'files' },
      { rule: 'x.listed', what: 'the fingerprints listed', why: 'y', source: 's', count: 3, countKind: 'upper-bound', unit: 'fingerprints' },
    );
    expect(signed('gosec.exclude-dirs')).toMatchObject({ count: 0, countKind: 'partial' });
    expect(signed('x.listed')).toMatchObject({ count: 3, countKind: 'upper-bound' });
  });

  it('signs a count only words qualify, with no kind, as not counted (never a number that reads as exact)', () => {
    const r = rows();
    r.find((x) => x.scanner === 'bandit')!.evidence!.leftOut!.push(
      { rule: 'x.unmarked', what: 'files under vendor/ are NOT counted: the listing never enters them', why: 'y', source: 's', count: 0, unit: 'files' },
    );
    expect(toAttestedLeftOut(r, []).entries.find((e) => e.rule === 'x.unmarked')).toMatchObject({ count: null, countKind: null });
    // The scan API and the reports read it the same way.
    expect(leftOutRowsOf(r).find((e) => e.rule === 'x.unmarked')?.count).toBeNull();
  });

  it('reads the pipeline stages (_file_inventory, _finding_intake) as well as the analyzers', () => {
    const scanners = new Set(toAttestedLeftOut(rows(), []).entries.map((e) => e.scanner));
    expect(scanners.has('_file_inventory')).toBe(true);
    expect(scanners.has('_finding_intake')).toBe(true);
    expect(scanners.has('trivy')).toBe(true);
  });

  it('does not read a skipped or failed row (the contract: only a run that produced a result reports what it left out)', () => {
    const r = rows();
    const trivy = r.find((x) => x.scanner === 'trivy')!;
    const before = toAttestedLeftOut(r, []).entries.filter((e) => e.scanner === 'trivy').length;
    expect(before).toBeGreaterThan(0);
    trivy.success = false;
    expect(toAttestedLeftOut(r, []).entries.filter((e) => e.scanner === 'trivy')).toEqual([]);
  });

  // Review claim 8 (2026-11-15): gosec.ts's partial run is `success: true, skipped:
  // true, skipReason: 'analysis_incomplete'` with its findings kept; its entries
  // were missing from the signed list (probe on 3f07a4b: `signed entries: []`).
  it('reads a partial run (skipped as analysis_incomplete), which ran and kept its findings', () => {
    const r = rows();
    const trivy = r.find((x) => x.scanner === 'trivy')! as Row & { skipReason?: string };
    const before = toAttestedLeftOut(r, []).entries.filter((e) => e.scanner === 'trivy');
    trivy.skipped = true;
    trivy.skipReason = 'analysis_incomplete';
    expect(toAttestedLeftOut(r, []).entries.filter((e) => e.scanner === 'trivy')).toEqual(before);
    trivy.skipReason = 'tool_not_installed';
    expect(toAttestedLeftOut(r, []).entries.filter((e) => e.scanner === 'trivy')).toEqual([]);
  });

  it('accepts the column as JSON text as well as the parsed value', () => {
    expect(toAttestedLeftOut(JSON.stringify(rows()), [])).toEqual(toAttestedLeftOut(rows(), []));
  });
});

describe('toAttestedLeftOut — deterministic order', () => {
  it('sorts entries by scanner, then rule (code-unit order)', () => {
    const { entries } = toAttestedLeftOut(rows(), []);
    for (let i = 1; i < entries.length; i++) {
      const [a, b] = [entries[i - 1], entries[i]];
      expect(a.scanner < b.scanner || (a.scanner === b.scanner && a.rule <= b.rule), `${a.scanner}/${a.rule} before ${b.scanner}/${b.rule}`).toBe(true);
    }
    // `_` (0x5F) sorts before lower-case letters: the pipeline stages come first.
    expect(entries[0].scanner).toBe('_file_inventory');
  });

  it('gives the same signed bytes whatever order the rows and their entries were stored in', async () => {
    const reordered = shuffled(rows(), 7).map((r) => (r.evidence?.leftOut
      ? { ...r, evidence: { ...r.evidence, leftOut: shuffled(r.evidence.leftOut, 11) } }
      : r));
    expect(canonicalJson(toAttestedLeftOut(reordered, []))).toBe(canonicalJson(toAttestedLeftOut(rows(), [])));
    // Also with the object keys of every entry reversed (a JSONB round trip reorders keys).
    const keysReversed = rows().map((r) => (r.evidence?.leftOut
      ? { ...r, evidence: { ...r.evidence, leftOut: r.evidence.leftOut.map((e) => Object.fromEntries(Object.entries(e).reverse())) } }
      : r));
    expect(canonicalJson(toAttestedLeftOut(keysReversed, []))).toBe(canonicalJson(toAttestedLeftOut(rows(), [])));
  });

  it('breaks ties on unit, source, then count (null first), so equal keys still sort one way', () => {
    const base = { scanner: 's', rule: 's.r', unit: 'files', source: 'a' };
    const sorted = [
      { ...base, count: 3, countKind: 'exact' as const }, { ...base, count: null, countKind: null }, { ...base, source: 'b', count: 1, countKind: 'exact' as const }, { ...base, unit: 'commits', count: 9, countKind: 'exact' as const },
    ].sort(compareAttestedLeftOutEntries);
    expect(sorted.map((e) => [e.unit, e.source, e.count])).toEqual([
      ['commits', 'a', 9], ['files', 'a', null], ['files', 'a', 3], ['files', 'b', 1],
    ]);
  });

  it('attests two entries a scanner stored under one rule as two entries, never summed', () => {
    const r: unknown[] = [
      { scanner: '_finding_intake', success: true, evidence: {} },
      { scanner: 'pmd', success: true, evidence: { leftOut: [
        { rule: 'pmd.exclude-patterns', what: 'w', why: 'y', source: 'a', count: 2, unit: 'files' },
        { rule: 'pmd.exclude-patterns', what: 'w', why: 'y', source: 'a', count: 5, unit: 'files' },
      ] } },
    ];
    expect(toAttestedLeftOut(r, []).entries.map((e) => e.count)).toEqual([2, 5]);
  });
});

describe('toAttestedLeftOut — never silent', () => {
  it('emits the section with an empty list, and says the record exists, when nothing was left out', () => {
    const attested = toAttestedLeftOut([
      { scanner: 'bandit', success: true, skipped: false, evidence: { filesAnalyzed: 3 } },
      { scanner: '_finding_intake', success: true, skipped: false, evidence: {} },
    ], []);
    expect(attested).toEqual({ recorded: true, entries: [], malformedDropped: [], dismissedByDefaultRule: [] });
  });

  it('says `recorded: false` for a scan stored without the left-out record (no _finding_intake row)', () => {
    // A scan stored before 0.2.2, or with scanners_executed NULL: an empty list
    // here would read as "nothing left out", which nobody measured.
    expect(toAttestedLeftOut(null, null).recorded).toBe(false);
    expect(toAttestedLeftOut([{ scanner: 'bandit', success: true, evidence: {} }], []).recorded).toBe(false);
    expect(toAttestedLeftOut(rows().filter((r) => r.scanner !== '_finding_intake'), []).recorded).toBe(false);
  });

  it('counts the malformed entries it drops, per scanner, sorted', () => {
    const r = rows();
    r.find((x) => x.scanner === 'trivy')!.evidence!.leftOut!.push({ rule: 'trivy.no-why', what: 'w', source: 's', count: 1, unit: 'files' });
    r.find((x) => x.scanner === 'bandit')!.evidence!.leftOut!.push('not an object' as never, { what: 'no rule' });
    const typos = r.find((x) => x.scanner === 'typos')!;
    (typos.evidence as Record<string, unknown>).leftOut = { not: 'a list' };

    const attested = toAttestedLeftOut(r, []);
    expect(attested.malformedDropped).toEqual([
      { scanner: 'bandit', entries: 2 },
      { scanner: 'trivy', entries: 1 },
      { scanner: 'typos', entries: 1 },
    ]);
    expect(attested.entries.some((e) => e.rule === 'trivy.no-why')).toBe(false);
  });

  // Review claim b (2026-11-15): a count of -3 was signed as `null` ("not
  // counted") and `malformedDropped` stayed empty (probe on 3f07a4b).
  it('counts an entry with a malformed count as dropped, never signs it as not counted', () => {
    const r = rows();
    r.find((x) => x.scanner === 'bandit')!.evidence!.leftOut!.push(
      { rule: 'x.neg', what: 'w', why: 'y', source: 's', count: -3, unit: 'files' },
      { rule: 'x.frac', what: 'w', why: 'y', source: 's', count: 2.5, unit: 'files' },
    );
    const attested = toAttestedLeftOut(r, []);
    expect(attested.malformedDropped).toEqual([{ scanner: 'bandit', entries: 2 }]);
    expect(attested.entries.some((e) => e.rule === 'x.neg' || e.rule === 'x.frac')).toBe(false);
  });

  it('carries "not counted" dismissals as null and sorts counted ones by scanner then rule', () => {
    expect(toAttestedLeftOut(rows(), null).dismissedByDefaultRule).toBeNull();
    expect(toAttestedLeftOut(rows(), [
      { scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 2 },
      { scanner: 'gosec', rule: 'gosec.nosec', findings: 4 },
      { scanner: 'gitleaks', rule: 'gitleaks.inline-allow', findings: 1 },
    ]).dismissedByDefaultRule).toEqual([
      { scanner: 'gitleaks', rule: 'gitleaks.inline-allow', findings: 1 },
      { scanner: 'gosec', rule: 'gosec.nosec', findings: 4 },
      { scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 2 },
    ]);
  });
});

describe('readDefaultExclusionDismissals', () => {
  it('counts findings stored dismissed with the default-exclusion reason, per scanner and rule', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [
      { scanner: 'gosec', rule: 'gosec.nosec', findings: 4 },
      { scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: '2' },
    ] });
    expect(await readDefaultExclusionDismissals('scan-1')).toEqual([
      { scanner: 'gosec', rule: 'gosec.nosec', findings: 4 },
      { scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 2 },
    ]);
    const q = mockDbExecute.mock.calls[0][0] as { strings: string[]; values: unknown[] };
    const text = q.strings.join(' ');
    expect(text).toContain("f.status IN ('fixed', 'ignored', 'false_positive', 'deferred')");
    expect(text).toContain('f.dismissed_reason LIKE');
    // The finding's own mark, so a carried-forward reason does not hide it (claim a;
    // run against real PostgreSQL in tests/integration/attested-left-out.itest.ts).
    expect(text).toContain("f.metadata ? 'defaultExclusion' OR");
    expect(q.values).toEqual(['scan-1', '[Auto] Default exclusion %']);
  });

  it('names a dismissal with no rule in its metadata rather than dropping it', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [{ scanner: 'gosec', rule: '', findings: 1 }] });
    expect(await readDefaultExclusionDismissals('scan-1')).toEqual([{ scanner: 'gosec', rule: '(rule not recorded)', findings: 1 }]);
  });

  it('is "not counted" (null), never an empty list, when the read fails', async () => {
    mockDbExecute.mockRejectedValueOnce(new Error('connection reset'));
    expect(await readDefaultExclusionDismissals('scan-1')).toBeNull();
  });

  it('is "not counted" when a returned row cannot be read', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [{ name: 'a project row' }] });
    expect(await readDefaultExclusionDismissals('scan-1')).toBeNull();
  });

  it('is an empty list when nothing was dismissed by a default rule', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });
    expect(await readDefaultExclusionDismissals('scan-1')).toEqual([]);
  });
});

describe('the v3 predicate built from the fixture — size', () => {
  it('is 32,241 bytes without what/why (measured; see the header for the alternatives)', async () => {
    const r = rows();
    const predicate = await predicateFrom(r);
    const shown = leftOutRowsOf(r);

    // The alternatives are measured by joining each attested entry back to the
    // stored entry it came from (same scanner, rule, unit, source, count).
    const full = (fields: Array<'what' | 'why'>) => ({
      ...predicate.leftOut,
      entries: predicate.leftOut.entries.map((e) => {
        const s = shown.find((x) => x.scanner === e.scanner && x.rule === e.rule && x.unit === e.unit && x.source === e.source && x.count === e.count)!;
        return { ...e, ...Object.fromEntries(fields.map((f) => [f, s[f]])) };
      }),
    });
    const v2Part = { ...predicate } as Record<string, unknown>;
    delete v2Part.leftOut;

    const measured = {
      predicate: bytes(predicate),
      predicateWithWhy: bytes({ ...predicate, leftOut: full(['why']) }),
      predicateWithWhatAndWhy: bytes({ ...predicate, leftOut: full(['what', 'why']) }),
      leftOut: bytes(predicate.leftOut),
      leftOutWithWhy: bytes(full(['why'])),
      leftOutWithWhatAndWhy: bytes(full(['what', 'why'])),
      v2Part: bytes(v2Part),
    };
    expect(measured).toEqual({
      predicate: 32241,
      predicateWithWhy: 41036,
      predicateWithWhatAndWhy: 59539,
      leftOut: 19999,
      leftOutWithWhy: 28794,
      leftOutWithWhatAndWhy: 47297,
      v2Part: 12231,
    });
  });
});
