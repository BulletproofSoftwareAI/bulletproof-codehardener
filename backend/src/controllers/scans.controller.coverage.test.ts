/**
 * INC-F — `GET /scans/:id` serves the coverage assessment it used to discard.
 * REQ-SB-065, INT-003, and the API half of REQ-SB-066.
 *
 * ── What was wrong ───────────────────────────────────────────────────────────
 * `transformScan` has always called `calculateQualityScore`, which returns a
 * full `CoverageAssessment` alongside the number. The controller kept `.score`
 * and `.qualityLevel` and dropped the rest. So the API served a score that had
 * ALREADY been ceilinged by coverage while giving no client any way to learn
 * that, by how much, or which analyzers were missing — the assessment's own
 * `explanation` is documented as "never empty when `ceilingApplied` is true",
 * and it was unreachable by every consumer of this API.
 *
 * ── Why this file does not mock quality-score ────────────────────────────────
 * `scans.controller.test.ts` stubs `calculateQualityScore` so that INC1-04's
 * clause-3 assertions are not entangled with scoring. A test of coverage
 * SERVING that also stubbed the scorer would assert only that a constant
 * survives a function call — it would pass with the classification table
 * deleted. Here the real `calculateQualityScore`, `classifyScannerEntry` and
 * `toAttestedCoverage` all run, driven through the exported `getScan` handler,
 * so the numbers below are genuinely derived from `scanners_executed`.
 *
 * Only `db`, `drizzle-orm` and the logger are mocked. Harness shape copied from
 * `scans.controller.test.ts`, which copied it from `findings.controller.test.ts`.
 *
 * Every assertion runs on a `JSON.parse(JSON.stringify(...))` round trip,
 * because absent-vs-present is a JSON property and not a JS one.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

import { getScan } from './scans.controller.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

const SCAN_UUID = '33333333-3333-3333-3333-333333333333';
const OWNER_UUID = '11111111-1111-1111-1111-111111111111';

interface ExecutedScanner {
  scanner: string;
  success: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  findings: number;
  duration: number;
  evidence?: Record<string, unknown> | null;
}

function installDb(row: Record<string, unknown>) {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = sqlText(q);
    if (t.includes('FROM scans s') && t.includes('JOIN projects p')) return { rows: [row] };
    if (t.includes('GROUP BY f.file_path')) return { rows: [] };
    if (t.includes('GROUP BY COALESCE(f.tool_name, f.scanner)')) return { rows: [] };
    if (t.includes('FROM attestations')) return { rows: [] };
    if (t.includes("FILTER (WHERE f.status = 'false_positive')")) return { rows: [{}] };
    return { rows: [] };
  });
}

async function serialize(row: Record<string, unknown>) {
  installDb(row);
  const res = mockRes();
  await getScan({ params: { id: SCAN_UUID }, user: { id: OWNER_UUID } } as any, res);
  expect(res.json).toHaveBeenCalledTimes(1);
  return JSON.parse(JSON.stringify(res.json.mock.calls[0][0]));
}

/** A completed, clean scan whose coverage is entirely determined by `executed`. */
function completedScan(executed: ExecutedScanner[]) {
  return {
    id: SCAN_UUID,
    project_id: '44444444-4444-4444-4444-444444444444',
    project_name: 'demo',
    status: 'completed',
    findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    scanners_executed: executed,
    duration: 10,
    created_at: new Date('2026-08-07T00:00:00Z'),
  };
}

const ran = (scanner: string): ExecutedScanner => ({
  scanner, success: true, findings: 0, duration: 1,
  evidence: { filesAnalyzed: 10, coverageSource: 'scanner' },
});
const skipped = (scanner: string, skipReason: string): ExecutedScanner => ({
  scanner, success: true, skipped: true, skipReason, findings: 0, duration: 1,
});

beforeEach(() => vi.clearAllMocks());

describe('INC-F — the coverage assessment reaches the client', () => {
  it('F1: coverage is served, not discarded', async () => {
    const body = await serialize(completedScan([ran('semgrep'), ran('trivy')]));
    expect(
      Object.prototype.hasOwnProperty.call(body.data, 'coverage'),
      'GET /scans/:id must serve the coverage assessment that ceilinged the score. '
      + 'Before INC-F `calculateQualityScore(...).coverage` was computed on every '
      + 'read and thrown away.',
    ).toBe(true);
    expect(body.data.coverage.evaluated).toBe(true);
    expect(body.data.coverage.totalScanners).toBe(2);
    expect(body.data.coverage.executedCount).toBe(2);
    expect(body.data.coverage.gapCount).toBe(0);
  });

  it('F2: a GAP skip is reported as a gap, with the ceiling that produced the score', async () => {
    // `tool_not_installed` is in GAP_REASONS: the analyzer did not run, so
    // something scannable may have gone unscanned.
    const body = await serialize(completedScan([ran('semgrep'), skipped('gitleaks', 'tool_not_installed')]));
    const c = body.data.coverage;

    expect(c.gapCount).toBe(1);
    expect(c.notApplicableCount).toBe(0);
    expect(c.gaps).toHaveLength(1);
    expect(c.gaps[0]).toMatchObject({ scanner: 'gitleaks', reason: 'tool_not_installed', kind: 'gap' });

    // The number and the reason for the number must travel together.
    expect(c.ceiling).not.toBeNull();
    expect(c.ceilingApplied).toBe(true);
    expect(c.explanation).not.toBe('');
    expect(body.data.score).toBe(c.ceiling);
    expect(c.scoreBeforeCeiling).toBeGreaterThan(c.ceiling);
  });

  it('F3: a NOT-APPLICABLE skip is not a gap and does not cap the score', async () => {
    // `no_python_project` is determined by the target's own contents. Nothing
    // went uncovered, so a polyglot repo is not punished for what it is not.
    const body = await serialize(completedScan([ran('semgrep'), skipped('bandit', 'no_python_project')]));
    const c = body.data.coverage;

    expect(c.gapCount).toBe(0);
    expect(c.notApplicableCount).toBe(1);
    expect(c.gaps).toEqual([]);
    expect(c.ceilingApplied).toBe(false);
    expect(body.data.score).toBe(1000);
  });

  it('F4: `no_verifiable_findings` does not cap a spotless scan', async () => {
    // D5, pinned here on the SERVING path as well as in the scorer: invert this
    // classification and every clean repo is capped at 899 forever for having
    // nothing to verify.
    const body = await serialize(
      completedScan([ran('semgrep'), skipped('llm-verifier', 'no_verifiable_findings')]),
    );
    expect(body.data.coverage.gapCount).toBe(0);
    expect(body.data.coverage.notApplicableCount).toBe(1);
    expect(body.data.score).toBe(1000);
  });

  it('F5: a skip with NO reason is a gap, not a free pass', async () => {
    // Invisible to every skipReason aggregation. The scorer calls it
    // `unreported` and fails closed; the dashboard now says the same word.
    const body = await serialize(
      completedScan([ran('semgrep'), { scanner: 'zap', success: true, skipped: true, findings: 0, duration: 1 }]),
    );
    const c = body.data.coverage;
    expect(c.gapCount).toBe(1);
    expect(c.gaps[0]).toMatchObject({ scanner: 'zap', reason: 'unreported', kind: 'ambiguous' });
  });

  it('F6: an unrecognised skipReason fails CLOSED to a gap', async () => {
    // A legacy JSONB row, or a reason a newer pipeline wrote. It must never be
    // read as "nothing was missed".
    const body = await serialize(
      completedScan([ran('semgrep'), skipped('mystery', 'a_reason_from_the_future')]),
    );
    const c = body.data.coverage;
    expect(c.gapCount).toBe(1);
    expect(c.gaps[0]).toMatchObject({ reason: 'a_reason_from_the_future', kind: 'ambiguous' });
  });

  it('F7: pseudo-scanner audit rows are not counted as coverage', async () => {
    // `_file_inventory` is not an analyzer; counting it would inflate coverage.
    const body = await serialize(
      completedScan([
        ran('semgrep'),
        { scanner: '_file_inventory', success: true, findings: 0, duration: 0,
          evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      ]),
    );
    expect(body.data.coverage.totalScanners).toBe(1);
  });
});

describe('INC-F / BRD Z.2 clause 3 — "never computed" and "computed, unevaluated" stay distinct', () => {
  it('F8: an unscored scan serves coverage: null, and the key is PRESENT', async () => {
    // A running scan was never scored, so there is no assessment. `null` says
    // that. It is a different fact from `{evaluated: false}` ("we computed, and
    // no coverage data was supplied"), and clause 3 forbids collapsing the two.
    // The key must be present, not omitted, so a client can tell this state
    // apart from an older API build that does not serve coverage at all.
    const body = await serialize({
      id: SCAN_UUID,
      project_id: '44444444-4444-4444-4444-444444444444',
      project_name: 'demo',
      status: 'running',
      findings_count: null,
      scanners_executed: null,
      created_at: new Date('2026-08-07T00:00:00Z'),
    });

    expect(Object.prototype.hasOwnProperty.call(body.data, 'coverage')).toBe(true);
    expect(body.data.coverage).toBeNull();
    expect(body.data.score).toBeNull();
  });

  it('F9: a completed scan that recorded NO analyzer is a maximal gap, not a clean bill', async () => {
    // Fail-closed: an empty entry set reads as "no analyzer ran at all", which
    // must not score the same as "every analyzer ran and found nothing".
    const body = await serialize(completedScan([]));
    const c = body.data.coverage;

    expect(c).not.toBeNull();
    expect(c.totalScanners).toBe(0);
    expect(c.ceilingApplied).toBe(true);
    expect(body.data.score).toBeLessThan(1000);
    expect(c.explanation).not.toBe('');
  });
});

describe('REQ-SB-030 — the response-time recompute may confirm or lower, never resurrect', () => {
  // The recompute at `transformScan` is deliberate (a stored score can predate a
  // formula change), but it ran with no floor against the value the pipeline
  // actually persisted. A scan STORED at 0 / `unknown` therefore recomputed, on
  // every GET, into whatever its `scanners_executed` row happened to support —
  // which is the resurrection this requirement forbids.
  //
  // NON-VACUITY: each case asserts `coverage.scoreBeforeCeiling` too, which is
  // the UNFLOORED number the recompute produced. Delete the floor and the served
  // score becomes that number, so every assertion below fails.

  it('G1: a scan stored at 0 / `unknown` is not raised by the recompute', async () => {
    const body = await serialize({
      ...completedScan([ran('semgrep'), ran('trivy')]),
      score: 0,
      quality_level: 'unknown',
    });

    expect(body.data.coverage.scoreBeforeCeiling).toBe(1000); // what the recompute wanted
    expect(body.data.score).toBe(0);
    expect(body.data.qualityLevel).toBe('unknown');
  });

  it('G2: a stored coverage ceiling is not laundered back to 1000 / `excellent`', async () => {
    // The AC's own case: skipped analyzers, stored coverage-aware at the deep
    // ceiling. The served score must be ≤ the stored one and must not print a
    // cleaner verdict than the number it is served beside.
    const body = await serialize({
      ...completedScan([ran('semgrep'), ran('trivy')]),
      score: 600,
      quality_level: 'moderate',
    });

    expect(body.data.coverage.scoreBeforeCeiling).toBe(1000);
    expect(body.data.score).toBe(600);
    expect(body.data.qualityLevel).toBe('moderate');
  });

  it('G3: the recompute may still LOWER a stored score', async () => {
    // A floor, not a pin. A gap discovered by today's classifier in a row stored
    // at 1000 must still degrade the served verdict.
    const body = await serialize({
      ...completedScan([ran('semgrep'), skipped('gitleaks', 'tool_not_installed')]),
      score: 1000,
      quality_level: 'excellent',
    });

    expect(body.data.score).toBe(800);
    expect(body.data.qualityLevel).toBe('good');
  });

  it('G4: a row with NO stored assessment is served by the recompute, unfloored', async () => {
    // Absence of a stored score is not evidence of a low one. Pinned so the floor
    // cannot be mistaken for "clamp every legacy row to zero".
    const body = await serialize(completedScan([ran('semgrep'), ran('trivy')]));
    expect(body.data.score).toBe(1000);
    expect(body.data.qualityLevel).toBe('excellent');
  });
});

describe('INC-F — the served shape is the SIGNED shape', () => {
  it('F10: coverage carries exactly the AttestedCoverage keys, no more', async () => {
    // The response is projected through `toAttestedCoverage`, the same helper
    // INC-E uses to build the signed attestation predicate. One projection means
    // an operator can diff the API against the attestation and any mismatch is a
    // real disagreement rather than a serialization artifact — and it means
    // widening this surface later forces a deliberate predicate version bump.
    const body = await serialize(completedScan([ran('semgrep'), skipped('bandit', 'no_python_project')]));
    expect(Object.keys(body.data.coverage).sort()).toEqual([
      'ceiling',
      'ceilingApplied',
      'evaluated',
      'executedCount',
      'explanation',
      'gapCount',
      'gaps',
      'notApplicableCount',
      'scoreBeforeCeiling',
      'totalScanners',
    ]);
  });
});

// Review claim 8 (2026-11-15). gosec.ts's partial run (`success: true, skipped:
// true, skipReason: 'analysis_incomplete'`, findings kept) carries
// `gosec.exclude-dirs` and `gosec.nosec`; on 3f07a4b this endpoint served no
// `leftOut` for it (`s.skipped || !s.success ? []`), while the comment said
// "served whenever the row carries any".
describe('left out by default, on GET /scans/:id', () => {
  const left = (rule: string, extra: Record<string, unknown> = {}) =>
    ({ rule, what: 'w', why: 'y', source: 's', count: 2, unit: 'files', ...extra });

  it('serves the entries of a partial run (skipped as analysis_incomplete), with their count kind', async () => {
    const partial: ExecutedScanner = {
      scanner: 'gosec', success: true, skipped: true, skipReason: 'analysis_incomplete', findings: 3, duration: 1,
      evidence: { leftOut: [left('gosec.exclude-dirs', { count: 0, countKind: 'partial' }), left('gosec.nosec')] },
    };
    const body = await serialize(completedScan([ran('semgrep'), partial]));
    const gosec = body.data.scannerResults.find((r: { scanner: string }) => r.scanner === 'gosec');
    expect(gosec.status).toBe('skipped');
    expect(gosec.evidence.leftOut).toEqual([left('gosec.exclude-dirs', { count: 0, countKind: 'partial' }), left('gosec.nosec')]);
  });

  it('serves none for a run that did not happen or failed', async () => {
    const notRun: ExecutedScanner = { ...skipped('gosec', 'no_matching_files'), evidence: { leftOut: [left('gosec.exclude-dirs')] } };
    const failed: ExecutedScanner = { scanner: 'trivy', success: false, findings: 0, duration: 1, evidence: { leftOut: [left('trivy.x')] } };
    const body = await serialize(completedScan([ran('semgrep'), notRun, failed]));
    for (const name of ['gosec', 'trivy']) {
      const r = body.data.scannerResults.find((x: { scanner: string }) => x.scanner === name);
      expect(r.evidence.leftOut, name).toBeUndefined();
    }
  });
});
