import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * REQ-SB-SEC-072 — the twelve coverage-blind read paths.
 *
 * `calculateQualityScore` grew a coverage ceiling (REQ-SB-SEC-071) and the scan
 * pipeline was wired to pass coverage. Twelve OTHER call sites kept calling it
 * without, so they recomputed as if coverage were perfect and could report a
 * number ABOVE the one the same scan was stored at. This suite pins the
 * invariant those sites were violating:
 *
 *   NO read path may report a scan-derived score higher than the coverage
 *   ceiling implied by that scan's own `scanners_executed`.
 *
 * These tests deliberately do NOT mock `quality-score.js` — the existing
 * controller/MCP suites all stub it out, which is precisely why twelve blind
 * call sites survived 1170 green tests. The real scorer is under test here.
 */

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', () => {
  // `.raw` is additive, and required by `markdown-generator.ts`'s severity
  // filter — which this suite now drives (the B5 end-to-end block asserts the
  // report surface). Mirrors the mock in `markdown-generator.test.ts` so the two
  // suites drive the generator through the same shim.
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

// PARTIAL, not total (Q22 / CISO B1 wiring, 2026-08-17). A total factory made every
// symbol this suite did NOT list `undefined` inside it, so the moment
// `n8n-hooks.routes.ts` imported a THIRD symbol from this module —
// `terminalVerdictForUnassessedScan` — all five n8n arms below took a 500. The three
// stubs are kept for the reason they were added (they stand in for Redis/DB work this
// suite does not drive); everything else is the REAL module.
//
// Importing the real module here is side-effect-free: `scan.queue.ts`'s only
// module-level construction is `new Queue(...)`, and BullMQ connects lazily — verified
// by running the sibling suite that already imports it unmocked
// (`coverage-skip-monotonicity.test.ts`) with `REDIS_URL` pointed at a dead port: it
// passes, raises no connection error, and the hanging-process reporter finds no open
// handle.
vi.mock('../queue/scan.queue.js', async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  addScanJob: vi.fn().mockResolvedValue(undefined),
  batchGetPriorDismissedStatuses: vi.fn().mockResolvedValue(new Map()),
  findingFingerprint: vi.fn().mockReturnValue(null),
}));
vi.mock('../../controllers/suppressions.controller.js', () => ({
  applySuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../translator/plain-language.js', () => ({
  translateFinding: vi.fn().mockReturnValue({
    titleSimple: 't', descriptionSimple: 'd', actionRequired: 'a', riskExplanation: 'r',
  }),
}));

vi.mock('./attestation.js', () => ({
  createScanAttestation: vi.fn(async (_scanId, _projectId, _projectName, results) => ({
    id: 'att-1', scanId: _scanId,
    subject: { name: 'n', digest: { sha256: 'd' } },
    predicate: { type: 'p', scanResults: results },
    _results: results,
  })),
  signAttestation: vi.fn().mockResolvedValue(null),
  verifyAttestation: vi.fn(),
  generateAttestationBundle: vi.fn(),
}));

import { handleMcpTool } from '../mcp/server.js';
import { calculateQualityScore, coverageNotEvaluated } from './quality-score.js';
import { toCoverageEntries, toPersistedCoverageAssessment, combineScanCoverage } from './scan-coverage.js';
import { refreshScanFindingsCount } from '../../controllers/findings.controller.js';
import { getScan, recalculateAllScores } from '../../controllers/scans.controller.js';
import { getDashboardSummary } from '../../controllers/dashboard.controller.js';
import { createAttestationFromScan } from '../../controllers/attestations.controller.js';
import { createScanAttestation } from './attestation.js';
// REQ-SB-031 AC-003 (B5). The pipeline's own fleet/profile definitions and row
// builder, so these arms compare the read path against what a live scan writes
// rather than against a fixture that could drift from it.
import { PROFILE_SCANNERS, profileExclusionResults } from '../scanners/pipeline.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const OWNER = '11111111-1111-1111-1111-111111111111';

/**
 * A scan whose DEEP analyzer never ran. `opengrep` is in DEEP_SCANNERS and
 * `tool_not_installed` is an explicit GAP reason, so this is the unambiguous
 * deep-gap case: ceiling 600, the same cap an open CRITICAL earns.
 *
 * Every other scanner succeeds, so with zero open findings the UN-ceilinged
 * score is a clean 1000. The gap between 1000 and 600 is exactly the defect.
 */
const DEEP_GAP_SCANNERS = [
  { scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed', findings: 0, duration: 1 },
  { scanner: 'trivy', success: true, skipped: false, findings: 0, duration: 5 },
  { scanner: 'gitleaks', success: true, skipped: false, findings: 0, duration: 5 },
];

/** Zero open findings — so nothing but coverage can hold the score down. */
const NO_FINDINGS = { critical: '0', high: '0', medium: '0', low: '0', info: '0', total: '0' };

beforeEach(() => vi.clearAllMocks());

// ---------------------------------------------------------------------------
// The scorer itself: what the stored number IS, so the read paths have a target
// ---------------------------------------------------------------------------

describe('baseline: what a deep-gapped clean scan is STORED at', () => {
  it('is 600, not 1000', () => {
    const stored = calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      toCoverageEntries(DEEP_GAP_SCANNERS)
    );
    expect(stored.score).toBe(600);
    expect(stored.coverage.ceilingApplied).toBe(true);

    // ...and the same findings scored coverage-blind give 1000. This is the
    // magnitude of the divergence the twelve sites were serving.
    const blind = calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      coverageNotEvaluated('test: demonstrating the blind path')
    );
    expect(blind.score).toBe(1000);
    expect(blind.coverage.evaluated).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// MCP — the agent-facing path. Required by REQ-SB-SEC-072.
// ---------------------------------------------------------------------------

describe('MCP codehardener_score (server.ts:453)', () => {
  function mockProjectScore() {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: '2026-08-01T00:00:00Z',
            scan_ids: [SCAN],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({ rows: [{ scanners_executed: DEEP_GAP_SCANNERS }] });
      }
      return Promise.resolve({ rows: [] });
    });
  }

  it('does NOT report a number higher than the coverage-ceilinged stored score', async () => {
    mockProjectScore();
    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);

    // THE REQUIREMENT. Pre-fix this returned 1000 for a scan stored at 600.
    expect(out.score).toBeLessThanOrEqual(600);
    expect(out.score).toBe(600);
  });

  it('tells the agent, in the same payload, that the number is capped', async () => {
    mockProjectScore();
    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);

    expect(out.coverage.evaluated).toBe(true);
    expect(out.coverage.ceilingApplied).toBe(true);
    expect(out.coverage.gapCount).toBe(1);
    expect(out.coverage.explanation).toContain('opengrep');
    // A capped score must never be narrated as a clean bill of health.
    expect(out.recommendation).toContain('CAPPED');
  });

  it('still reports 1000 when coverage is genuinely complete', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: null, scan_ids: [SCAN],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({
          rows: [{
            scanners_executed: [
              { scanner: 'opengrep', success: true, skipped: false },
              { scanner: 'trivy', success: true, skipped: false },
            ],
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);
    expect(out.score).toBe(1000);
    expect(out.coverage.ceilingApplied).toBe(false);
  });

  it('inherits the WORST gap across the project\'s scans, not the best', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: null, scan_ids: [SCAN, 'other'],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({
          rows: [
            // A perfectly covered scan...
            { scanners_executed: [{ scanner: 'opengrep', success: true, skipped: false }] },
            // ...cannot launder a deep-gapped sibling back up to 1000.
            { scanners_executed: DEEP_GAP_SCANNERS },
          ],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);
    expect(out.score).toBe(600);
  });
});

describe('MCP codehardener_dismiss → refreshScanScores (server.ts:631,653)', () => {
  it('cannot launder a ceilinged scan back to 1000 by dismissing a finding', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];

    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('UPDATE findings f')) {
        return Promise.resolve({ rows: [{ id: 'f1', title: 'x', status: 'ignored', scan_id: SCAN }] });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({ rows: [{ scanners_executed: DEEP_GAP_SCANNERS }] });
      }
      // Both the raw and the adjusted count queries: everything dismissed.
      if (t.includes('FROM findings f WHERE f.scan_id =')) {
        return Promise.resolve({ rows: [NO_FINDINGS] });
      }
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });

    await handleMcpTool('codehardener_dismiss', { findingId: 'f1', reason: 'wont_fix' }, OWNER);

    expect(updates).toHaveLength(1);
    // score_raw, score, quality_level are the first three interpolated values.
    const [scoreRaw, score, level] = updates[0].values as [number, number, string];
    expect(score).toBeLessThanOrEqual(600);
    expect(scoreRaw).toBeLessThanOrEqual(600);
    expect(level).toBe('moderate'); // NOT 'excellent'
  });
});

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

/** The payload passed to sendSuccess, which wraps it as { success, data }. */
const bodyOf = (res: any) => res.json.mock.calls[0][0].data ?? res.json.mock.calls[0][0];

// ---------------------------------------------------------------------------
// findings.controller.ts:39,63 — refreshScanFindingsCount WRITES scans.score
// ---------------------------------------------------------------------------

describe('findings.controller refreshScanFindingsCount (39,63)', () => {
  it('re-applies the coverage ceiling instead of erasing it on every status change', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({ rows: [{ scanners_executed: DEEP_GAP_SCANNERS }] });
      }
      if (t.includes('FROM findings f')) return Promise.resolve({ rows: [NO_FINDINGS] });
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });

    await refreshScanFindingsCount(SCAN);

    expect(updates).toHaveLength(1);
    // UPDATE scans SET findings_count = $1, score = $2, score_raw = $3, quality_level = $4
    const [, score, scoreRaw, level] = updates[0].values as [string, number, number, string];
    expect(score).toBe(600);
    expect(scoreRaw).toBe(600);
    expect(level).toBe('moderate');
  });
});

// ---------------------------------------------------------------------------
// scans.controller.ts:59 — the scan detail read path
// ---------------------------------------------------------------------------

describe('scans.controller transformScan via getScan (59)', () => {
  it('does not display a score above the scan\'s own coverage ceiling', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            score: 600, quality_level: 'moderate',
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: DEEP_GAP_SCANNERS,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);

    const body = bodyOf(res);
    expect(body.score).toBeLessThanOrEqual(600);
    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('moderate');
  });
});

// ---------------------------------------------------------------------------
// dashboard.controller.ts:88 — the account-wide headline figure
// ---------------------------------------------------------------------------

describe('dashboard.controller getDashboardSummary (88)', () => {
  it('headline qualityScore cannot out-score the worst scan feeding it', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('COUNT(*) as count FROM projects')) {
        return Promise.resolve({ rows: [{ count: '1' }] });
      }
      if (t.includes('jsonb_agg(s.scanners_executed)')) {
        return Promise.resolve({ rows: [{ coverage: [DEEP_GAP_SCANNERS] }] });
      }
      if (t.includes('as open_total')) {
        return Promise.resolve({ rows: [{ open_total: '0', critical: '0', high: '0', medium: '0', low: '0' }] });
      }
      if (t.includes('avg_score')) {
        return Promise.resolve({ rows: [{ total: '1', completed: '1', avg_score: 600 }] });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getDashboardSummary({ user: { id: OWNER }, query: {} } as any, res);

    const body = bodyOf(res);
    expect(body.qualityScore).toBeLessThanOrEqual(600);
    expect(body.qualityScore).toBe(600);
    // ...and says why, so the headline is never a bare number that disagrees
    // with the scan cards rendered beneath it.
    expect(body.qualityScoreCoverage.ceilingApplied).toBe(true);
    expect(body.qualityScoreCoverage.explanation).toContain('opengrep');
  });
});

// ---------------------------------------------------------------------------
// attestations.controller.ts:200,208 — the number that gets SIGNED
// ---------------------------------------------------------------------------

describe('attestations.controller createAttestationFromScan (200,208)', () => {
  it('never signs an un-ceilinged fallback score', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('FROM scans s')  && t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            // No stored score/quality_level → the fallback path under test.
            score: null, quality_level: null,
            started_at: '2026-08-01T00:00:00Z', completed_at: '2026-08-01T00:01:00Z',
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: DEEP_GAP_SCANNERS,
          }],
        });
      }
      if (t.includes('FROM attestations WHERE scan_id')) return Promise.resolve({ rows: [] });
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await createAttestationFromScan({ body: { scanId: SCAN }, user: { id: OWNER } } as any, res);

    const passed = (createScanAttestation as any).mock.calls[0][3];
    expect(passed.score).toBe(600);
    expect(passed.qualityLevel).toBe('moderate');
  });
});

// ---------------------------------------------------------------------------
// n8n-hooks.routes.ts:194,195,196 — externally-posted scan results
// ---------------------------------------------------------------------------

describe('n8n /findings/import (194,195,196)', () => {
  /** Pull the POST /findings/import handler straight off the router stack. */
  async function importHandler() {
    const { n8nHooksRoutes } = await import('../../routes/n8n-hooks.routes.js');
    const layer = (n8nHooksRoutes as any).stack.find(
      (l: any) => l.route?.path === '/findings/import' && l.route.methods.post
    );
    return layer.route.stack[layer.route.stack.length - 1].handle;
  }

  function mockImportDb(updates: Array<{ text: string; values: unknown[] }>) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });
  }

  /** One scanner result set carrying the same deep gap, in n8n's wire shape. */
  const RESULTS = DEEP_GAP_SCANNERS.map(s => ({ ...s, findings: [] }));

  it('ceilings the score it computes from the posted results', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockImportDb(updates);
    const handler = await importHandler();

    const res = mockRes();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: RESULTS } } as any, res);

    const scanUpdate = updates.find(u => u.text.includes('SET status = \'completed\''))!;
    const [score] = scanUpdate.values as [number];
    expect(score).toBe(600);
  });

  it('clamps a client-supplied score that exceeds the coverage ceiling', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockImportDb(updates);
    const handler = await importHandler();

    const res = mockRes();
    // An external caller asserting a perfect score for a deep-gapped scan. It
    // does not get to write 1000 into scans.score through the front door.
    await handler(
      { body: { scanId: SCAN, projectId: PROJECT, results: RESULTS, score: 1000, qualityLevel: 'excellent' } } as any,
      res
    );

    const scanUpdate = updates.find(u => u.text.includes('SET status = \'completed\''))!;
    const [score, , level] = scanUpdate.values as [number, number, string];
    expect(score).toBe(600);
    // The verdict is re-derived from the score that actually survived, so the
    // printed level and the number can never disagree.
    expect(level).toBe('moderate');
  });

  it('C2: a client-supplied score of 0 is a SCORE, not an absent one', async () => {
    // `const finalScore = score ? … : computed.score` and `if (score && …)` were
    // truthiness tests on a number. A legitimately posted `score: 0` was therefore
    // read as "no score supplied", silently discarded in favour of the computed
    // number, and no clamp warning was ever logged for it — on the one endpoint
    // whose score arrives from outside the process.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockImportDb(updates);
    const handler = await importHandler();

    const res = mockRes();
    await handler(
      { body: { scanId: SCAN, projectId: PROJECT, results: RESULTS, score: 0, qualityLevel: 'unknown' } } as any,
      res
    );

    const scanUpdate = updates.find(u => u.text.includes('SET status = \'completed\''))!;
    const [score, , level] = scanUpdate.values as [number, number, string];
    expect(score).toBe(0);
    // C3: and the verdict is NOT re-derived through `qualityLevelForScore`, which
    // is a graded-band table and would print 'critical' — a graded verdict for a
    // scan that was never assessed, ranking ABOVE 'unknown' and thereafter
    // defeating clampToStoredAssessment's floor on every later read.
    expect(level).toBe('unknown');
    expect(level).not.toBe('critical');
  });

  it('REQ-SB-063 / INT-010: persists the coverage assessment it just ceilinged with', async () => {
    // Without this the n8n path completed a scan carrying NO persisted assessment,
    // so every read path fell back to re-deriving from `scanners_executed` — where
    // the REQ-SB-061 denominator has been stripped and the verdict is unreachable.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockImportDb(updates);
    const handler = await importHandler();

    const res = mockRes();
    await handler({ body: { scanId: SCAN, projectId: PROJECT, results: RESULTS } } as any, res);

    const scanUpdate = updates.find(u => u.text.includes('SET status = \'completed\''))!;
    expect(scanUpdate.text).toContain('coverage_assessment');
    const persisted = (scanUpdate.values as unknown[]).find(
      (v): v is string => typeof v === 'string' && v.includes('"gapCount"')
    );
    expect(persisted).toBeDefined();
    const parsed = toPersistedCoverageAssessment(JSON.parse(persisted!));
    expect(parsed).not.toBeNull();
    expect(parsed!.evaluated).toBe(true);
    expect(parsed!.gapCount).toBeGreaterThan(0);
  });

  it('leaves a client-supplied score alone when coverage is complete', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockImportDb(updates);
    const handler = await importHandler();

    const res = mockRes();
    await handler(
      {
        body: {
          scanId: SCAN, projectId: PROJECT,
          results: [{ scanner: 'opengrep', success: true, skipped: false, findings: [] }],
          score: 950, qualityLevel: 'excellent',
        },
      } as any,
      res
    );

    const scanUpdate = updates.find(u => u.text.includes('SET status = \'completed\''))!;
    const [score, , level] = scanUpdate.values as [number, number, string];
    expect(score).toBe(950);
    expect(level).toBe('excellent');
  });
});

// ---------------------------------------------------------------------------
// projects.controller.ts:280 — getProjectStats, THE THIRTEENTH READ PATH
// ---------------------------------------------------------------------------
//
// REQ-SB-SEC-072's census found twelve coverage-blind read paths and pinned
// eight of them above. `getProjectStats` was not among them, and the reason it
// was missed is instructive: it returns raw snake_case SQL columns
// (`avg_score`, `total_findings`, …) while its ONLY consumer — `cli/src/commands/
// score.ts` — reads camelCase keys (`stats.score`, `stats.riskLevel`) that have
// never existed on the response. `ch score` therefore printed `0/1000` for every
// project, always, so the blind number was never visible to anyone and no census
// pass had a symptom to chase.
//
// Two defects, one endpoint:
//   1. `AVG(score)` is not a score. Averaging already-ceilinged scores is NOT
//      the same as ceilinging an average, and the error runs in the dangerous
//      direction: a fully-covered 900 averaged with a coverage-ceilinged 600
//      yields 750 — a number ABOVE the worst constituent, asserting a coverage
//      level no scan in the project achieved.
//   2. The response did not carry the keys its consumer read.
//
// Operator decision D2: the project score is computed from the LATEST COMPLETED
// SCAN, matching `dashboard.controller.ts` and matching what a user means by
// "the project's score" — and incidentally fixing a lifetime-wide finding count
// that double-counted the same critical across every scan that saw it.

describe('projects.controller getProjectStats (280) — the 13th read path', () => {
  async function callStats(rows: { coverage: unknown; findings?: Record<string, string> }) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('scanners_executed')) {
        return Promise.resolve({ rows: [{ scanners_executed: rows.coverage }] });
      }
      if (t.includes('total_scans')) {
        return Promise.resolve({
          rows: [{
            total_scans: '3',
            completed_scans: '2',
            latest_scan_id: SCAN,
            last_scan_at: '2026-08-01T00:00:00Z',
            name: 'demo',
            ...(rows.findings ?? NO_FINDINGS),
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const { getProjectStats } = await import('../../controllers/projects.controller.js');
    const res = mockRes();
    await getProjectStats({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
    return bodyOf(res);
  }

  it('a project whose latest scan has a deep gap cannot report an un-ceilinged score', async () => {
    const body = await callStats({ coverage: DEEP_GAP_SCANNERS });

    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('moderate');
  });

  it('says WHY the number is capped, so it is never a bare figure', async () => {
    const body = await callStats({ coverage: DEEP_GAP_SCANNERS });

    expect(body.coverage.evaluated).toBe(true);
    expect(body.coverage.ceilingApplied).toBe(true);
    expect(body.coverage.gapCount).toBeGreaterThan(0);
    expect(body.coverage.explanation).toContain('opengrep');
  });

  it('serves the keys its consumer actually reads', async () => {
    // The CLI reads `name`, `score`, `riskLevel`, `findings` and `lastScanAt`.
    // Not one of them existed on this response before INC-G.
    const body = await callStats({ coverage: DEEP_GAP_SCANNERS });

    expect(body.name).toBe('demo');
    expect(body.riskLevel).toBe('moderate');
    expect(body.lastScanAt).toBe('2026-08-01T00:00:00Z');
    expect(body.findings).toMatchObject({ critical: 0, high: 0, medium: 0, low: 0 });
  });

  it('a project with NO completed scan is not scored, and says so', async () => {
    // Fail-closed without fabricating: no completed scan means no evidence, and
    // `null` ("never computed") is a different fact from a low number.
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('scanners_executed')) return Promise.resolve({ rows: [] });
      if (t.includes('total_scans')) {
        return Promise.resolve({
          rows: [{
            total_scans: '1', completed_scans: '0', latest_scan_id: null,
            last_scan_at: null, name: 'demo', ...NO_FINDINGS,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const { getProjectStats } = await import('../../controllers/projects.controller.js');
    const res = mockRes();
    await getProjectStats({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
    const body = bodyOf(res);

    expect(body.score).toBeNull();
    expect(body.coverage).toBeNull();
  });

  it('non-vacuity: a fully covered clean latest scan still scores 1000', async () => {
    // Guard against "fixing" the ceiling by capping everything. If this reads
    // 600 the implementation is failing closed on data that is actually fine.
    const body = await callStats({
      coverage: [
        { scanner: 'opengrep', success: true, skipped: false, findings: 0, duration: 5 },
        { scanner: 'trivy', success: true, skipped: false, findings: 0, duration: 5 },
      ],
    });

    expect(body.score).toBe(1000);
    expect(body.coverage.ceilingApplied).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// REQ-SB-061 — the 0-of-N hard FAIL, on the READ path
// ---------------------------------------------------------------------------
//
// CISO review 2026-08-15, finding B1 and condition 6. The rule shipped computable
// ONLY on the in-memory pipeline write path: its denominator (`filesPresent`) is
// the `_file_inventory` pseudo-row, and BOTH `toCoverageEntries` (scan-coverage.ts)
// and `toAttestedAnalyzers` strip `_`-prefixed rows, so `filesPresent === 0` and
// `assessZeroCoverage` could never return true on ANY read path for ANY scan.
// Three of those paths then `UPDATE scans.score`, rewriting the stored verdict.
//
// C8, quoted because it is the reason this block exists: "Not one of the 315 added
// test lines exercises the read path. The suite's own construction is what allowed
// B1 to ship." Every arm below therefore reaches the scorer through
// `toCoverageEntries` / `toPersistedCoverageAssessment` on a PERSISTED-shape row,
// never through a hand-built entry list.

/** `scans.scanners_executed`, exactly as the pipeline persists it for E1. */
const ZERO_COVERAGE_ROW = [
  { scanner: 'llm-threatmodel', success: true, skipped: false, findings: 0, duration: 10,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  { scanner: 'llm-vuln-scan', success: true, skipped: false, findings: 0, duration: 10,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  { scanner: 'semgrep', success: true, skipped: false, findings: 0, duration: 10,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  // The denominator. Audit evidence, not an analyzer — and the row every read
  // path drops, which is the whole defect.
  { scanner: '_file_inventory', success: true, skipped: false, findings: 0, duration: 1,
    evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
];

/**
 * `scans.coverage_assessment` for that row.
 *
 * NOT hand-written. Produced by scoring the row on the WRITE path — which is
 * literally what `scan.queue.ts` persists — and then JSON round-tripped, so the
 * fixture cannot drift from the shape the pipeline actually writes and cannot
 * carry a value that would not survive JSONB.
 */
const ZERO_COVERAGE_ASSESSMENT = JSON.parse(
  JSON.stringify(
    calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      ZERO_COVERAGE_ROW
    ).coverage
  )
);

const CLEAN_COUNTS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

describe('REQ-SB-061 read path — the hard FAIL survives narrowing (B1)', () => {
  it('E1-vacuity: the narrowed entries ALONE still score 1000 / excellent', () => {
    // The guard that keeps every arm below honest. If this ever goes green at 600
    // the read path has started re-deriving the verdict from a denominator, the
    // arms after it stop proving anything, and this comment is the place to start.
    const entriesOnly = toCoverageEntries(ZERO_COVERAGE_ROW);
    expect(entriesOnly.some((e) => e.scanner.startsWith('_'))).toBe(false);

    const blind = calculateQualityScore(CLEAN_COUNTS, undefined, entriesOnly);
    expect(blind.score).toBe(1000);
    expect(blind.qualityLevel).toBe('excellent');
    expect(blind.coverage.zeroCoverage).toBe(false);
    expect(blind.coverage.explanation).toContain('Full coverage');
  });

  it('E1-read: the same persisted row WITH its assessment hard-FAILs', () => {
    const scored = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: toCoverageEntries(ZERO_COVERAGE_ROW),
      persisted: [toPersistedCoverageAssessment(ZERO_COVERAGE_ASSESSMENT)],
    });

    expect(scored.coverage.zeroCoverage).toBe(true);
    expect(scored.qualityLevel).toBe('unknown');
    // Operator ruling Q2: a terminal verdict, NOT score 0.
    expect(scored.score).toBe(600);
    expect(scored.score).not.toBe(0);
    expect(scored.coverage.explanation).toContain('ZERO COVERAGE');
    expect(scored.coverage.explanation).toContain('hard FAIL');
    expect(scored.coverage.explanation).not.toContain('Full coverage');
    // The named analyzers survive too — a cap with no itemised reason is the
    // silent half of the prohibited behaviour.
    expect(scored.coverage.gaps.map((g) => g.scanner).sort()).toEqual([
      'llm-threatmodel', 'llm-vuln-scan', 'semgrep',
    ]);
  });

  it('E1-rollup: a rollup inherits the hard FAIL from any one constituent', () => {
    const clean = [
      { scanner: 'semgrep', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      { scanner: 'gitleaks', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ];
    const cleanAssessment = JSON.parse(JSON.stringify(
      calculateQualityScore(CLEAN_COUNTS, undefined, clean).coverage
    ));

    const scored = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: combineScanCoverage([clean, ZERO_COVERAGE_ROW]),
      persisted: [
        toPersistedCoverageAssessment(cleanAssessment),
        toPersistedCoverageAssessment(ZERO_COVERAGE_ASSESSMENT),
      ],
    });

    expect(scored.coverage.zeroCoverage).toBe(true);
    expect(scored.qualityLevel).toBe('unknown');
    expect(scored.score).toBe(600);
  });

  it('a row with NO persisted assessment is not given a verdict it never had', () => {
    // NFR-SB-C005 in the other direction. Absence is not evidence of zero
    // coverage; a pre-migration-026 row keeps exactly the reading it had before.
    const scored = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: toCoverageEntries(ZERO_COVERAGE_ROW),
      persisted: [toPersistedCoverageAssessment(null)],
    });
    expect(scored.coverage.zeroCoverage).toBe(false);
    expect(scored.score).toBe(1000);
  });

  it('INT-005 / GET /scans/:id serves the hard FAIL even when the stored score was laundered', async () => {
    // Stored 1000 / excellent on purpose: this arm must prove the READ PATH
    // reconstructs the verdict, not merely that `clampToStoredAssessment` echoed
    // a stored 0 back. With the row already laundered the clamp permits 1000, so
    // anything below it here came from the persisted coverage assessment.
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            score: 1000, quality_level: 'excellent',
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: ZERO_COVERAGE_ROW,
            coverage_assessment: ZERO_COVERAGE_ASSESSMENT,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);

    const body = bodyOf(res);
    expect(body.score).toBe(600);
    expect(body.qualityLevel).toBe('unknown');
    expect(body.riskLevel).toBe('unknown');
    expect(body.coverage.explanation).toContain('hard FAIL');
    expect(body.coverage.explanation).not.toContain('Full coverage');
  });

  it('N1 / GET /scans/:id serves `riskLevel` — the field every shipped CI consumer reads', async () => {
    // The 2026-08-15 CISO re-review's blocking finding: `action.yml` reads
    // `.data.riskLevel // "unknown"`, so a response WITHOUT the alias made the
    // REQ-SB-061 gate fire on every scan, clean or not — a gate that fires
    // always discriminates nothing. The alias must track `qualityLevel` on the
    // HEALTHY path too, or the gate stays fail-closed-forever; asserting only
    // the zero-coverage arm above would not catch that.
    const clean = [
      { scanner: 'semgrep', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      { scanner: 'gitleaks', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ];
    const cleanAssessment = JSON.parse(JSON.stringify(
      calculateQualityScore(CLEAN_COUNTS, undefined, clean).coverage
    ));
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            score: 899, quality_level: 'good',
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: clean,
            coverage_assessment: cleanAssessment,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);

    const body = bodyOf(res);
    expect(body.qualityLevel).toBe('good');
    expect(body.riskLevel).toBe('good');
    expect(body.riskLevel).toBe(body.qualityLevel);
  });
});

describe('REQ-SB-061 write-back — a recompute cannot erase the stored verdict (INT-012)', () => {
  /** Every write site reads the scan the same way; this is that read, mocked once. */
  function mockZeroCoverageScan(updates: Array<{ text: string; values: unknown[] }>) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('UPDATE findings f')) {
        return Promise.resolve({ rows: [{ id: 'f1', title: 'x', status: 'ignored', scan_id: SCAN }] });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({
          rows: [{ scanners_executed: ZERO_COVERAGE_ROW, coverage_assessment: ZERO_COVERAGE_ASSESSMENT }],
        });
      }
      if (t.includes("SELECT id FROM scans WHERE status = 'completed'")) {
        return Promise.resolve({ rows: [{ id: SCAN }] });
      }
      if (t.includes('FROM findings f')) return Promise.resolve({ rows: [NO_FINDINGS] });
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });
  }

  it('findings.controller.refreshScanFindingsCount writes the verdict, not 1000', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockZeroCoverageScan(updates);

    await refreshScanFindingsCount(SCAN);

    expect(updates).toHaveLength(1);
    // UPDATE scans SET findings_count = $1, score = $2, score_raw = $3, quality_level = $4
    const [, score, scoreRaw, level] = updates[0].values as [string, number, number, string];
    expect(score).toBe(600);
    expect(scoreRaw).toBe(600);
    expect(level).toBe('unknown');
  });

  it('scans.controller.recalculateAllScores cannot rewrite every hard FAIL to excellent', async () => {
    // The worst of the three: needs no findings and no interaction with the scan.
    // One admin call used to rewrite every REQ-SB-061 verdict in the database.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockZeroCoverageScan(updates);

    const res = mockRes();
    await recalculateAllScores({} as any, res);

    const scanUpdates = updates.filter((u) => !u.text.includes('UPDATE projects'));
    expect(scanUpdates.length).toBeGreaterThan(0);
    for (const u of scanUpdates) {
      const [, score, , level] = u.values as [string, number, number, string];
      expect(score).toBe(600);
      expect(level).toBe('unknown');
    }
  });

  it('MCP codehardener_dismiss cannot launder the hard FAIL to a perfect score', async () => {
    // The laundering path the review called reachable "from the MCP tool surface —
    // i.e. by the AI agent the product is built to serve".
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockZeroCoverageScan(updates);

    await handleMcpTool('codehardener_dismiss', { findingId: 'f1', reason: 'wont_fix' }, OWNER);

    const scanUpdates = updates.filter((u) => u.text.includes('UPDATE scans'));
    expect(scanUpdates).toHaveLength(1);
    // score_raw, score, quality_level are the first three interpolated values.
    const [scoreRaw, score, level] = scanUpdates[0].values as [number, number, string];
    expect(score).toBe(600);
    expect(scoreRaw).toBe(600);
    expect(level).toBe('unknown');
    expect(score).not.toBe(1000);
  });
});

// ---------------------------------------------------------------------------
// Why `clampToStoredAssessment` is NOT applied at the write sites
// ---------------------------------------------------------------------------
//
// CISO condition 2 offers two ways to stop a recompute erasing a stored verdict:
// `clampToStoredAssessment`, or the persisted assessment. This codebase uses the
// second, and this arm is the evidence for that choice rather than an assertion
// of it. `clampToStoredAssessment` takes `min(recomputed, stored.score)`, which is
// correct on a READ path (a display recompute may confirm or lower, never
// resurrect) and wrong on a WRITE path, because the entire purpose of
// `refreshScanFindingsCount` is that dismissing a finding RAISES the adjusted
// score. Clamping there makes every scan's score monotonically non-increasing
// forever: the stored value it clamps against is itself the output of the previous
// clamp.
//
// Measured 2026-08-15 by applying the clamp to `refreshScanFindingsCount` and
// running this arm: a scan stored at 474 with three open criticals, all of them
// then dismissed, wrote 474 instead of 1000 —
//
//     AssertionError: expected 474 to be 1000 // Object.is equality
//
// The suite had NO arm for "dismissal improves the adjusted score" at all, which
// is why that regression would have shipped green. It has one now.

describe('dismissal still improves the adjusted score (the clamp does not belong here)', () => {
  it('dismissing every finding on a fully-covered scan raises it to 1000', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({ rows: [{ scanners_executed: [
          { scanner: 'semgrep', success: true, skipped: false,
            evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
          { scanner: 'gitleaks', success: true, skipped: false,
            evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
        ], coverage_assessment: null }] });
      }
      // Adjusted counts (open only): everything dismissed.
      if (t.includes("f.status = 'open'")) {
        return Promise.resolve({ rows: [{ critical: '0', high: '0', medium: '0', low: '0', info: '0', total: '0' }] });
      }
      // Raw counts: three criticals ever existed.
      if (t.includes('FROM findings f')) {
        return Promise.resolve({ rows: [{ critical: '3', high: '0', medium: '0', low: '0', info: '0', total: '3' }] });
      }
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });

    await refreshScanFindingsCount(SCAN);

    const [, score, scoreRaw, level] = updates[0].values as [string, number, number, string];
    expect(score).toBe(1000);
    expect(level).toBe('excellent');
    // score_raw still counts the dismissed criticals — dismissal moves the
    // adjusted score, never the raw one.
    expect(scoreRaw).toBeLessThan(1000);
  });
});

// ---------------------------------------------------------------------------
// REQ-SB-031 AC-003, residual B5 — the pre-fix persisted row, END TO END
// ---------------------------------------------------------------------------
//
// The unit arms live in `scan-coverage.test.ts`. These prove the synthesis
// reaches the read paths through the DB helpers that own their own SQL —
// `loadScanCoverage` and `loadCoverageForScans` — because that is the whole
// mechanism: no call site was asked to remember anything, so the arms have to
// show the callers inheriting it rather than the helper working in isolation.

/** The live `fa535798` shape: profile `standard`, its 12 analyzers clean, no `llm-*` rows. */
const PRE_FIX_STANDARD = PROFILE_SCANNERS.standard!.map((scanner) => ({
  scanner, success: true, skipped: false, findings: 0, duration: 5,
}));

describe('REQ-SB-031 AC-003 / B5 — a pre-fix row is no longer expressible as 1000 on the read paths', () => {
  it('findings.controller.refreshScanFindingsCount WRITES 899/good for the fa535798 shape, not 1000/excellent', async () => {
    const updates: Array<{ values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        // The row as it sits in the database today: NO synthetic exclusions, and
        // the `profile` column that says which profile produced it.
        return Promise.resolve({ rows: [{ scanners_executed: PRE_FIX_STANDARD, profile: 'standard' }] });
      }
      if (t.includes('FROM findings f')) return Promise.resolve({ rows: [NO_FINDINGS] });
      if (t.includes('UPDATE scans')) {
        updates.push({ values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });

    await refreshScanFindingsCount(SCAN);

    expect(updates).toHaveLength(1);
    const [, score, scoreRaw, level] = updates[0].values as [string, number, number, string];
    expect(score, 'the write-back laundered the scan to a perfect score').toBe(899);
    expect(scoreRaw).toBe(899);
    expect(level).toBe('good');
  });

  it('MCP codehardener_score serves 899 and NAMES the gap, for the same row', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: '2026-08-01T00:00:00Z', scan_ids: [SCAN],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({ rows: [{ scanners_executed: PRE_FIX_STANDARD, profile: 'standard' }] });
      }
      return Promise.resolve({ rows: [] });
    });

    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);

    expect(out.score).toBe(899);
    expect(out.coverage.ceilingApplied).toBe(true);
    // The analyzers a `standard` scan never dispatches are itemised to the agent,
    // rather than the agent being told the project is spotless.
    expect(out.coverage.explanation).toContain('not_in_profile');
    expect(out.coverage.explanation).toContain('llm-vuln-scan');
    expect(out.coverage.gapCount).toBe(
      PROFILE_SCANNERS.full!.length - PROFILE_SCANNERS.standard!.length
    );
  });

  it('a POST-fix row scores identically through the same path — the synthesis does not double it', async () => {
    const postFix = [
      ...PRE_FIX_STANDARD,
      ...profileExclusionResults('standard', 'profile', PROFILE_SCANNERS.standard!).map((r) => ({
        scanner: r.scanner, success: r.success, skipped: r.skipped,
        skipReason: r.skipReason, skipHint: r.skipHint, findings: 0, duration: 0,
      })),
    ];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: '2026-08-01T00:00:00Z', scan_ids: [SCAN],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({ rows: [{ scanners_executed: postFix, profile: 'standard' }] });
      }
      return Promise.resolve({ rows: [] });
    });

    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);
    expect(out.score).toBe(899);
    expect(out.coverage.gapCount).toBe(PROFILE_SCANNERS.full!.length - PROFILE_SCANNERS.standard!.length);
  });

  it('a clean `full`-profile row still serves 1000 through the same path', async () => {
    const cleanFull = PROFILE_SCANNERS.full!.map((scanner) => ({
      scanner, success: true, skipped: false, findings: 0, duration: 5,
    }));
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as critical_count')) {
        return Promise.resolve({
          rows: [{
            id: PROJECT, name: 'demo',
            critical_count: '0', high_count: '0', medium_count: '0', low_count: '0',
            last_scan_at: '2026-08-01T00:00:00Z', scan_ids: [SCAN],
          }],
        });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id = ANY(')) {
        return Promise.resolve({ rows: [{ scanners_executed: cleanFull, profile: 'full' }] });
      }
      return Promise.resolve({ rows: [] });
    });

    const out = await handleMcpTool('codehardener_score', { projectId: PROJECT }, OWNER);
    expect(out.score, 'the synthesis invented a gap on a genuinely complete scan').toBe(1000);
    expect(out.coverage.ceilingApplied).toBe(false);
  });

  /**
   * THE RESIDUAL, NOW CLOSED — flipped from a pin to a positive assertion.
   *
   * This arm used to read "GET /scans/:id STILL serves the pre-fix row
   * un-ceilinged" and expect 1000, with the instruction "if this is now 899,
   * delete this arm: the residual is closed". It is now 899, and the arm is
   * inverted rather than deleted: the residual's own regression test is the most
   * valuable thing it leaves behind, because the failure mode it guards is a
   * silent revert (dropping the second argument at
   * `scans.controller.ts:transformScan` restores the exact laundered 1000 this
   * once pinned, and NOTHING else in the suite would have noticed).
   *
   * The four call sites the pin named — `scans.controller.ts`,
   * `attestations.controller.ts`, `mcp/coverage-verdict.ts` and
   * `reports/markdown-generator.ts` — all pass `row.profile` now. Three of the
   * four are asserted end to end in the block below.
   */
  it('CLOSED: GET /scans/:id serves the pre-fix row at 899, not the laundered 1000', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            // STORED at 1000/excellent, deliberately: `clampToStoredAssessment`
            // is a ceiling, not a floor, so it permits 1000 here. Anything below
            // it therefore came from the read-path synthesis and nowhere else.
            score: 1000, quality_level: 'excellent',
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: PRE_FIX_STANDARD,
            profile: 'standard',
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);

    const body = bodyOf(res);
    expect(body.score, 'the dashboard surface is serving the pre-031 row as fully covered again').toBe(899);
    expect(body.qualityLevel).toBe('good');
    expect(body.coverage.ceilingApplied).toBe(true);
    expect(body.coverage.gapCount).toBe(
      PROFILE_SCANNERS.full!.length - PROFILE_SCANNERS.standard!.length
    );
    expect(body.coverage.explanation).toContain('not_in_profile');
    expect(body.coverage.explanation).not.toContain('Full coverage');
  });
});

// ---------------------------------------------------------------------------
// REQ-SB-031 AC-003 / B5 — the THREE USER-VISIBLE SURFACES, end to end
// ---------------------------------------------------------------------------
//
// The block above proves the synthesis reaches the two helpers that own their own
// SQL. This one proves it reaches the surfaces AC-003 actually names, through the
// four call sites that hold the row themselves and previously passed
// `toCoverageEntries` a bare JSONB array:
//
//   GET /scans/:id            scans.controller.ts       — what the dashboard renders
//   the markdown report       markdown-generator.ts     — the artifact that outlives the session
//   MCP codehardener_status   mcp/coverage-verdict.ts   — what an AI assistant repeats to a developer
//
// (The fourth, `attestations.controller.ts`, signs rather than displays; its
// fallback path is covered by the INC-E attestation arms above and is not a
// display surface, so it is not re-asserted here.)
//
// Each arm feeds the SAME live `fa535798` shape — profile `standard`, its 12
// analyzers clean, no `llm-*` rows, and a STORED 1000/`excellent` — and each asserts
// the surface serves 899 and NAMES the analyzers that never ran. Storing 1000 is
// what makes the arms non-vacuous: the clamp is an upper bound, so it cannot be
// the thing producing the 899.

describe('REQ-SB-031 AC-003 / B5 — every user-visible surface serves 899 for the fa535798 shape', () => {
  /** Analyzers a `standard` scan never dispatches. The gap count all three must agree on. */
  const EXPECTED_GAPS = PROFILE_SCANNERS.full!.length - PROFILE_SCANNERS.standard!.length;

  /** The row as it sits in the database today, laundered score and all. */
  const preFixRow = {
    id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
    score: 1000, quality_level: 'excellent',
    branch: 'main', commit_sha: 'abc1234', profile: 'standard',
    started_at: '2026-08-01T00:00:00Z',
    completed_at: '2026-08-01T00:01:00Z',
    created_at: '2026-08-01T00:00:00Z',
    duration: 60,
    findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    scanners_executed: PRE_FIX_STANDARD,
    coverage_assessment: null,
  };

  /**
   * One mock for all three surfaces. Every query any of them issues resolves
   * against the SAME row, so the three arms cannot disagree because they were
   * fed different data — which is the property being asserted.
   */
  function mockPreFixScan() {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('FROM candidate_patches cp')) return Promise.resolve({ rows: [] });
      if (t.includes('JOIN threat_models tm')) return Promise.resolve({ rows: [] });
      if (t.includes('SELECT scanners_executed FROM scans')) {
        return Promise.resolve({ rows: [{ scanners_executed: PRE_FIX_STANDARD }] });
      }
      if (t.includes('SELECT project_id FROM scans')) {
        return Promise.resolve({ rows: [{ project_id: PROJECT }] });
      }
      if (t.includes('FROM finding_suppressions')) return Promise.resolve({ rows: [] });
      // The scan row itself — `SELECT s.* … p.name as project_name`, shared by
      // GET /scans/:id, codehardener_status and the report's metadata fetch.
      if (t.includes('as project_name') || (t.includes('FROM scans s') && t.includes('JOIN projects p'))) {
        return Promise.resolve({ rows: [preFixRow] });
      }
      return Promise.resolve({ rows: [] });
    });
  }

  it('GET /scans/:id — the dashboard scan detail serves 899/good and names the excluded analyzers', async () => {
    mockPreFixScan();

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
    const body = bodyOf(res);

    expect(body.score).toBe(899);
    expect(body.qualityLevel).toBe('good');
    // `riskLevel` is the alias every shipped CI consumer reads (N1); it must move
    // with the verdict, not lag it.
    expect(body.riskLevel).toBe('good');
    expect(body.coverage.ceilingApplied).toBe(true);
    expect(body.coverage.gapCount).toBe(EXPECTED_GAPS);
    expect(body.coverage.explanation).toContain('llm-vuln-scan');
  });

  it('the markdown report — the banner beside the score says 899 and lists the unassessed analyzers', async () => {
    mockPreFixScan();

    const { generateMarkdownReport } = await import('../reports/markdown-generator.js');
    const md = await generateMarkdownReport({ scanId: SCAN, userId: OWNER });

    // The caveat sits BEFORE the first `##` section — a reader cannot reach the
    // number without it. That placement is INC-G's contract and this arm inherits it.
    const header = md.slice(0, md.indexOf('\n## '));
    expect(header).toContain('Partial coverage');
    expect(header).toContain('Score capped at 899.');
    expect(header).toContain(`${EXPECTED_GAPS} of ${PROFILE_SCANNERS.full!.length} analyzer(s) did not run`);
    expect(header).toContain('not_in_profile');

    // ...and the appendix itemises them rather than gesturing at a count.
    expect(md).toContain(`## Coverage Gaps (${EXPECTED_GAPS})`);
    expect(md).toContain('`llm-vuln-scan`');
    // The sentence this whole requirement exists to make inexpressible.
    expect(md).not.toContain('No ceiling applied');
  });

  it('MCP codehardener_status — the tool an assistant polls serves 899 with the CAPPED caveat', async () => {
    mockPreFixScan();

    const out = await handleMcpTool('codehardener_status', { scanId: SCAN }, OWNER);

    expect(out.score).toBe(899);
    expect(out.score).not.toBe(1000);
    expect(out.qualityLevel).not.toBe('excellent');
    expect(out.coverage.ceilingApplied).toBe(true);
    expect(out.coverage.gapCount).toBe(EXPECTED_GAPS);
    expect(out.coverage.explanation).toContain('not_in_profile');
    expect(out.notice).toMatch(/CAPPED by a coverage gap/);
    expect(JSON.stringify(out)).not.toMatch(/"qualityLevel":"excellent"/);
  });

  it('non-vacuity: the same three surfaces still serve 1000 for a genuinely complete `full` scan', async () => {
    // Without this the three arms above are satisfied by any change that caps
    // everything. A `full`-profile row naming the whole fleet synthesizes nothing
    // (`profileExclusionResults` subtracts the assessed set from the fleet), so
    // 1000 must survive all three paths untouched.
    const cleanFull = PROFILE_SCANNERS.full!.map((scanner) => ({
      scanner, success: true, skipped: false, findings: 0, duration: 5,
    }));
    const cleanRow = { ...preFixRow, profile: 'full', scanners_executed: cleanFull };
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('FROM candidate_patches cp')) return Promise.resolve({ rows: [] });
      if (t.includes('JOIN threat_models tm')) return Promise.resolve({ rows: [] });
      if (t.includes('SELECT scanners_executed FROM scans')) {
        return Promise.resolve({ rows: [{ scanners_executed: cleanFull }] });
      }
      if (t.includes('SELECT project_id FROM scans')) {
        return Promise.resolve({ rows: [{ project_id: PROJECT }] });
      }
      if (t.includes('FROM finding_suppressions')) return Promise.resolve({ rows: [] });
      if (t.includes('as project_name') || (t.includes('FROM scans s') && t.includes('JOIN projects p'))) {
        return Promise.resolve({ rows: [cleanRow] });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
    expect(bodyOf(res).score, 'the synthesis invented a gap on a genuinely complete scan').toBe(1000);
    expect(bodyOf(res).coverage.ceilingApplied).toBe(false);

    const out = await handleMcpTool('codehardener_status', { scanId: SCAN }, OWNER);
    expect(out.score).toBe(1000);
    expect(out.notice).toBeUndefined();

    const { generateMarkdownReport } = await import('../reports/markdown-generator.js');
    const md = await generateMarkdownReport({ scanId: SCAN, userId: OWNER });
    expect(md).not.toContain('Partial coverage');
    expect(md).not.toMatch(/## Coverage Gaps/);
  });
});

// ---------------------------------------------------------------------------
// The TERMINAL VERDICT, hoisted into `assessCoverage` (operator ratification
// 2026-08-17) — dismissing a finding must not launder a hard FAIL into a pass
// ---------------------------------------------------------------------------
//
// THE DEFECT THIS BLOCK REPRODUCES. Q22 (commit b21bcebf) mapped the all-failed and
// no-scanner-ran cases to the terminal verdict `unknown`, so the pipeline now stores
// `unknown` for a scan whose analyzers every one of them errored. Three recompute
// paths then recomputed a quality level from FINDINGS ALONE and wrote a GRADED band
// over it:
//
//   * findings.controller.refreshScanFindingsCount  (triage / dismiss, REST)
//   * mcp/server.refreshScanScores                  (`codehardener_dismiss`, agents)
//   * projects.controller.getProjectStats           (feeds `ch score`)
//
// None of the three called `clampToStoredAssessment`, and the first two PERSIST what
// they compute. `integrations/github-action/action.yml` exits 1 on `unknown` and 0 on
// every graded band, so dismissing ONE finding turned a hard-failed scan into a green
// CI gate — a user action laundering a hard FAIL into a pass.
//
// It is NOT the REQ-SB-061 defect wearing a new hat, and the fixture below is built to
// prove that: an all-failed scan reports no measured file counts at all, so
// `coverage_assessment.zeroCoverage` is FALSE and `applyPersistedZeroCoverage` — the
// carrier that closed REQ-SB-061 — does nothing here. The verdict lives in a different
// column (`scans.quality_level`) because it is a fact about analyzer OUTCOMES rather
// than about file counts, and nothing was carrying it.

/**
 * `scans.scanners_executed` for a scan whose every analyzer ERRORED.
 *
 * Q22's `terminalVerdictForUnassessedScan` returns `unknown` for this shape: no
 * analyzer is `success && !skipped`, so nothing was assessed. Deliberately carries NO
 * `filesAnalyzed` evidence — a failed analyzer measured nothing and reported nothing,
 * which is what keeps `zeroCoverage` false and this block honest.
 */
const ALL_FAILED_ROW = [
  { scanner: 'semgrep', success: false, skipped: false, findings: 0, duration: 3 },
  { scanner: 'gitleaks', success: false, skipped: false, findings: 0, duration: 2 },
  { scanner: 'trivy', success: false, skipped: false, findings: 0, duration: 2 },
];

/**
 * `scans.coverage_assessment` for that row — produced by the WRITE path and JSON
 * round-tripped, exactly as `ZERO_COVERAGE_ASSESSMENT` is, so it cannot drift from
 * what `scan.queue.ts` actually persists.
 */
const ALL_FAILED_ASSESSMENT = JSON.parse(
  JSON.stringify(
    calculateQualityScore(CLEAN_COUNTS, undefined, ALL_FAILED_ROW).coverage
  )
);

/** Every band `qualityLevelForScore` can produce. `unknown` is not among them. */
const GRADED_BANDS = ['excellent', 'good', 'moderate', 'poor', 'critical'];

describe('terminal verdict hoisted into assessCoverage — the fixture itself', () => {
  it('an all-failed scan is NOT zero-coverage, so REQ-SB-061 cannot be what saves it', () => {
    // The load-bearing precondition for this whole block. If this ever goes true the
    // arms below stop testing the terminal-verdict hoist and start re-testing
    // `applyPersistedZeroCoverage`, and this comment is where to start.
    expect(ALL_FAILED_ASSESSMENT.zeroCoverage).toBe(false);
    expect(toPersistedCoverageAssessment(ALL_FAILED_ASSESSMENT)!.zeroCoverage).toBe(false);
  });

  it('and it is the shape Q22 stores `unknown` for — no analyzer produced a reading', () => {
    // Asserted structurally rather than by calling `terminalVerdictForUnassessedScan`
    // itself: this suite mocks `../queue/scan.queue.js` wholesale (see the top of the
    // file) so the pipeline's job machinery stays out of a read-path suite. The
    // FUNCTION is pinned where it lives — `coverage-skip-monotonicity.test.ts` and
    // `scan.queue.test.ts` — and this arm pins only that the fixture matches its
    // "nothing was assessed" predicate: not one entry is `success && !skipped`.
    expect(ALL_FAILED_ROW.some((r) => r.success && !r.skipped)).toBe(false);
  });

  it('scored from entries + persisted assessment ALONE it comes back GRADED', () => {
    // The magnitude of the laundering, measured. Everything the read paths could see
    // before this fix says "moderate"; the one thing that says otherwise is the
    // stored verdict, and nothing was carrying it.
    const blind = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: toCoverageEntries(ALL_FAILED_ROW),
      persisted: [toPersistedCoverageAssessment(ALL_FAILED_ASSESSMENT)],
    });
    expect(GRADED_BANDS).toContain(blind.qualityLevel);
    expect(blind.qualityLevel).not.toBe('unknown');
  });

  it('the SAME inputs plus the stored verdict come back terminal', () => {
    const carried = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: toCoverageEntries(ALL_FAILED_ROW),
      persisted: [toPersistedCoverageAssessment(ALL_FAILED_ASSESSMENT)],
      storedVerdicts: ['unknown'],
    });
    expect(carried.qualityLevel).toBe('unknown');
    expect(GRADED_BANDS).not.toContain(carried.qualityLevel);
    // Operator ruling Q2: the verdict is terminal, the SCORE still carries trend.
    // Zeroing it here would destroy the history that makes the signal useful — and
    // would make `.filter(Boolean)` in `mcp/server.ts` delete the failing scan from
    // the trend an assistant reads.
    expect(carried.score).toBeGreaterThan(0);
    expect(carried.coverage.explanation).toContain('STORED verdict');
  });

  it('MONOTONIC DOWNWARD: a stored GRADED verdict does not clamp anything', () => {
    // The direction that must NOT be inverted. `QUALITY_LEVEL_RANK` puts `unknown`
    // BELOW `critical`, and this fold only ever moves the verdict to that floor —
    // never one graded band to another, and never upward. A stored `critical` on a
    // scan whose findings have since been dismissed leaves the recompute alone,
    // which is what keeps the write paths able to improve (see the arm below).
    const clean = [
      { scanner: 'semgrep', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      { scanner: 'gitleaks', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ];
    const scored = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: toCoverageEntries(clean),
      persisted: [toPersistedCoverageAssessment(null)],
      storedVerdicts: ['critical'],
    });
    expect(scored.qualityLevel).toBe('excellent');
    expect(scored.score).toBe(1000);
  });

  it('the GENUINE graded case is not collapsed: assessed and terrible still reads `critical`', () => {
    // Requirement pinned in both directions. `unknown` must be reachable ONLY when
    // nothing was assessed; a scan that WAS assessed and is genuinely terrible keeps
    // its graded band, from `qualityLevelForScore`, untouched.
    const clean = [
      { scanner: 'semgrep', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      { scanner: 'gitleaks', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ];
    const terrible = calculateQualityScore(
      { critical: 40, high: 60, medium: 80, low: 90, info: 10, total: 280 },
      undefined,
      {
        entries: toCoverageEntries(clean),
        persisted: [toPersistedCoverageAssessment(null)],
        storedVerdicts: ['critical'],
      }
    );
    expect(terrible.qualityLevel).toBe('critical');
    expect(terrible.qualityLevel).not.toBe('unknown');
  });

  it('a rollup inherits a terminal verdict from any one constituent', () => {
    const clean = [
      { scanner: 'semgrep', success: true, skipped: false,
        evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
    ];
    const scored = calculateQualityScore(CLEAN_COUNTS, undefined, {
      entries: combineScanCoverage([clean, ALL_FAILED_ROW]),
      persisted: [toPersistedCoverageAssessment(null), toPersistedCoverageAssessment(ALL_FAILED_ASSESSMENT)],
      storedVerdicts: ['excellent', 'unknown'],
    });
    expect(scored.qualityLevel).toBe('unknown');
  });
});

describe('terminal verdict — the three recompute paths cannot launder it (end-to-end)', () => {
  /**
   * The stored row for an all-failed scan, as the pipeline left it: a terminal
   * `quality_level`, a score that still carries trend, and a coverage assessment that
   * is NOT zero-coverage.
   */
  const STORED_TERMINAL_ROW = {
    scanners_executed: ALL_FAILED_ROW,
    coverage_assessment: ALL_FAILED_ASSESSMENT,
    quality_level: 'unknown',
    score: calculateQualityScore(CLEAN_COUNTS, undefined, ALL_FAILED_ROW).score,
  };

  /** Every write site reads the scan the same way; this is that read, mocked once. */
  function mockTerminalScan(updates: Array<{ text: string; values: unknown[] }>) {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('UPDATE findings f')) {
        return Promise.resolve({ rows: [{ id: 'f1', title: 'x', status: 'ignored', scan_id: SCAN }] });
      }
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({ rows: [STORED_TERMINAL_ROW] });
      }
      if (t.includes('FROM findings f')) return Promise.resolve({ rows: [NO_FINDINGS] });
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });
  }

  it('THE DEFECT: dismissing a finding leaves the hard FAIL terminal, and the CI gate still fires', async () => {
    // The regression that matters most, driven end to end through the exact chain a
    // user takes: dismiss a finding -> `refreshScanFindingsCount` recomputes and
    // PERSISTS a verdict -> `GET /scans/:id` serves it -> `action.yml` reads
    // `.data.riskLevel` and exits 1 on `unknown`, 0 on anything else.
    //
    // Without the hoist the recompute writes a graded band here (the scan has zero
    // open findings, so the scorer's own reading of the entries is "moderate"), and
    // every downstream surface then faithfully repeats it — including the gate, which
    // goes green for a scan in which not one analyzer produced a reading.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockTerminalScan(updates);

    await refreshScanFindingsCount(SCAN);

    expect(updates).toHaveLength(1);
    // UPDATE scans SET findings_count = $1, score = $2, score_raw = $3, quality_level = $4
    const [, writtenScore, , writtenLevel] = updates[0].values as [string, number, number, string];
    expect(writtenLevel, 'a dismissal laundered the terminal verdict into a graded band').toBe('unknown');
    expect(GRADED_BANDS).not.toContain(writtenLevel);
    // Q2 again: terminal verdict, NOT score 0.
    expect(writtenScore).toBeGreaterThan(0);

    // Now the CI-gate-visible half, reading the row the write above just produced.
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('as project_name')) {
        return Promise.resolve({
          rows: [{
            id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
            score: writtenScore, quality_level: writtenLevel,
            findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
            scanners_executed: ALL_FAILED_ROW,
            coverage_assessment: ALL_FAILED_ASSESSMENT,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const res = mockRes();
    await getScan({ params: { id: SCAN }, user: { id: OWNER } } as any, res);
    const body = bodyOf(res);
    // `action.yml` reads `.data.riskLevel // "unknown"` and exits 1 on `unknown`.
    expect(body.riskLevel, 'the CI gate went green on a scan that assessed nothing').toBe('unknown');
    expect(GRADED_BANDS).not.toContain(body.riskLevel);
    expect(body.qualityLevel).toBe('unknown');
  });

  it('MCP `codehardener_dismiss` — the same laundering by the agent the product serves', async () => {
    const updates: Array<{ text: string; values: unknown[] }> = [];
    mockTerminalScan(updates);

    await handleMcpTool('codehardener_dismiss', { findingId: 'f1', reason: 'wont_fix' }, OWNER);

    const scanUpdates = updates.filter((u) => u.text.includes('UPDATE scans'));
    expect(scanUpdates).toHaveLength(1);
    // score_raw, score, quality_level are the first three interpolated values.
    const [, , level] = scanUpdates[0].values as [number, number, string];
    expect(level).toBe('unknown');
    expect(GRADED_BANDS).not.toContain(level);
  });

  it('`ch score` (getProjectStats) reports the terminal verdict, not a graded band', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      const t = sqlText(q);
      if (t.includes('scanners_executed')) {
        return Promise.resolve({ rows: [STORED_TERMINAL_ROW] });
      }
      if (t.includes('total_scans')) {
        return Promise.resolve({
          rows: [{
            total_scans: '3', completed_scans: '2', latest_scan_id: SCAN,
            last_scan_at: '2026-08-01T00:00:00Z', name: 'demo', ...NO_FINDINGS,
          }],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const { getProjectStats } = await import('../../controllers/projects.controller.js');
    const res = mockRes();
    await getProjectStats({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
    const body = bodyOf(res);

    expect(body.qualityLevel).toBe('unknown');
    // The CLI reads `riskLevel`; both aliases must carry the verdict or the surface
    // an operator actually looks at keeps showing the laundered band.
    expect(body.riskLevel).toBe('unknown');
    expect(GRADED_BANDS).not.toContain(body.qualityLevel);
  });

  it('non-vacuity: dismissal on a genuinely ASSESSED scan still raises the score to 1000', async () => {
    // The guard that keeps every arm above from being satisfied by "clamp
    // everything". `clampToStoredAssessment` is documented as the WRONG tool on these
    // write paths precisely because it freezes the score; the hoist moves only the
    // VERDICT, and only when the stored one is terminal. A stored `critical` on a
    // fully-covered scan whose findings have all been dismissed must still climb.
    const updates: Array<{ text: string; values: unknown[] }> = [];
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
      const t = sqlText(q);
      if (t.includes('SELECT scanners_executed, coverage_assessment, profile, quality_level FROM scans WHERE id =')) {
        return Promise.resolve({ rows: [{
          scanners_executed: [
            { scanner: 'semgrep', success: true, skipped: false,
              evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
            { scanner: 'gitleaks', success: true, skipped: false,
              evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
          ],
          coverage_assessment: null,
          quality_level: 'critical',
          score: 474,
        }] });
      }
      if (t.includes("f.status = 'open'")) {
        return Promise.resolve({ rows: [{ critical: '0', high: '0', medium: '0', low: '0', info: '0', total: '0' }] });
      }
      if (t.includes('FROM findings f')) {
        return Promise.resolve({ rows: [{ critical: '3', high: '0', medium: '0', low: '0', info: '0', total: '3' }] });
      }
      if (t.includes('UPDATE scans')) {
        updates.push({ text: t, values: q.values });
        return Promise.resolve({ rows: [] });
      }
      return Promise.resolve({ rows: [] });
    });

    await refreshScanFindingsCount(SCAN);

    const [, score, , level] = updates[0].values as [string, number, number, string];
    expect(score).toBe(1000);
    expect(level).toBe('excellent');
  });
});
