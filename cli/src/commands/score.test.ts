import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

/**
 * INC-G — `ch score` prints the COVERAGE STATE, not a bare number.
 *
 * ── The defect these tests pin ───────────────────────────────────────────────
 * `GET /projects/:id/stats` returned raw snake_case SQL columns (`avg_score`,
 * `total_findings`, …) and `sendSuccess` performs no key transformation, while
 * this command read `stats.name`, `.score`, `.riskLevel`, `.findings` and
 * `.lastScanAt`. Not one of those keys existed. `ch score` therefore printed
 *
 *     Project: <raw uuid>
 *     Score:   ░░░░░░░░░░░░░░░░░░░░ 0/1000
 *     Risk:    unknown
 *
 * for every project, always, since the command was written. The
 * coverage-blind `AVG(score)` the completion plan set out to fix never even
 * reached a human — which is why REQ-SB-SEC-072's census of twelve
 * coverage-blind read paths missed this, the thirteenth.
 *
 * ── What this suite does and does not prove (operator decision D1) ───────────
 * `apiRequest` is mocked, so THE MOCK IS THE CONTRACT. These tests prove the
 * renderer behaves correctly for a given response shape; they do NOT prove the
 * backend produces that shape. Controller/CLI contract drift stays ungated —
 * a stated residual, recorded in `vitest.config.ts` and the INC-G handoff.
 */

const apiRequest = vi.fn();
vi.mock('../api.js', async () => {
  const actual = await vi.importActual<typeof import('../api.js')>('../api.js');
  return { ...actual, apiRequest: (...a: unknown[]) => apiRequest(...a) };
});

const { scoreCommand, printCoverage } = await import('./score.js');

let out: string[];
let logSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  vi.clearAllMocks();
  out = [];
  logSpy = vi.spyOn(console, 'log').mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(' '));
  });
});
afterEach(() => logSpy.mockRestore());

const OPTS = { url: 'http://localhost:4000', failOn: 'never' };
const printed = () => out.join('\n');

/** A partial-coverage project: two analyzers never ran, score ceilinged to 600. */
const PARTIAL = {
  data: {
    name: 'demo',
    score: 600,
    qualityLevel: 'moderate',
    riskLevel: 'moderate',
    lastScanAt: '2026-08-01T00:00:00Z',
    findings: { critical: 0, high: 0, medium: 2, low: 1, info: 0, total: 3 },
    coverage: {
      evaluated: true,
      totalScanners: 12,
      gapCount: 2,
      ceiling: 600,
      ceilingApplied: true,
      explanation: 'opengrep did not run (tool_not_installed). Score capped at 600.',
    },
  },
};

describe('ch score — the coverage state reaches the terminal', () => {
  it('THE AC: a partial-coverage project prints the coverage state, not a bare number', async () => {
    apiRequest.mockResolvedValue(PARTIAL);

    await scoreCommand('proj-1', OPTS);

    // The number is still shown...
    expect(printed()).toContain('600');
    // ...but never alone. The reader is told how much of the target it describes.
    expect(printed()).toMatch(/2 of 12 analyzers did not run/);
    expect(printed()).toContain('capped at 600');
    // And WHY, in the backend's own words — the CLI composes no explanation.
    expect(printed()).toContain('tool_not_installed');
  });

  it('the five keys that never existed are now read and printed', async () => {
    apiRequest.mockResolvedValue(PARTIAL);

    await scoreCommand('proj-1', OPTS);

    expect(printed()).toContain('demo');            // stats.name
    expect(printed()).toContain('moderate');        // stats.riskLevel
    expect(printed()).toMatch(/2 medium/);          // stats.findings
    expect(printed()).toMatch(/Last scan:/);        // stats.lastScanAt
    // stats.score — a real bar, not the zero bar the old code always drew.
    expect(printed()).not.toMatch(/Score:\s+\S*\s*0\/1000/);
  });

  it('an OLDER BACKEND is reported as such, not as an unscored project', async () => {
    // Caught in live back-compat testing, not by design: the first draft
    // collapsed `undefined` (this API build does not serve a score) into `null`
    // (no completed scan) and told a project with 21 completed scans it had
    // none. Misattributing the cause to the user's data instead of to the server
    // is the same class of error as the coverage-blindness this increment
    // exists to remove, so the two states stay separate here too.
    apiRequest.mockResolvedValue({
      data: {
        total_scans: '22', completed_scans: '21', avg_score: '542.67',
        total_findings: '30420', open_findings: '15093',
        critical_findings: '315', high_findings: '6997',
      },
    });

    await scoreCommand('proj-1', OPTS);

    expect(printed()).toContain('not reported by this API build');
    expect(printed()).not.toContain('no completed scan');
    expect(printed()).not.toContain('0/1000');
    // An older backend serves no coverage either — say nothing rather than
    // inventing a reassurance or an alarm.
    expect(printed()).not.toMatch(/Coverage:/);
  });

  it('an UNSCORED project says so instead of drawing a zero bar', async () => {
    // A score bar at zero is a CLAIM — "we assessed you and you scored nothing".
    // No completed scan means no evidence, and `null` must not render as 0.
    apiRequest.mockResolvedValue({
      data: { name: 'fresh', score: null, riskLevel: null, coverage: null, findings: null, lastScanAt: null },
    });

    await scoreCommand('proj-1', OPTS);

    expect(printed()).toContain('not scored');
    expect(printed()).not.toContain('0/1000');
    expect(printed()).not.toContain('Risk:');
  });

  it('a FULLY covered project says so — the signal works in both directions', async () => {
    apiRequest.mockResolvedValue({
      data: {
        name: 'clean', score: 1000, riskLevel: 'excellent',
        coverage: { evaluated: true, totalScanners: 12, gapCount: 0, ceiling: null, ceilingApplied: false, explanation: '' },
      },
    });

    await scoreCommand('proj-1', OPTS);

    expect(printed()).toContain('all 12 analyzers accounted for');
    expect(printed()).not.toMatch(/did not run/);
  });

  it('--json passes the raw payload through untouched', async () => {
    apiRequest.mockResolvedValue(PARTIAL);

    await scoreCommand('proj-1', { ...OPTS, json: true });

    expect(JSON.parse(printed())).toEqual(PARTIAL);
  });
});

describe('printCoverage — the three absent states stay distinguishable', () => {
  it('`undefined` (older backend) prints NOTHING, not a false reassurance', () => {
    // Saying "all analyzers accounted for" against a backend that never told us
    // would be inventing the exact assurance this increment exists to remove.
    printCoverage(undefined);
    expect(out).toEqual([]);
  });

  it('`null` (never computed) prints nothing here — the score line already said so', () => {
    printCoverage(null);
    expect(out).toEqual([]);
  });

  it('`evaluated: false` is reported as unverified, not as clean', () => {
    printCoverage({
      evaluated: false, totalScanners: 0, gapCount: 0,
      ceiling: null, ceilingApplied: false,
      explanation: 'Coverage not evaluated: no scanner results.',
    });
    expect(printed()).toContain('NOT EVALUATED');
    expect(printed()).toContain('not coverage-verified');
  });

  it('a gap with NO ceiling applied does not claim a cap that did not happen', () => {
    // `ceilingApplied` exists so a caller cannot assert a reduction that never
    // bound — e.g. a score already below the ceiling on findings alone.
    printCoverage({
      evaluated: true, totalScanners: 12, gapCount: 1,
      ceiling: 800, ceilingApplied: false,
      explanation: 'zap did not run (no_target_url).',
    });
    expect(printed()).toContain('1 of 12 analyzers did not run');
    expect(printed()).not.toContain('capped');
  });
});
