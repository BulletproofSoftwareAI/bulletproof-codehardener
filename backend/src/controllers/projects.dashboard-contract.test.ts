import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * R3 (CISO re-review 2026-08-15) — THE PROJECT-PAYLOAD ↔ DASHBOARD-TYPE PARITY GATE.
 *
 * ── Why this file exists ─────────────────────────────────────────────────────
 * `b1ee6a31` made `transformProject` serve a VERDICT (`lastQualityLevel`,
 * `lastScoreCoverage`, `lastScoreNotice`) beside the clamped `lastScore`. The
 * dashboard half — the projects list and the home surfaces reading those fields
 * instead of deriving a band from the number — has now landed too.
 *
 * That half has NO TEST RUNNER. `dashboard/` ships no vitest, no jest, no
 * playwright suite (REQ-SB-065 / INT-005 tracks building one, as its own
 * increment; it is not smuggled in here). So the rendering cannot be executed.
 * What CAN be executed, and is executed here, is the CONTRACT the rendering
 * depends on: that the fields the dashboard's `Project` type declares are
 * exactly the fields the backend actually serves.
 *
 * That is the load-bearing half. A dashboard that reads `project.lastQualityLevel`
 * against a backend that stopped sending it does not crash and does not go red —
 * it silently reverts to `undefined`, `getVerdictColor` falls through to the
 * five-band table, and the hard-FAILed project is amber again. The regression is
 * INVISIBLE. This gate makes it loud.
 *
 * ── Why it is a source parse and not an import ───────────────────────────────
 * `backend/` and `dashboard/` are separate npm projects with no workspace, no
 * shared package and no path mapping (CR-04). `docker-compose.yml` builds the
 * dashboard with `context: ./dashboard`, so a relative import across the
 * boundary would type-check locally and then fail `docker compose build
 * dashboard`. The same reasoning, and the same remedy, as INC-F's
 * `skip-reason-dashboard-parity.test.ts`, whose approach this follows.
 *
 * KNOWN WEAKENING, STATED PLAINLY: neither `cd backend && npx tsc --noEmit` nor
 * `cd dashboard && npx tsc --noEmit` can see this contract. Only vitest can.
 * Closing that last gap requires a real shared package, which stays a recorded
 * residual rather than being smuggled into this increment.
 *
 * ── What is NOT verified here ────────────────────────────────────────────────
 * The pixels. That a not-assessed project draws grey with no arc, that the
 * caveat sentence is legible, that the table cell does not overflow — none of
 * that is executed anywhere, by anything, today. This gate pins the data
 * contract only, and saying otherwise would be the false-assurance shape this
 * whole increment exists to remove.
 *
 * No git, no network, no running stack. Runs on a depth-1 CI clone.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a), transaction: vi.fn() },
}));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

vi.mock('../services/defectdojo/index.js', () => ({
  syncProjectToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

import { getProject } from './projects.controller.js';
import { getDashboardSummary } from './dashboard.controller.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import type { ScannerCoverageEntry } from '../types/index.js';

// ─── The dashboard declaration, read as source ────────────────────────────────

/** From `backend/src/controllers/`, three levels up is the repo root. */
const REPO_ROOT = path.resolve(__dirname, '../../..');
const DASHBOARD_TYPES_FILE = path.join(REPO_ROOT, 'dashboard', 'src', 'types', 'index.ts');

/**
 * Strip block and line comments BEFORE locating any declaration bounds.
 *
 * Order is load-bearing, and the reason is recorded in
 * `tests/helpers/skip-reason-union.ts`: a prose semicolon (or, here, a prose
 * brace) inside a JSDoc block truncated an earlier parser at member 5 of 39.
 * The R3 fields carry long JSDoc containing braces and colons, so this parser
 * would be defeated immediately without it.
 */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

/**
 * Top-level property names of an exported TS interface.
 *
 * Brace-depth aware, so a nested inline object type (`openFindings: { … }` in
 * `DashboardSummary`) contributes its own name and NOT its members. Throws
 * rather than returning an empty set when the interface cannot be found —
 * a completeness gate that can pass over nothing is the defect class this
 * repository has recorded repeatedly.
 */
function interfaceMembers(file: string, name: string): string[] {
  const src = stripComments(readFileSync(file, 'utf8'));
  const start = src.indexOf(`export interface ${name} {`);
  if (start === -1) throw new Error(`interfaceMembers: no 'export interface ${name}' in ${file}`);

  const open = src.indexOf('{', start);
  let depth = 0;
  let end = -1;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) { end = i; break; }
    }
  }
  if (end === -1) throw new Error(`interfaceMembers: unbalanced braces for ${name} in ${file}`);

  const body = src.slice(open + 1, end);
  const members: string[] = [];
  let d = 0;
  for (const line of body.split('\n')) {
    const atTop = d === 0;
    for (const ch of line) {
      if (ch === '{' || ch === '[' || ch === '(') d++;
      else if (ch === '}' || ch === ']' || ch === ')') d--;
    }
    if (!atTop) continue;
    const m = /^\s*(?:readonly\s+)?([A-Za-z_$][\w$]*)\??\s*:/.exec(line);
    if (m) members.push(m[1]);
  }
  if (members.length === 0) throw new Error(`interfaceMembers: parsed zero members for ${name}`);
  return members;
}

// ─── The served payload, produced by the real controller ──────────────────────

const OWNER = '11111111-1111-1111-1111-111111111111';
const PROJECT = '44444444-4444-4444-4444-444444444444';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}
const bodyOf = (res: any) => res.json.mock.calls[0][0].data ?? res.json.mock.calls[0][0];

const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/**
 * What the pipeline persists in `scans.coverage_assessment` for a scan that
 * HARD-FAILED REQ-SB-061 — one analyzer that ran, succeeded, reported no error
 * and MEASURED ZERO files, against an inventory denominator of 633.
 *
 * Built by the REAL scorer rather than hand-written, so the fixture cannot drift
 * from what the pipeline actually writes. It has to be supplied explicitly, and
 * that is itself the point REQ-SB-061 records: the 0-of-N verdict is NOT
 * recoverable from `scanners_executed` alone, because `toCoverageEntries` strips
 * the `_file_inventory` denominator on every read path. A surface that forgets
 * to carry the persisted assessment scores this scan 1000/excellent.
 */
const ZERO_COVERAGE_ENTRIES: ScannerCoverageEntry[] = [
  { scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  { scanner: '_file_inventory', success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
];

function persistedZeroCoverageAssessment() {
  const scored = calculateQualityScore(NO_FINDINGS, undefined, ZERO_COVERAGE_ENTRIES);
  // Fixture guards: non-vacuous. If these stop holding, every verdict assertion
  // below is asserting something other than what it claims to.
  expect(scored.coverage.zeroCoverage).toBe(true);
  expect(scored.score).toBe(600);
  expect(scored.qualityLevel).toBe('unknown');
  return scored.coverage;
}

/**
 * A fully-populated joined row. EVERY column non-null on purpose: a row with
 * nulls could let a field be omitted from the payload by a `&&` guard and make
 * this gate under-report what is served.
 */
const JOINED_ROW = {
  id: PROJECT,
  name: 'p',
  description: 'd',
  repo_url: 'https://example.invalid/r',
  repo_provider: 'github',
  default_branch: 'main',
  last_scan_id: '33333333-3333-3333-3333-333333333333',
  last_scan_at: '2026-08-15T00:00:00Z',
  last_score: 1000,
  target_url: 'https://example.invalid',
  container_image: 'img:1',
  openapi_spec_path: '/openapi.yaml',
  python_test_extras: 'server,mcp',
  pytest_timeout_seconds: 900,
  auth_config: { u: 1 },
  registry_credentials_id: '55555555-5555-5555-5555-555555555555',
  llm_analysis_consent: 'granted',
  scan_count: '1',
  open_findings: '0',
  created_at: '2026-08-01T00:00:00Z',
  updated_at: '2026-08-15T00:00:00Z',
  recent_scans: [],
  last_scan_findings_count: NO_FINDINGS,
  last_scan_scanners_executed: ZERO_COVERAGE_ENTRIES,
  last_scan_coverage_assessment: persistedZeroCoverageAssessment(),
  last_scan_score: 1000,
  last_scan_quality_level: 'excellent',
  last_scan_status: 'completed',
  last_scan_profile: null,
};

async function servedProject(): Promise<Record<string, unknown>> {
  dbExecute.mockResolvedValue({ rows: [JOINED_ROW] });
  const res = mockRes();
  await getProject({ params: { id: PROJECT }, user: { id: OWNER } } as any, res);
  return bodyOf(res);
}

/**
 * Fields `transformProject` serves that the dashboard's `Project` type does NOT
 * declare, each because the dashboard genuinely has no use for it.
 *
 * ENUMERATED, not waved through with a subset assertion. A NEW backend field
 * lands here as a failure and forces a conscious decision — "does the dashboard
 * need this?" — instead of accruing silently until someone notices the two
 * shapes have drifted apart. Shrinking this list is progress; growing it needs a
 * reason written next to the entry.
 */
const SERVED_BUT_UNDECLARED = new Set([
  'llmAnalysisConsent', // REQ-SB-SEC-034 three-state consent; the dashboard reads it off the settings payload
  'scanCount',
  'openFindings',
  'recentScans',
]);

beforeEach(() => vi.clearAllMocks());

describe('R3 — the project payload matches the dashboard Project type', () => {
  it('both declarations were actually parsed (non-vacuity guard)', async () => {
    const declared = interfaceMembers(DASHBOARD_TYPES_FILE, 'Project');
    const served = Object.keys(await servedProject());

    expect(declared.length).toBeGreaterThanOrEqual(15);
    expect(served.length).toBeGreaterThanOrEqual(15);
    // Anchored on fields from three different eras of this payload, so a single
    // rename cannot quietly defeat the parser.
    expect(declared).toContain('id');
    expect(declared).toContain('registryCredentialsId');
    expect(declared).toContain('lastScoreCoverage');
  });

  it('every field the dashboard DECLARES is actually SERVED', async () => {
    // The direction that matters. A declared-but-unserved field is `undefined`
    // at runtime, which does not throw, does not go red, and — for
    // `lastQualityLevel` specifically — silently restores the amber-band bug.
    const served = new Set(Object.keys(await servedProject()));
    const declared = interfaceMembers(DASHBOARD_TYPES_FILE, 'Project');
    const missing = declared.filter((f) => !served.has(f)).sort();
    expect(missing).toEqual([]);
  });

  it('every field SERVED is either declared or a known, listed extra', async () => {
    // The other direction. Not a correctness bug on its own, but an unlisted
    // extra means the two shapes have moved apart without anyone deciding to.
    const served = Object.keys(await servedProject());
    const declared = new Set(interfaceMembers(DASHBOARD_TYPES_FILE, 'Project'));
    const undeclared = served.filter((f) => !declared.has(f) && !SERVED_BUT_UNDECLARED.has(f)).sort();
    expect(undeclared).toEqual([]);
  });

  it('the R3 verdict trio is pinned on BOTH sides by name', async () => {
    // Named explicitly rather than left to the set comparison: these three are
    // the whole point, and a future edit that dropped them from both sides at
    // once would satisfy every assertion above.
    const declared = interfaceMembers(DASHBOARD_TYPES_FILE, 'Project');
    const served = await servedProject();
    for (const field of ['lastQualityLevel', 'lastScoreCoverage', 'lastScoreNotice']) {
      expect(declared, `dashboard Project must declare ${field}`).toContain(field);
      expect(served, `transformProject must serve ${field}`).toHaveProperty(field);
    }
  });

  it('the coverage BLOCK matches the dashboard ProjectScoreCoverage mirror', async () => {
    // The nested shape the caveat renders from. The dashboard mirrors the narrow
    // `McpCoverageVerdict`, NOT the wider `ScoreGaugeCoverage` — a field added to
    // the served block and forgotten in the mirror is unreadable by the surface
    // that needs it, and vice versa is a field rendered as `undefined`.
    const declared = interfaceMembers(DASHBOARD_TYPES_FILE, 'ProjectScoreCoverage').sort();
    const served = Object.keys((await servedProject()).lastScoreCoverage as object).sort();
    expect(served).toEqual(declared);
    expect(declared).toEqual(['ceilingApplied', 'evaluated', 'explanation', 'gapCount']);
  });

  it("the dashboard's QualityLevel mirror is total over the backend union", async () => {
    // `'unknown'` is the member that matters: it is the NOT-ASSESSED state, and a
    // mirror that omits it forces the surface back onto a five-band derivation.
    const src = stripComments(readFileSync(DASHBOARD_TYPES_FILE, 'utf8'));
    const decl = /export type QualityLevel\s*=([^;]+);/.exec(src);
    expect(decl, 'dashboard must declare a QualityLevel mirror').not.toBeNull();
    const mirrored = [...decl![1].matchAll(/'([a-z_]+)'/g)].map((m) => m[1]).sort();
    expect(mirrored).toEqual(['critical', 'excellent', 'good', 'moderate', 'poor', 'unknown']);
  });
});

// ─── The account headline ─────────────────────────────────────────────────────

/**
 * `getDashboardSummary` issues six queries in one `Promise.all`, then three more
 * sequentially. Each is matched on a fragment of its own SQL rather than on call
 * order, so a reordering of the `Promise.all` does not silently feed the wrong
 * rows to the wrong consumer.
 */
function mockSummaryQueries() {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = q.strings.join(' ');
    if (t.includes('COUNT(*) as count')) return Promise.resolve({ rows: [{ count: '1' }] });
    if (t.includes('avg_score')) return Promise.resolve({ rows: [{ total: '1', completed: '1', avg_score: 1000 }] });
    if (t.includes('coverage_assessments')) {
      return Promise.resolve({
        rows: [{
          coverage: [JOINED_ROW.last_scan_scanners_executed],
          coverage_assessments: [JOINED_ROW.last_scan_coverage_assessment],
        }],
      });
    }
    if (t.includes('open_total')) {
      return Promise.resolve({ rows: [{ open_total: '0', critical: '0', high: '0', medium: '0', low: '0' }] });
    }
    if (t.includes('LEFT JOIN LATERAL')) {
      return Promise.resolve({
        rows: [{
          id: PROJECT,
          name: 'p',
          updated_at: JOINED_ROW.updated_at,
          last_score: 1000,
          score: 1000,
          findings_count: JOINED_ROW.last_scan_findings_count,
          scanners_executed: JOINED_ROW.last_scan_scanners_executed,
          coverage_assessment: JOINED_ROW.last_scan_coverage_assessment,
          quality_level: 'excellent',
          status: 'completed',
          profile: null,
          last_scan_at: JOINED_ROW.last_scan_at,
        }],
      });
    }
    return Promise.resolve({ rows: [] });
  });
}

async function servedSummary(): Promise<Record<string, any>> {
  mockSummaryQueries();
  const res = mockRes();
  await getDashboardSummary({ user: { id: OWNER } } as any, res);
  return bodyOf(res);
}

describe('R3 — the dashboard summary headline carries the rollup verdict', () => {
  it('serves qualityScoreLevel beside qualityScore, and the dashboard declares it', async () => {
    // The defect: `calculateQualityScore` returns a verdict and the destructure
    // at the top of `getDashboardSummary` threw it away, so the headline gauge
    // had nothing to honour and derived a band from the number.
    const summary = await servedSummary();
    expect(summary).toHaveProperty('qualityScoreLevel');
    expect(typeof summary.qualityScoreLevel).toBe('string');
    expect(interfaceMembers(DASHBOARD_TYPES_FILE, 'DashboardSummary')).toContain('qualityScoreLevel');
  });

  it('the headline verdict is NOT-ASSESSED when the portfolio hard-FAILed', async () => {
    // Non-vacuous: the fixture's only contributing scan MEASURED ZERO files
    // against a 633-file inventory, so the rollup is a hard FAIL and the served
    // verdict must say so rather than reporting the 600 ceiling as "moderate".
    const summary = await servedSummary();
    expect(summary.qualityScoreLevel).toBe('unknown');
    expect(summary.qualityScoreLevel).not.toBe('moderate');
    expect(summary.qualityScoreCoverage.ceilingApplied).toBe(true);
    expect(interfaceMembers(DASHBOARD_TYPES_FILE, 'DashboardSummary')).toContain('qualityScoreCoverage');
  });

  it('recentProjects carry the same verdict, because the home panel reads THEM', async () => {
    // The home Projects quick view is fed from `summary.recentProjects`, not from
    // `GET /projects`. Closing R3 in `projects.controller` alone would have left
    // this panel painting the bare band the fix exists to remove.
    const summary = await servedSummary();
    const [project] = summary.recentProjects;
    expect(project.lastQualityLevel).toBe('unknown');
    // The laundered stored 1000 is NOT echoed.
    expect(project.lastScore).toBe(600);
    expect(project.lastScoreCoverage.ceilingApplied).toBe(true);
    expect(project.lastScoreNotice).toContain('CAPPED by a coverage gap, not earned');
  });
});
