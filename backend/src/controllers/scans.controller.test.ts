/**
 * INC1-04 / BRD Appendix Z.2 clause 3 — coverage at the serialization boundary.
 * C20-C26 per TODO/INC1-06-tests-and-negative-control.md §4.3.
 *
 * Clause 3: "any surface serializing coverage must distinguish absent from zero;
 * `filesScanned: evidence.filesAnalyzed || 0` (scans.controller.ts:119) is
 * non-compliant."
 *
 * ROUTE: drive the EXPORTED `getScan` handler with a mocked `db.execute`.
 * `transformScan` is deliberately NOT exported (INC1-04 §8(e)). Clause 3 binds "any
 * surface serializing coverage", and `getScan` IS that surface — driving the handler
 * proves the mapping is reached on the production path, whereas exporting the helper
 * would only prove a function behaves in isolation. Re-implementing the mapping
 * inside this test and asserting on the reconstruction would say nothing at all
 * about the expression the BRD names by file:line.
 *
 * Harness copied from the working in-repo precedent, findings.controller.test.ts:1-35.
 *
 * EVERY assertion runs on a `JSON.parse(JSON.stringify(...))` round trip, because
 * "omitted" is a JSON property and not a JS one: `filesScanned: undefined` is a
 * PRESENT key with an undefined value in JS and an ABSENT key after serialization,
 * and only the latter is what a client sees.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));
// The controller imports quality-score at module load; stub it so score
// recomputation (scans.controller.ts:52-66, REQ-SB-030/WS2) is not under test here.
//
// INC-F: the double must also return `coverage`, because the controller no longer
// discards it — it projects it through `toAttestedCoverage` and serves it. A
// `vi.mock` FACTORY is not type-checked against the real module's exports, so
// neither `tsc --noEmit` nor `tsc -p tsconfig.test.json` can see a double that
// has drifted from the interface it doubles; vitest is the only gate. That is
// the same blind spot tsconfig.test.json's header describes, and it is why this
// stub is spelled out in full rather than trimmed to "the fields we use".
//
// Coverage CONTENT is not asserted here — `scans.controller.coverage.test.ts`
// covers that against the REAL classifier, unmocked.
vi.mock('../services/assurance/quality-score.js', () => ({
  calculateQualityScore: () => ({
    score: 1000,
    qualityLevel: 'excellent',
    breakdown: {},
    coverage: {
      evaluated: true,
      totalScanners: 0,
      executedCount: 0,
      notApplicableCount: 0,
      gapCount: 0,
      gaps: [],
      ceiling: null,
      ceilingApplied: false,
      scoreBeforeCeiling: 1000,
      explanation: '',
    },
  }),
}));

import { getScan } from './scans.controller.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

// `getScan:292` parses the id with z.string().uuid(), so these must be real UUIDs.
const SCAN_UUID = '33333333-3333-3333-3333-333333333333';
const OWNER_UUID = '11111111-1111-1111-1111-111111111111';

/** The six historical shapes, shared with pipeline.test.ts. */
const HISTORICAL: Array<{
  scanner: string;
  sid: string;
  success: boolean;
  skipped: boolean;
  skipReason: string | null;
  evidence: { filesAnalyzed: number };
}> = JSON.parse(
  readFileSync(
    path.join(__dirname, '..', 'services', 'scanners', '__fixtures__', 'inc1-pre-fix-llm-rows.json'),
    'utf8',
  ),
);
const shapeOf = (sid: string) => HISTORICAL.find((r) => r.sid === sid)!;

interface ExecutedScanner {
  scanner: string;
  success: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  findings: number;
  duration: number;
  evidence?: Record<string, unknown> | null;
}

/** A genuinely measured repo-wide inventory entry, as pipeline.ts:1018 now writes it. */
const INVENTORY_ENTRY: ExecutedScanner = {
  scanner: '_file_inventory',
  success: true,
  findings: 0,
  duration: 0,
  evidence: {
    filesAnalyzed: 633,
    coverageSource: 'scanner',
    scanScope: '633 total files (400 source code)',
    checksPerformed: ['TypeScript: 300 files'],
    targetsAnalyzed: ['.ts: 300'],
  },
};

function scanRow(scannersExecuted: ExecutedScanner[]) {
  return {
    id: SCAN_UUID,
    project_id: '44444444-4444-4444-4444-444444444444',
    project_name: 'demo',
    status: 'completed',
    findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
    scanners_executed: scannersExecuted,
    duration: 10,
    created_at: new Date('2026-07-29T00:00:00Z'),
  };
}

/** Dispatch the five `Promise.all` queries by SQL text, as the precedent does. */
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

async function serialize(scannersExecuted: ExecutedScanner[]) {
  installDb(scanRow(scannersExecuted));
  const res = mockRes();
  await getScan({ params: { id: SCAN_UUID }, user: { id: OWNER_UUID } } as any, res);
  expect(res.json).toHaveBeenCalledTimes(1);
  // sendSuccess wraps: { success: true, data: <transformScan output> }
  const body = JSON.parse(JSON.stringify(res.json.mock.calls[0][0]));
  return body;
}

const byName = (scanners: any[], name: string) => scanners.find((s: any) => s.scanner === name);

beforeEach(() => vi.clearAllMocks());

describe('INC1-04 / Z.2 clause 3 — GET /scans/:id distinguishes absent coverage from zero', () => {
  it('the harness reaches the real mapping (guards against a vacuous pass)', async () => {
    // R-9: if a SQL matcher missed, db.execute would return { rows: [] } and the test
    // would assert on a degenerate object that merely looks like it passed. Prove the
    // fixture actually arrived before asserting anything about coverage.
    const body = await serialize([INVENTORY_ENTRY, { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 }]);
    expect(body.success).toBe(true);
    expect(Array.isArray(body.data.scannerResults)).toBe(true);
    expect(body.data.scannerResults.length).toBeGreaterThan(0);
    expect(body.data.fileInventory.totalFiles).toBe(633);
  });

  it('C20: a LEGACY non-skipped row storing 633 serializes not_measured with filesScanned ABSENT', async () => {
    // The damaging legacy case: success:true, skipped:false, 633 files, zero findings
    // — a clean bill of health manufactured for an analyzer that read nothing.
    const body = await serialize([INVENTORY_ENTRY, { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 }]);
    const entry = byName(body.data.scannerResults, 'llm-vuln-scan');
    expect(entry).toBeDefined();
    expect(entry.coverageState).toBe('not_measured');
    expect('filesScanned' in entry).toBe(false);
  });

  it('C21: the skipped legacy row storing 633 also serializes not_measured with filesScanned ABSENT', async () => {
    const body = await serialize([INVENTORY_ENTRY, { ...shapeOf('8959994d'), findings: 0, duration: 5 }]);
    const entry = byName(body.data.scannerResults, 'llm-vuln-scan');
    expect(entry.coverageState).toBe('not_measured');
    expect('filesScanned' in entry).toBe(false);
    expect(entry.skipReason).toBe('llm_budget_exhausted');
  });

  it('C22: a MARKED measured count serializes measured with the real number', async () => {
    const body = await serialize([
      INVENTORY_ENTRY,
      {
        scanner: 'llm-vuln-scan',
        success: true,
        findings: 0,
        duration: 5,
        evidence: { filesAnalyzed: 42, coverageSource: 'scanner' },
      },
    ]);
    const entry = byName(body.data.scannerResults, 'llm-vuln-scan');
    expect(entry.coverageState).toBe('measured');
    expect(entry.filesScanned).toBe(42);
    expect('filesScanned' in entry).toBe(true);
  });

  it('C23: a marked measured ZERO serializes measured with filesScanned PRESENT and 0', async () => {
    // Together with C20 this is the end-to-end proof that absent and zero are now
    // distinguishable, which is the whole of clause 3. The old `|| 0` coercion
    // collapsed both to 0.
    const body = await serialize([
      INVENTORY_ENTRY,
      {
        scanner: 'llm-vuln-scan',
        success: true,
        findings: 0,
        duration: 5,
        evidence: { filesAnalyzed: 0, coverageSource: 'scanner' },
      },
    ]);
    const entry = byName(body.data.scannerResults, 'llm-vuln-scan');
    expect(entry.coverageState).toBe('measured');
    expect('filesScanned' in entry).toBe(true);
    expect(entry.filesScanned).toBe(0);
  });

  it('C24: entry.evidence.filesAnalyzed obeys the same rule — never 0 for an unmeasured scanner', async () => {
    // Covers scans.controller.ts:124, the SECOND `|| 0` the BRD does not name by line.
    const legacy = await serialize([INVENTORY_ENTRY, { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 }]);
    const legacyEntry = byName(legacy.data.scannerResults, 'llm-vuln-scan');
    expect('filesAnalyzed' in legacyEntry.evidence).toBe(false);

    const skipped = await serialize([INVENTORY_ENTRY, { ...shapeOf('8959994d'), findings: 0, duration: 5 }]);
    expect('filesAnalyzed' in byName(skipped.data.scannerResults, 'llm-vuln-scan').evidence).toBe(false);

    const measured = await serialize([
      INVENTORY_ENTRY,
      { scanner: 'bandit', success: true, findings: 0, duration: 5, evidence: { filesAnalyzed: 42, coverageSource: 'scanner' } },
    ]);
    expect(byName(measured.data.scannerResults, 'bandit').evidence.filesAnalyzed).toBe(42);

    const zero = await serialize([
      INVENTORY_ENTRY,
      { scanner: 'bandit', success: true, findings: 0, duration: 5, evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
    ]);
    expect(byName(zero.data.scannerResults, 'bandit').evidence.filesAnalyzed).toBe(0);
  });

  it('C25: _file_inventory stays excluded from scannerResults but still feeds fileInventory', async () => {
    const body = await serialize([INVENTORY_ENTRY, { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 }]);
    expect(byName(body.data.scannerResults, '_file_inventory')).toBeUndefined();
    expect(body.data.scannerResults.every((s: any) => !s.scanner.startsWith('_'))).toBe(true);
    expect(body.data.fileInventory.totalFiles).toBe(633);
    expect(body.data.fileInventory.breakdown).toEqual(['TypeScript: 300 files']);
  });

  it('C20b: every scanner entry always carries an explicit coverageState', async () => {
    // Absence is never ambiguous: coverageState is always present, so a consumer
    // never has to infer why filesScanned is missing.
    const body = await serialize([
      INVENTORY_ENTRY,
      { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 },
      { ...shapeOf('8959994d'), findings: 0, duration: 5, scanner: 'llm-threatmodel' },
      { scanner: 'bandit', success: false, findings: 0, duration: 1, evidence: { filesAnalyzed: 9 } },
      { scanner: 'trivy', success: true, findings: 0, duration: 1, evidence: { filesAnalyzed: 7, coverageSource: 'scanner' } },
    ]);
    for (const s of body.data.scannerResults) {
      expect(['measured', 'not_measured'], `${s.scanner}`).toContain(s.coverageState);
      if (s.coverageState === 'not_measured') expect('filesScanned' in s, `${s.scanner}`).toBe(false);
      else expect(typeof s.filesScanned, `${s.scanner}`).toBe('number');
    }
    expect(byName(body.data.scannerResults, 'trivy').filesScanned).toBe(7);
    expect(byName(body.data.scannerResults, 'bandit').coverageState).toBe('not_measured');
  });
});

describe('REQ-SB-SEC-056 / Z.2 clause 3 — fileInventory.totalFiles distinguishes absent from zero', () => {
  // C27 and C27c live in the SAME suite deliberately: the property under test is the
  // DISTINCTION between absent and a genuinely measured zero, which no single case states.
  it('C27: an _file_inventory entry with evidence: null serializes totalFiles === null, not 0', async () => {
    const body = await serialize([
      { scanner: '_file_inventory', success: true, findings: 0, duration: 0, evidence: null },
      { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 },
    ]);
    expect(body.data.fileInventory).toBeDefined();
    expect(body.data.fileInventory.totalFiles).toBeNull();
    expect(body.data.fileInventory.totalFiles).not.toBe(0);
  });

  it('C27b: an _file_inventory entry whose evidence omits filesAnalyzed serializes null', async () => {
    const body = await serialize([
      {
        scanner: '_file_inventory',
        success: true,
        findings: 0,
        duration: 0,
        evidence: { coverageSource: 'scanner', checksPerformed: ['TypeScript: 300 files'] },
      },
      { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 },
    ]);
    expect(body.data.fileInventory.totalFiles).toBeNull();
    expect(body.data.fileInventory.breakdown).toEqual(['TypeScript: 300 files']);
  });

  it('C27c: an _file_inventory entry with a genuine filesAnalyzed: 0 serializes 0', async () => {
    const body = await serialize([
      {
        scanner: '_file_inventory',
        success: true,
        findings: 0,
        duration: 0,
        evidence: { filesAnalyzed: 0, coverageSource: 'scanner' },
      },
      { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 },
    ]);
    expect(body.data.fileInventory.totalFiles).toBe(0);
    expect(body.data.fileInventory.totalFiles).not.toBeNull();
  });

  it('C27d: C25 behaviour is unchanged — 633 still serializes 633 and _file_inventory stays excluded', async () => {
    const body = await serialize([INVENTORY_ENTRY, { ...shapeOf('1bf8b13e'), findings: 0, duration: 5 }]);
    expect(body.data.fileInventory.totalFiles).toBe(633);
    expect(byName(body.data.scannerResults, '_file_inventory')).toBeUndefined();
  });
});

describe('INC1-04 / Z.2 clause 3 — the named expression is gone (C26)', () => {
  it('C26: scans.controller.ts no longer contains the non-compliant coercion, and does call classifyCoverage', () => {
    // Named separately from C20-C25 because a behavioural test alone could be
    // satisfied by a wrapper left in front of the old expression. Clause 3 names
    // scans.controller.ts:119 by file:line, and this speaks to it directly.
    const src = readFileSync(path.join(__dirname, 'scans.controller.ts'), 'utf8');
    expect(src).not.toContain('filesScanned: evidence.filesAnalyzed || 0');
    expect(src).not.toContain('filesAnalyzed: evidence.filesAnalyzed || 0');
    expect(src).toContain('classifyCoverage(');
    expect(src).toContain('coverageState: coverage.coverageState');
  });

  it('C26b: transformScan is still NOT exported — the module surface was not widened for testability', () => {
    const src = readFileSync(path.join(__dirname, 'scans.controller.ts'), 'utf8');
    expect(src).toContain('function transformScan(');
    expect(src).not.toContain('export function transformScan(');
  });

  it('C26c: all five transformScan call sites route through the single classifier (F-4)', () => {
    // The fix lives INSIDE transformScan, so the filesScanned?/coverageState contract
    // lands on all five responses — GET /scans, getScan, and the three create/update
    // paths — not only on GET /scans/:id. Verified here rather than left implicit,
    // and confirmed by grep that no other module maps scanners_executed to
    // scannerResults.
    const src = readFileSync(path.join(__dirname, 'scans.controller.ts'), 'utf8');
    const CALL_SITES = 5; // :269 list, :367 getScan, :440, :463, :523
    const calls = src.split(/\btransformScan\(/).length - 1;
    // One declaration + five call sites.
    expect(calls).toBe(CALL_SITES + 1);
    // Exactly ONE place computes coverage — one call, inside transformScan, which is
    // what makes the contract uniform across all five responses.
    expect(src.split('classifyCoverage(').length - 1).toBe(1);
    expect(src).toContain("import { classifyCoverage } from '../services/reports/coverage-state.js';");
  });
});

/**
 * ── Operator ruling Q34, DEFECT 2 ────────────────────────────────────────────
 * "The count gates read a shape the API does not serve."
 *
 * `GET /api/v1/scans/:id` serves TWO differently-shaped fields whose names are one
 * word apart:
 *
 *   findingsCount    {critical,high,medium,low,info} — the severity MAP.
 *                    scans.controller.ts:286-292, openapi.yaml:741-749. Served by
 *                    every one of transformScan's five responses.
 *   findingsSummary  ARRAY of open finding objects, `null` when there are none.
 *                    scans.controller.ts:408-414 (json_agg) and :305,
 *                    openapi.yaml:758-763. Served by getScan only.
 *
 * All three CI surfaces indexed the ARRAY as if it were the MAP. Measured
 * consequences: in JS `array.critical` is `undefined -> || 0`, so Netlify's gate
 * was permanently 0 and could not fire for any scan; in jq, `.critical` on an
 * array is a TYPE ERROR (exit 5), which under `bash -eo pipefail` aborted the
 * Action's step from a jq error rather than from the gate.
 *
 * DIRECTION CHOSEN: fix the consumers, do NOT change the served shape. The map
 * they wanted already exists under `findingsCount`; the array shape is pinned by
 * `openapi.yaml` AND by the frozen `PRE_COVERAGE_*` baseline in
 * `src/api/openapi-contract.test.ts`, so re-shaping `findingsSummary` would be a
 * documented-contract break to reach a field that was already there.
 *
 * These arms pin BOTH halves — the shape the server serves, and the field the
 * shipped consumers read — because either half drifting alone reopens the defect.
 */
describe('Q34 DEFECT 2 — the served shape and the shape the CI gates read', () => {
  async function serializeWith(extra: Record<string, unknown>) {
    installDb({ ...scanRow([INVENTORY_ENTRY]), ...extra });
    const res = mockRes();
    await getScan({ params: { id: SCAN_UUID }, user: { id: OWNER_UUID } } as any, res);
    expect(res.json).toHaveBeenCalledTimes(1);
    return JSON.parse(JSON.stringify(res.json.mock.calls[0][0]));
  }

  /** Exactly what `json_agg(json_build_object(...))` returns for one open finding. */
  const OPEN_FINDING_ROWS = [
    { id: 'f-1', severity: 'critical', title: 'Hardcoded key', scanner: 'gitleaks', status: 'open' },
    { id: 'f-2', severity: 'high', title: 'SQL injection', scanner: 'semgrep', status: 'open' },
  ];

  it('Q34-2a: findingsSummary is served as an ARRAY of finding objects — never a severity map', async () => {
    const body = await serializeWith({ findings_summary: OPEN_FINDING_ROWS });

    expect(Array.isArray(body.data.findingsSummary)).toBe(true);
    expect(body.data.findingsSummary).toHaveLength(2);
    expect(Object.keys(body.data.findingsSummary[0]).sort())
      .toEqual(['id', 'scanner', 'severity', 'status', 'title']);
  });

  it('Q34-2b: THE DEFECT — indexing findingsSummary as a map yields undefined, which `|| 0` reads as clean', async () => {
    // The exact expression the three CI surfaces evaluated, run against the exact
    // payload the API serves. Two CRITICAL findings are present in the response and
    // the gate's number is zero. This arm is the defect, stated as a fact about the
    // shipped contract rather than as an opinion about it.
    const body = await serializeWith({ findings_summary: OPEN_FINDING_ROWS });

    expect(body.data.findingsSummary.critical).toBeUndefined();
    expect(body.data.findingsSummary.critical || 0).toBe(0);
    // ...while the field the consumers should have been reading is a real map.
    expect(typeof body.data.findingsCount.critical).toBe('number');
  });

  it('Q34-2c: findingsCount is the severity MAP, with exactly the five documented keys, all numeric', async () => {
    const body = await serializeWith({
      findings_count: { critical: 2, high: 3, medium: 4, low: 5, info: 6, total: 20 },
    });

    expect(Object.keys(body.data.findingsCount).sort())
      .toEqual(['critical', 'high', 'info', 'low', 'medium']);
    expect(body.data.findingsCount).toEqual({ critical: 2, high: 3, medium: 4, low: 5, info: 6 });
    for (const v of Object.values(body.data.findingsCount)) expect(typeof v).toBe('number');
    // No `total`: openapi.yaml:741-749 does not declare one, which is why the
    // Action sums the severities instead of reading a field that is not there.
    expect('total' in body.data.findingsCount).toBe(false);
  });

  it('Q34-2d: findingsSummary is null — not [] and not {} — when the scan has no open findings', async () => {
    // `json_agg` over an empty set returns SQL NULL, and openapi.yaml:758-763
    // documents the null. A consumer counting the array must handle it; a
    // consumer reading `findingsCount` never has to.
    const body = await serializeWith({ findings_summary: null });
    expect(body.data.findingsSummary).toBeNull();
  });

  /**
   * The EXECUTABLE lines of a CI surface — comments stripped.
   *
   * The arms below assert that `findingsSummary` is not READ, and each of these
   * files now carries a comment explaining why it is not; asserting on the raw
   * text would therefore fail on its own documentation, and the obvious "fix" is
   * to delete the explanation. Strip the comments instead.
   */
  function executableLines(src: string, commentPrefixes: string[]): string {
    return src
      .split('\n')
      .filter(line => {
        const t = line.trim();
        return t.length > 0 && !commentPrefixes.some(p => t.startsWith(p));
      })
      .join('\n');
  }

  it('Q34-2e: the GitHub Action reads findingsCount and never indexes findingsSummary', () => {
    const src = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'github-action', 'action.yml'),
      'utf8',
    );
    expect(executableLines(src, ['#'])).not.toContain('findingsSummary');
    expect(src).toContain(".data.findingsCount.critical // 0");
    expect(src).toContain(".data.findingsCount.high // 0");
    // `.data.findingsCount` is an object with no `total`, so a bare read of it
    // printed a JSON blob where a number belonged.
    expect(src).not.toContain(".data.findingsCount // 0");
  });

  it('Q34-2f: the GitLab template reads findingsCount and never indexes findingsSummary', () => {
    const src = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'platform-stubs', 'gitlab-ci.yml'),
      'utf8',
    );
    expect(executableLines(src, ['#'])).not.toContain('findingsSummary');
    expect(src).toContain(".data.findingsCount.critical // 0");
  });

  it('Q34-2g: the Netlify plugin reads findingsCount and never indexes findingsSummary', () => {
    const src = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'platform-stubs', 'netlify.ts'),
      'utf8',
    );
    expect(executableLines(src, ['//', '*', '/*'])).not.toContain('findingsSummary');
    expect(src).toContain('findingsCount?.critical');
    expect(src).toContain('findingsCount?.high');
  });

  it('Q34-2h: every advertised fail-on value has an arm, and an unrecognised one is refused', () => {
    // `fail-on` advertised `medium` and `low` while implementing `never`,
    // `critical` and `high` — so the stricter-looking settings fell off the end of
    // the if-chain and exited 0. A control that cannot fire is the same masquerade
    // as a verdict that cannot fail.
    const action = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'github-action', 'action.yml'),
      'utf8',
    );
    const gitlab = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'platform-stubs', 'gitlab-ci.yml'),
      'utf8',
    );
    const netlify = readFileSync(
      path.join(__dirname, '..', '..', '..', 'integrations', 'platform-stubs', 'netlify.ts'),
      'utf8',
    );

    for (const level of ['medium', 'low']) {
      expect(action, `action.yml has no fail-on arm for '${level}'`)
        .toContain(`"$FAIL_ON" = "${level}"`);
      expect(gitlab, `gitlab-ci.yml has no FAIL_ON arm for '${level}'`)
        .toContain(`"$FAIL_ON" = "${level}"`);
      expect(netlify, `netlify.ts has no failOn arm for '${level}'`)
        .toContain(`failOn === '${level}'`);
    }

    // And the unsupported-value refusal exists in all three.
    expect(action).toContain('Unsupported fail-on value');
    expect(gitlab).toContain('unsupported FAIL_ON value');
    expect(netlify).toContain('unsupported failOn value');
  });

  // ─── REQ-SB-061 / Q22 VERDICT PARITY ACROSS EVERY CI SURFACE ───────────────
  //
  // The `unknown` gate shipped in `action.yml` ALONE. Every other surface either
  // read `riskLevel` for display and never compared it (GitLab, Netlify) or never
  // obtained a verdict at all (Vercel, Replit, and the whole CLI). A control
  // implemented once per surface is a control that gets implemented once, so
  // these arms exist to make the NEXT surface fail the suite rather than ship
  // ungated.
  const repoFile = (...parts: string[]) =>
    readFileSync(path.join(__dirname, '..', '..', '..', ...parts), 'utf8');

  it('Q34-3a: every CI surface compares the verdict, not just the counts', () => {
    // Each entry is [description, source, the comparison that must be present].
    const surfaces: Array<[string, string, string]> = [
      ['github-action', repoFile('integrations', 'github-action', 'action.yml'), '"$QUALITY_LEVEL" = "unknown"'],
      ['gitlab-ci', repoFile('integrations', 'platform-stubs', 'gitlab-ci.yml'), '"$RISK" = "unknown"'],
      ['netlify', repoFile('integrations', 'platform-stubs', 'netlify.ts'), "riskLevel === 'unknown'"],
      // Vercel and Replit share this evaluator; neither had any gate before.
      ['vercel/replit shared', repoFile('integrations', 'platform-stubs', 'scan-verdict.ts'), "outcome.riskLevel === 'unknown'"],
      ['cli', repoFile('cli', 'src', 'verdict.ts'), "verdict === 'unknown'"],
    ];

    for (const [name, src, comparison] of surfaces) {
      expect(src, `${name} has no REQ-SB-061 'unknown' verdict gate`).toContain(comparison);
    }
  });

  it('Q34-3b: the unknown gate is evaluated BEFORE the fail-on opt-out on every surface', () => {
    // Ordering is the whole control. `fail-on: never` legitimately suppresses the
    // SEVERITY gate; it must not suppress "nothing was assessed", and the only
    // thing enforcing that is which check runs first.
    const cases: Array<[string, string, string, string]> = [
      [
        'github-action',
        repoFile('integrations', 'github-action', 'action.yml'),
        '"$QUALITY_LEVEL" = "unknown"',
        '"$FAIL_ON" = "never"',
      ],
      [
        'gitlab-ci',
        repoFile('integrations', 'platform-stubs', 'gitlab-ci.yml'),
        '"$RISK" = "unknown"',
        '"$FAIL_ON" = "never"',
      ],
      [
        'netlify',
        repoFile('integrations', 'platform-stubs', 'netlify.ts'),
        "riskLevel === 'unknown'",
        "failOn === 'never'",
      ],
      [
        'vercel/replit shared',
        repoFile('integrations', 'platform-stubs', 'scan-verdict.ts'),
        "outcome.riskLevel === 'unknown'",
        "failOn === 'never'",
      ],
      [
        'cli',
        repoFile('cli', 'src', 'verdict.ts'),
        "verdict === 'unknown'",
        "failOn === 'never'",
      ],
    ];

    for (const [name, src, gate, optOut] of cases) {
      const gateAt = src.indexOf(gate);
      const optOutAt = src.indexOf(optOut);
      expect(gateAt, `${name}: verdict gate not found`).toBeGreaterThan(-1);
      expect(optOutAt, `${name}: fail-on opt-out not found`).toBeGreaterThan(-1);
      expect(gateAt, `${name}: the 'unknown' gate must precede the fail-on opt-out, or 'never' suppresses it`)
        .toBeLessThan(optOutAt);
    }
  });

  it('Q34-3c: the GitLab template declares `reports:sast` and fills it with a conformant report', () => {
    const gitlab = repoFile('integrations', 'platform-stubs', 'gitlab-ci.yml');
    const executable = executableLines(gitlab, ['#']);

    // `artifacts:reports:sast` is defined against GitLab's OWN schema
    // (security-report-schemas/dist/sast-report-format.json — top level REQUIRES
    // `scan`, `version`, `vulnerabilities`). A SARIF log fails that validation and
    // is NOT ingested, so while the template fed SARIF to that key the widget
    // rendered nothing, ever; the key was then removed for want of a conformant
    // payload. `services/reports/gitlab-sast-generator.ts` is that payload, served
    // as `?format=gitlab-sast`, so the declaration is back.
    //
    // The three assertions below are one invariant: the key exists, the job WRITES
    // the file the key names, and the name is the same string in both places. A
    // `reports:` key pointing at a file the job never produces is the same silent
    // empty widget as pointing it at a payload GitLab rejects.
    expect(executable, 'gitlab-ci.yml no longer declares `artifacts:reports:sast`')
      .toContain('sast: gl-sast-report.json');
    expect(executable, 'the job does not download the GitLab SAST report it declares')
      .toContain('report?format=gitlab-sast');
    expect(executable, 'the downloaded file name does not match the `reports:sast` declaration')
      .toContain('-o gl-sast-report.json');

    // SARIF is a SEPARATE, working channel and must survive: still published as a
    // plain `paths:` artifact, and still never fed to `reports:sast`.
    expect(executable).toContain('codehardener-results.sarif');
    expect(executable, '`reports:sast` must not be pointed at the SARIF log again')
      .not.toContain('sast: codehardener-results.sarif');
    expect(executable).not.toContain('gl-codehardener-results.json');
  });

  it('Q34-3d: the GitLab template downloads the report BEFORE any gate can exit', () => {
    const gitlab = repoFile('integrations', 'platform-stubs', 'gitlab-ci.yml');
    const downloadAt = gitlab.indexOf('report?format=sarif');
    const firstGateExit = gitlab.indexOf('"$RISK" = "unknown"');

    expect(downloadAt, 'SARIF download not found').toBeGreaterThan(-1);
    expect(firstGateExit, 'verdict gate not found').toBeGreaterThan(-1);
    // Previously the download was the LAST statement, after every `exit 1`, so on
    // the one outcome where the report matters most — a failing gate — `when:
    // always` published a file that was never fetched.
    expect(downloadAt, 'the SARIF download must precede the first gate that can exit')
      .toBeLessThan(firstGateExit);
  });

  it('Q34-3e: the SDKs declare findingsCount as the MAP and findingsSummary as the ARRAY', () => {
    const go = repoFile('sdks', 'go', 'codehardener.go');
    const node = repoFile('sdks', 'node', 'src', 'index.ts');

    // In Go both of the old declarations were hard unmarshal ERRORS — an object
    // into `int`, an array into a struct — so GetScan failed for every completed
    // scan. `sdks/go/codehardener_test.go` executes both directions.
    expect(go).toContain('FindingsCount   FindingSeverity      `json:"findingsCount"`');
    expect(go).toContain('FindingsSummary []ScanFindingSummary `json:"findingsSummary"`');
    expect(go).not.toContain('FindingsCount   int ');

    expect(node).toContain('findingsCount: SeverityCounts;');
    expect(node).toContain('findingsSummary: ScanFindingSummary[] | null;');
  });

  it('Q34-3f: the CLI ships the --fail-on flag its own docs have always advertised', () => {
    const index = repoFile('cli', 'src', 'index.ts');
    // `TODO/08d-docs-cli.md:129` documented the flag and three CI recipes passed
    // it; `commander` silently ignored an unregistered option, so every one of
    // those recipes was ungated.
    const registrations = index.match(/--fail-on <level>/g) ?? [];
    expect(registrations.length, 'scan, status and score must all register --fail-on')
      .toBeGreaterThanOrEqual(3);
  });
});
