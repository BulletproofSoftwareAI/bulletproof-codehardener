import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * S1 (CISO review 2026-08-17) — THE TWO SCORE-WRITING TRANSPORTS READ COVERAGE
 * THROUGH THE SAME GATE.
 *
 * `POST /internal/findings/import` and `scan.queue.ts` both write `scans.score`.
 * Only the second passed through `applyFileInventoryCounts`, the single consulter of
 * `FILES_ANALYZED_READ_COUNT_SCANNERS` — so the C1 unit check (a `filesAnalyzed` must
 * be a count of FILES, not of SBOM packages) was installed on one of the two, and the
 * import path reproduced the C1 false-clean verbatim after C1 was closed.
 *
 * Every arm below drives the REAL handler off the router stack and the REAL scorer.
 * Nothing in the coverage chain is mocked: `applyFileInventoryCounts`,
 * `fileCoverageGapResult`, `fileInventoryAuditRow`, `toCoverageEntries`,
 * and `calculateQualityScore` are all the production functions, and
 * `scan.queue.js` is not mocked at all. That is deliberate — the defect this file pins is precisely
 * a mock-shaped one (a transport scored against a shape the pipeline never produces),
 * so a fixture that hand-builds the answer would pin nothing.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

// `scan.queue.js` is deliberately NOT mocked here, unlike the sibling suite:
// `batchGetPriorDismissedStatuses` and `findingFingerprint` run for real against the
// `dbExecute` stub above, which is what that suite's mock was standing in for.
vi.mock('../controllers/suppressions.controller.js', () => ({
  applySuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../services/defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(undefined),
}));

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

async function importHandler() {
  const { n8nHooksRoutes } = await import('./n8n-hooks.routes.js');
  const layer = (n8nHooksRoutes as any).stack.find(
    (l: any) => l.route?.path === '/findings/import' && l.route.methods.post
  );
  return layer.route.stack[layer.route.stack.length - 1].handle;
}

/** Post a result array and return `{ body, stored }` — the response and the row. */
async function post(body: Record<string, unknown>) {
  const updates: Array<{ text: string; values: unknown[] }> = [];
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
    if (sqlText(q).includes('UPDATE scans')) updates.push({ text: sqlText(q), values: q.values });
    return Promise.resolve({ rows: [] });
  });

  const handler = await importHandler();
  const res = mockRes();
  await handler({ body: { scanId: SCAN, projectId: PROJECT, ...body } } as any, res);

  const scanUpdate = updates.find(u => u.text.includes("SET status = 'completed'"))!;
  return {
    body: res.json.mock.calls[0][0],
    // Bind order in the UPDATE: score, score_raw, quality_level, coverage_assessment, …
    stored: {
      score: scanUpdate.values[0] as number,
      qualityLevel: scanUpdate.values[2] as string,
      coverage: JSON.parse(scanUpdate.values[3] as string),
    },
  };
}

/**
 * CISO's payload, byte for byte. `gitleaks` genuinely counts files and read zero of
 * them; `syft` counts SBOM PACKAGES and reported 412 of those. Both claim
 * `coverageSource: 'scanner'` — the marker `classifyCoverage` accepts on sight.
 */
const CISO_PAYLOAD = [
  { scanner: 'gitleaks', success: true, skipped: false, findings: [], duration: 10,
    evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
  { scanner: 'syft', success: true, skipped: false, findings: [], duration: 10,
    evidence: { filesAnalyzed: 412, coverageSource: 'scanner' } },
];

/** The same scan, with the file census the in-process pipeline always appends. */
const CISO_PAYLOAD_WITH_CENSUS = [
  ...CISO_PAYLOAD,
  { scanner: '_file_inventory', success: true, findings: [], duration: 0,
    evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
];

beforeEach(() => {
  vi.clearAllMocks();
  dbExecute.mockResolvedValue({ rows: [] });
});

describe('S1 — the C1 unit gate is enforced on the n8n import transport', () => {
  it("CISO's exact payload is NOT reported as 1000 / excellent / full coverage", async () => {
    // THE REGRESSION ARM. Pre-fix this produced, verbatim:
    //   score 1000 | qualityLevel "excellent" | zeroCoverage false
    //   "Full coverage: 2 analyzer(s) ran, 0 not applicable to this target, 0 coverage gaps."
    const { body, stored } = await post({ results: CISO_PAYLOAD });

    expect(stored.score).not.toBe(1000);
    expect(stored.qualityLevel).not.toBe('excellent');
    expect(stored.coverage.explanation).not.toContain('Full coverage');

    // What it IS: no file census was posted, so this transport cannot show that any
    // file was covered — the pipeline's own `file_inventory_failed` reading.
    expect(stored.score).toBe(600);
    expect(stored.qualityLevel).toBe('moderate');
    expect(stored.coverage.ceilingApplied).toBe(true);
    expect(stored.coverage.explanation).toContain('file-inventory');
    expect(stored.coverage.explanation).toContain('file_inventory_failed');

    // The response agrees with the row, and carries the caveat.
    expect(body.score).toBe(stored.score);
    expect(body.qualityLevel).toBe(stored.qualityLevel);
    expect(body.notice).toContain('CAPPED by a coverage gap, not earned');
  });

  it("CISO's payload WITH a file census is the REQ-SB-061 hard FAIL, as in-process", async () => {
    // With a denominator the 0-of-N rule can actually fire, and this is the case it
    // exists for: every analyzer whose count is a real file read measured ZERO, out
    // of 633 files present. `syft`'s 412 must not rescue it — that is the whole of C1.
    const { body, stored } = await post({ results: CISO_PAYLOAD_WITH_CENSUS });

    expect(stored.coverage.zeroCoverage).toBe(true);
    expect(stored.qualityLevel).toBe('unknown');
    expect(stored.score).toBe(600);
    expect(stored.coverage.explanation).toContain('ZERO COVERAGE');
    expect(stored.coverage.explanation).toContain('hard FAIL (REQ-SB-061)');
    expect(stored.coverage.explanation).toContain('633 file(s) present');
    // Named as the analyzer that read nothing — and `syft` is NOT named as one that
    // read something, because its 412 is not a file count.
    expect(stored.coverage.explanation).toContain('gitleaks');
    expect(body.qualityLevel).toBe('unknown');
  });

  it('a client-authored `coverageSource` is refused, not trusted', async () => {
    // Remedy (b), which `applyFileInventoryCounts` delivers as a side-effect of
    // remedy (a): the marker is re-derived server-side on every row. `syft` is not on
    // the read-count allowlist, so its count and its marker are both deleted.
    const { body } = await post({ results: CISO_PAYLOAD_WITH_CENSUS });

    const served = JSON.stringify(body);
    // The response must not reassert "syft analyzed 412 files" anywhere.
    expect(served).not.toContain('412');
  });

  it('a posted count ABOVE the posted census is refused (magnitude, not just unit)', async () => {
    // `opengrep` IS on the read-count allowlist, so the unit check passes it and only
    // the plausibility bound can reject it: 5,000 files read out of a 633-file target
    // is not a measurement. The consequence is score-visible because `gitleaks`
    // honestly measured 0 — an admitted 5,000 would supply the numerator that rescues
    // the scan from the 0-of-N rule, which is exactly what a fabricated count buys.
    const census = { scanner: '_file_inventory', success: true, findings: [], duration: 0,
      evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } };
    const gitleaksReadNothing = { scanner: 'gitleaks', success: true, skipped: false,
      findings: [], duration: 1, evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } };

    const implausible = await post({
      results: [
        gitleaksReadNothing,
        { scanner: 'opengrep', success: true, skipped: false, findings: [], duration: 1,
          evidence: { filesAnalyzed: 5000, coverageSource: 'scanner' } },
        census,
      ],
    });
    expect(implausible.stored.coverage.zeroCoverage).toBe(true);
    expect(implausible.stored.qualityLevel).toBe('unknown');

    // CONTROL: the identical scan with a count the target can actually support is
    // admitted, and the scan is clean. So the arm above is testing the BOUND, not
    // testing that every `opengrep` row fails.
    const plausible = await post({
      results: [
        gitleaksReadNothing,
        { scanner: 'opengrep', success: true, skipped: false, findings: [], duration: 1,
          evidence: { filesAnalyzed: 600, coverageSource: 'scanner' } },
        census,
      ],
    });
    expect(plausible.stored.coverage.zeroCoverage).toBe(false);
    expect(plausible.stored.score).toBe(1000);
  });

  it('SCOPE GUARD: an import that claims NO file counts is not clamped for coverage', async () => {
    // The census gap is scoped to imports that ASSERT file coverage. A pass/fail-only
    // n8n workflow measures nothing and claims nothing, and NFR-SB-C005 / operator
    // ruling Q11 are explicit that "absence of a measurement is not a measurement of
    // zero" — the same population `isPreCoverageVintage` exempts. Clamping it would
    // re-score every existing caller for a claim it never made, which is a different
    // defect wearing this fix's clothes.
    const { stored } = await post({
      results: [{ scanner: 'opengrep', success: true, skipped: false, findings: [] }],
      score: 950,
      qualityLevel: 'excellent',
    });
    expect(stored.score).toBe(950);
    expect(stored.qualityLevel).toBe('excellent');
  });

  it('one file-count claim is enough to require a census — the scope is per IMPORT', async () => {
    // Same import as the guard above plus ONE analyzer carrying a count. The claim is
    // now on the record, so the census is required and its absence is a gap. Without
    // this arm the scope guard could be satisfied by never firing at all.
    const { stored } = await post({
      results: [
        { scanner: 'opengrep', success: true, skipped: false, findings: [] },
        { scanner: 'gitleaks', success: true, skipped: false, findings: [], duration: 1,
          evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
      ],
      score: 950,
      qualityLevel: 'excellent',
    });
    expect(stored.score).toBe(600);
    expect(stored.coverage.explanation).toContain('file_inventory_failed');
  });

  it('VACUITY GUARD: a genuinely covered import still scores 1000 / excellent', async () => {
    // Without this arm every assertion above could pass because the handler had
    // started failing every import. `gitleaks` really read 600 of 633 files.
    const { body, stored } = await post({
      results: [
        { scanner: 'trivy', success: true, skipped: false, findings: [], duration: 5 },
        { scanner: 'gitleaks', success: true, skipped: false, findings: [], duration: 5,
          evidence: { filesAnalyzed: 600, coverageSource: 'scanner' } },
        { scanner: '_file_inventory', success: true, findings: [], duration: 0,
          evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } },
      ],
    });

    expect(stored.score).toBe(1000);
    expect(stored.qualityLevel).toBe('excellent');
    expect(stored.coverage.zeroCoverage).toBe(false);
    expect(stored.coverage.ceilingApplied).toBe(false);
    expect(stored.coverage.explanation).toContain('Full coverage');
    expect(body.notice).toBeUndefined();
  });
});

/**
 * Q22 / CISO B1 ON THIS TRANSPORT — the terminal not-assessed verdict now agrees.
 *
 * `POST /internal/findings/import` reached only ONE of the product's two not-assessed
 * verdicts. `zeroCoverage` (REQ-SB-061) speaks about analyzers that RAN and read zero
 * of a known-non-empty target. Q22's `terminalVerdictForUnassessedScan` speaks about a
 * scan that produced no reading at all — every analyzer errored, every analyzer
 * skipped, or none was dispatched — and it was never called here. MEASURED on this
 * branch before the wiring, with the arrays the arms below use:
 *
 *   every analyzer errored   n8n  600/"moderate"    in-process  600/"unknown"
 *   every analyzer skipped   n8n  600/"moderate"    in-process  600/"unknown"
 *   nothing dispatched       n8n 1000/"excellent"   in-process 1000/"unknown"
 *
 * plus a client-supplied `qualityLevel: 'excellent'` surviving all three. A graded band
 * for a scan that assessed NOTHING is the same masquerade class as S1 above, arriving
 * through the verdict rather than through the number.
 *
 * Every arm compares the handler against the OTHER TRANSPORT'S OWN FUNCTIONS on the
 * same array rather than against a literal, for the reason CISO B1 records: Q22 shipped
 * dead because its fixtures were not the production shape. `expectedInProcess` calls
 * the real `terminalVerdictForUnassessedScan` and the real `calculateQualityScore`, and
 * builds the pipeline's census row by calling the real `fileInventoryAuditRow`. If the
 * in-process rule changes, these arms move with it or fail — they cannot silently
 * drift into agreeing with a stale copy of it.
 */
describe('Q22 / CISO B1 — a not-assessed import reports the terminal verdict, as in-process', () => {
  const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

  /**
   * What `scan.queue.ts` would store for the same analyzer array: the scorer's band,
   * overridden by the terminal verdict exactly as `scan.queue.ts:1127` overrides it.
   * The `_file_inventory` pseudo-row is appended because `runScanPipeline` appends it
   * unconditionally — the row whose omission from Q22's fixtures is what let Q22 ship
   * as a control that could never fire.
   */
  async function expectedInProcess(analyzers: unknown[]): Promise<string> {
    const { calculateQualityScore } = await import('../services/assurance/quality-score.js');
    const { terminalVerdictForUnassessedScan } = await import('../services/queue/scan.queue.js');
    const { fileInventoryAuditRow } = await import('../services/scanners/pipeline.js');

    const results = [
      ...(analyzers as any[]),
      fileInventoryAuditRow({
        totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {},
        status: 'ok', paths: [],
      }),
    ];
    // `scan.queue.ts`'s own `toExecutedEntry` projection, field for field.
    const executed = results.map((r: any) => ({
      scanner: r.scanner,
      success: r.success,
      skipped: r.skipped || false,
      skipReason: r.skipReason || null,
      skipHint: r.skipHint || null,
      findings: (r.findings || []).length,
      duration: r.duration,
      error: r.error || null,
      evidence: r.evidence || null,
    }));
    const { qualityLevel } = calculateQualityScore(NO_FINDINGS, undefined, executed as any);
    return terminalVerdictForUnassessedScan(results as any) ?? qualityLevel;
  }

  /** Every analyzer threw. Each produced no reading; `success: false` is not a verdict. */
  const ALL_ERRORED = [
    { scanner: 'opengrep', success: false, skipped: false, error: 'boom', findings: [], duration: 1 },
    { scanner: 'gitleaks', success: false, skipped: false, error: 'boom', findings: [], duration: 1 },
  ];
  /** Every analyzer skipped. A skip is the other kind of non-reading. */
  const ALL_SKIPPED = [
    { scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: 0 },
    { scanner: 'gitleaks', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: 0 },
  ];
  /** Nothing was dispatched at all — the branch CISO B1 found unreachable in production. */
  const NOTHING_DISPATCHED: unknown[] = [];

  it('every analyzer errored: "unknown", not the graded band it used to print', async () => {
    const { body, stored } = await post({ results: ALL_ERRORED });

    expect(stored.qualityLevel).toBe('unknown');
    expect(stored.qualityLevel).not.toBe('moderate');
    // ...and it is the OTHER transport's answer, not a number this file chose.
    expect(stored.qualityLevel).toBe(await expectedInProcess(ALL_ERRORED));
    // The response says what the row says; an integration acting on the reply must not
    // be told something better than what was stored.
    expect(body.qualityLevel).toBe(stored.qualityLevel);
  });

  it('every analyzer skipped: "unknown", by the same rule', async () => {
    const { body, stored } = await post({ results: ALL_SKIPPED });

    expect(stored.qualityLevel).toBe('unknown');
    expect(stored.qualityLevel).not.toBe('moderate');
    expect(stored.qualityLevel).toBe(await expectedInProcess(ALL_SKIPPED));
    expect(body.qualityLevel).toBe(stored.qualityLevel);
  });

  it('nothing dispatched: "unknown" — and this was the worst of the three', async () => {
    // Pre-wiring this stored 1000/"excellent": an empty result array raised no gap, so
    // nothing held the score down and nothing corrected the band. A perfect verdict for
    // a scan that ran no analyzer at all.
    const { body, stored } = await post({ results: NOTHING_DISPATCHED });

    expect(stored.qualityLevel).toBe('unknown');
    expect(stored.qualityLevel).not.toBe('excellent');
    expect(stored.qualityLevel).toBe(await expectedInProcess(NOTHING_DISPATCHED));
    expect(body.qualityLevel).toBe(stored.qualityLevel);
  });

  it('a client-supplied `qualityLevel` CANNOT override a terminal verdict', async () => {
    // Half the defect. The client-supplied branch sits below the terminal check, so a
    // caller posting a score that survives the clamp still cannot post the VERDICT for
    // a scan that assessed nothing. Checked on all three shapes, because a fix that
    // only covered one of them would leave the other two postable.
    for (const results of [ALL_ERRORED, ALL_SKIPPED, NOTHING_DISPATCHED]) {
      // First learn the score this payload actually stores, then supply exactly that —
      // so the clamp is NOT what refuses the override, and the terminal check is the
      // only thing that can be doing the work.
      const { stored: unsupplied } = await post({ results });
      const { body, stored } = await post({
        results,
        score: unsupplied.score,
        qualityLevel: 'excellent',
      });

      expect(stored.score).toBe(unsupplied.score);
      expect(stored.qualityLevel).toBe('unknown');
      expect(stored.qualityLevel).not.toBe('excellent');
      expect(body.qualityLevel).toBe('unknown');
    }
  });

  it('PRESERVED NEGATIVE: an import that genuinely ran keeps its graded band, INCLUDING "critical"', async () => {
    // The load-bearing half of Q22 and the thing this wiring must not collapse.
    // `terminalVerdictForUnassessedScan` returns `null` the moment ONE analyzer ran
    // successfully, so a scan that WAS assessed and is genuinely terrible still reports
    // the scorer's own worst band. If `unknown` could reach here it would be a
    // SOFTENING — `unknown` ranks BELOW `critical` in QUALITY_LEVEL_RANK — and the
    // whole ruling would have laundered a bad scan into a not-assessed one.
    const findings = (severity: string, n: number) =>
      Array.from({ length: n }, (_, i) => ({
        ruleId: `${severity}-rule-${i}`, severity, title: 't', description: 'd',
        filePath: `src/f${i}.ts`, lineNumber: 1,
      }));

    const { body, stored } = await post({
      results: [
        { scanner: 'opengrep', success: true, skipped: false, duration: 5,
          findings: [...findings('critical', 40), ...findings('high', 40)] },
        { scanner: 'gitleaks', success: true, skipped: false, duration: 5,
          findings: [...findings('medium', 40), ...findings('low', 40)] },
      ],
    });

    expect(stored.qualityLevel).toBe('critical');
    expect(stored.qualityLevel).not.toBe('unknown');
    expect(body.qualityLevel).toBe('critical');
  });

  it('ONE successful analyzer is enough — the other three still failing does not make it unknown', async () => {
    // The boundary itself, so the arms above are pinning `assessed === 0` and not
    // merely "some analyzer failed". Without this, a fix that fired whenever ANY
    // analyzer failed would pass every other arm in this block.
    const results = [
      ...ALL_ERRORED,
      { scanner: 'trivy', success: true, skipped: false, findings: [], duration: 5 },
    ];
    const { stored } = await post({ results });

    expect(stored.qualityLevel).not.toBe('unknown');
    expect(stored.qualityLevel).toBe(await expectedInProcess(results));
  });

  it('COMPOSES WITH THE `claimsFileCoverage` SCOPE GUARD, in both directions', async () => {
    // NFR-SB-C005 / ruling Q11 scope the CENSUS CLAMP to imports that assert file
    // coverage. The terminal verdict asks a different question — did any analyzer
    // produce a reading — so the two must not be confused for one another.
    //
    // (a) An import claiming NO file counts whose one analyzer SUCCEEDED is assessed.
    //     It keeps its client-supplied band, exactly as the scope-guard arm above says.
    const claimsNothingAndRan = await post({
      results: [{ scanner: 'opengrep', success: true, skipped: false, findings: [] }],
      score: 950,
      qualityLevel: 'excellent',
    });
    expect(claimsNothingAndRan.stored.score).toBe(950);
    expect(claimsNothingAndRan.stored.qualityLevel).toBe('excellent');

    // (b) The SAME import shape claiming nothing, but whose analyzer errored, was never
    //     assessed. Claiming nothing exempts it from the census clamp; it does not
    //     exempt it from having read nothing.
    const claimsNothingAndDied = await post({
      results: [{ scanner: 'opengrep', success: false, skipped: false, error: 'boom', findings: [] }],
      score: 950,
      qualityLevel: 'excellent',
    });
    expect(claimsNothingAndDied.stored.qualityLevel).toBe('unknown');
  });
});
