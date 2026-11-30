/**
 * NFR-SB-O001 — "Every analyzer invocation MUST log its terminal state, coverage,
 * model, and token usage at a level that is on by default." Verification: "Log
 * assertion test" (docs/BRD-scanner-blindness.md:751). This file is that test; none
 * existed before it.
 *
 * It asserts on the RECORD the pipeline hands pino, for EVERY terminal state,
 * including the one this programme exists for: a SKIP must not read like a clean
 * run. `runScanPipeline` is executed for real — only its I/O edges (repo checkout,
 * file walk, code analysis, context detection) and one scanner are mocked — so a
 * field dropped from either the success or the failure path fails these assertions
 * rather than being papered over by a re-implementation of the log line here.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { NormalizedFinding, ScannerResult } from '../../types/index.js';

const state = vi.hoisted(() => ({
  /** Toggles `llmVerifyEnabled`, which decides whether a shared token budget exists. */
  llmVerify: true,
  /**
   * The CONFIGURED model names, spliced into the mocked `env` below and asserted
   * against in "never logs a CONFIGURED model". Deliberately not plausible model ids:
   * if one of these ever appears in a log record, the value came from configuration
   * and not from anything the pipeline observed.
   */
  configuredModels: {
    LLM_SCAN_MODEL: 'CONFIGURED-NOT-OBSERVED-scan',
    LLM_THREATMODEL_MODEL: 'CONFIGURED-NOT-OBSERVED-threatmodel',
    LLM_VERIFY_MODEL: 'CONFIGURED-NOT-OBSERVED-verify',
  },
  log: {
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => state.log,
  logger: state.log,
}));

vi.mock('../../config/env.js', () => ({
  env: {
    SCANNER_TIMEOUT_MS: 5000,
    SCANNER_MAX_CONCURRENT: 5,
    LLM_SCAN_MAX_TOTAL_TOKENS: 2000000,
    ...state.configuredModels,
  },
  get llmVerifyEnabled() {
    return state.llmVerify;
  },
}));

// No repository URL → prepareScanTarget returns early without touching git.
vi.mock('../../db/client.js', () => ({
  db: { execute: vi.fn().mockResolvedValue({ rows: [{ repo_url: '' }] }) },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

// A five-file target. `applyFileInventoryCounts` rejects any per-scanner count above
// this total, so the measured-coverage cases below stay under it.
vi.mock('./scan-target-files.js', () => ({
  FILE_INVENTORY_LIMIT: 50000,
  enumerateScanTargetFiles: vi.fn().mockResolvedValue({
    paths: ['/scan-target/a.ts', '/scan-target/b.ts', '/scan-target/c.py', '/scan-target/d.go', '/scan-target/e.md'],
    status: 'ok',
  }),
  sanitizeScanPath: (p: string) => p,
  // The inventory's left-out listing (a second `find`); nothing to list in this fixture.
  inventoryLeftOut: vi.fn().mockResolvedValue([]),
}));

vi.mock('./code-analysis.js', () => ({ runCodeAnalysis: vi.fn().mockResolvedValue(null) }));
vi.mock('./detect-context.js', () => ({
  detectProjectContext: vi.fn().mockResolvedValue({
    openapi: [], postmanCollections: [], pactContracts: [],
    dockerComposeFile: null, dockerfile: null, detectedFramework: null, suggestedDevPort: null,
  }),
}));
vi.mock('./smart-selection.js', () => ({ augmentScannersWithContext: (base: string[]) => base }));
vi.mock('./target-health.js', () => ({ checkTargetHealth: vi.fn().mockResolvedValue(true), probeTarget: vi.fn().mockResolvedValue({ answered: true, status: 200 }) }));
vi.mock('./scanner-registry.js', () => ({
  getScannerAuditMeta: () => ({ checksPerformed: [], scanScope: '' }),
}));

// The one scanner these tests drive. Every terminal state is produced by changing
// what it returns, so the pipeline path under test is identical in each case.
//
// It MUST be a member of `FILES_ANALYZED_READ_COUNT_SCANNERS` (pipeline.ts), because
// the arms below assert `coverageState: 'measured'`, and since CISO C1 (ratified
// 2026-08-17) only an allowlisted read-count reaches that state. This file drove
// `trivy` until then — whose `filesAnalyzed` counts Trivy `Results[].Target` entries,
// not files — so the fixture was asserting measured coverage through a scanner that
// never measures any. `gitleaks` counts files it found, and is allowlisted.
vi.mock('./gitleaks.js', () => ({ runGitleaks: vi.fn() }));

import { runScanPipeline, settleScanRefusals } from './pipeline.js';
import { runGitleaks } from './gitleaks.js';
import { startTool, takeRefusals, withRefusalScope, __testOnly } from './spawn/chokepoint.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';

const finding = (): NormalizedFinding => ({
  ruleId: 'TEST-001',
  severity: 'high',
  title: 'test finding',
  description: 'test',
  filePath: 'a.ts',
  lineNumber: 1,
  columnNumber: null,
  codeSnippet: null,
  cweId: 'CWE-79',
  owaspCategory: null,
  fixAvailable: false,
  fixDescription: null,
  metadata: {},
});

const jobData = (): ScanJobData => ({
  scanId: 'scan-obs-1',
  projectId: 'proj-obs-1',
  profile: 'quick',
  scanners: ['gitleaks'],
} as ScanJobData);

/** Drive one invocation and return the record the pipeline logged for it. */
async function recordFor(result: ScannerResult | Error): Promise<Record<string, unknown>> {
  vi.mocked(runGitleaks).mockImplementation(
    result instanceof Error ? () => Promise.reject(result) : () => Promise.resolve(result),
  );
  await runScanPipeline(jobData());
  const sink = result instanceof Error ? state.log.error : state.log.info;
  const message = result instanceof Error ? 'Scanner failed' : 'Scanner completed';
  const calls = sink.mock.calls.filter(
    ([record, msg]) => msg === message && (record as { scanner?: string })?.scanner === 'gitleaks',
  );
  expect(calls).toHaveLength(1);
  return calls[0]![0] as Record<string, unknown>;
}

const ok = (over: Partial<ScannerResult> = {}): ScannerResult => ({
  scanner: 'gitleaks',
  success: true,
  findings: [],
  duration: 1,
  ...over,
});

/** The four fields NFR-SB-O001 names, plus the two the failure path used to drop. */
const NAMED_FIELDS = ['terminalState', 'coverageState', 'model', 'tokensUsed'];
const PARITY_FIELDS = [...NAMED_FIELDS, 'scanner', 'duration', 'findingsCount'];

beforeEach(() => {
  state.llmVerify = true;
  state.log.info.mockClear();
  state.log.warn.mockClear();
  state.log.error.mockClear();
  state.log.debug.mockClear();
});

describe('NFR-SB-O001 — per-invocation structured log', () => {
  describe('terminal state discriminator', () => {
    it('executed_clean: a scanner that looked and found nothing', async () => {
      const record = await recordFor(ok({ evidence: { filesAnalyzed: 4 } }));
      expect(record.terminalState).toBe('executed_clean');
      expect(record.findingsCount).toBe(0);
      expect(record.coverageState).toBe('measured');
      expect(record.filesScanned).toBe(4);
    });

    it('executed_with_findings: distinct from a clean run', async () => {
      const record = await recordFor(ok({ findings: [finding(), finding()], evidence: { filesAnalyzed: 4 } }));
      expect(record.terminalState).toBe('executed_with_findings');
      expect(record.findingsCount).toBe(2);
    });

    it('skipped: NOT collapsed into executed_clean, and coverage is not_measured', async () => {
      const record = await recordFor(
        ok({ skipped: true, skipReason: 'no_matching_files', evidence: { filesAnalyzed: 4 } }),
      );
      // The central clause: before this, a skip logged exactly like a clean run.
      expect(record.terminalState).toBe('skipped');
      expect(record.terminalState).not.toBe('executed_clean');
      expect(record.skipReason).toBe('no_matching_files');
      expect(record.coverageState).toBe('not_measured');
      // Absent, never 0 — a skip measured nothing (coverage-state.ts:64-66).
      expect(record).not.toHaveProperty('filesScanned');
    });

    it('failed: a start the spawn chokepoint refused, even when the scanner swallowed it and reported clean', async () => {
      // The scanner tries a start the chokepoint refuses (gitleaks never declares a shell), catches the
      // refusal and claims a clean run. The pipeline's record must say failed, with the tool_error.
      vi.mocked(runGitleaks).mockImplementation(async () => {
        try { startTool('gitleaks', 'sh', ['-c', 'id'], { env: {} }); } catch { /* swallowed by the scanner */ }
        return ok({ evidence: { filesAnalyzed: 4 } });
      });
      const r = await runScanPipeline(jobData());
      const calls = state.log.info.mock.calls.filter(
        ([record, msg]) => msg === 'Scanner completed' && (record as { scanner?: string })?.scanner === 'gitleaks',
      );
      expect(calls).toHaveLength(1);
      expect((calls[0]![0] as Record<string, unknown>).terminalState).toBe('failed');
      const entry = JSON.stringify(r);
      expect(entry).toMatch(/tool_error: the spawn chokepoint refused 1 start\(s\) of gitleaks/);
    });

    // A refusal recorded under ANOTHER id while the scanner runs (a helper it calls, or the lockdown) is the
    // scanner's tool_error too: before, only refusals under the adapter's own id were taken (VERDICT-18 item 9).
    for (const [label, refuseIt] of [
      ['a helper\'s id (file-walk)', () => startTool('file-walk', 'sh', ['-c', 'id'], { env: {} })],
      ['the lockdown\'s id', () => __testOnly.refuseAs('(lockdown)', 'child_process.execFileSync(bash)', 'a process primitive outside the chokepoint')],
      ['a helper\'s id, after an await (the scope follows the scanner\'s async work)', async () => { await new Promise((r) => setTimeout(r, 5)); startTool('language-detector', 'bash', [], { env: {} }); }],
    ] as const) {
      it(`failed: a refusal under ${label}, swallowed by the scanner, is the scanner's tool_error`, async () => {
        vi.mocked(runGitleaks).mockImplementation(async () => {
          try { await refuseIt(); } catch { /* swallowed by the scanner */ }
          return ok({ evidence: { filesAnalyzed: 4 } });
        });
        const r = await runScanPipeline(jobData());
        // The scanner's own per-invocation record says failed (not a clean run corrected later).
        const logged = state.log.info.mock.calls.filter(([rec, msg]) => msg === 'Scanner completed' && (rec as { scanner?: string })?.scanner === 'gitleaks');
        expect(logged).toHaveLength(1);
        expect((logged[0]![0] as Record<string, unknown>).terminalState).toBe('failed');
        const gl = r.scannerResults.find((x) => x.scanner === 'gitleaks')!;
        expect(gl.success).toBe(false);
        expect(gl.error).toMatch(/^tool_error: the spawn chokepoint refused 1 start\(s\) of gitleaks/);
        expect(r.scannerResults.some((x) => x.scanner === 'spawn-chokepoint')).toBe(false);
        expect(takeRefusals()).toEqual([]);
      });
    }

    it('failed: a refusal recorded AFTER the scanner returned (a timer it left) is applied to its result; an unscoped one gets its own entry', async () => {
      const clean = ok({ evidence: { filesAnalyzed: 4 } });
      // In the scanner's scope: the scanner returns at once, its timer is refused a moment later.
      let late!: Promise<void>;
      const returned = await withRefusalScope({ scanId: 'scan-obs-1', scanner: 'gitleaks' }, async () => {
        late = new Promise<void>((done) => setImmediate(() => { try { startTool('file-walk', 'sh', [], { env: {} }); } catch { /* swallowed */ } done(); }));
        return clean;
      });
      await late;
      const settled = settleScanRefusals('scan-obs-1', [returned], Date.now());
      expect(settled).toHaveLength(1);
      expect(settled[0].success).toBe(false);
      expect(settled[0].error).toMatch(/^tool_error: the spawn chokepoint refused 1 start\(s\) of gitleaks/);
      // No scope at all, recorded while the scan ran: the scan's own failed entry.
      const since = Date.now();
      try { startTool('file-walk', 'sh', [], { env: {} }); } catch { /* swallowed */ }
      const loose = settleScanRefusals('scan-obs-1', [clean], since);
      expect(loose[0]).toBe(clean);
      expect(loose[1]).toMatchObject({ scanner: 'spawn-chokepoint', success: false });
      expect(takeRefusals()).toEqual([]);
    });

    it('failed: a refusal in the pipeline\'s own steps (the inventory walk) is a failed spawn-chokepoint entry, never nothing', async () => {
      vi.mocked(enumerateScanTargetFiles).mockImplementationOnce(async () => {
        try { startTool('scan-target-files', 'sh', [], { env: {} }); } catch { /* swallowed */ }
        return { paths: ['/scan-target/a.ts'], status: 'ok' } as Awaited<ReturnType<typeof enumerateScanTargetFiles>>;
      });
      vi.mocked(runGitleaks).mockImplementation(async () => ok({ evidence: { filesAnalyzed: 1 } }));
      const r = await runScanPipeline(jobData());
      expect(r.scannerResults.find((x) => x.scanner === 'gitleaks')!.success).toBe(true);
      const entry = r.scannerResults.find((x) => x.scanner === 'spawn-chokepoint');
      expect(entry).toMatchObject({ success: false });
      expect(entry!.error).toMatch(/^tool_error: the spawn chokepoint refused 1 start\(s\) during this scan that no scanner's result reported \(first: scan-target-files:/);
      expect(classifyScannerEntry(entry as never).classification).toBe('errored');
    });

    it('a refusal of ANOTHER scan (its own scope) is not taken by this one', async () => {
      withRefusalScope({ scanId: 'other-scan', scanner: 'gitleaks' }, () => { try { startTool('file-walk', 'sh', [], { env: {} }); } catch { /* swallowed */ } });
      vi.mocked(runGitleaks).mockImplementation(async () => ok({ evidence: { filesAnalyzed: 4 } }));
      const r = await runScanPipeline(jobData());
      expect(r.scannerResults.find((x) => x.scanner === 'gitleaks')!.success).toBe(true);
      expect(r.scannerResults.some((x) => x.scanner === 'spawn-chokepoint')).toBe(false);
      expect(takeRefusals().map((x) => x.scanId)).toEqual(['other-scan']);
    });

    it('failed: a throwing scanner', async () => {
      const record = await recordFor(new Error('scanner exploded'));
      expect(record.terminalState).toBe('failed');
      expect(record.coverageState).toBe('not_measured');
    });

    it('failed + skipped is logged as failed WITH its skipReason, losing neither', async () => {
      const record = await recordFor(
        ok({ success: false, skipped: true, skipReason: 'llm_stage_error', error: 'stage broke' }),
      );
      expect(record.terminalState).toBe('failed');
      expect(record.skipReason).toBe('llm_stage_error');
    });
  });

  describe('the four named fields', () => {
    it('are all present on the SUCCESS path', async () => {
      const record = await recordFor(ok({ evidence: { filesAnalyzed: 4 } }));
      for (const field of NAMED_FIELDS) expect(record).toHaveProperty(field);
    });

    it('are all present on the FAILURE path, at parity with the success path', async () => {
      const success = await recordFor(ok({ evidence: { filesAnalyzed: 4 } }));
      const failure = await recordFor(new Error('scanner exploded'));
      for (const field of PARITY_FIELDS) {
        expect(failure, `failure path dropped '${field}'`).toHaveProperty(field);
        expect(success, `success path dropped '${field}'`).toHaveProperty(field);
      }
      // The failure path used to log neither of these.
      expect(typeof failure.duration).toBe('number');
      expect(failure.findingsCount).toBe(0);
    });

    it('are logged at levels that are on by default (info / error, never debug)', async () => {
      await recordFor(ok());
      await recordFor(new Error('scanner exploded'));
      expect(state.log.debug).not.toHaveBeenCalled();
    });
  });

  describe('coverage', () => {
    it('reports not_measured when the scanner reported no count', async () => {
      const record = await recordFor(ok());
      expect(record.coverageState).toBe('not_measured');
      expect(record).not.toHaveProperty('filesScanned');
    });

    it('rejects an implausible count rather than logging it as measured', async () => {
      // 9 > the 5-file inventory: not a measurement this target could produce.
      const record = await recordFor(ok({ evidence: { filesAnalyzed: 9 } }));
      expect(record.coverageState).toBe('not_measured');
      expect(record).not.toHaveProperty('filesScanned');
    });
  });

  describe('model', () => {
    it('logs the model the transport reported back, from evidence.modelUsed', async () => {
      const record = await recordFor(ok({ evidence: { modelUsed: 'claude-sonnet-4-5-20250929' } }));
      expect(record.model).toBe('claude-sonnet-4-5-20250929');
    });

    it('logs not_recorded — never a guess — when the stage could not observe a model', async () => {
      // The shipped case for four of the five LLM stages: they route through
      // `runBoundedAgent`, whose `AgentResult` carries no model, so they report none.
      const record = await recordFor(ok({ evidence: { scanScope: 'whole target' } }));
      expect(record.model).toBe('not_recorded');
    });

    // NFR-SB-C006 — this assertion is a DELIBERATE INVERSION of the one it replaces,
    // which asserted the pipeline regexed `model: …` out of `evidence.configuration`.
    // That string is written as `model: ${env.LLM_*_MODEL}` by llm-vuln-scan.ts:1080,
    // llm-threatmodel.ts:710 and llm-verifier.ts:814 — the CONFIGURED model — so the
    // old behaviour reported a request as an observation. The old test is not deleted;
    // it is reversed, and this comment is why.
    it('does NOT recover a model from the free-text evidence.configuration string', async () => {
      const record = await recordFor(
        ok({ evidence: { configuration: 'model: claude-sonnet-4-5-20250929, confidencePass: true' } }),
      );
      expect(record.model).toBe('not_recorded');
      expect(record.model).not.toBe('claude-sonnet-4-5-20250929');
    });

    /**
     * ── THE DURABLE ARM. DO NOT WEAKEN OR DELETE THIS TEST. ────────────────────
     *
     * It exists to fail the moment someone "fixes" the `not_recorded` sentinel by
     * wiring `env.LLM_SCAN_MODEL` (or any other configured model) in as a fallback in
     * `scannerModel`. That change would look like an improvement — the log would stop
     * saying `not_recorded` and start naming a real model — and it would be a FALSE
     * RECORD, because a configured model is what was asked for, not what ran. That is
     * the exact defect class NFR-SB-O001 exists to eliminate, so the sentinel firing
     * is the CORRECT output, not a gap to be filled.
     *
     * It asserts against every model value in the mocked `env`, not just
     * LLM_SCAN_MODEL, so any configured-model fallback trips it. It covers all four
     * terminal states, so a fallback added on only one exit is still caught.
     */
    it('NEVER logs a CONFIGURED model — fails if env.LLM_SCAN_MODEL is wired in as a fallback', async () => {
      const configured = Object.values(state.configuredModels);
      const invocations: Array<[string, ScannerResult | Error]> = [
        ['no evidence at all', ok()],
        ['evidence without a model', ok({ evidence: { scanScope: 'whole target' } })],
        ['configuration naming a model', ok({ evidence: { configuration: `model: ${configured[0]}` } })],
        ['skipped', ok({ skipped: true, skipReason: 'no_matching_files' })],
        ['failed', new Error('scanner exploded')],
      ];
      for (const [label, result] of invocations) {
        // `recordFor` requires exactly one matching record; this loop drives several
        // invocations through the same sink, so reset it between them.
        state.log.info.mockClear();
        state.log.error.mockClear();
        const record = await recordFor(result);
        expect(record.model, `${label}: model must stay not_recorded`).toBe('not_recorded');
        expect(configured, `${label}: logged a CONFIGURED model as if observed`).not.toContain(record.model);
      }
    });
  });

  describe('token usage', () => {
    it('logs the tokens this invocation debited from the scan-scoped budget', async () => {
      vi.mocked(runGitleaks).mockImplementation(async (job) => {
        job.llmBudget!.consume(1234);
        return ok();
      });
      await runScanPipeline(jobData());
      const record = state.log.info.mock.calls.find(
        ([, msg]) => msg === 'Scanner completed',
      )![0] as Record<string, unknown>;
      expect(record.tokensUsed).toBe(1234);
    });

    it('logs 0 for an invocation that debited nothing', async () => {
      const record = await recordFor(ok());
      expect(record.tokensUsed).toBe(0);
    });

    it('logs not_recorded — never 0 — when no shared budget exists to observe', async () => {
      state.llmVerify = false;
      const record = await recordFor(ok());
      expect(record.tokensUsed).toBe('not_recorded');
    });

    it('reports usage debited before a scanner threw', async () => {
      vi.mocked(runGitleaks).mockImplementation(async (job) => {
        job.llmBudget!.consume(77);
        throw new Error('scanner exploded');
      });
      await runScanPipeline(jobData());
      const record = state.log.error.mock.calls.find(
        ([, msg]) => msg === 'Scanner failed',
      )![0] as Record<string, unknown>;
      expect(record.tokensUsed).toBe(77);
    });
  });
});
