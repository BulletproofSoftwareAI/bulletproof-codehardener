/**
 * REQ-SB-SEC-027 AC-2 — the QUEUE half. "Simulated quota exhaustion does not spawn
 * further runners", asserted at the three dispatch points `scan.queue.ts` owns.
 *
 * WHY A SEPARATE FILE, AND WHY IT MIRRORS scan.queue.stage-deadline.test.ts
 *
 * `scan.queue.test.ts` mocks `llmVerifyEnabled: false` at module scope, so none of
 * these three stages is reachable from it and every assertion here would pass
 * vacuously. This file opens that gate, exactly as the stage-deadline suite does,
 * and reuses its harness wholesale — same mocks, same `persistedEntries()` reader
 * off the bound SQL parameters. Two suites asserting on the same three stages
 * through two different harnesses would be two places for the harness to rot.
 *
 * WHAT IS UNDER TEST, precisely: that a LATCHED PROCESS DOES NOT CALL THE STAGES.
 * The load-bearing assertions are `expect(mockRunTriageStage).not.toHaveBeenCalled()`
 * and its two siblings — "did not spawn" is a claim about calls, and a claim about
 * the returned record would be satisfied by a stage that ran, burned the quota
 * again, and then reported a skip.
 *
 * The complementary half — the two IN-PIPELINE stages (`llm-threatmodel`,
 * `llm-vuln-scan`), which pipeline.ts dispatches and this file never sees — is
 * covered in `scanners/llm-agent.quota-latch.test.ts` at the `runBoundedAgent`
 * chokepoint they both funnel through.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';

// ── Mocks (hoisted before imports) ─────────────────────────────

const { COOLDOWN_MS } = vi.hoisted(() => ({ COOLDOWN_MS: 300000 }));

vi.mock('../../config/env.js', () => ({
  env: {
    N8N_ENABLED: false,
    N8N_WEBHOOK_BASE: 'http://n8n:5678/webhook',
    N8N_API_KEY: '',
    PORT: 4000,
    CLAUDE_BRIDGE_URL: '',
    ANTHROPIC_API_KEY: '',
    LLM_TRIAGE_MAX_WALL_MS: 720000,
    LLM_VERIFY_MAX_WALL_MS: 720000,
    LLM_PATCH_MAX_WALL_MS: 720000,
    // Read by the latch module, which is NOT mocked here — the real latch is the
    // thing under test.
    LLM_QUOTA_COOLDOWN_MS: COOLDOWN_MS,
  },
  redisUrl: 'redis://localhost:6379',
  // The gate the three stages sit behind. Closed in scan.queue.test.ts; open here.
  llmVerifyEnabled: true,
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(),
  }),
}));

const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...args: unknown[]) => mockDbExecute(...args) },
}));

vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

vi.mock('bullmq', () => {
  class MockQueue {
    add = vi.fn().mockResolvedValue({ id: 'job-1' });
    getWaitingCount = vi.fn().mockResolvedValue(0);
    getActiveCount = vi.fn().mockResolvedValue(0);
    getCompletedCount = vi.fn().mockResolvedValue(0);
    getFailedCount = vi.fn().mockResolvedValue(0);
  }
  class MockWorker {
    processor: (job: unknown) => Promise<unknown>;
    constructor(_name: string, processor: (job: unknown) => Promise<unknown>) {
      this.processor = processor;
    }
    on = vi.fn();
  }
  class MockJob {}
  class UnrecoverableError extends Error {}
  return { Queue: MockQueue, Worker: MockWorker, Job: MockJob, UnrecoverableError };
});

const mockRunScanPipeline = vi.fn();
vi.mock('../scanners/pipeline.js', () => ({
  runScanPipeline: (...args: unknown[]) => mockRunScanPipeline(...args),
}));

const mockCalculateQualityScore = vi.fn();
// importOriginal: the REAL GAP_REASONS table must classify the quota record, or this
// suite would prove only that a string was written — not that the un-run stage is
// treated as a coverage gap and can ceiling the score.
vi.mock('../assurance/quality-score.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../assurance/quality-score.js')>()),
  calculateQualityScore: (...args: unknown[]) => mockCalculateQualityScore(...args),
}));

vi.mock('../assurance/attestation.js', () => ({
  createScanAttestation: vi.fn().mockResolvedValue({
    id: 'att-1', scanId: 'scan-1',
    subject: { name: 'n', digest: { sha256: 'd' } },
    predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2' },
  }),
  signAttestation: vi.fn().mockResolvedValue(null),
  storeAttestation: vi.fn().mockResolvedValue(undefined),
}));

vi.mock('../defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(null),
}));
vi.mock('../translator/plain-language.js', () => ({
  translateFinding: vi.fn().mockReturnValue(null),
}));
vi.mock('../scanners/remediation.js', () => ({
  generateFixDescription: vi.fn().mockReturnValue(null),
}));
vi.mock('../../controllers/suppressions.controller.js', () => ({
  applySuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../scanners/framework-suppressions.js', () => ({
  getFrameworkSuppressions: vi.fn().mockReturnValue([]),
  readTargetNpmDependencies: vi.fn().mockResolvedValue(null),
  applyFrameworkSuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../scanners/reachability.js', () => ({
  buildReachabilityMap: vi.fn().mockResolvedValue(null),
}));
vi.mock('../scanners/finding-enrichment.js', () => ({
  enrichFinding: vi.fn(),
  shouldAutoSuppress: vi.fn().mockReturnValue(false),
  hasNoConfirmedExploits: vi.fn().mockReturnValue(true),
}));

// ── The three stages ───────────────────────────────────────────

const cleanCoverage = (scanner: string) => ({
  scanner, success: true, findings: [], duration: 3, skipped: false,
});

const mockRunTriageStage = vi.fn();
vi.mock('../scanners/llm-triage.js', () => ({
  runTriageStage: (...args: unknown[]) => mockRunTriageStage(...args),
}));

const mockVerifyTopFindingsForScan = vi.fn();
vi.mock('../scanners/llm-verifier.js', () => ({
  verifyTopFindingsForScan: (...args: unknown[]) => mockVerifyTopFindingsForScan(...args),
}));

const mockGenerateCandidatePatches = vi.fn();
vi.mock('../scanners/llm-patch.js', () => ({
  generateCandidatePatches: (...args: unknown[]) => mockGenerateCandidatePatches(...args),
}));

// ── Imports (after mocks) ──────────────────────────────────────

import { createScanWorker } from './scan.queue.js';
import { GAP_REASONS } from '../assurance/quality-score.js';
import { latchQuotaExhausted, checkQuotaLatch } from '../scanners/llm-quota-latch.js';

// ── Helpers ────────────────────────────────────────────────────

async function runJob(): Promise<unknown> {
  const worker = createScanWorker() as unknown as {
    processor: (job: unknown) => Promise<unknown>;
  };
  return worker.processor({
    id: 'job-1',
    data: { scanId: 'scan-1', projectId: 'proj-1', branch: 'main', profile: 'standard' },
  });
}

interface ExecutedEntry {
  scanner: string;
  success: boolean;
  skipped: boolean;
  skipReason: string | null;
  skipHint: string | null;
  duration: number;
  error: string | null;
}

/**
 * Every `scanners_executed` entry the job actually persisted, from BOTH write
 * paths: the bulk write of `results` (triage, verifier) and llm-patch's own
 * `|| jsonb` append. Read out of the bound PARAMETERS rather than the SQL text —
 * that is where the value really goes. Same reader as the stage-deadline suite.
 */
function persistedEntries(): ExecutedEntry[] {
  const out: ExecutedEntry[] = [];
  for (const call of mockDbExecute.mock.calls) {
    for (const value of ((call[0] as { values?: unknown[] }).values ?? [])) {
      if (typeof value !== 'string' || !value.startsWith('[')) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(value);
      } catch {
        continue;
      }
      if (!Array.isArray(parsed)) continue;
      for (const entry of parsed) {
        if (entry && typeof entry === 'object' && 'scanner' in entry && 'skipReason' in entry) {
          out.push(entry as ExecutedEntry);
        }
      }
    }
  }
  return out;
}

const entryFor = (scanner: string) => persistedEntries().find((e) => e.scanner === scanner);

const executedSql = () =>
  mockDbExecute.mock.calls.map((c) => ((c[0] as { strings?: string[] }).strings ?? []).join('?'));

/**
 * Each test starts a day after the last.
 *
 * The latch is module state with deliberately no reset path, so advancing the
 * clock is BOTH the isolation mechanism and a standing demonstration that expiry
 * is time-based. `beforeEach` asserts the inherited latch is gone, so an ordering
 * accident cannot quietly make a later test pass for the wrong reason.
 */
let clock = Date.parse('2026-08-15T00:00:00.000Z');

describe('REQ-SB-SEC-027 AC-2 — a latched process dispatches no LLM stage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    clock += 24 * 60 * 60 * 1000;
    vi.setSystemTime(clock);
    expect(checkQuotaLatch()).toBeNull();

    mockDbExecute.mockResolvedValue({ rows: [{}] });
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: [{
        scanner: 'bandit', success: true, skipped: false, skipReason: null, skipHint: null,
        findings: [], duration: 1500, error: null, evidence: null,
      }],
      codeAnalysis: null,
      llmBudget: null,
    });
    mockCalculateQualityScore.mockReturnValue({
      score: 900,
      qualityLevel: 'excellent',
      coverage: {
        evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
        gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false,
        scoreBeforeCeiling: 900, explanation: 'Full coverage.',
      },
    });
    mockRunTriageStage.mockResolvedValue({
      triaged: 0, duplicates: 0, falsePositives: 0, recalibrated: 0,
      indeterminate: 0, failedVotes: 0, unattemptedVotes: 0, unvoted: 0,
      coverage: cleanCoverage('llm-triage'),
    });
    mockVerifyTopFindingsForScan.mockResolvedValue({
      verified: 0, attempted: 0, failed: 0, failures: [],
      coverage: cleanCoverage('llm-verifier'),
    });
    mockGenerateCandidatePatches.mockResolvedValue({
      generated: 0, noPatchProposed: 0, failed: 0, unattempted: 0, failures: [],
      coverage: cleanCoverage('llm-patch'),
    });
  });

  afterAll(() => {
    vi.useRealTimers();
  });

  /** The shared contract, asserted identically for all three stages. */
  function assertQuotaSkipRecorded(scanner: string) {
    const entry = entryFor(scanner);
    expect(entry, `${scanner} left no entry in scanners_executed`).toBeDefined();
    expect(entry!.success).toBe(false);
    expect(entry!.skipped).toBe(true);

    // Reused vocabulary (see `quotaLatchSkipRecord`), and it MUST be a gap — a
    // quota outage that produced a clean-looking score would be the whole failure
    // mode this codebase keeps closing.
    expect(entry!.skipReason).toBe('llm_budget_exhausted');
    expect(GAP_REASONS.has(entry!.skipReason as never)).toBe(true);

    // The hint has to make the reuse safe: an operator must not read
    // `llm_budget_exhausted` and go raise the per-scan token ceiling.
    expect(entry!.skipHint).toContain('quota latch');
    expect(entry!.skipHint).toContain('REQ-SB-SEC-027');
    expect(entry!.skipHint).toContain('LLM_SCAN_MAX_TOTAL_TOKENS will not help');
    expect(entry!.skipHint).toContain(new Date(clock + COOLDOWN_MS).toISOString());
    expect(entry!.skipHint).toContain('not dispatched');

    // Genuinely zero: nothing ran. Contrast the stage-deadline suite, where a zero
    // would be the missing measurement rather than the real one.
    expect(entry!.duration).toBe(0);
  }

  // ── (b) a latched process records skips and spawns nothing ──────────────────

  it('records a loud skip for all three stages and calls NONE of them', async () => {
    latchQuotaExhausted(null);

    const result = await runJob();

    // THE ACCEPTANCE CRITERION. Before the queue-side check every one of these was
    // called on every subsequent job, each re-walking the four-request ladder.
    expect(mockRunTriageStage).not.toHaveBeenCalled();
    expect(mockVerifyTopFindingsForScan).not.toHaveBeenCalled();
    expect(mockGenerateCandidatePatches).not.toHaveBeenCalled();

    // The scan still completes. A quota outage degrades the LLM stages; it does not
    // fail the job or lose the other 70-odd analyzers' findings.
    expect(result).toEqual({ score: 900, findingsCount: 0 });
    expect(executedSql().some((s) => s.includes("status = 'completed'"))).toBe(true);

    assertQuotaSkipRecorded('llm-triage');
    assertQuotaSkipRecorded('llm-verifier');
    assertQuotaSkipRecorded('llm-patch');
  });

  it('llm-patch APPENDS its quota skip — it runs after the scans row is written', async () => {
    latchQuotaExhausted(null);

    await runJob();

    // This stage's record can only reach the column through the `|| jsonb` append;
    // pushing it into `results` would write it nowhere.
    const appends = executedSql().filter((s) => s.includes('scanners_executed =')
      && s.includes("COALESCE(scanners_executed, '[]'::jsonb)"));
    expect(appends.length, 'the latched path issued no append').toBe(1);
    expect(entryFor('llm-patch')!.skipReason).toBe('llm_budget_exhausted');
  });

  it('carries the retry-after horizon into the operator-facing hint', async () => {
    latchQuotaExhausted(90_000);

    await runJob();

    const hint = entryFor('llm-triage')!.skipHint!;
    expect(hint).toContain(new Date(clock + 90_000).toISOString());
    expect(hint).toContain("provider's retry-after header");
  });

  // ── (c) the latch expires and the stages run again ──────────────────────────

  it('expires after the horizon: the next job dispatches all three stages normally', async () => {
    latchQuotaExhausted(null);

    // One millisecond short of the horizon — still latched. Pins the boundary.
    vi.setSystemTime(clock + COOLDOWN_MS - 1);
    await runJob();
    expect(mockRunTriageStage).not.toHaveBeenCalled();

    vi.clearAllMocks();
    mockDbExecute.mockResolvedValue({ rows: [{}] });
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: [], codeAnalysis: null, llmBudget: null,
    });
    mockCalculateQualityScore.mockReturnValue({
      score: 900, qualityLevel: 'excellent',
      coverage: {
        evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
        gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false,
        scoreBeforeCeiling: 900, explanation: 'Full coverage.',
      },
    });
    mockRunTriageStage.mockResolvedValue({
      triaged: 0, duplicates: 0, falsePositives: 0, recalibrated: 0,
      indeterminate: 0, failedVotes: 0, unattemptedVotes: 0, unvoted: 0,
      coverage: cleanCoverage('llm-triage'),
    });
    mockVerifyTopFindingsForScan.mockResolvedValue({
      verified: 0, attempted: 0, failed: 0, failures: [],
      coverage: cleanCoverage('llm-verifier'),
    });
    mockGenerateCandidatePatches.mockResolvedValue({
      generated: 0, noPatchProposed: 0, failed: 0, unattempted: 0, failures: [],
      coverage: cleanCoverage('llm-patch'),
    });

    // The horizon passes. Nothing was reset — the clock alone released it.
    vi.setSystemTime(clock + COOLDOWN_MS);
    await runJob();

    expect(mockRunTriageStage).toHaveBeenCalledTimes(1);
    expect(mockVerifyTopFindingsForScan).toHaveBeenCalledTimes(1);
    expect(mockGenerateCandidatePatches).toHaveBeenCalledTimes(1);

    for (const scanner of ['llm-triage', 'llm-verifier', 'llm-patch']) {
      const entry = entryFor(scanner);
      expect(entry!.skipped).toBe(false);
      expect(entry!.skipReason).toBeNull();
    }
  });

  // ── the negative control ────────────────────────────────────────────────────

  it('an UNLATCHED process is untouched: all three stages run and record cleanly', async () => {
    await runJob();

    expect(mockRunTriageStage).toHaveBeenCalledTimes(1);
    expect(mockVerifyTopFindingsForScan).toHaveBeenCalledTimes(1);
    expect(mockGenerateCandidatePatches).toHaveBeenCalledTimes(1);

    for (const scanner of ['llm-triage', 'llm-verifier', 'llm-patch']) {
      const entry = entryFor(scanner);
      expect(entry, `${scanner} left no entry`).toBeDefined();
      expect(entry!.success).toBe(true);
      expect(entry!.skipReason).toBeNull();
      expect(entry!.duration).toBe(3);
    }
  });
});
