/**
 * NFR-SB-P002 / operator ruling Q8 (docs/operator-decisions-2026-08-07.md:118-121)
 * — the per-analyzer wall clock COVERS the three post-pipeline LLM stages.
 *
 * WHAT THIS PINS, AND WHY IT IS A SEPARATE FILE
 *
 * `scan.queue.test.ts` mocks `llmVerifyEnabled: false` at module scope, so none of
 * these three stages is reachable from it — every assertion about them would pass
 * vacuously. This file mocks the same module with the gate OPEN and tiny wall-clock
 * ceilings, which is the only configuration in which the ceilings are observable.
 *
 * THE DEFECT. `runTriageStage`, `verifyTopFindingsForScan` and
 * `generateCandidatePatches` were bare `await`s. The only ceilings above them were
 * PER-CALL (`CLAUDE_BRIDGE_TIMEOUT_MS`, 180s; the verifier's own 30s
 * `AbortSignal.timeout`), and a stage fans out over N findings — triage over
 * `LLM_TRIAGE_MAX_FINDINGS × LLM_TRIAGE_VOTES` = 60 calls. A hung stage held the
 * BullMQ job forever, and the two escape catches that existed recorded
 * `duration: 0`, so a stage that hung for twenty minutes and then threw reported
 * zero wall clock. The third (llm-patch) recorded nothing at all.
 *
 * Each stage is induced to HANG — a promise that never settles, which is the shape
 * a wedged transport actually has and the shape no amount of internal error
 * handling inside the stage can report on. A timer alone would not do: the point is
 * that the queue must not need the stage's cooperation to give up on it.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

// ── Mocks (hoisted before imports) ─────────────────────────────

/**
 * Ceilings small enough to keep the suite fast, large enough that a machine under
 * load cannot mistake ordinary scheduling jitter for the deadline firing. The
 * production defaults are 720000 (env.ts) — the same magnitude as
 * `SCANNER_TIMEOUT_MS`, per Q8.
 */
// `vi.hoisted` because `vi.mock`'s factory is hoisted above ordinary top-level
// consts and would otherwise read this in its temporal dead zone.
const { CEILING_MS } = vi.hoisted(() => ({ CEILING_MS: 40 }));

vi.mock('../../config/env.js', () => ({
  env: {
    N8N_ENABLED: false,
    N8N_WEBHOOK_BASE: 'http://n8n:5678/webhook',
    N8N_API_KEY: '',
    PORT: 4000,
    CLAUDE_BRIDGE_URL: '',
    ANTHROPIC_API_KEY: '',
    LLM_TRIAGE_MAX_WALL_MS: CEILING_MS,
    LLM_VERIFY_MAX_WALL_MS: CEILING_MS,
    LLM_PATCH_MAX_WALL_MS: CEILING_MS,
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
// importOriginal, as in scan.queue.test.ts: the real GAP_REASONS table must classify
// the timeout record, otherwise this suite would prove only that a string was
// written, not that the skip is treated as a coverage gap.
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

// ── The three stages under a wall clock ────────────────────────

/** A promise that never settles — the induced hang. */
const HANGS = () => new Promise<never>(() => {});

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

import { createScanWorker, StageDeadlineError } from './scan.queue.js';
import { GAP_REASONS } from '../assurance/quality-score.js';

// ── Helpers ────────────────────────────────────────────────────

/** Drive the captured job processor for one job to completion. */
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
 * `|| jsonb` append, which runs after that row is written. Read out of the bound
 * PARAMETERS rather than the SQL text — that is where the value really goes, and
 * asserting on it is what proves the record reached the column.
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

/** SQL text of every statement the job issued. */
const executedSql = () =>
  mockDbExecute.mock.calls.map((c) => ((c[0] as { strings?: string[] }).strings ?? []).join('?'));

// ── Tests ──────────────────────────────────────────────────────

describe('NFR-SB-P002 / Q8 — post-pipeline LLM stages run under a wall clock', () => {
  beforeEach(() => {
    vi.clearAllMocks();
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
    // Every stage healthy by default; each test hangs exactly one.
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

  /**
   * The shared contract, asserted identically for all three stages: the job
   * finishes, the skip is persisted in the reused `llm_stage_error` vocabulary, the
   * hint names the ceiling and the env var that moves it, and the recorded duration
   * is the MEASURED wall clock rather than the 0 these catches used to hardcode.
   */
  function assertTimeoutRecorded(scanner: string, envVar: string) {
    const entry = entryFor(scanner);
    expect(entry, `${scanner} left no entry in scanners_executed`).toBeDefined();
    expect(entry!.success).toBe(false);
    expect(entry!.skipped).toBe(true);

    // Reused vocabulary, not a sixth `llm_*` member — and it must be a GAP, so the
    // timeout drops coverage instead of passing as a clean stage.
    expect(entry!.skipReason).toBe('llm_stage_error');
    expect(GAP_REASONS.has(entry!.skipReason as never)).toBe(true);

    // A timed-out stage must be distinguishable from a stage that threw, or the
    // operator is sent to debug the transport when the answer is the ceiling.
    expect(entry!.skipHint).toContain('wall-clock ceiling');
    expect(entry!.skipHint).toContain(envVar);
    expect(entry!.error).toContain('exceeded its');

    // THE MEASUREMENT Q8 IS ABOUT. `duration: 0` was the shipped value on this
    // path, so a stage that hung for twenty minutes reported no wall clock at all.
    // The floor carries a few ms of tolerance because node's timer wheel can fire
    // marginally before `Date.now()` has advanced by the full budget (measured: 39
    // for a 40ms ceiling) — it is a different clock read, not a shorter wait. The
    // property under test is that this number is a MEASUREMENT of how long the
    // stage was given, which 0 is not.
    expect(entry!.duration).toBeGreaterThanOrEqual(CEILING_MS - 5);
    expect(entry!.duration).toBeLessThan(CEILING_MS + 4000);
  }

  it('llm-triage: a hung stage is abandoned at the ceiling and the scan still completes', async () => {
    mockRunTriageStage.mockImplementation(HANGS);

    const result = await runJob();

    // Completes rather than hangs — this await is itself the assertion; before the
    // race it never returned.
    expect(result).toEqual({ score: 900, findingsCount: 0 });
    expect(executedSql().some((s) => s.includes("status = 'completed'"))).toBe(true);
    assertTimeoutRecorded('llm-triage', 'LLM_TRIAGE_MAX_WALL_MS');

    // The stages after it still ran: one hung stage must not silently eat the rest.
    expect(entryFor('llm-verifier')?.skipReason).toBeNull();
    expect(entryFor('llm-patch')?.skipReason).toBeNull();
  });

  it('llm-verifier: a hung stage is abandoned at the ceiling and the scan still completes', async () => {
    mockVerifyTopFindingsForScan.mockImplementation(HANGS);

    const result = await runJob();

    expect(result).toEqual({ score: 900, findingsCount: 0 });
    expect(executedSql().some((s) => s.includes("status = 'completed'"))).toBe(true);
    assertTimeoutRecorded('llm-verifier', 'LLM_VERIFY_MAX_WALL_MS');
    expect(entryFor('llm-triage')?.skipReason).toBeNull();
  });

  it('llm-patch: a hung stage is abandoned at the ceiling and APPENDS its skip', async () => {
    mockGenerateCandidatePatches.mockImplementation(HANGS);

    const result = await runJob();

    expect(result).toEqual({ score: 900, findingsCount: 0 });
    // This stage runs after the scans row is written, so its record can only reach
    // the column through the append. Its catch previously wrote nothing at all.
    assertTimeoutRecorded('llm-patch', 'LLM_PATCH_MAX_WALL_MS');
    const appends = executedSql().filter((s) => s.includes('scanners_executed =')
      && s.includes("COALESCE(scanners_executed, '[]'::jsonb)"));
    expect(appends.length, 'the failure path issued no append').toBe(1);
  });

  it('all three hung at once: the job still returns, with three recorded gaps', async () => {
    mockRunTriageStage.mockImplementation(HANGS);
    mockVerifyTopFindingsForScan.mockImplementation(HANGS);
    mockGenerateCandidatePatches.mockImplementation(HANGS);

    const result = await runJob();

    expect(result).toEqual({ score: 900, findingsCount: 0 });
    assertTimeoutRecorded('llm-triage', 'LLM_TRIAGE_MAX_WALL_MS');
    assertTimeoutRecorded('llm-verifier', 'LLM_VERIFY_MAX_WALL_MS');
    assertTimeoutRecorded('llm-patch', 'LLM_PATCH_MAX_WALL_MS');
  });

  it('a stage that throws is still reported as a throw, not as a timeout', async () => {
    // The timeout must not swallow the pre-existing INC-D failure path: same
    // skipReason, DIFFERENT hint, and a real elapsed time rather than 0.
    mockRunTriageStage.mockRejectedValue(new Error('triage exploded'));

    await runJob();

    const entry = entryFor('llm-triage');
    expect(entry!.skipReason).toBe('llm_stage_error');
    expect(entry!.skipHint).toContain('threw out of its own error handling');
    expect(entry!.skipHint).not.toContain('wall-clock ceiling');
    expect(entry!.error).toContain('triage exploded');
    expect(entry!.duration).toBeGreaterThanOrEqual(0);
  });

  it('a healthy stage is untouched by the ceiling', async () => {
    await runJob();

    for (const scanner of ['llm-triage', 'llm-verifier', 'llm-patch']) {
      const entry = entryFor(scanner);
      expect(entry, `${scanner} left no entry`).toBeDefined();
      expect(entry!.success).toBe(true);
      expect(entry!.skipped).toBe(false);
      expect(entry!.skipReason).toBeNull();
      // The stage's own measured duration, not the ceiling's.
      expect(entry!.duration).toBe(3);
    }
  });

  it('StageDeadlineError names the stage and the ceiling it blew', () => {
    // The message is persisted into `scanners_executed.error` and travels into
    // reports, so its content is a contract, not a debug string.
    const err = new StageDeadlineError('llm-triage', 720000);
    expect(err.stage).toBe('llm-triage');
    expect(err.budgetMs).toBe(720000);
    expect(err.message).toBe('llm-triage exceeded its 720000ms stage wall-clock ceiling');
  });
});
