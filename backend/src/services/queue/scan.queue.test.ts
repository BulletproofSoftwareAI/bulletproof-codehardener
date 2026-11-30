import { describe, it, expect, vi, beforeEach } from 'vitest';

// ── Mocks (hoisted before imports) ─────────────────────────────

vi.mock('../../config/env.js', () => ({
  env: {
    N8N_ENABLED: false,
    N8N_WEBHOOK_BASE: 'http://n8n:5678/webhook',
    N8N_API_KEY: '',
    PORT: 4000,
  },
  redisUrl: 'redis://localhost:6379',
  llmVerifyEnabled: false,
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: {
    execute: (...args: unknown[]) => mockDbExecute(...args),
  },
}));

vi.mock('drizzle-orm', async () => ({
  // INC-H: models drizzle's real splicing of nested SQL fragments. See the
  // helper's header for why the previous flat mock became wrong.
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

// Declared as real classes rather than vi.fn().mockImplementation(...):
// vitest 4 no longer treats a plain mock function returning an object as
// constructible, so `new Queue(...)` in scan.queue.ts threw
// "TypeError: ... is not a constructor" under the old form.
vi.mock('bullmq', () => {
  class MockQueue {
    add = vi.fn().mockResolvedValue({ id: 'job-1' });
    getWaitingCount = vi.fn().mockResolvedValue(0);
    getActiveCount = vi.fn().mockResolvedValue(0);
    getCompletedCount = vi.fn().mockResolvedValue(0);
    getFailedCount = vi.fn().mockResolvedValue(0);
  }
  class MockWorker {
    // Additive: capture the processor so the job body can be driven directly. The
    // existing `worker.on` assertions are unaffected.
    processor: (job: unknown) => Promise<unknown>;
    constructor(_name: string, processor: (job: unknown) => Promise<unknown>) {
      this.processor = processor;
    }
    on = vi.fn();
  }
  class MockJob {}
  class UnrecoverableError extends Error {
    constructor(message?: string) {
      super(message);
      this.name = 'UnrecoverableError';
    }
  }
  return { Queue: MockQueue, Worker: MockWorker, Job: MockJob, UnrecoverableError };
});

const mockRunScanPipeline = vi.fn();
vi.mock('../scanners/pipeline.js', () => ({
  runScanPipeline: (...args: unknown[]) => mockRunScanPipeline(...args),
}));

const mockCalculateQualityScore = vi.fn();
// `importOriginal` rather than a bare factory: INC-E's `toAttestedAnalyzers`
// classifies analyzers with the REAL `classifyScannerEntry` / `GAP_REASONS`
// tables, and stubbing them would let the predicate's classification agree with
// a mock instead of with the rule that ceilings the score. Only the scorer
// itself is replaced.
vi.mock('../assurance/quality-score.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../assurance/quality-score.js')>()),
  calculateQualityScore: (...args: unknown[]) => mockCalculateQualityScore(...args),
}));

const mockCreateScanAttestation = vi.fn();
const mockSignAttestation = vi.fn();
const mockStoreAttestation = vi.fn();
vi.mock('../assurance/attestation.js', () => ({
  createScanAttestation: (...args: unknown[]) => mockCreateScanAttestation(...args),
  signAttestation: (...args: unknown[]) => mockSignAttestation(...args),
  storeAttestation: (...args: unknown[]) => mockStoreAttestation(...args),
}));

vi.mock('../defectdojo/index.js', () => ({
  importScanToDefectDojo: vi.fn().mockResolvedValue(null),
}));

const mockTranslateFinding = vi.fn();
vi.mock('../translator/plain-language.js', () => ({
  translateFinding: (...args: unknown[]) => mockTranslateFinding(...args),
}));

const mockGenerateFixDescription = vi.fn();
vi.mock('../scanners/remediation.js', () => ({
  generateFixDescription: (...args: unknown[]) => mockGenerateFixDescription(...args),
}));

vi.mock('../../controllers/suppressions.controller.js', () => ({
  applySuppressions: vi.fn().mockResolvedValue(0),
}));

const mockGetFrameworkSuppressions = vi.fn();
const mockApplyFrameworkSuppressions = vi.fn();
vi.mock('../scanners/framework-suppressions.js', () => ({
  getFrameworkSuppressions: (...args: unknown[]) => mockGetFrameworkSuppressions(...args),
  readTargetNpmDependencies: vi.fn().mockResolvedValue(null),
  applyFrameworkSuppressions: (...args: unknown[]) => mockApplyFrameworkSuppressions(...args),
}));

const mockBuildReachabilityMap = vi.fn();
vi.mock('../scanners/reachability.js', () => ({
  buildReachabilityMap: (...args: unknown[]) => mockBuildReachabilityMap(...args),
}));

const mockEnrichFinding = vi.fn();
const mockShouldAutoSuppress = vi.fn();
const mockHasNoConfirmedExploits = vi.fn();
vi.mock('../scanners/finding-enrichment.js', () => ({
  enrichFinding: (...args: unknown[]) => mockEnrichFinding(...args),
  shouldAutoSuppress: (...args: unknown[]) => mockShouldAutoSuppress(...args),
  hasNoConfirmedExploits: (...args: unknown[]) => mockHasNoConfirmedExploits(...args),
}));

vi.mock('../scanners/llm-verifier.js', () => ({
  // INC-D: the stage returns a VerifierStageResult, not a count. Resolving a bare
  // `0` here is a TYPE ERROR under tsconfig.test.json even though this file never
  // invokes the real processor and so never failed at runtime — which is exactly
  // the drift class INC-B's test type-check gate was added to catch.
  verifyTopFindingsForScan: vi.fn().mockResolvedValue({
    verified: 0,
    attempted: 0,
    failed: 0,
    failures: [],
    coverage: {
      scanner: 'llm-verifier', success: true, findings: [], duration: 0,
      skipped: true, skipReason: 'no_verifiable_findings',
    },
  }),
}));

// ── Imports (after mocks) ──────────────────────────────────────

import {
  batchGetPriorDismissedStatuses,
  findingFingerprint,
  addScanJob,
  getQueueStats,
  createScanWorker,
  describeScanFailure,
  isNonRetryableScanFailure,
  computeQualityBonuses,
  terminalVerdictForUnassessedScan,
} from './scan.queue.js';
import { ScanTargetError } from '../scanners/scan-target.js';

// ── Helpers ────────────────────────────────────────────────────

function makeFinding(overrides: Record<string, unknown> = {}) {
  return {
    ruleId: 'B101',
    title: 'Use of assert',
    description: 'Assert used for security check',
    severity: 'medium' as const,
    filePath: 'app.py',
    lineNumber: 10,
    columnNumber: null,
    codeSnippet: 'assert user.is_admin',
    cweId: 'CWE-703',
    owaspCategory: null,
    fixAvailable: false,
    fixDescription: null,
    metadata: {},
    ...overrides,
  };
}

function makeScannerResult(overrides: Record<string, unknown> = {}) {
  return {
    scanner: 'bandit',
    success: true,
    skipped: false,
    skipReason: null,
    skipHint: null,
    findings: [] as ReturnType<typeof makeFinding>[],
    duration: 1500,
    rawOutput: '{}',
    error: null,
    evidence: null,
    ...overrides,
  };
}

// ── Tests ──────────────────────────────────────────────────────

describe('scan.queue - findingFingerprint', () => {
  it('builds fingerprint from scanner, ruleId, and filePath', () => {
    const fp = findingFingerprint('bandit', 'B101', 'app.py');
    expect(fp).toBe('bandit:B101:app.py');
  });

  it('returns null when both ruleId and filePath are null', () => {
    const fp = findingFingerprint('bandit', null, null);
    expect(fp).toBeNull();
  });

  it('handles null ruleId with non-null filePath', () => {
    const fp = findingFingerprint('trivy', null, 'package.json');
    expect(fp).toBe('trivy::package.json');
  });

  it('handles non-null ruleId with null filePath', () => {
    const fp = findingFingerprint('gitleaks', 'generic-api-key', null);
    expect(fp).toBe('gitleaks:generic-api-key:');
  });

  it('handles empty strings (treated as falsy for ruleId/filePath but still constructs)', () => {
    // empty string is falsy, so same as null behavior for the ternary
    const fp = findingFingerprint('scanner', '', '');
    // ruleId='' is falsy → '' , filePath='' is falsy → ''
    expect(fp).toBeNull();
  });
});

describe('scan.queue - batchGetPriorDismissedStatuses', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns empty map when no prior dismissed findings exist', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });
    const result = await batchGetPriorDismissedStatuses('proj-1', 'scan-1');
    expect(result).toBeInstanceOf(Map);
    expect(result.size).toBe(0);
  });

  it('builds map keyed by scanner:ruleId:filePath', async () => {
    mockDbExecute.mockResolvedValueOnce({
      rows: [
        { scanner: 'bandit', rule_id: 'B101', file_path: 'app.py', status: 'false_positive' },
        { scanner: 'trivy', rule_id: 'CVE-2024-001', file_path: 'package.json', status: 'ignored' },
      ],
    });
    const result = await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    expect(result.size).toBe(2);
    expect(result.get('bandit:B101:app.py')?.[0]?.status).toBe('false_positive');
    expect(result.get('trivy:CVE-2024-001:package.json')?.[0]?.status).toBe('ignored');
  });

  it('handles null rule_id and file_path in rows', async () => {
    mockDbExecute.mockResolvedValueOnce({
      rows: [
        { scanner: 'gitleaks', rule_id: null, file_path: null, status: 'deferred' },
      ],
    });
    const result = await batchGetPriorDismissedStatuses('proj-1', 'scan-3');
    expect(result.size).toBe(1);
    expect(result.get('gitleaks::')?.[0]?.status).toBe('deferred');
  });

  it('includes all dismissed statuses (ignored, false_positive, fixed, deferred)', async () => {
    mockDbExecute.mockResolvedValueOnce({
      rows: [
        { scanner: 's1', rule_id: 'r1', file_path: 'f1', status: 'ignored' },
        { scanner: 's2', rule_id: 'r2', file_path: 'f2', status: 'false_positive' },
        { scanner: 's3', rule_id: 'r3', file_path: 'f3', status: 'fixed' },
        { scanner: 's4', rule_id: 'r4', file_path: 'f4', status: 'deferred' },
      ],
    });
    const result = await batchGetPriorDismissedStatuses('proj-1', 'scan-4');
    expect(result.size).toBe(4);
    expect(result.get('s1:r1:f1')?.[0]?.status).toBe('ignored');
    expect(result.get('s2:r2:f2')?.[0]?.status).toBe('false_positive');
    expect(result.get('s3:r3:f3')?.[0]?.status).toBe('fixed');
    expect(result.get('s4:r4:f4')?.[0]?.status).toBe('deferred');
  });
});

describe('scan.queue - addScanJob', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('adds job to queue and returns job object', async () => {
    const data = {
      scanId: 'scan-100',
      projectId: 'proj-1',
      userId: 'user-1',
      profile: 'standard',
      branch: 'main',
      scanners: ['bandit', 'trivy'],
    };
    const job = await addScanJob(data);
    expect(job).toBeDefined();
    expect(job.id).toBe('job-1');
  });
});

describe('scan.queue - getQueueStats', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns queue statistics', async () => {
    const stats = await getQueueStats();
    expect(stats).toEqual({
      waiting: 0,
      active: 0,
      completed: 0,
      failed: 0,
    });
  });
});

describe('scan.queue - createScanWorker', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('creates a worker and attaches event listeners', () => {
    const worker = createScanWorker();
    expect(worker).toBeDefined();
    expect(worker.on).toBeDefined();
    // Worker constructor is called, events are attached
    expect(worker.on).toHaveBeenCalledWith('completed', expect.any(Function));
    expect(worker.on).toHaveBeenCalledWith('failed', expect.any(Function));
    expect(worker.on).toHaveBeenCalledWith('error', expect.any(Function));
  });
});

describe('PRD §10 item 1 — a scan that cannot reach its code fails loudly', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Several statements on the success path read scalar columns straight off
    // rows[0]; one empty row satisfies all of them (every field reads as undefined
    // and falls through to its own default).
    mockDbExecute.mockResolvedValue({ rows: [{}] });
  });

  /** Drive the captured job processor for one job. */
  async function runJob(): Promise<unknown> {
    const worker = createScanWorker() as unknown as {
      processor: (job: unknown) => Promise<unknown>;
    };
    return worker
      .processor({ id: 'job-1', data: { scanId: 'scan-1', projectId: 'proj-1', branch: 'main' } })
      .catch((e: unknown) => e);
  }

  /** All SQL fragments the worker executed, joined per statement. */
  function executedSql(): string[] {
    return mockDbExecute.mock.calls.map((c) => {
      const stmt = c[0] as { strings?: string[] };
      return (stmt.strings ?? []).join('?');
    });
  }

  it('writes status=failed WITH a populated error_message, and does not retry bad input', async () => {
    const err = new ScanTargetError('invalid_branch', 'Invalid branch name: "--upload-pack=id"');
    mockRunScanPipeline.mockRejectedValue(err);

    const thrown = await runJob();

    const failUpdate = executedSql().find((s) => s.includes("status = 'failed'"));
    expect(failUpdate, 'no failure UPDATE was issued').toBeDefined();
    // The defect this guards: a `failed` row with a null error_message tells an
    // operator nothing about WHY a scan never reached its code.
    expect(failUpdate).toContain('error_message');

    const values = mockDbExecute.mock.calls
      .map((c) => (c[0] as { values?: unknown[] }).values ?? [])
      .find((v) => v.some((x) => typeof x === 'string' && x.includes('invalid_branch')));
    expect(values, 'reason string was not bound into the UPDATE').toBeDefined();

    // Malformed input fails identically on every attempt — retrying is pure noise.
    expect((thrown as Error).name).toBe('UnrecoverableError');
  });

  it('keeps normal retry/backoff for transient failures', async () => {
    mockRunScanPipeline.mockRejectedValue(
      new ScanTargetError('fetch_failed', 'Failed to fetch main: network down'),
    );
    const thrown = await runJob();
    // Rethrown as-is so BullMQ applies exponential backoff.
    expect(thrown).toBeInstanceOf(ScanTargetError);
    expect((thrown as Error).name).not.toBe('UnrecoverableError');
  });

  it('classifies retryability from the error taxonomy, not from message text', () => {
    expect(isNonRetryableScanFailure(new ScanTargetError('invalid_commit', 'x'))).toBe(true);
    expect(isNonRetryableScanFailure(new ScanTargetError('invalid_repo_url', 'x'))).toBe(true);
    expect(isNonRetryableScanFailure(new ScanTargetError('clone_failed', 'x'))).toBe(false);
    expect(isNonRetryableScanFailure(new ScanTargetError('verify_failed', 'x'))).toBe(false);
    expect(isNonRetryableScanFailure(new Error('anything else'))).toBe(false);
  });

  it('renders a bounded, single-line reason string', () => {
    expect(describeScanFailure(new ScanTargetError('verify_failed', 'HEAD is X but origin is Y')))
      .toBe('[verify_failed] HEAD is X but origin is Y');
    expect(describeScanFailure(new Error('line one\n  line two'))).toBe('line one line two');
    // 1000 plus the truncation marker — NECESSARILY CHANGED from `toBe(1000)` in
    // gate (e) round 9 (LOW, both models): a bare cut is byte-indistinguishable
    // from a complete reason, and truncation is recorded, never silent. Still
    // bounded; `scans.error_message` is TEXT (postgres/init.sql), so +1 fits.
    const long = describeScanFailure(new Error('z'.repeat(5000)));
    expect(long.length).toBe(1001);
    expect(long.endsWith('…')).toBe(true);
    expect(describeScanFailure(new Error('short'))).toBe('short');
    expect(describeScanFailure(undefined)).toBe('undefined');
  });

  it('persists the sha that was ACTUALLY checked out onto the completed scan row', async () => {
    const SHA = 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef';
    // `coverage` is a FIXTURE ARTEFACT gap, not a reachable production state: the
    // real `calculateQualityScore` always returns one (see INC-E's `coverage()`
    // helper below). Supplied here because REQ-SB-063's write path now reads
    // `coverageAssessment.evaluated` / `.gapCount` / etc. unconditionally when
    // persisting the completion UPDATE — this test's subject (commit_sha) is
    // unrelated to coverage, so the values themselves don't matter.
    mockCalculateQualityScore.mockReturnValue({
      score: 1000,
      qualityLevel: 'excellent',
      coverage: {
        evaluated: true, totalScanners: 0, executedCount: 0, notApplicableCount: 0,
        gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false,
        scoreBeforeCeiling: 1000, explanation: 'no scanners in this fixture',
      },
    });
    mockRunScanPipeline.mockImplementation(async (jobData: { resolvedCommitSha?: string }) => {
      // What the pipeline writes back after prepareScanTarget verifies the worktree.
      jobData.resolvedCommitSha = SHA;
      return { scannerResults: [], codeAnalysis: null, llmBudget: null };
    });

    await runJob();

    const completion = mockDbExecute.mock.calls
      .map((c) => c[0] as { strings?: string[]; values?: unknown[] })
      .find((s) => {
        const text = (s.strings ?? []).join('?');
        // Must be the UPDATE — a SELECT elsewhere also matches on the literal alone.
        return text.includes('UPDATE scans') && text.includes("status = 'completed'");
      });

    expect(completion, 'no completion UPDATE was issued').toBeDefined();
    // Without this column the record says which branch was REQUESTED and never which
    // commit was MEASURED — which is precisely what made the stale checkout invisible.
    expect((completion!.strings ?? []).join('?')).toContain('commit_sha');
    expect(completion!.values).toContain(SHA);
  });
});

describe('scan.queue - ScanJobData interface (via addScanJob)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('accepts minimal ScanJobData', async () => {
    const data = {
      scanId: 'scan-min',
      projectId: 'proj-1',
      userId: 'user-1',
      profile: 'quick',
      branch: 'main',
      scanners: ['bandit'],
    };
    // Should not throw
    const job = await addScanJob(data);
    expect(job).toBeDefined();
  });

  it('accepts ScanJobData with all optional fields', async () => {
    const data = {
      scanId: 'scan-full',
      projectId: 'proj-1',
      userId: 'user-1',
      profile: 'comprehensive',
      branch: 'develop',
      commitSha: 'abc123',
      repositoryUrl: 'https://github.com/test/repo',
      scanners: ['bandit', 'trivy', 'gitleaks'],
      options: {
        depth: 'full' as const,
        excludePatterns: ['*.test.*'],
        failThreshold: 'high',
        timeout: 600000,
        parallel: true,
        healthCheckTimeout: 5000,
        mutationScoreThreshold: 30,
      },
      targetUrl: 'http://localhost:8080',
      containerImage: 'myapp:latest',
      openapiSpecPath: '/api/openapi.json',
    };
    const job = await addScanJob(data);
    expect(job).toBeDefined();
  });
});

describe('scan.queue - findings deduplication logic', () => {
  // These test the dedup key construction logic indirectly through findingFingerprint
  it('dedup key includes scanner, ruleId, title, filePath, lineNumber', () => {
    // The in-memory dedup key pattern used in the worker is:
    // `${result.scanner}:${finding.ruleId}:${finding.title}:${finding.filePath ?? ''}:${finding.lineNumber ?? ''}`
    // We verify the building blocks via findingFingerprint for the DB-level dedup
    const fp1 = findingFingerprint('bandit', 'B101', 'app.py');
    const fp2 = findingFingerprint('bandit', 'B101', 'other.py');
    expect(fp1).not.toBe(fp2);
  });

  it('same scanner+rule but different files produce different fingerprints', () => {
    const fp1 = findingFingerprint('trivy', 'CVE-2024-001', 'package.json');
    const fp2 = findingFingerprint('trivy', 'CVE-2024-001', 'go.sum');
    expect(fp1).not.toBe(fp2);
  });
});

describe('scan.queue - findings_count JSONB structure', () => {
  // The findings_count stored in the scans table should have the shape:
  // { critical, high, medium, low, info, total, raw: { critical, high, medium, low, info, total } }
  // We test this by verifying the structure is constructed correctly

  it('findings_count has both open-only and raw sub-objects', () => {
    const totalFindings = { critical: 1, high: 2, medium: 3, low: 4, info: 5, total: 15 };
    const rawFindings = { critical: 2, high: 3, medium: 5, low: 6, info: 5, total: 21 };

    const findingsCount = { ...totalFindings, raw: rawFindings };

    expect(findingsCount.critical).toBe(1);
    expect(findingsCount.total).toBe(15);
    expect(findingsCount.raw.critical).toBe(2);
    expect(findingsCount.raw.total).toBe(21);
  });

  it('raw counts >= open-only counts (suppressions reduce open count)', () => {
    const totalFindings = { critical: 0, high: 1, medium: 2, low: 3, info: 0, total: 6 };
    const rawFindings = { critical: 1, high: 2, medium: 4, low: 5, info: 0, total: 12 };

    expect(rawFindings.total).toBeGreaterThanOrEqual(totalFindings.total);
    expect(rawFindings.critical).toBeGreaterThanOrEqual(totalFindings.critical);
    expect(rawFindings.high).toBeGreaterThanOrEqual(totalFindings.high);
    expect(rawFindings.medium).toBeGreaterThanOrEqual(totalFindings.medium);
    expect(rawFindings.low).toBeGreaterThanOrEqual(totalFindings.low);
  });
});

describe('scan.queue - quality score edge cases', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  // REQ-SB-023. These three arms used to declare local `let score` / `let
  // qualityLevel` variables, re-implement the worker's guard against them, and
  // assert their own copy — three green tests that could not have caught the
  // guard being deleted, because they never reached it. They now call the
  // exported production rule (same reason computeQualityBonuses was extracted).
  //
  // And the rule they assert has changed: the SCORE is no longer zeroed. Operator
  // ruling Q2 (docs/operator-decisions-2026-08-07.md:59-61) — a hard FAIL is "a
  // terminal qualityLevel, plus a non-zero CI exit code. NOT score 0. Score
  // carries trend data; zeroing it destroys the history that makes the signal
  // useful."
  //
  // The verdict MAPPING has since moved too — operator ruling Q22, RATIFIED
  // 2026-08-17 (docs/operator-decisions-2026-08-17.md:30-35). All three terminal
  // branches now yield `unknown`. `critical` is a graded band and asserts a
  // measurement; none of these three scans took one.
  //
  // ── THESE FIXTURES ARE NOT THE PRODUCTION SHAPE (CISO B1, 2026-08-17) ───────
  // Every array below is analyzer-only. `runScanPipeline` also appends a
  // `_file_inventory` audit pseudo-row, and it was that row — `success: true`,
  // no `skipped` key — that satisfied the predicate on every real run and made
  // Q22 a control that could never fire. These arms stayed GREEN throughout,
  // because they assert the behaviour of an input the product never produces.
  // That is the `sso_sessions.updated_at` failure mode CLAUDE.md records: the
  // mock is the world.
  //
  // They are KEPT, as unit assertions about the predicate itself, and they are
  // deliberately NOT patched with a hand-written pseudo-row literal — a literal
  // drifts silently the next time `fileInventoryAuditRow` changes. The
  // production-shape arms live in
  // `src/services/assurance/coverage-skip-monotonicity.test.ts`
  // ("CISO B1 — Q22 against the PRODUCTION results shape"), and they build their
  // input by CALLING the real `fileInventoryAuditRow`. Add production-shape
  // coverage THERE, not here.
  it('no scanners at all yields the terminal verdict `unknown`', () => {
    expect(terminalVerdictForUnassessedScan([])).toBe('unknown');
  });

  it('every scanner skipped yields the terminal verdict `unknown`', () => {
    const results = [
      makeScannerResult({ skipped: true, success: true }),
      makeScannerResult({ scanner: 'trivy', skipped: true, success: true }),
    ];
    expect(terminalVerdictForUnassessedScan(results as never)).toBe('unknown');
  });

  it('every scanner failed yields the terminal verdict `unknown`, not the graded band `critical`', () => {
    // Q22. A crashed analyzer produced no reading. Reporting `critical` claimed a
    // reading — "we looked and it is terrible" — for a scan that looked at nothing.
    const results = [
      makeScannerResult({ success: false, error: 'timeout' }),
      makeScannerResult({ scanner: 'trivy', success: false, error: 'crash' }),
    ];
    expect(terminalVerdictForUnassessedScan(results as never)).toBe('unknown');
    expect(terminalVerdictForUnassessedScan(results as never)).not.toBe('critical');
  });

  it('one assessed analyzer is enough to keep the scorer\'s graded verdict', () => {
    // The all-or-nothing edge, asserted from the other side: k = n-1 skips is no
    // longer free (coverageGapPenalty prices it) and no longer terminal.
    const results = [
      makeScannerResult({}),
      makeScannerResult({ scanner: 'trivy', skipped: true, success: true }),
    ];
    expect(terminalVerdictForUnassessedScan(results as never)).toBeNull();
  });
});

/**
 * REQ-SB-029 — "test per bonus", against PRODUCTION rules.
 *
 * The previous version of this block re-implemented every rule inline and
 * asserted its own copy — one arm was literally `expect(3 >= 2)`. It passed
 * with the worker's gating deleted, because nothing here ever called the
 * worker's code. The rules now live in the exported `computeQualityBonuses`
 * (extracted 2026-08-14, wave 5), and every arm below calls it.
 *
 * Each bonus gets the REQ-SB-029 pair: granted when its analyzer ran and
 * substantiates it, and — the half the requirement exists for — WITHHELD when
 * that analyzer was skipped or absent. A skipped analyzer must never default
 * into a bonus.
 */
describe('scan.queue - computeQualityBonuses (REQ-SB-029, per bonus)', () => {
  const bonusesOf = (
    results: ReturnType<typeof makeScannerResult>[],
    profileCount = 1,
    enrichment: Map<string, never> = new Map<string, never>(),
  ) => computeQualityBonuses(results as never, profileCount, enrichment as never);

  it('hasSbom: syft ran → true; syft skipped → false', () => {
    expect(bonusesOf([makeScannerResult({ scanner: 'syft' })]).hasSbom).toBe(true);
    expect(bonusesOf([makeScannerResult({ scanner: 'syft', skipped: true })]).hasSbom).toBe(false);
    expect(bonusesOf([]).hasSbom).toBe(false);
  });

  it('hasSignedAttestation is NEVER granted from scan results alone', () => {
    // Granted only post-signing with coverage substantiation (the worker's
    // attestation site) — a result set cannot produce it.
    expect(bonusesOf([makeScannerResult({ scanner: 'syft' })]).hasSignedAttestation).toBe(false);
  });

  it('cleanSecrets: gitleaks clean → true; with findings → false; skipped → false', () => {
    expect(bonusesOf([makeScannerResult({ scanner: 'gitleaks' })]).cleanSecrets).toBe(true);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'gitleaks', findings: [makeFinding({ title: 'Leaked API key' })] }),
    ]).cleanSecrets).toBe(false);
    expect(bonusesOf([makeScannerResult({ scanner: 'gitleaks', skipped: true })]).cleanSecrets).toBe(false);
  });

  it('cleanIac: checkov clean → true; skipped → false', () => {
    expect(bonusesOf([makeScannerResult({ scanner: 'checkov' })]).cleanIac).toBe(true);
    expect(bonusesOf([makeScannerResult({ scanner: 'checkov', skipped: true })]).cleanIac).toBe(false);
  });

  it('hasSupplyChainVerification: cosign or in-toto ran → true; skipped → false', () => {
    expect(bonusesOf([makeScannerResult({ scanner: 'cosign' })]).hasSupplyChainVerification).toBe(true);
    expect(bonusesOf([makeScannerResult({ scanner: 'in-toto' })]).hasSupplyChainVerification).toBe(true);
    expect(bonusesOf([makeScannerResult({ scanner: 'cosign', skipped: true })]).hasSupplyChainVerification).toBe(false);
  });

  it('multipleProfilesUsed: the production threshold, both sides', () => {
    expect(bonusesOf([], 2).multipleProfilesUsed).toBe(true);
    expect(bonusesOf([], 1).multipleProfilesUsed).toBe(false);
  });

  it('highMutationScore: evidence score decides; skipped mutation scanner → false', () => {
    expect(bonusesOf([
      makeScannerResult({ scanner: 'stryker', evidence: { configuration: 'score: 85' } }),
    ]).highMutationScore).toBe(true);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'stryker', evidence: { configuration: 'score: 42' } }),
    ]).highMutationScore).toBe(false);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'stryker', skipped: true, evidence: { configuration: 'score: 99' } }),
    ]).highMutationScore).toBe(false);
    // Behaviour pin, stated not endorsed: a mutation scanner that ran with no
    // evidence and zero findings scores as 100 → bonus granted.
    expect(bonusesOf([makeScannerResult({ scanner: 'mutmut' })]).highMutationScore).toBe(true);
  });

  it('cleanPackageValidation and cleanLicenseSnippets follow the ran-and-clean rule', () => {
    expect(bonusesOf([makeScannerResult({ scanner: 'package-validator' })]).cleanPackageValidation).toBe(true);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'package-validator', findings: [makeFinding()] }),
    ]).cleanPackageValidation).toBe(false);
    expect(bonusesOf([makeScannerResult({ scanner: 'scancode' })]).cleanLicenseSnippets).toBe(true);
    expect(bonusesOf([makeScannerResult({ scanner: 'scancode', skipped: true })]).cleanLicenseSnippets).toBe(false);
  });

  it('noConfirmedExploits: requires enrichment to have RUN — an empty map is not evidence', () => {
    // `hasNoConfirmedExploits` is mocked in this suite (its own semantics are
    // finding-enrichment's tests to hold); what belongs to computeQualityBonuses
    // is the `size > 0` substantiation guard, so that guard is what these arms
    // pin — including that it withholds the bonus even when the delegate would
    // grant it.
    const one = new Map([['f1', { exploitability: 'theoretical' }]]);
    mockHasNoConfirmedExploits.mockReturnValue(true);
    expect(bonusesOf([], 1, one as never).noConfirmedExploits).toBe(true);
    mockHasNoConfirmedExploits.mockReturnValue(false);
    expect(bonusesOf([], 1, one as never).noConfirmedExploits).toBe(false);
    // REQ-SB-029's core case: no enrichment ran → no bonus, not a default-true —
    // even with the delegate answering "clean".
    mockHasNoConfirmedExploits.mockReturnValue(true);
    expect(bonusesOf([], 1, new Map<string, never>()).noConfirmedExploits).toBe(false);
  });

  it('allTestsPassing: green runner → true; FAIL findings → false; runner skipped or absent → false', () => {
    expect(bonusesOf([
      makeScannerResult({ scanner: 'jest', findings: [makeFinding({ ruleId: 'JEST-PASS' })] }),
    ]).allTestsPassing).toBe(true);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'jest', findings: [makeFinding({ ruleId: 'JEST-FAIL' })] }),
    ]).allTestsPassing).toBe(false);
    expect(bonusesOf([makeScannerResult({ scanner: 'jest', skipped: true })]).allTestsPassing).toBe(false);
    expect(bonusesOf([]).allTestsPassing).toBe(false);
  });

  it('highTestCoverage: >=80 with evidence → true; below, missing evidence, or no runner → false', () => {
    expect(bonusesOf([
      makeScannerResult({ scanner: 'pytest', evidence: { configuration: 'coverage: 85' } }),
    ]).highTestCoverage).toBe(true);
    expect(bonusesOf([
      makeScannerResult({ scanner: 'pytest', evidence: { configuration: 'coverage: 61' } }),
    ]).highTestCoverage).toBe(false);
    expect(bonusesOf([makeScannerResult({ scanner: 'pytest' })]).highTestCoverage).toBe(false);
    expect(bonusesOf([]).highTestCoverage).toBe(false);
  });
});

describe('scan.queue - scannersExecuted summary', () => {
  it('builds correct scannersExecuted shape', () => {
    const results = [
      makeScannerResult({
        scanner: 'bandit',
        success: true,
        findings: [makeFinding(), makeFinding({ ruleId: 'B102' })],
        duration: 2500,
        evidence: { configuration: 'python 3.11' },
      }),
      makeScannerResult({
        scanner: 'trivy',
        success: true,
        skipped: true,
        skipReason: 'no_container_image',
        skipHint: 'Configure a container image to enable Trivy scanning',
        findings: [],
        duration: 100,
      }),
    ];

    const scannersExecuted = results.map(r => ({
      scanner: r.scanner,
      success: r.success,
      skipped: r.skipped || false,
      skipReason: r.skipReason || null,
      skipHint: r.skipHint || null,
      findings: r.findings.length,
      duration: r.duration,
      error: r.error || null,
      evidence: r.evidence || null,
    }));

    expect(scannersExecuted).toHaveLength(2);
    expect(scannersExecuted[0]).toEqual({
      scanner: 'bandit',
      success: true,
      skipped: false,
      skipReason: null,
      skipHint: null,
      findings: 2,
      duration: 2500,
      error: null,
      evidence: { configuration: 'python 3.11' },
    });
    expect(scannersExecuted[1].skipped).toBe(true);
    expect(scannersExecuted[1].skipReason).toBe('no_container_image');
  });
});

// The three 'status carry-forward' tests that stood here re-implemented the
// lookup inside the test (`priorStatus || 'open'` over a hand-built Map) and
// asserted their own copy; they exercised no production code past
// findingFingerprint. Removed 2026-11-15 with the line-aware match: the real
// match, through the worker body and the n8n route, is pinned in
// scan.queue.carry-forward.test.ts and n8n-hooks.insert-disposition.test.ts.

describe('scan.queue - DB error handling in dedup', () => {
  it('unique constraint violation (23505) is treated as duplicate', () => {
    const error = { code: '23505', message: 'duplicate key value violates unique constraint' };

    // The worker catches this error and increments inScanDuplicates
    let inScanDuplicates = 0;
    if ((error as Record<string, unknown>)?.code === '23505') {
      inScanDuplicates++;
    }

    expect(inScanDuplicates).toBe(1);
  });

  it('non-23505 DB errors are re-thrown', () => {
    const error = { code: '23502', message: 'null value in column violates not-null constraint' };

    expect(() => {
      if ((error as Record<string, unknown>)?.code === '23505') {
        // skip
      } else {
        throw error;
      }
    }).toThrow();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// INC-E — what the queue hands to the signer
// ═══════════════════════════════════════════════════════════════════════════

describe('INC-E — the queue stops flattening executed and skipped into the predicate', () => {
  /** Coverage assessment shaped like the real scorer's, with knobs. */
  function coverage(overrides: Record<string, unknown> = {}) {
    return {
      evaluated: true,
      totalScanners: 2,
      executedCount: 2,
      notApplicableCount: 0,
      gapCount: 0,
      gaps: [] as unknown[],
      ceiling: null,
      ceilingApplied: false,
      scoreBeforeCeiling: 900,
      explanation: 'Full coverage.',
      ...overrides,
    };
  }

  const SIGNED = {
    signature: 'sig', certificate: 'cert', rekorLogId: '', algorithm: 'ed25519-local',
  };

  async function runJob(opts: {
    results: unknown[];
    coverage: ReturnType<typeof coverage>;
    signed?: boolean;
    /**
     * The row `db.execute` returns. Defaults to `{}` — a row with no columns —
     * which suits the tests that do not care about consent. Tests that DO care
     * pass a realistic project row, because `{}` means "column absent", which
     * the consent gate classifies as `unknown` rather than `not_granted`.
     */
    projectRow?: Record<string, unknown>;
  }) {
    vi.clearAllMocks();
    mockDbExecute.mockResolvedValue({ rows: [opts.projectRow ?? {}] });
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: opts.results, codeAnalysis: null, llmBudget: null,
    });
    mockCalculateQualityScore.mockReturnValue({
      score: 900, qualityLevel: 'excellent', coverage: opts.coverage,
    });
    mockSignAttestation.mockResolvedValue(opts.signed === false ? null : SIGNED);
    mockCreateScanAttestation.mockResolvedValue({
      id: 'att-1', scanId: 'scan-1',
      subject: { name: 'n', digest: { sha256: 'd' } },
      predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2' },
    });

    const worker = createScanWorker() as unknown as {
      processor: (job: unknown) => Promise<unknown>;
    };
    await worker.processor({
      id: 'job-1',
      data: { scanId: 'scan-1', projectId: 'proj-1', branch: 'main', profile: 'standard' },
    });
  }

  /** The 4th argument to createScanAttestation — what actually gets signed. */
  function signedInput() {
    expect(mockCreateScanAttestation, 'createScanAttestation was never called').toHaveBeenCalled();
    return mockCreateScanAttestation.mock.calls[0][3] as Record<string, any>;
  }

  const EXECUTED = makeScannerResult({ scanner: 'bandit', success: true, skipped: false, duration: 1500 });
  const GAPPED = makeScannerResult({
    scanner: 'opengrep', success: true, skipped: true,
    skipReason: 'tool_not_installed', duration: 5,
  });

  it('REQ-SB-028: a skipped analyzer is not in the executed set', async () => {
    await runJob({ results: [EXECUTED, GAPPED], coverage: coverage() });
    const input = signedInput();

    // The defect: `scannersUsed: results.map(r => r.scanner)` put both here.
    expect('scannersUsed' in input).toBe(false);

    const executed = input.analyzers.filter((a: any) => a.outcome === 'executed');
    const notExecuted = input.analyzers.filter((a: any) => a.outcome !== 'executed');
    expect(executed.map((a: any) => a.scanner)).toEqual(['bandit']);
    expect(notExecuted.map((a: any) => a.scanner)).toEqual(['opengrep']);
  });

  it('classifies the skip with the same table that ceilinged the score', async () => {
    await runJob({ results: [EXECUTED, GAPPED], coverage: coverage() });
    const opengrep = signedInput().analyzers.find((a: any) => a.scanner === 'opengrep');
    expect(opengrep.classification).toBe('gap');
    expect(opengrep.skipReason).toBe('tool_not_installed');
  });

  it('carries the SAME coverage assessment that produced the score', async () => {
    const cov = coverage({ gapCount: 1, ceiling: 600, ceilingApplied: true, explanation: 'deep gap' });
    await runJob({ results: [EXECUTED, GAPPED], coverage: cov });
    expect(signedInput().coverage).toMatchObject({
      gapCount: 1, ceiling: 600, ceilingApplied: true, explanation: 'deep gap',
    });
  });

  it('records consent from projects.llm_analysis_enabled (REQ-SB-SEC-033)', async () => {
    // The shared `runJob` mock returns `{ rows: [{}] }` — a row with NO consent
    // key — which is a FIXTURE ARTEFACT, not a reachable state: the column is
    // `BOOLEAN NOT NULL DEFAULT FALSE` and the query selects it explicitly, so a
    // real row always carries the key. Mock a realistic row here so this test
    // asserts what it claims to assert.
    await runJob({
      results: [EXECUTED],
      coverage: coverage(),
      projectRow: { name: 'demo', llm_analysis_enabled: false },
    });
    expect(signedInput().consent).toMatchObject({
      llmAnalysis: 'not_granted',
      source: 'projects.llm_analysis_enabled',
      mechanics: 'pre-consent-record',
    });
  });

  it('says "unknown", never "not_granted", when the consent column is unreadable', async () => {
    // Operator ruling INC-H Q2 (2026-08-10). A row present with no consent key
    // — a broken splice, an aliased column, a driver change — used to classify
    // as `not_granted`: a signed CLAIM that the customer declined, when the
    // truth is that we could not read the answer, and indistinguishable from a
    // real declination forever after. It is now `unknown`/`unavailable`.
    //
    // Denial is unchanged either way; only what gets SIGNED differs.
    await runJob({ results: [EXECUTED], coverage: coverage(), projectRow: {} });
    expect(signedInput().consent).toMatchObject({
      llmAnalysis: 'unknown',
      source: 'unavailable',
      mechanics: 'pre-consent-record',
    });
  });

  it("records transport 'none' when no LLM analyzer executed", async () => {
    await runJob({ results: [EXECUTED], coverage: coverage() });
    expect(signedInput().transport.llm).toBe('none');
  });

  it('records the OBSERVED bridge transport when llm-verifier reports one', async () => {
    const verifier = makeScannerResult({
      scanner: 'llm-verifier', success: true, skipped: false, duration: 90,
      evidence: { transport: 'bridge', scanScope: 'x' },
    });
    await runJob({ results: [EXECUTED, verifier], coverage: coverage() });
    expect(signedInput().transport.llm).toBe('bridge');
    const rec = signedInput().analyzers.find((a: any) => a.scanner === 'llm-verifier');
    expect(rec.transport).toBe('bridge');
  });

  it("records transport 'unknown' — not 'api' — when an LLM analyzer ran but named no transport", async () => {
    const verifier = makeScannerResult({
      scanner: 'llm-verifier', success: true, skipped: false, duration: 90, evidence: null,
    });
    await runJob({ results: [EXECUTED, verifier], coverage: coverage() });
    expect(signedInput().transport.llm).toBe('unknown');
  });

  // ── REQ-SB-063 / INT-002 — coverage persisted durably & queryably ────────
  //
  // `scans.scanners_executed` (JSONB) is the only place coverage lived through
  // migration 025 — nothing queryable without parsing it in every consumer.
  // Migration 026 adds `coverage_assessment` (the full CoverageAssessment) plus
  // plain `coverage_evaluated`/`coverage_gap_count`/`coverage_executed_count`/
  // `coverage_total_scanners` columns. These arms pin that the completion UPDATE
  // writes them from the SAME `coverageAssessment` object already used for the
  // score and the signed attestation above (`signedInput().coverage`) — not a
  // second, independently-recomputed reading.
  function completionUpdate() {
    const call = mockDbExecute.mock.calls
      .map((c) => c[0] as { strings?: string[]; values?: unknown[] })
      .find((s) => {
        const text = (s.strings ?? []).join('?');
        return text.includes('UPDATE scans') && text.includes("status = 'completed'");
      });
    expect(call, 'no completion UPDATE was issued').toBeDefined();
    return call!;
  }

  it('writes coverage_assessment and the four plain columns into the completion UPDATE', async () => {
    const cov = coverage({
      gapCount: 1, executedCount: 1, totalScanners: 2, ceiling: 600, ceilingApplied: true,
    });
    await runJob({ results: [EXECUTED, GAPPED], coverage: cov });

    const update = completionUpdate();
    const sqlText = (update.strings ?? []).join('?');
    for (const col of [
      'coverage_assessment', 'coverage_evaluated', 'coverage_gap_count',
      'coverage_executed_count', 'coverage_total_scanners',
    ]) {
      expect(sqlText).toContain(col);
    }

    const values = update.values ?? [];
    expect(values).toContain(JSON.stringify(cov));
    expect(values).toContain(cov.evaluated);
    expect(values).toContain(cov.gapCount);
    expect(values).toContain(cov.executedCount);
    expect(values).toContain(cov.totalScanners);
  });

  it('persists the SAME coverage reading that was signed into the attestation (INC-E)', async () => {
    const cov = coverage({ gapCount: 2, ceiling: 600, ceilingApplied: true, explanation: 'two gaps' });
    await runJob({ results: [EXECUTED, GAPPED], coverage: cov });

    const persisted = JSON.parse(
      (completionUpdate().values ?? []).find(
        (v) => typeof v === 'string' && v.includes('"gapCount":2')
      ) as string
    );
    expect(persisted).toEqual(signedInput().coverage);
  });

  it('a fully-covered scan persists coverage_evaluated=true and coverage_gap_count=0 at the RIGHT positions', async () => {
    await runJob({ results: [EXECUTED], coverage: coverage({ gapCount: 0, evaluated: true }) });

    const update = completionUpdate();
    const sqlText = (update.strings ?? []).join('?');
    const values = update.values ?? [];

    // Map each bound `?` placeholder to the column it follows, then read off the
    // two plain columns this arm cares about by NAME rather than by a bare
    // `toContain`, which a coincidental score/duration value could satisfy
    // without the coverage columns being written at all.
    const columnsInOrder = sqlText
      .split('?')
      .slice(0, -1)
      .map((segment) => segment.trim().match(/(\w+)\s*=\s*$/)?.[1] ?? null);
    expect(columnsInOrder).toContain('coverage_evaluated');
    expect(columnsInOrder).toContain('coverage_gap_count');

    expect(values[columnsInOrder.indexOf('coverage_evaluated')]).toBe(true);
    expect(values[columnsInOrder.indexOf('coverage_gap_count')]).toBe(0);
  });
});

describe('v3 — the queue attests what the scan left out by default, from the rows it stored', () => {
  const COVERAGE = {
    evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
    gapCount: 0, gaps: [] as unknown[], ceiling: null, ceilingApplied: false,
    scoreBeforeCeiling: 900, explanation: 'Full coverage.',
  };
  const TRIVY_LEFT_OUT = {
    rule: 'trivy.secret-skip-node-modules', what: 'secrets under node_modules/ are not looked for',
    why: 'installed third-party code', source: "trivy's own default", count: 7, unit: 'files',
    examples: ['web/node_modules/x/index.js'],
  };

  /** The worker run, with the dismissal read answered by `dismissals` (or failing when it is an Error). */
  async function runJob(dismissals: Array<Record<string, unknown>> | Error) {
    vi.clearAllMocks();
    mockDbExecute.mockImplementation(async (q: { strings: string[] }) => {
      const t = q.strings.join(' ');
      // The dismissal count's own text: the carry-forward lookup has `f.dismissed_reason LIKE` too.
      if (t.includes("f.metadata ? 'defaultExclusion' OR f.dismissed_reason LIKE")) {
        if (dismissals instanceof Error) throw dismissals;
        return { rows: dismissals };
      }
      return { rows: [{}] };
    });
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: [makeScannerResult({
        scanner: 'trivy', evidence: { scanScope: 'fs', leftOut: [TRIVY_LEFT_OUT] },
      })],
      codeAnalysis: null, llmBudget: null,
    });
    mockCalculateQualityScore.mockReturnValue({ score: 900, qualityLevel: 'excellent', coverage: COVERAGE });
    mockSignAttestation.mockResolvedValue(null);
    mockCreateScanAttestation.mockResolvedValue({
      id: 'att-1', scanId: 'scan-1', subject: { name: 'n', digest: { sha256: 'd' } },
      predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3' },
    });
    const worker = createScanWorker() as unknown as { processor: (job: unknown) => Promise<unknown> };
    await worker.processor({ id: 'job-1', data: { scanId: 'scan-1', projectId: 'proj-1', branch: 'main', profile: 'standard' } });
    expect(mockCreateScanAttestation, 'createScanAttestation was never called').toHaveBeenCalled();
    return mockCreateScanAttestation.mock.calls[0][3] as Record<string, any>;
  }

  /** The scanners_executed JSON the scans UPDATE stored. */
  function storedScannersExecuted(): unknown[] {
    const update = mockDbExecute.mock.calls.map((c) => c[0] as { strings: string[]; values: unknown[] })
      .find((q) => q.strings.join(' ').includes('scanners_executed =') && q.strings.join(' ').includes("status = 'completed'"))!;
    const columns = update.strings.slice(0, -1).map((seg) => seg.trim().match(/(\w+)\s*=\s*$/)?.[1] ?? null);
    return JSON.parse(update.values[columns.indexOf('scanners_executed')] as string);
  }

  it('signs the left-out list of the stored rows, the _finding_intake row included', async () => {
    const input = await runJob([{ scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 3 }]);
    const stored = storedScannersExecuted();
    expect(stored.map((r: any) => r.scanner)).toEqual(['trivy', '_finding_intake']);

    expect(input.leftOut).toEqual({
      recorded: true,
      entries: [
        { scanner: '_finding_intake', rule: 'finding-intake.in-scan-duplicate', count: 0, countKind: 'exact', unit: 'findings',
          source: 'the pipeline: scan.queue.ts in-scan dedup key, and the unique index idx_findings_unique_per_scan (postgres/init.sql)' },
        { scanner: 'trivy', rule: 'trivy.secret-skip-node-modules', count: 7, countKind: 'exact', unit: 'files', source: "trivy's own default" },
      ],
      malformedDropped: [],
      dismissedByDefaultRule: [{ scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 3 }],
    });
  });

  it('attests the dismissal count as not counted (null) when its read fails, and still attests', async () => {
    const input = await runJob(new Error('connection reset'));
    expect(input.leftOut.dismissedByDefaultRule).toBeNull();
    expect(input.leftOut.entries).toHaveLength(2);
    expect(mockStoreAttestation).toHaveBeenCalled();
  });
});

describe('INC-E / REQ-SB-029 — the attestation bonus is not granted without coverage', () => {
  function coverage(overrides: Record<string, unknown> = {}) {
    return {
      evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
      gapCount: 0, gaps: [] as unknown[], ceiling: null, ceilingApplied: false,
      scoreBeforeCeiling: 900, explanation: 'Full coverage.', ...overrides,
    };
  }

  async function runJob(cov: ReturnType<typeof coverage>) {
    vi.clearAllMocks();
    mockDbExecute.mockResolvedValue({ rows: [{}] });
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: [makeScannerResult({ scanner: 'bandit' })],
      codeAnalysis: null, llmBudget: null,
    });
    mockCalculateQualityScore.mockReturnValue({
      score: 900, qualityLevel: 'excellent', coverage: cov,
    });
    mockSignAttestation.mockResolvedValue({
      signature: 'sig', certificate: 'cert', rekorLogId: '', algorithm: 'ed25519-local',
    });
    mockCreateScanAttestation.mockResolvedValue({
      id: 'att-1', scanId: 'scan-1',
      subject: { name: 'n', digest: { sha256: 'd' } },
      predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2' },
    });

    const worker = createScanWorker() as unknown as {
      processor: (job: unknown) => Promise<unknown>;
    };
    await worker.processor({
      id: 'job-1',
      data: { scanId: 'scan-1', projectId: 'proj-1', branch: 'main', profile: 'standard' },
    });
  }

  /** The bonus recalculation is a THIRD scorer call (raw, adjusted, then rescore). */
  const bonusRecalc = () =>
    mockCalculateQualityScore.mock.calls.find(
      (c) => (c[1] as Record<string, unknown> | undefined)?.hasSignedAttestation === true,
    );

  it('grants it when coverage is complete', async () => {
    await runJob(coverage());
    expect(bonusRecalc(), 'bonus was withheld on a fully-covered scan').toBeDefined();
  });

  it('WITHHOLDS it when a coverage gap exists', async () => {
    // A signature over an admittedly incomplete scan is a valid signature over
    // an incomplete statement. It is not evidence of assurance and must not be
    // paid for as one. The pre-existing re-ceiling only stopped the +30 climbing
    // back over a cap; it still handed out the +30.
    await runJob(coverage({ gapCount: 1, ceiling: 600 }));
    expect(bonusRecalc(), 'bonus was granted despite a coverage gap').toBeUndefined();
  });

  it('WITHHOLDS it when coverage was never evaluated', async () => {
    // Zero gaps by having looked at nothing is the fail-open reading
    // REQ-SB-SEC-072 exists to deny.
    await runJob(coverage({ evaluated: false, gapCount: 0 }));
    expect(bonusRecalc(), 'bonus was granted on an unevaluated coverage set').toBeUndefined();
  });
});
