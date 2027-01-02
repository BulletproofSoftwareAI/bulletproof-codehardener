/**
 * Two scans never use the one checkout directory at the same time.
 *
 * THE DEFECT. Every scan checks out into the single `/scan-target`
 * (pipeline.ts `SCAN_TARGET`, and a constant in the scanner adapters), and the
 * scan worker ran BullMQ `concurrency: 5`. Two scans that overlapped emptied and
 * re-cloned the same directory under each other: one failed "Failed to clone
 * ... (branch X)" (git refuses a non-empty destination), or the other scored the
 * files of a different repository. Observed on a live stack with two scans
 * started together; each completed when run alone.
 *
 * THE FIX. The whole job (checkout, every scanner, the post-pipeline stages that
 * still read the checkout) runs under one process-wide lock
 * (`scan-target-lock.ts`), and the worker takes one job at a time
 * (`concurrency: 1`).
 *
 * HOW THIS TEST SEES IT. The captured BullMQ processor is called for two jobs at
 * once, against two different real git repositories, each holding its own marker
 * file. `runScanPipeline` is replaced by a stand-in that does what the real
 * pipeline does with the directory: `prepareRepoCheckout` (the real function,
 * real git) into ONE shared directory, then reads the tree. The two stand-ins
 * wait for each other at the checkout and at the read, so without the lock they
 * do overlap; the waits are bounded by event-loop turns, not wall-clock time, so
 * with the lock the first job does not wait for a job that cannot start.
 */
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

// ── Mocks (hoisted before imports) ─────────────────────────────

vi.mock('../../config/env.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('../../config/env.js')>();
  return {
    ...real,
    env: { ...real.env, N8N_ENABLED: false },
    // The post-pipeline LLM stages stay off, as in scan.queue.test.ts.
    llmVerifyEnabled: false,
  };
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...args: unknown[]) => mockDbExecute(...args) },
}));

vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

const { workerOptions } = vi.hoisted(() => ({ workerOptions: [] as Array<Record<string, unknown>> }));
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
    constructor(_name: string, processor: (job: unknown) => Promise<unknown>, options: Record<string, unknown>) {
      this.processor = processor;
      workerOptions.push(options);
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
vi.mock('../defectdojo/index.js', () => ({ importScanToDefectDojo: vi.fn().mockResolvedValue(null) }));
vi.mock('../translator/plain-language.js', () => ({ translateFinding: vi.fn().mockReturnValue(null) }));
vi.mock('../scanners/remediation.js', () => ({ generateFixDescription: vi.fn().mockReturnValue(null) }));
vi.mock('../../controllers/suppressions.controller.js', () => ({ applySuppressions: vi.fn().mockResolvedValue(0) }));
vi.mock('../scanners/framework-suppressions.js', () => ({
  getFrameworkSuppressions: vi.fn().mockReturnValue([]),
  readTargetNpmDependencies: vi.fn().mockResolvedValue(null),
  applyFrameworkSuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../scanners/reachability.js', () => ({ buildReachabilityMap: vi.fn().mockResolvedValue(null) }));
vi.mock('../scanners/finding-enrichment.js', () => ({
  enrichFinding: vi.fn(),
  shouldAutoSuppress: vi.fn().mockReturnValue(false),
  hasNoConfirmedExploits: vi.fn().mockReturnValue(true),
}));

// ── Imports (after mocks) ──────────────────────────────────────

import { UnrecoverableError } from 'bullmq';
import { createScanWorker } from './scan.queue.js';
import { prepareRepoCheckout } from '../scanners/scan-target.js';

// ── Fixture: two real repositories, one shared checkout directory ─────

const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();

let root = '';
const repos: Record<string, string> = {};
/** Files each repository holds (besides .git), so a tree can be compared exactly. */
const FILES: Record<string, string[]> = {
  alpha: ['alpha-only.txt', 'marker-alpha'],
  beta: ['beta-only.txt', 'marker-beta'],
};

const g = (cwd: string, ...args: string[]) => execFileSync('git', args, {
  cwd, stdio: ['ignore', 'pipe', 'pipe'],
  env: {
    PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: root, GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com',
  },
}).toString();

beforeAll(() => {
  if (!hasGit) return;
  root = mkdtempSync(path.join(tmpdir(), 'ch-shared-checkout-'));
  for (const name of Object.keys(FILES)) {
    const work = path.join(root, name);
    mkdirSync(work);
    g(work, 'init', '-q', '-b', 'main');
    for (const f of FILES[name]!) writeFileSync(path.join(work, f), `${name}\n`);
    g(work, 'add', '.');
    g(work, 'commit', '-q', '-m', name);
    repos[name] = pathToFileURL(work).href;
  }
});

/** Let other work run, until `done()` or `turns` event-loop turns (no wall clock). */
async function settle(done: () => boolean, turns = 300): Promise<void> {
  for (let i = 0; i < turns && !done(); i++) await new Promise((r) => setImmediate(r));
}

interface Observed { tree: string[] | null; error: string | null }

/**
 * The stand-in pipeline: the real checkout into `shared`, then read the tree.
 * `started` / `checkedOut` let two concurrent runs wait for each other.
 */
function installPipeline(shared: string, observed: Record<string, Observed>) {
  const started = new Set<string>();
  const checkedOut = new Set<string>();
  mockRunScanPipeline.mockImplementation(async (data: { scanId: string; repositoryUrl: string }) => {
    started.add(data.scanId);
    await settle(() => started.size >= 2);
    try {
      await prepareRepoCheckout({ targetDir: shared, repoUrl: data.repositoryUrl, branch: 'main' });
    } catch (e) {
      observed[data.scanId] = { tree: null, error: (e as Error).message };
      checkedOut.add(data.scanId);
      throw e;
    }
    checkedOut.add(data.scanId);
    await settle(() => checkedOut.size >= 2);
    observed[data.scanId] = { tree: readdirSync(shared).filter((n) => n !== '.git').sort(), error: null };
    return {
      scannerResults: [{
        scanner: 'bandit', success: true, skipped: false, skipReason: null, skipHint: null,
        findings: [], duration: 10, error: null, evidence: null,
      }],
      codeAnalysis: null,
      llmBudget: null,
    };
  });
}

function processor(): (job: unknown) => Promise<unknown> {
  return (createScanWorker() as unknown as { processor: (job: unknown) => Promise<unknown> }).processor;
}

const job = (scanId: string, repo: string) => ({
  id: `job-${scanId}`,
  data: { scanId, projectId: `proj-${scanId}`, branch: 'main', profile: 'standard', repositoryUrl: repos[repo] },
});

// ── Tests ──────────────────────────────────────────────────────

describe.skipIf(!hasGit)('concurrent scan jobs and the one checkout directory', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workerOptions.length = 0;
    mockDbExecute.mockResolvedValue({ rows: [{}] });
    mockCalculateQualityScore.mockReturnValue({
      score: 900,
      qualityLevel: 'excellent',
      coverage: {
        evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
        gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false,
        scoreBeforeCeiling: 900, explanation: 'Full coverage.',
      },
    });
  });

  it('two jobs started together each complete and each scans exactly its own tree', async () => {
    const shared = mkdtempSync(path.join(root, 'scan-target-'));
    const observed: Record<string, Observed> = {};
    installPipeline(shared, observed);
    const run = processor();

    const results = await Promise.allSettled([run(job('scan-a', 'alpha')), run(job('scan-b', 'beta'))]);

    expect(observed['scan-a'], 'scan-a').toEqual({ tree: FILES.alpha, error: null });
    expect(observed['scan-b'], 'scan-b').toEqual({ tree: FILES.beta, error: null });
    expect(results.map((r) => r.status)).toEqual(['fulfilled', 'fulfilled']);
  });

  it('a job whose checkout fails releases the directory: the next job still runs and scans its own tree', async () => {
    const shared = mkdtempSync(path.join(root, 'scan-target-'));
    const observed: Record<string, Observed> = {};
    installPipeline(shared, observed);
    const run = processor();
    const missing = { ...job('scan-x', 'alpha'), data: { ...job('scan-x', 'alpha').data, repositoryUrl: pathToFileURL(path.join(root, 'no-such-repo')).href } };

    const results = await Promise.allSettled([run(missing), run(job('scan-b', 'beta'))]);

    expect(results[0]!.status).toBe('rejected');
    expect(observed['scan-x']?.error).toContain('Failed to clone');
    expect(observed['scan-b'], 'scan-b').toEqual({ tree: FILES.beta, error: null });
    expect(results[1]!.status).toBe('fulfilled');
  });

  it('three jobs started together run one after another, each on its own tree', async () => {
    const shared = mkdtempSync(path.join(root, 'scan-target-'));
    const observed: Record<string, Observed> = {};
    installPipeline(shared, observed);
    const run = processor();

    const results = await Promise.allSettled([
      run(job('scan-1', 'alpha')), run(job('scan-2', 'beta')), run(job('scan-3', 'alpha')),
    ]);

    expect(observed['scan-1']).toEqual({ tree: FILES.alpha, error: null });
    expect(observed['scan-2']).toEqual({ tree: FILES.beta, error: null });
    expect(observed['scan-3']).toEqual({ tree: FILES.alpha, error: null });
    expect(results.every((r) => r.status === 'fulfilled')).toBe(true);
  });

  it('checks out a branch whose name a shell would act on, and runs nothing from it', async () => {
    const branch = `fix/#1;$(touch\${IFS}${root}/ran)`;
    g(path.join(root, 'alpha'), 'branch', branch);
    const shared = mkdtempSync(path.join(root, 'scan-target-'));
    const out = await prepareRepoCheckout({ targetDir: shared, repoUrl: repos.alpha!, branch });
    expect(out.branch).toBe(branch);
    expect(readdirSync(shared)).toContain('marker-alpha');
    expect(readdirSync(root)).not.toContain('ran');
  });

  it('checks out a branch named @', async () => {
    g(path.join(root, 'alpha'), 'update-ref', 'refs/heads/@', 'HEAD');
    const shared = mkdtempSync(path.join(root, 'scan-target-'));
    expect((await prepareRepoCheckout({ targetDir: shared, repoUrl: repos.alpha!, branch: '@' })).branch).toBe('@');
    expect(readdirSync(shared)).toContain('marker-alpha');
  });

  it('a scan cancelled while it runs, and then failing, stays cancelled and is not retried', async () => {
    let status = 'queued';
    mockDbExecute.mockImplementation(async (q: { strings: string[] }) => {
      const t = q.strings.join('?').replace(/\s+/g, ' ');
      const to = /SET status = '(running|failed)'/.exec(t)?.[1];
      if (!to) return { rows: [{}], rowCount: 1 };
      if (status === 'cancelled' && t.includes("AND status <> 'cancelled'")) return { rows: [], rowCount: 0 };
      status = to;
      return { rows: [], rowCount: 1 };
    });
    mockRunScanPipeline.mockImplementation(async () => { status = 'cancelled'; throw new Error('clone broke'); });
    const error = await processor()(job('scan-c', 'alpha')).catch((e: unknown) => e);
    expect(mockRunScanPipeline).toHaveBeenCalledTimes(1);
    expect(status).toBe('cancelled');
    expect(error).toBeInstanceOf(UnrecoverableError);
    expect((error as Error).message).toContain('clone broke');
  });

  it('a scan cancelled before the worker reaches it is not run', async () => {
    mockDbExecute.mockImplementation(async (q: { strings: string[] }) => {
      const t = q.strings.join('?').replace(/\s+/g, ' ');
      return t.includes("SET status = 'running'") && t.includes("AND status <> 'cancelled'") ? { rows: [], rowCount: 0 } : { rows: [{}], rowCount: 1 };
    });
    await expect(processor()(job('scan-c', 'alpha'))).resolves.toEqual({ cancelled: true });
    expect(mockRunScanPipeline).not.toHaveBeenCalled();
  });

  it('the scan worker takes one job at a time (BullMQ concurrency 1)', () => {
    processor();
    expect(workerOptions).toHaveLength(1);
    expect(workerOptions[0]!.concurrency).toBe(1);
  });
});
