/**
 * POST /scans/:id/retry — the job a retry puts on the queue.
 *
 * The defect: `retryScan` copied `commit_sha` from the original row into the job.
 * A scan that failed before the worker recorded what it checked out (a clone that
 * failed, the usual reason to retry) has `commit_sha` NULL, so the job carried
 * `commitSha: null`. The worker's checkout treats only `undefined` as "no commit
 * pinned" and rejected the retry with `[invalid_commit] Invalid commit sha: null`.
 * Measured 2026-11-13 through the API on the compose stack: the retry of a
 * `clone_failed` scan ended `failed` with that message.
 *
 * Also pinned here: a retry keeps the original scan's profile (it used to queue
 * `standard` always), and the update to `queued` applies only to a scan still `pending`.
 *
 * Harness shape copied from `scans.controller.coverage.test.ts`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

const addScanJob = vi.fn();
vi.mock('../services/queue/scan.queue.js', () => ({ addScanJob: (...a: unknown[]) => addScanJob(...a) }));
vi.mock('../services/scan-context.js', () => ({ buildScanContext: async () => ({}) }));

import { retryScan } from './scans.controller.js';
import { isValidCommitSha } from '../services/scanners/scan-target.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const ORIGINAL = '33333333-3333-3333-3333-333333333333';
const RETRY = '44444444-4444-4444-4444-444444444444';
const PROJECT = '22222222-2222-2222-2222-222222222222';
const OWNER = '11111111-1111-1111-1111-111111111111';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

/** Drives retryScan against an original row with the given commit_sha. */
async function retry(commitSha: string | null, opts: { stillPending?: boolean; profile?: string | null; branch?: string | null } = {}) {
  const branch = opts.branch === undefined ? 'release' : opts.branch;
  const profile = opts.profile === undefined ? 'standard' : opts.profile;
  const inserted: unknown[][] = [];
  const queries: string[] = [];
  dbExecute.mockImplementation(async (q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const text = sqlText(q);
    queries.push(text);
    if (text.includes('INSERT INTO scans')) {
      inserted.push(q.values);
      return { rows: [{ id: RETRY, project_id: PROJECT, status: 'pending', branch: 'main', commit_sha: commitSha }] };
    }
    if (text.includes("SET status = 'queued'")) {
      return { rows: opts.stillPending === false ? [] : [{ id: RETRY }] };
    }
    return { rows: [{ id: ORIGINAL, project_id: PROJECT, status: 'failed', profile, branch, commit_sha: commitSha }] };
  });
  const res = mockRes();
  await retryScan({ params: { id: ORIGINAL }, user: { id: OWNER } } as any, res);
  return { res, queries, inserted, job: addScanJob.mock.calls[0]?.[0] as Record<string, unknown> };
}

describe('retryScan', () => {
  beforeEach(() => {
    dbExecute.mockReset();
    addScanJob.mockReset();
    addScanJob.mockResolvedValue(undefined);
  });

  it('a retry of a scan with no recorded commit queues a job with NO commit, not null', async () => {
    const { job } = await retry(null);
    expect(job.scanId).toBe(RETRY);
    expect(job.commitSha).toBeUndefined();
    // What the worker checks before it spawns git: undefined passes, null does not.
    expect(job.commitSha !== undefined && !isValidCommitSha(job.commitSha as string)).toBe(false);
  });

  it('a retry of a scan with a recorded commit pins that commit', async () => {
    const sha = 'a'.repeat(40);
    const { job } = await retry(sha);
    expect(job.commitSha).toBe(sha);
  });

  it.each(['quick', 'full', 'deep'])('a retry of a %s scan runs and records the %s profile', async (profile) => {
    const { job, queries, inserted } = await retry(null, { profile });
    expect(job.profile).toBe(profile);
    expect(queries.find((q) => q.includes('INSERT INTO scans'))).toMatch(/\(project_id, status, profile, branch/);
    expect(inserted[0]).toContain(profile);
  });

  it('a retry of a row with no stored profile falls back to standard', async () => {
    const { job, inserted } = await retry(null, { profile: null });
    expect(job.profile).toBe('standard');
    expect(inserted[0]).toContain('standard');
  });

  it.each([['release', 'release'], [null, 'main']])('a retry of a scan with branch %s stores %s, the branch it clones', async (branch, stored) => {
    const { inserted } = await retry(null, { branch });
    expect(inserted[0][2]).toBe(stored);
  });

  it('moves the new scan to queued only from pending', async () => {
    const { queries, res } = await retry(null);
    const update = queries.find((q) => q.includes("SET status = 'queued'"))!;
    expect(update).toContain("status = 'pending'");
    expect(JSON.parse(JSON.stringify(res.json.mock.calls[0][0])).data.status).toBe('queued');
  });

  it('reports the status unchanged when the worker already took the job', async () => {
    const { res } = await retry(null, { stillPending: false });
    expect(JSON.parse(JSON.stringify(res.json.mock.calls[0][0])).data.status).toBe('pending');
  });
});
