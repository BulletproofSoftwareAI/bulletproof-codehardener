/**
 * The branch of a scan started through GitHub: `scans.branch` holds 100 characters, so a longer
 * name is stored shortened, and the job carries the name `git clone --branch` takes, which is
 * the whole name without `refs/heads/`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../utils/logger.js', () => {
  const logger = { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() };
  return { logger, createLogger: () => logger };
});

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

const addScanJob = vi.fn();
vi.mock('../services/queue/scan.queue.js', () => ({ addScanJob: (...a: unknown[]) => addScanJob(...a) }));
vi.mock('../services/scan-context.js', () => ({ buildScanContext: async () => ({}) }));

const PROJECT = '22222222-2222-2222-2222-222222222222';
const REPOSITORY = '44444444-4444-4444-8444-444444444444';
vi.mock('../services/github/oauth/github-oauth.service.js', () => ({ getGitHubOAuthService: vi.fn() }));
vi.mock('../services/github/oauth/oauth-audit-logger.js', () => ({ getOAuthAuditLogger: vi.fn() }));
vi.mock('../middleware/githubRateLimiter.js', () => ({ recordOAuthFailure: vi.fn(), clearOAuthBackoff: vi.fn() }));
vi.mock('../services/github/repository/repository.service.js', () => ({
  GITHUB_NAME_PATTERN: /^[\w.-]+$/,
  getGitHubRepositoryService: () => ({
    getConnectedRepository: async () => ({ projectId: PROJECT, userId: 'u' }),
    cloneRepository: async (_id: string, _user: string, o: { branch: string }) => ({ branch: o.branch, commit: 'c', cloneId: 'k' }),
  }),
}));
let ref: string | undefined;
vi.mock('../services/github/webhook/webhook.service.js', () => ({
  getGitHubWebhookService: () => ({
    processWebhookEvent: async () => ({ id: 'e', repositoryId: REPOSITORY, ref, afterSha: 'a' }),
    shouldTriggerScan: () => true,
  }),
}));
vi.mock('../middleware/webhookSignature.js', () => ({
  getWebhookData: () => ({ eventType: 'push', deliveryId: 'd', payload: {}, repository: {} }),
}));

import { receiveWebhook, triggerScan } from './github.controller.js';
import { storedBranchName } from '../services/scanners/scan-target.js';

const mockRes = () => {
  const res: any = {};
  for (const m of ['status', 'json', 'setHeader']) res[m] = vi.fn(() => res);
  return res;
};
/** What one call stored in `scans.branch` and put on the queue. */
const started = () => {
  const insert = dbExecute.mock.calls.map(([q]) => q).find((q) => q.strings.join(' ').includes('INSERT INTO scans'));
  return { stored: insert?.values[1], job: addScanJob.mock.calls[0]?.[0].branch };
};

describe('the branch of a scan started through GitHub', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    dbExecute.mockResolvedValue({ rows: [{ id: '33333333-3333-3333-3333-333333333333' }] });
  });

  const LONG = `feature/${'x'.repeat(200)}`;

  it.each([['main'], [`fix/${'y'.repeat(90)}`], [LONG]])('a push to %s', async (branch) => {
    ref = `refs/heads/${branch}`;
    await receiveWebhook({ headers: {}, rawBody: '' } as any, mockRes());
    expect(started()).toEqual({ stored: storedBranchName(branch), job: branch });
    expect(started().stored.length).toBeLessThanOrEqual(100);
  });

  it('a pushed tag keeps its full ref', async () => {
    ref = 'refs/tags/main';
    await receiveWebhook({ headers: {}, rawBody: '' } as any, mockRes());
    expect(started()).toEqual({ stored: 'refs/tags/main', job: 'refs/tags/main' });
  });

  it('a scan started by hand', async () => {
    await triggerScan({ user: { id: 'u' }, params: { repositoryId: REPOSITORY }, body: { branch: LONG } } as any, mockRes());
    expect(started()).toEqual({ stored: storedBranchName(LONG), job: LONG });
  });
});
