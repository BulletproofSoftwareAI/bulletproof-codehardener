/**
 * POST /scans accepts every profile the pipeline defines.
 *
 * The defect: the create-scan schema in scans.controller.ts carried its own
 * hand-written profile enum (auto, quick, standard, comprehensive, security,
 * api, performance, frontend, supply-chain, ai-security, full, deep). The
 * pipeline's PROFILE_SCANNERS also defines ai-code-quality, database, chaos,
 * pr, pre-commit, compliance, usability and unit-test, and the MCP tool offers
 * them, so those profiles ran through MCP while a REST request naming one
 * answered 422 VALIDATION_ERROR. Measured by driving the exported `createScan`
 * handler below against the unmodified controller: `compliance` and the other
 * seven failed the first test.
 *
 * What is pinned:
 *  1. every PROFILE_SCANNERS key, plus `auto` (resolved by language detection
 *     in runScanPipeline, not a list), queues a scan, through both the
 *     `profile` field and its `scanType` alias;
 *  2. a name that is not a profile is still refused, and nothing is queued;
 *  3. the MCP tool's enum names the same profiles as the REST enum, minus
 *     `auto` and `deep`, which the MCP enum does not offer;
 *  4. the documented contract (openapi.yaml, POST /scans `profile`) lists the
 *     same names the REST enum accepts.
 *
 * Harness shape copied from `scans.controller.retry.test.ts`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
// Named import: vitest resolves js-yaml's ESM entry, which exports no default
// (same note as `src/api/openapi-contract.test.ts`).
import { load as loadYaml } from 'js-yaml';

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

import { createScan } from './scans.controller.js';
import { PROFILE_SCANNERS, REQUESTABLE_PROFILES } from '../services/scanners/pipeline.js';
import { storedBranchName } from '../services/scanners/scan-target.js';
import { MCP_TOOLS } from '../services/mcp/server.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const SCAN = '33333333-3333-3333-3333-333333333333';
const PROJECT = '22222222-2222-2222-2222-222222222222';
const OWNER = '11111111-1111-1111-1111-111111111111';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

/** Drives createScan with the given body; the project exists and is owned. */
async function create(body: Record<string, unknown>) {
  dbExecute.mockImplementation(async (q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const text = sqlText(q);
    if (text.includes('FROM projects')) {
      return { rows: [{ id: PROJECT, default_branch: 'main', repo_url: 'https://example.com/repo.git' }] };
    }
    if (text.includes('INSERT INTO scans')) {
      return { rows: [{ id: SCAN, project_id: PROJECT, status: 'pending', profile: q.values[1], branch: 'main', commit_sha: null }] };
    }
    if (text.includes("SET status = 'queued'")) return { rows: [{ id: SCAN }] };
    return { rows: [] };
  });
  const res = mockRes();
  await createScan({ body: { projectId: PROJECT, ...body }, user: { id: OWNER } } as any, res);
  return { status: res.status.mock.calls[0]?.[0] as number, job: addScanJob.mock.calls[0]?.[0] as Record<string, unknown> | undefined };
}

const PIPELINE_PROFILES = ['auto', ...Object.keys(PROFILE_SCANNERS)];

describe('POST /scans profile names', () => {
  beforeEach(() => {
    dbExecute.mockReset();
    addScanJob.mockReset();
    addScanJob.mockResolvedValue(undefined);
  });

  it('the pipeline defines the profiles this test relies on', () => {
    // Guards the test itself: if `deep` stopped being a key, or the list
    // shrank to nothing, the it.each below would prove less than it claims.
    expect(PIPELINE_PROFILES).toContain('deep');
    expect(PIPELINE_PROFILES).toContain('compliance');
  });

  it.each(PIPELINE_PROFILES)('accepts profile %s and queues it', async (name) => {
    const { status, job } = await create({ profile: name });
    expect(status).toBe(201);
    expect(job?.profile).toBe(name);
  });

  it.each(PIPELINE_PROFILES)('accepts scanType %s and queues it', async (name) => {
    const { status, job } = await create({ scanType: name });
    expect(status).toBe(201);
    expect(job?.profile).toBe(name);
  });

  it('refuses a name that is not a profile, and queues nothing', async () => {
    for (const field of ['profile', 'scanType']) {
      addScanJob.mockClear();
      const { status } = await create({ [field]: 'not-a-profile' });
      expect(status).toBe(422);
      expect(addScanJob).not.toHaveBeenCalled();
    }
  });

  it('stores a branch name longer than the column cut, and queues the whole name', async () => {
    const branch = `feature/${'x'.repeat(93)}`;
    const { status, job } = await create({ branch });
    expect(status).toBe(201);
    const insert = dbExecute.mock.calls.map((c) => c[0]).find((q) => sqlText(q).includes('INSERT INTO scans'));
    expect(insert.values[2]).toBe(storedBranchName(branch));
    expect(insert.values[2]).toHaveLength(100);
    expect(job?.branch).toBe(branch);
  });

  it('the REST enum is exactly auto plus every PROFILE_SCANNERS key', () => {
    expect([...REQUESTABLE_PROFILES].sort()).toEqual([...PIPELINE_PROFILES].sort());
  });

  it('the MCP enum names the same profiles as the REST enum, apart from auto and deep', () => {
    const mcp = MCP_TOOLS.scan.inputSchema.properties.profile.enum as string[];
    const rest = REQUESTABLE_PROFILES.filter((p) => p !== 'auto' && p !== 'deep');
    expect([...mcp].sort()).toEqual([...rest].sort());
  });

  it('openapi.yaml documents the same profile enum the REST schema accepts', () => {
    const spec = loadYaml(readFileSync(path.resolve(__dirname, '..', '..', 'openapi.yaml'), 'utf8')) as any;
    const documented = spec.paths['/scans'].post.requestBody.content['application/json'].schema.properties.profile.enum as string[];
    expect([...documented].sort()).toEqual([...REQUESTABLE_PROFILES].sort());
  });
});
