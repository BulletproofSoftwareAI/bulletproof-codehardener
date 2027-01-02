/**
 * The shipped n8n scan workflows start a real scan: a `scans` row plus a job on the queue the
 * scanner service reads.
 *
 * Each workflow is walked from its webhook along its own connections, with its own expressions and
 * code, against the real /internal router on a local port. Only the database and BullMQ are
 * stand-ins. n8n itself is not started: what its nodes do here is this file's reading of them.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterAll } from 'vitest';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import path from 'node:path';
import express from 'express';

const h = vi.hoisted(() => ({
  execute: vi.fn(),
  add: vi.fn(),
  getJob: vi.fn(),
}));
vi.mock('./utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('./db/client.js', () => ({ db: { execute: h.execute } }));
vi.mock('drizzle-orm', async () => ({
  sql: (await import('../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));
vi.mock('bullmq', () => ({
  Queue: class { add = h.add; getJob = h.getJob; },
  Worker: class {},
  UnrecoverableError: class extends Error {},
}));

const ROOT = path.resolve(__dirname, '../..');
const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const SHA = 'a'.repeat(40);
const INTERNAL = randomBytes(16).toString('hex');
const WEBHOOK = randomBytes(16).toString('hex');

type Q = { strings: string[]; values: unknown[] };
const text = (q: Q) => q.strings.join('?').replace(/\s+/g, ' ');
const queries = (part: string) => h.execute.mock.calls.map((c) => c[0] as Q).filter((q) => text(q).includes(part));

let projects: Array<Record<string, unknown>>;
let scanReads: Array<Record<string, unknown>>;
let server: Server;
let base: string;
/** How many requests the general rate limiter still answers with HTTP 429. */
let limited = 0;
let caller = 0;

beforeAll(async () => {
  process.env.INTERNAL_API_KEY = INTERNAL;
  const { n8nHooksRoutes } = await import('./routes/n8n-hooks.routes.js');
  const app = express();
  app.set('trust proxy', 'loopback');
  app.use(express.json());
  app.use((_req, res, next) => { if (limited > 0) { limited--; res.status(429).json({ error: 'slow down' }); } else next(); });
  app.use('/internal', n8nHooksRoutes);
  await new Promise<void>((done) => { server = app.listen(0, '127.0.0.1', () => done()); });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}, 120000);
afterAll(() => { server?.close(); });

beforeEach(() => {
  vi.clearAllMocks();
  limited = 0;
  projects = [{ id: PROJECT, user_id: 'owner', repo_url: 'https://github.com/acme/app.git', default_branch: 'main' }];
  scanReads = [{ id: SCAN, project_id: PROJECT, status: 'completed', findings_count: { critical: 0, high: 2, medium: 0, low: 0, info: 0, total: 2 } }];
  h.add.mockResolvedValue({ id: SCAN });
  h.getJob.mockResolvedValue(undefined);
  h.execute.mockImplementation(async (q: Q) => {
    const t = text(q);
    if (t.includes('INSERT INTO scans')) return { rows: [{ id: SCAN }] };
    if (t.includes('default_branch FROM projects')) return { rows: projects };
    if (t.includes('FROM scans WHERE id')) return { rows: [scanReads.length > 1 ? scanReads.shift() : scanReads[0]] };
    return { rows: [] };
  });
});

async function call(method: string, url: string, body?: unknown, key = INTERNAL, from = `10.0.0.${++caller}`) {
  const r = await fetch(base + url, {
    method,
    headers: { 'content-type': 'application/json', 'x-internal-api-key': key, 'x-forwarded-for': from },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const answer = await r.text();
  return { status: r.status, json: (answer.startsWith('{') ? JSON.parse(answer) : {}) as Record<string, any> };
}
const start = (body: unknown) => call('POST', '/internal/scans', body);

describe('repositoryKey', () => {
  it.each([
    ['https://github.com//acme/app.git//', 'github.com/acme/app'],
    ['git@github.com:/Acme/App.git', 'github.com/acme/app'],
    ['https://github.com/acme/app', 'github.com/acme/app'],
    ['https://github.com///', null],
  ])('%s', async (address, key) => {
    const { repositoryKey } = await import('./routes/n8n-scan-start.js');
    expect(repositoryKey(address)).toBe(key);
  });

  it('reads a long row of slashes once', async () => {
    const { repositoryKey } = await import('./routes/n8n-scan-start.js');
    const row = '/'.repeat(1_000_000);
    const started = performance.now();
    expect(repositoryKey(`git@host:a${row}b`)).toBe(`host/a${row}b`);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});

describe('POST /internal/scans', () => {
  it('stores a scan and puts it on the scan queue, as the project\'s owner', async () => {
    const r = await start({ repository: 'https://github.com/acme/app.git', branch: 'feature/x', commitSha: SHA, profile: 'pr' });
    expect(r).toMatchObject({ status: 202, json: { scanId: SCAN, projectId: PROJECT, status: 'queued', profile: 'pr', branch: 'feature/x' } });
    expect(queries('INSERT INTO scans')[0].values).toEqual([PROJECT, 'pr', 'feature/x', SHA]);
    expect(h.add).toHaveBeenCalledTimes(1);
    expect(h.add.mock.calls[0][1]).toMatchObject({
      scanId: SCAN, projectId: PROJECT, userId: 'owner', profile: 'pr', branch: 'feature/x', commitSha: SHA,
      repositoryUrl: 'https://github.com/acme/app.git',
    });
  });

  it.each(['git@github.com:Acme/App.git', 'ssh://git@github.com/acme/app', 'https://user@github.com/acme/app/'])(
    'finds the project by another form of its address: %s', async (repository) => {
      expect((await start({ repository })).status).toBe(202);
    });

  it('does not take a repository whose address only resembles the requested one', async () => {
    projects[0].repo_url = 'https://github.com/acme/app-two';
    expect((await start({ repository: 'https://github.com/acme/app' })).status).toBe(404);
    projects[0].repo_url = 'https://example.org/acme/app';
    expect((await start({ repository: 'https://github.com/acme/app' })).status).toBe(404);
    expect(h.add).not.toHaveBeenCalled();
  });

  it('refuses to guess between two projects of one repository', async () => {
    projects.push({ ...projects[0], id: SCAN });
    expect((await start({ repository: 'https://github.com/acme/app' })).status).toBe(409);
    expect(h.add).not.toHaveBeenCalled();
  });

  it('refuses a project without a repository address', async () => {
    projects[0].repo_url = null;
    expect((await start({ projectId: PROJECT })).status).toBe(422);
    expect(h.add).not.toHaveBeenCalled();
  });

  it.each([
    ['the id of an existing scan', { projectId: PROJECT, scanId: SCAN }],
    ['no project', { branch: 'main' }],
    ['a branch that reads as an option', { projectId: PROJECT, branch: '--upload-pack=x' }],
    ['a commit that is not a hash', { projectId: PROJECT, commitSha: 'HEAD' }],
    ['an unknown profile', { projectId: PROJECT, profile: 'everything' }],
    ['an unknown scanner', { projectId: PROJECT, scanners: ['constructor'] }],
  ])('refuses %s', async (_what, body) => {
    expect((await start(body)).status).toBe(400);
    expect(h.add).not.toHaveBeenCalled();
  });

  it.each(['fix/#123', 'user@feature', 'c++', 'größe', 'a;b$(c)'])('scans a branch named %s', async (branch) => {
    expect((await start({ projectId: PROJECT, branch, commitSha: SHA })).status).toBe(202);
    expect(queries('INSERT INTO scans')[0].values[2]).toBe(branch);
    expect(h.add.mock.calls[0][1].branch).toBe(branch);
  });

  it('scans a branch whose name is longer than the column, under a short name of its own', async () => {
    const long = `feature/${'x'.repeat(150)}`;
    for (const branch of [long, `${long}y`]) expect((await start({ projectId: PROJECT, branch, commitSha: SHA })).status).toBe(202);
    const stored = queries('INSERT INTO scans').map((q) => q.values[2] as string);
    expect(stored.map((s) => s.length)).toEqual([100, 100]);
    expect(stored[0]).toMatch(/^feature\/x+~[0-9a-f]{12}$/);
    expect(stored[0]).not.toBe(stored[1]);
    expect(h.add.mock.calls.map((c) => c[1].branch)).toEqual([long, `${long}y`]);
  });

  it('says why it refuses a name', async () => {
    const r = await start({ projectId: PROJECT, branch: 'x'.repeat(1025) });
    expect(r).toMatchObject({ status: 400, json: { details: ['branch: not a branch name git accepts, or longer than 1024 characters'] } });
  });

  it('a scan on the queue is a started scan, also when its row could not be updated', async () => {
    const answer = h.execute.getMockImplementation()!;
    h.execute.mockImplementation(async (q: Q) => {
      if (text(q).includes("SET status = 'queued'")) throw new Error('database gone');
      return answer(q);
    });
    expect(await start({ projectId: PROJECT })).toMatchObject({ status: 202, json: { scanId: SCAN } });
    expect(queries("SET status = 'failed'")).toHaveLength(0);
  });

  it('keeps to the owner\'s monthly limit', async () => {
    const answer = h.execute.getMockImplementation()!;
    h.execute.mockImplementation(async (q: Q) => (text(q).includes('COUNT(*)') ? { rows: [{ count: 200 }] } : answer(q)));
    expect((await start({ projectId: PROJECT })).status).toBe(403);
    expect(queries('COUNT(*)')[0].values).toEqual(['owner']);
    expect(h.add).not.toHaveBeenCalled();
  });

  it('takes ten starts a minute from one address', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 11; i++) statuses.push((await call('POST', '/internal/scans', { projectId: PROJECT }, INTERNAL, '10.9.9.9')).status);
    expect(statuses).toEqual([...Array(10).fill(202), 429]);
  });

  it('refuses a caller without the internal key', async () => {
    expect((await call('POST', '/internal/scans', { projectId: PROJECT }, 'wrong')).status).toBe(401);
    expect(h.add).not.toHaveBeenCalled();
  });

  it('marks the scan failed when the queue does not take it', async () => {
    h.add.mockRejectedValue(new Error('no redis'));
    expect((await start({ projectId: PROJECT })).status).toBe(503);
    expect(queries("SET status = 'failed'")).toHaveLength(1);
  });
});

describe('GET /internal/scans/:id', () => {
  const read = () => call('GET', `/internal/scans/${SCAN}`);

  it('a completed scan is finished and has its findings count and score', async () => {
    const r = await read();
    expect(r.json).toMatchObject({ finished: true, status: 'completed', findings: { total: 2 } });
    expect(typeof r.json.score).toBe('number');
  });

  it('a failed attempt is not the end while the queue will try again', async () => {
    scanReads = [{ id: SCAN, status: 'failed', error_message: 'clone failed' }];
    h.getJob.mockResolvedValue({ getState: async () => 'delayed' });
    expect((await read()).json).toMatchObject({ finished: false, status: 'failed', error: 'clone failed' });
    h.getJob.mockResolvedValue({ getState: async () => 'failed' });
    expect((await read()).json.finished).toBe(true);
  });

  it('a cancelled scan is finished unless the worker is still in it', async () => {
    scanReads = [{ id: SCAN, status: 'cancelled' }];
    h.getJob.mockResolvedValue({ getState: async () => 'active' });
    expect((await read()).json.finished).toBe(false);
    h.getJob.mockResolvedValue({ getState: async () => 'waiting' });
    expect((await read()).json.finished).toBe(true);
  });

  it('a running scan has no score yet', async () => {
    scanReads = [{ id: SCAN, status: 'running', findings_count: { total: 5, high: 5 } }];
    const r = await read();
    expect(r.json.finished).toBe(false);
    expect(r.json).not.toHaveProperty('score');
  });
});

// ── The workflow files ────────────────────────────────────────────────────────

interface Node {
  name: string; type: string; parameters: Record<string, any>; credentials?: Record<string, { name: string }>;
}
interface Workflow {
  name: string; active: boolean; nodes: Node[];
  connections: Record<string, { main: Array<Array<{ node: string }>> }>;
}
const load = (file: string) => JSON.parse(readFileSync(path.join(ROOT, file), 'utf8')) as Workflow;
const TEMPLATES = ['pr-open-scan', 'git-push-scan', 'branch-create-scan'].map((t) => `n8n-templates/${t}.json`);
const ORCHESTRATOR = 'n8n-workflows/scan-orchestrator.json';

/** Runs a workflow for one webhook request. Returns the nodes that ran and the last one's item. */
async function walk(file: string, headers: Record<string, string>, raw: string) {
  const w = load(file);
  const out: Record<string, { json: any }> = {};
  const runs: Record<string, number> = {};
  const ran: string[] = [];
  let item: { json: any } = { json: { headers, body: JSON.parse(raw) } };
  let next: string | undefined = w.nodes.find((n) => n.type.endsWith('.webhook'))!.name;

  while (next) {
    const n = w.nodes.find((x) => x.name === next)!;
    const runIndex = (runs[n.name] = (runs[n.name] ?? -1) + 1);
    const js = (code: string) => new Function('$json', '$', '$runIndex', '$input', '$execution', code)(
      item.json, (name: string) => ({ first: () => out[name] }), runIndex, { first: () => item }, { id: 'e1' });
    const value = (v: unknown) => {
      if (typeof v !== 'string' || !v.startsWith('=')) return v;
      const whole = /^=\{\{([\s\S]*)\}\}$/.exec(v);
      return whole ? js(`return (${whole[1]})`) : v.slice(1).replace(/\{\{(.*?)\}\}/g, (_m, e: string) => js(`return (${e})`));
    };
    let output = 0;
    ran.push(n.name);
    switch (n.type.replace('n8n-nodes-base.', '')) {
      case 'webhook': case 'wait': case 'noOp': break;
      case 'crypto':
        item = { json: { ...item.json, [n.parameters.dataPropertyName]: createHmac('sha256', WEBHOOK).update(raw).digest('hex') } };
        break;
      case 'if': {
        const all = n.parameters.conditions.conditions as Array<{ leftValue: unknown; rightValue: unknown }>;
        output = all.every((c) => value(c.leftValue) === value(c.rightValue)) ? 0 : 1;
        break;
      }
      case 'code': [item] = js(n.parameters.jsCode) as Array<{ json: any }>; break;
      case 'stopAndError': throw new Error(n.parameters.errorMessage);
      case 'httpRequest': {
        const url = new URL(value(n.parameters.url) as string);
        expect(url.origin).toBe('http://backend:4000');
        const body = n.parameters.sendBody ? JSON.parse(value(n.parameters.jsonBody) as string) : undefined;
        const r = await call(n.parameters.method ?? 'GET', url.pathname, body);
        if (n.parameters.options.response?.response.neverError) {
          item = { json: { statusCode: r.status, body: r.json } };
          break;
        }
        if (r.status >= 400) throw new Error(`${n.name}: HTTP ${r.status}`);
        item = { json: r.json };
        break;
      }
      default: throw new Error(`node type ${n.type} is not modelled`);
    }
    out[n.name] = item;
    next = w.connections[n.name]?.main[output]?.[0]?.node;
  }
  return { ran, item };
}

const repo = { full_name: 'acme/app', clone_url: 'https://github.com/acme/app.git' };
const pr = (over: Record<string, unknown> = {}, headRepo: unknown = repo) => ({
  action: 'opened', pull_request: { head: { ref: 'feature/x', sha: SHA, repo: headRepo }, base: { ref: 'main', repo } }, ...over,
});
const push = (over: Record<string, unknown> = {}) => ({ ref: 'refs/heads/feature/x', after: SHA, deleted: false, repository: repo, ...over });
const create = (over: Record<string, unknown> = {}) => ({ ref: 'feature/x', ref_type: 'branch', repository: repo, ...over });
const github = (file: string, event: string, body: unknown, signedWith = WEBHOOK, type = 'application/json') => {
  const raw = JSON.stringify(body);
  return walk(file, { 'content-type': type, 'x-github-event': event, 'x-hub-signature-256': `sha256=${createHmac('sha256', signedWith).update(raw).digest('hex')}` }, raw);
};

describe('the templates', () => {
  it.each([
    [TEMPLATES[0], 'pull_request', pr(), 'pr', SHA],
    [TEMPLATES[0], 'pull_request', pr({ action: 'synchronize' }), 'pr', SHA],
    [TEMPLATES[1], 'push', push(), 'standard', SHA],
    [TEMPLATES[2], 'create', create(), 'quick', undefined],
  ])('%s queues a scan of the event\'s code (%s)', async (file, event, body, profile, commitSha) => {
    const { item } = await github(file, event, body);
    expect(item.json).toMatchObject({ scanId: SCAN, status: 'queued' });
    expect(h.add).toHaveBeenCalledTimes(1);
    expect(h.add.mock.calls[0][1]).toMatchObject({ projectId: PROJECT, branch: 'feature/x', profile, repositoryUrl: repo.clone_url });
    expect(h.add.mock.calls[0][1].commitSha).toBe(commitSha);
  });

  it.each([
    ['a closed pull request', TEMPLATES[0], 'pull_request', pr({ action: 'closed' })],
    ['a pull request from a fork', TEMPLATES[0], 'pull_request', pr({}, { full_name: 'other/app' })],
    ['a pull request whose fork is gone', TEMPLATES[0], 'pull_request', pr({}, null)],
    ['a tag push', TEMPLATES[1], 'push', push({ ref: 'refs/tags/v1' })],
    ['a deleted branch', TEMPLATES[1], 'push', push({ deleted: true, after: '0'.repeat(40) })],
    ['a new tag', TEMPLATES[2], 'create', create({ ref_type: 'tag' })],
    ['GitHub\'s ping', TEMPLATES[1], 'ping', { zen: 'x' }],
  ])('%s starts no scan and says why', async (_what, file, event, body) => {
    const { ran, item } = await github(file, event, body);
    expect(ran.at(-1)).toBe('Nothing To Scan');
    expect(item.json.reason).toBeTruthy();
    expect(h.add).not.toHaveBeenCalled();
  });

  it.each(TEMPLATES)('%s refuses a request that is not signed with the secret', async (file) => {
    await expect(github(file, 'push', push(), 'another')).rejects.toThrow('valid GitHub signature');
    await expect(walk(file, { 'content-type': 'application/json' }, '{}')).rejects.toThrow('valid GitHub signature');
    expect(h.add).not.toHaveBeenCalled();
  });

  it.each(TEMPLATES)('%s refuses a signed request that is not JSON', async (file) => {
    for (const type of ['multipart/form-data; boundary=x', 'application/x-www-form-urlencoded', '']) {
      await expect(github(file, 'push', push(), WEBHOOK, type)).rejects.toThrow('Not a JSON request');
    }
  });
});

describe('the scan orchestrator', () => {
  const run = (body: unknown) => walk(ORCHESTRATOR, {}, JSON.stringify(body));

  it('starts the scan, waits for its end and answers with the real result', async () => {
    scanReads = [{ id: SCAN, status: 'queued' }, { id: SCAN, status: 'running' }, ...scanReads];
    const { ran, item } = await run({ projectId: PROJECT, branch: 'dev', profile: 'quick', userId: 'x' });
    expect(h.add.mock.calls[0][1]).toMatchObject({ projectId: PROJECT, branch: 'dev', profile: 'quick', userId: 'owner' });
    expect(ran.filter((n) => n === 'Read Scan')).toHaveLength(3);
    expect(item.json).toMatchObject({ executionId: 'e1', scanId: SCAN, status: 'completed', finished: true, findings: { total: 2 } });
  });

  it('keeps waiting when it is told to slow down, and stops at an answer that will not change', async () => {
    h.add.mockImplementation(async () => { limited = 3; return { id: SCAN }; });
    const { ran, item } = await run({ projectId: PROJECT });
    expect(ran.filter((n) => n === 'Read Scan')).toHaveLength(4);
    expect(item.json.status).toBe('completed');

    h.add.mockResolvedValue({ id: SCAN });
    const answer = h.execute.getMockImplementation()!;
    h.execute.mockImplementation(async (q: Q) => (text(q).includes('FROM scans WHERE id') ? { rows: [] } : answer(q)));
    await expect(run({ projectId: PROJECT })).rejects.toThrow('answered 404');
  });

  it('answers that a failed scan failed', async () => {
    scanReads = [{ id: SCAN, status: 'failed', error_message: 'clone failed' }];
    expect((await run({ projectId: PROJECT })).item.json).toMatchObject({ status: 'failed', error: 'clone failed' });
  });

  it('stops waiting after two hours and says the scan is not finished', async () => {
    scanReads = [{ id: SCAN, status: 'running' }];
    const { ran, item } = await run({ projectId: PROJECT });
    expect(ran.filter((n) => n === 'Wait')).toHaveLength(480);
    expect(item.json).toMatchObject({ status: 'running', finished: false });
  }, 30000);

  it('refuses a scan that is on the queue already, so a delegating worker cannot start a loop', async () => {
    await expect(run({ scanId: SCAN, projectId: PROJECT })).rejects.toThrow('Start Scan: HTTP 400');
    expect(h.add).not.toHaveBeenCalled();
  });
});

describe('every scan workflow file', () => {
  it.each([...TEMPLATES, ORCHESTRATOR])('%s is wired, off, without a key, and explained on its canvas', (file) => {
    const w = load(file);
    const names = w.nodes.map((n) => n.name);
    expect(new Set(names).size).toBe(names.length);
    const used = Object.entries(w.connections).flatMap(([from, c]) => [from, ...c.main.flat().map((t) => t.node)]);
    expect(used.filter((n) => !names.includes(n))).toEqual([]);

    expect(w.active).toBe(false);
    expect(JSON.stringify(w)).not.toMatch(/\$env|process\.env/);
    const hook = w.nodes.find((n) => n.type.endsWith('.webhook'))!;
    expect(hook.parameters.authentication === 'headerAuth' || names.includes('Signature Valid?')).toBe(true);

    const note = w.nodes.find((n) => n.type.endsWith('.stickyNote'))!.parameters.content as string;
    for (const n of w.nodes.filter((x) => x.type.endsWith('.httpRequest') || x.credentials)) {
      const credential = Object.values(n.credentials ?? {})[0]?.name;
      expect(credential, `${n.name} has a credential`).toBeTruthy();
      expect(note).toContain(credential);
      expect(note).toContain(`**${n.name}**`);
    }
  });

  it('no other template is shipped untested', () => {
    expect(readdirSync(path.join(ROOT, 'n8n-templates')).map((f) => `n8n-templates/${f}`).sort()).toEqual([...TEMPLATES].sort());
  });
});
