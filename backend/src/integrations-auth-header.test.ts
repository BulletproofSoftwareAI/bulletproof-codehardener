/**
 * Every shipped integration under `integrations/` sends its API key with the
 * `ApiKey` scheme, and a scan request the backend accepts.
 *
 * The backend reads `Authorization: ApiKey <key>` as an API key and any
 * `Authorization: Bearer <token>` as a JWT (middleware/auth.ts). A key sent as
 * `Bearer` is verified as a JWT, fails, and the request answers 401
 * (middleware/auth.api-key-bearer.test.ts). The GitHub Action, the GitLab CI
 * template and the Netlify, Vercel and Replit stubs all sent `Bearer`, so not
 * one of their requests could authenticate.
 *
 * They also POSTed /api/v1/scans without `projectId`, which the backend
 * requires (createScanSchema, controllers/scans.controller.ts): every one of
 * them got 422 VALIDATION_ERROR and no scan started. The catcher below answers
 * POST /api/v1/scans with the REAL `createScan` controller (its own zod
 * validation; the database and the queue are replaced by fakes that know one
 * project), so a body the backend would refuse is refused here too.
 *
 * The integrations have no test setup of their own, so this file runs each of
 * them against that local catcher (401 unless the header is `ApiKey <key>`):
 *   - action.yml: the `run:` scripts of the "Run Code Hardener Scan" and
 *     "Download SARIF" steps, with bash flags as GitHub runs them;
 *   - gitlab-ci.yml: the `codehardener:scan` script, under `sh -e`;
 *   - netlify.ts, vercel.ts, replit.ts (the last two poll through
 *     scan-verdict.ts): the exported entry points, imported at run time.
 * Each run must reach every request its file makes, every request must carry
 * the key with the `ApiKey` scheme, and the scan request must name the project.
 *
 * PREREQUISITE. The two shell integrations call `jq` (GitHub's runners ship it;
 * the GitLab template installs it with apk, a no-op shim here) and `curl`. When
 * `bash`, `sh`, `curl` or `jq` is not on PATH (node:22-bookworm has no jq), the
 * Action and GitLab runs are SKIPPED with a banner naming what is missing, and
 * everything else in this file still runs. Set INTEGRATIONS_SHELL_REQUIRED=1 to
 * make a missing tool a failure. `sleep` and `apk` are replaced by no-op shims
 * so the poll loops do not wait and nothing is installed.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, chmodSync, readdirSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { load as loadYaml } from 'js-yaml';
import { PgDialect } from 'drizzle-orm/pg-core';
import type { SQL } from 'drizzle-orm';

const REPO = path.resolve(__dirname, '../..');
const INTEGRATIONS = path.join(REPO, 'integrations');
const KEY = 'ah_0123abcd_' + 'f'.repeat(48);
const SCAN_ID = 'scan-0001';
const PROJECT_ID = '3f2c8a6e-5b1d-4c7e-9a0f-1e2d3c4b5a69';
const USER_ID = '0b7e4f1a-2c3d-4e5f-8a9b-0c1d2e3f4a5b';

// ── The real createScan, with a fake database and queue ──────────────────
const dialect = new PgDialect();
const { fakeDb } = vi.hoisted(() => ({ fakeDb: { execute: (_q: unknown): Promise<{ rows: unknown[] }> => Promise.resolve({ rows: [] }) } }));
vi.mock('./db/client.js', () => ({ db: { execute: (q: unknown) => fakeDb.execute(q) } }));
vi.mock('./services/queue/scan.queue.js', () => ({ addScanJob: vi.fn().mockResolvedValue({ id: 'job-1' }) }));
vi.mock('./services/scan-context.js', () => ({ buildScanContext: vi.fn().mockResolvedValue({}) }));
vi.mock('./utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

import { createScan } from './controllers/scans.controller.js';

/** One project, owned by USER_ID; the INSERT returns a pending scan row. */
fakeDb.execute = async (q: unknown) => {
  const { sql: text, params } = dialect.sqlToQuery(q as SQL);
  if (/FROM projects/i.test(text)) {
    return params.includes(PROJECT_ID) && params.includes(USER_ID)
      ? { rows: [{ id: PROJECT_ID, default_branch: 'main', repo_url: 'https://github.com/example/repo' }] }
      : { rows: [] };
  }
  if (/INSERT INTO scans/i.test(text)) {
    return { rows: [{ id: SCAN_ID, project_id: PROJECT_ID, status: 'pending', profile: params[1] ?? null, branch: params[2] ?? 'main', commit_sha: params[3] ?? null, trigger_type: 'api', created_at: new Date().toISOString(), findings_count: null }] };
  }
  return { rows: [] };
};

/** Answer one POST /api/v1/scans with the real controller. */
async function realCreateScan(rawBody: string): Promise<{ status: number; body: unknown }> {
  let parsed: unknown;
  try { parsed = JSON.parse(rawBody); } catch { return { status: 400, body: { success: false, error: { code: 'BAD_JSON' } } }; }
  let status = 200;
  let body: unknown;
  const res = {
    status(code: number) { status = code; return this; },
    json(obj: unknown) { body = obj; return this; },
    send() { return this; },
    setHeader() { return this; },
  };
  try {
    await createScan({ body: parsed, user: { id: USER_ID } } as never, res as never);
  } catch (e) {
    // As errorHandler: an AppError (createScan's NotFoundError) answers its statusCode.
    const err = e as { statusCode?: number; code?: string; message?: string };
    if (typeof err.statusCode === 'number') return { status: err.statusCode, body: { success: false, error: { code: err.code, message: err.message } } };
    return { status: 500, body: { success: false, error: { code: 'INTERNAL_ERROR' } } };
  }
  return { status, body };
}

interface Seen { method: string; url: string; auth: string | undefined; body: string; status: number }
const seen: Seen[] = [];
let server: Server;
let base = '';

const COMPLETED = {
  data: {
    id: SCAN_ID,
    status: 'completed',
    score: 950,
    riskLevel: 'excellent',
    findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
  },
};

beforeAll(async () => {
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      void (async () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const entry: Seen = { method: req.method ?? '', url: req.url ?? '', auth: req.headers.authorization, body, status: 0 };
        seen.push(entry);
        const send = (status: number, payload: string) => {
          entry.status = status;
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(payload);
        };
        // As the backend: only `ApiKey <key>` authenticates an API key.
        if (req.headers.authorization !== `ApiKey ${KEY}`) {
          send(401, JSON.stringify({ success: false, error: { code: 'UNAUTHORIZED', message: 'Authentication failed' } }));
          return;
        }
        const url = req.url ?? '';
        if (req.method === 'POST' && url === '/api/v1/scans') {
          const r = await realCreateScan(body);
          send(r.status, JSON.stringify(r.body));
        } else if (url === `/api/v1/scans/${SCAN_ID}`) send(200, JSON.stringify(COMPLETED));
        else if (url.startsWith(`/api/v1/scans/${SCAN_ID}/report`)) send(200, '{"report":true}');
        else send(404, '{}');
      })();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('catcher has no port');
  base = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(() => {
  seen.length = 0;
});

// ── Shell prerequisite ────────────────────────────────────────────────────
const MISSING_TOOLS = ['bash', 'sh', 'curl', 'jq'].filter(
  (t) => spawnSync('sh', ['-c', `command -v ${t}`], { stdio: 'ignore' }).status !== 0,
);
const SHELL_SKIP = MISSING_TOOLS.length > 0;
if (SHELL_SKIP) {
  const msg = `[integrations] SKIPPED the GitHub Action and GitLab template runs: ${MISSING_TOOLS.join(', ')} not on PATH (the scripts call them)`;
  if (process.env.INTEGRATIONS_SHELL_REQUIRED === '1') throw new Error(`${msg} (INTEGRATIONS_SHELL_REQUIRED=1)`);
  console.warn(`\n${'='.repeat(msg.length)}\n${msg}\n${'='.repeat(msg.length)}\n`);
}
const shellNote = SHELL_SKIP ? ` (SKIPPED: ${MISSING_TOOLS.join(', ')} not on PATH)` : '';

/** No-op `sleep` and `apk`, first on PATH. */
function shimDir(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'ch-int-shim-'));
  for (const name of ['sleep', 'apk']) {
    const p = path.join(dir, name);
    writeFileSync(p, '#!/bin/sh\nexit 0\n');
    chmodSync(p, 0o755);
  }
  return dir;
}

/** Run a script asynchronously (the catcher lives in this process, so a sync spawn would deadlock). */
function run(argv: string[], script: string, env: Record<string, string>): Promise<{ code: number | null; out: string; cwd: string }> {
  const cwd = mkdtempSync(path.join(tmpdir(), 'ch-int-run-'));
  const file = path.join(cwd, 'step.sh');
  writeFileSync(file, script);
  return new Promise((resolve, reject) => {
    const child = spawn(argv[0], [...argv.slice(1), file], {
      cwd,
      env: { PATH: `${shimDir()}:${process.env.PATH ?? ''}`, HOME: cwd, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    const timer = setTimeout(() => child.kill('SIGKILL'), 30_000);
    child.on('error', reject);
    child.on('close', (code) => { clearTimeout(timer); resolve({ code, out, cwd }); });
  });
}

function expectEveryRequestUsesApiKey(expected: string[]): void {
  expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(expected);
  for (const s of seen) {
    expect(s.auth, `${s.method} ${s.url}`).toBe(`ApiKey ${KEY}`);
  }
}

/** The scan request named the project and the backend's validation accepted it (201). */
function expectScanAccepted(): void {
  const post = seen.find((s) => s.method === 'POST' && s.url === '/api/v1/scans');
  expect(post, 'no POST /api/v1/scans').toBeDefined();
  expect((JSON.parse(post!.body) as { projectId?: string }).projectId).toBe(PROJECT_ID);
  expect(post!.status, post!.body).toBe(201);
}

const actionSteps = () => {
  const action = loadYaml(readFileSync(path.join(INTEGRATIONS, 'github-action', 'action.yml'), 'utf8')) as {
    inputs: Record<string, { required?: boolean; description?: string }>;
    runs: { steps: Array<{ name: string; run?: string }> };
  };
  const step = (name: string) => {
    const s = action.runs.steps.find((x) => x.name === name);
    if (!s?.run) throw new Error(`action.yml has no run step named ${name}`);
    return s.run;
  };
  return { action, step };
};
const BASH = ['bash', '--noprofile', '--norc', '-eo', 'pipefail'];
const gitlabJob = () => {
  const tpl = loadYaml(readFileSync(path.join(INTEGRATIONS, 'platform-stubs', 'gitlab-ci.yml'), 'utf8')) as Record<
    string,
    { script?: string[]; variables?: Record<string, string> }
  >;
  const job = tpl['codehardener:scan'];
  if (!job?.script) throw new Error('gitlab-ci.yml has no codehardener:scan script');
  return job;
};
const actionEnv = (dir: string, outputs: string, projectId: string) => ({
  CODEHARDENER_URL: base,
  CODEHARDENER_API_KEY: KEY,
  INPUT_PROFILE: 'standard',
  INPUT_PROJECT_ID: projectId,
  GITHUB_SERVER_URL: 'https://github.com',
  GITHUB_REPOSITORY: 'example/repo',
  GITHUB_REF_NAME: 'main',
  GITHUB_SHA: '0'.repeat(40),
  GITHUB_OUTPUT: outputs,
  GITHUB_STEP_SUMMARY: path.join(dir, 'summary'),
});
const gitlabEnv = (job: { variables?: Record<string, string> }, projectId: string) => ({
  ...(job.variables ?? {}),
  CODEHARDENER_URL: base,
  CODEHARDENER_API_KEY: KEY,
  CODEHARDENER_PROJECT_ID: projectId,
  CI_PROJECT_URL: 'https://gitlab.example.com/example/repo',
  CI_COMMIT_REF_NAME: 'main',
  CI_COMMIT_SHA: '0'.repeat(40),
});

describe('the catcher answers POST /api/v1/scans with the backend\'s own validation', () => {
  const post = (body: unknown) => fetch(`${base}/api/v1/scans`, {
    method: 'POST', headers: { Authorization: `ApiKey ${KEY}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const oldActionBody = { repositoryUrl: 'https://github.com/example/repo', branch: 'main', commitSha: '0'.repeat(40), profile: 'standard', triggerType: 'github-action' };

  it('a body without projectId (what every integration sent) answers 422 VALIDATION_ERROR', async () => {
    const r = await post(oldActionBody);
    expect(r.status).toBe(422);
    const j = await r.json() as { error: { code: string; details: Array<{ path: string[] }> } };
    expect(j.error.code).toBe('VALIDATION_ERROR');
    expect(j.error.details.some((d) => d.path.includes('projectId'))).toBe(true);
  });

  it('the same body with the projectId answers 201 with the scan id', async () => {
    const r = await post({ ...oldActionBody, projectId: PROJECT_ID });
    expect(r.status).toBe(201);
    expect(((await r.json()) as { data: { id: string } }).data.id).toBe(SCAN_ID);
  });

  it('an unknown project answers 404 (the fake database knows one project)', async () => {
    const r = await post({ ...oldActionBody, projectId: '00000000-0000-4000-8000-000000000000' });
    expect(r.status).toBe(404);
  });
});

describe('integration clients send the API key with the ApiKey scheme and start a scan', () => {
  it(`has bash, sh, curl and jq for the shell integrations, or says which are missing${shellNote}`, () => {
    // Not a hard requirement any more: without them the two shell runs below are
    // skipped with a banner. Pinned so the skip is never silent.
    expect(SHELL_SKIP).toBe(MISSING_TOOLS.length > 0);
    if (!SHELL_SKIP) expect(MISSING_TOOLS).toEqual([]);
  });

  it('GitHub Action: the project-id input is declared required and documented', () => {
    const { action } = actionSteps();
    expect(action.inputs['project-id']?.required).toBe(true);
    expect(action.inputs['project-id']?.description).toContain('POST /api/v1/scans requires it');
  });

  it.skipIf(SHELL_SKIP)(`GitHub Action: the scan step and the SARIF step${shellNote}`, async () => {
    const { step } = actionSteps();
    const dir = mkdtempSync(path.join(tmpdir(), 'ch-int-gh-'));
    const outputs = path.join(dir, 'output');
    writeFileSync(outputs, '');

    const scan = await run(BASH, step('Run Code Hardener Scan'), actionEnv(dir, outputs, PROJECT_ID));
    expect(scan.code, scan.out).toBe(0);
    expect(readFileSync(outputs, 'utf8')).toContain(`scan-id=${SCAN_ID}`);

    const sarif = await run(BASH, step('Download SARIF'), {
      CODEHARDENER_URL: base,
      CODEHARDENER_API_KEY: KEY,
      SCAN_ID,
    });
    expect(sarif.code, sarif.out).toBe(0);
    // The step ends in `|| true`, so its exit code says nothing: the file must hold the report.
    expect(readFileSync(path.join(sarif.cwd, 'codehardener-results.sarif'), 'utf8')).toBe('{"report":true}');

    expectEveryRequestUsesApiKey([
      'POST /api/v1/scans',
      `GET /api/v1/scans/${SCAN_ID}`,
      `GET /api/v1/scans/${SCAN_ID}`,
      `GET /api/v1/scans/${SCAN_ID}/report?format=sarif`,
    ]);
    expectScanAccepted();
  });

  it.skipIf(SHELL_SKIP)(`GitHub Action: an empty or non-UUID project-id fails before any request${shellNote}`, async () => {
    const { step } = actionSteps();
    for (const bad of ['', 'not-a-uuid', `${PROJECT_ID}"`]) {
      seen.length = 0;
      const dir = mkdtempSync(path.join(tmpdir(), 'ch-int-gh-'));
      const outputs = path.join(dir, 'output');
      writeFileSync(outputs, '');
      const scan = await run(BASH, step('Run Code Hardener Scan'), actionEnv(dir, outputs, bad));
      expect(scan.code, JSON.stringify(bad)).not.toBe(0);
      expect(scan.out).toContain('project-id input must be the UUID');
      expect(seen).toEqual([]);
    }
  });

  it.skipIf(SHELL_SKIP)(`GitLab CI template: the codehardener:scan script${shellNote}`, async () => {
    const job = gitlabJob();
    const r = await run(['sh', '-e'], job.script!.join('\n'), gitlabEnv(job, PROJECT_ID));
    expect(r.code, r.out).toBe(0);
    expect(readFileSync(path.join(r.cwd, 'codehardener-results.sarif'), 'utf8')).toBe('{"report":true}');
    expect(readFileSync(path.join(r.cwd, 'gl-sast-report.json'), 'utf8')).toBe('{"report":true}');

    expectEveryRequestUsesApiKey([
      'POST /api/v1/scans',
      `GET /api/v1/scans/${SCAN_ID}`,
      `GET /api/v1/scans/${SCAN_ID}`,
      `GET /api/v1/scans/${SCAN_ID}/report?format=sarif`,
      `GET /api/v1/scans/${SCAN_ID}/report?format=gitlab-sast`,
    ]);
    expectScanAccepted();
  });

  it.skipIf(SHELL_SKIP)(`GitLab CI template: no CODEHARDENER_PROJECT_ID fails before any request${shellNote}`, async () => {
    const job = gitlabJob();
    const r = await run(['sh', '-e'], job.script!.join('\n'), gitlabEnv(job, ''));
    expect(r.code).not.toBe(0);
    expect(r.out).toContain('CODEHARDENER_PROJECT_ID must be the UUID');
    expect(seen).toEqual([]);
  });

  // The TypeScript stubs are imported at run time by URL: they live outside this
  // package, and a static import would pull them into the backend's tsc configs.
  const stub = (name: string) => import(pathToFileURL(path.join(INTEGRATIONS, 'platform-stubs', name)).href);

  // The stubs wait 3000 ms before each poll (netlify.ts, scan-verdict.ts). Only
  // that delay is made immediate, so a run that never authenticates polls its
  // 100 times quickly and fails on the header instead of on the test timeout.
  const realSetTimeout = globalThis.setTimeout;
  beforeEach(() => {
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number, ...args: unknown[]) =>
      realSetTimeout(fn, ms === 3000 ? 0 : ms, ...args)) as typeof setTimeout);
    return () => { vi.mocked(globalThis.setTimeout).mockRestore(); };
  });

  type NetlifyPreBuild = (a: { inputs: Record<string, string>; utils: unknown }) => Promise<void>;
  const netlifyRun = async (inputs: Record<string, string>) => {
    vi.stubEnv('CODEHARDENER_URL', base);
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const failures: string[] = [];
    try {
      const { onPreBuild } = (await stub('netlify.ts')) as { onPreBuild: NetlifyPreBuild };
      await onPreBuild({
        inputs,
        utils: { build: { failBuild: (m: string) => { failures.push(m); } }, status: { show: () => {} } },
      });
    } finally {
      log.mockRestore();
      vi.unstubAllEnvs();
    }
    return failures;
  };

  it('Netlify build plugin: onPreBuild', async () => {
    expect(await netlifyRun({ apiKey: KEY, failOn: 'high', projectId: PROJECT_ID })).toEqual([]);
    expectEveryRequestUsesApiKey(['POST /api/v1/scans', `GET /api/v1/scans/${SCAN_ID}`]);
    expectScanAccepted();
  }, 30_000);

  it('Netlify build plugin: no projectId fails the build before any request', async () => {
    const failures = await netlifyRun({ apiKey: KEY, failOn: 'high' });
    expect(failures.join(' ')).toContain('no project id');
    expect(seen).toEqual([]);
  }, 30_000);

  type VercelHandler = (p: unknown) => Promise<{ checkId: string; verdict: { conclusion: string } | null }>;
  const vercelPayload = {
    type: 'deployment.created',
    deployment: { id: 'dpl_1', url: 'example.vercel.app', meta: { githubRepo: 'https://github.com/example/repo' } },
    teamId: 'team_1',
  };

  it('Vercel integration: handleVercelWebhook (polls through scan-verdict.ts)', async () => {
    vi.stubEnv('CODEHARDENER_URL', base);
    vi.stubEnv('CODEHARDENER_API_KEY', KEY);
    vi.stubEnv('CODEHARDENER_PROJECT_ID', PROJECT_ID);
    try {
      const { handleVercelWebhook } = (await stub('vercel.ts')) as { handleVercelWebhook: VercelHandler };
      const r = await handleVercelWebhook(vercelPayload);
      expect(r.checkId).toBe(SCAN_ID);
      expect(r.verdict?.conclusion).toBe('passed');
    } finally {
      vi.unstubAllEnvs();
    }
    expectEveryRequestUsesApiKey(['POST /api/v1/scans', `GET /api/v1/scans/${SCAN_ID}`]);
    expectScanAccepted();
  }, 30_000);

  it('Vercel integration: no CODEHARDENER_PROJECT_ID throws before any request', async () => {
    vi.stubEnv('CODEHARDENER_URL', base);
    vi.stubEnv('CODEHARDENER_API_KEY', KEY);
    vi.stubEnv('CODEHARDENER_PROJECT_ID', '');
    try {
      const { handleVercelWebhook } = (await stub('vercel.ts')) as { handleVercelWebhook: VercelHandler };
      await expect(handleVercelWebhook(vercelPayload)).rejects.toThrow('CODEHARDENER_PROJECT_ID is not set');
    } finally {
      vi.unstubAllEnvs();
    }
    expect(seen).toEqual([]);
  }, 30_000);

  type ReplitAction = (a: string, c: Record<string, string>) => Promise<{ scanId: string; verdict: { conclusion: string } }>;

  it('Replit extension: handleReplitAction scan (polls through scan-verdict.ts)', async () => {
    vi.stubEnv('CODEHARDENER_URL', base);
    try {
      const { handleReplitAction } = (await stub('replit.ts')) as { handleReplitAction: ReplitAction };
      const r = await handleReplitAction('scan', { replId: 'repl_1', language: 'typescript', apiKey: KEY, projectId: PROJECT_ID });
      expect(r.scanId).toBe(SCAN_ID);
      expect(r.verdict.conclusion).toBe('passed');
    } finally {
      vi.unstubAllEnvs();
    }
    expectEveryRequestUsesApiKey(['POST /api/v1/scans', `GET /api/v1/scans/${SCAN_ID}`]);
    expectScanAccepted();
  }, 30_000);

  it('Replit extension: no context.projectId throws before any request', async () => {
    vi.stubEnv('CODEHARDENER_URL', base);
    try {
      const { handleReplitAction } = (await stub('replit.ts')) as { handleReplitAction: ReplitAction };
      await expect(handleReplitAction('scan', { replId: 'repl_1', language: 'typescript', apiKey: KEY })).rejects.toThrow('context.projectId is not set');
    } finally {
      vi.unstubAllEnvs();
    }
    expect(seen).toEqual([]);
  }, 30_000);

  it('no file under integrations/ sends an Authorization header with the Bearer scheme', () => {
    // Catches a request added later that the runs above do not reach.
    const files: string[] = [];
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = path.join(d, n);
        if (statSync(p).isDirectory()) walk(p);
        else files.push(p);
      }
    };
    walk(INTEGRATIONS);
    const offenders: string[] = [];
    for (const f of files) {
      readFileSync(f, 'utf8').split('\n').forEach((line, i) => {
        const t = line.trim();
        if (t.startsWith('#') || t.startsWith('//') || t.startsWith('*')) return;
        if (/Authorization['"]?\s*[:=]\s*[`'"]?\s*Bearer/i.test(t)) offenders.push(`${path.relative(REPO, f)}:${i + 1}`);
      });
    }
    expect(files.length).toBeGreaterThan(0);
    expect(offenders).toEqual([]);
  });
});
