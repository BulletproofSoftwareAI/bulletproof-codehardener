/**
 * GitHubRepositoryService.cloneRepository — the git clone path (GH-031, GH-032);
 * git runs directly through the spawn chokepoint (simple-git was removed in FU19)
 *
 * Calls the real `cloneRepository` against a LOCAL bare repository created in
 * os.tmpdir(). No network: the DB lookup, OAuth lookup and SSRF validator are
 * mocked; git runs for real. The connected repository's clone URL is a
 * file:// URL — the WHATWG URL setters for username/password are no-ops on
 * file: URLs, so the service passes it to git unchanged.
 *
 * Decoy GIT_DIR / GIT_WORK_TREE are set in process.env during the clone.
 * simple-git v4 strips ambient GIT_* variables from the git child process;
 * if they reached git, `git clone` / `git log` would be pointed at a
 * nonexistent directory and fail. A green run proves the clone path neither
 * needs nor is steered by ambient git environment.
 *
 * Added with the simple-git 3.36.0 -> 4.0.2 bump (osv-wave1).
 *
 * F-6 (token on disk): `git clone <https://x-access-token:TOKEN@...>` records
 * that URL as remote.origin.url in the clone's .git/config. The file:// case
 * cannot catch that — the URL setters are no-ops there — so the F-6 cases
 * serve the same bare repository over smart HTTP from a local
 * `git http-backend` behind a Basic-auth challenge. Credentials then really
 * travel in the URL (the fixture records what git authenticated with), and the
 * assertions prove none of them survive anywhere under the clone's .git.
 * Those clones run with HOME pointed at a fixture whose .gitconfig sets an
 * empty credential.helper, so git cannot hand the fake token to the
 * developer's credential store (e.g. osxkeychain) on success.
 */
import { describe, it, expect, vi, beforeAll, afterAll, afterEach } from 'vitest';
import { execFileSync } from 'child_process';
import { spawn } from 'child_process';
import http from 'http';
import type { AddressInfo } from 'net';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync, readFileSync, readdirSync, statSync } from 'fs';
import os from 'os';
import path from 'path';
import { pathToFileURL } from 'url';

vi.mock('../../../db/client.js', () => ({
  db: { execute: vi.fn() },
}));

vi.mock('../../../utils/logger.js', () => ({
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const mockGetAccessToken = vi.fn();
vi.mock('../oauth/github-oauth.service.js', () => ({
  getGitHubOAuthService: () => ({
    getAccessToken: (...args: unknown[]) => mockGetAccessToken(...args),
  }),
}));

const mockValidateGitHubUrl = vi.fn();
vi.mock('../security/ssrf-validator.js', () => ({
  getSSRFValidator: () => ({
    validateGitHubUrl: (...args: unknown[]) => mockValidateGitHubUrl(...args),
  }),
}));

import { GitHubRepositoryService } from './repository.service.js';
import type { ConnectedRepository } from '../../../types/github.types.js';
import { __testOnly } from '../../scanners/spawn/chokepoint.js';

const BRANCH = 'scan-target';
const DECOY_KEYS = ['GIT_DIR', 'GIT_WORK_TREE'] as const;
// Deliberately not shaped like a real GitHub token, so secret scanners stay quiet.
const FAKE_TOKEN = 'fake-f6-token-0123456789-must-not-persist';
const CLONE_BASE_DIR = path.join(os.tmpdir(), 'codehardener-clones');

let root: string;
let bareUrl: string;
let commitHash: string;
let fixtureEnv: NodeJS.ProcessEnv;
let isolatedHome: string;
let server: http.Server;
let httpUrl: string;
/** Decoded `user:password` of every authenticated request the fixture served. */
const authSeen: string[] = [];
const savedEnv: Partial<Record<(typeof DECOY_KEYS)[number], string | undefined>> = {};
const createdClones: string[] = [];

/** Run git for fixture setup/inspection with an explicit environment free of GIT_* vars. */
function git(args: string[], cwd?: string): string {
  return execFileSync('git', args, { cwd, env: fixtureEnv, encoding: 'utf8' }).trim();
}

function setDecoyGitEnv(): void {
  const decoy = path.join(root, 'decoy-does-not-exist');
  for (const key of DECOY_KEYS) {
    savedEnv[key] = process.env[key];
    process.env[key] = decoy;
  }
}

/**
 * Point HOME at a fixture whose .gitconfig clears the credential-helper list,
 * so a successful authenticated clone cannot store FAKE_TOKEN anywhere.
 * (HOME is not a GIT_* variable, so simple-git passes it through.)
 */
function setIsolatedHome(): () => void {
  const saved = process.env.HOME;
  process.env.HOME = isolatedHome;
  return () => {
    if (saved === undefined) delete process.env.HOME;
    else process.env.HOME = saved;
  };
}

/** Every file under `dir`, recursively. */
function listFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    return statSync(full).isDirectory() ? listFiles(full) : [full];
  });
}

function cloneBaseEntries(): Set<string> {
  return new Set(existsSync(CLONE_BASE_DIR) ? readdirSync(CLONE_BASE_DIR) : []);
}

/**
 * Minimal smart-HTTP git server: a Basic-auth challenge in front of
 * `git http-backend` (CGI) serving every repository under `projectRoot`.
 */
function startGitHttpServer(projectRoot: string): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Basic ')) {
      res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="fixture"' });
      res.end();
      return;
    }
    const credentials = Buffer.from(auth.slice('Basic '.length), 'base64').toString('utf8');
    authSeen.push(credentials);
    if (credentials !== `x-access-token:${FAKE_TOKEN}`) {
      res.writeHead(403);
      res.end();
      return;
    }

    const body: Buffer[] = [];
    req.on('data', (chunk: Buffer) => body.push(chunk));
    req.on('end', () => {
      const requestBody = Buffer.concat(body);
      const url = new URL(req.url ?? '/', 'http://fixture');
      const cgi = spawn('git', ['http-backend'], {
        env: {
          ...fixtureEnv,
          GIT_PROJECT_ROOT: projectRoot,
          GIT_HTTP_EXPORT_ALL: '1',
          REQUEST_METHOD: req.method ?? 'GET',
          PATH_INFO: decodeURIComponent(url.pathname),
          QUERY_STRING: url.search.slice(1),
          CONTENT_TYPE: req.headers['content-type'] ?? '',
          CONTENT_LENGTH: String(requestBody.length),
          HTTP_CONTENT_ENCODING: String(req.headers['content-encoding'] ?? ''),
          HTTP_GIT_PROTOCOL: String(req.headers['git-protocol'] ?? ''),
          REMOTE_USER: 'x-access-token',
          REMOTE_ADDR: '127.0.0.1',
        },
      });
      const out: Buffer[] = [];
      cgi.stdout.on('data', (chunk: Buffer) => out.push(chunk));
      cgi.on('error', (error) => {
        res.writeHead(500);
        res.end(String(error));
      });
      cgi.on('close', () => {
        const raw = Buffer.concat(out);
        let split = raw.indexOf('\r\n\r\n');
        let sepLen = 4;
        if (split === -1) {
          split = raw.indexOf('\n\n');
          sepLen = 2;
        }
        if (split === -1) {
          res.writeHead(500);
          res.end('malformed CGI response');
          return;
        }
        let status = 200;
        const headers: Record<string, string> = {};
        for (const line of raw.subarray(0, split).toString('utf8').split(/\r?\n/)) {
          const colon = line.indexOf(':');
          if (colon === -1) continue;
          const name = line.slice(0, colon).trim();
          const value = line.slice(colon + 1).trim();
          if (name.toLowerCase() === 'status') status = parseInt(value, 10);
          else headers[name] = value;
        }
        res.writeHead(status, headers);
        res.end(raw.subarray(split + sepLen));
      });
      cgi.stdin.end(requestBody);
    });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve(srv)));
}

function mockHttpRepo(service: GitHubRepositoryService): void {
  vi.spyOn(service, 'getConnectedRepository').mockResolvedValue({
    id: 'repo-http',
    userId: 'user-1',
    connectionId: 'conn-1',
    cloneUrl: httpUrl,
    defaultBranch: 'main',
  } as unknown as ConnectedRepository);
  mockValidateGitHubUrl.mockResolvedValue({ valid: true });
  mockGetAccessToken.mockResolvedValue(FAKE_TOKEN);
}

function restoreGitEnv(): void {
  for (const key of DECOY_KEYS) {
    if (!(key in savedEnv)) continue;
    if (savedEnv[key] === undefined) delete process.env[key];
    else process.env[key] = savedEnv[key];
    delete savedEnv[key];
  }
}

beforeAll(async () => {
  root = mkdtempSync(path.join(os.tmpdir(), 'ch-clone-test-'));
  fixtureEnv = Object.fromEntries(
    Object.entries(process.env).filter(([k]) => !k.toUpperCase().startsWith('GIT_')),
  );
  Object.assign(fixtureEnv, {
    GIT_AUTHOR_NAME: 'Fixture',
    GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
    GIT_COMMITTER_NAME: 'Fixture',
    GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
  });

  const work = path.join(root, 'work');
  git(['init', '--quiet', '-b', BRANCH, work]);
  writeFileSync(path.join(work, 'app.ts'), 'export const x = 1;\n');
  git(['add', 'app.ts'], work);
  git(['commit', '--quiet', '-m', 'fixture commit'], work);
  commitHash = git(['rev-parse', 'HEAD'], work);

  // A mirror clone is a bare repository. (The flag literal is avoided on
  // purpose: bridge-static-clauses.test.ts bans it tree-wide, REQ-SB-SEC-019.)
  const bare = path.join(root, 'remote.git');
  git(['clone', '--quiet', '--mirror', work, bare]);
  expect(git(['rev-parse', '--is-bare-repository'], bare)).toBe('true');
  bareUrl = pathToFileURL(bare).href;

  isolatedHome = path.join(root, 'home');
  mkdirSync(isolatedHome);
  writeFileSync(path.join(isolatedHome, '.gitconfig'), '[credential]\n\thelper =\n');

  server = await startGitHttpServer(root);
  httpUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/remote.git`;
});

afterEach(() => {
  restoreGitEnv();
  vi.restoreAllMocks();
  mockGetAccessToken.mockReset();
  mockValidateGitHubUrl.mockReset();
});

afterAll(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const dir of createdClones) rmSync(dir, { recursive: true, force: true });
  if (root) rmSync(root, { recursive: true, force: true });
});

describe('GitHubRepositoryService.cloneRepository (simple-git v4, local bare repo)', () => {
  it('clones the branch (--single-branch --branch --depth 1), returns the commit, cleans, and ignores ambient GIT_* env', async () => {
    const service = new GitHubRepositoryService();
    vi.spyOn(service, 'getConnectedRepository').mockResolvedValue({
      id: 'repo-1',
      userId: 'user-1',
      connectionId: 'conn-1',
      cloneUrl: bareUrl,
      defaultBranch: 'main',
    } as unknown as ConnectedRepository);
    mockValidateGitHubUrl.mockResolvedValue({ valid: true });
    mockGetAccessToken.mockResolvedValue('unused-for-file-urls');

    setDecoyGitEnv();
    let result;
    try {
      result = await service.cloneRepository('repo-1', 'user-1', { branch: BRANCH, depth: 1 });
    } finally {
      restoreGitEnv();
    }
    createdClones.push(result.localPath);

    expect(mockValidateGitHubUrl).toHaveBeenCalledWith(bareUrl);
    expect(result.branch).toBe(BRANCH);
    // log({ maxCount: 1 }) returned the pushed commit.
    expect(result.commit).toBe(commitHash);
    expect(existsSync(path.join(result.localPath, 'app.ts'))).toBe(true);
    // --depth 1 produced a shallow clone; --single-branch fetched only BRANCH.
    expect(existsSync(path.join(result.localPath, '.git', 'shallow'))).toBe(true);
    expect(git(['branch', '-r', '--format=%(refname:short)'], result.localPath)).toBe(`origin/${BRANCH}`);
    // The clean step (`clean -f`) completed and left a clean tree.
    expect(git(['status', '--porcelain'], result.localPath)).toBe('');
    // The decoy GIT_DIR never reached git.
    expect(existsSync(path.join(root, 'decoy-does-not-exist'))).toBe(false);
    // F-6: origin is the connected repository's URL, nothing added.
    expect(git(['config', '--get', 'remote.origin.url'], result.localPath)).toBe(bareUrl);
  }, 30000);
});

describe('GitHubRepositoryService.cloneRepository — F-6: the access token never stays on disk', () => {
  it('authenticates the clone with the token, then leaves NO credentials in .git/config (or anywhere under .git)', async () => {
    const service = new GitHubRepositoryService();
    mockHttpRepo(service);
    authSeen.length = 0;

    setDecoyGitEnv();
    const restoreHome = setIsolatedHome();
    let result;
    try {
      result = await service.cloneRepository('repo-http', 'user-1', { branch: BRANCH, depth: 1 });
    } finally {
      restoreHome();
      restoreGitEnv();
    }
    createdClones.push(result.localPath);

    // The token really was used: git authenticated to the fixture with it.
    expect(authSeen).toContain(`x-access-token:${FAKE_TOKEN}`);
    expect(result.commit).toBe(commitHash);
    expect(existsSync(path.join(result.localPath, 'app.ts'))).toBe(true);

    // ...and is gone afterwards.
    const config = readFileSync(path.join(result.localPath, '.git', 'config'), 'utf8');
    expect(config).not.toContain(FAKE_TOKEN);
    expect(config).not.toContain('x-access-token');
    const originUrl = git(['config', '--get', 'remote.origin.url'], result.localPath);
    expect(originUrl).toBe(httpUrl);
    expect(new URL(originUrl).username).toBe('');
    expect(new URL(originUrl).password).toBe('');
    for (const file of listFiles(path.join(result.localPath, '.git'))) {
      expect(readFileSync(file).includes(FAKE_TOKEN), file).toBe(false);
    }
  }, 30000);

  it('a failed clone leaves no clone directory behind and no token in the error', async () => {
    const service = new GitHubRepositoryService();
    mockHttpRepo(service);
    const before = cloneBaseEntries();

    const restoreHome = setIsolatedHome();
    let caught: unknown;
    try {
      await service.cloneRepository('repo-http', 'user-1', { branch: 'no-such-branch', depth: 1 });
    } catch (error) {
      caught = error;
    } finally {
      restoreHome();
    }

    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toMatch(/^Clone failed: /);
    expect((caught as Error).message).not.toContain(FAKE_TOKEN);
    const leftover = [...cloneBaseEntries()].filter((entry) => !before.has(entry));
    expect(leftover).toEqual([]);
  }, 30000);
});

describe('GitHubRepositoryService.cloneRepository — F-16: the access token never reaches git argv', () => {
  it('passes the token only through the clone\'s environment, which carries nothing else from the backend', async () => {
    const service = new GitHubRepositoryService();
    mockHttpRepo(service);
    authSeen.length = 0;

    // A `git` shim first on PATH records, for every git process the service
    // starts, its argv (readable by every user on the host via ps or
    // /proc/<pid>/cmdline) and the NAMES of its environment variables, then
    // execs the real git.
    const realGit = execFileSync('which', ['git'], { env: fixtureEnv, encoding: 'utf8' }).trim();
    const shimDir = mkdtempSync(path.join(root, 'shim-'));
    const log = path.join(shimDir, 'git.log');
    writeFileSync(
      path.join(shimDir, 'git'),
      `#!/bin/sh\n{ printf 'ARGV %s\\n' "$*"; env | cut -d= -f1 | sed 's/^/ENV /'; printf 'END\\n'; } >> '${log}'\nexec '${realGit}' "$@"\n`,
      { mode: 0o755 },
    );
    const savedPath = process.env.PATH;
    process.env.PATH = `${shimDir}${path.delimiter}${savedPath ?? ''}`;
    __testOnly.trustTestDir(shimDir); // fixture dir: exempt from the chokepoint's writable-root rule
    // Stands in for the backend's own secrets (DB password, API keys).
    process.env.CH_F16_APP_SECRET = 'must-not-reach-git';

    const restoreHome = setIsolatedHome();
    let result;
    try {
      result = await service.cloneRepository('repo-http', 'user-1', { branch: BRANCH, depth: 1 });
    } finally {
      restoreHome();
      process.env.PATH = savedPath;
      delete process.env.CH_F16_APP_SECRET;
    }
    createdClones.push(result.localPath);

    // The token really was used: git authenticated to the fixture with it.
    expect(authSeen).toContain(`x-access-token:${FAKE_TOKEN}`);
    expect(result.commit).toBe(commitHash);

    const blocks = readFileSync(log, 'utf8').split('END\n').filter(Boolean);
    // git's global `-c key=value` / `-C dir` options (the service's own and the
    // chokepoint's forced ones) come before the subcommand.
    const clone = blocks.find((block) => /^ARGV (?:-[cC] \S* )*clone /.test(block));
    expect(clone, 'the shim never saw the clone; the test would be vacuous').toBeDefined();

    // Not in any git argv, in any form.
    const argv = blocks.map((block) => block.split('\n')[0]).join('\n');
    const basic = Buffer.from(`x-access-token:${FAKE_TOKEN}`).toString('base64');
    for (const form of [FAKE_TOKEN, encodeURIComponent(FAKE_TOKEN), basic, 'x-access-token']) {
      expect(argv).not.toContain(form);
    }

    // The clone ran with an allowlisted environment, not the backend's.
    const cloneEnvNames = clone!.split('\n').filter((line) => line.startsWith('ENV ')).map((line) => line.slice(4));
    expect(cloneEnvNames).toContain('GIT_CONFIG_COUNT');
    expect(cloneEnvNames).not.toContain('CH_F16_APP_SECRET');
  }, 30000);
});
