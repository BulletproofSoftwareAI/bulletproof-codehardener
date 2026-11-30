/**
 * A scanned checkout must not be able to make git run a command by being a
 * "partial clone".
 *
 * A checkout's own `.git/config` can say that objects it lacks are to be
 * fetched from a promisor remote (`extensions.partialClone`,
 * `remote.<name>.promisor`) and name the command that fetch runs
 * (`remote.<name>.uploadpack` for a path remote, `core.sshCommand` for an ssh
 * one). A read-only git command that meets a missing object then starts that
 * command. Measured 2026-11-14 with git 2.52.1 (the scanner image) and 2.54.0,
 * with the product's arguments at the time
 * (`-c core.hooksPath=/dev/null -c core.fsmonitor= -c protocol.ext.allow=never`):
 *
 *   ls-files -z            (sparse index, tree missing)  -> the command ran
 *   archive HEAD           (tree missing)                -> the command ran
 *   log -p                 (what gitleaks runs itself)   -> the command ran
 *   any of them + GIT_NO_LAZY_FETCH=1                    -> did not run
 *   any of them + -c protocol.<p>.allow=never            -> did not run ("transport 'file' not allowed")
 *   ls-files + -c protocol.allow=never only, repository
 *     config protocol.file.allow=always                  -> the command ran (hence one key per protocol)
 *   ls-files -z --sparse                                 -> did not run (the index is not expanded)
 *
 * `git archive` on the scan target is scorecard's call and predates the
 * tracked-file listing; `ls-files` is the listing's, on every scan.
 *
 * The fixture is built here with real git: a repository whose "transport
 * command" only creates an empty marker file. Each case first proves the
 * fixture is live (git run directly, without the chokepoint, creates the
 * marker), then that the same call through the chokepoint does not.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync, chmodSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgv, execArgvTolerant } from '../argv-exec.js';
import { GIT_SAFE_ARGS } from '../scan-target.js';
import { loadTrackedFiles, clearTrackedFilesCache } from '../tracked-files.js';

/** git that can write a sparse index (2.32+); null and the reason when it cannot build the fixture. */
const gitProblem = ((): string | null => {
  let version: string;
  try { version = execFileSync('git', ['--version'], { encoding: 'utf8' }); } catch { return 'git is not installed'; }
  const m = /(\d+)\.(\d+)/.exec(version);
  if (!m) return `cannot read the git version from ${JSON.stringify(version.trim())}`;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  return major > 2 || (major === 2 && minor >= 32) ? null : `git ${m[0]} cannot write a sparse index (2.32 or later is needed)`;
})();

let saidWhy = false;
if (gitProblem) {
  // Loud: this is a security regression test, and a run without it must say so.
  saidWhy = true;
  console.warn(
    `\n${'!'.repeat(78)}\n`
    + `SKIPPED: spawn/git-lazy-fetch.test.ts did NOT run: ${gitProblem}.\n`
    + 'The check that a scanned repository cannot run a command through git\'s lazy fetch\n'
    + 'was not made in this run. Set GIT_LAZY_FETCH_TEST_REQUIRED=1 to make this a failure.\n'
    + `${'!'.repeat(78)}\n`,
  );
}

const GIT_ENV = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', LC_ALL: 'C', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
/** The arguments the product passed before this fix (GIT_SAFE_ARGS plus what the chokepoint forced then). */
const BEFORE = ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=', '-c', 'protocol.ext.allow=never'];

let base: string;
let n = 0;

interface Fixture { repo: string; marker: string }

/** A partial clone with a sparse index, one tree and one blob missing, whose remote's command creates `marker`. */
function hostileRepo(kind: 'uploadpack' | 'sshCommand', extraConfig: Array<[string, string]> = []): Fixture {
  const dir = path.join(base, `fx${n++}`);
  const repo = path.join(dir, 'repo');
  const marker = path.join(dir, 'MARKER');
  mkdirSync(repo, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '-q', '-b', 'main', '.');
  git('config', 'user.email', 'a@example.invalid');
  git('config', 'user.name', 'fixture');
  for (const [rel, text] of [['top.txt', '1\n'], ['a/deep/f.txt', '2\n'], ['b/g.txt', '3\n']]) {
    mkdirSync(path.dirname(path.join(repo, rel)), { recursive: true });
    writeFileSync(path.join(repo, rel), text);
  }
  git('add', '-A');
  git('commit', '-q', '-m', 'init');
  git('sparse-checkout', 'init', '--cone', '--sparse-index');
  git('sparse-checkout', 'set', 'a');
  git('config', 'extensions.partialClone', 'origin');
  git('config', 'remote.origin.promisor', 'true');
  git('config', 'remote.origin.partialclonefilter', 'blob:none');
  if (kind === 'uploadpack') {
    git('config', 'remote.origin.url', path.join(dir, 'nowhere'));
    git('config', 'remote.origin.uploadpack', `touch ${marker};false`);
  } else {
    // Never connects anywhere: the "ssh" program is the marker command.
    git('config', 'remote.origin.url', 'ssh://localhost.invalid/nowhere');
    git('config', 'core.sshCommand', `touch ${marker};false`);
  }
  for (const [k, v] of extraConfig) git('config', k, v);
  for (const object of [git('rev-parse', 'HEAD:b'), git('rev-parse', 'HEAD:b/g.txt')]) {
    const file = path.join(repo, '.git', 'objects', object.slice(0, 2), object.slice(2));
    chmodSync(file, 0o600);
    rmSync(file);
  }
  return { repo, marker };
}

/** git run directly (no chokepoint), tolerating its exit code. */
function rawGit(args: string[], env: Record<string, string> = {}): void {
  try { execFileSync('git', args, { env: { ...GIT_ENV, ...env }, stdio: 'ignore', timeout: 30_000 }); } catch { /* the exit code is not what is measured */ }
}

const required = process.env.GIT_LAZY_FETCH_TEST_REQUIRED === '1';

describe('git lazy fetch: the test can run', () => {
  it('git can build the fixture, or the run says loudly that it could not (a failure with GIT_LAZY_FETCH_TEST_REQUIRED=1)', () => {
    if (required) expect(gitProblem).toBeNull();
    else expect(saidWhy).toBe(gitProblem !== null);
  });
});

describe.skipIf(gitProblem !== null)('a partial-clone checkout cannot run its transport command through the product\'s git calls (real git)', () => {
  beforeAll(() => { base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-git-lazy-'))); });
  afterAll(() => { rmSync(base, { recursive: true, force: true }); });
  beforeEach(() => { clearTrackedFilesCache(); });

  const lsFiles = (repo: string) => ['-C', repo, 'ls-files', '-z'];
  const archive = (repo: string) => ['-C', repo, 'archive', '--format=tar', '--output', path.join(path.dirname(repo), 'out.tar'), 'HEAD'];
  const logPatch = (repo: string) => ['-C', repo, 'log', '-p', '-1'];

  describe.each([
    ['remote.<name>.uploadpack (path remote)', 'uploadpack'],
    ['core.sshCommand (ssh remote)', 'sshCommand'],
  ] as const)('%s', (_name, kind) => {
    it.each([
      ['ls-files -z (the tracked-file listing, every scan)', 'tracked-files', lsFiles],
      ['archive HEAD (scorecard)', 'scorecard', archive],
      ['log -p (repository.service; also what gitleaks runs itself)', 'repository.service', logPatch],
    ] as const)('%s: the fixture is live, and the chokepoint call does not run the command', async (_what, adapter, args) => {
      // Positive control: the product's earlier arguments, without the chokepoint -> the command runs.
      const live = hostileRepo(kind);
      rawGit([...BEFORE, ...args(live.repo)]);
      expect(existsSync(live.marker), 'the fixture must run its command when git is not restrained').toBe(true);

      const fx = hostileRepo(kind);
      await execArgvTolerant(adapter, 'git', [...GIT_SAFE_ARGS, ...args(fx.repo)], { timeout: 30_000, env: { LC_ALL: 'C' } });
      expect(existsSync(fx.marker), 'the command ran through the chokepoint').toBe(false);
    });
  });

  it('a repository that sets protocol.file.allow=always for itself still cannot', async () => {
    const config: Array<[string, string]> = [['protocol.file.allow', 'always'], ['protocol.allow', 'always']];
    const live = hostileRepo('uploadpack', config);
    rawGit([...BEFORE, '-c', 'protocol.allow=never', ...lsFiles(live.repo)]);
    expect(existsSync(live.marker), 'the generic protocol.allow alone does not stop it').toBe(true);

    const fx = hostileRepo('uploadpack', config);
    await execArgvTolerant('tracked-files', 'git', [...GIT_SAFE_ARGS, ...lsFiles(fx.repo)], { timeout: 30_000, env: { LC_ALL: 'C' } });
    expect(existsSync(fx.marker)).toBe(false);
  });

  it('each layer stops it on its own with this git: the variable, the per-protocol keys, and ls-files --sparse', () => {
    const byVariable = hostileRepo('uploadpack');
    rawGit([...BEFORE, ...archive(byVariable.repo)], { GIT_NO_LAZY_FETCH: '1' });
    expect(existsSync(byVariable.marker), 'GIT_NO_LAZY_FETCH=1').toBe(false);

    const byProtocol = hostileRepo('sshCommand');
    rawGit([...BEFORE, '-c', 'protocol.allow=never', '-c', 'protocol.file.allow=never', '-c', 'protocol.ssh.allow=never', ...archive(byProtocol.repo)]);
    expect(existsSync(byProtocol.marker), 'protocol.<name>.allow=never').toBe(false);

    const bySparse = hostileRepo('uploadpack');
    rawGit([...BEFORE, ...lsFiles(bySparse.repo), '--sparse']);
    expect(existsSync(bySparse.marker), 'ls-files --sparse').toBe(false);
  });

  it('the tracked-file listing of such a checkout lists the sparse directory as one entry and runs nothing', async () => {
    const fx = hostileRepo('uploadpack');
    const tracked = await loadTrackedFiles(fx.repo);
    expect(existsSync(fx.marker)).toBe(false);
    expect(tracked).not.toBeNull();
    expect(tracked!.has('top.txt')).toBe(true);
    expect(tracked!.has('a/deep/f.txt')).toBe(true);
    // Not expanded: `b/` is one entry, and nothing of it is in the working tree.
    expect(tracked!.has('b/')).toBe(true);
    expect(tracked!.has('b/g.txt')).toBe(false);
    expect(readdirSync(fx.repo).sort()).toEqual(['.git', 'a', 'top.txt']);
  });

  it('the product\'s own clone still works with the variable forced (a shallow clone is not a lazy fetch)', async () => {
    const dir = path.join(base, 'clone-src');
    mkdirSync(dir, { recursive: true });
    const git = (...args: string[]) => execFileSync('git', ['-C', dir, ...args], { env: GIT_ENV, stdio: 'ignore' });
    git('init', '-q', '-b', 'main', '.');
    git('config', 'user.email', 'a@example.invalid');
    git('config', 'user.name', 'fixture');
    writeFileSync(path.join(dir, 'f.txt'), 'x\n');
    git('add', '-A');
    git('commit', '-q', '-m', 'init');
    const into = path.join(base, 'clone-dst');
    await execArgv('scan-target', 'git', [...GIT_SAFE_ARGS, 'clone', '--depth', '1', '--branch', 'main', '--', `file://${dir}`, into], { timeout: 60_000, env: { LC_ALL: 'C' } });
    expect(existsSync(path.join(into, 'f.txt'))).toBe(true);
    await execArgv('scan-target', 'git', [...GIT_SAFE_ARGS, '-C', into, 'fetch', '--no-tags', 'origin', 'main'], { timeout: 60_000, env: { LC_ALL: 'C' } });
  });
});

describe('git lazy fetch: what the chokepoint hands to every start', () => {
  // The real chokepoint, with the process start recorded instead of made.
  const started: Array<{ file: string; args: string[]; env: Record<string, string> }> = [];
  let startTool: typeof import('./chokepoint.js')['startTool'];
  let isToolRefused: typeof import('./chokepoint.js')['isToolRefused'];
  let takeRefusals: typeof import('./chokepoint.js')['takeRefusals'];

  beforeAll(async () => {
    vi.resetModules();
    vi.doMock('child_process', async (orig) => {
      const actual = await orig<typeof import('child_process')>();
      const { EventEmitter } = await import('node:events');
      return {
        ...actual,
        spawn: vi.fn((file: string, args: string[], opts: { env: Record<string, string> }) => {
          started.push({ file, args, env: opts.env });
          return Object.assign(new EventEmitter(), { pid: undefined, stdout: new EventEmitter(), stderr: new EventEmitter(), stdin: { end() {}, write() { return true; }, on() {} }, kill() { return true; } });
        }),
      };
    });
    ({ startTool, isToolRefused, takeRefusals } = await import('./chokepoint.js'));
  });
  afterAll(() => { vi.doUnmock('child_process'); vi.resetModules(); });
  beforeEach(() => { started.length = 0; });

  const protocolKeys = (args: string[]) => args.filter((a) => /^protocol\..*allow=/.test(a)).sort();
  const ALL_OFF = ['protocol.allow=never', 'protocol.ext.allow=never', 'protocol.file.allow=never', 'protocol.ftp.allow=never',
    'protocol.ftps.allow=never', 'protocol.git.allow=never', 'protocol.http.allow=never', 'protocol.https.allow=never', 'protocol.ssh.allow=never'];

  it('GIT_NO_LAZY_FETCH=1 is in the environment of git and of every other tool (gitleaks runs git itself)', () => {
    startTool('tracked-files', 'git', ['-C', '/scan-target', 'ls-files', '-z'], { env: {} });
    startTool('gitleaks', 'gitleaks', ['detect'], { env: {} });
    startTool('scan-target', 'git', ['clone', '--depth', '1', '--', 'https://example.invalid/r.git', '/scan-target'], { env: { GIT_NO_LAZY_FETCH: '1' } });
    expect(started.map((s) => s.env.GIT_NO_LAZY_FETCH)).toEqual(['1', '1', '1']);
  });

  it.each(['0', 'false', '', 'no', 'true'])('a caller that sets GIT_NO_LAZY_FETCH=%j is refused', (value) => {
    let err: unknown;
    try { startTool('tracked-files', 'git', ['-C', '/scan-target', 'ls-files'], { env: { GIT_NO_LAZY_FETCH: value } }); } catch (e) { err = e; }
    expect(isToolRefused(err)).toBe(true);
    expect(String((err as Error).message)).toContain('GIT_NO_LAZY_FETCH');
    expect(takeRefusals().length).toBeGreaterThan(0);
    expect(started).toHaveLength(0);
  });

  it.each([
    ['ls-files', ['-C', '/scan-target', 'ls-files', '-z']],
    ['archive', ['-C', '/scan-target', 'archive', '--format=tar', 'HEAD']],
    ['log', ['-C', '/scan-target', 'log', '-1']],
    ['checkout', ['-C', '/scan-target', 'checkout', '-f', '--detach', 'abc']],
    ['rev-parse', ['-C', '/scan-target', 'rev-parse', 'HEAD']],
    ['ls-remote (not a call the product makes)', ['ls-remote', 'origin']],
  ])('git %s gets every transport switched off, after any -c of the caller', (_sub, args) => {
    startTool('scan-target', 'git', ['-c', 'protocol.allow=always', ...args], { env: {} });
    const out = started[0].args;
    expect(protocolKeys(out)).toEqual([...ALL_OFF, 'protocol.allow=always'].sort());
    expect(out.lastIndexOf('protocol.allow=never')).toBeGreaterThan(out.indexOf('protocol.allow=always'));
    // Global options, so before the subcommand, whose own arguments are untouched.
    const sub = args.findIndex((a) => !a.startsWith('-') && a !== '/scan-target');
    expect(out.slice(out.length - (args.length - sub))).toEqual(args.slice(sub));
    expect(out.lastIndexOf('protocol.ssh.allow=never')).toBeLessThan(out.length - (args.length - sub));
  });

  it.each([
    ['clone', ['clone', '--depth', '1', '--', 'https://example.invalid/r.git', '/scan-target']],
    ['fetch', ['-C', '/scan-target', 'fetch', '--no-tags', 'origin', 'main']],
  ])('git %s, the product\'s own remote call, keeps its transport (only ext is off)', (_sub, args) => {
    startTool('scan-target', 'git', args, { env: {} });
    expect(protocolKeys(started[0].args)).toEqual(['protocol.ext.allow=never']);
  });

  it('a caller cannot hand git a per-protocol allow of its own', () => {
    let err: unknown;
    try { startTool('scan-target', 'git', ['-c', 'protocol.file.allow=always', '-C', '/scan-target', 'ls-files'], { env: {} }); } catch (e) { err = e; }
    expect(isToolRefused(err)).toBe(true);
    takeRefusals();
  });
});
