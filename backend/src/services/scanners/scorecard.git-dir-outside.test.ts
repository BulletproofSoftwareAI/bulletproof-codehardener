/**
 * scorecard must not measure a repository other than the scan target.
 *
 * A `.git` FILE holds `gitdir: <path>`; git follows it. `git archive HEAD` on a
 * target whose `.git` file names a second repository exports the SECOND
 * repository's commit (measured 2026-11-14, git 2.54.0, with the adapter's
 * arguments through the chokepoint: the tar holds the second repository's
 * file). Nothing runs, but scorecard's findings would be about a repository
 * that was not scanned. The adapter now asks git where the git directory is
 * and skips when it, or a worktree's shared directory, is outside the target.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';

// Only this one path is answered for: the adapter's "is there a .git" check on its fixed target.
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return { ...actual, default: actual, existsSync: (p: import('fs').PathLike) => (String(p) === '/scan-target/.git' ? true : actual.existsSync(p)) };
});

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgvTolerant } from './argv-exec.js';
import { GIT_SAFE_ARGS } from './scan-target.js';
import { gitDirOutside, runScorecard } from './scorecard.js';
import * as noThrow from '../../utils/execFileNoThrow.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const hasGit = ((): boolean => { try { execFileSync('git', ['--version']); return true; } catch { return false; } })();
if (!hasGit) console.warn(`\n${'!'.repeat(78)}\nSKIPPED: scorecard.git-dir-outside.test.ts did NOT run its real-git cases: git is not installed.\n${'!'.repeat(78)}\n`);

const GIT_ENV = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', LC_ALL: 'C', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
let base: string;

function repo(name: string, file: string): string {
  const dir = path.join(base, name);
  mkdirSync(dir, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', dir, ...args], { env: GIT_ENV, stdio: 'ignore' });
  git('init', '-q', '-b', 'main', '.');
  git('config', 'user.email', 'a@example.invalid');
  git('config', 'user.name', 'fixture');
  writeFileSync(path.join(dir, file), 'x\n');
  git('add', '-A');
  git('commit', '-q', '-m', 'init');
  return dir;
}

describe.skipIf(!hasGit)('the git directory of a scan target (real git, real chokepoint)', () => {
  beforeAll(() => { base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-scorecard-gitdir-'))); });
  afterAll(() => { rmSync(base, { recursive: true, force: true }); });

  it('an ordinary checkout: its git directory is inside it', async () => {
    expect(await gitDirOutside(repo('own', 'mine.txt'))).toBeNull();
  });

  it('a .git file naming another repository: the export would be the other repository\'s, and it is reported as outside', async () => {
    const other = repo('other', 'theirs.txt');
    const target = path.join(base, 'target');
    mkdirSync(target);
    writeFileSync(path.join(target, 'mine.txt'), 'x\n');
    writeFileSync(path.join(target, '.git'), `gitdir: ${path.join(other, '.git')}\n`);

    // Positive control: what the adapter's export produced before.
    const tar = path.join(base, 'out.tar');
    await execArgvTolerant('scorecard', 'git', [...GIT_SAFE_ARGS, '-C', target, 'archive', '--format=tar', '--output', tar, 'HEAD'], { timeout: 30_000, env: { LC_ALL: 'C' } });
    expect(execFileSync('tar', ['-tf', tar], { encoding: 'utf8' }).trim()).toBe('theirs.txt');

    expect(await gitDirOutside(target)).toBe(path.join(other, '.git'));
  });

  it('a linked worktree scanned on its own: the shared git directory is outside it', async () => {
    const main = repo('main-checkout', 'f.txt');
    const linked = path.join(base, 'linked');
    execFileSync('git', ['-C', main, 'worktree', 'add', '-q', '--detach', linked], { env: GIT_ENV, stdio: 'ignore' });
    expect(await gitDirOutside(linked)).not.toBeNull();
  });

  it('a .git directory of its own whose commondir names another repository: the objects are the other repository\'s', async () => {
    const other = repo('other-common', 'theirs.txt');
    const target = path.join(base, 'target-common');
    mkdirSync(path.join(target, '.git'), { recursive: true });
    writeFileSync(path.join(target, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(path.join(target, '.git', 'commondir'), `${path.join(other, '.git')}\n`);
    expect(await gitDirOutside(target)).toBe(path.join(other, '.git'));
  });

  it('a directory that is not a checkout: git cannot say, so it is not "outside" (the export fails on its own)', async () => {
    const dir = path.join(base, 'plain');
    mkdirSync(dir);
    expect(await gitDirOutside(dir)).toBeNull();
  });
});

describe('runScorecard on a target whose git directory is outside it', () => {
  it('skips with no_git_repo and a hint, and neither exports nor runs scorecard', async () => {
    const calls: string[][] = [];
    vi.spyOn(noThrow, 'execFileNoThrow').mockImplementation(async (_adapter, command, args = []) => {
      calls.push([command, ...args]);
      return { stdout: args.includes('rev-parse') ? '/elsewhere/repo/.git\n/elsewhere/repo/.git\n' : '', stderr: '', status: 'success', code: 0 };
    });
    const r = await runScorecard({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: ['scorecard'] } as ScanJobData);
    vi.restoreAllMocks();
    expect(r.skipped).toBe(true);
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('no_git_repo');
    expect(r.skipHint).toMatch(/outside the scan target/);
    expect(calls.map((c) => c[c.indexOf('rev-parse')])).toContain('rev-parse');
    expect(r.findings).toEqual([]);
    expect(calls.some((c) => c.includes('archive'))).toBe(false);
    expect(calls.some((c) => c[0] === 'scorecard')).toBe(false);
  });
});
