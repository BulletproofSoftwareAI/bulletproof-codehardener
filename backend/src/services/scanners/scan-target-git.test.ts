/**
 * /scan-target/.git across scans, with REAL git.
 *
 * A scanned repository's code (an npm `postinstall`, a test suite) runs in the
 * checkout and can write `.git/hooks/*` and `.git/config` (core.fsmonitor,
 * core.hooksPath). The independent check measured a planted post-checkout hook
 * running in the NEXT scan of the same repository, inside the checkout step,
 * with the clone's Authorization header in its environment. Now:
 *  - every scan empties the directory and clones again: nothing an earlier scan
 *    wrote under .git survives, and no hook runs;
 *  - every git call the scanner makes carries `-c core.hooksPath=/dev/null
 *    -c core.fsmonitor=` (GIT_SAFE_ARGS), so even a checkout that holds a
 *    planted hook or fsmonitor command runs neither.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createGitRunner, prepareRepoCheckout, GIT_SAFE_ARGS } from './scan-target.js';

const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();

let root: string;
let origin: string;
/** A git with no user or system config of the host, for building the fixture. */
const g = (cwd: string, ...args: string[]) => execFileSync('git', args, {
  cwd, stdio: ['ignore', 'pipe', 'pipe'],
  env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: root, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com' },
}).toString();

/** Plant what a repository's code could write: a post-checkout hook, a hooksPath and an fsmonitor command, each writing a marker. */
function plant(checkout: string, markers: string): void {
  const hook = (name: string) => `#!/bin/sh\necho "${name} $(env | grep -c GIT_CONFIG_VALUE)" >> '${markers}/${name}'\n`;
  for (const h of ['post-checkout', 'pre-commit', 'reference-transaction', 'post-index-change']) {
    writeFileSync(path.join(checkout, '.git', 'hooks', h), hook(h));
    chmodSync(path.join(checkout, '.git', 'hooks', h), 0o755);
  }
  const alt = path.join(checkout, '.planted-hooks');
  mkdirSync(alt, { recursive: true });
  writeFileSync(path.join(alt, 'post-checkout'), hook('hookspath'));
  chmodSync(path.join(alt, 'post-checkout'), 0o755);
  const fsmon = path.join(checkout, '.planted-fsmonitor');
  writeFileSync(fsmon, `#!/bin/sh\necho fsmonitor >> '${markers}/fsmonitor'\n`);
  chmodSync(fsmon, 0o755);
  g(checkout, 'config', 'core.fsmonitor', fsmon);
  g(checkout, 'config', 'core.hooksPath', alt);
}

beforeAll(() => {
  if (!hasGit) return;
  root = mkdtempSync(path.join(tmpdir(), 'ch-scan-target-git-'));
  const work = path.join(root, 'work');
  mkdirSync(work);
  g(work, 'init', '-q', '-b', 'main');
  writeFileSync(path.join(work, 'package.json'), '{"name":"t"}\n');
  g(work, 'add', 'package.json');
  g(work, 'commit', '-q', '-m', 'one');
  writeFileSync(path.join(work, 'b.txt'), 'b\n');
  g(work, 'add', 'b.txt');
  g(work, 'commit', '-q', '-m', 'two');
  // The "remote" is this repository itself (a non-bare repository serves clones and fetches).
  origin = work;
});

describe.skipIf(!hasGit)('a checkout that repository code wrote into is never reused', () => {
  it('the next scan of the same repository runs no planted hook or fsmonitor command, and starts from a fresh clone', async () => {
    const target = path.join(root, 'scan-target');
    const markers = path.join(root, 'markers-1');
    mkdirSync(target);
    mkdirSync(markers);
    const req = { targetDir: target, repoUrl: `file://${origin}`, branch: 'main' };

    const first = await prepareRepoCheckout(req);
    expect(first.mode).toBe('clone');
    // What a repository's postinstall could do between two scans.
    plant(target, markers);
    writeFileSync(path.join(target, 'left-by-repo-code.txt'), 'x');

    const second = await prepareRepoCheckout(req);
    expect(second.mode).toBe('clone');
    expect(second.headSha).toBe(first.headSha);
    expect(readdirSync(markers)).toEqual([]);
    // Nothing the earlier scan wrote is left: no hooks, no config, no files.
    expect(existsSync(path.join(target, '.planted-hooks'))).toBe(false);
    expect(existsSync(path.join(target, 'left-by-repo-code.txt'))).toBe(false);
    expect(existsSync(path.join(target, '.git', 'hooks', 'post-checkout'))).toBe(false);
    // `git config --get` exits 1 when the key is unset.
    expect(() => g(target, 'config', '--get', 'core.fsmonitor')).toThrow();
    expect(() => g(target, 'config', '--get', 'core.hooksPath')).toThrow();
  });

  it('a commit-pinned scan (checkout --detach) of a planted checkout runs nothing either', async () => {
    const target = path.join(root, 'scan-target-pin');
    const markers = path.join(root, 'markers-2');
    mkdirSync(target);
    mkdirSync(markers);
    const first = await prepareRepoCheckout({ targetDir: target, repoUrl: `file://${origin}`, branch: 'main' });
    plant(target, markers);
    const sha = g(origin, 'rev-parse', 'main~1').trim();
    const out = await prepareRepoCheckout({ targetDir: target, repoUrl: `file://${origin}`, branch: 'main', commitSha: sha });
    expect(out.headSha).toBe(sha);
    expect(out.headSha).not.toBe(first.headSha);
    expect(readdirSync(markers)).toEqual([]);
  });
});

describe.skipIf(!hasGit)('GIT_SAFE_ARGS: no hook and no fsmonitor command runs, even in a planted checkout', () => {
  it('createGitRunner prepends them to every call', () => {
    expect(GIT_SAFE_ARGS).toEqual(['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=']);
  });

  it('checkout, status and clean in a checkout with planted hooks, hooksPath and fsmonitor: no marker', async () => {
    const target = path.join(root, 'planted');
    const markers = path.join(root, 'markers-3');
    mkdirSync(markers);
    g(root, 'clone', '-q', origin, target);
    plant(target, markers);
    // Control: plain git (no GIT_SAFE_ARGS) runs the planted hook and fsmonitor.
    g(target, 'checkout', '-q', '-f', '-B', 'ctl', 'origin/main');
    g(target, 'status', '--porcelain');
    expect(readdirSync(markers).sort()).toEqual(expect.arrayContaining(['fsmonitor', 'hookspath']));
    const control = readdirSync(markers).length;
    expect(control).toBeGreaterThan(0);
    for (const f of readdirSync(markers)) execFileSync('rm', ['-f', path.join(markers, f)]);

    const git = createGitRunner();
    await git.run(['-C', target, 'checkout', '-f', '-B', 'main', 'origin/main']);
    await git.run(['-C', target, 'status', '--porcelain']);
    await git.run(['-C', target, 'clean', '-fd']);
    await git.run(['-C', target, 'checkout', '-f', '--detach', 'HEAD~1']);
    expect(readdirSync(markers)).toEqual([]);
  });
});

// Ruling of 2026-11-15: the deep and full profiles clone the whole history of the scanned branch.
// Measured with git 2.54.0 on a fixture like this one: `clone --depth 1` -> 1 commit and a
// `.git/shallow` file; `clone --single-branch` -> every commit, no `.git/shallow`, and in both the only
// refs are the scanned branch and its remote-tracking ref.
describe.skipIf(!hasGit)('history depth of the clone, with real git', () => {
  it('the default clone holds one commit and is shallow; fullHistory holds every commit of the branch and is not', async () => {
    g(origin, 'branch', '-f', 'other', 'main~1');
    const one = path.join(root, 'scan-target-depth1');
    const all = path.join(root, 'scan-target-full');
    mkdirSync(one);
    mkdirSync(all);
    const a = await prepareRepoCheckout({ targetDir: one, repoUrl: `file://${origin}`, branch: 'main' });
    const b = await prepareRepoCheckout({ targetDir: all, repoUrl: `file://${origin}`, branch: 'main', fullHistory: true });
    expect(b.headSha).toBe(a.headSha);
    expect(g(one, 'rev-list', '--all', '--count').trim()).toBe('1');
    expect(existsSync(path.join(one, '.git', 'shallow'))).toBe(true);
    expect(g(all, 'rev-list', '--all', '--count').trim()).toBe('2');
    expect(existsSync(path.join(all, '.git', 'shallow'))).toBe(false);
    // Only the scanned branch is fetched, in both forms.
    for (const d of [one, all]) {
      expect(g(d, 'for-each-ref', '--format=%(refname)').trim().split('\n').sort()).toEqual(['refs/heads/main', 'refs/remotes/origin/main']);
    }
  });
});
