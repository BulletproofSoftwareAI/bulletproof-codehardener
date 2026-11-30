/**
 * A scan target whose `.git` is a FILE (a git worktree or a submodule
 * checkout: the file holds `gitdir: <path>`, and that path is outside the
 * target) or a symlink.
 *
 * Confirmed before the fix: `lstatSync('<root>/.git/index', { throwIfNoEntry:
 * false })` throws ENOTDIR when `.git` is a file (only ENOENT is suppressed),
 * so loadTrackedFiles threw, every walk that asks for the tracked set failed,
 * and the file inventory of such a target was `failed` with no paths.
 *
 * Now: no throw, git is not started (its `gitdir:` pointer leads outside the
 * scan target and is not followed), and the walks behave exactly as they did
 * before the tracked-file rule existed: directory names decide.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, realpathSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';

const gitStarts: string[][] = [];
vi.mock('./spawn/chokepoint.js', async (orig) => {
  const actual = await orig<typeof import('./spawn/chokepoint.js')>();
  return {
    ...actual,
    startTool: (adapter: string, file: string, args: readonly string[], opts: Parameters<typeof actual.startTool>[3]) => {
      if (file === 'git') gitStarts.push([...args]);
      return actual.startTool(adapter, file, args, opts);
    },
  };
});

const { loadTrackedFiles, clearTrackedFilesCache } = await import('./tracked-files.js');
const { enumerateScanTargetFiles } = await import('./scan-target-files.js');
const { walkFiles } = await import('./file-walk.js');

let base: string;
const FILES = ['README.md', 'src/app.py', 'build/tool.py', 'node_modules/dep/index.py'];
const rel = (root: string, paths: string[]) => paths.map((p) => path.relative(root, p)).sort();

function target(name: string, dotGit: (root: string) => void): string {
  const root = path.join(base, name);
  for (const f of FILES) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), `# ${f}\n`);
  }
  dotGit(root);
  return root;
}

beforeAll(() => { base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-dot-git-file-'))); });
afterAll(() => { rmSync(base, { recursive: true, force: true }); });
beforeEach(() => { gitStarts.length = 0; clearTrackedFilesCache(); });

describe('a scan target whose .git is not a directory', () => {
  const cases: Array<[string, (root: string) => void]> = [
    ['a file with a gitdir: pointer outside the target (worktree, submodule)', (root) => {
      const elsewhere = path.join(base, 'elsewhere.git');
      mkdirSync(elsewhere, { recursive: true });
      writeFileSync(path.join(root, '.git'), `gitdir: ${elsewhere}\n`);
    }],
    ['a file with a relative gitdir: pointer', (root) => writeFileSync(path.join(root, '.git'), 'gitdir: ../../.git/modules/x\n')],
    ['an empty file', (root) => writeFileSync(path.join(root, '.git'), '')],
    ['a symlink to a directory outside the target', (root) => {
      const outside = path.join(base, `outside-${path.basename(root)}`);
      mkdirSync(outside, { recursive: true });
      symlinkSync(outside, path.join(root, '.git'));
    }],
  ];

  it.each(cases)('%s: no throw, no tracked set, git is not started', async (name, dotGit) => {
    const root = target(`t${cases.findIndex((c) => c[0] === name)}`, dotGit);
    await expect(loadTrackedFiles(root)).resolves.toBeNull();
    expect(gitStarts).toEqual([]);
  });

  it.each(cases)('%s: the file inventory and the walks are what they were without the tracked-file rule', async (name, dotGit) => {
    const root = target(`w${cases.findIndex((c) => c[0] === name)}`, dotGit);
    const plain = target(`p${cases.findIndex((c) => c[0] === name)}`, () => undefined);
    const inventory = await enumerateScanTargetFiles(root);
    expect(inventory.status).toBe('ok');
    const expected = rel(plain, (await enumerateScanTargetFiles(plain)).paths);
    expect(expected).toEqual(['README.md', 'src/app.py']);
    expect(rel(root, inventory.paths).filter((p) => p !== '.git')).toEqual(expected);
    expect(rel(root, walkFiles(root, { exts: ['.py'], tracked: await loadTrackedFiles(root) }))).toEqual(['src/app.py']);
    expect(gitStarts).toEqual([]);
  });

  const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();
  if (!hasGit) console.warn('\nSKIPPED: tracked-files.dot-git-file.test.ts real-worktree case did NOT run: git is not installed.\n');

  it.skipIf(!hasGit)('a real `git worktree` checkout: its tracked files under build/ are not rescued through the pointer, and nothing fails', async () => {
    const main = path.join(base, 'main');
    mkdirSync(path.join(main, 'build'), { recursive: true });
    writeFileSync(path.join(main, 'build', 'tool.py'), '# tracked\n');
    writeFileSync(path.join(main, 'app.py'), '# app\n');
    const env = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
    const git = (...args: string[]) => execFileSync('git', ['-C', main, ...args], { env, stdio: 'ignore' });
    git('init', '-q', '-b', 'main', '.');
    git('config', 'user.email', 'a@example.invalid');
    git('config', 'user.name', 'fixture');
    git('add', '-A');
    git('commit', '-q', '-m', 'init');
    const wt = path.join(base, 'wt');
    git('worktree', 'add', '-q', wt, '-b', 'wt');
    gitStarts.length = 0;
    await expect(loadTrackedFiles(wt)).resolves.toBeNull();
    const inventory = await enumerateScanTargetFiles(wt);
    expect(inventory.status).toBe('ok');
    expect(rel(wt, inventory.paths).filter((p) => p !== '.git')).toEqual(['app.py']);
    expect(gitStarts).toEqual([]);
  });
});
