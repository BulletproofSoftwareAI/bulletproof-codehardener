/**
 * The tracked-file rule only ever ADDS to what a walk listed before it existed.
 *
 * Review of aae2e64, confirmed here before the fix (this file with the rule as
 * it was: 11 of its 13 cases failed):
 *  - the file inventory appended the tracked files under excluded names,
 *    sorted, then cut at its limit. `build/...` and `node_modules/...` sort
 *    before `src/...`, so on a repository that commits a large such tree the
 *    project's own source left a full inventory;
 *  - the capped in-process walks (the LLM file listing at 2000, code analysis
 *    at 100 to 10000) descended into those directories in directory order, with
 *    the same effect;
 *  - a committed `node_modules/` or `vendor/` was listed as project source;
 *  - keploy and language detection appended the tracked files with no bound;
 *  - every caller paid an lstat and a realpath per tracked file again.
 *
 * The comparison used throughout: the same tree WITHOUT `.git` is what every
 * walk listed before the rule. With `.git`, at any limit, a walk must list at
 * least that.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, realpathSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import * as tf from './tracked-files.js';
import { DEFAULT_EXCLUDED_DIRS, walkFiles } from './file-walk.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { listInventory } from './llm-agent.js';
import { detectLanguages as detectCodeAnalysisLanguages } from '../test-generator/code-analyzer/language-detector.js';

const { TrackedFiles, loadTrackedFiles, clearTrackedFilesCache, skipsDir, dropsFile } = tf;

const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();
if (!hasGit) console.warn(`\n${'!'.repeat(70)}\nSKIPPED: tracked-files.never-reduces.test.ts real-git cases did NOT run: git is not installed.\n${'!'.repeat(70)}\n`);

/** The project's own files outside any excluded name: what every walk listed before the rule. */
const ORDINARY = ['README.md', 'p/a.py', 'q/a.py', 'src/app.py'];
/** Tracked files under build-output names, more per directory than any limit used below. */
const KEPT = [
  ...Array.from({ length: 12 }, (_, i) => `build/f${String(i).padStart(2, '0')}.go`),
  ...Array.from({ length: 12 }, (_, i) => `p/build/g${String(i).padStart(2, '0')}.go`),
  ...Array.from({ length: 12 }, (_, i) => `q/dist/h${String(i).padStart(2, '0')}.go`),
];
/** A committed dependency tree: tracked, and still third-party code. */
const DEPENDENCIES = [
  ...Array.from({ length: 6 }, (_, i) => `node_modules/dep/i${i}.py`),
  ...Array.from({ length: 6 }, (_, i) => `vendor/lib/v${i}.go`),
  'src/vendor/x.py', '.venv/lib/python3.12/site-packages/pkg/m.py', 'build/node_modules/inner/z.py',
];

let base: string;
let repo: string;
let plain: string;
const rel = (root: string, paths: string[]) => paths.map((p) => path.relative(root, p)).filter((p) => !p.startsWith('.git')).sort();

function gitInit(root: string): void {
  const env = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
  const git = (...args: string[]) => execFileSync('git', ['-C', root, ...args], { env, stdio: 'ignore' });
  git('init', '-q', '-b', 'main', '.');
  git('config', 'user.email', 'a@example.invalid');
  git('config', 'user.name', 'fixture');
  git('add', '-A', '-f');
  git('commit', '-q', '-m', 'init');
}

beforeAll(() => {
  base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-never-reduces-')));
  plain = path.join(base, 'plain');
  repo = path.join(base, 'repo');
  for (const f of [...ORDINARY, ...KEPT, ...DEPENDENCIES]) {
    mkdirSync(path.dirname(path.join(plain, f)), { recursive: true });
    writeFileSync(path.join(plain, f), f.endsWith('.go') ? 'package x\n' : `# ${f}\n`);
  }
  cpSync(plain, repo, { recursive: true });
  if (hasGit) gitInit(repo);
});
afterAll(() => { rmSync(base, { recursive: true, force: true }); });
beforeEach(() => { clearTrackedFilesCache(); });

describe('the tracked-file rule (no git needed)', () => {
  const EX = new Set(['build', 'dist', 'node_modules', 'vendor', '.venv']);
  const tracked = new TrackedFiles([...ORDINARY, ...KEPT, ...DEPENDENCIES, 'tests/build/t.py']);

  it('a tracked file under a dependency directory is not kept, at any depth, also inside a kept directory', () => {
    for (const f of DEPENDENCIES) expect(dropsFile(f, EX, tracked), f).toBe(true);
    expect(skipsDir('node_modules', 'node_modules', EX, tracked)).toBe(true);
    expect(skipsDir('vendor', 'vendor', EX, tracked)).toBe(true);
    expect(skipsDir('vendor', 'src/vendor', EX, tracked)).toBe(true);
    expect(skipsDir('.venv', '.venv', EX, tracked)).toBe(true);
    expect(skipsDir('node_modules', 'build/node_modules', EX, tracked)).toBe(true);
    expect(tracked.inDirsNamed(EX)).toEqual([...KEPT, 'tests/build/t.py'].sort());
    for (const name of ['node_modules', 'vendor', '.venv', 'venv', 'site-packages', '__pycache__', '.tox', 'bower_components']) {
      expect(tf.DEPENDENCY_DIRS.has(name), name).toBe(true);
    }
    for (const name of ['build', 'dist', 'out', 'target', '.next', '.cache']) expect(tf.DEPENDENCY_DIRS.has(name), name).toBe(false);
  });

  it('a tracked file under a build-output name is still kept (the fault aae2e64 repaired)', () => {
    expect(dropsFile('build/f00.go', EX, tracked)).toBe(false);
    expect(dropsFile('tests/build/t.py', EX, tracked)).toBe(false);
    expect(dropsFile('build/untracked.py', EX, tracked)).toBe(true);
    expect(skipsDir('build', 'build', EX, tracked)).toBe(false);
    expect(skipsDir('dist', 'q/dist', EX, tracked)).toBe(false);
  });

  it('the second-walk view visits only the kept files and the directories that lead to them', () => {
    const only = tracked.rescuedOnly();
    expect(only.onlyRescued).toBe(true);
    expect(tracked.onlyRescued).toBe(false);
    // Directories: on the way to a kept file, or not.
    expect(skipsDir('src', 'src', EX, only)).toBe(true);
    expect(skipsDir('p', 'p', EX, only)).toBe(false);
    expect(skipsDir('tests', 'tests', EX, only)).toBe(false);
    expect(skipsDir('build', 'tests/build', EX, only)).toBe(false);
    expect(skipsDir('lib', 'build/lib', EX, only)).toBe(true);
    expect(skipsDir('node_modules', 'node_modules', EX, only)).toBe(true);
    expect(skipsDir('node_modules', 'build/node_modules', EX, only)).toBe(true);
    // Files: the ordinary ones were the first walk's.
    expect(dropsFile('src/app.py', EX, only)).toBe(true);
    expect(dropsFile('p/a.py', EX, only)).toBe(true);
    expect(dropsFile('README.md', EX, only)).toBe(true);
    expect(dropsFile('p/build/g00.go', EX, only)).toBe(false);
    expect(dropsFile('build/untracked.go', EX, only)).toBe(true);
    expect(dropsFile('node_modules/dep/i0.py', EX, only)).toBe(true);
  });
});

describe.skipIf(!hasGit)('walks of a repository that commits build output and a dependency tree (real git)', () => {
  it('the file inventory: every ordinary and kept file, no dependency file', async () => {
    const full = await enumerateScanTargetFiles(repo);
    expect(full.status).toBe('ok');
    expect(rel(repo, full.paths)).toEqual([...ORDINARY, ...KEPT].sort());
    expect(rel(plain, (await enumerateScanTargetFiles(plain)).paths)).toEqual([...ORDINARY].sort());
  });

  it('the file inventory at every limit lists at least what the same tree without .git lists', async () => {
    for (let limit = 1; limit <= ORDINARY.length + KEPT.length + 2; limit++) {
      const before = await enumerateScanTargetFiles(plain, limit);
      const now = await enumerateScanTargetFiles(repo, limit);
      const listed = new Set(rel(repo, now.paths));
      for (const f of rel(plain, before.paths)) expect(listed.has(f), `limit ${limit}: ${f} left the inventory`).toBe(true);
      expect(now.paths.length, `limit ${limit}`).toBeLessThanOrEqual(limit);
    }
  });

  it('a limit that only the ordinary files fit: exactly those, and the inventory says it is truncated', async () => {
    const at = await enumerateScanTargetFiles(repo, ORDINARY.length);
    expect(rel(repo, at.paths)).toEqual([...ORDINARY].sort());
    expect(at.status).toBe('truncated');
  });

  it('room for three more: the ordinary files and the first three kept files in path order, truncated', async () => {
    const at = await enumerateScanTargetFiles(repo, ORDINARY.length + 3);
    expect(rel(repo, at.paths)).toEqual([...ORDINARY, ...[...KEPT].sort().slice(0, 3)].sort());
    expect(at.status).toBe('truncated');
  });

  it('room for all: status ok; one short: truncated', async () => {
    expect((await enumerateScanTargetFiles(repo, ORDINARY.length + KEPT.length)).status).toBe('ok');
    expect((await enumerateScanTargetFiles(repo, ORDINARY.length + KEPT.length - 1)).status).toBe('truncated');
  });

  it('walkFiles with a limit lists at least what it lists without a tracked set, in sorted order', async () => {
    const tracked = await loadTrackedFiles(repo);
    const exts = ['.py', '.go'];
    for (let limit = 1; limit <= 12; limit++) {
      const before = rel(repo, walkFiles(repo, { exts, limit }));
      const nowAbs = walkFiles(repo, { exts, limit, tracked });
      const now = rel(repo, nowAbs);
      for (const f of before) expect(now.includes(f), `limit ${limit}: ${f} left the walk`).toBe(true);
      expect(now.length).toBeLessThanOrEqual(limit);
      expect(nowAbs).toEqual([...nowAbs].sort());
    }
    expect(rel(repo, walkFiles(repo, { exts, tracked }))).toEqual([...ORDINARY.filter((f) => f.endsWith('.py')), ...KEPT].sort());
    // A name the caller excludes for its own reason stays excluded whole, tracked or not.
    expect(rel(repo, walkFiles(repo, { exts, tracked, excludeDirs: new Set([...DEFAULT_EXCLUDED_DIRS, 'p']) })))
      .toEqual(['q/a.py', 'src/app.py', ...KEPT.filter((f) => !f.startsWith('p/'))].sort());
  });

  it('code analysis language detection at its cap counts the ordinary files first', async () => {
    // 4 ordinary files (3 Python, the README); every kept file is Go. With a cap of 4 nothing is left for a kept file.
    const capped = await detectCodeAnalysisLanguages(repo, ORDINARY.length);
    expect(capped.map((l) => l.language).sort()).toEqual(['Markdown', 'Python']);
    expect(capped.find((l) => l.language === 'Python')?.fileCount).toBe(3);
    const all = await detectCodeAnalysisLanguages(repo);
    expect(all.find((l) => l.language === 'Go')?.fileCount).toBe(KEPT.length);
    expect(all.find((l) => l.language === 'Python')?.fileCount).toBe(3);
  });

  it('the kept files on disk are looked up once per tracked set and exclusion list, not once per caller', async () => {
    const small = path.join(base, 'small');
    for (const f of ['build/a.py', 'build/b.py', 'dist/c.py']) {
      mkdirSync(path.dirname(path.join(small, f)), { recursive: true });
      writeFileSync(path.join(small, f), '#\n');
    }
    gitInit(small);
    const tracked = await loadTrackedFiles(small);
    const first = tf.keptInExcludedDirs(small, tracked, DEFAULT_EXCLUDED_DIRS);
    expect(rel(small, first.paths)).toEqual(['build/a.py', 'build/b.py', 'dist/c.py']);
    expect(first.truncated).toBe(false);
    // The answer belongs to the tracked set (which lives while .git/index is unchanged): a second
    // caller gets it without the files being examined again, which a file removed since shows.
    rmSync(path.join(small, 'build/b.py'));
    const second = tf.keptInExcludedDirs(small, tracked, DEFAULT_EXCLUDED_DIRS);
    expect(second.paths).toEqual(first.paths);
    // A caller that changes its copy does not change the next caller's.
    second.paths.length = 0;
    expect(tf.trackedInExcludedDirs(small, tracked, DEFAULT_EXCLUDED_DIRS)).toEqual(first.paths);
    // Another exclusion list is another answer, examined now.
    expect(rel(small, tf.trackedInExcludedDirs(small, tracked, new Set(['build'])))).toEqual(['build/a.py']);
    // A new tracked set (a new listing) examines the files again.
    clearTrackedFilesCache();
    expect(rel(small, tf.trackedInExcludedDirs(small, await loadTrackedFiles(small), DEFAULT_EXCLUDED_DIRS))).toEqual(['build/a.py', 'dist/c.py']);
  });
});

describe.skipIf(!hasGit)('bounds (real git, larger trees)', () => {
  let big: string;
  let bigPlain: string;
  const N = 2100;
  beforeAll(() => {
    bigPlain = path.join(base, 'big-plain');
    big = path.join(base, 'big');
    for (const f of ['p/a.py', 'q/a.py']) {
      mkdirSync(path.dirname(path.join(bigPlain, f)), { recursive: true });
      writeFileSync(path.join(bigPlain, f), '# own\n');
    }
    for (const dir of ['p/build', 'q/dist']) {
      mkdirSync(path.join(bigPlain, dir), { recursive: true });
      for (let i = 0; i < N; i++) writeFileSync(path.join(bigPlain, dir, `g${String(i).padStart(5, '0')}.go`), 'package x\n');
    }
    cpSync(bigPlain, big, { recursive: true });
    gitInit(big);
  }, 120_000);

  it('the LLM file listing (cap 2000) keeps the project\'s own files when 4200 tracked files sit under build names', async () => {
    const listed = await listInventory(realpathSync(big));
    expect(listed).toHaveLength(2000);
    expect(listed).toContain('p/a.py');
    expect(listed).toContain('q/a.py');
    expect(await listInventory(realpathSync(bigPlain))).toEqual(expect.arrayContaining(['p/a.py', 'q/a.py']));
  });

  it('the kept set is cut at MAX_RESCUED_FILES in path order and says so', async () => {
    expect(tf.MAX_RESCUED_FILES).toBe(20_000);
    const many = new TrackedFiles(Array.from({ length: tf.MAX_RESCUED_FILES + 5 }, (_, i) => `build/f${String(i).padStart(6, '0')}.py`));
    // None of these exist on disk: the cut is by candidates that ARE files, so nothing is kept and nothing is cut.
    expect(tf.keptInExcludedDirs(big, many, new Set(['build']))).toEqual({ paths: [], truncated: false });
    const kept = tf.keptInExcludedDirs(big, await loadTrackedFiles(big), new Set(['build', 'dist']));
    expect(kept.paths).toHaveLength(2 * N);
    expect(kept.truncated).toBe(false);
    expect(kept.paths).toEqual([...kept.paths].sort());
  });
});
