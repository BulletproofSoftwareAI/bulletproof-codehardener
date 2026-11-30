/**
 * A directory NAME must not drop git-tracked files from a scan.
 *
 * Measured 2026-11-14 on the repository bulletproofsoftware: every walk
 * excluded any directory named `build`, so 32 of its 105 tracked files
 * (`build/*.py`, `build/caddy/go.mod`, `tests/build/test_*.py`) were absent
 * from the file inventory, from language detection and from every in-process
 * analyzer. These tests build the same shape with REAL git and run the real
 * walks against it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { TrackedFiles, loadTrackedFiles, trackedInExcludedDirs, skipsDir, dropsFile, hasDirSegmentIn } from './tracked-files.js';
import { DEFAULT_EXCLUDED_DIRS, walkFiles, findK8sManifests } from './file-walk.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { detectLanguages } from './language-detector.js';
import { detectLanguages as detectCodeAnalysisLanguages } from '../test-generator/code-analyzer/language-detector.js';

const hasGit = (() => { try { execFileSync('git', ['--version'], { stdio: 'ignore' }); return true; } catch { return false; } })();

let base: string;
let repo: string;
let plain: string;

const TRACKED = [
  'README.md',
  'src/app.py',
  'build/check_arch.sh',
  'build/fetch_components.py',
  'build/caddy/go.mod',
  'build/caddy/main.go',
  'build/k8s/pod.yaml',
  'tests/build/test_fetch_components.py',
  'dist/committed.py',
  '.github/pod.yaml',
];
const UNTRACKED = [
  'build/generated_output.py',
  'build/lib/compiled.py',
  'node_modules/dep/index.py',
  'dist/bundle.py',
  '.venv/lib/site.py',
];

function write(root: string, rel: string): void {
  const full = path.join(root, rel);
  mkdirSync(path.dirname(full), { recursive: true });
  writeFileSync(full, rel.endsWith('.yaml') ? 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n' : `# ${rel}\n`);
}

beforeAll(() => {
  base = mkdtempSync(path.join(tmpdir(), 'ch-tracked-files-'));
  repo = path.join(base, 'repo');
  plain = path.join(base, 'plain');
  for (const root of [repo, plain]) for (const f of [...TRACKED, ...UNTRACKED]) write(root, f);
  if (!hasGit) return;
  const g = (...args: string[]) => execFileSync('git', args, {
    cwd: repo, stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: base, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com' },
  });
  g('init', '-q', '-b', 'main');
  g('add', '-f', '--', ...TRACKED);
  g('commit', '-q', '-m', 'fixture');
});

afterAll(() => {
  if (base) rmSync(base, { recursive: true, force: true });
});

const rel = (root: string, files: string[]) => files.map((f) => path.relative(root, f)).sort();

describe('TrackedFiles', () => {
  const t = new TrackedFiles(['a.py', 'build/x.py', 'tests/build/deep/y.py', '']);

  it('knows tracked files and the directories that hold one', () => {
    expect(t.size).toBe(3);
    expect(t.has('build/x.py')).toBe(true);
    expect(t.has('build/other.py')).toBe(false);
    expect(t.hasUnder('build')).toBe(true);
    expect(t.hasUnder('tests/build')).toBe(true);
    expect(t.hasUnder('tests/build/deep')).toBe(true);
    expect(t.hasUnder('dist')).toBe(false);
    expect(t.inDirsNamed(new Set(['build'])).sort()).toEqual(['build/x.py', 'tests/build/deep/y.py']);
  });

  it('a directory name excludes only what git does not track', () => {
    const ex = new Set(['build', 'node_modules']);
    expect(skipsDir('build', 'build', ex, t)).toBe(false);
    expect(skipsDir('node_modules', 'node_modules', ex, t)).toBe(true);
    expect(skipsDir('build', 'other/build', ex, t)).toBe(true);
    expect(skipsDir('src', 'src', ex, t)).toBe(false);
    expect(dropsFile('build/x.py', ex, t)).toBe(false);
    expect(dropsFile('build/generated.py', ex, t)).toBe(true);
    expect(dropsFile('a.py', ex, t)).toBe(false);
    // Without a tracked set (not a git checkout) the name decides, as before.
    expect(skipsDir('build', 'build', ex, null)).toBe(true);
    expect(dropsFile('build/x.py', ex, null)).toBe(true);
  });

  it('a FILE named like an excluded directory is not a directory segment', () => {
    expect(hasDirSegmentIn('scripts/build', new Set(['build']))).toBe(false);
    expect(hasDirSegmentIn('build/scripts', new Set(['build']))).toBe(true);
  });
});

if (!hasGit) {
  // Loud: without git none of the cases below ran, and a green run must not hide that.
  console.warn(`\n${'!'.repeat(78)}\nSKIPPED: tracked-files.test.ts "real git" cases did NOT run: git is not installed.\n`
    + `The rule that a directory name must not drop git-tracked files was not checked in this run.\n${'!'.repeat(78)}\n`);
}

describe.skipIf(!hasGit)('git-tracked files in directories named build/dist (real git)', () => {
  it('loadTrackedFiles lists exactly what git tracks, and null outside a checkout', async () => {
    const tracked = await loadTrackedFiles(repo);
    expect(tracked).not.toBeNull();
    expect(tracked!.size).toBe(TRACKED.length);
    for (const f of TRACKED) expect(tracked!.has(f), f).toBe(true);
    for (const f of UNTRACKED) expect(tracked!.has(f), f).toBe(false);
    expect(await loadTrackedFiles(plain)).toBeNull();
  });

  it('the file inventory keeps every tracked file and still drops untracked build output and dependencies', async () => {
    const { paths, status } = await enumerateScanTargetFiles(repo);
    expect(status).toBe('ok');
    expect(rel(repo, paths)).toEqual([...TRACKED].sort());
  });

  it('the file inventory of a target that is not a git checkout is unchanged (names decide)', async () => {
    const { paths, status } = await enumerateScanTargetFiles(plain);
    expect(status).toBe('ok');
    expect(rel(plain, paths)).toEqual(['.github/pod.yaml', 'README.md', 'src/app.py']);
  });

  it('walkFiles keeps tracked files under excluded names and nothing else from there', async () => {
    const tracked = await loadTrackedFiles(repo);
    expect(rel(repo, walkFiles(repo, { exts: ['.py'], tracked }))).toEqual([
      'build/fetch_components.py', 'dist/committed.py', 'src/app.py', 'tests/build/test_fetch_components.py',
    ]);
    // No tracked set: the previous behaviour.
    expect(rel(repo, walkFiles(repo, { exts: ['.py'] }))).toEqual(['src/app.py']);
    // maxDepth still applies inside a kept directory.
    expect(rel(repo, walkFiles(repo, { exts: ['.py'], tracked, maxDepth: 2 }))).toEqual([
      'build/fetch_components.py', 'dist/committed.py', 'src/app.py',
    ]);
  });

  it('a Kubernetes manifest committed under build/ is found', async () => {
    const tracked = await loadTrackedFiles(repo);
    expect(rel(repo, findK8sManifests(repo, { tracked }).manifests)).toEqual(['build/k8s/pod.yaml']);
    // `.github` is excluded for another reason (workflows are never manifests): tracked or not, it stays out.
    expect(findK8sManifests(repo).manifests).toEqual([]);
  });

  it('the listing is reused while .git/index is unchanged and re-read when it changes', async () => {
    // Its own checkout: this case changes the index.
    const own = path.join(base, 'index-change');
    write(own, 'a.py');
    const g = (...args: string[]) => execFileSync('git', args, {
      cwd: own, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: base, GIT_CONFIG_NOSYSTEM: '1', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.com', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.com' },
    });
    g('init', '-q', '-b', 'main');
    g('add', '--', 'a.py');
    const first = await loadTrackedFiles(own);
    expect(first!.size).toBe(1);
    // Unchanged index: the same object, not a second listing.
    expect(await loadTrackedFiles(own)).toBe(first);
    // A file on disk that is not added does not change the index: still the same listing.
    write(own, 'build/later.py');
    expect(await loadTrackedFiles(own)).toBe(first);
    // `git add` rewrites .git/index (another size, another inode): the listing is read again and has the file.
    g('add', '-f', '--', 'build/later.py');
    const again = await loadTrackedFiles(own);
    expect(again).not.toBe(first);
    expect(again!.size).toBe(2);
    expect(again!.has('build/later.py')).toBe(true);
    expect(first!.has('build/later.py')).toBe(false);
  });

  it('code analysis (CA-001) sees a target whose path contains "target", and tracked source under build/', async () => {
    // The scan root is /scan-target: the old unanchored /target/ pattern excluded every file under it.
    const root = path.join(base, 'scan-target');
    for (const f of ['src/app.py', 'src/builder.py', 'build/untracked.py']) write(root, f);
    const plainLangs = await detectCodeAnalysisLanguages(root);
    expect(plainLangs.find((l) => l.language === 'Python')?.fileCount).toBe(2);
    const repoLangs = await detectCodeAnalysisLanguages(repo);
    expect(repoLangs.find((l) => l.language === 'Python')?.fileCount).toBe(4);
  });

  it('language detection counts tracked source under build/', async () => {
    const detected = await detectLanguages(repo);
    // src/app.py + build/fetch_components.py + tests/build/test_*.py + dist/committed.py
    expect(detected.fileCounts.python).toBe(4);
    // build/caddy/main.go and build/caddy/go.mod
    expect(detected.fileCounts.go).toBe(2);
    const plainDetected = await detectLanguages(plain);
    expect(plainDetected.fileCounts.python).toBe(1);
    expect(plainDetected.fileCounts.go).toBeUndefined();
  });

  it('a tracked path that now resolves outside the target is never returned', async () => {
    const outside = path.join(base, 'outside');
    mkdirSync(outside, { recursive: true });
    writeFileSync(path.join(outside, 'secret.py'), 'x = 1\n');
    const root = path.join(base, 'swapped');
    mkdirSync(root);
    symlinkSync(outside, path.join(root, 'build'));
    const tracked = new TrackedFiles(['build/secret.py']);
    expect(trackedInExcludedDirs(root, tracked, DEFAULT_EXCLUDED_DIRS)).toEqual([]);
  });
});
