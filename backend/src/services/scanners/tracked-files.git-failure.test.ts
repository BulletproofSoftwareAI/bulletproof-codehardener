/**
 * When git cannot list the tracked files, every walk keeps the name-based
 * exclusion (the behaviour before the tracked-file rule), nothing throws, and
 * the reason is logged without any path of the scan target.
 *
 * Where this is visible: the log line only. The product's inventory status has
 * three values (`ok`, `truncated`, `failed`) and a healthy inventory writes NO
 * row by design (pipeline.ts, fileCoverageGapResult: an added success row
 * would turn "no analyzer ran" into a non-empty list). A walk that fell back to
 * directory names is a complete walk under the rule that applied before, so it
 * is `ok`; there is no existing place for a note on it, and none is invented.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const warnings: Array<{ fields: Record<string, unknown>; msg: string }> = [];
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    warn: (fields: Record<string, unknown>, msg: string) => { warnings.push({ fields, msg }); },
    info: () => undefined, error: () => undefined, debug: () => undefined,
  }),
}));

/** How the next `git ls-files` ends. */
let git: { err: object | null; stdout: string; stderr: string } = { err: null, stdout: '', stderr: '' };
const gitRuns: string[][] = [];
let found: string[] = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    if (file === 'git') { gitRuns.push([...args]); cb(git.err, git.stdout, git.stderr); }
    else cb(null, found.map((f) => `${f}\n`).join(''), '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { loadTrackedFiles, clearTrackedFilesCache } = await import('./tracked-files.js');
const { enumerateScanTargetFiles } = await import('./scan-target-files.js');
const { walkFiles } = await import('./file-walk.js');

let root: string;
beforeAll(() => {
  root = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-git-failure-')));
  for (const f of ['.git/HEAD', '.git/index', 'src/app.py', 'build/tool.py', 'secret-name-in-target.py']) {
    mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    writeFileSync(path.join(root, f), '#\n');
  }
});
afterAll(() => { rmSync(root, { recursive: true, force: true }); });
beforeEach(() => {
  warnings.length = 0;
  gitRuns.length = 0;
  clearTrackedFilesCache();
  found = [`${root}/src/app.py`, `${root}/secret-name-in-target.py`];
  git = { err: null, stdout: '', stderr: '' };
});

const FAILURES: Array<[string, object, string, string]> = [
  ['git is not installed (ENOENT)', Object.assign(new Error('spawn git ENOENT'), { code: 'ENOENT' }), '', 'git not found'],
  ['git exits non-zero (not a repository, a corrupt index)', { code: 128 }, 'fatal: bad index entry secret-name-in-target.py\n', 'exit 128'],
  ['git is stopped at the time bound', { killed: true, signal: 'SIGTERM' }, 'secret-name-in-target.py\n', 'stopped at the 30 s time bound'],
  ['git prints more than the output bound', { killed: true, signal: 'SIGTERM', code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' }, '', 'output over 64 MiB'],
  ['git is killed by a signal', { killed: false, signal: 'SIGKILL', code: null }, 'secret-name-in-target.py\n', 'killed by SIGKILL'],
];

describe('git cannot list the tracked files', () => {
  it.each(FAILURES)('%s: no tracked set, no throw, one warning that says what kind of failure and names no path', async (_what, err, stderr, reason) => {
    git = { err, stdout: 'src/app.py\0build/tool.py\0', stderr };
    await expect(loadTrackedFiles(root)).resolves.toBeNull();
    expect(gitRuns).toHaveLength(1);
    expect(warnings).toHaveLength(1);
    expect(warnings[0].msg).toMatch(/git ls-files failed; directory-name exclusions apply/);
    expect(warnings[0].fields).toEqual({ reason });
    const logged = JSON.stringify(warnings[0]);
    expect(logged).not.toContain('secret-name-in-target');
    expect(logged).not.toContain(root);
  });

  it.each(FAILURES)('%s: the inventory and the walks are the name-based ones, status ok', async (_what, err, stderr) => {
    git = { err, stdout: '', stderr };
    const inventory = await enumerateScanTargetFiles(root);
    expect(inventory.status).toBe('ok');
    expect(inventory.paths.map((p) => path.relative(root, p)).sort()).toEqual(['secret-name-in-target.py', 'src/app.py']);
    expect(walkFiles(root, { exts: ['.py'], tracked: await loadTrackedFiles(root) }).map((p) => path.relative(root, p)).sort())
      .toEqual(['secret-name-in-target.py', 'src/app.py']);
  });

  it('a failure is not remembered: the next call asks git again, and a listing that then works is used', async () => {
    git = { err: { code: 128 }, stdout: '', stderr: 'fatal\n' };
    expect(await loadTrackedFiles(root)).toBeNull();
    git = { err: null, stdout: 'src/app.py\0build/tool.py\0', stderr: '' };
    const tracked = await loadTrackedFiles(root);
    expect(gitRuns).toHaveLength(2);
    expect(tracked?.has('build/tool.py')).toBe(true);
    const inventory = await enumerateScanTargetFiles(root);
    expect(inventory.paths.map((p) => path.relative(root, p)).sort()).toEqual(['build/tool.py', 'secret-name-in-target.py', 'src/app.py']);
  });

  it('a listing that works is asked for once while .git/index is unchanged (control)', async () => {
    git = { err: null, stdout: 'src/app.py\0', stderr: '' };
    const first = await loadTrackedFiles(root);
    expect(await loadTrackedFiles(root)).toBe(first);
    expect(gitRuns).toHaveLength(1);
    expect(warnings).toHaveLength(0);
  });
});
