/**
 * The files git tracks in the scan target, so that a directory NAME never
 * drops source from a scan.
 *
 * Every walk of the target skips directories named `build`, `dist`, `vendor`,
 * `.cache` and so on, at any depth, because that is where build output and
 * installed dependencies usually are. A name is not evidence: the repository
 * bulletproofsoftware keeps its build scripts in `build/` and their tests in
 * `tests/build/`, and a full scan of it inventoried 73 of its 105 tracked
 * files (measured 2026-11-14: 32 files, 20 of them Python, plus the only
 * go.mod and .go file, were never seen by the inventory, language detection or
 * any in-process analyzer).
 *
 * The rule the walks apply now: a directory name excludes only what git does
 * NOT track. Build output and installed dependencies are untracked (that is
 * what `.gitignore` is for) and stay excluded; a file the repository commits
 * is part of the repository and is kept, whatever its directory is called.
 * When the target is not a git checkout, or git cannot list it, there is no
 * tracked set and the name-based exclusion applies unchanged.
 *
 * Three limits on that rule, so that it only ever ADDS to what a walk listed
 * before it existed:
 *
 *  - Dependency directories are never kept (DEPENDENCY_DIRS: `node_modules`,
 *    `vendor`, `.venv`, `site-packages`, ...). The fault this rule repairs was
 *    the repository's OWN source under a build-output name. A dependency tree
 *    someone committed is still third-party code: it was not scanned as the
 *    project's source before, it can be tens of thousands of files, and
 *    counting it as source would crowd the project's files out of every capped
 *    list. The dependency scanners (trivy, grype, syft) read it regardless.
 *  - The kept files never take room from the ordinary walk. A list with a cap
 *    is filled by the walk as it was first; kept files only use what room is
 *    left (`rescuedOnly()` for the in-process walks, a bounded append for the
 *    `find` ones). Kept files sort early (`build/` before `src/`), so adding
 *    them before the cap pushed real source out.
 *  - The kept set itself is bounded (MAX_RESCUED_FILES), and a set cut there
 *    says so (`truncated`).
 */
import { lstatSync, realpathSync } from 'fs';
import path from 'path';
import { createLogger } from '../../utils/logger.js';
import { execArgv } from './argv-exec.js';
import { isToolRefused } from './spawn/chokepoint.js';
import { GIT_SAFE_ARGS } from './scan-target.js';

const logger = createLogger('tracked-files');

/** `git ls-files` output is bounded: 64 MiB of NUL-separated paths. */
const LS_FILES_MAX_BUFFER = 64 * 1024 * 1024;
const LS_FILES_TIMEOUT_MS = 30_000;

/**
 * Directory names that hold installed or vendored third-party code. A tracked
 * file under one of them is never kept by the tracked-file rule (file header).
 */
export const DEPENDENCY_DIRS: ReadonlySet<string> = new Set([
  '.git', 'node_modules', 'bower_components', 'jspm_packages', 'vendor', '.venv', 'venv', 'site-packages', '__pycache__', '.tox',
]);

/** At most this many tracked files are kept from excluded directories, per exclusion list (the first in path order). */
export const MAX_RESCUED_FILES = 20_000;

/** The set of paths git tracks under one root, relative, with `/` separators. */
export class TrackedFiles {
  private readonly files: ReadonlySet<string>;
  /** Directories with at least one tracked file that is not under a dependency directory. */
  private readonly dirs: ReadonlySet<string>;
  /** Per exclusion list: the directories that lead to a kept file, and the kept files found on disk. */
  private readonly leadsToRescued = new Map<string, ReadonlySet<string>>();
  readonly rescuedOnDisk = new Map<string, { paths: string[]; truncated: boolean }>();
  /** Set on the view `rescuedOnly()` returns. */
  readonly onlyRescued: boolean = false;

  constructor(relPaths: Iterable<string>) {
    const files = new Set<string>();
    const dirs = new Set<string>();
    for (const p of relPaths) {
      if (!p) continue;
      files.add(p);
      if (hasDirSegmentIn(p, DEPENDENCY_DIRS)) continue;
      addAncestors(p, dirs);
    }
    this.files = files;
    this.dirs = dirs;
  }

  get size(): number { return this.files.size; }

  /** True when git tracks the file at this relative path. */
  has(rel: string): boolean { return this.files.has(toPosix(rel)); }

  /** True when git tracks at least one file under this relative directory that is not under a dependency directory. */
  hasUnder(relDir: string): boolean { return this.dirs.has(toPosix(relDir)); }

  /** True when the tracked-file rule keeps this file: tracked, and not under a dependency directory. */
  keeps(rel: string): boolean {
    const p = toPosix(rel);
    return this.files.has(p) && !hasDirSegmentIn(p, DEPENDENCY_DIRS);
  }

  /** Tracked paths the rule keeps that have a directory segment named in `dirNames`, in path order. */
  inDirsNamed(dirNames: ReadonlySet<string>): string[] {
    const out: string[] = [];
    for (const p of this.files) if (hasDirSegmentIn(p, dirNames) && !hasDirSegmentIn(p, DEPENDENCY_DIRS)) out.push(p);
    return out.sort(byCodeUnit);
  }

  /** True when `relDir` is on the way to (or inside) a directory named in `dirNames` that holds a kept file. */
  leadsToKept(relDir: string, dirNames: ReadonlySet<string>): boolean {
    const key = [...dirNames].sort().join('\0');
    let dirs = this.leadsToRescued.get(key);
    if (!dirs) {
      const built = new Set<string>();
      for (const p of this.inDirsNamed(dirNames)) addAncestors(p, built);
      this.leadsToRescued.set(key, built);
      dirs = built;
    }
    return dirs.has(toPosix(relDir));
  }

  /**
   * The same tracked set for a SECOND walk that visits only the kept files
   * (tracked files under excluded names). A capped walk runs first without a
   * tracked set, exactly as it ran before this rule, and then with this view:
   * kept files only use the room the first walk left.
   */
  rescuedOnly(): TrackedFiles {
    const view = Object.create(this) as { onlyRescued: boolean };
    Object.defineProperty(view, 'onlyRescued', { value: true, enumerable: true });
    return view as unknown as TrackedFiles;
  }
}

const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Record every ancestor directory of `p` in `dirs`. */
function addAncestors(p: string, dirs: Set<string>): void {
  for (let i = p.lastIndexOf('/'); i > 0; i = p.lastIndexOf('/', i - 1)) {
    const dir = p.slice(0, i);
    if (dirs.has(dir)) break; // its ancestors are already recorded
    dirs.add(dir);
  }
}

function toPosix(rel: string): string {
  return path.sep === '/' ? rel : rel.split(path.sep).join('/');
}

/** True when a DIRECTORY segment of `rel` (not its file name) is in `dirNames`. */
export function hasDirSegmentIn(rel: string, dirNames: ReadonlySet<string>): boolean {
  const parts = toPosix(rel).split('/');
  for (let i = 0; i < parts.length - 1; i++) if (dirNames.has(parts[i])) return true;
  return false;
}

/**
 * Whether a walk skips the directory `relDir` (named `name`): only when its
 * name is excluded AND git tracks nothing under it.
 */
export function skipsDir(name: string, relDir: string, exclude: ReadonlySet<string>, tracked: TrackedFiles | null | undefined): boolean {
  // The second walk (rescuedOnly): only directories that lead to a kept file.
  if (tracked?.onlyRescued) return !tracked.leadsToKept(relDir, exclude);
  return exclude.has(name) && !tracked?.hasUnder(relDir);
}

/**
 * Whether a walk drops the file `rel`: only when one of its directories has an
 * excluded name AND git does not track the file (build output beside committed
 * source in the same directory stays excluded).
 */
export function dropsFile(rel: string, exclude: ReadonlySet<string>, tracked: TrackedFiles | null | undefined): boolean {
  // The second walk (rescuedOnly): only the kept files; the first walk had the others.
  if (tracked?.onlyRescued) return !(hasDirSegmentIn(rel, exclude) && tracked.keeps(rel));
  return hasDirSegmentIn(rel, exclude) && !tracked?.keeps(rel);
}

/** The last listing per root, valid while `.git/index` is unchanged. */
const lastListing = new Map<string, { stamp: string; tracked: TrackedFiles }>();

/** Forget every cached listing (tests). */
export function clearTrackedFilesCache(): void { lastListing.clear(); }

/**
 * The files git tracks under `root`, or null when `root` is not the top of a
 * git checkout or git cannot list it (callers then keep the name-based
 * exclusion). Read-only: `git ls-files` runs no hook, and GIT_SAFE_ARGS keeps
 * a checkout's own `core.fsmonitor` command from starting.
 */
export async function loadTrackedFiles(root: string): Promise<TrackedFiles | null> {
  // Only a `.git` DIRECTORY is listed. In a worktree or a submodule checkout
  // `.git` is a file holding `gitdir: <path>`, and that path (like a symlink's)
  // leads outside the scan target: it is not followed, git is not started, and
  // the walks keep the name-based exclusion, as for a target with no `.git`.
  let stamp: string | null = null;
  try {
    if (!lstatSync(path.join(root, '.git'), { throwIfNoEntry: false })?.isDirectory()) return null;
    // One scan asks many times (every walk does). The list is reused while the
    // index file it is read from is the same file with the same size and mtime;
    // a new checkout writes a new index, so a later scan never sees this one's.
    const index = lstatSync(path.join(root, '.git', 'index'), { throwIfNoEntry: false });
    if (index?.isFile()) stamp = `${index.ino}:${index.size}:${index.mtimeMs}:${index.ctimeMs}`;
  } catch {
    // `.git` that cannot be examined (ENOTDIR, EACCES, ELOOP): no tracked set.
    return null;
  }
  const cached = lastListing.get(root);
  if (stamp !== null && cached?.stamp === stamp) return cached.tracked;
  try {
    const { stdout } = await execArgv('tracked-files', 'git',
      // --sparse: a sparse index is listed as it is, never expanded. Expanding
      // reads tree objects, and a tree missing from a partial clone is fetched
      // from the remote the checkout's own config names. A sparse directory
      // is then one entry ending in `/`: nothing of it is in the working tree.
      [...GIT_SAFE_ARGS, '-C', root, 'ls-files', '-z', '--sparse'],
      { timeout: LS_FILES_TIMEOUT_MS, maxBuffer: LS_FILES_MAX_BUFFER, env: { LC_ALL: 'C' } },
    );
    const tracked = new TrackedFiles(String(stdout).split('\0'));
    if (stamp !== null) lastListing.set(root, { stamp, tracked });
    else lastListing.delete(root);
    return tracked;
  } catch (error) {
    // A start the chokepoint refuses is a defect in this code, never a fallback.
    if (isToolRefused(error)) throw error;
    // No paths in this line. The error's message is the command line (the
    // target's path) followed by git's stderr, which can quote file names of
    // the scan target: only what kind of failure it was is logged.
    logger.warn({ reason: lsFilesFailure(error) }, 'git ls-files failed; directory-name exclusions apply without the tracked-file exception');
    return null;
  }
}

/** What kind of failure a `git ls-files` rejection was, from its code and signal only (never its text). */
function lsFilesFailure(error: unknown): string {
  const e = (error ?? {}) as { code?: unknown; signal?: unknown; killed?: unknown };
  if (e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') return `output over ${LS_FILES_MAX_BUFFER / (1024 * 1024)} MiB`;
  if (e.code === 'ENOENT') return 'git not found';
  if (e.killed === true) return `stopped at the ${LS_FILES_TIMEOUT_MS / 1000} s time bound`;
  if (typeof e.signal === 'string') return `killed by ${e.signal}`;
  if (typeof e.code === 'number') return `exit ${e.code}`;
  return typeof e.code === 'string' && /^[A-Z_]{1,40}$/.test(e.code) ? e.code : 'unknown error';
}

/**
 * Absolute paths of the tracked REGULAR files under `root` that a name-based
 * exclusion of `exclude` would drop, for a walk done by `find`: the caller adds
 * them to what `find` printed, within its own cap. A tracked symlink is not a
 * regular file and is never returned, so a link cannot pull a file from
 * outside the target in. Files under a dependency directory are not kept.
 *
 * In path order, at most MAX_RESCUED_FILES (`truncated` says the set was cut
 * there). Each candidate costs an lstat and a realpath, so the answer is kept
 * with the tracked set (which lives as long as `.git/index` is unchanged):
 * the dozen walks of one scan pay for it once per exclusion list.
 */
export function keptInExcludedDirs(root: string, tracked: TrackedFiles | null | undefined, exclude: ReadonlySet<string>): { paths: string[]; truncated: boolean } {
  if (!tracked) return { paths: [], truncated: false };
  const key = `${root}\0${[...exclude].sort().join('\0')}`;
  const known = tracked.rescuedOnDisk.get(key);
  if (known) return { paths: [...known.paths], truncated: known.truncated };
  let realRoot: string;
  try { realRoot = realpathSync(root); } catch { return { paths: [], truncated: false }; }
  const out: string[] = [];
  let truncated = false;
  for (const rel of tracked.inDirsNamed(exclude)) {
    if (out.length >= MAX_RESCUED_FILES) { truncated = true; break; }
    const full = path.join(root, rel);
    try {
      // A directory replaced by a symlink after checkout resolves elsewhere.
      if (lstatSync(full).isFile() && realpathSync(full) === path.join(realRoot, rel)) out.push(full);
    } catch { /* tracked but deleted from the working tree: not there to scan */ }
  }
  tracked.rescuedOnDisk.set(key, { paths: out, truncated });
  return { paths: [...out], truncated };
}

/** `keptInExcludedDirs(...).paths`. */
export function trackedInExcludedDirs(root: string, tracked: TrackedFiles | null | undefined, exclude: ReadonlySet<string>): string[] {
  return keptInExcludedDirs(root, tracked, exclude).paths;
}
