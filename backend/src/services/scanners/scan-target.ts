/**
 * Scan-target checkout.
 *
 * Owns the one job of getting `/scan-target` to the exact commit a scan claims to
 * measure. Deliberately DB-free and side-effect-injectable so the whole ladder can be
 * unit-tested without a container, a network, or a repository.
 *
 * Why this exists as its own module: the previous implementation lived inline in
 * pipeline.ts, built shell strings with `cd <dir> && git ...`, and swallowed every
 * failure with a `logger.error(... 'scanning stale contents')`. That combination is
 * what let a scan report a score for code that was six commits behind the branch it
 * named — the scan said "main", the worktree was on another branch, and nothing in the
 * record disagreed. Two rules follow from that and are load-bearing here:
 *
 *   1. NO SHELL. Every git invocation is argv via `execFile`, so no value can be
 *      re-parsed as shell syntax. That closes metacharacter injection but NOT
 *      argument injection: a value beginning with `-` is still read by git as an
 *      option, and git has options that execute code (`--upload-pack`, the `ext::`
 *      transport). Hence rule 2.
 *   2. VALIDATE FIRST. Branch, commit and URL are checked against allow-list regexes
 *      before the first git call, not after.
 *
 * And the failure contract: except for "this project has no repository URL" (handled
 * by the caller — a legitimate workflow for scanning pre-staged contents), every
 * failure THROWS. A scan that cannot reach the code it was asked to measure must be
 * recorded as `failed`, never as `completed` with a score.
 */

import { createHash } from 'node:crypto';
import { access, readdir, rm } from 'node:fs/promises';
import * as path from 'node:path';
import { execArgv } from './argv-exec.js';
import { execFileNoThrow } from '../../utils/execFileNoThrow.js';

// ---------------------------------------------------------------------------
// Failure taxonomy
// ---------------------------------------------------------------------------

export type ScanTargetFailureReason =
  /** Caller-supplied branch name failed validation — never reached git. */
  | 'invalid_branch'
  /** Caller-supplied commit sha failed validation — never reached git. */
  | 'invalid_commit'
  /** Project repository URL failed validation — never reached git. */
  | 'invalid_repo_url'
  /** Could not empty the target directory before a fresh clone. */
  | 'clean_failed'
  /** `git clone` failed. */
  | 'clone_failed'
  /** `git fetch` failed. */
  | 'fetch_failed'
  /** `git checkout` of the branch failed. */
  | 'checkout_failed'
  /** Pinning to an explicitly requested commit failed. */
  | 'commit_checkout_failed'
  /** Everything reported success but HEAD is not where it should be. */
  | 'verify_failed';

/**
 * Reasons that describe malformed input rather than a transient condition. Retrying
 * these is pure noise — the same input will fail identically three times. The queue
 * uses this to decide between `UnrecoverableError` and normal backoff.
 */
const NON_RETRYABLE_REASONS: ReadonlySet<ScanTargetFailureReason> = new Set([
  'invalid_branch',
  'invalid_commit',
  'invalid_repo_url',
]);

export class ScanTargetError extends Error {
  readonly reason: ScanTargetFailureReason;
  /** False for input-validation failures; true for clone/fetch/checkout/network. */
  readonly retryable: boolean;

  constructor(reason: ScanTargetFailureReason, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'ScanTargetError';
    this.reason = reason;
    this.retryable = !NON_RETRYABLE_REASONS.has(reason);
  }
}

// ---------------------------------------------------------------------------
// Input validation (runs BEFORE any git process is spawned)
// ---------------------------------------------------------------------------

/**
 * What git refuses in a branch name (git-check-ref-format), plus a leading `-`, which git
 * would read as an option: control characters, space, `~^:?*[\`, `..`, `@{`, an empty path
 * component, a component that starts with `.` or ends with `.lock`, a trailing `.`,
 * and the name `HEAD`.
 *
 * Everything else is a name somebody can push, `;` and `$(x)` included, and refusing it would
 * leave that branch unscanned. So a branch name is never safe in a shell: it reaches git as one
 * argument (createGitRunner, execFile) and nothing else runs with it.
 */
// eslint-disable-next-line no-control-regex
const BAD_BRANCH_RE = /^-|[\u0000-\u0020\u007F~^:?*[\\]|\.\.|@\{|^\/|\/\/|\/$|(?:^|\/)\.|\.lock(?:\/|$)|\.$|^HEAD$/;

/** Longer than any name the large Git hosts take; a bound, so a caller cannot send megabytes. */
const MAX_BRANCH_LENGTH = 1024;

/** Abbreviated or full hex object name. */
const COMMIT_RE = /^[0-9a-fA-F]{7,40}$/;

/** Transports we are willing to hand to git. `ext::` is conspicuously absent. */
const ALLOWED_URL_SCHEMES: ReadonlySet<string> = new Set(['https', 'http', 'ssh', 'git', 'file']);

export function isValidBranchName(branch: string): boolean {
  return branch.length > 0 && branch.length <= MAX_BRANCH_LENGTH && !BAD_BRANCH_RE.test(branch);
}

/**
 * The branch name as `scans.branch` holds it (100 characters). A longer name is cut and ends in
 * `~` and a hash of the whole name: two long names stay two names, and because git allows no `~`
 * in a name it is never taken for another branch. The job carries the whole name.
 */
export function storedBranchName(branch: string): string {
  const characters = Array.from(branch);
  if (characters.length <= 100) return branch;
  return `${characters.slice(0, 87).join('')}~${createHash('sha256').update(branch).digest('hex').slice(0, 12)}`;
}

export function isValidCommitSha(sha: string): boolean {
  return COMMIT_RE.test(sha);
}

export function isValidRepoUrl(url: string): boolean {
  if (url.length === 0 || url.length > 2048) return false;
  // Whitespace and control characters cannot appear in any legitimate remote URL and
  // are the raw material for log forging and for splitting a value into two argv-ish
  // tokens downstream.
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001F\u007F]/.test(url)) return false;
  // A leading `-` makes git read the URL as an option. `--upload-pack=<cmd>` is a
  // remote-command primitive, so this check is load-bearing, not cosmetic.
  if (url.startsWith('-')) return false;

  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(url);
  if (scheme) {
    // Rejects `ext::`, `transport::`, and anything else not explicitly allowed.
    // (`ext::` has no `//` so it also fails the forms below.)
    return ALLOWED_URL_SCHEMES.has(scheme[1].toLowerCase()) && url.length > scheme[0].length;
  }
  // scp-like syntax: user@host:path
  if (/^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:.+$/.test(url)) return true;
  // Bare absolute local path.
  if (url.startsWith('/')) return true;

  return false;
}

/**
 * Strip userinfo from a URL so credentials never reach a log line, an `error_message`
 * column, or an API response body.
 */
export function redactRepoUrl(url: string): string {
  return url.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/@]*@/, '$1***@');
}

export interface RepoRemote {
  /** The URL git is given and records as origin — never carries credentials. */
  remoteUrl: string;
  /** Extra git environment that authenticates the remote, when it had credentials. */
  authEnv?: Record<string, string>;
  /** The base64 Basic credentials inside `authEnv`, so error text can be redacted of them. */
  basicCredentials?: string;
}

/**
 * F-18: credentials embedded in an http(s) repository URL never reach git's argv
 * or the checkout's .git/config. They are stripped from the URL and sent as an
 * origin-scoped `http.extraHeader` set through GIT_CONFIG_COUNT/KEY/VALUE in the
 * git environment, which only the same user and root can read (argv is readable
 * by every user via ps and /proc/<pid>/cmdline). Any other URL is returned
 * unchanged: an ssh or scp-style user is a login name, not a secret, and
 * extraHeader is HTTP-only.
 */
export function splitRepoCredentials(url: string): RepoRemote {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { remoteUrl: url };
  }
  if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || (!parsed.username && !parsed.password)) {
    return { remoteUrl: url };
  }
  const decode = (s: string) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  };
  const basicCredentials = Buffer.from(`${decode(parsed.username)}:${decode(parsed.password)}`).toString('base64');
  const origin = parsed.origin;
  parsed.username = '';
  parsed.password = '';
  return {
    remoteUrl: parsed.toString(),
    basicCredentials,
    authEnv: {
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: `http.${origin}/.extraHeader`,
      GIT_CONFIG_VALUE_0: `Authorization: Basic ${basicCredentials}`,
    },
  };
}

// ---------------------------------------------------------------------------
// Injectable side effects
// ---------------------------------------------------------------------------

export interface GitCommandResult {
  stdout: string;
  stderr: string;
}

export interface GitRunner {
  /**
   * Run git with an explicit argv. Implementations MUST NOT interpolate `args` into a
   * shell — the whole security posture of this module assumes argv semantics.
   */
  run(args: string[], opts?: { timeoutMs?: number; env?: Record<string, string> }): Promise<GitCommandResult>;
}

export interface TargetDirOps {
  /** Delete every entry inside `dir`, dotfiles included, leaving `dir` itself. */
  emptyDir(dir: string): Promise<void>;
  /** True if `p` exists. */
  exists(p: string): Promise<boolean>;
}

/**
 * Prepended to every git call: hooks are looked up in /dev/null (so none
 * runs) and no fsmonitor command is started, also when a checkout's own
 * `.git/config` names one. `-c` outranks the repository's config.
 */
export const GIT_SAFE_ARGS: readonly string[] = ['-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor='];

/** Default runner: argv via execFile, no `/bin/sh`, no interactive credential prompts. */
export function createGitRunner(): GitRunner {
  return {
    async run(args, opts) {
      // git reads ~/.gitconfig and $XDG_CONFIG_HOME/git/config: each call gets
      // a fresh home and the allow-listed environment (tool-env.ts), so nothing
      // an earlier scan wrote there applies.
      // (execArgv gives each call that fresh home and the allow-listed environment.)
      {
        // No hook and no fsmonitor command runs, whatever a checkout's
        // .git/config or .git/hooks hold (GIT_SAFE_ARGS; the chokepoint also
        // refuses any -c that names a program and appends the safe values last).
        const run = execArgv('scan-target', 'git', [...GIT_SAFE_ARGS, ...args], {
          timeout: opts?.timeoutMs ?? 60_000,
          maxBuffer: 16 * 1024 * 1024,
          env: {
            // A private repo must fail fast, not block a worker on a hidden prompt.
            GIT_TERMINAL_PROMPT: '0',
            GIT_ASKPASS: '/bin/true',
            SSH_ASKPASS: '/bin/true',
            // Machine-stable output regardless of the image's locale.
            LC_ALL: 'C',
            ...opts?.env,
          },
        });
        run.child?.stdin?.end();
        const { stdout, stderr } = await run;
        return { stdout: String(stdout), stderr: String(stderr) };
      }
    },
  };
}

// ---------------------------------------------------------------------------
// The programs a target's git configuration names
// ---------------------------------------------------------------------------

/** More checkouts than any real scan target holds; past it the scan does not start. */
export const MAX_TARGET_CHECKOUTS = 200;

/**
 * `root`, and every directory under it that has a `.git` entry of its own (a nested checkout, a
 * submodule, a vendored repository): each is a place where a tool's own git reads another
 * configuration. Symlinks are not followed and a `.git` is not entered. Throws past
 * MAX_TARGET_CHECKOUTS, so that a target is never scanned with some of its checkouts unread.
 */
export async function findTargetCheckouts(root: string): Promise<string[]> {
  const found: string[] = [root];
  const queue: string[] = [root];
  while (queue.length > 0) {
    const dir = queue.shift() as string;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (err) {
      // Gone since it was listed: nothing to read. Any other failure (a directory that can be entered but
      // not listed, mode 0311) hides checkouts from this walk that git still reaches: a submodule under it
      // is in the superproject's index, and a tool's `git status` at the root ran its clean filter
      // (measured 2026-11-15, git 2.52.1 as uid 1001 in the scanner image, and 2.54.0).
      if ((err as NodeJS.ErrnoException).code === 'ENOENT' || (err as NodeJS.ErrnoException).code === 'ENOTDIR') continue;
      throw new Error(`the directory ${dir} in the scan target cannot be listed (${(err as NodeJS.ErrnoException).code ?? 'error'}), so a git checkout under it could not be read and the programs its configuration names cannot be switched off; the scan did not start`);
    }
    for (const e of entries) {
      // `.git` is tested BEFORE the symlink rule: git follows a `.git` that is a symlink (a submodule whose
      // `.git` links to ../.git/modules/<name>), and a tool's `git status` at the root ran that
      // submodule's clean filter while this walk had skipped it (measured, same versions).
      if (e.name !== '.git' && e.isSymbolicLink()) continue;
      if (e.name === '.git') {
        if (dir !== root) {
          found.push(dir);
          if (found.length > MAX_TARGET_CHECKOUTS) {
            throw new Error(`the scan target holds more than ${MAX_TARGET_CHECKOUTS} git checkouts; the programs their configurations name cannot all be switched off, so the scan did not start`);
          }
        }
      } else if (e.isDirectory()) {
        queue.push(path.join(dir, e.name));
      }
    }
  }
  return found;
}

/**
 * The keys in the target's git configuration that name a program under a name of the repository's
 * choosing: `filter.<name>.*`, `diff.<driver>.*`, `diff.external`, `hook.<name>.*` and `pager.<command>`, as git lists
 * them, for the target and every checkout nested in it. The pipeline hands them to the chokepoint
 * (`setScanTargetGitPrograms`), which then forces each one off in the environment of every tool.
 *
 * Why the names have to be read: a scan target that the product did not clone (the existing
 * /scan-target contents, with no repository URL) carries a .git/config its author wrote, and a tool
 * that runs `git status` or `git diff` itself then starts the clean filter, the diff driver or the
 * configured hook that file names (measured 2026-11-15, git 2.52.1 and 2.54.0; chokepoint.ts has the
 * table). The chokepoint's fixed list cannot name a driver the repository named.
 *
 * `git config --get-regexp` runs no program and follows the file's includes. Exit 1 is git's "no such
 * key". A directory git does not accept as a repository ("not a git repository": a `.git` file that
 * points outside the mounted target, as a linked worktree's does) has no configuration any git would
 * read. git 2.56 says the same of that `.git` file as "gitfile does not point to a valid repository"
 * (measured 2026-11-29, 2.56.1; 2.54.0 and 2.39.5 say "not a git repository"), exit 128 either way.
 * Any other failure throws: the names could not be read, so they cannot be switched off.
 */
export async function readTargetGitProgramKeys(root: string): Promise<string[]> {
  try {
    await access(root);
  } catch {
    return [];
  }
  const keys = new Set<string>();
  for (const dir of await findTargetCheckouts(root)) {
    const listed = await execFileNoThrow('scan-target', 'git',
      [...GIT_SAFE_ARGS, '-C', dir, 'config', '--null', '--name-only', '--get-regexp', '^(filter|diff|hook|pager)\\.'],
      { timeout: 60_000, maxBuffer: 16 * 1024 * 1024, env: { LC_ALL: 'C' } },
    );
    if (listed.status !== 'success') {
      if (listed.code === 1 && !listed.killed) {
        // Exit 1 is "no such key", and ALSO what `git config` gives for a checkout this user does not own:
        // it then reads no repository configuration at all and prints nothing (measured in the image, as
        // root on a checkout owned by uid 1001). A tool that trusts the directory itself would read the
        // keys this call did not see. `rev-parse` says which of the two it was.
        const owned = await execFileNoThrow('scan-target', 'git', [...GIT_SAFE_ARGS, '-C', dir, 'rev-parse', '--git-dir'],
          { timeout: 60_000, maxBuffer: 1024 * 1024, env: { LC_ALL: 'C' } });
        if (owned.status !== 'success' && /dubious ownership/i.test(owned.stderr)) {
          throw new Error(`the checkout ${dir} is owned by another user, so git does not read its configuration for the scanner and the programs it names cannot be switched off; the scan did not start. Make the scan target's files owned by the user the scanner runs as`);
        }
        continue;
      }
      if (/not a git repository|gitfile does not point to a valid repository/i.test(listed.stderr)) continue;
      const said = (listed.stderr.trim() || listed.error || 'unknown error').replace(/\s+/g, ' ').slice(0, 300);
      throw new Error(`the git configuration of ${dir} could not be read, so the programs it names cannot be switched off and the scan did not start. git said: ${said}`);
    }
    for (const key of listed.stdout.split('\0')) if (key) keys.add(key);
  }
  return [...keys].sort();
}

export function createTargetDirOps(): TargetDirOps {
  return {
    async emptyDir(dir) {
      const entries = await readdir(dir);
      await Promise.all(entries.map((e) => rm(path.join(dir, e), { recursive: true, force: true })));
    },
    async exists(p) {
      try {
        await access(p);
        return true;
      } catch {
        return false;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface PrepareCheckoutRequest {
  /** Absolute path of the working directory to bring up to date. */
  targetDir: string;
  repoUrl: string;
  branch: string;
  /** Optional exact commit to pin to, leaving HEAD detached. */
  commitSha?: string;
  /**
   * Clone every commit of `branch` instead of one. Without it the clone is `--depth 1`, and a tool
   * that reads history (gitleaks) sees one commit. Either way only `branch` is fetched.
   */
  fullHistory?: boolean;
}

/**
 * The scan profiles whose clone holds the whole history of the scanned branch (owner's ruling,
 * 2026-11-15). The other profiles keep the one-commit clone, and gitleaks' result says so
 * (`gitleaks.shallow-history`).
 */
export const FULL_HISTORY_PROFILES: ReadonlySet<string> = Object.freeze(new Set(['deep', 'full']));

/**
 * The arguments of the clone. `--depth 1` implies `--single-branch`; the full-history clone names it,
 * so both fetch the scanned branch only and differ in nothing but depth.
 */
export function cloneArgs(branch: string, remoteUrl: string, targetDir: string, fullHistory: boolean): string[] {
  // `--` terminates option parsing: belt to the validator's braces.
  return fullHistory
    ? ['clone', '--single-branch', '--branch', branch, '--', remoteUrl, targetDir]
    : ['clone', '--depth', '1', '--branch', branch, '--', remoteUrl, targetDir];
}

export interface PrepareCheckoutDeps {
  git?: GitRunner;
  fs?: TargetDirOps;
  /** Structured warning sink for the non-fatal steps. */
  onWarn?: (event: { step: string; error: unknown }) => void;
}

export interface PrepareCheckoutOutcome {
  /** Always `clone`: the directory is emptied and cloned again for every scan (never updated in place). */
  mode: 'clone';
  branch: string;
  /** The 40-char sha that was actually checked out. This is what the scan measured. */
  headSha: string;
  /** True when `commitSha` was requested, so HEAD is detached rather than on the branch. */
  pinnedToCommit: boolean;
}

const TIMEOUTS = {
  probe: 10_000,
  config: 10_000,
  fetch: 120_000,
  clone: 300_000,
  cloneFullHistory: 900_000,
  checkout: 120_000,
  unshallow: 300_000,
  clean: 60_000,
  verify: 10_000,
} as const;

/**
 * Bring `targetDir` to the tip of `branch` (or to `commitSha`) and prove it.
 *
 * Throws `ScanTargetError` on every failure. There is no "carry on with what's already
 * on disk" path, by design.
 */
export async function prepareRepoCheckout(
  request: PrepareCheckoutRequest,
  deps: PrepareCheckoutDeps = {},
): Promise<PrepareCheckoutOutcome> {
  const { targetDir, repoUrl, branch, commitSha } = request;
  const fullHistory = request.fullHistory === true;
  const { remoteUrl, authEnv, basicCredentials } = splitRepoCredentials(repoUrl);
  const baseGit = deps.git ?? createGitRunner();
  // F-18: the calls that talk to the remote (the clone and the fetch rungs)
  // carry the auth env, so they authenticate without the URL holding
  // credentials. The local calls (checkout, clean, rev-parse) get no credential:
  // nothing git runs for them can read one from its environment.
  const netGit: GitRunner = authEnv
    ? { run: (args, opts) => baseGit.run(args, { ...opts, env: authEnv }) }
    : baseGit;
  const git = baseGit;
  const fs = deps.fs ?? createTargetDirOps();
  const warn = deps.onWarn ?? (() => {});

  // ---- Step 0: validate everything before spawning a single process ----------
  if (!isValidBranchName(branch)) {
    throw new ScanTargetError('invalid_branch', `Invalid branch name: ${JSON.stringify(branch)}`);
  }
  if (commitSha !== undefined && !isValidCommitSha(commitSha)) {
    throw new ScanTargetError('invalid_commit', `Invalid commit sha: ${JSON.stringify(commitSha)}`);
  }
  if (!isValidRepoUrl(repoUrl)) {
    throw new ScanTargetError(
      'invalid_repo_url',
      `Invalid repository URL: ${JSON.stringify(redactRepoUrl(repoUrl))}`,
    );
  }

  const safeUrl = redactRepoUrl(repoUrl);
  /** Build a credential-free ScanTargetError. Always used as `throw failure(...)`. */
  const failure = (reason: ScanTargetFailureReason, what: string, cause: unknown) =>
    new ScanTargetError(reason, `${what}: ${sanitize(cause, repoUrl, safeUrl, basicCredentials)}`, { cause });

  // ---- Step 1: a fresh clone, every scan ------------------------------------
  // Never an update in place. A scanned repository's code can run in this
  // directory (an npm `postinstall`, a test suite) and write `.git/hooks/*` or
  // `.git/config` (core.fsmonitor, filters, core.hooksPath); git in a later
  // scan of the same repository would run them, with the clone's credential in
  // its environment (measured: a planted post-checkout hook ran in the next
  // scan's checkout). Emptying the directory and cloning again leaves nothing a
  // previous scan wrote, and git's own built-in hook templates are inert samples.
  const mode = 'clone' as const;
  try {
    await fs.emptyDir(targetDir);
  } catch (error) {
    throw failure('clean_failed', `Failed to empty ${targetDir} before clone`, error);
  }
  try {
    await netGit.run(
      cloneArgs(branch, remoteUrl, targetDir, fullHistory),
      { timeoutMs: fullHistory ? TIMEOUTS.cloneFullHistory : TIMEOUTS.clone },
    );
  } catch (error) {
    throw failure('clone_failed', `Failed to clone ${safeUrl} (branch ${branch})`, error);
  }

  // ---- Step 3: optional pin to an exact commit ------------------------------
  if (commitSha) {
    // Only unshallow when the clone actually is shallow. On an already-complete repo
    // `--unshallow` errors out, and paying for full history on every pinned scan is
    // wasteful besides.
    if (await fs.exists(path.join(targetDir, '.git', 'shallow'))) {
      try {
        await netGit.run(['-C', targetDir, 'fetch', '--unshallow', '--no-tags', 'origin'], {
          timeoutMs: TIMEOUTS.unshallow,
        });
      } catch (error) {
        // Non-fatal: the object may already be present. The checkout below decides.
        warn({ step: 'unshallow', error });
      }
    }
    try {
      await git.run(['-C', targetDir, 'checkout', '-f', '--detach', commitSha], {
        timeoutMs: TIMEOUTS.checkout,
      });
    } catch (firstError) {
      // Second rung: ask the remote for that exact object, then retry once.
      try {
        await netGit.run(['-C', targetDir, 'fetch', '--no-tags', 'origin', commitSha], {
          timeoutMs: TIMEOUTS.fetch,
        });
        await git.run(['-C', targetDir, 'checkout', '-f', '--detach', commitSha], {
          timeoutMs: TIMEOUTS.checkout,
        });
      } catch (secondError) {
        throw failure('commit_checkout_failed', `Failed to check out commit ${commitSha}`, secondError);
      }
    }
  }

  // ---- Step 4: drop untracked files ------------------------------------------
  // The clone is fresh, so this normally finds nothing; kept as a cheap check.
  // `-fd`, deliberately NOT `-fdx`. Non-fatal — stale untracked files degrade a scan,
  // they do not invalidate the commit it measured.
  try {
    await git.run(['-C', targetDir, 'clean', '-fd'], { timeoutMs: TIMEOUTS.clean });
  } catch (error) {
    warn({ step: 'clean', error });
  }

  // ---- Step 5: prove it ------------------------------------------------------
  // Every step above reported success. This asks the worktree directly, because the
  // whole point of this module is that "git said ok" was never the thing being checked.
  let headSha: string;
  try {
    headSha = (await git.run(['-C', targetDir, 'rev-parse', 'HEAD'], {
      timeoutMs: TIMEOUTS.verify,
    })).stdout.trim();
  } catch (error) {
    throw failure('verify_failed', 'Failed to resolve HEAD after checkout', error);
  }

  if (commitSha) {
    if (!headSha.toLowerCase().startsWith(commitSha.toLowerCase())) {
      throw new ScanTargetError(
        'verify_failed',
        `HEAD is ${headSha} but commit ${commitSha} was requested`,
      );
    }
  } else {
    let want: string;
    try {
      want = (await git.run(['-C', targetDir, 'rev-parse', `refs/remotes/origin/${branch}`], {
        timeoutMs: TIMEOUTS.verify,
      })).stdout.trim();
    } catch (error) {
      throw failure('verify_failed', `Failed to resolve refs/remotes/origin/${branch}`, error);
    }
    if (headSha !== want) {
      throw new ScanTargetError(
        'verify_failed',
        `HEAD is ${headSha} but origin/${branch} is ${want} — scan target is not at the requested tip`,
      );
    }
  }

  return { mode, branch, headSha, pinnedToCommit: Boolean(commitSha) };
}

/**
 * Render an underlying error as a single-line string with credentials removed.
 * git writes the remote URL into its own stderr, so redaction has to run over the
 * message text, not just over the URL we were handed.
 */
function sanitize(cause: unknown, repoUrl: string, safeUrl: string, basicCredentials?: string): string {
  const raw =
    cause instanceof Error
      ? `${cause.message}${(cause as { stderr?: string }).stderr ? ` | ${(cause as { stderr?: string }).stderr}` : ''}`
      : String(cause);
  let text = raw.split(repoUrl).join(safeUrl);
  if (basicCredentials) text = text.split(basicCredentials).join('***');
  return redactCredentials(text).slice(0, 500);
}

/**
 * Strip embedded credentials from arbitrary error text and flatten it to one line.
 *
 * Split out of `sanitize` because it needs to run over errors from OUTSIDE this module.
 * Anything that reaches the scan-failure handler is now written to `scans.error_message`
 * and returned over the API, so a Postgres/Redis/registry error carrying a
 * `scheme://user:password@host` connection string would otherwise become an
 * authenticated-user disclosure surface that did not exist before that column was wired
 * up. This is URL-agnostic on purpose: the caller does not know which URL, if any, the
 * failing component was talking to.
 */
export function redactCredentials(raw: string): string {
  return raw
    .replace(/([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/@\s]*@/g, '$1***@')
    .replace(/\s+/g, ' ')
    .trim();
}
