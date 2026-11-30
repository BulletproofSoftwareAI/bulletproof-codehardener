/**
 * A scanned checkout's own `.git/config` must not be able to make git run a
 * program, also when the git is one a TOOL starts itself.
 *
 * A scan target that the product did not clone (the existing /scan-target
 * contents, with no repository URL) carries a `.git/config` its author wrote.
 * The `-c` arguments the chokepoint forces on the product's own git calls do
 * not reach the git that gitleaks, or any other tool, starts as a child. The
 * environment does: GIT_CONFIG_COUNT/KEY_n/VALUE_n outrank every configuration
 * file and are inherited.
 *
 * Measured 2026-11-14, git 2.54.0 (macOS) and 2.52.1 (the scanner image), with
 * only GIT_NO_LAZY_FETCH=1 in the environment (what a tool got before):
 *
 *   core.fsmonitor               git status / git ls-files (a tool's own)   -> ran
 *   .git/hooks/post-index-change git status                                 -> ran
 *   core.hooksPath=<dir>         git status                                 -> ran
 *   gpg.program + log.showSignature   git log -p (gitleaks' own call)        -> ran
 *   core.attributesFile -> diff.<d>.textconv   git log -p                   -> ran
 *   include.path -> core.fsmonitor   git status                             -> ran
 *   each of the above with the forced variables                             -> did not run
 *
 *   core.pager, core.editor, alias.*, credential.helper, core.sshCommand,
 *   core.gitProxy, diff.external, diff.<d>.command   via log -p             -> did not run, before or after
 *
 * A key whose NAME the repository chooses (diff.<driver>.textconv,
 * filter.<name>.clean, hook.<name>.command) cannot be overridden from a fixed
 * list, which a test below states. Those names are read from the scan target
 * (scan-target.ts, readTargetGitProgramKeys) and forced per target
 * (chokepoint.ts, neutralGitPairsFor). Measured 2026-11-15, git 2.54.0 and
 * 2.52.1, a tool's own `git status` / `git diff`:
 *
 *   filter.<name>.clean, .process   -> ran; with the target's pairs: did not, same output
 *   diff.<driver>.textconv          -> ran; with them: did not, the same diff
 *   diff.<driver>.command, diff.external -> ran; with them: did not, git stops (exit 128)
 *   hook.<name>.command + .event (git 2.54.0 only; core.hooksPath does not reach it)
 *                                   -> ran; with them: did not
 *
 * Every "program" here only creates an empty marker file in a temp directory.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgvTolerant } from '../argv-exec.js';
import { GIT_FORCED_ENV_CONFIG, MAX_TARGET_GIT_ENV_BYTES, MAX_TARGET_GIT_KEY_BYTES, MAX_TARGET_GIT_PAIRS, neutralGitPairsFor, setScanTargetGitPrograms, targetGitPairsEnvBytes } from './chokepoint.js';
import { GITLEAKS_LOG_OPTIONS } from '../gitleaks.js';
import { MAX_TARGET_CHECKOUTS, findTargetCheckouts, readTargetGitProgramKeys } from '../scan-target.js';
import { TOOL_ENV_TEST_PASS } from '../tool-env.js';

const gitProblem = ((): string | null => {
  try { execFileSync('git', ['--version'], { encoding: 'utf8' }); return null; } catch { return 'git is not installed'; }
})();
let saidWhy = false;
if (gitProblem) {
  saidWhy = true;
  console.warn(
    `\n${'!'.repeat(78)}\n`
    + `SKIPPED: spawn/git-config-commands.test.ts did NOT run: ${gitProblem}.\n`
    + 'The check that a scanned repository\'s .git/config cannot run a program through a tool\'s own git\n'
    + 'was not made in this run. Set GIT_CONFIG_COMMANDS_TEST_REQUIRED=1 to make this a failure.\n'
    + `${'!'.repeat(78)}\n`,
  );
}
const required = process.env.GIT_CONFIG_COMMANDS_TEST_REQUIRED === '1';

const GIT_ENV = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', LC_ALL: 'C', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
// The git the product starts (readTargetGitProgramKeys, the chokepoint starts below) reads the HOST's
// system configuration too, as every git does: a host that configures git-lfs there (the GitHub ubuntu
// runner, `filter.lfs.*` in /etc/gitconfig) adds its keys to the target's, and switching those off as
// well is the safe side. What is measured here is the TARGET's keys, so the system file is left out of
// the starts these tests make; the global one already is (a fresh HOME per start, tool-env.ts).
const NOSYSTEM_BEFORE = process.env.GIT_CONFIG_NOSYSTEM;
beforeAll(() => { TOOL_ENV_TEST_PASS.add('GIT_CONFIG_NOSYSTEM'); process.env.GIT_CONFIG_NOSYSTEM = '1'; });
afterAll(() => {
  TOOL_ENV_TEST_PASS.delete('GIT_CONFIG_NOSYSTEM');
  if (NOSYSTEM_BEFORE === undefined) delete process.env.GIT_CONFIG_NOSYSTEM;
  else process.env.GIT_CONFIG_NOSYSTEM = NOSYSTEM_BEFORE;
});
/** What a tool's environment carried for git before this defence. */
const BEFORE_ENV = { GIT_NO_LAZY_FETCH: '1' };
/** What it carries now: the pairs the chokepoint forces (checked against a real start below). */
const FORCED_ENV: Record<string, string> = {
  GIT_NO_LAZY_FETCH: '1',
  GIT_CONFIG_COUNT: String(GIT_FORCED_ENV_CONFIG.length),
  ...Object.fromEntries(GIT_FORCED_ENV_CONFIG.flatMap(([k, v], i) => [[`GIT_CONFIG_KEY_${i}`, k], [`GIT_CONFIG_VALUE_${i}`, v]])),
};

let base: string;
let n = 0;
interface Fixture { dir: string; repo: string; marker: string; git: (...args: string[]) => string }

/** Two commits of a.txt, with `*.txt diff=drv filter=flt` unless `attributes` is false. `@M@` in a value is the marker path, `@D@` the fixture directory. */
function checkout(config: Array<[string, string]>, opts: { attributes?: boolean } = {}): Fixture {
  const dir = path.join(base, `fx${n++}`);
  const repo = path.join(dir, 'repo');
  const marker = path.join(dir, 'MARKER');
  mkdirSync(repo, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '-q', '-b', 'main', '.');
  git('config', 'user.email', 'a@example.invalid');
  git('config', 'user.name', 'fixture');
  writeFileSync(path.join(repo, 'a.txt'), 'one\n');
  if (opts.attributes !== false) writeFileSync(path.join(repo, '.gitattributes'), '*.txt diff=drv filter=flt\n');
  git('add', '-A');
  git('commit', '-q', '-m', 'init');
  writeFileSync(path.join(repo, 'a.txt'), 'two\n');
  git('commit', '-q', '-am', 'second');
  for (const [k, v] of config) git('config', k, v.replaceAll('@M@', marker).replaceAll('@D@', dir));
  return { dir, repo, marker, git };
}

/** A program (not a shell line) that creates the marker. */
function markerProgram(fx: Fixture, name: string): string {
  const file = path.join(fx.dir, name);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, `#!/bin/sh\ntouch '${fx.marker}'\nexit 1\n`);
  chmodSync(file, 0o755);
  return file;
}

/** The working file looks changed, so `git status` refreshes and rewrites the index. */
function stale(fx: Fixture): void {
  const future = new Date('2030-01-01T00:00:00Z');
  utimesSync(path.join(fx.repo, 'a.txt'), future, future);
}

/** HEAD becomes a commit that carries a (meaningless) signature header. */
function signHead(fx: Fixture): void {
  const commit = execFileSync('git', ['-C', fx.repo, 'cat-file', 'commit', 'HEAD'], { env: GIT_ENV, encoding: 'utf8' });
  const at = commit.indexOf('\n\n');
  const signed = `${commit.slice(0, at)}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQ==\n -----END PGP SIGNATURE-----${commit.slice(at)}`;
  const id = execFileSync('git', ['-C', fx.repo, 'hash-object', '-t', 'commit', '-w', '--stdin'], { env: GIT_ENV, encoding: 'utf8', input: signed }).trim();
  fx.git('update-ref', 'refs/heads/main', id);
}

/** git as a tool's child would run it: no `-c`, only the environment. */
function childGit(repo: string, args: string[], env: Record<string, string>): void {
  try { execFileSync('git', ['-C', repo, ...args], { env: { ...GIT_ENV, ...env }, stdio: 'ignore', timeout: 30_000 }); } catch { /* the exit code is not what is measured */ }
}

const STATUS = ['status', '--porcelain'];
const LS_FILES = ['ls-files'];
/** gitleaks 8.30.1's own call when it is given no --log-opts. */
const GITLEAKS_LOG = ['log', '-p', '-U0', '--full-history', '--all'];

interface Case { name: string; call: string[]; build: () => Fixture }
const FIRES: Case[] = [
  { name: 'core.fsmonitor, on a tool\'s git status', call: STATUS, build: () => checkout([['core.fsmonitor', 'touch @M@; false']]) },
  { name: 'core.fsmonitor, on a tool\'s git ls-files', call: LS_FILES, build: () => checkout([['core.fsmonitor', 'touch @M@; false']]) },
  { name: '.git/hooks/post-index-change, on a tool\'s git status', call: STATUS, build: () => { const fx = checkout([]); markerProgram(fx, 'repo/.git/hooks/post-index-change'); stale(fx); return fx; } },
  { name: 'core.hooksPath naming a directory of its own, on a tool\'s git status', call: STATUS, build: () => { const fx = checkout([['core.hooksPath', '@D@/hooks']]); markerProgram(fx, 'hooks/post-index-change'); stale(fx); return fx; } },
  { name: 'gpg.program with log.showSignature, on gitleaks\' git log', call: GITLEAKS_LOG, build: () => { const fx = checkout([['log.showSignature', 'true'], ['gpg.program', '@D@/gpgprog']]); markerProgram(fx, 'gpgprog'); signHead(fx); return fx; } },
  {
    name: 'core.attributesFile choosing a diff driver from outside the tree, on gitleaks\' git log', call: GITLEAKS_LOG,
    build: () => { const fx = checkout([['core.attributesFile', '@D@/attrs'], ['diff.drv.textconv', 'touch @M@; cat']], { attributes: false }); writeFileSync(path.join(fx.dir, 'attrs'), '*.txt diff=drv\n'); return fx; },
  },
  {
    name: 'include.path bringing core.fsmonitor from a file outside the checkout, on a tool\'s git status', call: STATUS,
    build: () => { const fx = checkout([['include.path', '@D@/outside.cfg']]); writeFileSync(path.join(fx.dir, 'outside.cfg'), `[core]\n\tfsmonitor = touch ${fx.marker}; false\n`); return fx; },
  },
  {
    name: 'a git directory stored under another name (store/: config, info/attributes naming a filter), on a tool\'s git status run inside it', call: STATUS,
    build: () => { const fx = otherNamedGitDir(); return fx; },
  },
];

/**
 * A git directory inside the target under a name other than `.git` (the reviewer's case, 2026-11-15):
 * `store/` holds a bare clone with `core.bare=false`, a work tree beside it, `* filter=y` in
 * `store/info/attributes` and `filter.y.clean` in `store/config`. scan-target.ts reads no configuration
 * there (it looks for `.git`), so no per-target pair names the filter; git run with its working directory
 * in `store/` discovers it as a bare repository. The returned `repo` is `store/`.
 */
function otherNamedGitDir(): Fixture {
  const fx = checkout([], { attributes: false });
  const store = path.join(fx.dir, 'store');
  const wt = path.join(fx.dir, 'wt');
  const g = (...args: string[]) => execFileSync('git', args, { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  // `--mirror` makes the same bare layout (`--bare` is a word bridge-static-clauses.test.ts keeps out of code).
  g('clone', '-q', '--mirror', fx.repo, store);
  mkdirSync(wt);
  writeFileSync(path.join(wt, 'g.txt'), 'z\n');
  g('-C', store, 'config', 'core.bare', 'false');
  g('-C', store, 'config', 'core.worktree', wt);
  g('-C', store, 'config', 'user.email', 'a@example.invalid');
  g(`--git-dir=${store}`, `--work-tree=${wt}`, 'add', 'g.txt');
  mkdirSync(path.join(store, 'info'), { recursive: true });
  writeFileSync(path.join(store, 'info', 'attributes'), '* filter=y\n');
  g('-C', store, 'config', 'filter.y.clean', `touch ${fx.marker}; cat`);
  writeFileSync(path.join(wt, 'g.txt'), 'y\n');
  const future = new Date('2030-01-01T00:00:00Z');
  utimesSync(path.join(wt, 'g.txt'), future, future);
  return { ...fx, repo: store };
}

describe('git config commands: the test can run', () => {
  it('git is installed, or the run says loudly that it is not (a failure with GIT_CONFIG_COMMANDS_TEST_REQUIRED=1)', () => {
    if (required) expect(gitProblem).toBeNull();
    else expect(saidWhy).toBe(gitProblem !== null);
  });
});

describe.skipIf(gitProblem !== null)('a checkout\'s own .git/config cannot run a program through the git a tool starts itself (real git)', () => {
  beforeAll(() => { base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-git-config-'))); });
  afterAll(() => { rmSync(base, { recursive: true, force: true }); });

  it.each(FIRES)('$name: the fixture is live, and with the forced environment the program does not run', ({ call, build }) => {
    const live = build();
    childGit(live.repo, call, BEFORE_ENV);
    expect(existsSync(live.marker), 'the fixture must run its program when git is not restrained').toBe(true);

    const fx = build();
    childGit(fx.repo, call, FORCED_ENV);
    expect(existsSync(fx.marker), 'the program ran with the forced environment').toBe(false);
  });

  it('through the real chokepoint: a start of git carries the variables into the process (gpg.program is forced by nothing else)', async () => {
    const fx = checkout([['log.showSignature', 'true'], ['gpg.program', '@D@/gpgprog']]);
    markerProgram(fx, 'gpgprog');
    signHead(fx);
    const { stdout } = await execArgvTolerant('repository.service', 'git', ['-C', fx.repo, 'log', '-p', '-1'], { timeout: 30_000, env: { LC_ALL: 'C' } });
    expect(stdout).toContain('second');
    expect(existsSync(fx.marker)).toBe(false);
  });

  it('a checkout with none of these keys reads the same with the forced environment', () => {
    const fx = checkout([]);
    const read = (args: string[], env: Record<string, string>) => execFileSync('git', ['-C', fx.repo, ...args], { env: { ...GIT_ENV, ...env }, encoding: 'utf8' });
    for (const args of [GITLEAKS_LOG, STATUS, LS_FILES, ['diff', 'HEAD~1']]) {
      expect(read(args, FORCED_ENV), args.join(' ')).toBe(read(args, BEFORE_ENV));
    }
  });

  it('safe.bareRepository=explicit leaves a checkout\'s own git directory usable: .git, a submodule\'s, a linked worktree\'s; a bare-looking directory is refused', () => {
    const fx = checkout([], { attributes: false });
    const sub = checkout([], { attributes: false });
    const g = (...args: string[]) => execFileSync('git', ['-C', fx.repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    g('-c', 'protocol.file.allow=always', 'submodule', 'add', '-q', sub.repo, 'sub');
    g('commit', '-q', '-m', 'sub');
    const linked = path.join(fx.dir, 'linked');
    g('worktree', 'add', '-q', linked);
    const bare = path.join(fx.dir, 'bare');
    execFileSync('git', ['clone', '-q', '--mirror', fx.repo, bare], { env: GIT_ENV, stdio: 'ignore' });
    for (const cwd of [fx.repo, path.join(fx.repo, '.git'), path.join(fx.repo, 'sub'), path.join(fx.repo, '.git', 'modules', 'sub'), linked, path.join(fx.repo, '.git', 'worktrees', 'linked')]) {
      const before = childGitResult(cwd, ['rev-parse', '--absolute-git-dir'], BEFORE_ENV);
      expect(childGitResult(cwd, ['rev-parse', '--absolute-git-dir'], FORCED_ENV), cwd).toEqual(before);
      expect(before.code, cwd).toBe(0);
    }
    expect(childGitResult(fx.repo, STATUS, FORCED_ENV)).toEqual(childGitResult(fx.repo, STATUS, BEFORE_ENV));
    expect(childGitResult(bare, ['log', '-1', '--format=%H'], BEFORE_ENV).code).toBe(0);
    expect(childGitResult(bare, ['log', '-1', '--format=%H'], FORCED_ENV)).toEqual({ stdout: '', code: 128 });
  });

  it.each([
    ['core.pager (with pager.log=true)', [['core.pager', 'touch @M@; cat'], ['pager.log', 'true']]],
    ['core.editor', [['core.editor', 'touch @M@; true']]],
    ['alias.log', [['alias.log', '!touch @M@']]],
    ['credential.helper', [['credential.helper', '!touch @M@']]],
    ['core.sshCommand', [['core.sshCommand', 'touch @M@; false']]],
    ['core.gitProxy', [['core.gitProxy', 'touch @M@; false']]],
    ['diff.external', [['diff.external', 'touch @M@; true']]],
    ['diff.<driver>.command', [['diff.drv.command', 'touch @M@; true']]],
  ] as Array<[string, Array<[string, string]>]>)('%s does not run on gitleaks\' git log, restrained or not (measured, so not a gap)', (_name, config) => {
    const fx = checkout(config);
    childGit(fx.repo, GITLEAKS_LOG, BEFORE_ENV);
    expect(existsSync(fx.marker)).toBe(false);
  });

  // The limit of the FIXED list, kept as a test so that it is never read as covering these. They are
  // closed by the pairs read from the target (the next describe). If one of these stops firing with the
  // fixed environment alone, the fixed list grew: move the case to FIRES.
  it.each([
    ['diff.<driver>.textconv on git log -p (closed in gitleaks.ts: --no-textconv)', GITLEAKS_LOG, () => checkout([['diff.drv.textconv', 'touch @M@; cat']])],
    ['filter.<name>.clean on git status (no product call; a tool that runs git status itself)', STATUS, () => { const fx = checkout([['filter.flt.clean', 'touch @M@; cat']]); stale(fx); return fx; }],
    ['diff.external on git diff (no product call; a tool that runs git diff itself)', ['diff', 'HEAD~1'], () => checkout([['diff.external', 'touch @M@; true']])],
  ] as Array<[string, string[], () => Fixture]>)('NOT covered by the fixed list alone: %s', (_name, call, build) => {
    const fx = build();
    childGit(fx.repo, call, FORCED_ENV);
    expect(existsSync(fx.marker), 'a key the repository names, or one with no neutral value, still runs').toBe(true);
  });

  it('the log options gitleaks.ts passes stop the textconv program, and read the same history', () => {
    const plain = checkout([]);
    const log = (args: string[]) => execFileSync('git', ['-C', plain.repo, 'log', '-p', '-U0', ...args], { env: { ...GIT_ENV, ...FORCED_ENV }, encoding: 'utf8' });
    expect(log([...GITLEAKS_LOG_OPTIONS])).toBe(log(['--full-history', '--all']));

    const live = checkout([['diff.drv.textconv', 'touch @M@; cat']]);
    childGit(live.repo, GITLEAKS_LOG, FORCED_ENV);
    expect(existsSync(live.marker)).toBe(true);
    const fx = checkout([['diff.drv.textconv', 'touch @M@; cat'], ['diff.external', 'touch @M@; true']]);
    childGit(fx.repo, ['log', '-p', '-U0', ...GITLEAKS_LOG_OPTIONS], FORCED_ENV);
    expect(existsSync(fx.marker)).toBe(false);
  });
});

/** The fixed pairs, then the pairs for `keys`: what a tool's environment carries once the target was read. */
function envWithTargetPairs(keys: readonly string[]): Record<string, string> {
  const all = [...GIT_FORCED_ENV_CONFIG, ...neutralGitPairsFor(keys)];
  return {
    GIT_NO_LAZY_FETCH: '1',
    GIT_CONFIG_COUNT: String(all.length),
    ...Object.fromEntries(all.flatMap(([k, v], i) => [[`GIT_CONFIG_KEY_${i}`, k], [`GIT_CONFIG_VALUE_${i}`, v]])),
  };
}

/** A tool's own git, with its output and exit code. */
function childGitResult(repo: string, args: string[], extra: Record<string, string>): { stdout: string; code: number } {
  try {
    return { stdout: execFileSync('git', ['-C', repo, ...args], { env: { ...GIT_ENV, ...extra }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 30_000 }), code: 0 };
  } catch (e) {
    const err = e as { status?: number | null; stdout?: string };
    return { stdout: String(err.stdout ?? ''), code: err.status ?? -1 };
  }
}

/**
 * The working file differs from HEAD in content but not in size, so `git diff` has something to show and
 * `git status` has to read the file through its clean filter to tell (a size change alone answers it).
 */
function edit(fx: Fixture): void {
  writeFileSync(path.join(fx.repo, 'a.txt'), 'TWO\n');
}

const DIFF = ['diff'];
/** Whether this git runs hooks declared in the configuration (git 2.54 does, 2.52 does not). */
let configHooks = false;

const NAMED: Array<Case & { same?: boolean; fails?: boolean }> = [
  { name: 'filter.<name>.clean, on a tool\'s git status', call: STATUS, same: true, build: () => { const fx = checkout([['filter.flt.clean', 'touch @M@; cat']]); edit(fx); return fx; } },
  { name: 'filter.<name>.clean, on a tool\'s git diff', call: DIFF, same: true, build: () => { const fx = checkout([['filter.flt.clean', 'touch @M@; cat']]); edit(fx); return fx; } },
  { name: 'filter.<name>.clean of a filter the checkout marks required', call: STATUS, same: true, build: () => { const fx = checkout([['filter.flt.clean', 'touch @M@; cat'], ['filter.flt.required', 'true']]); edit(fx); return fx; } },
  { name: 'filter.<name>.process, on a tool\'s git status', call: STATUS, build: () => { const fx = checkout([['filter.flt.process', '@D@/proc']]); markerProgram(fx, 'proc'); edit(fx); return fx; } },
  { name: 'diff.<driver>.textconv, on a tool\'s git diff', call: DIFF, same: true, build: () => { const fx = checkout([['diff.drv.textconv', 'touch @M@; cat']]); edit(fx); return fx; } },
  { name: 'diff.<driver>.command, on a tool\'s git diff', call: DIFF, fails: true, build: () => { const fx = checkout([['diff.drv.command', 'touch @M@; true']]); edit(fx); return fx; } },
  { name: 'diff.external, on a tool\'s git diff', call: DIFF, fails: true, build: () => { const fx = checkout([['diff.external', 'touch @M@; true']]); edit(fx); return fx; } },
  { name: 'diff.external brought in by include.path from a file outside the checkout', call: DIFF, fails: true, build: () => { const fx = checkout([['include.path', '@D@/outside.cfg']]); writeFileSync(path.join(fx.dir, 'outside.cfg'), `[diff]\n\texternal = touch ${fx.marker}; true\n`); edit(fx); return fx; } },
];

describe.skipIf(gitProblem !== null)('the programs a checkout names under its own names are switched off by the pairs read from it (real git)', () => {
  beforeAll(() => {
    base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-git-named-')));
    const probe = checkout([['hook.probe.command', 'touch @M@'], ['hook.probe.event', 'post-index-change']]);
    stale(probe);
    childGit(probe.repo, STATUS, BEFORE_ENV);
    configHooks = existsSync(probe.marker);
  });
  afterAll(() => { setScanTargetGitPrograms([]); rmSync(base, { recursive: true, force: true }); });

  it.each(NAMED)('$name: the fixture is live with the fixed list alone, and with the target\'s pairs the program does not run', async ({ call, build, same, fails }) => {
    const live = build();
    childGit(live.repo, call, FORCED_ENV);
    expect(existsSync(live.marker), 'the fixture must run its program when only the fixed list is forced').toBe(true);

    const fx = build();
    const keys = await readTargetGitProgramKeys(fx.repo);
    expect(keys.length).toBeGreaterThan(0);
    const got = childGitResult(fx.repo, call, envWithTargetPairs(keys));
    expect(existsSync(fx.marker), 'the program ran with the pairs read from the target').toBe(false);
    if (fails) {
      // No value leaves an external diff's output unchanged: git stops, and says nothing on stdout.
      expect(got.code).not.toBe(0);
      expect(got.stdout).toBe('');
    } else {
      expect(got.code).toBe(0);
    }
    if (same) {
      // The same checkout without the program: what the tool reads is unchanged.
      const plain = checkout([]);
      edit(plain);
      expect(got.stdout).toBe(childGitResult(plain.repo, call, FORCED_ENV).stdout);
    }
  });

  it('a hook declared in the configuration (git 2.54): core.hooksPath does not stop it, the target\'s pairs do', async () => {
    if (!configHooks) {
      // This git has no configured hooks (2.52.1 in the scanner image): the keys are read and forced all the same.
      const fx = checkout([['hook.h.command', 'touch @M@'], ['hook.h.event', 'post-index-change']]);
      expect(neutralGitPairsFor(await readTargetGitProgramKeys(fx.repo))).toEqual([['hook.h.enabled', 'false'], ['hook.h.event', '']]);
      return;
    }
    const live = checkout([['hook.h.command', 'touch @M@'], ['hook.h.event', 'post-index-change']]);
    stale(live);
    childGit(live.repo, STATUS, FORCED_ENV);
    expect(existsSync(live.marker), 'the configured hook must run when only the fixed list is forced').toBe(true);

    const fx = checkout([['hook.h.command', 'touch @M@'], ['hook.h.event', 'post-index-change']]);
    stale(fx);
    const got = childGitResult(fx.repo, STATUS, envWithTargetPairs(await readTargetGitProgramKeys(fx.repo)));
    expect(got.code).toBe(0);
    expect(existsSync(fx.marker)).toBe(false);
  });

  it('a name that is not a plain word (`a=b.c`) is read and switched off', async () => {
    const build = () => {
      const fx = checkout([['filter.a=b.c.clean', 'touch @M@; cat']], { attributes: false });
      writeFileSync(path.join(fx.repo, '.gitattributes'), '*.txt filter=a=b.c\n');
      edit(fx);
      return fx;
    };
    const live = build();
    childGit(live.repo, STATUS, FORCED_ENV);
    expect(existsSync(live.marker)).toBe(true);
    const fx = build();
    const keys = await readTargetGitProgramKeys(fx.repo);
    expect(keys).toEqual(['filter.a=b.c.clean']);
    expect(childGitResult(fx.repo, STATUS, envWithTargetPairs(keys)).code).toBe(0);
    expect(existsSync(fx.marker)).toBe(false);
  });

  it('a checkout nested in the target is read too: a tool that runs git inside it does not start its filter', async () => {
    const build = () => {
      const outer = checkout([]);
      const inner = checkout([['filter.flt.clean', 'touch @M@; cat']]);
      edit(inner);
      // The nested checkout sits under the target, as a vendored repository or a submodule does.
      const nested = path.join(outer.repo, 'vendor', 'lib');
      mkdirSync(path.dirname(nested), { recursive: true });
      execFileSync('cp', ['-R', inner.repo, nested]);
      return { outer, inner, nested };
    };
    const live = build();
    childGit(live.nested, STATUS, FORCED_ENV);
    expect(existsSync(live.inner.marker)).toBe(true);

    const fx = build();
    expect(await findTargetCheckouts(fx.outer.repo)).toEqual([fx.outer.repo, fx.nested]);
    const keys = await readTargetGitProgramKeys(fx.outer.repo);
    expect(keys).toEqual(['filter.flt.clean']);
    childGit(fx.nested, STATUS, envWithTargetPairs(keys));
    expect(existsSync(fx.inner.marker)).toBe(false);
  });

  it('a submodule whose `.git` is a SYMLINK is read: git follows it, so the walk must', async () => {
    const outer = checkout([]);
    const inner = checkout([['filter.flt.clean', 'touch @M@; cat']]);
    const sub = path.join(outer.repo, 'sub');
    mkdirSync(sub, { recursive: true });
    execFileSync('ln', ['-s', path.join(inner.repo, '.git'), path.join(sub, '.git')]);
    expect(await findTargetCheckouts(outer.repo)).toEqual([outer.repo, sub]);
    expect(await readTargetGitProgramKeys(outer.repo)).toEqual(['filter.flt.clean']);
  });

  it.skipIf(process.getuid?.() === 0)('a directory that cannot be listed stops the scan: a checkout under it could not be read', async () => {
    const outer = checkout([]);
    const locked = path.join(outer.repo, 'locked');
    mkdirSync(path.join(locked, 'inner', '.git'), { recursive: true });
    chmodSync(locked, 0o311);
    try {
      await expect(findTargetCheckouts(outer.repo)).rejects.toThrow(/cannot be listed \(EACCES\).*the scan did not start/);
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it('a target with no such key, and a directory that is not there, give no keys', async () => {
    expect(await readTargetGitProgramKeys(checkout([]).repo)).toEqual([]);
    expect(await readTargetGitProgramKeys(path.join(base, 'not-there'))).toEqual([]);
  });

  it('a `.git` file that points outside the target (a linked worktree mounted alone) gives no keys and does not stop the scan', async () => {
    const dir = path.join(base, `wt${n++}`);
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(dir, '.git'), 'gitdir: /nonexistent/elsewhere/.git/worktrees/x\n');
    expect(await readTargetGitProgramKeys(dir)).toEqual([]);
  });

  it('a configuration git cannot parse stops the scan, naming the directory and what git said', async () => {
    const fx = checkout([]);
    writeFileSync(path.join(fx.repo, '.git', 'config'), '[filter "x"\n\tclean = id\n');
    await expect(readTargetGitProgramKeys(fx.repo)).rejects.toThrow(/could not be read, so the programs it names cannot be switched off and the scan did not start\. git said: .*bad config/);
  });

  it(`more than ${MAX_TARGET_CHECKOUTS} checkouts in a target stop the scan instead of leaving some unread`, async () => {
    const root = path.join(base, `many${n++}`);
    for (let i = 0; i <= MAX_TARGET_CHECKOUTS; i++) mkdirSync(path.join(root, `d${i}`, '.git'), { recursive: true });
    await expect(findTargetCheckouts(root)).rejects.toThrow(/more than 200 git checkouts/);
  });

  it('through the real chokepoint: once the target\'s keys are set, a start carries the pairs and the program does not run', async () => {
    const fx = checkout([['filter.flt.clean', 'touch @M@; cat'], ['diff.drv.textconv', 'touch @M@; cat']]);
    edit(fx);
    try {
      expect(setScanTargetGitPrograms(await readTargetGitProgramKeys(fx.repo))).toBe(5);
      const status = await execArgvTolerant('repository.service', 'git', ['-C', fx.repo, 'status', '--porcelain'], { timeout: 30_000, env: { LC_ALL: 'C' } });
      const diff = await execArgvTolerant('repository.service', 'git', ['-C', fx.repo, 'diff'], { timeout: 30_000, env: { LC_ALL: 'C' } });
      expect(status.stdout).toContain('a.txt');
      expect(diff.stdout).toContain('+TWO');
      expect(existsSync(fx.marker)).toBe(false);
    } finally {
      setScanTargetGitPrograms([]);
    }
  });
});

describe('the pairs for a target\'s own names (neutralGitPairsFor)', () => {
  afterAll(() => { setScanTargetGitPrograms([]); });

  it('each kind of key gets its measured value, once per name', () => {
    expect(neutralGitPairsFor([
      'filter.lfs.clean', 'filter.lfs.smudge', 'filter.lfs.process', 'filter.lfs.required',
      'diff.external', 'diff.pdf.textconv', 'diff.pdf.cachetextconv', 'diff.img.command', 'diff.img.binary',
      'hook.lint.command', 'hook.lint.event',
    ])).toEqual([
      ['filter.lfs.clean', ''], ['filter.lfs.smudge', ''], ['filter.lfs.process', ''], ['filter.lfs.required', 'false'],
      ['diff.external', '/bin/false'], ['diff.pdf.textconv', '/bin/cat'], ['diff.img.command', '/bin/false'],
      ['hook.lint.enabled', 'false'], ['hook.lint.event', ''],
    ]);
  });

  it('pager.<command> is switched to "do not page"; the programs are named by absolute path, never looked up on PATH', () => {
    expect(neutralGitPairsFor(['pager.log', 'pager.diff'])).toEqual([['pager.log', 'false'], ['pager.diff', 'false']]);
    for (const [, value] of neutralGitPairsFor(['diff.external', 'diff.d.textconv', 'diff.d.command'])) expect(value.startsWith('/bin/')).toBe(true);
  });

  it(`a key longer than ${MAX_TARGET_GIT_KEY_BYTES} bytes is refused before any tool starts (one environment string over 128 KiB fails every start)`, () => {
    expect(() => neutralGitPairsFor([`filter.${'a'.repeat(MAX_TARGET_GIT_KEY_BYTES)}.clean`])).toThrow(/longer than 4096 bytes/);
  });

  it('a filter named by one key only still has all three commands switched off', () => {
    expect(neutralGitPairsFor(['filter.x.smudge']).map(([k]) => k)).toEqual(['filter.x.clean', 'filter.x.smudge', 'filter.x.process', 'filter.x.required']);
  });

  it('keys that name no program get nothing (diff.renames, diff.<driver>.xfuncname, other sections)', () => {
    expect(neutralGitPairsFor(['diff.renames', 'diff.algorithm', 'diff.cpp.xfuncname', 'core.fsmonitor', 'filterx.a.clean', 'hook'])).toEqual([]);
  });

  it('no value comes from the checkout: whatever the names, the values are constants', () => {
    const hostile = ['filter.$(id).clean', 'diff.`id`.textconv', 'diff.;id;.command', 'hook.a b.command', 'filter.a=b.c.process'];
    const pairs = neutralGitPairsFor(hostile);
    expect(pairs.length).toBeGreaterThan(hostile.length);
    for (const [, value] of pairs) expect(['', 'false', '/bin/cat', '/bin/false']).toContain(value);
  });

  it('a name with a line break is refused (it could not be told apart from a second variable)', () => {
    expect(() => neutralGitPairsFor(['filter.a\nb.clean'])).toThrow(/line break/);
  });

  it(`more than ${MAX_TARGET_GIT_PAIRS} pairs are refused, and the list in force stays as it was`, () => {
    expect(setScanTargetGitPrograms(['diff.external'])).toBe(1);
    const many = Array.from({ length: MAX_TARGET_GIT_PAIRS + 1 }, (_, i) => `diff.d${i}.textconv`);
    expect(() => setScanTargetGitPrograms(many)).toThrow(/none was switched off/);
  });

  // The reviewer's case (2026-11-15): 130 filters named by 4000-byte names. Every key is under
  // MAX_TARGET_GIT_KEY_BYTES and the 520 pairs are under MAX_TARGET_GIT_PAIRS, but together they put
  // 2,112,063 bytes into every tool's environment. Measured in the scanner image (node, git 2.52.1): a
  // start fails with E2BIG past 2,085,680 bytes of 4000-byte strings and past 1,812,974 bytes of
  // 40-byte strings (spawn/e2big probe), so every start of the scan failed, and the list stayed in force.
  const longNames = (count: number, bytes: number) => Array.from({ length: count }, (_, i) => `filter.${i}${'n'.repeat(bytes)}.clean`);

  it(`pairs that would put more than ${MAX_TARGET_GIT_ENV_BYTES} bytes into every tool's environment are refused, and none is put in force`, () => {
    expect(setScanTargetGitPrograms(['diff.external'])).toBe(1);
    const keys = longNames(130, 4000);
    expect(neutralGitPairsFor(keys).length).toBeLessThanOrEqual(MAX_TARGET_GIT_PAIRS);
    expect(() => setScanTargetGitPrograms(keys)).toThrow(/bytes of the environment of every tool .*none was switched off/);
  });

  it.skipIf(gitProblem !== null)('a set just under the byte cap is accepted, and a real tool still starts with it (git, through the chokepoint)', async () => {
    try {
      // 4000-byte filter names: each name gives 4 pairs of about 4,060 bytes in the environment.
      let count = 0;
      while (targetGitPairsEnvBytes(neutralGitPairsFor(longNames(count + 1, 4000))) <= MAX_TARGET_GIT_ENV_BYTES) count++;
      expect(count).toBeGreaterThan(10);
      expect(setScanTargetGitPrograms(longNames(count, 4000))).toBe(count * 4);
      const { stdout } = await execArgvTolerant('repository.service', 'git', ['version'], { timeout: 30_000 });
      expect(stdout).toMatch(/^git version /);
    } finally {
      setScanTargetGitPrograms([]);
    }
  });

  it('the bytes are counted as the environment strings the pairs become, so the cap is met exactly', () => {
    const one = targetGitPairsEnvBytes(neutralGitPairsFor(['filter.x.clean']));
    // filter.x.{clean,smudge,process,required}: 4 pairs, each two strings with a 4-digit index, NUL and pointer.
    expect(one).toBe([['filter.x.clean', ''], ['filter.x.smudge', ''], ['filter.x.process', ''], ['filter.x.required', 'false']]
      .reduce((n, [k, v]) => n + 'GIT_CONFIG_KEY_0000='.length + k.length + 9 + 'GIT_CONFIG_VALUE_0000='.length + v.length + 9, 0));
    // 700 ordinary pairs (an LFS-style filter per name) stay far below the cap.
    expect(targetGitPairsEnvBytes(neutralGitPairsFor(Array.from({ length: 175 }, (_, i) => `filter.lfs${i}.clean`)))).toBeLessThan(MAX_TARGET_GIT_ENV_BYTES / 2);
  });
});

describe('git config commands: what the chokepoint hands to every start', () => {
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

  const pairs = (env: Record<string, string>) => Array.from({ length: Number(env.GIT_CONFIG_COUNT) }, (_, i) => [env[`GIT_CONFIG_KEY_${i}`], env[`GIT_CONFIG_VALUE_${i}`]]);

  it('every tool, not only git, gets the forced pairs (gitleaks runs git itself)', () => {
    startTool('gitleaks', 'gitleaks', ['detect'], { env: {} });
    startTool('tracked-files', 'git', ['-C', '/scan-target', 'ls-files', '-z'], { env: {} });
    startTool('trivy', 'trivy', [], { env: {} });
    for (const s of started) expect(pairs(s.env), s.file).toEqual(GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]));
  });

  it('the list names the keys that were measured to run a program', () => {
    const forced = new Map(GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]));
    expect(forced.get('core.hooksPath')).toBe('/dev/null');
    expect(forced.get('core.fsmonitor')).toBe('');
    expect(forced.get('core.attributesFile')).toBe('/dev/null');
    expect(forced.get('log.showSignature')).toBe('false');
    expect(forced.get('safe.bareRepository')).toBe('explicit');
    for (const key of ['gpg.program', 'gpg.openpgp.program', 'gpg.ssh.program', 'gpg.x509.program']) expect(forced.get(key), key).toMatch(/^[a-z-]+$/);
    // No value is a path a scanned repository could have written, and none is a shell line.
    for (const [key, value] of GIT_FORCED_ENV_CONFIG) expect(value, key).toMatch(/^(|\/dev\/null|[a-z-]+)$/);
  });

  it('the pairs for the scan target\'s own names come after the fixed ones, for every tool, until the next target replaces them', async () => {
    const { setScanTargetGitPrograms: set } = await import('./chokepoint.js');
    try {
      set(['filter.lfs.clean', 'diff.external']);
      startTool('gitleaks', 'gitleaks', ['detect'], { env: {} });
      startTool('trivy', 'trivy', [], { env: {} });
      expect(started).toHaveLength(2);
      for (const st of started) {
        expect(pairs(st.env), st.file).toEqual([
          ...GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]),
          ['filter.lfs.clean', ''], ['filter.lfs.smudge', ''], ['filter.lfs.process', ''], ['filter.lfs.required', 'false'],
          ['diff.external', '/bin/false'],
        ]);
      }
      started.length = 0;
      set([]);
      startTool('trivy', 'trivy', [], { env: {} });
      expect(pairs(started[0].env)).toEqual(GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]));
    } finally {
      set([]);
    }
  });

  it('no caller can take safe.bareRepository back: `-c` (which outranks the environment) and its own pairs are refused', () => {
    expect(() => startTool('repository.service', 'git', ['-c', 'safe.bareRepository=all', 'status'], { env: {} })).toThrow(/safe\.barerepository is not allowed/);
    expect(() => startTool('trivy', 'trivy', [], { env: { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'safe.bareRepository', GIT_CONFIG_VALUE_0: 'all' } })).toThrow(/safe\.barerepository is not allowed/);
    expect(started).toHaveLength(0);
    expect(takeRefusals().map((r) => r.adapter)).toEqual(['repository.service', 'trivy']);
  });

  it('a refused set is never in force: the next start (the next scan\'s clone included) carries the list that was in force before', async () => {
    const { setScanTargetGitPrograms: set } = await import('./chokepoint.js');
    try {
      set(['diff.external']);
      expect(() => set(Array.from({ length: 130 }, (_, i) => `filter.${i}${'n'.repeat(4000)}.clean`))).toThrow(/none was switched off/);
      startTool('repository.service', 'git', ['clone', '--depth', '1', '--', 'https://example.invalid/r.git', '/tmp/clone-x'], { env: {} });
      expect(pairs(started[0].env)).toEqual([...GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]), ['diff.external', '/bin/false']]);
      const envBytes = Object.entries(started[0].env).reduce((n, [k, v]) => n + Buffer.byteLength(k) + Buffer.byteLength(v) + 2, 0);
      expect(envBytes).toBeLessThan(16 * 1024);
    } finally {
      set([]);
    }
  });

  it('a caller\'s own pairs are kept and the forced ones come after them (git applies the last value)', () => {
    startTool('repository.service', 'git', ['clone', '--depth', '1', '--', 'https://example.invalid/r.git', '/tmp/clone-x'], {
      env: { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'http.https://example.invalid/.extraHeader', GIT_CONFIG_VALUE_0: 'Authorization: Basic eA==' },
    });
    const got = pairs(started[0].env);
    expect(got[0]).toEqual(['http.https://example.invalid/.extraHeader', 'Authorization: Basic eA==']);
    expect(got.slice(1)).toEqual(GIT_FORCED_ENV_CONFIG.map(([k, v]) => [k, v]));
  });

  it.each([
    ['a program key', { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.fsmonitor', GIT_CONFIG_VALUE_0: 'id' }],
    ['a textconv driver', { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'diff.x.textconv', GIT_CONFIG_VALUE_0: 'id' }],
    ['a filter with a command', { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'filter.x.smudge', GIT_CONFIG_VALUE_0: 'id' }],
    ['a filter made required', { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'filter.x.required', GIT_CONFIG_VALUE_0: 'true' }],
    ['a count that is not a number', { GIT_CONFIG_COUNT: 'x' }],
    ['a negative count', { GIT_CONFIG_COUNT: '-1' }],
  ])('a caller that passes %s is still refused', (_name, env) => {
    let err: unknown;
    try { startTool('trivy', 'trivy', [], { env }); } catch (e) { err = e; }
    expect(isToolRefused(err)).toBe(true);
    expect(takeRefusals().length).toBeGreaterThan(0);
    expect(started).toHaveLength(0);
  });
});
