/**
 * scorecard's export of the committed tree must not run a scanned checkout's
 * content filter.
 *
 * `git archive` passes each file through the smudge (or process) filter its
 * attributes name; the filter is a command in the checkout's .git/config.
 * Measured 2026-11-14 with git 2.52.1 (the scanner image) and 2.54.0, with the
 * adapter's arguments at the time and the chokepoint's forced configuration:
 *
 *   filter.<name>.smudge    git archive HEAD   -> the program ran
 *   filter.<name>.process   git archive HEAD   -> the program ran
 *   filter.<name>.clean     git archive HEAD   -> did not run
 *   + -c filter.<name>.{smudge,clean,process}= -c filter.<name>.required=false
 *                                              -> did not run, exit 0, same files
 *   + -c filter.<name>.smudge= only, required=true -> git refuses ("smudge filter failed")
 *
 * Real git, through the real chokepoint. Every "program" only creates an
 * empty marker file in a temp directory.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgvTolerant } from './argv-exec.js';
import { GIT_SAFE_ARGS } from './scan-target.js';
import { archiveArgs, contentFiltersOff } from './scorecard.js';
import { TOOL_ENV_TEST_PASS } from './tool-env.js';

const gitProblem = ((): string | null => {
  try { execFileSync('git', ['--version'], { encoding: 'utf8' }); return null; } catch { return 'git is not installed'; }
})();
let saidWhy = false;
if (gitProblem) {
  saidWhy = true;
  console.warn(
    `\n${'!'.repeat(78)}\n`
    + `SKIPPED: scorecard.content-filters.test.ts did NOT run: ${gitProblem}.\n`
    + 'The check that scorecard\'s export cannot run a scanned repository\'s content filter was not made in this run.\n'
    + 'Set SCORECARD_FILTER_TEST_REQUIRED=1 to make this a failure.\n'
    + `${'!'.repeat(78)}\n`,
  );
}

const GIT_ENV = { PATH: process.env.PATH ?? '', HOME: '/nonexistent', LC_ALL: 'C', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
// The git the adapter starts (contentFiltersOff, the export) reads the HOST's system configuration too,
// as every git does: a host that configures git-lfs there (the GitHub ubuntu runner, `filter.lfs.*` in
// /etc/gitconfig) adds a filter the export then switches off as well, which is the safe side. What is
// measured here is the CHECKOUT's filters, so the system file is left out of the starts these tests make;
// the global one already is (a fresh HOME per start, tool-env.ts).
const NOSYSTEM_BEFORE = process.env.GIT_CONFIG_NOSYSTEM;
beforeAll(() => { TOOL_ENV_TEST_PASS.add('GIT_CONFIG_NOSYSTEM'); process.env.GIT_CONFIG_NOSYSTEM = '1'; });
afterAll(() => {
  TOOL_ENV_TEST_PASS.delete('GIT_CONFIG_NOSYSTEM');
  if (NOSYSTEM_BEFORE === undefined) delete process.env.GIT_CONFIG_NOSYSTEM;
  else process.env.GIT_CONFIG_NOSYSTEM = NOSYSTEM_BEFORE;
});
let base: string;
let n = 0;
interface Fixture { dir: string; repo: string; marker: string; out: string }

/** One commit of a.txt with `*.txt filter=<name>`; `@M@` in a value is the marker path, `@D@` the fixture directory. */
function checkout(config: Array<[string, string]>, filterName = 'flt'): Fixture {
  const dir = path.join(base, `fx${n++}`);
  const repo = path.join(dir, 'repo');
  const marker = path.join(dir, 'MARKER');
  mkdirSync(repo, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git('init', '-q', '-b', 'main', '.');
  git('config', 'user.email', 'a@example.invalid');
  git('config', 'user.name', 'fixture');
  writeFileSync(path.join(repo, 'a.txt'), 'one\n');
  writeFileSync(path.join(repo, '.gitattributes'), `*.txt filter=${filterName}\n`);
  git('add', '-A');
  git('commit', '-q', '-m', 'init');
  for (const [k, v] of config) git('config', k, v.replaceAll('@M@', marker).replaceAll('@D@', dir));
  return { dir, repo, marker, out: path.join(dir, 'out.tar') };
}

/** The export as the adapter made it before this fix, through the chokepoint. */
const before = (fx: Fixture) => execArgvTolerant('scorecard', 'git', [...GIT_SAFE_ARGS, '-C', fx.repo, 'archive', '--format=tar', '--output', fx.out, 'HEAD'], { timeout: 30_000, env: { LC_ALL: 'C' } });
/** The export as the adapter makes it now. */
const now = async (fx: Fixture) => execArgvTolerant('scorecard', 'git', await archiveArgs(fx.repo, fx.out), { timeout: 30_000, env: { LC_ALL: 'C' } });
const filesIn = (tar: string) => execFileSync('tar', ['-tf', tar], { encoding: 'utf8' }).trim().split('\n').sort();

describe('scorecard content filters: the test can run', () => {
  it('git is installed, or the run says loudly that it is not (a failure with SCORECARD_FILTER_TEST_REQUIRED=1)', () => {
    if (process.env.SCORECARD_FILTER_TEST_REQUIRED === '1') expect(gitProblem).toBeNull();
    else expect(saidWhy).toBe(gitProblem !== null);
  });
});

describe.skipIf(gitProblem !== null)('scorecard\'s export does not run the checkout\'s content filters (real git, real chokepoint)', () => {
  beforeAll(() => { base = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-scorecard-filter-'))); });
  afterAll(() => { rmSync(base, { recursive: true, force: true }); });

  it.each([
    ['filter.<name>.smudge', [['filter.flt.smudge', 'touch @M@; cat']]],
    ['filter.<name>.process', [['filter.flt.process', 'touch @M@; false']]],
    ['filter.<name>.smudge, required', [['filter.flt.smudge', 'touch @M@; cat'], ['filter.flt.required', 'true']]],
    ['a filter defined in a file the configuration includes', [['include.path', '@D@/outside.cfg']]],
  ] as Array<[string, Array<[string, string]>]>)('%s: the fixture is live, and the export does not run it', async (_name, config) => {
    const build = () => {
      const fx = checkout(config);
      writeFileSync(path.join(fx.dir, 'outside.cfg'), `[filter "flt"]\n\tsmudge = touch ${fx.marker}; cat\n`);
      return fx;
    };
    const live = build();
    await before(live);
    expect(existsSync(live.marker), 'the fixture must run its filter with the earlier arguments').toBe(true);

    const fx = build();
    await now(fx);
    expect(existsSync(fx.marker), 'the filter ran').toBe(false);
    // The committed tree is exported, unfiltered.
    expect(filesIn(fx.out)).toEqual(['.gitattributes', 'a.txt']);
  });

  it('a checkout with no filter is exported with the arguments it always had', async () => {
    const fx = checkout([]);
    expect(await contentFiltersOff(fx.repo)).toEqual([]);
    expect(await archiveArgs(fx.repo, fx.out)).toEqual([...GIT_SAFE_ARGS, '-C', fx.repo, 'archive', '--format=tar', '--output', fx.out, 'HEAD']);
    await now(fx);
    expect(filesIn(fx.out)).toEqual(['.gitattributes', 'a.txt']);
  });

  it('every filter the configuration defines is switched off by name, each of its three commands, and made optional', async () => {
    const fx = checkout([['filter.flt.smudge', 'cat'], ['filter.lfs.process', 'git-lfs filter-process'], ['filter.lfs.required', 'true'], ['filter.git-crypt.clean', 'x']]);
    const args = await contentFiltersOff(fx.repo);
    const values = args.filter((a) => a !== '-c').sort();
    expect(values).toEqual(['flt', 'git-crypt', 'lfs'].flatMap((name) => [`filter.${name}.clean=`, `filter.${name}.process=`, `filter.${name}.required=false`, `filter.${name}.smudge=`]).sort());
    expect(args.filter((a) => a === '-c')).toHaveLength(values.length);
  });

  it('a filter whose name is not a plain word stops the export: nothing is archived, nothing runs', async () => {
    const fx = checkout([], 'flt');
    execFileSync('git', ['-C', fx.repo, 'config', 'filter.a b=c.smudge', `touch ${fx.marker}; cat`], { env: GIT_ENV });
    await expect(archiveArgs(fx.repo, fx.out)).rejects.toThrow(/not a plain word/);
    expect(existsSync(fx.marker)).toBe(false);
    expect(existsSync(fx.out)).toBe(false);
  });
});
