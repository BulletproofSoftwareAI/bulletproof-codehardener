import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

/**
 * Scorecard must measure the COMMITTED tree, not the `/scan-target` working copy.
 *
 * Found by reproducing a reported finding rather than by reading code: a scan of a
 * repository with zero committed binaries reported
 * `OpenSSF Scorecard: Binary-Artifacts (0/10) — binaries present in source code`
 * at high severity. Scorecard's `--local` client walks every file on disk and has
 * no exclude mechanism, and four scanners ordered ahead of it in the `full` and
 * `security` profiles (stryker, jest, knip, libyear) run `npm install` inside
 * `/scan-target`. The prebuilt native modules that installs — `.node`, `.dylib`,
 * `.exe` — are what scorecard counted, and the score is `10 - binaryCount`.
 *
 * Measured with the scanner image's scorecard v5.1.0 on this repository:
 *   committed tree only            -> 10/10, "no binaries found in the repo"
 *   same tree + node_modules       ->  0/10, "binaries present in source code"
 *
 * These assert the invocation — where scorecard was pointed, and that the export
 * came from git — so a refactor that keeps the comment but scans `/scan-target`
 * again fails here instead of shipping the false finding a second time.
 */

const SCAN_TARGET = '/scan-target';

const execFileCalls = vi.hoisted(
  () => [] as Array<{ file: string; args: string[]; opts: Record<string, unknown> }>,
);
const scorecardStdout = vi.hoisted(() => ({ value: '' }));
const scorecardKilled = vi.hoisted(() => ({ value: false }));
const gitDirPresent = vi.hoisted(() => ({ value: true }));
const fsCalls = vi.hoisted(() => ({
  mkdtemp: [] as string[],
  mkdir: [] as string[],
  unlink: [] as string[],
  rm: [] as string[],
}));

vi.mock('child_process', async () => {
  const actual = await vi.importActual<typeof import('child_process')>('child_process');
  const record = (file: string, args: unknown, opts: unknown) => {
    execFileCalls.push({
      file,
      args: Array.isArray(args) ? (args as string[]).slice() : [],
      opts: typeof opts === 'object' && opts !== null ? (opts as Record<string, unknown>) : {},
    });
    return { stdout: file === 'scorecard' ? scorecardStdout.value : '', stderr: '' };
  };
  // The `promisify.custom` symbol is what makes the promisified form resolve
  // `{ stdout, stderr }`; `utils/execFileNoThrow.ts` promisifies at module load,
  // so a bare `vi.fn()` here would resolve the first callback value alone and every
  // command would read as a tool that produced nothing.
  const execFile = Object.assign(
    (file: string, args: unknown, opts: unknown, cb?: Function) => {
      const callback = [args, opts, cb].find((a) => typeof a === 'function') as Function | undefined;
      const result = record(file, args, opts);
      // A tool stopped by SIGTERM that then exits 0, as ffuf does.
      const err = file === 'scorecard' && scorecardKilled.value ? Object.assign(new Error('stopped'), { killed: true, signal: 'SIGTERM', code: 0 }) : null;
      if (callback) callback(err, result.stdout, result.stderr);
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    },
    {
      [Symbol.for('nodejs.util.promisify.custom')]: async (
        file: string,
        args: unknown,
        opts: unknown,
      ) => record(file, args, opts),
    },
  );
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({ ...actual, default: actual, execFile });
});

vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    default: actual,
    existsSync: vi.fn((target: string) =>
      target === `${SCAN_TARGET}/.git` ? gitDirPresent.value : actual.existsSync(target),
    ),
  };
});

vi.mock('fs/promises', async () => {
  const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
  return {
    ...actual,
    default: actual,
    mkdtemp: vi.fn(async (prefix: string) => {
      const dir = `${prefix}unit-test`;
      fsCalls.mkdtemp.push(dir);
      return dir;
    }),
    mkdir: vi.fn(async (dir: string) => {
      fsCalls.mkdir.push(dir);
      return undefined;
    }),
    unlink: vi.fn(async (target: string) => {
      fsCalls.unlink.push(target);
    }),
    rm: vi.fn(async (target: string) => {
      fsCalls.rm.push(target);
    }),
  };
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

function makeJobData(overrides: Partial<ScanJobData> = {}): ScanJobData {
  return {
    scanId: 'test-scan',
    projectId: 'test-project',
    userId: 'test-user',
    profile: 'comprehensive',
    branch: 'main',
    scanners: [],
    ...overrides,
  } as ScanJobData;
}

/** Shape of a real `scorecard --local . --format json` report, trimmed to two checks. */
const REPORT = JSON.stringify({
  date: '2026-09-07T22:46:59Z',
  score: 4.9,
  checks: [
    {
      name: 'Binary-Artifacts',
      score: 10,
      reason: 'no binaries found in the repo',
      details: null,
      documentation: { url: 'https://scorecard.dev/#binary-artifacts' },
    },
    {
      name: 'Fuzzing',
      score: 0,
      reason: 'project is not fuzzed',
      details: null,
      documentation: { url: 'https://scorecard.dev/#fuzzing' },
    },
  ],
});

beforeEach(() => {
  execFileCalls.length = 0;
  fsCalls.mkdtemp.length = 0;
  fsCalls.mkdir.length = 0;
  fsCalls.unlink.length = 0;
  fsCalls.rm.length = 0;
  scorecardStdout.value = REPORT;
  scorecardKilled.value = false;
  gitDirPresent.value = true;
  vi.clearAllMocks();
});

describe('scorecard measures the committed tree, not the working copy', () => {
  it('exports HEAD out of /scan-target with git archive before running scorecard', async () => {
    const { runScorecard } = await import('./scorecard.js');
    await runScorecard(makeJobData());

    // The export, not the first git call: the adapter first reads the checkout's content filters (`git config`).
    const gitIndex = execFileCalls.findIndex((c) => c.file === 'git' && c.args.includes('archive'));
    const scorecardIndex = execFileCalls.findIndex((c) => c.file === 'scorecard');

    expect(gitIndex, 'expected a git invocation').toBeGreaterThanOrEqual(0);
    expect(scorecardIndex, 'expected a scorecard invocation').toBeGreaterThanOrEqual(0);
    expect(gitIndex, 'the export must happen before the scan').toBeLessThan(scorecardIndex);

    const gitCall = execFileCalls[gitIndex];
    expect(gitCall.args).toContain('archive');
    expect(gitCall.args).toContain('HEAD');
    // No hook or fsmonitor command from the checkout's .git runs (GIT_SAFE_ARGS),
    // then `-C <dir>` rather than a shell `cd`: no command string is ever built.
    expect(gitCall.args.slice(0, 6)).toEqual([
      '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=', '-C', SCAN_TARGET,
    ]);
  });

  it('runs scorecard outside /scan-target so scanner-installed binaries are not counted', async () => {
    const { runScorecard } = await import('./scorecard.js');
    await runScorecard(makeJobData());

    const scorecardCall = execFileCalls.find((c) => c.file === 'scorecard')!;
    const cwd = String(scorecardCall.opts.cwd ?? '');

    expect(cwd, 'scorecard must be given an explicit cwd').not.toBe('');
    expect(
      cwd.startsWith(SCAN_TARGET),
      `scorecard ran inside the working copy (${cwd}); node_modules installed there by ` +
        'stryker/jest/knip/libyear would be counted as committed binaries',
    ).toBe(false);
    expect(cwd.startsWith(fsCalls.mkdtemp[0])).toBe(true);

    // No argument may reintroduce the working copy by path.
    expect(scorecardCall.args.some((a) => a.includes(SCAN_TARGET))).toBe(false);
    expect(scorecardCall.args).toEqual(['--local', '.', '--format', 'json']);
  });

  it('bounds every child process it spawns', async () => {
    const { runScorecard } = await import('./scorecard.js');
    await runScorecard(makeJobData());

    expect(execFileCalls.length).toBeGreaterThan(0);
    for (const call of execFileCalls) {
      expect(call.opts.timeout, `${call.file} must set a timeout`).toBeTypeOf('number');
      expect(call.opts.timeout as number).toBeGreaterThan(0);
    }
  });

  it('a killed scorecard is NOT assessed, even with a complete-looking report on stdout', async () => {
    scorecardKilled.value = true;
    const { runScorecard } = await import('./scorecard.js');
    const r = await runScorecard(makeJobData());
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('scorecard was killed');
    expect(r.error).toContain('NOT assessed');
  });

  it('removes the exported tree when the scan succeeds', async () => {
    const { runScorecard } = await import('./scorecard.js');
    const result = await runScorecard(makeJobData());

    expect(result.success).toBe(true);
    expect(fsCalls.rm, 'the temp export must not be left on disk').toContain(fsCalls.mkdtemp[0]);
  });

  it('removes the exported tree when scorecard produces unparseable output', async () => {
    scorecardStdout.value = 'panic: not json';
    const { runScorecard } = await import('./scorecard.js');
    const result = await runScorecard(makeJobData());

    // Output that is not a scorecard report is an error, never a clean run.
    expect(result.success).toBe(false);
    expect(result.findings).toEqual([]);
    expect(fsCalls.rm).toContain(fsCalls.mkdtemp[0]);
  });

  it('still turns low-scoring checks into findings', async () => {
    const { runScorecard } = await import('./scorecard.js');
    const result = await runScorecard(makeJobData());

    expect(result.findings.map((f) => f.ruleId)).toEqual(['SCORECARD-FUZZING']);
    // 10/10 checks are not findings — the Binary-Artifacts entry must not appear.
    expect(result.findings.some((f) => f.title.includes('Binary-Artifacts'))).toBe(false);
  });

  it('spawns nothing when /scan-target has no git repository', async () => {
    gitDirPresent.value = false;
    const { runScorecard } = await import('./scorecard.js');
    const result = await runScorecard(makeJobData());

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_git_repo');
    expect(execFileCalls).toHaveLength(0);
    expect(fsCalls.mkdtemp).toHaveLength(0);
  });
});
