/**
 * THE BOUNDARY in the spawn chokepoint (chokepoint.ts, viaRunner): a start that would
 * run repository code is replaced by a start of the product's client, which runs it
 * in the repo-runner. `child_process` is a recorder here, so nothing starts: each
 * allowed call is recorded with exactly what the chokepoint handed to spawn.
 *
 * The runner requirement is turned on, as it is in an image (the test runner is the
 * one place it is off: see the last test).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const rec = vi.hoisted(() => ({ calls: [] as Array<{ fn: string; file: string; args: string[]; opts: Record<string, unknown> }> }));
vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  const { EventEmitter } = await import('node:events');
  const fake = () => Object.assign(new EventEmitter(), {
    pid: undefined, stdout: new EventEmitter(), stderr: new EventEmitter(), stdin: { end() {}, write() { return true; }, on() {} }, kill() { return true; },
  });
  return {
    ...actual,
    spawn: vi.fn((file: string, args: string[], opts: Record<string, unknown>) => { rec.calls.push({ fn: 'spawn', file, args, opts }); return fake(); }),
    execFileSync: vi.fn((file: string, args: string[], opts: Record<string, unknown>) => { rec.calls.push({ fn: 'execFileSync', file, args, opts }); return ''; }),
  };
});

import { startTool, startToolSync, takeRefusals, isToolRefused, __testOnly } from './chokepoint.js';
import { SCANNER_FILE_CLASSES, REVIEWED_SAFE_TOOLS, type GatedFile } from '../repo-code-classes.js';
import { REPO_CODE_OPT_IN } from '../repo-code.js';
import { enforceRepoCodeIsolationForTest, setRepoCodeIsolationStateForTest } from '../repo-code-isolation.js';
import { RUNNER_ADDR_ENV, RUNNER_KEY_FILE_ENV, parseStepSpec, type StepSpec } from '../../../repo-runner/client.js';
import { claimRepoCodeScratch, clearRepoCodeScratch } from '../repo-code-scratch.js';

const last = () => rec.calls[rec.calls.length - 1];
const specOf = (call: { args: string[] }): StepSpec => parseStepSpec(JSON.parse(Buffer.from(call.args[1], 'base64').toString('utf8')));
const isClient = (call: { file: string; args: string[] }) => call.file === process.execPath && /[/\\]repo-runner[/\\]client-main\.(ts|js)$/.test(call.args[0]) && call.args.length === 2;
const refusal = (f: () => unknown): string => {
  let err: unknown;
  try { f(); } catch (e) { err = e; }
  expect(isToolRefused(err), `expected a refusal, got ${String(err)}`).toBe(true);
  expect(takeRefusals().length).toBeGreaterThan(0);
  return (err as Error).message;
};
const ready = () => setRepoCodeIsolationStateForTest({ status: 'ready', scanId: 'scan-42' });

beforeEach(() => {
  rec.calls.length = 0;
  takeRefusals();
  vi.stubEnv(REPO_CODE_OPT_IN, '1');
  vi.stubEnv(RUNNER_ADDR_ENV, 'repo-runner:7020');
  vi.stubEnv(RUNNER_KEY_FILE_ENV, '/run/repo-runner/key');
  vi.stubEnv('DB_PASSWORD', 'sentinel-db-password');
  vi.stubEnv('ANTHROPIC_API_KEY', 'sentinel-api-key');
  enforceRepoCodeIsolationForTest(true);
  clearRepoCodeScratch();
});
afterEach(() => { enforceRepoCodeIsolationForTest(false); __testOnly.untrustTestDirs(); vi.unstubAllEnvs(); clearRepoCodeScratch(); });

describe('with the opt-in and a session: repository code starts in the runner, never here', () => {
  it('a gated adapter\'s shell command becomes the client; the step travels inside its one argument', () => {
    ready();
    startTool('jest', '/bin/sh', ['-c', 'cd /scan-target && npm install 2>/dev/null'], { cwd: '/scan-target', env: { HOME: '/tmp/ch-home-abc', CODEHARDENER_RUN_TAG: 'tag-1', CI: 'true' }, detached: true });
    const call = last();
    expect(rec.calls).toHaveLength(1);
    expect(isClient(call)).toBe(true);
    const spec = specOf(call);
    expect(spec.argv).toEqual(['/bin/sh', '-c', 'cd /scan-target && npm install 2>/dev/null']);
    expect(spec).toMatchObject({ session: 'scan-42', cwd: '/scan-target', targetRoot: '/scan-target', tmpRoot: tmpdir(), targetOutputs: [] });
    expect(spec.env).toMatchObject({ HOME: '/tmp/ch-home-abc', CI: 'true' });
    // The client's own environment: where the runner is, and nothing else of the worker's.
    const env = call.opts.env as Record<string, string>;
    expect(Object.keys(env).sort()).toEqual(['CODEHARDENER_RUN_TAG', 'PATH', RUNNER_ADDR_ENV, RUNNER_KEY_FILE_ENV].sort());
    expect(env[RUNNER_ADDR_ENV]).toBe('repo-runner:7020');
    expect(JSON.stringify(call)).not.toContain('sentinel-');
    expect(JSON.stringify(spec)).not.toContain('sentinel-');
    expect(call.opts.cwd).toBeUndefined();
    expect(call.opts.shell).toBe(false);
    expect(call.opts.detached).toBe(true);
  });

  it('a synchronous start is routed the same way', () => {
    ready();
    startToolSync('stryker', 'npx', ['stryker', '--version'], { env: {}, timeout: 5000 });
    expect(last().fn).toBe('execFileSync');
    expect(isClient(last())).toBe(true);
    expect(specOf(last())).toMatchObject({ argv: ['npx', 'stryker', '--version'], targetOutputs: ['/scan-target/reports/mutation/mutation.json'] });
    expect(last().opts.timeout).toBe(5000);
    expect(refusal(() => startToolSync('stryker', 'npx', ['x'], { env: {}, input: 'data' }))).toMatch(/standard input is not relayed/);
  });

  it('`timeout <program>` goes whole when the program is repository code', () => {
    ready();
    const seeds = path.join(claimRepoCodeScratch('aflpp', path.join(tmpdir(), 'aflpp-x')), 'seeds');
    startTool('aflpp', 'timeout', ['60', 'afl-fuzz', '-i', seeds, '--', '/scan-target/a.out'], { env: {} });
    expect(isClient(last())).toBe(true);
    expect(specOf(last()).argv.slice(0, 3)).toEqual(['timeout', '60', 'afl-fuzz']);
  });

  it('a read-only reviewed tool of a gated adapter still runs here (it reads the target as cloned)', () => {
    ready();
    // aflpp still declares find (jest's test-file search is the scan's file walk now).
    startTool('aflpp', 'find', ['/scan-target', '-name', '*.c'], { env: {} });
    expect(last()).toMatchObject({ fn: 'spawn', file: 'find' });
  });

  it('EVERY program a gated adapter declares that is not a read-only reviewed tool goes to the runner: none starts here', () => {
    ready();
    let routed = 0;
    for (const [file, c] of Object.entries(SCANNER_FILE_CLASSES)) {
      if (c.kind !== 'gated') continue;
      const adapter = file.replace(/\.ts$/, '');
      for (const program of (c as GatedFile).programs) {
        if (Object.hasOwn(REVIEWED_SAFE_TOOLS, program)) continue;
        rec.calls.length = 0;
        try {
          startTool(adapter, program, ['--some-argument'], { env: {} });
        } catch (e) {
          // Refused outright (a relative ./gradlew, a neutralised leg without its arguments): also not started here.
          expect(isToolRefused(e), `${adapter}: ${program}`).toBe(true);
          takeRefusals();
          expect(rec.calls, `${adapter}: ${program}`).toEqual([]);
          continue;
        }
        expect(rec.calls, `${adapter}: ${program}`).toHaveLength(1);
        expect(isClient(rec.calls[0]), `${adapter}: ${program} started in the scanner`).toBe(true);
        expect(specOf(rec.calls[0]).argv[0]).toBe(program);
        routed++;
      }
    }
    expect(routed).toBeGreaterThanOrEqual(30);
  });

  it('checkov on a directory with its own .checkov.yaml is repository code; without one its default run stays here', () => {
    ready();
    const plain = realpathSync(mkdtempSync(path.join(tmpdir(), 'ckv-')));
    // Routed to the runner, a step may name only a temporary path its adapter created (the scratch-root
    // rule below): this directory stands in for that, claimed as checkov's. Where tmpdir() has no symlink
    // in it (Linux /tmp) the realpath is the claimed path; on macOS (/var -> /private/var) it is not under
    // tmpdir() as spelled, so it was never seen as a temporary path and passed unclaimed.
    const withConfig = realpathSync(claimRepoCodeScratch('checkov', mkdtempSync(path.join(tmpdir(), 'ckv-'))));
    writeFileSync(path.join(withConfig, '.checkov.yaml'), 'external-checks-dir: [./checks]\n');
    try {
      startTool('checkov', 'checkov', ['-d', plain, '--output', 'json', '--quiet', '--compact', '--skip-download'], { env: {} });
      expect(last().file).toBe('checkov');
      startTool('checkov', 'checkov', ['-d', withConfig, '--output', 'json', '--quiet', '--compact', '--skip-download'], { env: {} });
      expect(isClient(last())).toBe(true);
    } finally { rmSync(plain, { recursive: true, force: true }); rmSync(withConfig, { recursive: true, force: true }); }
  });

  it('oxlint and vale with the repository\'s own config are repository code; neutralised they stay here', () => {
    ready();
    const cfg = realpathSync(mkdtempSync(path.join(tmpdir(), 'ox-')));
    __testOnly.trustTestDir(cfg);
    try {
      startTool('oxlint', 'oxlint', ['--format', 'json', '.'], { cwd: '/scan-target', env: {} });
      expect(isClient(last())).toBe(true);
      startTool('oxlint', 'oxlint', ['-c', path.join(cfg, 'oxlintrc.json'), '--disable-nested-config', '--format', 'json', '.'], { cwd: '/scan-target', env: {} });
      expect(last().file).toBe('oxlint');
      startTool('vale', 'vale', ['--output', 'JSON', '/scan-target/README.md'], { env: {} });
      expect(isClient(last())).toBe(true);
      startTool('vale', 'vale', ['--no-global', '--config', path.join(cfg, 'vale.ini'), '--output', 'JSON', '/scan-target/README.md'], { env: {} });
      expect(last().file).toBe('vale');
    } finally { rmSync(cfg, { recursive: true, force: true }); }
  });
});

describe('the scratch roots a step sends and accepts: only what the adapter created, never what its text names', () => {
  const home = path.join(tmpdir(), 'ch-home-t1');

  it('a root the adapter claimed and the step names is sent and brought back; the per-run home is only sent', () => {
    ready();
    const dir = claimRepoCodeScratch('aflpp', path.join(tmpdir(), 'aflpp-t1'));
    // Claimed but not named by this step: not sent.
    claimRepoCodeScratch('aflpp', path.join(tmpdir(), 'aflpp-unused'));
    startTool('aflpp', 'timeout', ['60', 'afl-fuzz', '-i', `${dir}/seeds`, '-o', `${dir}/out`, '--', '/scan-target/a.out'], { env: { HOME: home } });
    expect(isClient(last())).toBe(true);
    const spec = specOf(last());
    expect(spec.pushRoots).toEqual([home, dir]);
    expect(spec.pullRoots).toEqual([dir]);
  });

  it('a step that names a temporary path the adapter did not create is refused, wherever it names it', () => {
    ready();
    claimRepoCodeScratch('aflpp', path.join(tmpdir(), 'aflpp-t1'));
    const other = path.join(tmpdir(), 'other-dir');
    // The binary path aflpp takes from an earlier step's `find | head -1`: text the repository chose.
    expect(refusal(() => startTool('aflpp', 'timeout', ['60', 'afl-fuzz', '-i', path.join(tmpdir(), 'aflpp-t1', 'seeds'), '--', `${other}/a.out`], { env: { HOME: home } })))
      .toMatch(/names .*other-dir, a temporary path this adapter did not create; it is not sent to or accepted from the repo-runner/);
    expect(refusal(() => startTool('aflpp', '/bin/sh', ['-c', `make; cp a.out ${other}/x`], { env: { HOME: home } }))).toMatch(/other-dir/);
    expect(refusal(() => startTool('aflpp', '/bin/sh', ['-c', 'make'], { env: { HOME: home, OUT: `${other}/x` } }))).toMatch(/other-dir/);
    expect(refusal(() => startTool('aflpp', '/bin/sh', ['-c', 'make'], { cwd: other, env: { HOME: home } }))).toMatch(/other-dir/);
    expect(rec.calls).toEqual([]);
  });

  it('a root claimed by a different adapter is refused', () => {
    ready();
    const jestDir = claimRepoCodeScratch('jest', path.join(tmpdir(), 'jest-report-t1'));
    expect(refusal(() => startTool('aflpp', '/bin/sh', ['-c', `cat ${jestDir}/results.json`], { env: { HOME: home } }))).toMatch(/jest-report-t1, a temporary path this adapter did not create/);
    startTool('jest', '/bin/sh', ['-c', `cat ${jestDir}/results.json`], { env: { HOME: home } });
    expect(specOf(last()).pullRoots).toEqual([jestDir]);
  });
});

describe('with the opt-in but no session: nothing runs repository code, here or anywhere', () => {
  it('a gated program is refused (never started in the scanner as a fallback)', () => {
    for (const state of [{ status: 'unknown' } as const, { status: 'unavailable', scanId: 'scan-42', reason: 'the repo-runner does not answer' } as const]) {
      setRepoCodeIsolationStateForTest(state);
      expect(refusal(() => startTool('jest', '/bin/sh', ['-c', 'npm install'], { env: {} }))).toMatch(/gated adapter without the opt-in .* and a repo-runner session/);
      expect(refusal(() => startToolSync('pytest', 'python3', ['-m', 'pytest'], { env: {} }))).toMatch(/repo-runner session/);
      expect(refusal(() => startTool('tests.controller', 'npm', ['install'], { env: {} }))).toMatch(/repo-runner session/);
    }
    expect(rec.calls).toEqual([]);
  });

  it('oxlint and vale must then carry their neutralisation, as without the opt-in', () => {
    setRepoCodeIsolationStateForTest({ status: 'unknown' });
    expect(refusal(() => startTool('oxlint', 'oxlint', ['--format', 'json', '.'], { cwd: '/scan-target', env: {} }))).toMatch(/oxlint without/);
    expect(refusal(() => startTool('vale', 'vale', ['--output', 'JSON', 'x.md'], { env: {} }))).toMatch(/vale without --no-global/);
    expect(rec.calls).toEqual([]);
  });
});

describe('the test runner', () => {
  it('is the only place a gated program starts where it is (the adapter tests\' fake tools); the requirement is on everywhere else', () => {
    enforceRepoCodeIsolationForTest(false);
    startTool('jest', '/bin/sh', ['-c', 'true'], { env: {} });
    expect(last().file).toBe('/bin/sh');
    expect(__testOnly.testMode()).toBe(true);
  });
});
