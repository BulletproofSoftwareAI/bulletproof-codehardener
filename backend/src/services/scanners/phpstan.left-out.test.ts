/**
 * PHPStan: the PHP gate looks at every depth, and what the run leaves out is in the result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`): on a target
 * whose only PHP file is a/b/c/d/x.php, the old gate (`find /scan-target -maxdepth 4 -name
 * '*.php' -not -path '*\/vendor/*' -not -path '*\/node_modules/*'`) printed nothing, so PHPStan
 * was skipped as `no_matching_files`. PHPStan itself is not in that image (`command -v phpstan`
 * finds nothing), so its report below is the shape the existing adapter tests use
 * (fabrication-lint.test.ts), not one measured here. The parser kept the first 200 messages and
 * said nothing of the rest; `--level 5` is the adapter's own argument.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let walkKilled = false;
let phpstanOut = '';
const shellCmds: string[] = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    if (file === 'find') {
      if (walkKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      cb(null, files.filter((f) => f.split('/').length <= max).map((f) => `/scan-target/${f}\n`).join(''), '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    shellCmds.push(cmd);
    callback(null, { stdout: /phpstan analyse/.test(cmd) ? phpstanOut : '', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runPhpstan, PHPSTAN_MAX_FINDINGS } = await import('./phpstan.js');
const job = {} as ScanJobData;
const phpstanRuns = () => shellCmds.filter((c) => /phpstan analyse/.test(c)).length;
const reportOf = (n: number) => JSON.stringify({
  totals: { errors: 0, file_errors: n },
  files: { '/scan-target/a/b/c/d/x.php': { errors: n, messages: Array.from({ length: n }, (_, i) => ({ message: 'Undefined variable: $x', line: i + 1, ignorable: true })) } },
  errors: [],
});

beforeEach(() => {
  shellCmds.length = 0;
  walkKilled = false;
  files = ['a/b/c/d/x.php'];
  phpstanOut = reportOf(1);
});

describe('phpstan: the gate looks at every depth', () => {
  it('a project whose only PHP file is five levels down is analysed, not skipped', async () => {
    const r = await runPhpstan(job);
    expect(r.skipped).toBeUndefined();
    expect(phpstanRuns()).toBe(1);
    expect(r.findings).toHaveLength(1);
  });

  it('PHP only under vendor/: skipped as no_matching_files, as before (control)', async () => {
    files = ['vendor/acme/lib/a.php', 'README.md'];
    const r = await runPhpstan(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(phpstanRuns()).toBe(0);
  });

  it('a file walk that failed: failed, PHPStan not run, never no_matching_files', async () => {
    walkKilled = true;
    const r = await runPhpstan(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(phpstanRuns()).toBe(0);
  });
});

describe('phpstan: what the run leaves out is in the result', () => {
  it('messages past the cap are counted as left out', async () => {
    phpstanOut = reportOf(PHPSTAN_MAX_FINDINGS + 4);
    const r = await runPhpstan(job);
    expect(r.findings).toHaveLength(PHPSTAN_MAX_FINDINGS);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'phpstan.result-cap')).toMatchObject({ count: 4, unit: 'findings' });
  });

  it('a cap that did not bite is not listed', async () => {
    const r = await runPhpstan(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'phpstan.result-cap')).toBeUndefined();
  });

  it('the level the adapter sets is listed, as not counted', async () => {
    const r = await runPhpstan(job);
    expect(shellCmds.find((c) => /phpstan analyse/.test(c))).toMatch(/--level 5 /);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'phpstan.level-5')).toMatchObject({ count: null, unit: 'levels' });
  });
});
