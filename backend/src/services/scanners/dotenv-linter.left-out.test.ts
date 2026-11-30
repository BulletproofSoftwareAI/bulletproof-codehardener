/**
 * dotenv-linter: .env files at any depth are linted, and the ones left out are counted.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`) on a tree with
 * a/b/c/d/.env.local, .env.example and node_modules/p/.env: the old search (`find /scan-target
 * -maxdepth 3 -name '.env*' -not -name '.env.example' -not -path '*\/node_modules/*'`) found
 * nothing, so the scanner skipped as `no_matching_files`; `find /scan-target -name '.env*'
 * -print0` finds all three. The `find` double honours `-maxdepth` and the old exclusions.
 *
 * The dotenv-linter double mimics dotenv-linter 4.0.0 as measured 2026-11-20 (the
 * alpine-aarch64 release binary in alpine:3.23, `--network none`): `check --plain -- <files>`,
 * one `Checking <file>` line per file, problems as `<file>:<line> <Check>: <message>` with the
 * path relative to the working directory, then `Found N problem(s)` (exit 1) or `No problems
 * found` (exit 0). A bare `dotenv-linter <files>` (the 3.x form) is a usage error, exit 2.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let findKilled = false;
let linted: string[] = [];
let linterMissing = false;
let linterExit: number | null = null;
/** Replace the double's whole stdout (null: the measured v4 form). */
let linterStdout: string | null = null;
let linterCwd: string | undefined;

/** dotenv-linter 4's output for `files` (absolute), one LowercaseKey problem each, paths relative to its cwd `/`. */
function v4Output(fileArgs: readonly string[]): string {
  const rel = fileArgs.map((a) => a.replace(/^\//, ''));
  const body = rel.map((f) => `Checking ${f}\n${f}:2 LowercaseKey: The b key should be in uppercase\n`).join('');
  return `${body}\nFound ${rel.length} problem${rel.length === 1 ? '' : 's'}\n`;
}

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], opts: unknown, cb: Function) => {
    if (file === 'find') {
      if (findKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      const skipNm = args.includes('*/node_modules/*');
      const skipEx = args.includes('.env.example') && args[args.indexOf('.env.example') - 2] === '-not';
      const sep = args.includes('-print0') ? '\0' : '\n';
      const out = files
        .filter((f) => f.split('/').length <= max)
        .filter((f) => !(skipNm && f.split('/').includes('node_modules')))
        .filter((f) => !(skipEx && f.split('/').pop() === '.env.example'));
      cb(null, out.map((f) => `/scan-target/${f}${sep}`).join(''), '');
    } else if (file === 'dotenv-linter') {
      if (linterMissing) { cb(Object.assign(new Error('spawn dotenv-linter ENOENT'), { code: 'ENOENT' }), '', ''); return; }
      linterCwd = (opts as { cwd?: string } | undefined)?.cwd;
      if (args[0] !== 'check' || args[1] !== '--plain' || args[2] !== '--') {
        cb(Object.assign(new Error('exit'), { code: 2 }), '', `error: unrecognized subcommand '${args[0]}'\n`);
        return;
      }
      linted = args.slice(3);
      const out = linterStdout ?? v4Output(linted);
      const code = linterExit ?? (linted.length > 0 ? 1 : 0);
      if (code === 0) cb(null, out, '');
      else cb(Object.assign(new Error('exit'), { code }), out, code === 2 ? 'error: usage\n' : '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runDotenvLinter } = await import('./dotenv-linter.js');
const job = {} as ScanJobData;

beforeEach(() => {
  linted = [];
  linterMissing = false;
  linterExit = null;
  linterStdout = null;
  linterCwd = undefined;
  findKilled = false;
  files = ['a/b/c/d/.env.local'];
});

describe('dotenv-linter: .env files at any depth', () => {
  it('a project whose only .env file is five levels down is linted, not skipped', async () => {
    const r = await runDotenvLinter(job);
    expect(r.skipped).toBeUndefined();
    expect(linted).toEqual(['/scan-target/a/b/c/d/.env.local']);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['DOTENV-LOWERCASE-KEY']);
    expect(r.findings[0].filePath).toBe('a/b/c/d/.env.local');
    expect(linterCwd).toBe('/');
  });

  it('a usage error (exit 2): failed, never a clean run', async () => {
    linterExit = 2;
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('exited 2');
    expect(r.error).toContain('NOT linted');
  });

  it('output with no "Found N problems" / "No problems found" summary: failed, never a clean run', async () => {
    linterExit = 0;
    linterStdout = 'Checking a/b/c/d/.env.local\n';
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('no "Found N problems"');
  });

  it('a summary count that differs from the problem lines read: analysis_incomplete, findings kept', async () => {
    linterExit = 1;
    linterStdout = 'Checking a/b/c/d/.env.local\na/b/c/d/.env.local:2 LowercaseKey: The b key should be in uppercase\n\nFound 3 problems\n';
    const r = await runDotenvLinter(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings).toHaveLength(1);
    expect(r.skipHint).toContain('reported 3 problem(s) but 1 could be read');
  });

  it('"No problems found" with exit 0: a clean, covered run', async () => {
    linterExit = 0;
    linterStdout = 'Checking a/b/c/d/.env.local\n\nNo problems found\n';
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
  });

  // Measured 2026-11-15: `command -v dotenv-linter` finds nothing in chiso-scanner-extended:0.2.2 (built
  // from this tree; its build log says "dotenv-linter unavailable on this architecture").
  it('dotenv-linter is not installed: an error that says the files were NOT linted, never a clean run', async () => {
    linterMissing = true;
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toBe('dotenv-linter is not installed in this scanner image, so the 1 .env file(s) found were NOT linted');
    expect(r.evidence).toBeUndefined();
  });

  it('dotenv-linter exits 1 with warnings: its output is still parsed (control)', async () => {
    linterExit = 1;
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['DOTENV-LOWERCASE-KEY']);
  });

  it('no .env file: skipped as no_matching_files (control)', async () => {
    files = [];
    const r = await runDotenvLinter(job);
    expect(r.skipReason).toBe('no_matching_files');
  });

  it('a search that was stopped: failed, never no_matching_files', async () => {
    findKilled = true;
    const r = await runDotenvLinter(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
  });
});

describe('dotenv-linter: what the search leaves out is counted', () => {
  it('.env.example and node_modules/ files are not linted, and are counted by rule', async () => {
    files = ['a/b/c/d/.env.local', '.env.example', 'svc/.env.example', 'node_modules/p/.env'];
    const r = await runDotenvLinter(job);
    expect(linted).toEqual(['/scan-target/a/b/c/d/.env.local']);
    const lo = r.evidence?.leftOut ?? [];
    expect(lo.find((e) => e.rule === 'dotenv-linter.env-example')).toMatchObject({ count: 2, unit: 'files', examples: ['.env.example', 'svc/.env.example'] });
    expect(lo.find((e) => e.rule === 'dotenv-linter.node-modules')).toMatchObject({ count: 1, examples: ['node_modules/p/.env'] });
  });

  it('rules that matched nothing are listed with count 0', async () => {
    const r = await runDotenvLinter(job);
    const lo = r.evidence?.leftOut ?? [];
    expect(lo.find((e) => e.rule === 'dotenv-linter.env-example')).toMatchObject({ count: 0 });
    expect(lo.find((e) => e.rule === 'dotenv-linter.node-modules')).toMatchObject({ count: 0 });
  });

  it('only templates: skipped, and the hint says why', async () => {
    files = ['.env.example'];
    const r = await runDotenvLinter(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/the 1 found are \.env\.example templates or under node_modules/);
  });
});
