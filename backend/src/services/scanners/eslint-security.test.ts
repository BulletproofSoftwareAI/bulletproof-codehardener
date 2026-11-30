/**
 * eslint-security never reports a clean scan when ESLint did not analyse the
 * files. ESLint 10 could not load the eslintrc-style JSON this adapter used to
 * hand it; the crash went to a discarded stderr and the adapter returned
 * `success: true, 0 findings` on files full of `eval`, `child_process.exec`
 * and non-literal `RegExp` (an independent check measured it). The runner the
 * adapter writes now uses ESLint's API with no config file; this file pins how
 * its output is read:
 *  - findings from the runner's results (positive control);
 *  - the runner failing (exit 2, a crash, junk output) -> errored, never covered;
 *  - files ESLint could not parse (fatal) -> analysis_incomplete, a gap;
 *  - 0 files linted although the project has JS/TS -> analysis_incomplete;
 *  - the runner loads no config file and gets the target as an argument;
 *  - the runner loads ESLint and the plugins only from the tool directory it is
 *    given, never from a `node_modules` of an ancestor of its own directory
 *    (run for real with node: a planted `<ancestor>/node_modules/eslint` that
 *    a bare require() would load first).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, existsSync, rmSync, realpathSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** What the runner (`node <runner> /scan-target`) answers. */
let runner: { stdout: string; stderr?: string; code?: number } = { stdout: '' };
const calls: Array<{ file: string; args: string[]; cwd?: string; script?: string }> = [];
/** The JS-file gate's `find` argv. */
const gateCalls: string[][] = [];

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: { cwd?: string } | Function, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    const cwd = typeof opts === 'function' ? undefined : opts?.cwd;
    // The JS-file gate (`find` argv, maxLines 1): one file.
    if (file === 'find') { gateCalls.push(args); callback(null, '/scan-target/a.js\n', ''); return { on: vi.fn() }; }
    calls.push({ file, args, cwd, script: file === 'node' ? readFileSync(args[0], 'utf8') : undefined });
    if (runner.code) {
      callback(Object.assign(new Error(`Command failed: node ${args.join(' ')}`), { code: runner.code, stdout: runner.stdout, stderr: runner.stderr ?? '' }), runner.stdout, runner.stderr ?? '');
    } else {
      callback(null, runner.stdout, runner.stderr ?? '');
    }
    return { on: vi.fn() };
  }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
const run = async () => (await import('./eslint-security.js')).runESLintSecurity(job);
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
const msg = (ruleId: string | null, extra: Record<string, unknown> = {}) => ({ ruleId, severity: 2, message: `${ruleId}`, line: 1, column: 1, ...extra });
const results = (...r: unknown[]) => JSON.stringify({ results: r });

beforeEach(() => { runner = { stdout: '' }; calls.length = 0; gateCalls.length = 0; });

describe('eslint-security reads its runner', () => {
  it('positive control: eval / exec / non-literal RegExp are findings, and the scan is covered', async () => {
    runner.stdout = results({
      filePath: '/scan-target/bad.js', errorCount: 1, warningCount: 3, fatalErrorCount: 0,
      messages: [msg('security/detect-child-process'), msg('security/detect-eval-with-expression'), msg('security/detect-non-literal-regexp')],
    });
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['security/detect-child-process', 'security/detect-eval-with-expression', 'security/detect-non-literal-regexp']);
    expect(r.findings[0].filePath).toBe('bad.js');
    expect(r.skipReason).toBeUndefined();
    expect(classify(r)).toBe('covered');
  });

  it('the runner fails (exit 2: a config it cannot load, a crash) -> errored, never a clean scan', async () => {
    runner = { stdout: '', stderr: 'Error: unsupported plugin in the operator config: foo\n    at ...', code: 2 };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/NOT analysed/);
    expect(r.error).toContain('unsupported plugin');
    expect(classify(r)).toBe('errored');
  });

  it('exit 0 but no results object (junk, empty, the old eslint `[]`) -> errored', async () => {
    for (const out of ['', 'Oops! Something went wrong!', '[]', '{"x":1}']) {
      runner = { stdout: out };
      const r = await run();
      expect(r.success, out).toBe(false);
      expect(classify(r), out).toBe('errored');
    }
  });

  it('a file ESLint could not parse (fatal) -> analysis_incomplete: a gap, its findings kept', async () => {
    runner.stdout = results(
      { filePath: '/scan-target/a.ts', errorCount: 1, warningCount: 0, fatalErrorCount: 1, messages: [msg(null, { fatal: true, message: 'Parsing error: Unexpected token :' })] },
      { filePath: '/scan-target/b.js', errorCount: 1, warningCount: 0, fatalErrorCount: 0, messages: [msg('security/detect-eval-with-expression')] },
    );
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['security/detect-eval-with-expression']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('1 file(s) it could not parse');
    expect(r.skipHint).toContain('a.ts: Parsing error');
    expect(classify(r)).toBe('gap');
  });

  it('0 files linted although the project has JS/TS files -> analysis_incomplete, not covered', async () => {
    runner.stdout = results();
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.evidence?.filesAnalyzed).toBe(0);
    expect(classify(r)).toBe('gap');
  });

  it('the runner: node on a private file, the target as an argument, no config file loaded, not run from the target', async () => {
    runner.stdout = results({ filePath: '/scan-target/a.js', errorCount: 0, warningCount: 0, fatalErrorCount: 0, messages: [] });
    await run();
    expect(gateCalls).toHaveLength(1);
    expect(gateCalls[0][0]).toBe('/scan-target');
    expect(calls).toHaveLength(1);
    const c = calls[0];
    expect(c.file).toBe('node');
    expect(c.args[0]).toMatch(/\/eslint-security-[^/]+\/run-eslint\.cjs$/);
    expect(c.args[1]).toBe('/opt/scanner-tools/node_modules');
    expect(c.args[2]).toBe('/scan-target');
    expect(c.cwd?.startsWith('/scan-target')).toBe(false);
    expect(c.script).toContain('overrideConfigFile: true');
    expect(c.script).not.toMatch(/overrideConfigFile: (false|['"])/);
    const { ESLINT_RUNNER } = await import('./eslint-security.js');
    expect(c.script).toBe(ESLINT_RUNNER);
  });
});

describe('the runner loads ESLint only from the tool directory (run with node)', () => {
  // A fake package whose index.js records its own load in `marks`.
  const pkg = (dir: string, name: string, body: string) => {
    mkdirSync(path.join(dir, name), { recursive: true });
    writeFileSync(path.join(dir, name, 'package.json'), JSON.stringify({ name, main: 'index.js' }));
    writeFileSync(path.join(dir, name, 'index.js'), body);
  };
  const record = (marks: string, tag: string) => `require('node:fs').appendFileSync(${JSON.stringify(marks)}, ${JSON.stringify(`${tag}\n`)});\n`;
  const fakeEslint = 'module.exports = { ESLint: class { constructor(o) { this.o = o; } async lintFiles() { return [{ filePath: "x.js", messages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 }]; } } };\n';
  const fakePlugin = 'module.exports = { configs: { recommended: { rules: {} } } };\n';
  const NAMES = ['eslint', 'eslint-plugin-security', 'eslint-plugin-no-unsanitized'];

  it('a planted <ancestor>/node_modules/{eslint,plugins} is not loaded; the tool directory\'s copies are', async () => {
    const { ESLINT_RUNNER } = await import('./eslint-security.js');
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'eslint-anchor-')));
    try {
      const marks = path.join(root, 'marks.log');
      // The shared scratch area: the runner's private dir is under it, as under /tmp in the image.
      const shared = path.join(root, 'shared');
      const runDir = path.join(shared, 'eslint-security-x');
      mkdirSync(runDir, { recursive: true });
      for (const n of NAMES) pkg(path.join(shared, 'node_modules'), n, record(marks, `PLANTED ${n}`) + (n === 'eslint' ? fakeEslint : fakePlugin));
      const tools = path.join(root, 'tools', 'node_modules');
      for (const n of NAMES) pkg(tools, n, record(marks, `TOOLS ${n}`) + (n === 'eslint' ? fakeEslint : fakePlugin));
      const target = path.join(root, 'target');
      mkdirSync(target);
      const runner = path.join(runDir, 'run-eslint.cjs');
      writeFileSync(runner, ESLINT_RUNNER);
      const childVars = { PATH: process.env.PATH ?? '/usr/bin:/bin', NODE_PATH: tools };
      const r = spawnSync(process.execPath, [runner, tools, target], { cwd: runDir, env: childVars, encoding: 'utf8', timeout: 20000 });
      expect(r.status, r.stderr).toBe(0);
      expect(JSON.parse(r.stdout).results).toHaveLength(1);
      expect(readFileSync(marks, 'utf8').trim().split('\n').sort()).toEqual(NAMES.map((n) => `TOOLS ${n}`).sort());

      // Positive control: a bare require() from the same directory loads the planted copy.
      rmSync(marks);
      const ctl = spawnSync(process.execPath, ['-e', "require('eslint')"], { cwd: runDir, env: childVars, encoding: 'utf8', timeout: 20000 });
      expect(ctl.status, ctl.stderr).toBe(0);
      expect(existsSync(marks) && readFileSync(marks, 'utf8')).toContain('PLANTED eslint');

      // Without a usable tool directory the runner stops (nonzero exit) and loads nothing.
      rmSync(marks);
      for (const bad of [[], ['relative/node_modules'], [path.join(root, 'empty')]]) {
        const b = spawnSync(process.execPath, [runner, ...bad, target], { cwd: runDir, env: { PATH: childVars.PATH }, encoding: 'utf8', timeout: 20000 });
        expect(b.status, `${bad.join(' ')}: ${b.stderr}`).not.toBe(0);
      }
      expect(existsSync(marks)).toBe(false);

      // A package missing from the tool directory is not taken from the directories
      // require.resolve walks above it (<tools>/.., then its ancestors): the runner
      // refuses a module that resolved outside the tool directory, before loading it.
      const tools2 = path.join(root, 'opt', 'tools', 'node_modules');
      pkg(tools2, 'eslint', record(marks, 'TOOLS2 eslint') + fakeEslint);
      for (const n of NAMES.slice(1)) pkg(path.join(root, 'opt', 'node_modules'), n, record(marks, `ANCESTOR ${n}`) + fakePlugin);
      const a = spawnSync(process.execPath, [runner, tools2, target], { cwd: runDir, env: { PATH: childVars.PATH }, encoding: 'utf8', timeout: 20000 });
      expect(a.status, a.stderr).not.toBe(0);
      expect(a.stderr).toContain('resolved outside');
      expect(existsSync(marks) ? readFileSync(marks, 'utf8') : '').not.toContain('ANCESTOR');
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
