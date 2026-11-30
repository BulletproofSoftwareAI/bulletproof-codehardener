/**
 * jscpd results. Fixtures are real jscpd 5.4.2 output (measured 2026-11-20, `npm install jscpd@5.4.2`
 * in node:22.23.4-alpine3.23 on linux/arm64, the adapter's exact command from a private cwd with an
 * empty --config):
 *   jscpd-v5-dup-report.json      the fixture tree of jscpd.default-exclusions.test.ts: 128 clones,
 *                                 253 sources. `duplicates` is trimmed to 3 of the 128 (a/dup.js and
 *                                 b/dup.js, two pairs/ files); `statistics` is the full run's,
 *                                 unchanged. Clone file names are absolute (--absolute).
 *   jscpd-v5-run.stdout/.stderr   that run's console output (ANSI colours on stdout)
 *   jscpd-v5-clean-report.json    two different 40-line files (.js, .py): sources 2, duplicates []
 *   jscpd-v5-nofiles-*            a tree whose only file has 3 lines: the report is written anyway
 *                                 (sources 0, clones 0, exit 0) and stderr carries
 *                                 "Warning: jscpd analyzed no files: ..."
 * jscpd 5 writes a report on every run and has no file listing (`--debug` prints the merged config
 * and exits without detection), so the double below never answers `--debug`: the adapter must not
 * use it. A run with --no-gitignore writes its own report (`noGitignoreReport`).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'jscpd');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** What the jscpd double does: write `report` (or `noGitignoreReport` for --no-gitignore) into `--output`, print stdout/stderr, fail with `error`. */
let report: string | null = null;
let noGitignoreReport: string | null = null;
let runStdout = '';
let runStderr = '';
let spawnError: (Error & { code?: string }) | null = null;
const calls: Array<{ file: string; args: string[]; cwd?: string }> = [];

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: { cwd?: string } | Function, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    calls.push({ file, args, cwd: typeof opts === 'function' ? undefined : opts?.cwd });
    if (spawnError) { callback?.(spawnError, '', ''); return { on: vi.fn() }; }
    if (args.includes('--debug')) { callback?.(new Error('jscpd 5 --debug prints its config and exits: the adapter must not use it'), '', ''); return { on: vi.fn() }; }
    const out = args[args.indexOf('--output') + 1];
    const body = args.includes('--no-gitignore') ? noGitignoreReport : report;
    if (body !== null) { mkdirSync(out, { recursive: true }); writeFileSync(path.join(out, 'jscpd-report.json'), body); }
    callback?.(null, runStdout, runStderr);
    return { on: vi.fn() };
  }),
}));

vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ paths: [], status: 'ok' }) }));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
const run = async () => (await import('./jscpd.js')).runJscpd(job);
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

beforeEach(() => {
  report = null; noGitignoreReport = null; spawnError = null; calls.length = 0;
  runStdout = fx('jscpd-v5-run.stdout'); runStderr = fx('jscpd-v5-run.stderr');
});

describe('jscpd results', () => {
  it('real clone report -> findings naming both files and the line count (positive control)', async () => {
    report = fx('jscpd-v5-dup-report.json');
    noGitignoreReport = report;
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(3);
    expect(r.findings[0].title).toBe('Code duplication: 27 lines between a/dup.js and b/dup.js');
    expect(r.findings[0].lineNumber).toBe(1);
    expect(r.findings[0].severity).toBe('medium');
    expect(r.evidence?.scanScope).toContain('253 files');
    expect(r.evidence?.configuration).toContain('Total clones: 128');
    expect(classify(r).classification).toBe('covered');
  });

  it('real clean report (2 sources, 0 clones) -> covered with 0 findings', async () => {
    report = fx('jscpd-v5-clean-report.json');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(r.findings).toHaveLength(0);
    expect(r.evidence?.scanScope).toContain('2 files');
    expect(classify(r).classification).toBe('covered');
  });

  it('placeholder duplicates ({}, no file names, lines 0) are dropped, never "undefined lines between  and "', async () => {
    const real = JSON.parse(fx('jscpd-v5-dup-report.json'));
    report = JSON.stringify({ ...real, duplicates: [{}, { lines: 12 }, { ...real.duplicates[0], lines: 0 }, { ...real.duplicates[0], secondFile: {} }, real.duplicates[0]] });
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].title).not.toMatch(/undefined|between\s+and/);
  });

  it('a report of only placeholders and 0 sources, without "analyzed no files" -> errored, not covered', async () => {
    for (const body of ['{}', '{"duplicates":[{}],"statistics":{"total":{"sources":0}}}', '{"duplicates":[]}', fx('jscpd-v5-nofiles-report.json')]) {
      report = body;
      const r = await run();
      expect(r.success, body).toBe(false);
      expect(r.findings, body).toHaveLength(0);
      expect(r.error, body).toContain('0 source files');
      expect(classify(r).classification, body).toBe('errored');
    }
  });

  it('"analyzed no files" and 0 sources (real v5 output) -> no_matching_files (not applicable), stated in the hint', async () => {
    report = fx('jscpd-v5-nofiles-report.json');
    runStdout = fx('jscpd-v5-nofiles.stdout');
    runStderr = fx('jscpd-v5-nofiles.stderr');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toContain('nothing to compare');
    expect(r.skipHint).toContain('at least 10 lines and 50 tokens');
    expect(classify(r).classification).toBe('not_applicable');
  });

  it('"analyzed no files" with real duplicates in the report is not a skip', async () => {
    const real = JSON.parse(fx('jscpd-v5-dup-report.json'));
    report = JSON.stringify({ ...real, statistics: { total: { sources: 0, percentage: 0 } } });
    runStderr = fx('jscpd-v5-nofiles.stderr');
    const r = await run();
    expect(r.skipped).toBeFalsy();
    expect(r.findings).toHaveLength(3);
  });

  it('non-JSON or a non-object report -> errored', async () => {
    for (const body of ['not json', '[]', 'null']) {
      report = body;
      const r = await run();
      expect(r.success, body).toBe(false);
      expect(classify(r).classification, body).toBe('errored');
    }
  });

  it('no report -> errored, with the last lines of jscpd\'s output (jscpd 5 writes one on every run)', async () => {
    runStdout = '';
    runStderr = 'Using config from /x/jscpd.json\n\u001b[31mError: boom\u001b[39m\n';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('jscpd wrote no report, so duplication was NOT analysed');
    expect(r.error).toContain('Error: boom');
    expect(r.error).not.toContain('\u001b');
    expect(classify(r).classification).toBe('errored');
  });

  it('"Unsupported platform" (a platform jscpd 5 ships no binary for) -> tool_not_installed gap naming the platform', async () => {
    runStderr = 'jscpd: Unsupported platform linux/riscv64\n';
    const r = await run();
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain('Unsupported platform linux/riscv64');
    expect(classify(r).classification).toBe('gap');
  });

  it('binary missing (ENOENT) -> tool_not_installed gap, not a clean pass', async () => {
    spawnError = Object.assign(new Error('spawn jscpd ENOENT'), { code: 'ENOENT' });
    const r = await run();
    expect(r.skipReason).toBe('tool_not_installed');
    expect(classify(r).classification).toBe('gap');
  });

  it('runs jscpd as argv, no shell, on /scan-target as an absolute path, never with --debug', async () => {
    report = fx('jscpd-v5-clean-report.json');
    noGitignoreReport = report;
    await run();
    expect(calls).toHaveLength(2);
    expect(calls[0].file).toBe('jscpd');
    expect(calls[0].args.slice(0, 2)).toEqual(['--reporters', 'json']);
    for (const c of calls) {
      expect(c.file).toBe('jscpd');
      expect(c.args.at(-1)).toBe('/scan-target');
      expect(c.args).not.toContain('--debug');
      expect(c.args).not.toContain('--list');
    }
    expect(calls[1].args.slice(0, 4)).toEqual(['--no-gitignore', '--silent', '--reporters', 'json']);
    // The second detection writes into a directory of its own, never over the first report.
    const outOf = (a: string[]) => a[a.indexOf('--output') + 1];
    expect(outOf(calls[1].args)).not.toBe(outOf(calls[0].args));
    expect(outOf(calls[1].args).startsWith(outOf(calls[0].args))).toBe(true);
  });

  it('loads no configuration from the repository: a private cwd and an empty private --config, every run', async () => {
    // jscpd 4 read .jscpd.json and package.json's `jscpd` key from its cwd and require()d their
    // store/reporters/listeners; jscpd 5.4.2 was re-verified to ignore configs planted in the target
    // under this design. Both runs (the report and the --no-gitignore one) are covered.
    report = fx('jscpd-v5-clean-report.json');
    noGitignoreReport = report;
    await run();
    expect(calls).toHaveLength(2);
    for (const c of calls) {
      expect(c.cwd, JSON.stringify(c)).toBeDefined();
      expect(c.cwd!.startsWith('/scan-target')).toBe(false);
      const at = c.args.indexOf('--config');
      expect(at, c.args.join(' ')).toBeGreaterThan(-1);
      const cfg = c.args[at + 1];
      expect(cfg.startsWith(c.cwd!)).toBe(true);
      expect(cfg.startsWith('/scan-target')).toBe(false);
      expect(c.args).not.toContain('--store');
      expect(c.args.filter((a) => a === '--reporters' || a === '-r').length).toBeLessThanOrEqual(1);
      expect(c.args[c.args.indexOf('--reporters') + 1]).toBe('json');
    }
    expect(calls[1].cwd).toBe(calls[0].cwd);
    const { JSCPD_PRIVATE_CONFIG } = await import('./jscpd.js');
    expect(JSON.parse(JSCPD_PRIVATE_CONFIG)).toEqual({});
  });
});

describe('jscpd helpers', () => {
  it('isRealDuplicate', async () => {
    const { isRealDuplicate } = await import('./jscpd.js');
    const real = JSON.parse(fx('jscpd-v5-dup-report.json')).duplicates[0];
    expect(isRealDuplicate(real)).toBe(true);
    for (const bad of [{}, null, [], { lines: 5 }, { ...real, lines: 0 }, { ...real, firstFile: { name: ' ' } }]) expect(isRealDuplicate(bad)).toBe(false);
  });
});
