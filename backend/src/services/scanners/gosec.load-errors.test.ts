/**
 * gosec must never present a run with package-load / type-check errors as a
 * complete scan.
 *
 * When gosec cannot type-check a package it still runs its AST rules there, but
 * skips SSA, so every taint rule (G7xx) silently does not run. The only signal
 * is the "Golang errors" key in its JSON. The fixtures are REAL gosec v2.29.0
 * output on the same Go file, captured 2026-10-29 from two scanner builds:
 *   - golang-errors.json: x/tools v0.49.0 vs go 1.27.3 -- 4 import errors,
 *     3 issues, G702 missing;
 *   - clean-run.json: x/tools v0.50.0 -- no errors, 4 issues including G702.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';

const FIXTURES = path.join(__dirname, '__fixtures__', 'gosec');
let gosecStdout = '';

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  // gosec runs no shell: the .go-file probe (`find`) and gosec itself are argv.
  execFile: vi.fn((file: string, _args: readonly string[], _opts: unknown, cb: Function) => {
    // The .go-file probe gets a hit; the gosec command gets the fixture.
    const stdout = file === 'gosec' ? gosecStdout : '/scan-target/main.go\n';
    cb(null, stdout, '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runGosec, gosecLoadErrors } = await import('./gosec.js');
const job = {} as ScanJobData;

function load(name: string): string {
  return readFileSync(path.join(FIXTURES, name), 'utf8');
}

describe('gosec package-load / type-check errors', () => {
  beforeEach(() => { gosecStdout = ''; });

  it('counts the errors in the real broken-toolchain output', () => {
    expect(gosecLoadErrors(JSON.parse(load('golang-errors.json')))).toMatchObject({ files: 1, errors: 4 });
    expect(gosecLoadErrors(JSON.parse(load('clean-run.json')))).toEqual({ files: 0, errors: 0, first: null });
  });

  it('reports a run with Golang errors as a loud coverage gap, keeping its findings', async () => {
    gosecStdout = load('golang-errors.json');
    const r = await runGosec(job);

    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/4 package-load\/type-check error\(s\) in 1 file\(s\)/);
    expect(r.skipHint).toContain('export data version 5');
    // The AST findings gosec did produce are still reported.
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(['G204', 'G401', 'G501']);
    // And the coverage model prices it as a gap, never as covered.
    expect(classifyScannerEntry({ scanner: 'gosec', success: r.success, skipped: r.skipped, skipReason: r.skipReason } as never))
      .toEqual({ classification: 'gap', reason: 'analysis_incomplete' });
  });

  it('a degraded run with zero findings is still a gap, not a clean scan', async () => {
    const d = JSON.parse(load('golang-errors.json'));
    d.Issues = [];
    gosecStdout = JSON.stringify(d);
    const r = await runGosec(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
  });

  it('a clean run (no Golang errors) stays a normal, covered result', async () => {
    gosecStdout = load('clean-run.json');
    const r = await runGosec(job);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.skipReason).toBeUndefined();
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(['G204', 'G401', 'G501', 'G702']);
  });
});
