/**
 * gosec on a clean Go module must be a real, evidenced clean result.
 *
 * Measured 2026-11-14 in the scanner image (gosec 2.29.0, go 1.27.3) on a
 * repository whose only Go code is a 15-line `build/caddy/main.go` beside a
 * go.mod with 168 lines of requirements:
 *   gosec -fmt=json -quiet ... /scan-target/...   -> exit 0, stdout 0 bytes, stderr 0 bytes, 296 s
 *   the same without -quiet (cache now populated) -> exit 0, the CLEAN_REPORT below, < 1 s
 * `-quiet` prints nothing when there is no issue, so every clean Go project
 * produced an empty frame and was reported `vacuous_success`; the time is
 * gosec downloading and type-checking the module's dependencies (1.6 GB) into
 * a cache that is empty at the start of every scan.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { SCANNER_EXEC_TIMEOUT_HEAVY_MS } from './exec-timeouts.js';

/** gosec 2.29.0's report for that module, verbatim. */
const CLEAN_REPORT = `{
	"Golang errors": {},
	"Issues": [],
	"Stats": {
		"files": 1,
		"lines": 15,
		"nosec": 0,
		"found": 0
	},
	"GosecVersion": "2.29.0"
}`;

let files: string[] = [];
let gosec: { stdout: string; stderr?: string; err?: object | null } = { stdout: '' };
const calls: Array<{ file: string; args: readonly string[]; opts: { timeout?: number } }> = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], opts: { timeout?: number }, cb: Function) => {
    calls.push({ file, args, opts });
    if (file === 'gosec') cb(gosec.err ?? null, gosec.stdout, gosec.stderr ?? '');
    else cb(null, files.map((f) => `/scan-target/${f}\n`).join(''), '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runGosec } = await import('./gosec.js');
const job = {} as ScanJobData;
const gosecCalls = () => calls.filter((c) => c.file === 'gosec');

beforeEach(() => {
  calls.length = 0;
  files = ['build/caddy/go.mod', 'build/caddy/main.go'];
  gosec = { stdout: CLEAN_REPORT };
});

describe('gosec: a clean Go module', () => {
  it('asks gosec for its report even when there is no issue (no -quiet), with the heavy time bound', async () => {
    await runGosec(job);
    expect(gosecCalls()).toHaveLength(1);
    expect(gosecCalls()[0].args).not.toContain('-quiet');
    expect(gosecCalls()[0].args).toContain('-fmt=json');
    expect(gosecCalls()[0].opts.timeout).toBe(SCANNER_EXEC_TIMEOUT_HEAVY_MS);
  });

  it('is a covered, non-vacuous clean result carrying the file count gosec reported', async () => {
    const r = applyNonVacuityGate(await runGosec(job));
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.skipReason).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.evidence?.filesAnalyzed).toBe(1);
    expect(r.rawOutput).toContain('"GosecVersion"');
  });

  it('no report at all is a failed scanner, never a clean or vacuous one', async () => {
    gosec = { stdout: '', stderr: 'gosec: something went wrong\n' };
    const r = applyNonVacuityGate(await runGosec(job));
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(r.error).toMatch(/printed no report/);
    expect(r.error).toContain('something went wrong');
  });

  it('a run stopped at the time bound says why it is slow', async () => {
    gosec = { stdout: '', err: { killed: true, signal: 'SIGTERM' } };
    const r = await runGosec(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/did not finish within 600 s/);
    expect(r.error).toMatch(/downloads? .*dependenc/);
    expect(r.error).toContain('build/caddy/go.mod');
  });

  it('a report that covers no file, with Go source present, is incomplete', async () => {
    gosec = { stdout: CLEAN_REPORT.replace('"files": 1', '"files": 0').replace('"lines": 15', '"lines": 0') };
    const r = await runGosec(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/analysed 0 Go files/);
  });
});

describe('gosec: whether there is Go source to analyse', () => {
  it('finds Go source at any depth', async () => {
    files = ['a/b/c/d/e/f/main.go'];
    const r = await runGosec(job);
    expect(gosecCalls()).toHaveLength(1);
    expect(r.skipped).toBeUndefined();
  });

  it('a go.mod without any Go source is skipped with that exact reason, and gosec is not started', async () => {
    files = ['build/caddy/go.mod', 'build/caddy/go.sum', 'README.md'];
    const r = await runGosec(job);
    expect(gosecCalls()).toHaveLength(0);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toContain('build/caddy/go.mod');
    expect(r.skipHint).toMatch(/no \.go source file/);
  });

  it('Go files only under vendor/ or testdata/ (which gosec excludes) are not Go source to analyse', async () => {
    files = ['vendor/dep/dep.go', 'pkg/testdata/case.go'];
    const r = await runGosec(job);
    expect(gosecCalls()).toHaveLength(0);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/vendor\/ and testdata\//);
  });

  it('no Go file and no go.mod: not a Go project', async () => {
    files = ['README.md', 'app.py'];
    const r = await runGosec(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/No \.go files found/);
  });
});
