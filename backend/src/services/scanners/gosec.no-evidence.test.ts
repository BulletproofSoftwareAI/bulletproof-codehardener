/**
 * gosec must never report clean without evidence that it read Go source.
 *
 * Found by review of d3bb738, each confirmed here before the fix:
 *  - a file listing cut at its limit that shows no .go file lets gosec run
 *    ("gosec then decides"), but the "nothing read" check required the listing
 *    to show Go files, so a report with `Stats.files: 0` came back clean;
 *  - a report covering a small part of the Go files found read as complete;
 *  - a gosec killed by a signal (a crash, the kernel's out-of-memory kill) or
 *    stopped for printing more than the output bound was reported as "did not
 *    finish within 600 s";
 *  - a report that is not JSON failed with JSON.parse's own message.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { FILE_INVENTORY_LIMIT } from './scan-target-files.js';

const report = (files: number, lines = files * 10, extra = '') => `{
	"Golang errors": {},
	"Issues": [${extra}],
	"Stats": { "files": ${files}, "lines": ${lines}, "nosec": 0, "found": 0 },
	"GosecVersion": "2.29.0"
}`;

let files: string[] = [];
let gosec: { stdout: string; stderr?: string; err?: object | null } = { stdout: '' };
const calls: Array<{ file: string }> = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, _args: readonly string[], _opts: unknown, cb: Function) => {
    calls.push({ file });
    if (file === 'gosec') cb(gosec.err ?? null, gosec.stdout, gosec.stderr ?? '');
    else cb(null, files.map((f) => `/scan-target/${f}\n`).join(''), '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runGosec } = await import('./gosec.js');
const job = {} as ScanJobData;
const gosecRuns = () => calls.filter((c) => c.file === 'gosec').length;
const goFiles = (n: number) => Array.from({ length: n }, (_, i) => `pkg/p${i}/f${i}.go`);
/** More non-Go files than the inventory keeps: its status is `truncated` and it shows no .go file. */
const truncatedWithoutGo = () => Array.from({ length: FILE_INVENTORY_LIMIT + 1 }, (_, i) => `assets/a${String(i).padStart(6, '0')}.txt`);

beforeEach(() => {
  calls.length = 0;
  files = goFiles(4);
  gosec = { stdout: report(4) };
});

describe('gosec: a report that covers no file is never clean', () => {
  it('a truncated listing that shows no .go file: gosec runs, and Stats.files 0 is incomplete', async () => {
    files = truncatedWithoutGo();
    gosec = { stdout: report(0) };
    const r = applyNonVacuityGate(await runGosec(job));
    expect(gosecRuns()).toBe(1);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/analysed 0 Go files/);
    expect(r.skipHint).toMatch(/file listing .* cut/);
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
  });

  it('a truncated listing that shows no .go file, and gosec read Go files: a clean result with gosec\'s own count (control)', async () => {
    files = truncatedWithoutGo();
    gosec = { stdout: report(3) };
    const r = applyNonVacuityGate(await runGosec(job));
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.evidence?.filesAnalyzed).toBe(3);
    expect(r.evidence?.scanScope).toMatch(/listing .* cut/);
  });

  it('a report with no Stats at all is not evidence of anything read', async () => {
    gosec = { stdout: '{"Golang errors": {}, "Issues": []}' };
    const r = await runGosec(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/analysed 0 Go files/);
  });

  it('findings are kept when the count is 0 (they are still reported), and the result is still incomplete', async () => {
    const issue = '{"severity":"HIGH","confidence":"HIGH","cwe":{"id":"78","url":"u"},"rule_id":"G204","details":"d","file":"/scan-target/pkg/p0/f0.go","code":"c","line":"3","column":"1","nosec":false}';
    gosec = { stdout: report(0, 0, issue) };
    const r = await runGosec(job);
    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).toBe('analysis_incomplete');
  });
});

describe('gosec: a report that covers part of the Go files found', () => {
  it('says how many of the files found it read', async () => {
    files = goFiles(10);
    gosec = { stdout: report(8) };
    const r = await runGosec(job);
    expect(r.skipped).toBeUndefined();
    expect(r.evidence?.filesAnalyzed).toBe(8);
    expect(r.evidence?.scanScope).toContain('8 of the 10 .go files found');
  });

  it('fewer than half of them read is incomplete, with both numbers', async () => {
    files = goFiles(10);
    gosec = { stdout: report(2) };
    const r = await runGosec(job);
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('2 of the 10 .go files');
    expect(r.evidence?.filesAnalyzed).toBe(2);
  });

  it('exactly half is not below half', async () => {
    files = goFiles(10);
    gosec = { stdout: report(5) };
    expect((await runGosec(job)).skipped).toBeUndefined();
  });

  it('files under vendor/ and testdata/ are not counted as found (gosec is told to leave them out)', async () => {
    files = [...goFiles(2), ...Array.from({ length: 20 }, (_, i) => `vendor/d/v${i}.go`)];
    gosec = { stdout: report(2) };
    const r = await runGosec(job);
    expect(r.skipped).toBeUndefined();
    expect(r.evidence?.scanScope).toContain('2 of the 2 .go files found');
  });
});

describe('gosec: a run that was stopped says what stopped it', () => {
  it('killed by a signal that is not the time bound: named as that signal, not as a timeout', async () => {
    gosec = { stdout: '', err: { killed: false, signal: 'SIGSEGV', code: null } };
    const r = await runGosec(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('SIGSEGV');
    expect(r.error).not.toMatch(/did not finish within/);
    expect(r.error).toMatch(/NOT analysed/);
  });

  it('SIGKILL that the time bound did not send (out of memory): named, with the memory hint', async () => {
    gosec = { stdout: '', err: { killed: false, signal: 'SIGKILL', code: null } };
    const r = await runGosec(job);
    expect(r.error).toContain('SIGKILL');
    expect(r.error).toMatch(/memory/);
    expect(r.error).not.toMatch(/did not finish within/);
  });

  it('more output than the bound: named as that, not as a timeout', async () => {
    gosec = { stdout: '', err: { killed: true, signal: 'SIGTERM', code: 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' } };
    const r = await runGosec(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/printed more than 50 MB/);
    expect(r.error).not.toMatch(/did not finish within/);
  });

  it('the time bound itself is still reported as the time bound (control)', async () => {
    gosec = { stdout: '', err: { killed: true, signal: 'SIGTERM' } };
    expect((await runGosec(job)).error).toMatch(/did not finish within 600 s/);
  });
});

describe('gosec: output that is not its JSON report', () => {
  it.each([
    ['text', 'panic: runtime error: invalid memory address\ngoroutine 1 [running]:\n'],
    ['a cut-off report', '{"Golang errors": {}, "Issues": ['],
    ['JSON that is not an object', '[]'],
    ['null', 'null'],
  ])('%s is a failed scanner that says so and quotes it', async (_what, stdout) => {
    gosec = { stdout, stderr: 'gosec: boom\n' };
    const r = applyNonVacuityGate(await runGosec(job));
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/not a JSON report/);
    expect(r.error).toMatch(/NOT analysed/);
    expect(r.error).toContain(stdout.trim().slice(0, 20));
  });
});
