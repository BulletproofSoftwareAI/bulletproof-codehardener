/**
 * RESTler with the tool absent. Neither scanner image ships RESTler: in both,
 * `python3 -m restler compile ...` prints `/usr/bin/python3: No module named restler`
 * and exits 1 (checked in both scanner images). That is tool_not_installed, a gap,
 * not a fuzz run that found nothing.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const state = vi.hoisted(() => ({
  compileStderr: '',
  /** compile exits 0 even with stderr (an installed RESTler that prints warnings). */
  compileOk: false,
  calls: [] as string[][],
}));

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((_cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    callback?.(null, { stdout: '', stderr: '' });
    return { on: vi.fn() };
  }),
  execFile: vi.fn((file: string, args: string[], _opts: unknown, cb?: Function) => {
    state.calls.push([file, ...args]);
    const isCompile = args.includes('compile');
    const stderr = isCompile ? state.compileStderr : '';
    const err = stderr && !(isCompile && state.compileOk) ? Object.assign(new Error('exit 1'), { code: 1, stdout: '', stderr }) : null;
    cb?.(err, '', stderr);
    return { on: vi.fn() };
  }),
}));

// The spec path is resolved against a real /scan-target, which a test host lacks.
vi.mock('./scan-target-path.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-path.js')>()),
  confineToScanTarget: (raw: string) => ({ ok: true, path: raw.startsWith('/') ? raw : `/scan-target/${raw}` }),
}));

const job = () => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8080/', openapiSpecPath: 'openapi.json' } as unknown as ScanJobData);
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

beforeEach(() => { state.compileStderr = ''; state.compileOk = false; state.calls.length = 0; });

describe('RESTler not installed', () => {
  it('`No module named restler` -> tool_not_installed gap, and fuzz-lean is never run', async () => {
    state.compileStderr = '/usr/bin/python3: No module named restler\n';
    const { runRESTler } = await import('./restler.js');
    const r = await runRESTler(job());
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain('No module named restler');
    expect(classify(r)).toBe('gap');
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(false);
  });

  it('RESTler installed but writing warnings to stderr is NOT tool_not_installed: the fuzz step runs', async () => {
    state.compileStderr = 'WARNING: the grammar compiler is using default settings\n/usr/lib/python3/site-packages/x.py:3: DeprecationWarning: y\n';
    state.compileOk = true;
    const { runRESTler } = await import('./restler.js');
    const r = await runRESTler(job());
    expect(r.skipReason).not.toBe('tool_not_installed');
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(true);
  });

  it('RESTler present (compile succeeds) -> the fuzz step runs', async () => {
    const { runRESTler } = await import('./restler.js');
    await runRESTler(job());
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(true);
  });
});
