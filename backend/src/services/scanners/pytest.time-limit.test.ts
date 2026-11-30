/**
 * A pytest step stopped at its time limit says so, in plain words.
 *
 * Measured 2026-11-16, 0.2.2 full scan of bulletproof-validation-gate (no requirements file, so the
 * step is the suite alone): the suite takes 723 s in the scanner image (eight tests each wait out a
 * 60-77 s deadline; `32 failed, 264 passed, 1 skipped in 723.31s`), the step allows 600 s, and the
 * scan recorded, as the scanner's error, the step's whole shell text:
 *   "Command failed: set -- '/tmp/pytest-bDiimP' '--'\nch_out=$1; shift\nch_env=\n: > "$ch_out/pyenv.log" ..."
 * The stdout below is what the worker's log held for that run.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

const state = vi.hoisted(() => ({ error: null as Error | null }));
const MEASURED_STDOUT = `${'.'.repeat(72)} [ 24%]\n..........s..FFFFFFFFFFFFFFFFFF.........FFFF............................ [ 48%]\n.....`;

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return { ...actual, existsSync: (p: string) => (typeof p === 'string' && p.startsWith('/scan-target') ? false : actual.existsSync(p)) };
});
vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  execShell: async (_adapter: string, cmd: string) => {
    if (state.error) throw Object.assign(state.error, { cmd });
    return { stdout: '', stderr: '' };
  },
}));
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => ({ paths: ['/scan-target/stop_chain.py', '/scan-target/tests/test_deadline.py'], status: 'ok' as const }),
}));
vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeGate: () => null }));
vi.mock('./repo-code-scratch.js', async (orig) => ({ ...(await orig<typeof import('./repo-code-scratch.js')>()), claimRepoCodeScratch: (_a: string, p: string) => p }));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run() { const { runPytest } = await import('./pytest.js'); return runPytest(job); }
/** What execShell rejects with when its timeout fires (argv-exec.ts): the step text as the message, `killed`, what was printed. */
const stopped = (stdout: string) => Object.assign(new Error('Command failed: set -- \'/tmp/pytest-bDiimP\' \'--\'\nch_out=$1; shift\nch_env=\n'), { killed: true, signal: 'SIGTERM', code: null, stdout, stderr: '' });

beforeEach(() => { state.error = null; });

describe('pytest: the step reached its time limit', () => {
  it('the error names the limit and how far the suite got, never the step\'s shell text', async () => {
    state.error = stopped(MEASURED_STDOUT);
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toBe('The project\'s test suite did not finish within the 600 s this step allows (the dependency install and the test run together): '
      + 'pytest had run about 48% of the tests when it was stopped. Its tests were NOT all run, so the result is unknown. '
      + 'A suite that needs longer can be given up to 1800 s with the project\'s pytest time limit setting.');
    expect(r.error).not.toMatch(/Command failed|ch_out|set --/);
  });

  it('stopped before any test progress: says the install may have taken the time', async () => {
    state.error = stopped('');
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('no test progress had been printed (the time may have gone to installing the dependencies)');
  });

  it('a step that failed for another reason keeps its own error, scrubbed (control)', async () => {
    state.error = Object.assign(new Error('Command failed: boom'), { killed: false, signal: null, code: 2, stdout: '', stderr: '' });
    const r = await run();
    expect(r.success).toBe(false);
    // The catch block's message, through scrubDiagnostic: an exec rejection's argv line is dropped.
    expect(r.error).toBe('Command failed: [argv dropped — REQ-SB-SEC-028]');
  });
});
