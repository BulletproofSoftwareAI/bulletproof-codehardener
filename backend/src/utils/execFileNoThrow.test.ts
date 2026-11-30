/**
 * execFileNoThrow gives the tool an already-closed stdin. node's execFile
 * leaves the child's stdin an open, idle pipe; a tool that reads targets from
 * stdin then waits on it (nuclei: its full 3-minute -input-read-timeout before
 * scanning, measured in the scanner image). Real processes, no mocks.
 */
import { describe, it, expect } from 'vitest';
import { execFileNoThrow } from './execFileNoThrow.js';
import { slack } from '../../tests/helpers/timing.js';

describe('execFileNoThrow stdin', () => {
  it('a tool that reads stdin to EOF (cat) returns at once instead of waiting for the timeout', async () => {
    const t0 = Date.now();
    const r = await execFileNoThrow('test-any', 'cat', [], { timeout: 8000 });
    const took = Date.now() - t0;
    expect(r.killed).toBe(false);
    expect(r.status).toBe('success');
    expect(r.stdout).toBe('');
    // Waiting on an open stdin would take the 8 s timeout.
    expect(took).toBeLessThan(slack(3000, 8000));
  }, 15000);

  it('arguments and output are unchanged (positive control)', async () => {
    const r = await execFileNoThrow('test-any', 'printf', ['%s-%s', 'a', 'b']);
    expect(r).toMatchObject({ status: 'success', code: 0, stdout: 'a-b' });
  });
});
