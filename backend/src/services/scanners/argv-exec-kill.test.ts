/**
 * execArgv's timeout with REAL processes: a tool that exits on SIGTERM is
 * stopped at the timeout; one that traps SIGTERM gets SIGKILL after the grace
 * period, and the call rejects (killed) inside timeout + grace, never hangs.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { writeFileSync, mkdtempSync, chmodSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgv, execArgvTolerant, type ArgvExecError } from './argv-exec.js';
import { slack, testTimeout } from '../../../tests/helpers/timing.js';

let dir: string;
const fake = (name: string, body: string) => {
  const f = path.join(dir, name);
  writeFileSync(f, `#!/bin/sh\n${body}\n`);
  chmodSync(f, 0o755);
  return f;
};
beforeAll(() => { dir = mkdtempSync(path.join(tmpdir(), 'argv-kill-')); });

const settle = async (p: Promise<unknown>) => {
  const t0 = Date.now();
  try { await p; return { took: Date.now() - t0, error: null as ArgvExecError | null }; } catch (e) { return { took: Date.now() - t0, error: e as ArgvExecError }; }
};

describe('execArgv timeout: SIGTERM, then SIGKILL after the grace period', () => {
  it('a tool that ignores SIGTERM is SIGKILLed and the call rejects within timeout + grace', async () => {
    // SIG_IGN survives exec, so `sleep` itself ignores SIGTERM. One warm-up run
    // first: a freshly written script's first exec can be slow (the OS checks
    // it), and SIGTERM must not arrive before the trap is set.
    const pidFile = path.join(dir, 'trapterm.pid');
    const f = fake('trapterm', `trap '' TERM\n[ "$1" = warm ] && exit 0\necho $$ > '${pidFile}'\nexec sleep 30`);
    await execArgv('test-any', f, ['warm']);
    const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
    for (const run of [execArgv, execArgvTolerant]) {
      const { took, error } = await settle(run('test-any', f, [], { timeout: 1000, killGraceMs: 500 }));
      expect(error).not.toBeNull();
      expect(error?.killed).toBe(true);
      expect(error?.signal).toBe('SIGKILL');
      expect(error?.message).toContain('ignored SIGTERM');
      expect(took).toBeGreaterThanOrEqual(1400);
      // Without the SIGKILL it runs on to its `sleep 30`.
      expect(took).toBeLessThan(1000 + 500 + slack(700));
      // The tool itself is gone, not just abandoned.
      const pid = Number(readFileSync(pidFile, 'utf8'));
      for (let i = 0; i < 20 && alive(pid); i++) await new Promise((r) => setTimeout(r, 25));
      const stillAlive = alive(pid);
      if (stillAlive) process.kill(pid, 'SIGKILL');
      expect(stillAlive).toBe(false);
    }
  }, testTimeout(10000));

  it('a tool that exits on SIGTERM rejects at the timeout, before any SIGKILL', async () => {
    const f = fake('plain', 'exec sleep 30');
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 300, killGraceMs: 20000 }));
    expect(error?.killed).toBe(true);
    expect(error?.signal).toBe('SIGTERM');
    // Waiting for the SIGKILL would take the 20 s grace.
    expect(took).toBeLessThan(300 + slack(700, 20000));
  }, testTimeout(10000));

  it('a tool that finishes in time resolves normally and leaves no kill timer behind', async () => {
    // The bound only has to show the call did not wait for its timeout, so the timeout is far
    // above it: under heavy CI load one `echo` took up to 2.3 s, and a 2 s timeout with a
    // 1.5 s bound failed on an unchanged tree.
    const f = fake('quick', 'echo ok');
    const t0 = Date.now();
    await expect(execArgv('test-any', f, [], { timeout: 30000, killGraceMs: 30000 })).resolves.toEqual({ stdout: 'ok\n', stderr: '' });
    expect(Date.now() - t0).toBeLessThan(15000);
  });
});
