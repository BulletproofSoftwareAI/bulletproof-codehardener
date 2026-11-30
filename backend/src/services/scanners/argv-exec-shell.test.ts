/**
 * execShell is promisify(exec) with execArgv's kill handling. Real processes,
 * no mocks: every non-kill case is run through both and compared field by
 * field; the kill cases show what changed (the whole process group is
 * signalled, SIGKILL follows an ignored SIGTERM).
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { exec } from 'child_process';
import { promisify } from 'util';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execShell, type ArgvExecError } from './argv-exec.js';
import { slack } from '../../../tests/helpers/timing.js';

const execAsync = promisify(exec);
let dir: string;
beforeAll(() => { dir = mkdtempSync(path.join(tmpdir(), 'exec-shell-')); });

type Outcome = { ok: boolean; stdout: string; stderr: string; code?: unknown; killed?: unknown; signal?: unknown; cmd?: unknown; message?: string; keys?: string[] };
const outcome = async (p: Promise<{ stdout: string | Buffer; stderr: string | Buffer }>): Promise<Outcome> => {
  try {
    const r = await p;
    return { ok: true, stdout: String(r.stdout), stderr: String(r.stderr) };
  } catch (e) {
    const x = e as ArgvExecError;
    // `keys`: which of these the error carries at all (exec sets no `signal` on an overflow).
    const keys = ['code', 'killed', 'signal', 'cmd'].filter((k) => k in (x as object));
    return { ok: false, stdout: String(x.stdout), stderr: String(x.stderr), code: x.code, killed: x.killed, signal: x.signal, cmd: x.cmd, message: x.message, keys };
  }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };

describe('execShell gives what promisify(exec) gives', () => {
  const cases: Array<[string, string, Record<string, unknown>?]> = [
    ['plain output', 'echo hello; echo err >&2'],
    ['the shell runs the string: pipes, variables, globs, quoting', 'X=1; echo "$X" | tr 1 2; printf "%s|" a\\ b "c d"'],
    ['cwd and env', 'pwd; echo "$ONLY_HERE"', { cwd: '/', env: { PATH: process.env.PATH, ONLY_HERE: 'yes' } }],
    ['a non-zero exit, with output on both streams', 'echo out; echo bad >&2; exit 3'],
    ['a command that is not found', 'definitely-not-a-command-xyz'],
    ['exactly 1 MiB of stdout fits the default maxBuffer', 'head -c 1048576 /dev/zero | tr "\\0" a'],
    // Node cuts the overflowing chunk at (maxBuffer - bytes before it) CHARACTERS,
    // so the kept prefix depends on where the pipe splits the output. Two writes
    // of 600 bytes (300 two-byte characters), each atomic (under PIPE_BUF), keep
    // the same 600 characters whether they arrive as one chunk or two.
    ['an overflow on stderr names stderr', 'head -c 5000 /dev/zero | tr "\\0" a >&2', { maxBuffer: 1000 }],
    ['multi-byte output is counted in bytes', 's=$(printf "\\303\\251%.0s" $(seq 1 300)); printf %s "$s"; sleep 0.2; printf %s "$s"', { maxBuffer: 1000 }],
  ];
  for (const [label, cmd, opts] of cases) {
    it(label, async () => {
      const a = await outcome(execAsync(cmd, opts as never));
      const b = await outcome(execShell('test-any', cmd, opts as never));
      if (b.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        // The one field that differs: exec leaves `killed` unset on an overflow;
        // execShell kills the group and says so. `signal` is unset in both.
        expect(b.killed).toBe(true);
        expect(a.killed).toBeUndefined();
        expect(b.keys).toEqual([...(a.keys ?? []), 'killed'].sort((x, y) => ['code', 'killed', 'signal', 'cmd'].indexOf(x) - ['code', 'killed', 'signal', 'cmd'].indexOf(y)));
        expect({ ...b, killed: undefined, keys: undefined }).toEqual({ ...a, killed: undefined, keys: undefined });
        return;
      }
      expect(b).toEqual(a);
    });
  }

  it('the promise carries the spawned child, as exec\'s does', async () => {
    const a = execAsync('echo x') as Promise<unknown> & { child?: { pid?: number } };
    const b = execShell('test-any', 'echo x') as Promise<unknown> & { child?: { pid?: number } };
    expect(typeof a.child?.pid).toBe('number');
    expect(typeof b.child?.pid).toBe('number');
    await Promise.all([a, b]);
  });

  it('one byte past the default maxBuffer: the same error code and message', async () => {
    const cmd = 'head -c 1048577 /dev/zero | tr "\\0" a';
    const a = await outcome(execAsync(cmd));
    const b = await outcome(execShell('test-any', cmd));
    expect(a.ok).toBe(false);
    expect(b.ok).toBe(false);
    expect(b.code).toBe(a.code);
    expect(b.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
    expect(b.message).toBe(a.message);
    expect(b.killed).toBe(true);
    expect(b.stdout).toBe(a.stdout);
  });
});

describe('execShell: the kill reaches everything the shell started', () => {
  it('a timeout: killed, SIGTERM, like exec; and the background job is gone too', async () => {
    const g = path.join(dir, 'bg.pid');
    const cmd = `sleep 60 & echo $! > '${g}'; sleep 30`;
    const a = await outcome(execAsync(`sleep 30`, { timeout: 300 }));
    const b = await outcome(execShell('test-any', cmd, { timeout: 300 }));
    expect(a).toMatchObject({ ok: false, killed: true, signal: 'SIGTERM' });
    expect(b).toMatchObject({ ok: false, killed: true, signal: 'SIGTERM', cmd });
    expect(b.message?.startsWith(`Command failed: ${cmd}`)).toBe(true);
    for (let i = 0; i < 100 && !existsSync(g); i++) await sleep(10);
    const pid = Number(readFileSync(g, 'utf8'));
    for (let i = 0; i < 20 && alive(pid); i++) await sleep(25);
    const still = alive(pid);
    if (still) process.kill(pid, 'SIGKILL');
    expect(still).toBe(false);
  }, 10000);

  it('a shell that ignores SIGTERM gets SIGKILL after the grace period (exec waited for it forever)', async () => {
    const t0 = Date.now();
    const b = await outcome(execShell('test-any', `trap '' TERM; sleep 30`, { timeout: 300, killGraceMs: 300 }));
    // Without the SIGKILL the shell runs on to its `sleep 30`.
    expect(Date.now() - t0).toBeLessThan(300 + 300 + slack(700));
    expect(b).toMatchObject({ ok: false, killed: true, signal: 'SIGKILL' });
    expect(b.message).toContain('ignored SIGTERM');
  }, 10000);
});
