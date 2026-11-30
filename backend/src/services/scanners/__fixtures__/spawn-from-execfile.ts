/**
 * Test double: a `spawn` that drives a test file's existing `execFile` or
 * `exec` mock.
 *
 * argv-exec.ts (`execArgv`; `execFileNoThrow` and `execShell` through it)
 * spawns tools with `child_process.spawn` (detached, so a timeout can kill the
 * whole process group). Test files written against `execFile` or `exec` keep
 * their mocks and their assertions on them: `withSpawn(mod)` adds a `spawn`
 * that calls the mock the old code called and turns its result into the
 * events a real child emits: `data` on stdout/stderr, then `close` with the
 * exit code and signal, or `error` for a spawn-style failure (a string `code`
 * such as ENOENT or ERR_CHILD_PROCESS_STDIO_MAXBUFFER, passed on unchanged).
 *
 *  - `/bin/sh -c <command>` (execShell) goes to `mod.exec(command, options)`:
 *    its `promisify.custom` form when it has one (what `promisify(exec)` used),
 *    else its callback, whose second argument may be the `{ stdout, stderr }`
 *    object a bare `promisify` resolved to.
 *  - anything else goes to `mod.execFile(file, args, options, callback)`.
 *
 * A callback error with `killed: true` marks the child killed, as Node's
 * ChildProcess does after `kill()`. A mock that never answers leaves the child
 * running, so the runner's own timeout and SIGKILL path apply.
 */
import { EventEmitter } from 'node:events';
import { promisify } from 'node:util';

type Callback = (err: unknown, stdout?: unknown, stderr?: unknown) => void;
type ExecFileLike = (file: string, args: readonly string[], opts: unknown, cb: Callback) => unknown;
type ExecLike = ((cmd: string, opts: unknown, cb: Callback) => unknown) & { [promisify.custom]?: (cmd: string, opts: unknown) => Promise<unknown> };

interface FakeChild extends EventEmitter {
  stdout: EventEmitter & { setEncoding(): void; destroy(): void };
  stderr: EventEmitter & { setEncoding(): void; destroy(): void };
  stdin: { end(): void; write(): boolean; on(): void };
  pid: undefined;
  killed: boolean;
  kill(signal?: string): boolean;
}

const stream = () => Object.assign(new EventEmitter(), { setEncoding() { /* strings already */ }, destroy() { /* nothing to close */ } });
const BOUNDS = Symbol.for('codehardener.argv-exec.bounds');

/** `{ stdout, stderr }` from a callback's arguments or a resolved value. */
function streams(a: unknown, b: unknown): { out: string; err: string } {
  if (a && typeof a === 'object' && ('stdout' in a || 'stderr' in a)) {
    const o = a as { stdout?: unknown; stderr?: unknown };
    return { out: o.stdout == null ? '' : String(o.stdout), err: o.stderr == null ? '' : String(o.stderr) };
  }
  return { out: a == null ? '' : String(a), err: b == null ? '' : String(b) };
}

function emitResult(child: FakeChild, err: unknown, out: string, errText: string): void {
  // Listeners are attached after spawn returns, and some mocks answer synchronously.
  setImmediate(() => {
    if (out !== '') child.stdout.emit('data', out);
    if (errText !== '') child.stderr.emit('data', errText);
    const e = err as { code?: unknown; signal?: string | null; killed?: boolean } | null | undefined;
    if (e && typeof e.code === 'string') { child.emit('error', e); return; }
    if (e?.killed) child.killed = true;
    const code = e ? (typeof e.code === 'number' ? e.code : e.signal ? null : 1) : 0;
    child.emit('close', code, e?.signal ?? null);
  });
}

function fakeChild(): FakeChild {
  const child = new EventEmitter() as FakeChild;
  child.stdout = stream();
  child.stderr = stream();
  child.stdin = { end() { /* no input */ }, write() { return true; }, on() { /* no errors */ } };
  child.pid = undefined;
  child.killed = false;
  child.kill = () => { child.killed = true; return true; };
  return child;
}

export function spawnVia(getExecFile: () => unknown, getExec: () => unknown = () => undefined) {
  return (file: string, args: readonly string[], opts: unknown): FakeChild => {
    const child = fakeChild();
    // execArgv's bounds ride on its spawn options; hand them to the mock where
    // exec's/execFile's own options carried them, so assertions on them hold.
    const o = (opts ?? {}) as Record<string | symbol, unknown>;
    const bounds = o[BOUNDS] as object | undefined;
    const exec = getExec() as ExecLike | undefined;
    if (file === '/bin/sh' && args[0] === '-c' && args.length === 2 && typeof exec === 'function') {
      const execOpts = { cwd: o.cwd, env: o.env, ...bounds };
      const custom = exec[promisify.custom];
      if (typeof custom === 'function') {
        custom(args[1], execOpts).then(
          (r) => { const s = streams(r, undefined); emitResult(child, null, s.out, s.err); },
          (e) => { const x = e as { stdout?: unknown; stderr?: unknown }; emitResult(child, e, x?.stdout == null ? '' : String(x.stdout), x?.stderr == null ? '' : String(x.stderr)); },
        );
      } else {
        exec(args[1], execOpts, (err, a, b) => {
          const x = err as { stdout?: unknown; stderr?: unknown } | null;
          const s = err && a === undefined ? streams({ stdout: x?.stdout, stderr: x?.stderr }, undefined) : streams(a, b);
          emitResult(child, err, s.out, s.err);
        });
      }
      return child;
    }
    const execFile = getExecFile() as ExecFileLike;
    execFile(file, args, { ...(opts as object), ...bounds }, (err, stdout, stderr) => {
      emitResult(child, err, stdout == null ? '' : String(stdout), stderr == null ? '' : String(stderr));
    });
    return child;
  };
}

/** True for the spawn options execArgv uses: all three stdio streams piped. */
export function isArgvExecSpawn(opts: unknown): boolean {
  const stdio = (opts as { stdio?: unknown } | null | undefined)?.stdio;
  return Array.isArray(stdio) && stdio.length === 3 && stdio.every((s) => s === 'pipe');
}

/**
 * `mod` with `spawn` replaced by one that drives `mod.exec`/`mod.execFile`
 * for execArgv's calls. Every other spawn (zap's daemon, container-isolation's
 * docker run) still goes to the `spawn` the test file provided, so its stubs
 * and assertions keep working.
 */
export function withSpawn<T extends object>(mod: T): T {
  const m = mod as Record<string, unknown>;
  if (typeof m.execFile !== 'function' && typeof m.exec !== 'function') return mod;
  const via = spawnVia(() => m.execFile, () => m.exec);
  const other = m.spawn as ((...a: unknown[]) => unknown) | undefined;
  const spawn = (file: string, args: readonly string[], opts: unknown) =>
    isArgvExecSpawn(opts) || typeof other !== 'function' ? via(file, args, opts) : other(file, args, opts);
  return { ...mod, spawn } as T;
}
