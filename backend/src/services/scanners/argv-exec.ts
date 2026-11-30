/**
 * Shell-free process execution for scanner adapters.
 *
 * ── The defect this exists to remove ────────────────────────────────────────
 * Adapters built command STRINGS by template interpolation and ran them through
 * `promisify(exec)`, i.e. `/bin/sh -c "<string>"`. Several interpolated values
 * are attacker-influenced: `targetUrl`, `containerImage`, auth config, and every
 * file or directory NAME discovered under `/scan-target` (the scanned repository
 * is untrusted — a file named `a$(touch x).py` is an attack). A target URL
 * containing `$(...)` was proven to execute inside the scanner container.
 *
 * Every helper here goes to `spawn` with an argv array. There is no shell, so
 * `$()`, backticks, `;`, quotes and newlines in a value reach the tool as ONE
 * argv element and are never interpreted.
 *
 * ── Shell features, reimplemented ───────────────────────────────────────────
 *   `cd dir && cmd`      → `cwd` option
 *   `2>/dev/null`        → stderr is captured, never printed; callers ignore it
 *   `cmd || true`        → `execArgvTolerant` (resolves with the partial output
 *                          of a non-zero exit or a missing binary)
 *   `cat f || echo "{}"` → `readFileOr`
 *   `| head -1`          → `firstLine`
 *   `> file`             → `fs.writeFile`
 *
 * A timeout or maxBuffer kill is NOT swallowed by `execArgvTolerant`: under
 * `exec`, the timeout killed the `/bin/sh` wrapper itself and the promise
 * rejected regardless of `|| true`, and that loud outcome is preserved here.
 * A tool that ignores the timeout's SIGTERM gets SIGKILL `killGraceMs` later,
 * so it cannot hold an adapter past its budget.
 *
 * ── Process groups ──────────────────────────────────────────────────────────
 * Each tool is spawned `detached`, the leader of its own process group, and the
 * timeout's SIGTERM and SIGKILL go to the whole group. A signal to the child
 * alone left its children running (a grandchild that ignored SIGTERM, or one
 * still holding the output pipe, survived the kill). execFile cannot do this:
 * it does not pass `detached` to spawn.
 *
 * ── Environment and home ────────────────────────────────────────────────────
 * A tool never sees the worker's environment. It gets an allow-listed one
 * (`tool-env.ts`: PATH, the locale, the image's tool settings, and the
 * variables the caller passes in `env`), a fresh home directory for the run
 * (HOME, XDG_*_HOME and TMPDIR; deleted when the run ends), and the run tag.
 *
 * ── The chokepoint ──────────────────────────────────────────────────────────
 * Every helper here takes the CALLING ADAPTER's id first (its file name without
 * `.ts`) and starts the tool through spawn/chokepoint.ts, which checks the
 * program, its arguments, the options and the environment against that
 * adapter's declaration in repo-code-classes.ts on every call, and refuses
 * (ToolRefusedError, code TOOL_REFUSED) anything it does not allow. A refusal
 * always rejects, also in execArgvTolerant: it is never a quiet empty output.
 */
import { startTool, startToolSync, isToolRefused, type ToolChild } from './spawn/chokepoint.js';
import { readdirSync, readFileSync, statSync } from 'fs';
import { readFile } from 'fs/promises';
import type { ScannerResult } from '../../types/index.js';
import { createRunHome, toolEnv, type RunHome } from './tool-env.js';

export interface ArgvExecOptions {
  cwd?: string;
  /**
   * Variables for this tool, added to the allow-listed environment
   * (`toolEnv`). The worker's own environment is never passed, and a worker
   * secret named here is dropped.
   */
  env?: NodeJS.ProcessEnv;
  /** Read-only data linked into the run's home (`createRunHome`'s `links`). */
  homeLinks?: Record<string, string>;
  timeout?: number;
  maxBuffer?: number;
  /** After the timeout's SIGTERM, wait this long before SIGKILL (default 5000 ms). */
  killGraceMs?: number;
  /** The command line to name in error messages and `cmd` (execShell's command string). */
  displayCommand?: string;
  /**
   * `| head -n N` without the shell: keep the first N lines of stdout, then
   * stop the tool's process group (SIGTERM) and resolve with those lines, as
   * the pipe did (head's exit, not the tool's, was the pipeline's).
   */
  maxLines?: number;
}

export interface ArgvExecOutput {
  stdout: string;
  stderr: string;
}

/** The rejection shape: the same fields `promisify(exec)` attached. */
export interface ArgvExecError extends Error {
  stdout: string;
  stderr: string;
  code?: number | string | null;
  killed?: boolean;
  signal?: NodeJS.Signals | null;
  /** The command line that ran. */
  cmd?: string;
}

/** `exec`'s historical default ceiling, kept so a converted call site sees no change. */
const DEFAULT_MAX_BUFFER = 1024 * 1024;
/** execArgvSync's time limit when the caller names none. */
const DEFAULT_SYNC_TIMEOUT_MS = 30_000;
/** How long a tool has to exit after the timeout's SIGTERM before it gets SIGKILL. */
export const DEFAULT_KILL_GRACE_MS = 5000;

/** Key under which execArgv's spawn options carry `{ timeout, maxBuffer }`. */
export const RUN_BOUNDS = Symbol.for('codehardener.argv-exec.bounds');

/**
 * Run `file` with `args` — no shell. Resolves `{ stdout, stderr }` on exit 0 and
 * rejects with an `ArgvExecError` (carrying `stdout`/`stderr`) otherwise, exactly
 * like `promisify(exec)` did, including its "Command failed: ..." message.
 *
 * At `timeout` the tool's process group gets SIGTERM. A group still running
 * `killGraceMs` later gets SIGKILL, and the call rejects then with
 * `killed: true, signal: 'SIGKILL'`, whether or not the tool has closed its
 * pipes. A run that reached its timeout ALWAYS rejects as killed, even when the
 * tool then exits 0 (ffuf does on SIGTERM): its output is cut short. Anything
 * left in the group when a timed-out run ends is sent SIGKILL.
 *
 * When the run ends, however it ends, every process still carrying its tag is
 * sent SIGKILL (`sweepTagged`), and its home is deleted.
 *
 * Like `promisify(execFile)`, the promise carries the spawned `child`, so a
 * caller can end its stdin.
 */
export function execArgv(
  adapter: string,
  file: string,
  args: readonly string[],
  options: ArgvExecOptions = {},
): Promise<ArgvExecOutput> & { child?: ToolChild } {
  let spawned: ToolChild | undefined;
  const run = new Promise<ArgvExecOutput>((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let overflow = false;
    let overflowStream: 'stdout' | 'stderr' = 'stdout';
    const runTag = `${process.pid}-${++runSeq}-${Date.now()}`;
    let killTimer: NodeJS.Timeout | undefined;
    let termTimer: NodeJS.Timeout | undefined;
    let overflowTimer: NodeJS.Timeout | undefined;
    const grace = options.killGraceMs ?? DEFAULT_KILL_GRACE_MS;
    const out: string[] = [];
    const err: string[] = [];
    let outLen = 0;
    let errLen = 0;
    const maxBuffer = options.maxBuffer ?? DEFAULT_MAX_BUFFER;
    const command = options.displayCommand ?? [file, ...args].join(' ');
    const who = options.displayCommand ? `\`${options.displayCommand.slice(0, 120)}\`` : file;
    let child: ToolChild;
    let home: RunHome | undefined;
    try {
      home = createRunHome(options.homeLinks);
      child = startTool(adapter, file, [...args], {
        cwd: options.cwd,
        env: toolEnv(options.env, home.env, { [RUN_TAG_ENV]: runTag }),
        detached: process.platform !== 'win32',
        stdio: ['pipe', 'pipe', 'pipe'],
        // Inert for spawn (it reads only its own named options): the run's
        // bounds, readable by a test double standing in for the tool.
        [RUN_BOUNDS]: { timeout: options.timeout, maxBuffer },
      } as Parameters<typeof startTool>[3]);
      spawned = child;
    } catch (e) {
      home?.cleanup();
      const x = e as ArgvExecError;
      x.stdout = '';
      x.stderr = '';
      reject(x);
      return;
    }
    const runHome = home;
    /**
     * Signal the tool's whole process group (the child alone when there is none).
     * A process that left the group (`setsid`, `setpgid`) is not reached here;
     * when the run ends, `finish` also kills every process still carrying this
     * run's tag (RUN_TAG_ENV). The scanner image's init process (tini, its
     * ENTRYPOINT) reaps what is killed.
     */
    const signalGroup = (sig: NodeJS.Signals) => {
      try {
        if (child.pid && process.platform !== 'win32') process.kill(-child.pid, sig);
        else child.kill?.(sig);
      } catch {
        try { child.kill?.(sig); } catch { /* already gone */ }
      }
    };
    const finish = (error: ArgvExecError | null) => {
      if (!settled) {
        settled = true;
        if (killTimer) clearTimeout(killTimer);
        if (termTimer) clearTimeout(termTimer);
        if (overflowTimer) clearTimeout(overflowTimer);
        if (timedOut || overflow) signalGroup('SIGKILL');
        // Every run, not only a killed one: a process a run leaves behind
        // (a repository's install script can start one) must not act on a
        // later run.
        sweepTagged(runTag, 'SIGKILL');
        runHome.cleanup();
        if (error) {
          if (error.cmd === undefined) error.cmd = command;
          error.stdout = out.join('');
          error.stderr = err.join('');
          reject(error);
          return;
        }
        resolve({ stdout: out.join(''), stderr: err.join('') });
      }
    };
    /** The error `promisify(execFile)` gave for an output past maxBuffer. */
    const overflowError = (signal: NodeJS.Signals | null) => {
      const e = new RangeError(`${overflowStream} maxBuffer length exceeded`) as unknown as ArgvExecError;
      e.code = 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
      e.killed = true;
      e.signal = signal;
      return e;
    };
    let cut = false;
    let lines = 0;
    const collect = (sink: string[], which: 'stdout' | 'stderr') => (chunk: string | Buffer) => {
      if (cut) return;
      let text = String(chunk);
      if (which === 'stdout' && options.maxLines !== undefined) {
        let at = -1;
        for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) {
          if (++lines >= options.maxLines) { at = i; break; }
        }
        if (at >= 0 || options.maxLines <= 0) {
          text = options.maxLines <= 0 ? '' : text.slice(0, at + 1);
          cut = true;
          signalGroup('SIGTERM');
          // A group member that ignores SIGTERM and holds the pipe: SIGKILL after the grace, then the lines.
          overflowTimer = setTimeout(() => {
            if (settled) return;
            signalGroup('SIGKILL');
            finish(null);
          }, grace);
        }
      }
      const bytes = Buffer.byteLength(text, 'utf8');
      const len = which === 'stdout' ? (outLen += bytes) : (errLen += bytes);
      if (len > maxBuffer) {
        if (!overflow) {
          overflow = true;
          overflowStream = which;
          // As node's exec/execFile do: the chunk is cut at (maxBuffer - bytes before it) characters.
          sink.push(text.slice(0, Math.max(0, maxBuffer - (len - bytes))));
          signalGroup('SIGTERM');
          // A group member that ignores SIGTERM and holds the pipe would keep
          // the call open (forever, with no timeout): SIGKILL after the grace.
          overflowTimer = setTimeout(() => {
            if (settled) return;
            signalGroup('SIGKILL');
            finish(overflowError('SIGKILL'));
          }, grace);
        }
        return;
      }
      sink.push(text);
    };
    child.stdout?.setEncoding?.('utf8');
    child.stderr?.setEncoding?.('utf8');
    child.stdout?.on('data', collect(out, 'stdout'));
    child.stderr?.on('data', collect(err, 'stderr'));
    child.stdin?.on?.('error', () => { /* the tool exited without reading its stdin */ });
    child.on('error', (e: Error) => finish(e as ArgvExecError));
    child.on('close', (code: number | null, signal: NodeJS.Signals | null) => {
      if (cut && !timedOut) {
        // `| head -n`: the first lines are the result, whatever the tool's exit.
        finish(null);
        return;
      }
      if (overflow) {
        finish(overflowError(signal));
        return;
      }
      if (timedOut) {
        const e = new Error(
          code === 0
            ? `${who} was stopped at its ${options.timeout}ms timeout (SIGTERM) and then exited 0; a run cut short is not a completed run`
            : `Command failed: ${command}\n${err.join('')}`,
        ) as ArgvExecError;
        e.code = code;
        e.killed = true;
        e.signal = signal ?? 'SIGTERM';
        finish(e);
        return;
      }
      if (code === 0 && signal === null) {
        finish(null);
        return;
      }
      const e = new Error(`Command failed: ${command}\n${err.join('')}`) as ArgvExecError;
      e.code = code;
      e.killed = child.killed === true;
      e.signal = signal;
      finish(e);
    });
    const timeout = options.timeout ?? 0;
    if (settled || !(timeout > 0)) return;
    termTimer = setTimeout(() => {
      timedOut = true;
      signalGroup('SIGTERM');
    }, timeout);
    killTimer = setTimeout(() => {
      if (settled) return;
      if (overflow) { signalGroup('SIGKILL'); finish(overflowError('SIGKILL')); return; }
      signalGroup('SIGKILL');
      const e = new Error(
        `${who} ignored SIGTERM at its ${timeout}ms timeout and was sent SIGKILL ${options.killGraceMs ?? DEFAULT_KILL_GRACE_MS}ms later`,
      ) as ArgvExecError;
      e.killed = true;
      e.signal = 'SIGKILL';
      e.stdout = '';
      e.stderr = '';
      finish(e);
    }, timeout + (options.killGraceMs ?? DEFAULT_KILL_GRACE_MS));
  });
  return Object.assign(run, { child: spawned });
}

export interface ShellExecOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  timeout?: number;
  maxBuffer?: number;
  killGraceMs?: number;
  homeLinks?: Record<string, string>;
}

/**
 * GATED ADAPTERS ONLY (the chokepoint refuses `/bin/sh` for any other file,
 * and for a gated one without the opt-in): `promisify(exec)` with execArgv's
 * kill handling: the same result, `/bin/sh -c <command>` (the shell runs the
 * string, exactly as exec did), a 1 MiB default maxBuffer, no default timeout, and a rejection
 * carrying `stdout`, `stderr`, `code`, `killed`, `signal`, `cmd` and the
 * message "Command failed: <command>\n<stderr>" (on an overflow, exec's
 * "<stream> maxBuffer length exceeded" with no `signal`; `killed` is `true`
 * there, where exec leaves it unset). What changes:
 *  - the kill: the shell is spawned detached, so the timeout's SIGTERM and
 *    SIGKILL (after `killGraceMs`, default 5 s) reach every process it
 *    started, and a run that reached its timeout is never a success;
 *  - the environment: exec passed `env` (or the worker's environment) as is.
 *    Here the shell gets the allow-listed environment plus `env`, its own
 *    HOME/XDG_*_HOME/TMPDIR, and RUN_TAG_ENV (see execArgv).
 */
export function execShell(adapter: string, command: string, options: ShellExecOptions = {}): Promise<ArgvExecOutput> {
  const opts: ArgvExecOptions = { ...options, displayCommand: command };
  const run = execArgv(adapter, '/bin/sh', ['-c', command], opts);
  const shaped = run.catch((e: ArgvExecError) => {
    // promisify(exec)'s overflow error carries no `signal`; nor does this one.
    // (`killed: true` stays: the group was killed, and callers read it.)
    if (e && e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') delete (e as { signal?: unknown }).signal;
    throw e;
  });
  // Like promisify(exec), the returned promise carries the spawned `child`.
  return Object.assign(shaped, { child: run.child });
}

/**
 * The environment variable every process a run starts inherits, with a value
 * unique to that run. A process that leaves the run's process group (`setsid`,
 * `setpgid`) is out of reach of the group kill, but it keeps its environment,
 * so a run's leftovers are found by this tag in `/proc/<pid>/environ`
 * (readable for the worker's own uid, no capability needed) and killed when
 * the run ends. Not found: a process that clears its environment, or makes
 * itself non-dumpable (its environ is then unreadable).
 */
export const RUN_TAG_ENV = 'CODEHARDENER_RUN_TAG';
/** Where process environments are read from (an object so tests can point it at a fixture). */
export const RUN_TAG_PROC = { root: '/proc' };
let runSeq = 0;

/**
 * Send `sig` to every process whose environment carries `RUN_TAG_ENV=tag`.
 * Linux only (`/proc`); elsewhere it finds nothing. Returns how many were signalled.
 */
export function signalTagged(tag: string, sig: NodeJS.Signals): number {
  let n = 0;
  for (const pid of taggedPids(tag)) {
    try { process.kill(pid, sig); n++; } catch { /* already gone */ }
  }
  return n;
}

/** A tagged process as one pass of the sweep saw it. */
interface TaggedProc {
  pid: number;
  /** Its process group, from `/proc/<pid>/stat` (null when that could not be read). */
  pgid: number | null;
  /** Its state letter from `/proc/<pid>/stat` (`Z` = zombie), null when unread. */
  state: string | null;
}

/** State and process group from `/proc/<pid>/stat` (fields 3 and 5; the name in field 2 may hold spaces). */
function readStat(root: string, pid: number | 'self'): { state: string; pgid: number } | null {
  try {
    const s = readFileSync(`${root}/${pid}/stat`, 'utf8');
    const rest = s.slice(s.lastIndexOf(')') + 2).split(' ');
    const pgid = Number(rest[2]);
    return rest[0] && Number.isInteger(pgid) ? { state: rest[0], pgid } : null;
  } catch {
    return null;
  }
}

/**
 * One read of `/proc`: the processes whose environment carries
 * `RUN_TAG_ENV=tag`, newest pid first (a process that keeps forking a
 * successor has the highest pid, and is read soonest after the listing), and
 * how many listed processes were gone by the time their environment was read.
 * A process whose environment cannot be read is not found: one that cleared
 * its environment, or made itself non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`
 * makes `/proc/<pid>/environ` unreadable even for its own uid).
 */
function scanTagged(tag: string): { tagged: TaggedProc[]; vanished: number } {
  const root = RUN_TAG_PROC.root;
  let pids: number[];
  try { pids = readdirSync(root).filter((n) => /^\d+$/.test(n)).map(Number); } catch { return { tagged: [], vanished: 0 }; }
  pids.sort((a, b) => b - a);
  const needle = Buffer.from(`\0${RUN_TAG_ENV}=${tag}\0`);
  const tagged: TaggedProc[] = [];
  let vanished = 0;
  for (const pid of pids) {
    if (pid === process.pid) continue;
    let environ: Buffer;
    try {
      environ = readFileSync(`${root}/${pid}/environ`);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ESRCH') vanished++;
      continue;
    }
    if (!carriesTag(environ, needle)) continue;
    const stat = readStat(root, pid);
    tagged.push({ pid, pgid: stat?.pgid ?? null, state: stat?.state ?? null });
  }
  return { tagged, vanished };
}

/** True when an environment block holds the entry `needle` (`\0NAME=value\0`). */
function carriesTag(environ: Buffer, needle: Buffer): boolean {
  // Each entry is NUL-terminated; a leading NUL makes the first one match too.
  return Buffer.concat([Buffer.from([0]), environ]).includes(needle);
}

/**
 * The pid the kernel handed out last, from the fifth field of `/proc/loadavg`
 * (null when it cannot be read, or is not a pid the kernel can hand out: a
 * test's fake /proc, a sandbox that does not report it).
 */
function lastPid(root: string): number | null {
  try {
    const n = Number(readFileSync(`${root}/loadavg`, 'utf8').trim().split(/\s+/)[4]);
    return Number.isInteger(n) && n > 0 && n <= PID_MAX_LIMIT ? n : null;
  } catch {
    return null;
  }
}

/** The largest pid Linux can hand out (PID_MAX_LIMIT, 2^22). A larger "last pid" is not believed. */
export const PID_MAX_LIMIT = 4194304;
/** `chaseTagged` reads this many pids above and below the last one handed out. */
export const CHASE_AHEAD = 3;
export const CHASE_BEHIND = 8;
/** `chaseTagged` ends after this many rounds in a row that found no tagged process. */
export const CHASE_IDLE_ROUNDS = 50;

/**
 * Chase a pid hopper without listing `/proc`. Listing takes longer the more
 * processes there are: with a few hundred, a hopper has moved on before the
 * list is read, and a pass of `scanTagged` only ever sees pids that are gone
 * (measured with the host's ~370 processes visible: 5 of 5 hoppers survived
 * the scan-only sweep). A hopper's current pid is always among the ones handed
 * out last, so each round here reads the last pid from `/proc/loadavg` and the
 * environment of the few pids around it, and signals a tagged one at once.
 * Ends after CHASE_IDLE_ROUNDS rounds in a row with no hit, or at `deadline`
 * (SWEEP_CLOCK time). Returns how many signals it sent.
 */
export function chaseTagged(
  tag: string,
  sig: NodeJS.Signals,
  groupOk: (g: number | null) => g is number,
  signalled: Set<number>,
  deadline: number,
): number {
  const root = RUN_TAG_PROC.root;
  const needle = Buffer.from(`\0${RUN_TAG_ENV}=${tag}\0`);
  let hits = 0;
  let idle = 0;
  while (idle < CHASE_IDLE_ROUNDS && SWEEP_CLOCK.now() < deadline) {
    const last = lastPid(root);
    if (last === null) break;
    let hit = false;
    // A fixed number of steps, whatever `last` is: the loop cannot run on.
    for (let i = 0; i <= CHASE_AHEAD + CHASE_BEHIND; i++) {
      const pid = last + CHASE_AHEAD - i;
      if (pid < 2) break;
      if (pid === process.pid) continue;
      let environ: Buffer;
      try { environ = readFileSync(`${root}/${pid}/environ`); } catch { continue; }
      if (!carriesTag(environ, needle)) continue;
      hit = true;
      hits++;
      try { process.kill(pid, sig); } catch { /* already gone */ }
      const pgid = readStat(root, pid)?.pgid ?? null;
      if (groupOk(pgid)) { try { process.kill(-pgid, sig); } catch { /* group gone */ } }
      signalled.add(pid);
    }
    idle = hit ? 0 : idle + 1;
  }
  return hits;
}

/** The pids whose environment carries `RUN_TAG_ENV=tag` (one read of `/proc`). */
function taggedPids(tag: string): number[] {
  return scanTagged(tag).tagged.map((t) => t.pid);
}

/** At most this many passes of `sweepTagged`. */
export const SWEEP_MAX_PASSES = 500;
/**
 * `sweepTagged` ends after this many passes in a row that saw nothing running
 * and nothing vanish. Measured, not a guess: an independent check swapped the
 * compiled sweep in the scanner image (under tini) and ran its pid-hopper
 * probe, 4 variants x 10 trials: survivors 0/40 at 3, 3/40 at 1. Pinned in
 * argv-exec-group.test.ts ("the sweep's measured knobs").
 */
export const SWEEP_QUIET_PASSES = 3;
/**
 * ...or after this long, whichever comes first (the sweep is synchronous).
 * Same probe: 0/40 survivors at 150 ms, 8/40 at 0 ms. Pinned with
 * SWEEP_QUIET_PASSES.
 */
export const SWEEP_MAX_MS = 150;

/**
 * The clock `sweepTagged` measures SWEEP_MAX_MS with (an object so a test can
 * substitute a fake one: the bound is then checked without depending on how
 * fast the host is).
 */
export const SWEEP_CLOCK: { now: () => number } = { now: () => Date.now() };

/**
 * Kill every process of a run that is still alive, also one that keeps
 * forking a successor and exiting (a pid hopper: by the time its pid is
 * signalled, its successor has a new one).
 *
 * Each pass reads `/proc` once and sends `sig` to every tagged process that
 * is still running, and to its process group, which also reaches a member
 * that cleared its environment while a tagged process of its group is alive.
 * (The worker's own group is never signalled.) Passes repeat until
 * SWEEP_QUIET_PASSES in a row find no tagged process running AND no listed
 * process vanished between the listing and the read: a hopper's pids vanish
 * constantly, so a pass that saw one vanish may have missed its successor.
 * The old sweep stopped at the first pass that found nothing new, which a
 * hopper passed 8 times in 10 in an independent check. Bounded by SWEEP_MAX_PASSES
 * passes and SWEEP_MAX_MS.
 *
 * A pass that was not quiet is followed by `chaseTagged`, which finds a hopper
 * by the last pid handed out instead of by listing `/proc`.
 *
 * Returns how many processes were signalled and how many passes it took.
 */
export function sweepTagged(tag: string, sig: NodeJS.Signals): { signalled: number; passes: number } {
  const signalled = new Set<number>();
  const own = readStat(RUN_TAG_PROC.root, 'self')?.pgid ?? null;
  const groupOk = (g: number | null): g is number => g !== null && g > 1 && g !== process.pid && g !== own;
  const t0 = SWEEP_CLOCK.now();
  let passes = 0;
  let quiet = 0;
  while (passes < SWEEP_MAX_PASSES && quiet < SWEEP_QUIET_PASSES) {
    passes++;
    const { tagged, vanished } = scanTagged(tag);
    let running = 0;
    for (const t of tagged) {
      // (A zombie's environment reads empty, so a dead process is never listed.)
      // With no state to read (it is gone, or a test's fake /proc), one that
      // was signalled is not counted again.
      if (t.state === null && signalled.has(t.pid)) continue;
      running++;
      try { process.kill(t.pid, sig); } catch { /* already gone */ }
      if (groupOk(t.pgid)) { try { process.kill(-t.pgid, sig); } catch { /* group gone */ } }
      signalled.add(t.pid);
    }
    quiet = running === 0 && vanished === 0 ? quiet + 1 : 0;
    if (SWEEP_CLOCK.now() - t0 >= SWEEP_MAX_MS) break;
    // Something was running or vanished: it may be a hopper this pass was too
    // slow for. Chase it by pid before the next pass confirms.
    if (quiet === 0) chaseTagged(tag, sig, groupOk, signalled, t0 + SWEEP_MAX_MS);
  }
  return { signalled: signalled.size, passes };
}

/**
 * True when the process was killed by the runtime (timeout, or the maxBuffer
 * ceiling) rather than exiting on its own. These stay loud.
 */
function wasKilled(e: ArgvExecError): boolean {
  return (
    e.killed === true ||
    (e.signal !== undefined && e.signal !== null) ||
    e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
  );
}

/**
 * `cmd 2>/dev/null || true`, without the shell: a non-zero exit or a binary that
 * cannot be spawned resolves with whatever the tool wrote. A runtime kill
 * (timeout / maxBuffer) still rejects, as it did under `exec`.
 */
export async function execArgvTolerant(
  adapter: string,
  file: string,
  args: readonly string[],
  options: ArgvExecOptions = {},
): Promise<ArgvExecOutput> {
  try {
    return await execArgv(adapter, file, args, options);
  } catch (error) {
    const e = error as ArgvExecError;
    // A refused start is a tool error, never a tolerated empty output.
    if (wasKilled(e) || isToolRefused(e)) throw e;
    return { stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

export interface ArgvExecSyncOptions {
  cwd?: string;
  /** Variables for this tool, added to the allow-listed environment (as execArgv). */
  env?: NodeJS.ProcessEnv;
  timeout?: number;
  maxBuffer?: number;
  stdio?: Parameters<typeof startToolSync>[3]['stdio'];
}

/**
 * `execFileSync(file, args, { encoding: 'utf-8' })` through the chokepoint, in
 * a run home of its own (deleted when it returns or throws) and the
 * allow-listed environment. Returns stdout; throws as execFileSync does.
 */
export function execArgvSync(adapter: string, file: string, args: readonly string[], options: ArgvExecSyncOptions = {}): string {
  const home = createRunHome();
  try {
    return startToolSync(adapter, file, args, {
      cwd: options.cwd,
      env: toolEnv(options.env, home.env),
      encoding: 'utf-8',
      // Always bounded: the caller's limits, else the defaults.
      timeout: options.timeout ?? DEFAULT_SYNC_TIMEOUT_MS, maxBuffer: options.maxBuffer ?? DEFAULT_MAX_BUFFER,
      ...(options.stdio !== undefined ? { stdio: options.stdio } : {}),
    });
  } finally {
    home.cleanup();
  }
}

/** `cat "<path>" 2>/dev/null || echo "<fallback>"`, without the shell. */
export async function readFileOr(path: string, fallback: string): Promise<string> {
  try {
    return await readFile(path, 'utf8');
  } catch {
    return fallback;
  }
}

/** `test -f <path>`: a regular file (following symlinks, as test does). */
export function testFile(p: string): boolean {
  try { return statSync(p).isFile(); } catch { return false; }
}

/** `test -d <path>`: a directory (following symlinks, as test does). */
export function testDir(p: string): boolean {
  try { return statSync(p).isDirectory(); } catch { return false; }
}

/** `| head -1`, trimmed. */
export function firstLine(text: string): string {
  return (text.split('\n').find((l) => l.trim().length > 0) ?? '').trim();
}

/** `| head -n`: the first `n` lines of `text`, joined back with newlines. */
export function headLines(text: string, n: number): string {
  return text.split('\n').slice(0, n).join('\n');
}

export type HttpUrlCheck =
  | { ok: true; url: URL }
  | { ok: false; error: string };

/**
 * Parse `raw` as an absolute `http:`/`https:` URL. Anything else — another
 * scheme, a relative string, an unparsable value, or a value carrying a control
 * character (a newline in a URL is an injection attempt, not a typo) — is
 * rejected so the caller can report it loudly instead of scanning nothing.
 */
export function validateHttpUrl(raw: unknown, field = 'targetUrl'): HttpUrlCheck {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return { ok: false, error: `${field} is empty` };
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(raw)) {
    return { ok: false, error: `${field} contains a control character and was rejected` };
  }
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: `${field} is not a valid absolute URL` };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: `${field} must use http: or https: (got ${url.protocol})` };
  }
  return { ok: true, url };
}

/**
 * The loud result for an input that was PRESENT but refused (an invalid URL, an
 * image reference that is not one). Never a clean pass: a refused input means
 * nothing was scanned, and `success: false` makes that visible.
 */
export function rejectedInputResult(scanner: string, error: string, startTime: number): ScannerResult {
  return {
    scanner,
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error: `${scanner}: refused to run — ${error}`,
  };
}

/**
 * A container image reference is handed to the tool as one argv element, so
 * shell metacharacters are already inert. It is still rejected here when it
 * starts with `-` (it would be parsed as an OPTION by the tool) or carries
 * whitespace/control characters, which no valid reference contains.
 */
export function validateImageRef(raw: unknown): { ok: true; ref: string } | { ok: false; error: string } {
  if (typeof raw !== 'string' || raw.trim() === '') return { ok: false, error: 'containerImage is empty' };
  if (raw.startsWith('-')) return { ok: false, error: 'containerImage must not start with "-"' };
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) {
    return { ok: false, error: 'containerImage contains whitespace or a control character and was rejected' };
  }
  return { ok: true, ref: raw };
}
