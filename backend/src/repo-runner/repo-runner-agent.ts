/**
 * The repo-runner agent: the only place a scanned repository's code runs
 * (docs/security/repo-code-isolation.md).
 *
 * It runs in its own container, which holds no secret and has no route to any
 * other service, and it does one thing: start the argument vectors the scanner
 * sends, each AS AN UNPRIVILEGED UID CHOSEN FOR THAT SCAN, never as its own user.
 * It never reads or writes a session's files itself (sandbox-io does, as the session
 * uid). It holds one session at a time; ending a session kills every process of the
 * session's uid and empties the two writable directories.
 *
 * Requests (one JSON message each, after the handshake in wire.ts):
 *   { op: 'health' }
 *   { op: 'open', session }                 -> 'need-target' + archive, then 'ready'; or 'busy'
 *   { op: 'exec', session, argv, cwd, env, pushRoots, pullRoots, targetOutputs }
 *   { op: 'close', session }
 */
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { randomBytes } from 'crypto';
import type { Readable } from 'stream';
import { startSandboxed, type ToolChild } from '../services/scanners/spawn/chokepoint.js';
import {
  CLOSED_BEFORE_HANDSHAKE, FrameReader, MAX_FRAME, WireError, agentHandshake, isCleanAbsolute, isWithin, parseKey, readJson, relayArchive, sendJson, writeFrame,
  DEFAULT_SCRATCH_LIMITS, DEFAULT_TARGET_LIMITS, WIRE_VERSION, type ArchiveLimits, type Json,
} from './wire.js';

export interface AgentConfig {
  host: string;
  port: number;
  /** The scan target and the scratch directory: the same paths as in the scanner, both tmpfs here. */
  targetRoot: string;
  tmpRoot: string;
  /** Session uids are uidBase .. uidBase + uidCount - 1, one per session, in rotation. */
  uidBase: number;
  uidCount: number;
  /** `http://host:port` of the egress proxy given to every step, or '' for none. */
  proxy: string;
  /** A step is killed after this long, whatever the scanner does. */
  execMaxMs: number;
  /** A session with no running step is ended after this long. */
  idleMs: number;
  targetLimits: ArchiveLimits;
  scratchLimits: ArchiveLimits;
  /** The file helper's command: node and sandbox-io-main. */
  helper: readonly string[];
  /** PATH for the helper and the session sweep. */
  path: string;
  /** Other places a session's uid can write (`/dev/shm`, `/dev/mqueue`): emptied with the two above when a session ends. */
  sharedRoots: readonly string[];
  /**
   * Close at once a connection that comes from this container itself. The scanner is the only
   * client and it is another container; repository code is the only thing here that could
   * connect, and held open its connections would keep the scanner out.
   */
  refuseLocalPeers: boolean;
}

export interface SandboxStart { uid: number; gid: number; cwd: string; env: Record<string, string>; stdio: 'ignore' | Array<'ignore' | 'pipe'> }

export interface AgentDeps {
  /** Start a program as a session uid (the chokepoint's startSandboxed). */
  start(program: string, args: readonly string[], o: SandboxStart): ToolChild;
  /** Hand the (empty) target root to a session uid. */
  give(dir: string, uid: number): void;
  /** Take the target root back. */
  take(dir: string): void;
  /** Every process whose real, effective, saved or filesystem uid is `uid`, from the process table. */
  pidsOf(uid: number): number[];
  /** SIGKILL to one process (as the agent: root with CAP_KILL). Starts nothing. */
  kill(pid: number): void;
  /** How many System V shared memory segments, semaphore sets and message queues `uid` owns or created. */
  sysvOf(uid: number): number;
  /** Something of an ended session could not be removed: stop, so the container is replaced by a clean one. */
  fatal(reason: string): void;
  log(event: string, detail?: Record<string, unknown>): void;
}

/** The four uids of a `/proc/<pid>/status` text (real, effective, saved, filesystem), or none. */
export function uidsOfStatus(status: string): number[] {
  const m = /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$/m.exec(status);
  return m ? m.slice(1, 5).map(Number) : [];
}

/** Rows of a `/proc/sysvipc/{shm,sem,msg}` text whose owner (`uid`) or creator (`cuid`) is `uid`. */
export function sysvRowsOf(table: string, uid: number): number {
  const lines = table.split('\n').filter((l) => l.trim() !== '');
  if (lines.length < 2) return 0;
  const cols = lines[0].trim().split(/\s+/);
  const at = [cols.indexOf('uid'), cols.indexOf('cuid')].filter((i) => i >= 0);
  // A table this cannot read is counted as one row: unknown is treated as "something is left".
  if (at.length === 0) return 1;
  return lines.slice(1).filter((l) => { const f = l.trim().split(/\s+/); return at.some((i) => Number(f[i]) === uid); }).length;
}

export const DEFAULT_DEPS: AgentDeps = {
  start: (program, args, o) => startSandboxed('repo-runner-agent', program, args, o),
  give: (dir, uid) => { fs.chownSync(dir, uid, uid); fs.chmodSync(dir, 0o700); },
  take: (dir) => { fs.chownSync(dir, 0, 0); fs.chmodSync(dir, 0o700); },
  // /proc/<pid>/status, not the owner of /proc/<pid>: a process that made itself non-dumpable
  // shows root as the owner of its directory, and would be missed.
  pidsOf: (uid) => {
    const out: number[] = [];
    let names: string[] = [];
    try { names = fs.readdirSync('/proc'); } catch { return out; }
    for (const n of names) {
      if (!/^\d+$/.test(n)) continue;
      try { if (uidsOfStatus(fs.readFileSync(`/proc/${n}/status`, 'utf8')).includes(uid)) out.push(Number(n)); } catch { /* ended meanwhile */ }
    }
    return out;
  },
  kill: (pid) => { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } },
  sysvOf: (uid) => {
    let n = 0;
    for (const t of ['shm', 'sem', 'msg']) {
      try { n += sysvRowsOf(fs.readFileSync(`/proc/sysvipc/${t}`, 'utf8'), uid); } catch { /* no such table in this kernel */ }
    }
    return n;
  },
  fatal: (reason) => {
    process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event: 'fatal', reason })}\n`);
    process.exit(1);
  },
  log: (event, detail = {}) => { process.stdout.write(`${JSON.stringify({ t: new Date().toISOString(), event, ...detail })}\n`); },
};

/** Environment names that look like a secret: the runner refuses to start with any of them set. */
export function secretLikeNames(env: NodeJS.ProcessEnv): string[] {
  return Object.keys(env).filter((k) => env[k] !== undefined && env[k] !== ''
    && (/(_KEY|_TOKEN|_SECRET|_PASSWORD|_PASSWD|_PASS|_PWD|_DSN|_AUTH|_CREDENTIALS)$/.test(k) || /^(DATABASE_URL|REDIS_URL|PGPASSWORD)$/.test(k)
      || /^(ANTHROPIC_|CLAUDE_|AWS_|GITHUB_|STRIPE_)/.test(k))).sort();
}

/** The channel key at `file`, created (0400, owned by the scanner's uid) when it is not there yet. */
export function loadOrCreateKey(file: string, ownerUid: number, ownerGid: number = ownerUid): Buffer {
  try { return parseKey(fs.readFileSync(file, 'utf8')); } catch { /* not there, or not a key: write a new one */ }
  const hex = randomBytes(32).toString('hex');
  const tmp = `${file}.${process.pid}.new`;
  fs.writeFileSync(tmp, `${hex}\n`, { mode: 0o400, flag: 'w' });
  fs.chownSync(tmp, ownerUid, ownerGid);
  fs.renameSync(tmp, file);
  return Buffer.from(hex, 'hex');
}

/**
 * The shell text that ends a session: SIGKILL to every process of the caller's uid. `kill -9 -1` spares
 * nothing its caller may signal, so the text itself checks that it IS running as the session uid first:
 * started as any other user (a mistake in whatever starts it, a test that cannot change uid) it signals
 * nothing. Measured the hard way on 2026-11-15: the unguarded text, run by a unit test as the developer,
 * ended that developer's whole login session.
 */
export function sessionSweep(uid: number): string {
  if (!Number.isInteger(uid) || uid < 1) throw new Error('sessionSweep: not a session uid');
  return `test "$(id -u)" = "${uid}" && kill -9 -1`;
}

const SESSION_ID = /^[A-Za-z0-9_-]{1,100}$/;
/** How often, and how far apart, the agent looks for processes of an ended session before it gives up and stops. */
const SWEEP_ROUNDS = 100;
const SWEEP_PAUSE_MS = 20;

/** The other end of this connection is this container itself (loopback, or the container's own address). */
export function isLocalPeer(sock: { remoteAddress?: string; localAddress?: string }): boolean {
  const r = sock.remoteAddress ?? '';
  return r === '' || r === '::1' || /^(::ffff:)?127\./.test(r) || r === sock.localAddress;
}
const MAX_ARGS = 4096;
const MAX_TARGET_OUTPUTS = 16;

interface Session {
  id: string;
  uid: number;
  ready: boolean;
  opening: Promise<void> | null;
  running: Set<ToolChild>;
  last: number;
}

interface Conn { sock: net.Socket; r: FrameReader }

const strings = (v: unknown, max: number): v is string[] =>
  Array.isArray(v) && v.length <= max && v.every((x) => typeof x === 'string' && !x.includes('\0'));

export interface Agent { server: net.Server; close(): Promise<void>; sessionId(): string | null }

export function createAgent(cfg: AgentConfig, key: Buffer, deps: AgentDeps = DEFAULT_DEPS): Agent {
  let session: Session | null = null;
  let counter = 0;
  const helperEnv = { PATH: cfg.path };

  const killGroup = (child: ToolChild): void => {
    if (child.pid === undefined) return;
    try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ }
  };

  const wait = (child: ToolChild): Promise<{ code: number | null; signal: string | null; error?: string }> => new Promise((resolve) => {
    child.once('error', (e) => resolve({ code: null, signal: null, error: e.message }));
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });

  /** sandbox-io as the session's uid. */
  const helper = (s: Session, mode: string, spec: Json) => {
    const child = deps.start(cfg.helper[0], [...cfg.helper.slice(1), mode, JSON.stringify(spec)],
      { uid: s.uid, gid: s.uid, cwd: '/', env: helperEnv, stdio: ['pipe', 'pipe', 'pipe'] });
    let stderr = '';
    child.stderr?.on('data', (d: Buffer) => { if (stderr.length < 2000) stderr += d.toString('utf8'); });
    child.stdin?.on('error', () => { /* the helper stopped reading: its exit status says why */ });
    const exit = wait(child).then((r) => ({ ...r, stderr: stderr.trim().slice(0, 500) }));
    return { child, exit };
  };

  const helperOk = async (h: ReturnType<typeof helper>, what: string): Promise<void> => {
    const r = await h.exit;
    if (r.code !== 0) throw new WireError(`${what}: ${r.error ?? (r.stderr || `exit ${String(r.code ?? r.signal)}`)}`);
  };

  /**
   * Kill every process of the session's uid and empty every place it could write. What must be
   * true afterwards is checked, not assumed: no process of that uid, nothing in those places, no
   * System V object of that uid. If one of them does not hold, the agent stops (deps.fatal): the
   * container ends, which removes all three kinds at once, and a clean one is started.
   */
  const destroy = async (): Promise<void> => {
    const s = session;
    if (!s) return;
    session = null;
    // Only ever a session uid: never the agent's own user, never anything below the range.
    if (!Number.isInteger(s.uid) || s.uid < cfg.uidBase || s.uid >= cfg.uidBase + cfg.uidCount || s.uid < 1) {
      deps.fatal(`session uid ${String(s.uid)} is outside the session range`);
      return;
    }
    for (const child of s.running) killGroup(child);
    for (let i = 0; i < 2; i++) {
      await new Promise<void>((resolve) => {
        const done = setTimeout(resolve, 5000);
        try {
          const k = deps.start('/bin/sh', ['-c', sessionSweep(s.uid)], { uid: s.uid, gid: s.uid, cwd: '/', env: helperEnv, stdio: 'ignore' });
          const end = () => { clearTimeout(done); resolve(); };
          k.once('exit', end);
          k.once('error', end);
        } catch { clearTimeout(done); resolve(); }
      });
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    // The sweep above has to start a process as the session uid. A step that filled the container's
    // process limit makes that start fail, so it is not relied on: the agent itself, as root, kills
    // what the process table still lists for the uid, and looks again until nothing is listed.
    const left: string[] = [];
    let pids: number[] = [];
    for (let round = 0; round < SWEEP_ROUNDS; round++) {
      pids = deps.pidsOf(s.uid).filter((p) => p > 1 && p !== process.pid);
      if (pids.length === 0) break;
      for (const p of pids) deps.kill(p);
      await new Promise((resolve) => setTimeout(resolve, SWEEP_PAUSE_MS));
    }
    if (pids.length > 0) left.push(`${pids.length} process(es) of uid ${s.uid} survived`);
    for (const root of [cfg.targetRoot, cfg.tmpRoot, ...cfg.sharedRoots]) {
      let names: string[] = [];
      try { names = fs.readdirSync(root); } catch { continue; /* not there */ }
      for (const n of names) {
        try { fs.rmSync(path.join(root, n), { recursive: true, force: true }); } catch (e) { deps.log('wipe-failed', { root, error: (e as Error).message }); }
      }
      try { if (fs.readdirSync(root).length > 0) left.push(`${root} could not be emptied`); } catch { /* gone */ }
    }
    const sysv = deps.sysvOf(s.uid);
    if (sysv > 0) left.push(`${sysv} System V IPC object(s) of uid ${s.uid} remain`);
    try { deps.take(cfg.targetRoot); } catch (e) { deps.log('take-failed', { error: (e as Error).message }); }
    deps.log('session-closed', { session: s.id, uid: s.uid });
    if (left.length > 0) deps.fatal(`session ${s.id} could not be cleaned up: ${left.join('; ')}`);
  };

  const open = async (c: Conn, m: Json): Promise<void> => {
    const id = m.session;
    if (typeof id !== 'string' || !SESSION_ID.test(id)) { await sendJson(c.sock, { error: 'not a session id' }); return; }
    if (session && session.id === id) {
      const s = session;
      if (s.opening) await s.opening.catch(() => undefined);
      await sendJson(c.sock, session === s && s.ready ? { state: 'ready' } : { error: 'the session could not be opened' });
      return;
    }
    // Another scan's session with a step still running (or still being opened) is never shared and never interrupted.
    if (session && (session.running.size > 0 || session.opening)) { await sendJson(c.sock, { state: 'busy' }); return; }
    await destroy();
    const s: Session = { id, uid: cfg.uidBase + (counter++ % cfg.uidCount), ready: false, opening: null, running: new Set(), last: Date.now() };
    session = s;
    let settle!: { ok: () => void; fail: (e: unknown) => void };
    s.opening = new Promise<void>((ok, fail) => { settle = { ok, fail }; });
    s.opening.catch(() => undefined);
    try {
      deps.give(cfg.targetRoot, s.uid);
      await sendJson(c.sock, { state: 'need-target' });
      const h = helper(s, 'unpack', { roots: [cfg.targetRoot], limits: cfg.targetLimits, links: true });
      await relayArchive(c.r, h.child.stdin!).finally(() => h.child.stdin!.end());
      await helperOk(h, 'the target could not be unpacked');
      s.ready = true;
      s.opening = null;
      settle.ok();
      deps.log('session-open', { session: s.id, uid: s.uid });
      await sendJson(c.sock, { state: 'ready' });
    } catch (e) {
      s.opening = null;
      settle.fail(e);
      if (session === s) await destroy();
      await sendJson(c.sock, { error: e instanceof Error ? e.message : String(e) }).catch(() => undefined);
      throw e;
    }
  };

  const proxyEnv = (): Record<string, string> => (cfg.proxy === '' ? {} : {
    HTTP_PROXY: cfg.proxy, HTTPS_PROXY: cfg.proxy, http_proxy: cfg.proxy, https_proxy: cfg.proxy,
    NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1',
  });

  const step = async (c: Conn, m: Json): Promise<void> => {
    const s = session;
    if (!s || s.id !== m.session || !s.ready) { await sendJson(c.sock, { error: 'no such session' }); return; }
    const { argv, cwd, env, pushRoots, pullRoots, targetOutputs } = m;
    const scratch = (v: unknown): v is string[] => strings(v, 64) && v.every((p) => isCleanAbsolute(p) && path.dirname(p) === cfg.tmpRoot);
    const envOk = env !== null && typeof env === 'object' && !Array.isArray(env)
      && Object.entries(env as object).every(([k, v]) => typeof v === 'string' && !v.includes('\0') && /^[A-Za-z_][A-Za-z0-9_]*$/.test(k));
    if (!strings(argv, MAX_ARGS) || argv.length === 0 || argv[0] === ''
      || typeof cwd !== 'string' || !(cwd === '/' || isCleanAbsolute(cwd)) || !envOk
      || !scratch(pushRoots) || !scratch(pullRoots)
      || !strings(targetOutputs, MAX_TARGET_OUTPUTS)
      || !targetOutputs.every((p) => isCleanAbsolute(p) && isWithin(p, cfg.targetRoot) && p !== cfg.targetRoot)) {
      await sendJson(c.sock, { error: 'not a valid step' });
      return;
    }
    s.last = Date.now();
    await sendJson(c.sock, { t: 'go' });

    // The step's scratch directories, written as the session uid.
    const up = helper(s, 'unpack', { roots: pushRoots, limits: cfg.scratchLimits, links: false });
    await relayArchive(c.r, up.child.stdin!).finally(() => up.child.stdin!.end());
    await helperOk(up, 'the step\'s scratch files could not be written');
    // A report committed to the repository must not answer for a tool that does not run.
    if (targetOutputs.length > 0) await helperOk(helper(s, 'rm', { paths: targetOutputs }), 'a report path could not be cleared');

    const child = deps.start(argv[0], argv.slice(1), {
      uid: s.uid, gid: s.uid, cwd, env: { ...(env as Record<string, string>), ...proxyEnv() }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    s.running.add(child);
    let over = false;
    const cap = setTimeout(() => killGroup(child), cfg.execMaxMs);
    // The scanner's client going away (its own timeout, a kill) ends the step.
    void c.r.next().then(() => { if (!over) killGroup(child); }, () => { if (!over) killGroup(child); });
    const pump = async (stream: Readable | null, type: string): Promise<void> => {
      if (!stream) return;
      try {
        for await (const chunk of stream) {
          const b = chunk as Buffer;
          for (let i = 0; i < b.length; i += MAX_FRAME) {
            await writeFrame(c.sock, type, b.subarray(i, i + MAX_FRAME)).catch(() => killGroup(child));
          }
        }
      } catch { /* the stream was destroyed */ }
    };
    const pumps = Promise.all([pump(child.stdout, 'O'), pump(child.stderr, 'E')]);
    const status = await wait(child);
    // What the step left running in its process group ends with it; a holder of its pipes cannot stall the reply.
    killGroup(child);
    const unstick = setTimeout(() => { child.stdout?.destroy(); child.stderr?.destroy(); }, 2000);
    await pumps;
    clearTimeout(unstick);
    clearTimeout(cap);
    over = true;
    s.running.delete(child);
    s.last = Date.now();
    await sendJson(c.sock, { t: 'exit', code: status.error ? 127 : status.code, signal: status.signal });
    if (status.error) await writeFrame(c.sock, 'E', `repo-runner: could not start ${JSON.stringify(argv[0])}: ${status.error}\n`).catch(() => undefined);

    // The step's report files, read as the session uid; the client decides what it accepts.
    if (session !== s) { await sendJson(c.sock, { error: 'the session ended during the step' }); return; }
    const down = helper(s, 'pack', { roots: [...pullRoots, ...targetOutputs], limits: cfg.scratchLimits, links: false });
    try {
      await relayArchive(new FrameReader(down.child.stdout!), c.sock);
      await helperOk(down, 'the step\'s report files could not be read');
    } catch (e) {
      down.child.kill('SIGKILL');
      await sendJson(c.sock, { error: `the step's report files could not be returned (${e instanceof Error ? e.message : String(e)})` }).catch(() => undefined);
      throw e;
    }
    await sendJson(c.sock, { t: 'done' });
  };

  const serve = async (sock: net.Socket): Promise<void> => {
    const r = new FrameReader(sock);
    const c: Conn = { sock, r };
    sock.setTimeout(15000, () => sock.destroy());
    try {
      await agentHandshake(r, sock, key);
    } catch (e) {
      // The container health check opens the port and leaves: nothing to report. A wrong key is reported.
      const quiet = (e instanceof WireError && e.message === CLOSED_BEFORE_HANDSHAKE) || ['ECONNRESET', 'EPIPE'].includes((e as NodeJS.ErrnoException).code ?? '');
      if (quiet) return;
      throw e;
    }
    sock.setTimeout(0);
    for (;;) {
      const m = await readJson(r);
      if (m === null) return;
      if (m.op === 'health') await sendJson(sock, { ok: true, v: WIRE_VERSION, session: session ? session.id : null, busy: session ? session.running.size > 0 : false });
      else if (m.op === 'open') await open(c, m);
      else if (m.op === 'exec') { await step(c, m); return; }
      else if (m.op === 'close') {
        const mine = session !== null && session.id === m.session;
        if (mine) await destroy();
        await sendJson(sock, { closed: mine });
      } else { await sendJson(sock, { error: 'unknown request' }); return; }
    }
  };

  const server = net.createServer({ allowHalfOpen: false }, (sock) => {
    sock.on('error', () => { /* handled by the reader */ });
    // The container's health check connects from loopback and leaves: closing it here is all it needs.
    if (cfg.refuseLocalPeers && isLocalPeer(sock)) { sock.destroy(); return; }
    serve(sock).catch((e: unknown) => {
      deps.log('connection-error', { error: e instanceof Error ? e.message : String(e), kind: e instanceof WireError ? e.code : 'other' });
    }).finally(() => sock.destroy());
  });
  server.maxConnections = 64;

  const reaper = setInterval(() => {
    if (session && session.running.size === 0 && !session.opening && Date.now() - session.last > cfg.idleMs) {
      deps.log('session-idle', { session: session.id });
      void destroy();
    }
  }, Math.min(15000, Math.max(50, Math.floor(cfg.idleMs / 2))));
  reaper.unref();

  return {
    server,
    sessionId: () => (session ? session.id : null),
    close: async () => {
      clearInterval(reaper);
      await destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

export function agentConfigFromEnv(env: NodeJS.ProcessEnv, mainDir: string): AgentConfig {
  const int = (name: string, dflt: number, min: number, max: number): number => {
    const raw = env[name];
    if (raw === undefined || raw === '') return dflt;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) throw new Error(`${name} must be a whole number from ${min} to ${max}`);
    return n;
  };
  const proxy = (env.REPO_CODE_EGRESS_PROXY ?? '').trim();
  if (proxy !== '' && !/^http:\/\/[A-Za-z0-9._-]+:\d{1,5}$/.test(proxy)) throw new Error('REPO_CODE_EGRESS_PROXY must be http://host:port');
  return {
    host: '0.0.0.0',
    port: int('REPO_CODE_RUNNER_PORT', 7020, 1, 65535),
    targetRoot: '/scan-target',
    tmpRoot: '/tmp',
    uidBase: 20000,
    uidCount: 1000,
    proxy,
    execMaxMs: int('REPO_CODE_STEP_MAX_SECONDS', 3600, 1, 86400) * 1000,
    idleMs: int('REPO_CODE_SESSION_IDLE_SECONDS', 1800, 1, 86400) * 1000,
    targetLimits: { ...DEFAULT_TARGET_LIMITS, maxBytes: int('REPO_CODE_TARGET_MAX_MB', 1024, 1, 1024 * 1024) * 1024 * 1024 },
    scratchLimits: DEFAULT_SCRATCH_LIMITS,
    helper: [process.execPath, path.join(mainDir, 'sandbox-io-main.js')],
    path: env.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    sharedRoots: ['/dev/shm', '/dev/mqueue'],
    refuseLocalPeers: true,
  };
}
