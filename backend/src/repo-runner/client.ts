/**
 * The scanner's side of the repo-runner channel (docs/security/repo-code-isolation.md).
 *
 * `runStep` is what a repository-code step becomes: the argument vector the adapter
 * asked for runs in the runner, its output is relayed, and the step's report files
 * come back. Everything that comes back is untrusted: files are accepted only under
 * the roots the step's specification lists (`pullRoots`, which the chokepoint took from what
 * the adapter itself created) and its declared target outputs, as regular files, 0600, within limits.
 */
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import type { Writable } from 'stream';
import {
  FrameReader, WireError, clientHandshake, pack, parseKey, readJson, sendJson, unpack, isWithin, isCleanAbsolute,
  DEFAULT_SCRATCH_LIMITS, DEFAULT_TARGET_LIMITS, type ArchiveLimits, type Json,
} from './wire.js';

export const RUNNER_ADDR_ENV = 'REPO_CODE_RUNNER_ADDR';
export const RUNNER_KEY_FILE_ENV = 'REPO_CODE_RUNNER_KEY_FILE';

/** The runner cannot be used; `reason` is a sentence for the operator. */
export class RunnerUnavailable extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = 'RunnerUnavailable';
  }
}

export interface RunnerEndpoint { host: string; port: number; key: Buffer }

/** Where the runner is and the key to talk to it, from the environment. Throws RunnerUnavailable. */
export function endpointFromEnv(env: NodeJS.ProcessEnv = process.env): RunnerEndpoint {
  const addr = (env[RUNNER_ADDR_ENV] ?? '').trim();
  if (addr === '') throw new RunnerUnavailable(`no repo-runner is configured (${RUNNER_ADDR_ENV} is not set)`);
  const m = /^([A-Za-z0-9._-]+):(\d{1,5})$/.exec(addr);
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 65535) throw new RunnerUnavailable(`${RUNNER_ADDR_ENV} is not host:port`);
  const file = (env[RUNNER_KEY_FILE_ENV] ?? '').trim();
  if (file === '') throw new RunnerUnavailable(`${RUNNER_KEY_FILE_ENV} is not set`);
  let text: string;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    throw new RunnerUnavailable(`the repo-runner's channel key is not at ${file} (the repo-runner has not started)`);
  }
  try {
    return { host: m[1], port: Number(m[2]), key: parseKey(text) };
  } catch {
    throw new RunnerUnavailable(`the file at ${file} is not a channel key`);
  }
}

export interface Conn { sock: net.Socket; r: FrameReader }

const CONNECT_TIMEOUT_MS = 5000;

/** Connect and complete the handshake. Throws RunnerUnavailable. */
export function connect(ep: RunnerEndpoint, timeoutMs = CONNECT_TIMEOUT_MS): Promise<Conn> {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: ep.host, port: ep.port });
    const fail = (why: string) => { sock.destroy(); reject(new RunnerUnavailable(`the repo-runner at ${ep.host}:${ep.port} ${why}`)); };
    const timer = setTimeout(() => fail('did not answer in time'), timeoutMs);
    sock.once('error', (e: NodeJS.ErrnoException) => { clearTimeout(timer); fail(`does not answer (${e.code ?? e.message})`); });
    sock.once('connect', () => {
      const r = new FrameReader(sock);
      clientHandshake(r, sock, ep.key).then(
        () => { clearTimeout(timer); sock.removeAllListeners('error'); sock.on('error', () => { /* surfaced by the reader */ }); resolve({ sock, r }); },
        (e: unknown) => { clearTimeout(timer); fail(e instanceof WireError && e.code === 'auth' ? 'did not accept the channel key' : `failed the handshake (${e instanceof Error ? e.message : String(e)})`); },
      );
    });
  });
}

async function reply(c: Conn): Promise<Json> {
  const m = await readJson(c.r);
  if (m === null) throw new RunnerUnavailable('the repo-runner closed the connection');
  if (typeof m.error === 'string') throw new RunnerUnavailable(`the repo-runner refused: ${m.error.slice(0, 500)}`);
  return m;
}

/** `{ ok, session }` of a running runner. */
export async function runnerHealth(ep: RunnerEndpoint): Promise<Json> {
  const c = await connect(ep);
  try {
    await sendJson(c.sock, { op: 'health' });
    return await reply(c);
  } finally { c.sock.destroy(); }
}

/** Open (or join) the scan's session on an open connection, sending the target when the runner asks for it. */
export async function openOn(c: Conn, session: string, targetRoot: string, limits: ArchiveLimits = DEFAULT_TARGET_LIMITS): Promise<void> {
  await sendJson(c.sock, { op: 'open', session });
  let m = await reply(c);
  if (m.state === 'need-target') {
    try {
      await pack(c.sock, [targetRoot], limits, { links: true });
    } catch (e) {
      c.sock.destroy();
      if (e instanceof WireError && e.code === 'limit') throw new RunnerUnavailable(`the scan target does not fit the repo-runner's limits (${e.message})`);
      throw e;
    }
    m = await reply(c);
  }
  if (m.state === 'busy') throw new RunnerUnavailable('the repo-runner is busy with a step of another scan');
  if (m.state !== 'ready') throw new RunnerUnavailable('the repo-runner did not open a session');
}

export async function openSession(ep: RunnerEndpoint, session: string, targetRoot: string, limits?: ArchiveLimits): Promise<void> {
  const c = await connect(ep);
  try { await openOn(c, session, targetRoot, limits); } finally { c.sock.destroy(); }
}

/** End the scan's session: the runner kills its processes and empties its workspace. Never throws. */
export async function closeSession(ep: RunnerEndpoint, session: string): Promise<boolean> {
  try {
    const c = await connect(ep);
    try {
      await sendJson(c.sock, { op: 'close', session });
      return (await reply(c)).closed === true;
    } finally { c.sock.destroy(); }
  } catch {
    return false;
  }
}

export interface StepSpec {
  session: string;
  /** Program and arguments, as the chokepoint checked them. */
  argv: string[];
  cwd: string;
  env: Record<string, string>;
  /** The scan target (the same path on both sides). */
  targetRoot: string;
  /** The scratch directory both sides use (`/tmp`). */
  tmpRoot: string;
  /** Report files the adapter reads inside the target after the step (repo-code-classes.ts `targetOutputs`). */
  targetOutputs: string[];
  /**
   * The `<tmp>/<name>` roots sent to the runner before the step: the adapter's own claimed scratch the
   * step names, and its per-run home. Decided by the chokepoint (viaRunner) from what the adapter created,
   * never read from the step's text here, which can carry names the scanned repository chose.
   */
  pushRoots: string[];
  /** The roots whose files are accepted back after the step: the claimed scratch only, never the home. Each is also a push root. */
  pullRoots: string[];
}

export function parseStepSpec(v: unknown): StepSpec {
  const s = v as Partial<StepSpec> | null;
  const strs = (a: unknown): a is string[] => Array.isArray(a) && a.every((x) => typeof x === 'string');
  // A scratch root is exactly one level under the scratch directory: never the directory itself, never deeper.
  const roots = (a: unknown): a is string[] => strs(a) && a.every((p) => isCleanAbsolute(p) && path.dirname(p) === s?.tmpRoot);
  if (!s || typeof s.session !== 'string' || !strs(s.argv) || s.argv.length === 0 || typeof s.cwd !== 'string'
    || !s.env || typeof s.env !== 'object' || !Object.values(s.env).every((x) => typeof x === 'string')
    || !isCleanAbsolute(s.targetRoot) || !isCleanAbsolute(s.tmpRoot) || !strs(s.targetOutputs)
    || !s.targetOutputs.every((p) => isCleanAbsolute(p) && isWithin(p, s.targetRoot as string) && p !== s.targetRoot)
    || !roots(s.pushRoots) || !roots(s.pullRoots) || !s.pullRoots.every((p) => (s.pushRoots as string[]).includes(p))) {
    throw new WireError('not a step specification');
  }
  return s as StepSpec;
}

export interface StepResult { code: number | null; signal: string | null }

const write = (w: Writable, b: Buffer): Promise<void> => new Promise((resolve) => { w.write(b, () => resolve()); });

/**
 * Run one step in the runner. Resolves with its exit status; throws RunnerUnavailable
 * or WireError when the runner could not run it or what came back broke a rule.
 */
export async function runStep(
  ep: RunnerEndpoint,
  spec: StepSpec,
  io: { stdout: Writable; stderr: Writable },
  limits: ArchiveLimits = DEFAULT_SCRATCH_LIMITS,
): Promise<StepResult> {
  // Checked here too, not only in client-main: a caller that skipped parseStepSpec still sends and accepts
  // nothing but the roots the specification lists.
  const { pushRoots: push, pullRoots: pull } = parseStepSpec(spec);
  const c = await connect(ep);
  try {
    await openOn(c, spec.session, spec.targetRoot);
    await sendJson(c.sock, {
      op: 'exec', session: spec.session, argv: spec.argv, cwd: spec.cwd, env: spec.env,
      pushRoots: push, pullRoots: pull, targetOutputs: spec.targetOutputs,
    });
    if ((await reply(c)).t !== 'go') throw new WireError('the runner did not accept the step');
    await pack(c.sock, push, limits, { links: false });
    let result: StepResult | null = null;
    for (;;) {
      const f = await c.r.next();
      if (f === null) throw new RunnerUnavailable('the repo-runner closed the connection during the step');
      if (f.type === 'O') { await write(io.stdout, f.payload); continue; }
      if (f.type === 'E') { await write(io.stderr, f.payload); continue; }
      if (f.type !== 'J') throw new WireError('unexpected frame from the runner');
      const m = JSON.parse(f.payload.toString('utf8')) as Json;
      if (typeof m.error === 'string') throw new RunnerUnavailable(`the repo-runner failed the step: ${m.error.slice(0, 500)}`);
      if (m.t === 'exit') {
        result = {
          code: typeof m.code === 'number' && Number.isInteger(m.code) ? m.code : null,
          signal: typeof m.signal === 'string' ? m.signal.slice(0, 20) : null,
        };
        // What the step left: only regular files, only in the step's own report roots or at a
        // declared report path of the target, every directory on the way a real directory.
        const accept = (p: string): boolean => pull.some((root) => isWithin(p, root)) || spec.targetOutputs.includes(p);
        await unpack(c.r, [...pull, spec.targetRoot], limits, { links: false, fileMode: 0o600, dirMode: 0o700, accept });
        continue;
      }
      if (m.t === 'done' && result) return result;
      throw new WireError('unexpected message from the runner');
    }
  } finally {
    c.sock.destroy();
  }
}
