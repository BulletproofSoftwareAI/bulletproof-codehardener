/**
 * The repo-runner agent (repo-runner-agent.ts), driven over a real socket with the
 * product's own client. The one thing a test cannot do is change uid, so `start` here
 * runs the program as the test's user and records the uid the agent ASKED for: every
 * step, every file helper and the session sweep must ask for the session's uid.
 *
 * The scanner and the runner use the same paths (/scan-target, /tmp) in two
 * containers. Here both ends share one machine, so the client is given a target that
 * does not exist (it sends an empty archive) and the files are checked on the agent's
 * side.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { PassThrough } from 'node:stream';
import { startTool, takeRefusals, startSandboxed, SANDBOX_UID_MIN, SANDBOX_UID_MAX, isToolRefused } from '../services/scanners/spawn/chokepoint.js';
import { createAgent, sessionSweep, loadOrCreateKey, secretLikeNames, agentConfigFromEnv, type Agent, type AgentConfig, type AgentDeps, type SandboxStart } from './repo-runner-agent.js';
import { RunnerUnavailable, connect, closeSession, openOn, openSession, runStep, runnerHealth, type RunnerEndpoint, type StepSpec } from './client.js';
import { DEFAULT_SCRATCH_LIMITS, DEFAULT_TARGET_LIMITS, parseKey, readJson, sendJson } from './wire.js';

const KEY = parseKey('11'.repeat(32));
const HELPER = [process.execPath, '--import', 'tsx', path.join(__dirname, 'sandbox-io-main.ts')];

let base: string;
let cfg: AgentConfig;
let agent: Agent;
let ep: RunnerEndpoint;
let starts: Array<{ program: string; args: readonly string[]; o: SandboxStart }>;
let given: Array<{ dir: string; uid: number }>;

const deps = (): AgentDeps => ({
  start: (program, args, o) => {
    starts.push({ program, args, o });
    // NEVER execute the session sweep here. Without the uid change, `kill -9 -1` kills every process of the
    // person running the tests (it ended a whole macOS login session on 2026-11-15). Record it, run a no-op.
    const run = args.some((a) => /\bkill\b.*\s-1\b/.test(a)) ? ['-c', 'exit 0'] : args;
    // The helper is TypeScript here (tsx, resolved from the backend directory); in the image it is plain JavaScript.
    return startTool('test-any', program, run, { cwd: o.cwd === '/' ? process.cwd() : o.cwd, env: o.env, stdio: o.stdio as never, detached: true });
  },
  give: (dir, uid) => { given.push({ dir, uid }); },
  take: () => undefined,
  // No process of the session uid exists here (the uid never changes in a test), and a test must
  // never signal a real process: the root-side sweep is exercised in repo-runner-agent.cleanup.test.ts.
  pidsOf: () => [],
  kill: (pid) => { throw new Error(`a test must not signal a real process (pid ${pid})`); },
  sysvOf: () => 0,
  fatal: (reason) => { throw new Error(`unexpected fatal: ${reason}`); },
  log: () => undefined,
});

async function boot(over: Partial<AgentConfig> = {}): Promise<void> {
  cfg = {
    host: '127.0.0.1', port: 0, targetRoot: path.join(base, 'scan-target'), tmpRoot: path.join(base, 'tmp'),
    uidBase: SANDBOX_UID_MIN, uidCount: 1000, proxy: 'http://repo-egress:3128', execMaxMs: 20000, idleMs: 600000,
    targetLimits: DEFAULT_TARGET_LIMITS, scratchLimits: DEFAULT_SCRATCH_LIMITS, helper: HELPER, path: process.env.PATH ?? '',
    sharedRoots: [], refuseLocalPeers: false, ...over,
  };
  agent = createAgent(cfg, KEY, deps());
  await new Promise<void>((r) => agent.server.listen(0, '127.0.0.1', () => r()));
  ep = { host: '127.0.0.1', port: (agent.server.address() as AddressInfo).port, key: KEY };
}

beforeEach(async () => {
  base = realpathSync(mkdtempSync(path.join(tmpdir(), 'agent-test-')));
  mkdirSync(path.join(base, 'scan-target'));
  mkdirSync(path.join(base, 'tmp'));
  starts = [];
  given = [];
  await boot();
});
afterEach(async () => {
  await agent.close();
  rmSync(base, { recursive: true, force: true });
});

const spec = (over: Partial<StepSpec> = {}): StepSpec => ({
  session: 'scan-A', argv: ['/bin/sh', '-c', 'echo out; echo err >&2; exit 3'], cwd: cfg.targetRoot, env: { PATH: process.env.PATH ?? '' },
  targetRoot: path.join(base, 'absent-on-the-scanner-side'), tmpRoot: cfg.tmpRoot, targetOutputs: [], pushRoots: [], pullRoots: [], ...over,
});
const sinks = () => {
  const out = new PassThrough(); const err = new PassThrough();
  const o: Buffer[] = []; const e: Buffer[] = [];
  out.on('data', (d: Buffer) => o.push(d)); err.on('data', (d: Buffer) => e.push(d));
  return { io: { stdout: out, stderr: err }, out: () => Buffer.concat(o).toString(), err: () => Buffer.concat(e).toString() };
};
const sessionUid = () => given[given.length - 1].uid;

describe('the channel', () => {
  it('a client without the key gets nothing: no health, no session', async () => {
    const wrong = { ...ep, key: parseKey('22'.repeat(32)) };
    await expect(runnerHealth(wrong)).rejects.toBeInstanceOf(RunnerUnavailable);
    await expect(openSession(wrong, 'scan-A', cfg.targetRoot)).rejects.toThrow(/did not accept the channel key/);
    expect(agent.sessionId()).toBeNull();
    expect(starts).toEqual([]);
  });

  it('a client that sends a request before the handshake is dropped', async () => {
    const net = await import('node:net');
    const sock = net.connect(ep.port, '127.0.0.1');
    await new Promise((r) => sock.once('connect', r));
    sock.on('error', () => undefined);
    sock.resume();
    await sendJson(sock, { op: 'open', session: 'scan-A' });
    await new Promise((r) => sock.once('close', r));
    expect(agent.sessionId()).toBeNull();
  });

  it('health answers with the key', async () => {
    expect(await runnerHealth(ep)).toMatchObject({ ok: true, session: null });
  });
});

describe('a step', () => {
  it('runs as the session uid (never the agent\'s own), relays output and the exit status, and gets the egress proxy', async () => {
    const s = sinks();
    const r = await runStep(ep, spec({ argv: ['/bin/sh', '-c', 'echo out; echo err >&2; echo "proxy=$HTTPS_PROXY"; exit 3'] }), s.io);
    expect(r).toEqual({ code: 3, signal: null });
    expect(s.out()).toBe('out\nproxy=http://repo-egress:3128\n');
    expect(s.err()).toBe('err\n');
    // Everything the agent started: the two file helpers around the target, the step, the report helper.
    expect(starts.length).toBeGreaterThanOrEqual(3);
    for (const st of starts) {
      expect(st.o.uid).toBe(sessionUid());
      expect(st.o.gid).toBe(sessionUid());
      expect(st.o.uid).toBeGreaterThanOrEqual(SANDBOX_UID_MIN);
      expect(st.o.uid).toBeLessThanOrEqual(SANDBOX_UID_MAX);
    }
    expect(given[0].dir).toBe(cfg.targetRoot);
  });

  it('gets the step\'s scratch directory and returns what the step wrote there, but not its home', async () => {
    const report = path.join(cfg.tmpRoot, 'jest-report-x1');
    const home = path.join(cfg.tmpRoot, 'ch-home-x1');
    // The roots as the chokepoint sets them (viaRunner): the adapter's claimed report directory both ways, the home only sent.
    const st = spec({ argv: ['/bin/sh', '-c', `echo '{"ok":1}' > ${report}/results.json; echo cache > ${home}/cache`], env: { PATH: process.env.PATH ?? '', HOME: home }, pushRoots: [home, report], pullRoots: [report] });
    // On one machine the scanner's /tmp is the runner's /tmp: the directories are the adapter's, already there.
    mkdirSync(report); mkdirSync(home);
    const r = await runStep(ep, st, sinks().io);
    expect(r.code).toBe(0);
    expect(readFileSync(path.join(report, 'results.json'), 'utf8')).toBe('{"ok":1}\n');
    expect(statSync(path.join(report, 'results.json')).mode & 0o777).toBe(0o600);
    const packed = starts.filter((x) => x.args.includes('pack')).map((x) => JSON.parse(String(x.args[x.args.length - 1])) as { roots: string[]; links: boolean });
    expect(packed).toEqual([{ roots: [report], limits: DEFAULT_SCRATCH_LIMITS, links: false }]);
  });

  it('a report path inside the target is cleared before the step, so a committed report cannot answer for it', async () => {
    const reportPath = path.join(cfg.targetRoot, 'reports', 'mutation.json');
    await openSession(ep, 'scan-A', spec().targetRoot);
    mkdirSync(path.dirname(reportPath), { recursive: true });
    writeFileSync(reportPath, 'COMMITTED-IN-THE-REPOSITORY');
    // The step writes nothing (the tool "crashed"): the path is gone afterwards, not the planted file.
    await expect(runStep(ep, spec({ argv: ['/bin/sh', '-c', 'exit 1'], targetOutputs: [reportPath], targetRoot: cfg.targetRoot }), sinks().io))
      .resolves.toMatchObject({ code: 1 });
    expect(existsSync(reportPath)).toBe(false);
  });

  it('refuses a step whose paths are outside the scratch directory or the target', async () => {
    const send = async (over: Record<string, unknown>) => {
      const c = await connect(ep);
      try {
        await openOn(c, 'scan-A', spec().targetRoot);
        await sendJson(c.sock, { op: 'exec', session: 'scan-A', argv: ['/bin/true'], cwd: '/', env: {}, pushRoots: [], pullRoots: [], targetOutputs: [], ...over });
        return await readJson(c.r);
      } finally { c.sock.destroy(); }
    };
    const before = starts.length;
    for (const over of [
      { pullRoots: ['/etc'] }, { pullRoots: [path.join(cfg.tmpRoot, 'a', 'b')] }, { pushRoots: [cfg.tmpRoot] }, { pushRoots: ['/run/repo-runner'] },
      { targetOutputs: ['/run/repo-runner/key'] }, { targetOutputs: [cfg.targetRoot] }, { targetOutputs: [`${cfg.targetRoot}/../x`] },
      { argv: [] }, { cwd: 'relative' }, { env: { 'BAD NAME': 'x' } }, { session: 'someone-else' },
    ]) {
      const m = await send(over);
      expect(m?.error, JSON.stringify(over)).toMatch(/not a valid step|no such session/);
    }
    // Only the session's own helpers ran: no step, no file helper for a refused request.
    expect(starts.slice(before).filter((x) => !x.args.includes('unpack'))).toEqual([]);
  });

  it('ends when the scanner\'s client goes away', async () => {
    const c = await connect(ep);
    await openOn(c, 'scan-A', spec().targetRoot);
    const marker = path.join(cfg.tmpRoot, 'still-running');
    await sendJson(c.sock, { op: 'exec', session: 'scan-A', argv: ['/bin/sh', '-c', `sleep 5; touch ${marker}`], cwd: '/', env: { PATH: process.env.PATH ?? '' }, pushRoots: [], pullRoots: [], targetOutputs: [] });
    expect(await readJson(c.r)).toEqual({ t: 'go' });
    await sendJson(c.sock, { t: 'end', files: 0, bytes: 0, skipped: 0 });
    await new Promise((r) => setTimeout(r, 1500));
    c.sock.destroy();
    await new Promise((r) => setTimeout(r, 800));
    expect((await runnerHealth(ep)).busy).toBe(false);
    expect(existsSync(marker)).toBe(false);
  }, 15000);
});

describe('sessions: one scan at a time, nothing shared', () => {
  it('a second scan is told busy while a step of the first runs, and gets nothing of it', async () => {
    // The step says when it has started and runs until it is released, so the check does not depend on
    // timing: with `sleep 2` and a fixed 1.2 s wait, a loaded machine let the step end before the second
    // scan asked (failed twice in full-suite runs at load averages above 100, passed alone).
    const started = `${cfg.tmpRoot}/busy-step-started`;
    const release = `${cfg.tmpRoot}/busy-step-release`;
    const running = runStep(ep, spec({ argv: ['/bin/sh', '-c', `echo x > ${started}; while [ ! -e ${release} ]; do sleep 0.1; done`] }), sinks().io);
    const deadline = Date.now() + 30000;
    while (!existsSync(started) && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    expect(existsSync(started)).toBe(true);
    try {
      await expect(openSession(ep, 'scan-B', spec().targetRoot)).rejects.toThrow(/busy with a step of another scan/);
      expect(agent.sessionId()).toBe('scan-A');
    } finally {
      writeFileSync(release, 'x');
    }
    await running;
  }, 60000);

  it('a new scan replaces an idle session: the workspace is emptied, the sweep runs as the old uid, and the uid changes', async () => {
    await runStep(ep, spec({ argv: ['/bin/sh', '-c', `echo left > ${cfg.targetRoot}/from-scan-A; echo left > ${cfg.tmpRoot}/from-scan-A`] }), sinks().io);
    const uidA = sessionUid();
    expect(readdirSync(cfg.targetRoot)).toEqual(['from-scan-A']);
    const before = starts.length;
    await openSession(ep, 'scan-B', spec().targetRoot);
    expect(agent.sessionId()).toBe('scan-B');
    expect(readdirSync(cfg.targetRoot)).toEqual([]);
    expect(readdirSync(cfg.tmpRoot)).toEqual([]);
    expect(sessionUid()).not.toBe(uidA);
    const sweeps = starts.slice(before).filter((x) => /kill -9 -1/.test(x.args.join(' ')));
    expect(sweeps.length).toBeGreaterThan(0);
    // The sweep checks, in the shell itself, that it IS the session uid before it signals anything.
    expect(sweeps.every((x) => x.args[1] === sessionSweep(x.o.uid) && x.args[1].startsWith(`test "$(id -u)" = "${uidA}" && `))).toBe(true);
    expect(sweeps.every((x) => x.o.uid === uidA)).toBe(true);
  });

  it('close ends the session and empties the workspace; a step for a closed session is refused', async () => {
    await runStep(ep, spec({ argv: ['/bin/sh', '-c', `echo x > ${cfg.targetRoot}/f`] }), sinks().io);
    expect(await closeSession(ep, 'someone-else')).toBe(false);
    expect(agent.sessionId()).toBe('scan-A');
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(agent.sessionId()).toBeNull();
    expect(readdirSync(cfg.targetRoot)).toEqual([]);
  });

  it('an idle session is ended by the agent itself', async () => {
    await agent.close();
    await boot({ idleMs: 200 });
    await openSession(ep, 'scan-A', spec().targetRoot);
    await new Promise((r) => setTimeout(r, 900));
    expect(agent.sessionId()).toBeNull();
  });

  it('a target over the limit is refused and no session is left', async () => {
    await agent.close();
    await boot({ targetLimits: { ...DEFAULT_TARGET_LIMITS, maxBytes: 10 } });
    const big = path.join(base, 'scan-target', 'big.bin');
    writeFileSync(big, Buffer.alloc(64, 1));
    // The client's own limit is generous here: the agent's helper is the one that says no.
    await expect(openSession(ep, 'scan-A', cfg.targetRoot)).rejects.toBeInstanceOf(RunnerUnavailable);
    expect(agent.sessionId()).toBeNull();
  });
});

describe('what the agent refuses to be', () => {
  it('startSandboxed: only the agent, only a session uid, only as root', () => {
    const opts = (uid: number): never => ({ uid, gid: uid, cwd: '/', env: {}, stdio: 'ignore' } as never);
    const why = (f: () => unknown): string => {
      let e: unknown;
      try { f(); } catch (x) { e = x; }
      expect(isToolRefused(e)).toBe(true);
      expect(takeRefusals().length).toBeGreaterThan(0);
      return (e as Error).message;
    };
    expect(why(() => startSandboxed('jest', '/bin/true', [], opts(SANDBOX_UID_MIN)))).toMatch(/may not start a sandboxed process/);
    expect(why(() => startSandboxed('worker', '/bin/true', [], opts(SANDBOX_UID_MIN)))).toMatch(/may not start a sandboxed process/);
    for (const uid of [0, 1, 1000, 1001, SANDBOX_UID_MIN - 1, SANDBOX_UID_MAX + 1, 1.5, Number.NaN]) {
      expect(why(() => startSandboxed('repo-runner-agent', '/bin/true', [], opts(uid))), String(uid)).toMatch(/is not a session id/);
    }
    expect(why(() => startSandboxed('repo-runner-agent', '/bin/true', [], { uid: SANDBOX_UID_MIN, gid: 0, cwd: '/', env: {}, stdio: 'ignore' }))).toMatch(/is not a session id/);
    // The test runner is not root, as the scanner worker is not: a valid request is still refused.
    expect(process.getuid?.()).not.toBe(0);
    expect(why(() => startSandboxed('repo-runner-agent', '/bin/true', [], opts(SANDBOX_UID_MIN)))).toMatch(/as root in its own container/);
  });

  it('names the secrets it must not be started with', () => {
    expect(secretLikeNames({
      PATH: '/bin', NODE_ENV: 'production', REPO_CODE_RUNNER_KEY_FILE: '/run/repo-runner/key', REPO_CODE_EGRESS_PROXY: 'http://repo-egress:3128',
      DB_PASSWORD: 'x', ANTHROPIC_API_KEY: 'x', JWT_SECRET: 'x', INTERNAL_API_KEY: 'x', CLAUDE_BRIDGE_TOKEN_FILE: '/x', DATABASE_URL: 'x', GITHUB_TOKEN: 'x', EMPTY_TOKEN: '',
      PGPASSWORD: 'x', SMTP_PASS: 'x', DB_PWD: 'x', SENTRY_DSN: 'x', NPM_CONFIG__AUTH: 'x', PWD: '/app',
    })).toEqual(['ANTHROPIC_API_KEY', 'CLAUDE_BRIDGE_TOKEN_FILE', 'DATABASE_URL', 'DB_PASSWORD', 'DB_PWD', 'GITHUB_TOKEN', 'INTERNAL_API_KEY', 'JWT_SECRET', 'NPM_CONFIG__AUTH', 'PGPASSWORD', 'SENTRY_DSN', 'SMTP_PASS']);
  });

  it('the session uids of the default configuration are the chokepoint\'s range', () => {
    const c = agentConfigFromEnv({ PATH: '/bin' }, '/app/dist/repo-runner');
    expect([c.uidBase, c.uidBase + c.uidCount - 1]).toEqual([SANDBOX_UID_MIN, SANDBOX_UID_MAX]);
    expect(c.targetRoot).toBe('/scan-target');
    expect(() => agentConfigFromEnv({ REPO_CODE_EGRESS_PROXY: 'http://user:pw@x:1' }, '/x')).toThrow(/REPO_CODE_EGRESS_PROXY/);
  });

  it('creates the channel key once, readable by its owner only', () => {
    const file = path.join(base, 'key');
    const k1 = loadOrCreateKey(file, process.getuid!(), process.getgid!());
    expect(statSync(file).mode & 0o777).toBe(0o400);
    expect(loadOrCreateKey(file, process.getuid!(), process.getgid!()).equals(k1)).toBe(true);
    expect(k1).toHaveLength(32);
  });
});
