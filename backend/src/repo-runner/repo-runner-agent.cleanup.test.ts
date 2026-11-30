/**
 * What must be true after a session ends, and what the agent does when it is not
 * (repo-runner-agent.ts `destroy`): no process of the session's uid, nothing in the places
 * it could write, no System V object of that uid; otherwise the agent stops so the
 * container is replaced.
 *
 * NOTHING HERE SIGNALS A REAL PROCESS. `pidsOf` and `kill` are fakes that only record:
 * the uid never changes in a test, so a real kill would hit the developer's own processes.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readdirSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as net from 'node:net';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { startTool, SANDBOX_UID_MIN } from '../services/scanners/spawn/chokepoint.js';
import { DEFAULT_DEPS, createAgent, isLocalPeer, sysvRowsOf, uidsOfStatus, type Agent, type AgentConfig, type AgentDeps } from './repo-runner-agent.js';
import { closeSession, openSession, runnerHealth, type RunnerEndpoint } from './client.js';
import { DEFAULT_SCRATCH_LIMITS, DEFAULT_TARGET_LIMITS, parseKey } from './wire.js';

const KEY = parseKey('22'.repeat(32));
const HELPER = [process.execPath, '--import', 'tsx', path.join(__dirname, 'sandbox-io-main.ts')];

let base: string;
let agent: Agent;
let ep: RunnerEndpoint;
let killed: number[];
let fatals: string[];
let listings: number[][];
let sysv: number;

/** `listings` is what the process table shows on each successive look; the last entry repeats. */
const deps = (): AgentDeps => ({
  start: (program, args, o) => {
    // As in repo-runner-agent.test.ts: the session sweep is recorded as a no-op, never executed.
    const run = args.some((a) => /\bkill\b.*\s-1\b/.test(a)) ? ['-c', 'exit 0'] : args;
    return startTool('test-any', program, run, { cwd: o.cwd === '/' ? process.cwd() : o.cwd, env: o.env, stdio: o.stdio as never, detached: true });
  },
  give: () => undefined,
  take: () => undefined,
  pidsOf: () => (listings.length > 1 ? listings.shift()! : listings[0] ?? []),
  kill: (pid) => { killed.push(pid); },
  sysvOf: () => sysv,
  fatal: (reason) => { fatals.push(reason); },
  log: () => undefined,
});

async function boot(over: Partial<AgentConfig> = {}): Promise<void> {
  const cfg: AgentConfig = {
    host: '127.0.0.1', port: 0, targetRoot: path.join(base, 'scan-target'), tmpRoot: path.join(base, 'tmp'),
    uidBase: SANDBOX_UID_MIN, uidCount: 1000, proxy: '', execMaxMs: 20000, idleMs: 600000,
    targetLimits: DEFAULT_TARGET_LIMITS, scratchLimits: DEFAULT_SCRATCH_LIMITS, helper: HELPER, path: process.env.PATH ?? '',
    sharedRoots: [path.join(base, 'shm')], refuseLocalPeers: false, ...over,
  };
  agent = createAgent(cfg, KEY, deps());
  await new Promise<void>((r) => agent.server.listen(0, '127.0.0.1', () => r()));
  ep = { host: '127.0.0.1', port: (agent.server.address() as AddressInfo).port, key: KEY };
}

beforeEach(async () => {
  base = realpathSync(mkdtempSync(path.join(tmpdir(), 'agent-cleanup-')));
  for (const d of ['scan-target', 'tmp', 'shm']) mkdirSync(path.join(base, d));
  killed = []; fatals = []; listings = [[]]; sysv = 0;
  await boot();
});
afterEach(async () => {
  listings = [[]]; sysv = 0;
  await agent.close();
  rmSync(base, { recursive: true, force: true });
});

const absent = () => path.join(base, 'absent-on-the-scanner-side');

describe('ending a session: the agent kills what the process table still lists, itself', () => {
  it('kills every listed process of the uid and looks again until none is listed', async () => {
    await openSession(ep, 'scan-A', absent());
    listings = [[111, 222], [333], []];
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(killed).toEqual([111, 222, 333]);
    expect(fatals).toEqual([]);
  });

  it('never signals pid 1 or itself, whatever the process table says', async () => {
    await openSession(ep, 'scan-A', absent());
    listings = [[1, process.pid]];
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(killed).toEqual([]);
    expect(fatals).toEqual([]);
  });

  it('processes that keep coming back: the agent stops instead of opening the next session over them', async () => {
    await openSession(ep, 'scan-A', absent());
    listings = [[4242]];
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(killed.length).toBeGreaterThan(10);
    expect(new Set(killed)).toEqual(new Set([4242]));
    expect(fatals).toHaveLength(1);
    expect(fatals[0]).toMatch(/1 process\(es\) of uid \d+ survived/);
  }, 15000);

  it('a clean end is not fatal', async () => {
    await openSession(ep, 'scan-A', absent());
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(killed).toEqual([]);
    expect(fatals).toEqual([]);
  });
});

describe('ending a session: every place the uid could write is emptied, and what is left is fatal', () => {
  it('empties the shared-memory directory as well as the workspace and the scratch directory', async () => {
    await openSession(ep, 'scan-A', absent());
    for (const d of ['scan-target', 'tmp', 'shm']) writeFileSync(path.join(base, d, 'left-by-scan-A'), 'x');
    mkdirSync(path.join(base, 'shm', 'dir'));
    writeFileSync(path.join(base, 'shm', 'dir', 'deep'), 'x');
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    for (const d of ['scan-target', 'tmp', 'shm']) expect(readdirSync(path.join(base, d)), d).toEqual([]);
    expect(fatals).toEqual([]);
  });

  it('a System V object of the uid that remains is fatal', async () => {
    await openSession(ep, 'scan-A', absent());
    sysv = 2;
    expect(await closeSession(ep, 'scan-A')).toBe(true);
    expect(fatals).toHaveLength(1);
    expect(fatals[0]).toMatch(/2 System V IPC object\(s\) of uid \d+ remain/);
  });

  it('the next session opens only after the same clean-up (a new scan replacing an idle one)', async () => {
    await openSession(ep, 'scan-A', absent());
    writeFileSync(path.join(base, 'shm', 'left-by-scan-A'), 'x');
    listings = [[777], []];
    await openSession(ep, 'scan-B', absent());
    expect(killed).toEqual([777]);
    expect(readdirSync(path.join(base, 'shm'))).toEqual([]);
    expect(agent.sessionId()).toBe('scan-B');
  });
});

describe('a connection from inside the runner is closed at once', () => {
  it('with refuseLocalPeers, a local client gets no handshake and holds no connection', async () => {
    await agent.close();
    await boot({ refuseLocalPeers: true });
    await expect(runnerHealth(ep)).rejects.toThrow();
    const closedAfter = await new Promise<number>((resolve) => {
      const t0 = Date.now();
      const c = net.connect(ep.port, '127.0.0.1');
      c.on('error', () => undefined);
      c.on('close', () => resolve(Date.now() - t0));
    });
    expect(closedAfter).toBeLessThan(2000); // not the 15 s a silent connection is otherwise given
    const count = await new Promise<number>((resolve) => agent.server.getConnections((_e, n) => resolve(n)));
    expect(count).toBe(0);
  });

  it('knows a local peer: loopback in every spelling, and the container\'s own address', () => {
    expect(isLocalPeer({ remoteAddress: '127.0.0.1', localAddress: '127.0.0.1' })).toBe(true);
    expect(isLocalPeer({ remoteAddress: '::ffff:127.0.0.1', localAddress: '::ffff:10.213.77.34' })).toBe(true);
    expect(isLocalPeer({ remoteAddress: '::1', localAddress: '::1' })).toBe(true);
    expect(isLocalPeer({ remoteAddress: '10.213.77.34', localAddress: '10.213.77.34' })).toBe(true);
    expect(isLocalPeer({ remoteAddress: undefined, localAddress: '10.213.77.34' })).toBe(true);
    expect(isLocalPeer({ remoteAddress: '10.213.77.35', localAddress: '10.213.77.34' })).toBe(false);
    expect(isLocalPeer({ remoteAddress: '::ffff:10.213.77.35', localAddress: '::ffff:10.213.77.34' })).toBe(false);
  });
});

describe('reading the process table and the System V tables', () => {
  it('a process counts for a uid if any of its four uids is that uid', () => {
    const status = 'Name:\tnode\nUmask:\t0022\nState:\tS (sleeping)\nPid:\t42\nUid:\t20007\t20007\t20007\t20007\nGid:\t20007\t20007\t20007\t20007\n';
    expect(uidsOfStatus(status)).toEqual([20007, 20007, 20007, 20007]);
    expect(uidsOfStatus('Name:\tx\nUid:\t0\t20007\t0\t0\n')).toContain(20007);
    expect(uidsOfStatus('Name:\tx\n')).toEqual([]);
  });

  it('counts System V rows owned or created by the uid', () => {
    const shm = [
      '       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap',
      '         0          0  1600                  4096    10    11      0 20007 20007 20007 20007          0          0 1794700000                  4096                     0',
      '         0          1  1600                  4096    10    11      0     0     0 20007 20007          0          0 1794700000                  4096                     0',
      '         0          2  1600                  4096    10    11      0 20008 20008 20008 20008          0          0 1794700000                  4096                     0',
    ].join('\n');
    expect(sysvRowsOf(shm, 20007)).toBe(2);
    expect(sysvRowsOf(shm, 20009)).toBe(0);
    expect(sysvRowsOf(shm.split('\n')[0], 20007)).toBe(0); // header only: nothing exists
    expect(sysvRowsOf('', 20007)).toBe(0);
  });

  it('a table it cannot read counts as something left, not as nothing', () => {
    expect(sysvRowsOf('a b c\n1 2 3\n', 20007)).toBe(1);
  });

  it('the real dependencies define all four clean-up functions', () => {
    for (const k of ['pidsOf', 'kill', 'sysvOf', 'fatal'] as const) expect(typeof DEFAULT_DEPS[k]).toBe('function');
    // On a machine with no process of this uid (and on macOS, with no /proc at all) it lists none.
    expect(DEFAULT_DEPS.pidsOf(20999)).toEqual([]);
  });
});
