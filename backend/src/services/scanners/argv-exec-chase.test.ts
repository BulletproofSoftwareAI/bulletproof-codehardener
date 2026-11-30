/**
 * `chaseTagged` against a fake /proc (runs on any platform; the real pid hopper
 * is in argv-exec-hopper.test.ts, Linux only).
 *
 * What is pinned here: it signals only a process whose environment carries the
 * run's tag, only within its window around the last pid, never pid 0 or 1 and
 * never the worker; and it always returns, whatever `/proc/loadavg` says. An
 * independent check found the first version looping for ever on a last pid of
 * 2^53 or more (`pid--` no longer changes such a number).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  chaseTagged, sweepTagged, RUN_TAG_ENV, RUN_TAG_PROC, SWEEP_CLOCK,
  CHASE_AHEAD, CHASE_BEHIND, CHASE_IDLE_ROUNDS, PID_MAX_LIMIT,
} from './argv-exec.js';

const TAG = 't-chase';
const never = (g: number | null): g is number => g !== g; // no group is ever signalled here
let proc: string;
let savedRoot: string;
let kills: number[];

/** A process directory in the fake /proc; `tag` null = an environment without the run tag. */
function addPid(pid: number, tag: string | null = TAG) {
  mkdirSync(path.join(proc, String(pid)), { recursive: true });
  writeFileSync(path.join(proc, String(pid), 'environ'), `PATH=/bin\0${tag === null ? 'OTHER=1' : `${RUN_TAG_ENV}=${tag}`}\0`);
}
const setLoadavg = (fifth: string) => writeFileSync(path.join(proc, 'loadavg'), `0.10 0.20 0.30 1/400 ${fifth}\n`);
const far = () => SWEEP_CLOCK.now() + 60_000;

beforeEach(() => {
  proc = mkdtempSync(path.join(tmpdir(), 'argv-chase-'));
  savedRoot = RUN_TAG_PROC.root;
  RUN_TAG_PROC.root = proc;
  kills = [];
  // A signalled process is gone: its directory is removed, as /proc would show.
  vi.spyOn(process, 'kill').mockImplementation(((pid: number) => {
    kills.push(pid);
    rmSync(path.join(proc, String(pid)), { recursive: true, force: true });
    return true;
  }) as typeof process.kill);
});
afterEach(() => {
  vi.restoreAllMocks();
  RUN_TAG_PROC.root = savedRoot;
  rmSync(proc, { recursive: true, force: true });
});

describe('chaseTagged: which processes it signals', () => {
  it('signals a tagged process at, above and below the last pid, and nothing else', () => {
    setLoadavg('5000');
    addPid(5000);
    addPid(5000 + CHASE_AHEAD);
    addPid(5000 - CHASE_BEHIND);
    addPid(4999, null);        // in the window, no tag
    addPid(4998, 'other-run'); // in the window, another run's tag
    const signalled = new Set<number>();
    const hits = chaseTagged(TAG, 'SIGKILL', never, signalled, far());
    expect(kills.sort((a, b) => a - b)).toEqual([5000 - CHASE_BEHIND, 5000, 5000 + CHASE_AHEAD]);
    expect(hits).toBe(3);
    expect([...signalled].sort((a, b) => a - b)).toEqual([5000 - CHASE_BEHIND, 5000, 5000 + CHASE_AHEAD]);
  });

  it('leaves a tagged process just outside the window alone', () => {
    setLoadavg('5000');
    addPid(5000 + CHASE_AHEAD + 1);
    addPid(5000 - CHASE_BEHIND - 1);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(0);
    expect(kills).toEqual([]);
  });

  it('never signals pid 1, pid 0 or the worker itself, even when they read as tagged', () => {
    setLoadavg('3');
    addPid(0);
    addPid(1);
    addPid(2);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(1);
    expect(kills).toEqual([2]);

    kills.length = 0;
    setLoadavg(String(process.pid));
    addPid(process.pid);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(0);
    expect(kills).toEqual([]);
  });

  it('follows a successor that appears under the next pid', () => {
    setLoadavg('7000');
    addPid(7000);
    let next = 7001;
    vi.mocked(process.kill).mockImplementation(((pid: number) => {
      kills.push(pid);
      rmSync(path.join(proc, String(pid)), { recursive: true, force: true });
      if (next <= 7005) { addPid(next); setLoadavg(String(next)); next++; } // it hopped before the signal landed
      return true;
    }) as typeof process.kill);
    chaseTagged(TAG, 'SIGKILL', never, new Set(), far());
    expect(kills).toEqual([7000, 7001, 7002, 7003, 7004, 7005]);
  });
});

describe('chaseTagged: it always returns', () => {
  const BAD = ['', 'garbage', '0', '-5', '12.5', '1e21', '9007199254740993', String(PID_MAX_LIMIT + 1), 'Infinity', 'NaN'];

  it.each(BAD)('a last pid of %j is not believed: nothing is read or signalled', (fifth) => {
    setLoadavg(fifth);
    addPid(2);
    const t = Date.now();
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(0);
    expect(Date.now() - t).toBeLessThan(1000);
    expect(kills).toEqual([]);
  });

  it('a last pid just above PID_MAX_LIMIT is not believed, even with a tagged process there', () => {
    // Pins the cap by itself: without it this pid is read and signalled.
    setLoadavg(String(PID_MAX_LIMIT + 1));
    addPid(PID_MAX_LIMIT + 1);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(0);
    expect(kills).toEqual([]);
  });

  it('with no /proc/loadavg it does nothing', () => {
    addPid(2);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(0);
    expect(kills).toEqual([]);
  });

  it('the largest real pid is accepted, and the round still ends', () => {
    setLoadavg(String(PID_MAX_LIMIT));
    addPid(PID_MAX_LIMIT);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), far())).toBe(1);
    expect(kills).toEqual([PID_MAX_LIMIT]);
  });

  it('ends after CHASE_IDLE_ROUNDS rounds without a hit', () => {
    setLoadavg('5000');
    let reads = 0;
    const real = SWEEP_CLOCK.now;
    SWEEP_CLOCK.now = () => { reads++; return 0; }; // the clock is read once per round
    try {
      expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), 1)).toBe(0);
    } finally { SWEEP_CLOCK.now = real; }
    expect(reads).toBe(CHASE_IDLE_ROUNDS);
  });

  it('ends at the deadline while a process that cannot be killed keeps reading as tagged', () => {
    setLoadavg('5000');
    addPid(5000);
    vi.mocked(process.kill).mockImplementation(((pid: number) => { kills.push(pid); return true; }) as typeof process.kill);
    let now = 0;
    const real = SWEEP_CLOCK.now;
    SWEEP_CLOCK.now = () => (now += 10);
    try {
      chaseTagged(TAG, 'SIGKILL', never, new Set(), 100);
    } finally { SWEEP_CLOCK.now = real; }
    expect(kills.length).toBe(9); // rounds at t = 10 .. 90
  });

  it('a deadline already passed: nothing is read', () => {
    setLoadavg('5000');
    addPid(5000);
    expect(chaseTagged(TAG, 'SIGKILL', never, new Set(), SWEEP_CLOCK.now() - 1)).toBe(0);
    expect(kills).toEqual([]);
  });
});

describe('sweepTagged with a /proc/loadavg that cannot be true', () => {
  it.each(['1e21', '9007199254740993'])('last pid %s: the sweep returns', (fifth) => {
    setLoadavg(fifth);
    addPid(4242);
    const t = Date.now();
    const r = sweepTagged(TAG, 'SIGKILL');
    expect(Date.now() - t).toBeLessThan(2000);
    expect(r.signalled).toBe(1);
    expect(kills).toEqual([4242]);
  });
});
