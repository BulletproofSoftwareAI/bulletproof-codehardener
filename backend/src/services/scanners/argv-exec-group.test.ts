/**
 * execArgv and execFileNoThrow with REAL processes: the timeout's SIGTERM and
 * SIGKILL reach the tool's whole process group, so no grandchild is left
 * running; a run that reached its timeout is reported killed even when the
 * tool then exits 0; the default grace is a real grace period; an output past
 * maxBuffer gets SIGKILL after the grace period too.
 *
 * Each case is a small bash script that records its pids in a temp dir.
 *
 * Upper time bounds carry `slack()` (tests/helpers/timing.ts): on a loaded
 * host they failed with nothing wrong. Each one still fails on the regression
 * it is for: a process left holding the pipes until its `sleep 30`/`sleep 60`
 * ends, or a grace period waited out (those cases use a 20 s grace so that the
 * wait is far above the slack). `npm run test:perf` restores the tight bounds.
 */
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import { writeFileSync, mkdtempSync, chmodSync, readFileSync, existsSync, mkdirSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execArgv, execArgvTolerant, DEFAULT_KILL_GRACE_MS, RUN_TAG_ENV, RUN_TAG_PROC, signalTagged, sweepTagged, SWEEP_CLOCK, SWEEP_MAX_PASSES, SWEEP_MAX_MS, SWEEP_QUIET_PASSES, type ArgvExecError } from './argv-exec.js';
import { execFileNoThrow } from '../../utils/execFileNoThrow.js';
import { slack, testTimeout } from '../../../tests/helpers/timing.js';

let dir: string;
const fake = (name: string, body: string) => {
  const f = path.join(dir, name);
  writeFileSync(f, `#!/bin/bash\n[ "$1" = warm ] && exit 0\n${body}\n`);
  chmodSync(f, 0o755);
  return f;
};
beforeAll(() => { dir = mkdtempSync(path.join(tmpdir(), 'argv-group-')); });

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const alive = (pid: number) => { try { process.kill(pid, 0); return true; } catch { return false; } };
const pidIn = (f: string) => Number(readFileSync(f, 'utf8').trim());
/** True if `pid` is still running 500 ms on; a survivor is killed so the suite leaves nothing behind. */
const survives = async (pid: number) => {
  for (let i = 0; i < 20 && alive(pid); i++) await sleep(25);
  const still = alive(pid);
  if (still) process.kill(pid, 'SIGKILL');
  return still;
};
const settle = async <T>(p: Promise<T>) => {
  const t0 = Date.now();
  try { const value = await p; return { took: Date.now() - t0, value, error: null as ArgvExecError | null }; } catch (e) {
    return { took: Date.now() - t0, value: null, error: e as ArgvExecError };
  }
};
/** Wait until the script wrote its pid files, so SIGTERM never lands before its traps are set. */
const waitFor = async (...files: string[]) => { for (let i = 0; i < 200 && !files.every(existsSync); i++) await sleep(10); };

describe('execArgv: the timeout signals the whole process group', () => {
  it('g3: the parent exits on SIGTERM, a grandchild that ignores SIGTERM is SIGKILLed with the group', async () => {
    const g = path.join(dir, 'g3.pid');
    const f = fake('g3', `(trap '' TERM; exec sleep 60) & echo $! > '${g}'\nexec sleep 30`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 800, killGraceMs: 500 }));
    expect(error?.killed).toBe(true);
    // Rejects once the group is gone: the grandchild held the pipes until SIGKILL
    // (without the group SIGKILL it holds them for its whole `sleep 60`).
    expect(took).toBeLessThan(800 + 500 + slack(700));
    await waitFor(g);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(10000));

  it('g4: parent and grandchild both ignore SIGTERM; SIGKILL after the grace period takes both', async () => {
    const p = path.join(dir, 'p4.pid'); const g = path.join(dir, 'g4.pid');
    const f = fake('g4', `echo $$ > '${p}'\ntrap '' TERM\nsleep 60 & echo $! > '${g}'\nsleep 30\nwait`);
    await execArgv('test-any', f, ['warm']);
    const run = settle(execArgv('test-any', f, [], { timeout: 800, killGraceMs: 500 }));
    await waitFor(p, g);
    const { took, error } = await run;
    expect(error?.killed).toBe(true);
    expect(error?.signal).toBe('SIGKILL');
    expect(took).toBeGreaterThanOrEqual(1200);
    expect(took).toBeLessThan(800 + 500 + slack(700));
    expect(await survives(pidIn(p))).toBe(false);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(10000));

  it('g6: a grandchild that ignores SIGTERM and holds no pipe is SIGKILLed once the tool exits', async () => {
    const g = path.join(dir, 'g6.pid');
    const f = fake('g6', `(trap '' TERM; exec sleep 60) </dev/null >/dev/null 2>&1 & echo $! > '${g}'\nexec sleep 30`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 800, killGraceMs: 20000 }));
    expect(error?.killed).toBe(true);
    // The tool itself exited on SIGTERM and nothing held its pipes: no wait for the 20 s grace period.
    expect(took).toBeLessThan(800 + slack(700, 20000));
    await waitFor(g);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(10000));

  it('g5: a plain grandchild holding stdout does not keep the call open, and is not left running', async () => {
    const g = path.join(dir, 'g5.pid');
    const f = fake('g5', `sleep 60 & echo $! > '${g}'\nexec sleep 30`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 800, killGraceMs: 20000 }));
    expect(error?.killed).toBe(true);
    expect(error?.signal).toBe('SIGTERM');
    // Before: the grandchild kept the pipe open, so this waited for SIGKILL (the 20 s grace).
    expect(took).toBeLessThan(800 + slack(700, 20000));
    await waitFor(g);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(10000));
});

describe('maxBuffer overflow: the group gets SIGTERM, then SIGKILL after the grace period', () => {
  // A grandchild that ignores SIGTERM holds the output pipe, so the call can
  // only end once SIGKILL reaches the group.
  const body = (g: string) => `(trap '' TERM; exec sleep 60) & echo $! > '${g}'\nhead -c 200000 /dev/zero | tr '\\0' a\nwait`;
  for (const timeout of [undefined, 20000]) {
    it(`returns the overflow error within the grace period (timeout ${timeout ?? 'none'}), and the grandchild is gone`, async () => {
      const g = path.join(dir, `ovf-${timeout ?? 0}.pid`);
      const f = fake(`ovf-${timeout ?? 0}`, body(g));
      await execArgv('test-any', f, ['warm']);
      const { took, error } = await settle(execArgv('test-any', f, [], { maxBuffer: 1000, killGraceMs: 500, ...(timeout ? { timeout } : {}) }));
      expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
      expect(error?.message).toBe('stdout maxBuffer length exceeded');
      expect(error?.killed).toBe(true);
      expect(error?.signal).toBe('SIGKILL');
      expect(error?.stdout).toHaveLength(1000);
      expect(took).toBeLessThan(500 + slack(700));
      // ...and not before it: the group gets the grace period to exit on SIGTERM.
      expect(took).toBeGreaterThanOrEqual(450);
      await waitFor(g);
      expect(await survives(pidIn(g))).toBe(false);
    }, testTimeout(15000));
  }
});

describe('maxBuffer overflow: SIGTERM goes to the whole group', () => {
  // A plain grandchild exits on the group's SIGTERM and frees the pipe at once;
  // signalling the child alone would leave it holding the pipe until SIGKILL.
  it('a plain grandchild holding the pipe ends with the group, well before the grace period', async () => {
    const g = path.join(dir, 'ovf-plain.pid');
    const f = fake('ovf-plain', `sleep 60 & echo $! > '${g}'\nhead -c 200000 /dev/zero | tr '\\0' a\nwait`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { maxBuffer: 1000, killGraceMs: 20000 }));
    expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
    expect(error?.killed).toBe(true);
    // Signalling the child alone would leave the pipe held until SIGKILL, after the 20 s grace.
    expect(took).toBeLessThan(slack(1500, 20000));
    await waitFor(g);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(15000));

  it('an overflow that ends on SIGTERM leaves no timer behind (the node process can exit)', async () => {
    // Tracks the timers this call arms, not the process-wide Timeout count
    // (process.getActiveResourcesInfo): that count also moves when a timer of
    // an earlier test in this file ends during the call, and failed 2 runs in
    // 5 standalone that way in an independent check, with nothing wrong here.
    const f = fake('ovf-timer', `head -c 200000 /dev/zero | tr '\\0' a`);
    await execArgv('test-any', f, ['warm']);
    const live = new Set<NodeJS.Timeout>();
    let armed = 0;
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    const set = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: (...a: unknown[]) => void, ms?: number, ...rest: unknown[]) => {
      const t: NodeJS.Timeout = realSet((...a: unknown[]) => { live.delete(t); fn(...a); }, ms, ...rest);
      live.add(t);
      armed++;
      return t;
    }) as typeof setTimeout);
    const clear = vi.spyOn(globalThis, 'clearTimeout').mockImplementation(((t?: NodeJS.Timeout) => {
      if (t) live.delete(t);
      realClear(t);
    }) as typeof clearTimeout);
    let error: ArgvExecError | null = null;
    try {
      ({ error } = await settle(execArgv('test-any', f, [], { maxBuffer: 1000, killGraceMs: 60000 })));
    } finally {
      set.mockRestore();
      clear.mockRestore();
    }
    expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
    await sleep(0);
    // The 60 s kill-grace timer was armed for the overflow's SIGTERM, and is gone.
    expect(armed).toBeGreaterThanOrEqual(1);
    expect([...live].filter((t) => t.hasRef())).toEqual([]);
  }, 15000);
});

describe('maxBuffer overflow on stderr', () => {
  it('stderr is bounded too: the overflow error names stderr, and stderr is cut at maxBuffer', async () => {
    const f = fake('ovf-stderr', `head -c 200000 /dev/zero | tr '\\0' e >&2\necho done`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { maxBuffer: 1000, killGraceMs: 500 }));
    expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
    expect(error?.message).toBe('stderr maxBuffer length exceeded');
    expect(error?.stderr).toHaveLength(1000);
    expect(took).toBeLessThan(slack(1500));
  }, testTimeout(15000));
});

describe('the run tag: a run\'s processes outside its group are killed when it ends', () => {
  it('every process a run starts carries a tag unique to the run', async () => {
    const f = fake('tag-echo', `echo "$${RUN_TAG_ENV}"; sh -c 'echo "$${RUN_TAG_ENV}"'`);
    const a = (await execArgv('test-any', f, [])).stdout.trim().split('\n');
    const b = (await execArgv('test-any', f, [])).stdout.trim().split('\n');
    expect(a[0]).toMatch(/^\d+-\d+-\d+$/);
    expect(a[1]).toBe(a[0]);
    expect(b[0]).not.toBe(a[0]);
    // A caller's own env is kept beside it, and the tag is still set.
    const c = await execArgv('test-any', 'sh', ['-c', `echo "$ONLY_HERE"; echo "$${RUN_TAG_ENV}"`], { env: { PATH: process.env.PATH, ONLY_HERE: 'kept' } });
    const [kept, tag] = c.stdout.trim().split('\n');
    expect(kept).toBe('kept');
    expect(tag).toMatch(/^\d+-\d+-\d+$/);
    // A caller cannot set or clear it.
    const d = await execArgv('test-any', 'sh', ['-c', `echo "$${RUN_TAG_ENV}"`], { env: { [RUN_TAG_ENV]: 'forged' } });
    expect(d.stdout.trim()).toMatch(/^\d+-\d+-\d+$/);
  });

  it('signalTagged kills exactly the processes whose environment carries the tag', async () => {
    // A fake /proc with the environments of two real processes: one carries the
    // tag, one carries a tag that the first is a prefix of. (/proc itself is
    // Linux-only; the scanner image run is in the in-image proof.)
    const proc = mkdtempSync(path.join(dir, 'proc-'));
    const start = () => { const p = spawn('sleep', ['30'], { detached: true, stdio: 'ignore' }); p.unref(); return p.pid as number; };
    const hit = start();
    const miss = start();
    const put = (pid: number, env: string) => { mkdirSync(path.join(proc, String(pid))); writeFileSync(path.join(proc, String(pid), 'environ'), env); };
    put(hit, `PATH=/bin\0${RUN_TAG_ENV}=t-1\0HOME=/x\0`);
    put(miss, `${RUN_TAG_ENV}=t-10\0`);
    const saved = RUN_TAG_PROC.root;
    RUN_TAG_PROC.root = proc;
    try {
      expect(signalTagged('t-1', 'SIGKILL')).toBe(1);
    } finally {
      RUN_TAG_PROC.root = saved;
    }
    expect(await survives(hit)).toBe(false);
    expect(alive(miss)).toBe(true);
    process.kill(miss, 'SIGKILL');
    // The first entry has no NUL before it, and still matches.
    const first = start();
    put(first, `${RUN_TAG_ENV}=t-2\0PATH=/bin\0`);
    RUN_TAG_PROC.root = proc;
    try {
      expect(signalTagged('t-2', 'SIGKILL')).toBe(1);
    } finally {
      RUN_TAG_PROC.root = saved;
    }
    expect(await survives(first)).toBe(false);
  });

  /**
   * The run writes its tag to a file; a process outside its group (started
   * here, so the group kill cannot reach it) is given that tag in a fake /proc.
   * The outside process ignores SIGTERM, so only SIGKILL ends it.
   */
  // Every outside process a test starts is SIGKILLed after it, pass or fail:
  // they ignore SIGTERM, so a failing test (or a mutant) would leave them running.
  const started: number[] = [];
  afterEach(() => {
    for (const pid of started.splice(0)) { try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ } }
  });
  const tagRun = () => {
    const proc = mkdtempSync(path.join(dir, 'proc-run-'));
    const tagFile = path.join(dir, `run-${Math.random().toString(36).slice(2)}.tag`);
    const go = `${tagFile}.go`;
    const outside = (tag: string) => {
      const p = spawn('sh', ['-c', "trap '' TERM; while :; do sleep 1; done"], { detached: true, stdio: 'ignore' }); p.unref();
      mkdirSync(path.join(proc, String(p.pid)));
      writeFileSync(path.join(proc, String(p.pid), 'environ'), `${RUN_TAG_ENV}=${tag}\0`);
      started.push(p.pid as number);
      return p.pid as number;
    };
    const tagOf = async () => {
      for (let i = 0; i < 250 && !(existsSync(tagFile) && readFileSync(tagFile, 'utf8').trim()); i++) await sleep(20);
      return readFileSync(tagFile, 'utf8').trim();
    };
    return { proc, tagFile, go, outside, tagOf };
  };
  const withProc = async (proc: string, fn: () => Promise<void>) => {
    const saved = RUN_TAG_PROC.root;
    RUN_TAG_PROC.root = proc;
    try { await fn(); } finally { RUN_TAG_PROC.root = saved; }
  };

  it('a run that completes is swept too: its tagged leftover (which ignores SIGTERM) is gone', async () => {
    const t = tagRun();
    // Wait until the tagged outside process exists, then exit 0.
    const f = fake('tag-ok', `echo "$${RUN_TAG_ENV}" > '${t.tagFile}'\nwhile [ ! -f '${t.go}' ]; do sleep 0.02; done\nexit 0`);
    await withProc(t.proc, async () => {
      const run = execArgv('test-any', f, []);
      const left = t.outside(await t.tagOf());
      writeFileSync(t.go, '');
      await run;
      expect(await survives(left)).toBe(false);
    });
  }, 10000);

  it('a timed-out run sweeps its tag with SIGKILL', async () => {
    const t = tagRun();
    // The kill must land after the tag file is written, also on a loaded host:
    // the tool waits for the go file (written once the outside process exists),
    // then sleeps past a 4 s timeout.
    const f = fake('tag-timeout', `echo "$${RUN_TAG_ENV}" > '${t.tagFile}'\nwhile [ ! -f '${t.go}' ]; do sleep 0.02; done\nsleep 30`);
    await withProc(t.proc, async () => {
      const run = settle(execArgv('test-any', f, [], { timeout: 4000, killGraceMs: 200 }));
      const left = t.outside(await t.tagOf());
      writeFileSync(t.go, '');
      const { error } = await run;
      expect(error?.killed).toBe(true);
      expect(await survives(left)).toBe(false);
    });
  }, 20000);

  it('a run killed for overflowing maxBuffer sweeps its tag with SIGKILL', async () => {
    const t = tagRun();
    const f = fake('tag-overflow', `echo "$${RUN_TAG_ENV}" > '${t.tagFile}'\nwhile [ ! -f '${t.go}' ]; do sleep 0.02; done\nhead -c 5000 /dev/zero | tr '\\0' a\nsleep 30`);
    await withProc(t.proc, async () => {
      const run = settle(execArgv('test-any', f, [], { maxBuffer: 1000, killGraceMs: 200 }));
      const left = t.outside(await t.tagOf());
      writeFileSync(t.go, '');
      const { error } = await run;
      expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
      expect(await survives(left)).toBe(false);
    });
  }, 10000);

  it('sweepTagged repeats until SWEEP_QUIET_PASSES passes find nothing running: a process that appears after the first pass is killed', async () => {
    const t = tagRun();
    const first = t.outside('t-sweep');
    // Started now, listed in the fake /proc only once `first` is killed: starting
    // a process inside the sweep took longer than SWEEP_MAX_MS on a loaded host,
    // and the sweep then (correctly) ended after one pass.
    const late = t.outside('t-sweep-later');
    const lateEnv = path.join(t.proc, String(late), 'environ');
    let revealed = false;
    const realKill = process.kill.bind(process);
    // Stand-in for a fast-forking escapee: when the first process is killed, a
    // new tagged one appears, after the pass that read /proc.
    const spy = vi.spyOn(process, 'kill').mockImplementation(((pid: number, sig?: NodeJS.Signals | number) => {
      const r = realKill(pid, sig);
      if (pid === first && !revealed) { revealed = true; writeFileSync(lateEnv, `${RUN_TAG_ENV}=t-sweep\0`); }
      return r;
    }) as typeof process.kill);
    // The clock stands still for this sweep: what is counted here is passes,
    // not time. The SWEEP_MAX_MS stop is the next-but-one test's, and its value
    // is pinned by "the sweep's measured knobs".
    const frozen = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(frozen);
    try {
      await withProc(t.proc, async () => {
        const r = sweepTagged('t-sweep', 'SIGKILL');
        expect(r.signalled).toBe(2);
        // Pass 1 stops `first` (and `late` appears), pass 2 stops `late`, then the quiet passes.
        expect(r.passes).toBe(2 + SWEEP_QUIET_PASSES);
      });
    } finally {
      spy.mockRestore();
      clock.mockRestore();
    }
    expect(await survives(first)).toBe(false);
    expect(await survives(late)).toBe(false);
  }, 10000);

  it("the sweep's measured knobs: SWEEP_QUIET_PASSES is 3 and SWEEP_MAX_MS is 150", () => {
    // Both are load-bearing, and this host cannot show it (macOS has no /proc;
    // the Linux hopper test is probabilistic). The measurement, in the scanner
    // image under tini with the compiled sweep swapped in, pid-hopper probe of
    // 4 variants x 10 trials (an independent check):
    //   as shipped (3, 150 ms)   0/40 survivors
    //   SWEEP_QUIET_PASSES = 1   3/40
    //   SWEEP_MAX_MS = 0         8/40
    // Lowering either reopens the hopper; raising them costs only end-of-run time.
    expect(SWEEP_QUIET_PASSES).toBe(3);
    expect(SWEEP_MAX_MS).toBe(150);
  });

  it('sweepTagged ends after SWEEP_MAX_PASSES passes or SWEEP_MAX_MS, also when listed processes keep vanishing', async () => {
    const t = tagRun();
    // A listed pid whose environment is gone by the time it is read: what a pid
    // hopper looks like. Every pass sees one vanish, so no pass is quiet.
    mkdirSync(path.join(t.proc, '999999999'));
    const left = t.outside('t-bound');
    await withProc(t.proc, async () => {
      const t0 = Date.now();
      const r = sweepTagged('t-bound', 'SIGKILL');
      const took = Date.now() - t0;
      expect(r.passes === SWEEP_MAX_PASSES || took >= SWEEP_MAX_MS, `passes ${r.passes}, ${took} ms`).toBe(true);
      expect(r.passes).toBeLessThanOrEqual(SWEEP_MAX_PASSES);
      expect(took).toBeLessThan(SWEEP_MAX_MS + slack(1000));
      expect(r.signalled).toBe(1);
    });
    expect(await survives(left)).toBe(false);
  }, testTimeout(10000));

  it('SWEEP_MAX_MS ends the sweep, measured on an injected clock (host speed does not matter)', async () => {
    // Every pass sees a listed pid vanish, so no pass is quiet and only a bound
    // can end the sweep. The fake clock advances 100 ms per reading: the time
    // bound (150 ms) must stop it at the 2nd pass. Without the bound it runs
    // all SWEEP_MAX_PASSES passes, however fast or slow the host is.
    const t = tagRun();
    mkdirSync(path.join(t.proc, '999999998'));
    const real = SWEEP_CLOCK.now;
    let fake = 0;
    SWEEP_CLOCK.now = () => (fake += 100);
    try {
      await withProc(t.proc, async () => {
        const r = sweepTagged('t-clock', 'SIGKILL');
        expect(r.passes).toBe(Math.ceil(SWEEP_MAX_MS / 100));
        expect(r.passes).toBeLessThan(SWEEP_MAX_PASSES);
      });
    } finally {
      SWEEP_CLOCK.now = real;
    }
  });
});

describe('maxBuffer overflow after the timeout SIGTERM', () => {
  // The tool ignores the timeout's SIGTERM and overflows afterwards: the
  // timeout's SIGKILL comes first, and the error still names the overflow.
  it('the timeout SIGKILL ends it, with the overflow error', async () => {
    const f = fake('ovf-after-timeout', `trap '' TERM\nsleep 0.5\nhead -c 200000 /dev/zero | tr '\\0' a\nsleep 30`);
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 300, maxBuffer: 1000, killGraceMs: 1000 }));
    expect(error?.code).toBe('ERR_CHILD_PROCESS_STDIO_MAXBUFFER');
    expect(error?.signal).toBe('SIGKILL');
    expect(error?.killed).toBe(true);
    expect(error?.stdout).toHaveLength(1000);
    // Without the timeout's SIGKILL the tool runs on to its `sleep 30`.
    expect(took).toBeLessThan(300 + 1000 + slack(150));
  }, testTimeout(15000));
});

describe('a run that reached its timeout is never a success', () => {
  for (const [label, body] of [
    ['traps SIGTERM and exits 0 at once', "trap 'exit 0' TERM\necho partial\nsleep 30 & wait"],
    ['ignores SIGTERM and exits 0 inside the grace period', "trap '' TERM\necho partial\nsleep 1.6\nexit 0"],
  ] as const) {
    it(`execArgv: a tool that ${label} rejects as killed, with its partial output`, async () => {
      const f = fake(`exit0-${label.length}`, body);
      await execArgv('test-any', f, ['warm']);
      for (const run of [execArgv, execArgvTolerant]) {
        const { error, value } = await settle(run('test-any', f, [], { timeout: 800, killGraceMs: 2000 }));
        expect(value).toBeNull();
        expect(error?.killed).toBe(true);
        expect(error?.code).toBe(0);
        expect(error?.message).toContain('exited 0; a run cut short is not a completed run');
        expect(error?.stdout).toBe('partial\n');
      }
    }, 15000);
  }

  it('execFileNoThrow: a tool that exits 0 after the timeout SIGTERM is status error, killed', async () => {
    const f = fake('nft-exit0', "trap 'exit 0' TERM\necho partial\nsleep 30 & wait");
    await execFileNoThrow('test-any', f, ['warm']);
    const r = await execFileNoThrow('test-any', f, [], { timeout: 800 });
    expect(r.status).toBe('error');
    expect(r.killed).toBe(true);
    expect(r.stdout).toBe('partial\n');
  }, 10000);
});

describe('execFileNoThrow: SIGKILL escalation and the process group', () => {
  // A nuclei stand-in that ignores SIGTERM, with a grandchild that does too.
  it('a tool that ignores SIGTERM returns within its timeout plus the default grace, and its group is gone', async () => {
    const p = path.join(dir, 'nft-p.pid'); const g = path.join(dir, 'nft-g.pid');
    const f = fake('nucterm', `echo $$ > '${p}'\ntrap '' TERM\nsleep 60 & echo $! > '${g}'\nexec sleep 60`);
    await execFileNoThrow('test-any', f, ['warm']);
    const t0 = Date.now();
    const run = execFileNoThrow('test-any', f, [], { timeout: 800 });
    await waitFor(p, g);
    const r = await run;
    const took = Date.now() - t0;
    expect(r.status).toBe('error');
    expect(r.killed).toBe(true);
    expect(r.signal).toBe('SIGKILL');
    expect(took).toBeGreaterThanOrEqual(800 + DEFAULT_KILL_GRACE_MS - 50);
    expect(took).toBeLessThan(800 + DEFAULT_KILL_GRACE_MS + slack(1000));
    expect(await survives(pidIn(p))).toBe(false);
    expect(await survives(pidIn(g))).toBe(false);
  }, testTimeout(15000));
});

describe('the default grace period', () => {
  it('is 5 s: a tool that exits on SIGTERM, with no killGraceMs, gets SIGTERM and is never reported as ignoring it', async () => {
    expect(DEFAULT_KILL_GRACE_MS).toBe(5000);
    const f = fake('term-ok', "trap 'sleep 0.2; exit 3' TERM\nsleep 30 & wait");
    await execArgv('test-any', f, ['warm']);
    const { took, error } = await settle(execArgv('test-any', f, [], { timeout: 500 }));
    expect(error?.killed).toBe(true);
    expect(error?.signal).toBe('SIGTERM');
    expect(error?.code).toBe(3);
    expect(error?.message).not.toContain('ignored SIGTERM');
    // Had the grace been waited out (SIGKILL), this would take 500 + 5000 ms or more.
    expect(took).toBeLessThan(500 + slack(1000, DEFAULT_KILL_GRACE_MS));
  }, testTimeout(10000));

  it('a fast success leaves no timer behind (the node process can exit)', async () => {
    // Tracks the timers this call arms, not the process-wide count: on a
    // loaded host another test's timer can end during the call, and a count
    // then goes down by one with nothing wrong (seen: 1 -> 0).
    const live = new Set<NodeJS.Timeout>();
    let armed = 0;
    const realSet = globalThis.setTimeout;
    const realClear = globalThis.clearTimeout;
    const set = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: (...a: unknown[]) => void, ms?: number, ...rest: unknown[]) => {
      const t: NodeJS.Timeout = realSet((...a: unknown[]) => { live.delete(t); fn(...a); }, ms, ...rest);
      live.add(t);
      armed++;
      return t;
    }) as typeof setTimeout);
    const clear = vi.spyOn(globalThis, 'clearTimeout').mockImplementation(((t?: NodeJS.Timeout) => {
      if (t) live.delete(t);
      realClear(t);
    }) as typeof clearTimeout);
    try {
      await execArgv('test-any', 'true', [], { timeout: 60000 });
    } finally {
      set.mockRestore();
      clear.mockRestore();
    }
    // The 60 s timeout (and the hard deadline after it) were armed, and are gone.
    expect(armed).toBeGreaterThanOrEqual(2);
    expect([...live].filter((t) => t.hasRef())).toEqual([]);
  });
});
