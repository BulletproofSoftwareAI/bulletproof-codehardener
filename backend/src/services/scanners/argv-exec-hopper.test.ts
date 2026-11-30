/**
 * The end-of-run sweep against a REAL pid hopper (Linux only: it needs /proc
 * and python3; the scanner image and CI are Linux).
 *
 * A run starts a setsid process that keeps the run tag and, in a loop, forks
 * its successor and exits: by the time its pid is signalled, the process lives
 * under another pid. The independent check measured it outliving the old
 * single-pass sweep in 8 of 10 runs. Here the sweep
 * must leave no survivor, in every trial, also when every successor starts a
 * new session (so no process group holds them all).
 *
 * Liveness is a heartbeat file the hopper rewrites every 20 generations; each
 * hopper also exits once its trial's stop file exists, so a survivor (a
 * failing test, a mutant) does not outlive the test.
 *
 * Run it under an init that reaps orphans, as the scanner image does (tini;
 * `docker run --init`). Without one, every generation the hopper leaves stays
 * a zombie, /proc fills with them, and the sweep, which is bounded by
 * SWEEP_MAX_MS, gets through too few passes: measured in a container with no
 * init, 10 of 10 hoppers survived.
 *
 * It must also hold with hundreds of processes visible (a CI runner; `docker
 * run --pid=host`): there the listing of /proc is stale before it is read, and
 * only `chaseTagged` finds the hopper. Measured without it: 5 of 5 survived.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, writeFileSync, statSync, existsSync, readdirSync, readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execShell } from './argv-exec.js';

const linux = existsSync('/proc/self/environ');
const python = linux && spawnSync('python3', ['-c', 'pass']).status === 0;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let dir: string;
const stops: string[] = [];
beforeAll(() => { dir = mkdtempSync(path.join(tmpdir(), 'argv-hopper-')); });
afterAll(async () => { for (const s of stops) writeFileSync(s, ''); await sleep(200); });

const TRIALS = 5;
const VARIANTS: Array<[string, string]> = [
  ['no sleep', ''],
  ['every successor in a new session', 'os.setsid()'],
];

/** One trial: true if the hopper is still beating 1 s after its run returned. */
async function trial(id: string, child: string): Promise<boolean> {
  const hb = path.join(dir, `hb-${id}`);
  const stop = path.join(dir, `stop-${id}`);
  stops.push(stop);
  const py = path.join(dir, `hop-${id}.py`);
  writeFileSync(py, [
    'import os, time',
    'end = time.time() + 20',
    'n = 0',
    'while time.time() < end:',
    '    if os.fork(): os._exit(0)',
    `    ${child || 'pass'}`,
    '    n += 1',
    '    if n % 20 == 0:',
    `        if os.path.exists(${JSON.stringify(stop)}): os._exit(0)`,
    `        open(${JSON.stringify(hb)}, 'w').write(str(n))`,
    '',
  ].join('\n'));
  await execShell('test-any', `setsid python3 ${py} > /dev/null 2>&1 < /dev/null & sleep 0.3; exit 0`);
  await sleep(1000);
  let beating = false;
  try { beating = Date.now() - statSync(hb).mtimeMs < 300; } catch { /* never wrote */ }
  writeFileSync(stop, '');
  if (beating) await sleep(300);
  return beating;
}

describe.skipIf(!python)('the sweep kills a pid hopper that keeps its run tag', () => {
  it.each(VARIANTS)('%s: no survivor in any trial', async (name, child) => {
    let survived = 0;
    for (let i = 0; i < TRIALS; i++) if (await trial(`${name.replace(/\W/g, '')}-${i}`, child)) survived++;
    expect(survived, `${survived}/${TRIALS} hoppers outlived their run`).toBe(0);
  }, 60000);

  it('an untagged process (env -i) in the group of a live tagged process is killed with that group', async () => {
    const pidFile = path.join(dir, 'envi-child.pid');
    // A setsid shell keeps the tag and stays alive; its child clears its environment
    // (so /proc shows no tag) and stays in the shell's process group.
    await execShell('test-any', `setsid sh -c 'env -i sleep 30 & echo $! > ${pidFile}; wait' > /dev/null 2>&1 < /dev/null & sleep 0.3; exit 0`);
    const child = Number(readFileSync(pidFile, 'utf8').trim());
    expect(child).toBeGreaterThan(1);
    let alive = true;
    for (let i = 0; i < 40 && alive; i++) {
      // Running or gone: a zombie (Z) is dead, waiting for its parent.
      try { alive = !/\) Z /.test(readFileSync(`/proc/${child}/stat`, 'utf8')); } catch { alive = false; }
      if (alive) await sleep(25);
    }
    if (alive) { try { process.kill(child, 'SIGKILL'); } catch { /* gone */ } }
    expect(alive).toBe(false);
  }, 20000);

  it('leaves no process of its own behind', () => {
    // Every hopper of this file was either swept or told to stop.
    const mine = readdirSync('/proc').filter((p) => /^\d+$/.test(p)).filter((p) => {
      try { return spawnSync('cat', [`/proc/${p}/cmdline`]).stdout.toString().includes(dir); } catch { return false; }
    });
    expect(mine).toEqual([]);
  });
});
