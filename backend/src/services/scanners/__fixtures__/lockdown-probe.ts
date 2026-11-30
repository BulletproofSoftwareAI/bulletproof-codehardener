/**
 * Test fixture (not shipped): run OUTSIDE the test runner (no VITEST, NODE_ENV
 * production), so the chokepoint installs its process-wide lockdown when it
 * loads. Each probe then reaches for a primitive directly, the way code that
 * escaped the static test would, and prints one line `PROBE <name> <outcome>`.
 * chokepoint.test.ts runs this file and asserts every outcome is `refused`
 * (and the controls `ok`).
 */
import * as cp from 'node:child_process';
import * as wt from 'node:worker_threads';
import vm from 'node:vm';
import cluster from 'node:cluster';
import { createRequire } from 'node:module';
import path from 'node:path';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';

const results: string[] = [];
const probe = (name: string, f: () => unknown) => {
  try {
    f();
    results.push(`PROBE ${name} ran`);
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    results.push(`PROBE ${name} ${code === 'TOOL_REFUSED' ? 'refused' : `threw:${String((e as Error).message).slice(0, 80)}`}`);
  }
};

async function main(): Promise<void> {
  // Loading the chokepoint (as the worker does) installs the lockdown.
  const c = await import('../spawn/chokepoint.js');
  results.push(`PROBE testMode ${c.__testOnly.testMode() ? 'yes' : 'no'}`);
  results.push(`PROBE lockdown ${c.__testOnly.lockdownInstalled() ? 'installed' : 'absent'}`);
  probe('child_process.execFileSync', () => cp.execFileSync('/bin/echo', ['x']));
  probe('child_process.spawn', () => cp.spawn('/bin/echo', ['x']));
  probe('child_process.exec', () => cp.exec('echo x'));
  probe('child_process.spawnSync', () => cp.spawnSync('/bin/echo', ['x']));
  probe('child_process.fork', () => cp.fork('/dev/null'));
  // The module object reached another way: require() of the builtin, and getBuiltinModule.
  const req = createRequire(__filename);
  probe('require(child_process).execSync', () => (req('child_process') as typeof cp).execSync('echo x'));
  probe('getBuiltinModule(child_process).spawnSync', () => (process as unknown as { getBuiltinModule(id: string): typeof cp }).getBuiltinModule('child_process').spawnSync('/bin/echo'));
  probe('worker_threads.Worker', () => new wt.Worker('process.exit(0)', { eval: true }));
  probe('cluster.fork', () => cluster.fork());
  probe('vm.runInNewContext', () => vm.runInNewContext('1 + 1'));
  probe('vm.Script', () => new vm.Script('1 + 1'));
  probe('process.binding', () => (process as unknown as { binding(n: string): unknown }).binding('spawn_wrap'));
  probe('process.dlopen', () => process.dlopen({ exports: {} } as never, '/tmp/x.node'));
  // The ChildProcess class: a process started with no module function (VERDICT-18 c01).
  probe('ChildProcess.prototype.spawn', () => (new cp.ChildProcess() as unknown as { spawn(o: object): unknown }).spawn({ file: '/bin/echo', args: ['echo', 'x'], stdio: 'ignore', envPairs: [] }));
  // A "reviewed dependency" at a path that only CONTAINS /node_modules/stripe/ or /node_modules/pino/ (VERDICT-18 c22, c23).
  const fake = mkdtempSync(path.join(tmpdir(), 'ch-fake-deps-'));
  for (const pkg of ['stripe', 'pino']) mkdirSync(path.join(fake, 'node_modules', pkg), { recursive: true });
  writeFileSync(path.join(fake, 'node_modules', 'stripe', 'index.js'), "module.exports = () => require('child_process').execFileSync('/bin/echo', ['x']);\n");
  writeFileSync(path.join(fake, 'node_modules', 'pino', 'w.js'), 'module.exports = 1;\n');
  probe('fakeDependency.stripe', () => (req(path.join(fake, 'node_modules', 'stripe', 'index.js')) as () => unknown)());
  probe('fakeDependency.pinoWorker', () => new wt.Worker(path.join(fake, 'node_modules', 'pino', 'w.js')));
  // Control: the application's own thread-stream worker (pino's transport) is admitted.
  probe('ownDependency.threadStreamWorker', () => {
    const w = new wt.Worker(req.resolve('thread-stream/lib/worker.js'), { workerData: {}, stdout: true, stderr: true });
    w.on('error', () => { /* it expects a real transport's data */ });
    void w.terminate();
    return 'started';
  });
  // Re-defining a guarded primitive fails: the lockdown properties are not writable or configurable.
  probe('redefine child_process.spawn', () => {
    Object.defineProperty(cp, 'spawn', { value: () => null });
    if ((cp.spawn as unknown as () => null)() === null) throw new Error('redefined');
  });
  // A start through the chokepoint from a file that is not the adapter's: refused (caller check is always on here).
  probe('startTool from a foreign file', () => c.startTool('trivy', 'trivy', ['--version'], { env: {} }));
  // The test-only hooks refuse outside the test runner: no adapter, trusted directory or stand-in target can be added.
  probe('testOnly.registerTestAdapter', () => c.__testOnly.registerTestAdapter('probe-any', '*', { anyRoot: true }));
  probe('testOnly.trustTestDir', () => c.__testOnly.trustTestDir('/tmp'));
  probe('testOnly.treatAsTarget', () => c.__testOnly.treatAsTarget('/tmp'));
  probe('testOnly.refuseAs', () => c.__testOnly.refuseAs('(lockdown)', 'x', 'y'));
  // Control: an ordinary module still loads and runs.
  probe('control path.join', () => path.join('a', 'b'));
  process.stdout.write(`${results.join('\n')}\n`);
}

void main().then(() => process.exit(0), (e) => { process.stdout.write(`PROBE fatal ${String(e)}\n`); process.exit(1); });
