import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ToolRun } from './run-tool.js';

/**
 * ZAP's home never comes from the scanned repository (VERDICT-17's surviving
 * mutant own-zap-home-from-target: a `zap.home` taken from the scan target,
 * whose `zap.sh` and Python scripts would then run the repository's code).
 *
 * A dev host has no /scan-target, so the repository is simulated as holding
 * EVERY file: while `plant.everything` is set, `existsSync` answers true for
 * any path under /scan-target/ (the real filesystem otherwise). ZAP must
 * still launch only the zap.sh and scripts of the install under
 * ZAP_TOOLS_DIR, and nothing it starts may name a path in the target.
 */

const plant = vi.hoisted(() => ({ everything: false }));
vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  const existsSync = (p: import('fs').PathLike) =>
    (plant.everything && typeof p === 'string' && p.startsWith('/scan-target/')) || actual.existsSync(p);
  return { ...actual, default: { ...actual, existsSync }, existsSync };
});
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));
const runToolMock = vi.hoisted(() => vi.fn());
vi.mock('./run-tool.js', () => ({ runTool: runToolMock }));
const spawnMock = vi.hoisted(() => vi.fn(() => ({ on: vi.fn(), unref: vi.fn() })));
vi.mock('child_process', async () => {
  const actual = await vi.importActual<typeof import('child_process')>('child_process');
  const { isArgvExecSpawn } = await import('./__fixtures__/spawn-from-execfile.js');
  const spawn = (file: string, args: string[], opts: unknown) =>
    isArgvExecSpawn(opts) ? actual.spawn(file, args, opts as import('child_process').SpawnOptions) : (spawnMock as (...a: unknown[]) => unknown)(file, args, opts);
  return { ...actual, spawn };
});

const REPORT = JSON.stringify({ '@version': '2.17.0', site: [{ '@name': 'http://target', alerts: [] }] });
const toolRun = (o: Partial<ToolRun> = {}): ToolRun =>
  ({ outcome: 'clean', success: true, stdout: '', stderr: '', code: 0, killed: false, signal: null, durationMs: 5, ...o });
const jobData = (): ScanJobData =>
  ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['zap'], targetUrl: 'http://target/' } as unknown as ScanJobData);

async function loadZap(tools: string) {
  vi.stubEnv('ZAP_TOOLS_DIR', tools);
  vi.resetModules();
  (await import('./spawn/chokepoint.js')).__testOnly.trustTestDir(tools);
  return import('./zap.js');
}

describe('zap: the ZAP that runs is the install, never one in the repository', () => {
  beforeEach(() => { runToolMock.mockReset(); spawnMock.mockClear(); });
  afterEach(() => { plant.everything = false; vi.unstubAllEnvs(); });

  it('with the repository holding every file (a .zap/zap.sh, zap-*.py ...), zap.sh and its scripts come from ZAP_TOOLS_DIR', async () => {
    const tools = mkdtempSync(path.join(tmpdir(), 'zap-home-target-'));
    const home = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(home);
    writeFileSync(path.join(home, 'zap.sh'), '#!/bin/sh\n');
    const { runZAP } = await loadZap(tools);
    runToolMock.mockImplementation(async (_a: string, _c: string, args: string[]) => {
      if (args.includes('-o')) { await writeFile(args[args.indexOf('-o') + 1], REPORT, 'utf-8'); return toolRun(); }
      if (args.some((a) => a.includes('/view/status/'))) return toolRun({ stdout: '{"status":"100"}' });
      return toolRun();
    });
    plant.everything = true;

    const result = await runZAP(jobData());

    // The daemon is the install's zap.sh, started through the chokepoint.
    expect(spawnMock).toHaveBeenCalledWith(path.join(home, 'zap.sh'), expect.arrayContaining(['-daemon']), expect.anything());
    // Nothing started names a path in the target: not the program, not an argument.
    const started = [
      ...(spawnMock.mock.calls as unknown as Array<[string, string[]]>).map((c) => [c[0], ...c[1]]),
      ...runToolMock.mock.calls.map((c) => [c[1] as string, ...(c[2] as string[])]),
    ].flat();
    expect(started.filter((a) => typeof a === 'string' && a.startsWith('/scan-target'))).toEqual([]);
    expect(result.success).toBe(true);
    // Control: the simulated repository really answers for a ZAP of its own.
    const { existsSync } = await import('fs');
    expect(existsSync('/scan-target/.zap/zap.sh')).toBe(true);
  });
});
