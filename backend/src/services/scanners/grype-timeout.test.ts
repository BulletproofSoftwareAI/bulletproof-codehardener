import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

/**
 * Every `grype` exec must be time-bounded.
 *
 * Found by running a real comprehensive scan, not by reading code: grype came
 * back `success: false` with the bare message "Scanner timeout". The filesystem
 * exec carried `maxBuffer` but no `timeout`, while its sibling image exec set
 * one — so a slow run was killed by the pipeline's SCANNER_TIMEOUT_MS with
 * nothing naming grype or what it was doing.
 *
 * grype itself measured 21s warm on a real target, so the slow path is not the
 * scan: it is grype UPDATING ITS VULNERABILITY DB on a cold container, which is
 * network-bound and unbounded by nature. That is exactly the case a timeout
 * exists for.
 *
 * This asserts the bound behaviourally — the options actually handed to exec —
 * rather than grepping the source, so a refactor that keeps the text but drops
 * the option still fails.
 */

const execCalls = vi.hoisted(() => [] as Array<{ cmd: string; opts: Record<string, unknown> }>);

vi.mock('child_process', async () => {
  const actual = await vi.importActual<typeof import('child_process')>('child_process');
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    ...actual,
    default: actual,
    exec: (cmd: string, opts: unknown, cb?: Function) => {
      const callback = typeof opts === 'function' ? (opts as Function) : cb;
      execCalls.push({ cmd, opts: (typeof opts === 'object' && opts ? opts : {}) as Record<string, unknown> });
      // Empty stdout: we are asserting on HOW it was invoked, not on parsing.
      if (callback) callback(null, { stdout: '', stderr: '' });
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    },
    // The image scan runs shell-free through `argv-exec.ts` (execFile + argv).
    // Recorded in the same `cmd` shape so the bound assertions below cover it.
    execFile: (file: string, args: unknown, opts: unknown, cb?: Function) => {
      const callback = [args, opts, cb].find((a) => typeof a === 'function') as Function | undefined;
      const argv = Array.isArray(args) ? (args as string[]) : [];
      execCalls.push({ cmd: [file, ...argv].join(' '), opts: (typeof opts === 'object' && opts ? opts : {}) as Record<string, unknown> });
      if (callback) callback(null, '', '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    },
  });
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
// These tests exercise the TOOL path, i.e. the tool is installed (the opt-in
// scanner-extended image). The default image, where it is absent, is pinned by
// extended-image.test.ts.
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

function makeJobData(overrides: Partial<ScanJobData> = {}): ScanJobData {
  return {
    scanId: 'test-scan',
    projectId: 'test-project',
    userId: 'test-user',
    profile: 'comprehensive',
    branch: 'main',
    scanners: [],
    ...overrides,
  } as ScanJobData;
}

/** The pipeline's own cap (env.ts SCANNER_TIMEOUT_MS). A scanner bound at or above this is not a bound at all. */
const PIPELINE_SCANNER_TIMEOUT_MS = 720_000;

beforeEach(() => {
  execCalls.length = 0;
  vi.clearAllMocks();
});

describe('grype execs are time-bounded', () => {
  it('bounds the filesystem scan', async () => {
    const { runGrype } = await import('./grype.js');
    await runGrype(makeJobData());

    const fsCall = execCalls.find((c) => c.cmd.includes('grype dir:/scan-target'));
    expect(fsCall, 'expected a filesystem grype exec').toBeDefined();
    expect(fsCall!.opts.timeout, 'filesystem scan must set a timeout').toBeTypeOf('number');
    expect(fsCall!.opts.timeout as number).toBeGreaterThan(0);
  });

  it('keeps that bound BELOW the pipeline cap so the failure is attributable', async () => {
    const { runGrype } = await import('./grype.js');
    await runGrype(makeJobData());

    const fsCall = execCalls.find((c) => c.cmd.includes('grype dir:/scan-target'))!;
    // At or above the pipeline cap, the generic killer wins the race and the
    // operator gets "Scanner timeout" with nothing naming grype — the exact
    // failure this test was written after.
    expect(fsCall.opts.timeout as number).toBeLessThan(PIPELINE_SCANNER_TIMEOUT_MS);
  });

  it('bounds the image scan too, when a container image is configured', async () => {
    const { runGrype } = await import('./grype.js');
    await runGrype(makeJobData({ containerImage: 'alpine:3.20' } as Partial<ScanJobData>));

    const imgCall = execCalls.find((c) => c.cmd.includes('grype alpine:3.20'));
    expect(imgCall, 'expected an image grype exec').toBeDefined();
    expect(imgCall!.opts.timeout as number).toBeGreaterThan(0);
    expect(imgCall!.opts.timeout as number).toBeLessThan(PIPELINE_SCANNER_TIMEOUT_MS);
  });

  it('EVERY grype exec is bounded — no unbounded sibling can be added back', async () => {
    const { runGrype } = await import('./grype.js');
    await runGrype(makeJobData({ containerImage: 'alpine:3.20' } as Partial<ScanJobData>));

    const grypeCalls = execCalls.filter((c) => c.cmd.includes('grype '));
    expect(grypeCalls.length).toBeGreaterThan(0);
    for (const call of grypeCalls) {
      expect(
        call.opts.timeout,
        `unbounded grype exec: ${call.cmd.slice(0, 70)}`
      ).toBeTypeOf('number');
    }
  });
});
