import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

/**
 * REQ-SB-SEC-073 — two data-quality bugs surfaced by the self-scan.
 *
 * 1. `schemathesis` returns `skipped: true` with NO `skipReason` on two of its
 *    three skip paths (empty spec, unreadable spec). A skip with no reason is
 *    invisible to every `skipReason` aggregation and to the Scanner Coverage UI
 *    — the operator sees "skipped" and cannot tell whether the repo has no API
 *    or the spec on disk is broken. `classifyCoverage` already fail-closes it
 *    to a gap, so the SCORE is right; what is missing is the diagnosis.
 *
 * 2. `typos` reads `entry.corrections.length` on every parsed record. Only
 *    `typo` records carry `corrections` — `binary_file` / `file_type` records
 *    do not — so a repo containing a single binary file threw a TypeError that
 *    the outer catch reported as `success: false`. The scanner failed on a data
 *    shape, not on config, and the coverage assessment then counted a healthy
 *    run as an errored analyzer.
 */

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

const execMock = vi.hoisted(() => vi.fn());
const readFileMock = vi.hoisted(() => vi.fn());
const existsSyncMock = vi.hoisted(() => vi.fn());

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  // typos and schemathesis run as argv (no shell): execMock sees the argv joined.
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    const result = execMock([file, ...args].join(' '));
    cb(null, result ?? '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  },
  execSync: vi.fn(() => ''),
  spawn: vi.fn(),
}));

vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return { ...actual, existsSync: (p: string) => existsSyncMock(p) };
});

vi.mock('fs/promises', async () => {
  const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
  return { ...actual, readFile: (...a: unknown[]) => readFileMock(...a) };
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

beforeEach(() => {
  vi.clearAllMocks();
  execMock.mockReturnValue('');
  existsSyncMock.mockReturnValue(false);
  readFileMock.mockRejectedValue(new Error('ENOENT'));
});

describe('REQ-SB-SEC-073 — schemathesis skips must always name a reason', () => {
  it('reports a skipReason when the spec file is present but EMPTY', async () => {
    // A spec exists on disk, so we get past the no_api_spec branch...
    existsSyncMock.mockImplementation((p: string) => p.endsWith('openapi.yaml'));
    // ...but it is zero-length.
    readFileMock.mockResolvedValue('   \n  ');

    const { runSchemathesis } = await import('./schemathesis.js');
    const result = await runSchemathesis(makeJobData());

    expect(result.scanner).toBe('schemathesis');
    expect(result.skipped).toBe(true);
    // The bug: skipReason was undefined here, so the skip was unattributable.
    expect(result.skipReason).toBeTruthy();
    expect(result.skipReason).toBe('empty_api_spec');
    expect(result.skipHint).toBeTruthy();
    expect(result.findings).toEqual([]);
  });

  it('reports a skipReason when the spec file cannot be READ', async () => {
    existsSyncMock.mockImplementation((p: string) => p.endsWith('openapi.yaml'));
    readFileMock.mockRejectedValue(new Error('EACCES: permission denied'));

    const { runSchemathesis } = await import('./schemathesis.js');
    const result = await runSchemathesis(makeJobData());

    expect(result.scanner).toBe('schemathesis');
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBeTruthy();
    expect(result.skipReason).toBe('unreadable_api_spec');
    expect(result.skipHint).toBeTruthy();
    expect(result.findings).toEqual([]);
  });

  it('still reports no_api_spec when there is genuinely no spec', async () => {
    existsSyncMock.mockReturnValue(false);
    const { runSchemathesis } = await import('./schemathesis.js');
    const result = await runSchemathesis(makeJobData());

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_api_spec');
  });
});

describe('REQ-SB-SEC-073 — the new schemathesis reasons are GAPS, not not-applicable', () => {
  it('classifies empty_api_spec and unreadable_api_spec as coverage gaps', async () => {
    const { calculateQualityScore } = await import('../assurance/quality-score.js');
    const clean = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

    for (const reason of ['empty_api_spec', 'unreadable_api_spec']) {
      const result = calculateQualityScore(clean, undefined, [
        { scanner: 'schemathesis', success: true, skipped: true, skipReason: reason, error: null },
      ]);

      const gap = result.coverage.gaps.find((g) => g.scanner === 'schemathesis');
      expect(gap, `${reason} must produce a gap`).toBeDefined();
      expect(gap!.reason).toBe(reason);
      // 'gap' (explicitly listed), not 'ambiguous' (fail-closed catch-all) —
      // the classification must be deliberate, not accidental.
      expect(gap!.kind, `${reason} must be an explicit gap`).toBe('gap');
      // And a gap must still make 1000 unreachable.
      expect(result.score).toBeLessThan(1000);
    }
  });
});

describe('REQ-SB-SEC-073 — typos must not fail on non-typo records', () => {
  // Real `typos --format json` output: one JSON object per line, several record
  // types. Only `typo` records carry `corrections`.
  const BINARY_RECORD = JSON.stringify({ type: 'binary_file', path: './logo.png' });
  const FILE_TYPE_RECORD = JSON.stringify({ type: 'file_type', path: './a.bin', file_type: 'Binary' });
  const TYPO_RECORD = JSON.stringify({
    type: 'typo',
    path: './src/app.ts',
    line_num: 12,
    byte_offset: 4,
    typo: 'recieve',
    corrections: ['receive'],
    context: { kind: 'identifier', data: 'const recieve = 1' },
  });

  it('does not fail when output contains ONLY non-typo records', async () => {
    execMock.mockReturnValue(`${BINARY_RECORD}\n${FILE_TYPE_RECORD}\n`);

    const { runTypos } = await import('./typos.js');
    const result = await runTypos(makeJobData());

    // The bug: TypeError on `undefined.length` -> caught -> success: false.
    expect(result.success).toBe(true);
    expect(result.error).toBeUndefined();
    expect(result.findings).toEqual([]);
  });

  it('still reports real typos when mixed with non-typo records', async () => {
    execMock.mockReturnValue(`${BINARY_RECORD}\n${TYPO_RECORD}\n${FILE_TYPE_RECORD}\n`);

    const { runTypos } = await import('./typos.js');
    const result = await runTypos(makeJobData());

    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].title).toContain('recieve');
    expect(result.findings[0].title).toContain('receive');
    expect(result.findings[0].filePath).toBe('src/app.ts');
    expect(result.findings[0].lineNumber).toBe(12);
  });

  it('tolerates a typo record with a missing corrections array', async () => {
    const MALFORMED = JSON.stringify({ type: 'typo', path: './x.ts', line_num: 1, typo: 'teh' });
    execMock.mockReturnValue(`${MALFORMED}\n${TYPO_RECORD}\n`);

    const { runTypos } = await import('./typos.js');
    const result = await runTypos(makeJobData());

    expect(result.success).toBe(true);
    // The malformed record is dropped rather than crashing the whole scanner;
    // the well-formed one still lands.
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].title).toContain('recieve');
  });
});
