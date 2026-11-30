/**
 * The pipeline's per-scanner limit for pytest follows the project's pytest step limit (owner ruling
 * 2026-11-29, scanner-failures decision 6): the step's limit + 120 s, never below SCANNER_TIMEOUT_MS.
 * Every other scanner keeps SCANNER_TIMEOUT_MS. `runScanPipeline` runs for real; its I/O edges and
 * the two scanners are mocked, and the delay of each scanner's timeout race is read off setTimeout.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const state = vi.hoisted(() => ({
  log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

vi.mock('../../utils/logger.js', () => ({ createLogger: () => state.log, logger: state.log }));
vi.mock('../../config/env.js', () => ({
  env: { SCANNER_TIMEOUT_MS: 5000, SCANNER_MAX_CONCURRENT: 5, LLM_SCAN_MAX_TOTAL_TOKENS: 2000000 },
  llmVerifyEnabled: false,
}));
vi.mock('../../db/client.js', () => ({ db: { execute: vi.fn().mockResolvedValue({ rows: [{ repo_url: '' }] }) } }));
vi.mock('drizzle-orm', () => ({ sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }) }));
vi.mock('./scan-target-files.js', () => ({
  FILE_INVENTORY_LIMIT: 50000,
  enumerateScanTargetFiles: vi.fn().mockResolvedValue({ paths: ['/scan-target/a.py'], status: 'ok' }),
  sanitizeScanPath: (p: string) => p,
  inventoryLeftOut: vi.fn().mockResolvedValue([]),
}));
vi.mock('./code-analysis.js', () => ({ runCodeAnalysis: vi.fn().mockResolvedValue(null) }));
vi.mock('./detect-context.js', () => ({
  detectProjectContext: vi.fn().mockResolvedValue({
    openapi: [], postmanCollections: [], pactContracts: [],
    dockerComposeFile: null, dockerfile: null, detectedFramework: null, suggestedDevPort: null,
  }),
}));
vi.mock('./smart-selection.js', () => ({ augmentScannersWithContext: (base: string[]) => base }));
vi.mock('./target-health.js', () => ({ checkTargetHealth: vi.fn(), probeTarget: vi.fn() }));
vi.mock('./scanner-registry.js', () => ({ getScannerAuditMeta: () => ({ checksPerformed: [], scanScope: '' }) }));
vi.mock('./pytest.js', async (orig) => ({ ...(await orig<typeof import('./pytest.js')>()), runPytest: vi.fn() }));
vi.mock('./gitleaks.js', () => ({ runGitleaks: vi.fn() }));

import { runScanPipeline, scannerTimeoutMs } from './pipeline.js';
import { runPytest } from './pytest.js';
import { runGitleaks } from './gitleaks.js';

const clean = (scanner: string): ScannerResult => ({ scanner, success: true, findings: [], duration: 1, rawOutput: 'ran' });
const job = (extra: Partial<ScanJobData> = {}): ScanJobData => ({
  scanId: 'scan-pytest-limit', projectId: 'proj-pytest-limit', profile: 'quick', scanners: ['pytest', 'gitleaks'], ...extra,
} as ScanJobData);

/** Every setTimeout delay armed while the pipeline ran, per run. */
let armed: number[];
let spy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  armed = [];
  const real = globalThis.setTimeout;
  spy = vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number, ...a: unknown[]) => {
    armed.push(ms ?? 0);
    return real(fn, ms, ...a);
  }) as typeof setTimeout);
  vi.mocked(runPytest).mockReset().mockResolvedValue(clean('pytest'));
  vi.mocked(runGitleaks).mockReset().mockResolvedValue(clean('gitleaks'));
});
afterEach(() => spy.mockRestore());

/** The delays armed by a pipeline run of each scanner alone. */
async function racedDelays(j: ScanJobData): Promise<Record<string, number[]>> {
  const out: Record<string, number[]> = {};
  for (const s of ['pytest', 'gitleaks']) {
    armed = [];
    const { scannerResults } = await runScanPipeline({ ...j, scanners: [s] });
    expect(scannerResults.map((r) => r.scanner)).toContain(s);
    out[s] = armed;
  }
  expect(runPytest).toHaveBeenCalledTimes(1);
  expect(runGitleaks).toHaveBeenCalledTimes(1);
  return out;
}

describe('decision 6: the pipeline\'s limit for pytest', () => {
  it('the project sets 1500 s: pytest\'s race is 1620 s; gitleaks keeps SCANNER_TIMEOUT_MS', async () => {
    const d = await racedDelays(job({ pytestTimeoutSeconds: 1500 }));
    expect(d.pytest).toContain(1_620_000);
    expect(d.gitleaks).toContain(5000);
    expect(d.gitleaks).not.toContain(1_620_000);
  });

  it('no setting: pytest\'s race is 600 s + 120 s, not the base 5 s it was before (SCANNER_TIMEOUT_MS here is 5000)', async () => {
    const d = await racedDelays(job());
    expect(d.pytest).toContain(720_000);
    expect(d.pytest).not.toContain(5000);
  });

  it('scannerTimeoutMs: only pytest follows the setting', () => {
    expect(scannerTimeoutMs('pytest', { pytestTimeoutSeconds: 900 }, 720_000)).toBe(1_020_000);
    expect(scannerTimeoutMs('pytest', {}, 720_000)).toBe(720_000);
    expect(scannerTimeoutMs('pytest', { pytestTimeoutSeconds: 900 }, 2_000_000)).toBe(2_000_000);
    expect(scannerTimeoutMs('hypothesis', { pytestTimeoutSeconds: 1800 }, 720_000)).toBe(720_000);
    expect(scannerTimeoutMs('mutmut', { pytestTimeoutSeconds: 1800 }, 720_000)).toBe(720_000);
  });
});
