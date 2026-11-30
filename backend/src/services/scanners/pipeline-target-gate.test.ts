/**
 * The pipeline's target probe gates the scanners whose only input is the target
 * URL. It used to compute a reachability value that nothing read, so every DAST
 * scanner ran against a dead target (ffuf and sqlmap then came back covered with
 * 0 findings). Now: target does not answer -> those scanners are a
 * `target_unreachable` gap and are never started; scanners that read the repo
 * still run; a target that answers (any HTTP status) runs them as before.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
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
  enumerateScanTargetFiles: vi.fn().mockResolvedValue({ paths: ['/scan-target/a.ts'], status: 'ok' }),
  sanitizeScanPath: (p: string) => p,
  // The inventory's left-out listing (a second `find`); nothing to list in this fixture.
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
vi.mock('./ffuf.js', () => ({ runFfuf: vi.fn() }));
vi.mock('./sqlmap.js', () => ({ runSqlmap: vi.fn() }));
vi.mock('./gitleaks.js', () => ({ runGitleaks: vi.fn() }));

import { runScanPipeline, TARGET_URL_ONLY_SCANNERS } from './pipeline.js';
import { probeTarget } from './target-health.js';
import { runFfuf } from './ffuf.js';
import { runSqlmap } from './sqlmap.js';
import { runGitleaks } from './gitleaks.js';

const clean = (scanner: string): ScannerResult => ({ scanner, success: true, findings: [], duration: 1, rawOutput: 'ran' });

const job = (targetUrl?: string): ScanJobData => ({
  scanId: 'scan-gate-1', projectId: 'proj-gate-1', profile: 'quick',
  scanners: ['ffuf', 'sqlmap', 'gitleaks'], ...(targetUrl ? { targetUrl } : {}),
} as ScanJobData);

const byName = (rs: ScannerResult[], n: string) => rs.find((r) => r.scanner === n)!;

beforeEach(() => {
  vi.mocked(runFfuf).mockReset().mockResolvedValue(clean('ffuf'));
  vi.mocked(runSqlmap).mockReset().mockResolvedValue(clean('sqlmap'));
  vi.mocked(runGitleaks).mockReset().mockResolvedValue(clean('gitleaks'));
  vi.mocked(probeTarget).mockReset();
});

describe('pipeline target gate', () => {
  it('target does not answer: URL-only scanners are target_unreachable and never started; repo scanners still run', async () => {
    vi.mocked(probeTarget).mockResolvedValue({ answered: false, error: 'ECONNREFUSED' });
    const { scannerResults } = await runScanPipeline(job('http://127.0.0.1:9/'));
    for (const s of ['ffuf', 'sqlmap']) {
      const r = byName(scannerResults, s);
      expect(r.skipped).toBe(true);
      expect(r.skipReason).toBe('target_unreachable');
      expect(r.skipHint).toContain('ECONNREFUSED');
      expect(r.findings).toHaveLength(0);
    }
    expect(runFfuf).not.toHaveBeenCalled();
    expect(runSqlmap).not.toHaveBeenCalled();
    expect(runGitleaks).toHaveBeenCalledTimes(1);
    expect(byName(scannerResults, 'gitleaks').skipped).toBeFalsy();
  });

  it('target answers (even 404): URL-only scanners run', async () => {
    vi.mocked(probeTarget).mockResolvedValue({ answered: true, status: 404 });
    const { scannerResults } = await runScanPipeline(job('http://127.0.0.1:8080/'));
    expect(runFfuf).toHaveBeenCalledTimes(1);
    expect(runSqlmap).toHaveBeenCalledTimes(1);
    expect(byName(scannerResults, 'ffuf').skipReason).toBeUndefined();
  });

  it('no target URL: no probe, and the scanners keep their own no_target_url handling', async () => {
    const { scannerResults } = await runScanPipeline(job());
    expect(probeTarget).not.toHaveBeenCalled();
    expect(runFfuf).toHaveBeenCalledTimes(1);
    expect(byName(scannerResults, 'ffuf').skipReason).toBeUndefined();
  });

  it('the URL-only set is the DAST scanners that test nothing but the target URL', () => {
    expect([...TARGET_URL_ONLY_SCANNERS].sort()).toEqual(['axe-core', 'dalfox', 'ffuf', 'nuclei', 'pa11y', 'restler', 'sqlmap', 'zap']);
  });
});
