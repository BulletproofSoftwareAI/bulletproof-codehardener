import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../../services/queue/scan.queue.js';

// Minimal ScanJobData with NO DAST context — simulates pre-maximization behavior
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

// Mock child_process to return empty stdout for discovery commands (simulates no files found)
vi.mock('child_process', async () => {
  const mockExec = vi.fn((_cmd: string, _opts: unknown, cb?: Function) => {
    // Support both (cmd, cb) and (cmd, opts, cb) signatures
    const callback = typeof _opts === 'function' ? _opts : cb;
    if (callback) {
      callback(null, { stdout: '', stderr: '' });
    }
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  });
  // REQ-SB-078. `execFile` must be exported even though no test here reaches a
  // subprocess: `utils/execFileNoThrow.ts` calls `promisify(execFile)` at MODULE
  // LOAD, so a mock without this export throws while importing any converted
  // scanner, before its skip branch is ever evaluated.
  //
  // The `promisify.custom` symbol is what makes the promisified form resolve
  // `{ stdout, stderr }`. Node's real `execFile` defines it; a bare `vi.fn()`
  // does not, and `promisify` would then resolve the first callback value alone
  // — so a future test that DOES reach a subprocess would destructure `undefined`
  // and read as a tool producing nothing, which is the failure mode this whole
  // increment exists to remove.
  const mockExecFile = Object.assign(
    vi.fn((_cmd: string, _args: unknown, _opts: unknown, cb?: Function) => {
      const callback = [_args, _opts, cb].find((a) => typeof a === 'function') as Function | undefined;
      if (callback) callback(null, '', '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }),
    { [Symbol.for('nodejs.util.promisify.custom')]: async () => ({ stdout: '', stderr: '' }) },
  );
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    exec: mockExec,
    execFile: mockExecFile,
    execSync: vi.fn(() => ''),
    spawn: vi.fn(),
  });
});

// Mock fs to return false for existsSync (no spec files found on disk)
vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    existsSync: vi.fn(() => false),
  };
});

// Mock fs/promises readFile to return empty
vi.mock('fs/promises', async () => {
  const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
  return {
    ...actual,
    readFile: vi.fn().mockRejectedValue(new Error('ENOENT: no such file or directory')),
  };
});

// Mock logger to suppress output during tests
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

// Mock glob (used by detect-context)
vi.mock('glob', () => ({
  glob: vi.fn().mockResolvedValue([]),
}));

beforeEach(() => {
  vi.clearAllMocks();
  // INC-D R3. `llm-vuln-scan` is in the completeness table below, and its skip
  // reason depends on `llmVerifyEnabled`, which is `!!ANTHROPIC_API_KEY ||
  // !!CLAUDE_BRIDGE_URL`. Without this the entry would pass in CI (both unset) and
  // FLAKE for any developer who exports either — an environment-dependent test is
  // worse than no test. Stubbed empty here, before the dynamic `import()` in the
  // table below first evaluates config/env.js, so the module-level const is
  // computed against the stubbed values. `vi.unstubAllEnvs` is configured globally
  // by vitest's `unstubEnvs` default per-test cleanup.
  //
  // BOTH ARE STUBBED TO `undefined` (which DELETES the var), NOT to `''`. Stubbing
  // `CLAUDE_BRIDGE_URL=''` fails its zod schema — it is
  // `.regex(/^https?:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/)`, a bare-origin check — and
  // env.ts exits the process on a validation failure, which surfaces in vitest as
  // `Error: process.exit unexpectedly called with "1"`. Measured, not guessed.
  vi.stubEnv('ANTHROPIC_API_KEY', undefined);
  vi.stubEnv('CLAUDE_BRIDGE_URL', undefined);
});

describe('Scanner skip reasons — DAST scanners', () => {
  it('ZAP returns no_target_url when no targetUrl', async () => {
    const { runZAP } = await import('./zap.js');
    const result = await runZAP(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.skipHint).toBeTruthy();
    expect(result.scanner).toBe('zap');
    expect(result.findings).toEqual([]);
  });

  it('Nuclei returns no_target_url when no targetUrl', async () => {
    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.skipHint).toBeTruthy();
    expect(result.scanner).toBe('nuclei');
    expect(result.findings).toEqual([]);
  });

  it('Pa11y returns no_target_url when no targetUrl or config', async () => {
    const { runPa11y } = await import('./pa11y.js');
    const result = await runPa11y(makeJobData());
    // Pa11y checks for targetUrl OR pa11y config. With mocked exec returning empty,
    // the config check returns "missing", so it should skip with no_target_url.
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.scanner).toBe('pa11y');
  });
});

describe('Scanner skip reasons — API testing scanners', () => {
  it('Newman returns no_postman_collection when none detected', async () => {
    const { runNewman } = await import('./newman.js');
    const result = await runNewman(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_postman_collection');
    expect(result.scanner).toBe('newman');
    expect(result.findings).toEqual([]);
  });

  it('Spectral returns no_api_spec when no OpenAPI spec', async () => {
    const { runSpectral } = await import('./spectral.js');
    const result = await runSpectral(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_api_spec');
    expect(result.scanner).toBe('spectral');
    expect(result.findings).toEqual([]);
  });

  it('Schemathesis returns no_api_spec when no OpenAPI spec', async () => {
    const { runSchemathesis } = await import('./schemathesis.js');
    const result = await runSchemathesis(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_api_spec');
    expect(result.scanner).toBe('schemathesis');
    expect(result.findings).toEqual([]);
  });

  it('RESTler returns no_api_spec when no OpenAPI spec', async () => {
    const { runRESTler } = await import('./restler.js');
    const result = await runRESTler(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_api_spec');
    expect(result.scanner).toBe('restler');
    expect(result.findings).toEqual([]);
  });

  it('Pact returns no_pact_contracts when none detected', async () => {
    const { runPact } = await import('./pact.js');
    const result = await runPact(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_pact_contracts');
    expect(result.scanner).toBe('pact');
    expect(result.findings).toEqual([]);
  });
});

describe('Scanner skip reasons — Container scanners', () => {
  it('Cosign returns no_container_image when no image', async () => {
    const { runCosign } = await import('./cosign.js');
    const result = await runCosign(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_container_image');
    expect(result.scanner).toBe('cosign');
    expect(result.findings).toEqual([]);
  });

  it('Dockle returns no_container_image when no image and no Dockerfiles', async () => {
    const { runDockle } = await import('./dockle.js');
    const result = await runDockle(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_container_image');
    expect(result.scanner).toBe('dockle');
    expect(result.findings).toEqual([]);
  });
});

describe('Scanner skip reasons — Load testing scanners', () => {
  it('Locust returns no_target_url when no targetUrl', async () => {
    const { runLocust } = await import('./locust.js');
    const result = await runLocust(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.scanner).toBe('locust');
  });

  it('Artillery returns no_target_url when no targetUrl', async () => {
    const { runArtillery } = await import('./artillery.js');
    const result = await runArtillery(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.scanner).toBe('artillery');
  });

  it('Gatling returns no_target_url when no targetUrl', async () => {
    const { runGatling } = await import('./gatling.js');
    const result = await runGatling(makeJobData());
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.scanner).toBe('gatling');
  });
});

// Verify every skip result from scanners that skip cleanly has required fields
describe('Scanner skip reasons — field completeness', () => {
  const scannerTests: Array<{
    name: string;
    module: string;
    exportName: string;
    expectedReason: string;
  }> = [
    { name: 'zap', module: './zap.js', exportName: 'runZAP', expectedReason: 'no_target_url' },
    { name: 'nuclei', module: './nuclei.js', exportName: 'runNuclei', expectedReason: 'no_target_url' },
    { name: 'cosign', module: './cosign.js', exportName: 'runCosign', expectedReason: 'no_container_image' },
    { name: 'spectral', module: './spectral.js', exportName: 'runSpectral', expectedReason: 'no_api_spec' },
    { name: 'schemathesis', module: './schemathesis.js', exportName: 'runSchemathesis', expectedReason: 'no_api_spec' },
    { name: 'locust', module: './locust.js', exportName: 'runLocust', expectedReason: 'no_target_url' },
    { name: 'artillery', module: './artillery.js', exportName: 'runArtillery', expectedReason: 'no_target_url' },
    { name: 'gatling', module: './gatling.js', exportName: 'runGatling', expectedReason: 'no_target_url' },
    // INC-D R3: llm-vuln-scan emits skips like any other scanner and belongs under
    // the same uniform schema enforcement. It was omitted in the first pass over
    // flake concerns; the stubEnv in beforeEach removes that objection.
    { name: 'llm-vuln-scan', module: './llm-vuln-scan.js', exportName: 'runLlmVulnScan', expectedReason: 'no_llm_api_key' },
  ];

  for (const { name, module: modulePath, exportName, expectedReason } of scannerTests) {
    it(`${name} skip result has scanner, skipped, skipReason, skipHint, empty findings`, async () => {
      const mod = await import(modulePath);
      const runFn = mod[exportName] as Function;
      expect(runFn, `Expected export ${exportName} in ${modulePath}`).toBeDefined();

      const result = await runFn(makeJobData());
      expect(result.scanner).toBe(name);
      expect(result.skipped).toBe(true);
      expect(result.skipReason).toBe(expectedReason);
      expect(result.skipHint).toBeTruthy();
      expect(result.findings).toEqual([]);
      expect(result.success).toBe(true);
      expect(typeof result.duration).toBe('number');
    });
  }
});
