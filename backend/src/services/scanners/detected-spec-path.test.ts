/**
 * An auto-detected spec, collection or contract reaches its tool at the path it has.
 *
 * Measured 2026-11-16, 0.2.2 full scan of bulletproof-codehardener (the only repository of the
 * 23 scanned with an OpenAPI spec and a Postman collection): detect-context.ts globs with
 * `absolute: true`, so `detectedSpecs.openapi` was `['/scan-target/backend/openapi.yaml']`, and
 * spectral, newman, RESTler and pact joined each entry onto `/scan-target/` a second time.
 *   spectral: "spectral did not lint scan-target/backend/openapi.yaml (exit 2): No files found to lint."
 *   newman:   "newman printed no report (exit status 1; it said: error: collection could not be
 *             loaded), so the API tests in /scan-target/tests/api/codehardener-api.postman_collection.json
 *             were NOT checked"
 * Both scanners failed on every repository that has such a file and no configured path. The
 * entries below are what the detector returns; the older tests pass them relative to the root,
 * which still resolves to the same file.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

const calls: string[][] = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  exec: (_cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    callback?.(null, { stdout: '', stderr: '' });
    return { on: vi.fn() };
  },
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    calls.push([file, ...args]);
    cb(null, file === 'spectral' ? '[]' : '', '');
  },
}));
vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeGate: () => null }));
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));
vi.mock('./repo-code-scratch.js', async (orig) => ({ ...(await orig<typeof import('./repo-code-scratch.js')>()), claimRepoCodeScratch: (_a: string, p: string) => p }));

import { detectedSpecPath } from './scan-target-path.js';
import { runNewman } from './newman.js';
import { runSpectral } from './spectral.js';
import { runPact } from './pact.js';
import { runRESTler } from './restler.js';

const job = (extra: Partial<ScanJobData> = {}) => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [], ...extra } as ScanJobData);
const argvOf = (bin: string) => calls.filter((c) => c[0] === bin).flat();
const doubled = () => calls.flat().filter((a) => /scan-target\/+scan-target/.test(a));

beforeEach(() => { calls.length = 0; });

describe('detectedSpecPath', () => {
  it('an entry as the detector returns it (absolute) is that path', () => {
    expect(detectedSpecPath('/scan-target/backend/openapi.yaml')).toBe('/scan-target/backend/openapi.yaml');
  });
  it('an entry relative to the root resolves under the root', () => {
    expect(detectedSpecPath('backend/openapi.yaml')).toBe('/scan-target/backend/openapi.yaml');
  });
});

describe('a detected file is handed to its tool once-prefixed', () => {
  it('newman gets the collection the detector found', async () => {
    await runNewman(job({ detectedSpecs: { postmanCollections: ['/scan-target/tests/api/codehardener-api.postman_collection.json'] } } as Partial<ScanJobData>));
    expect(argvOf('newman')).toContain('/scan-target/tests/api/codehardener-api.postman_collection.json');
    expect(doubled()).toEqual([]);
  });

  it('spectral gets the spec the detector found', async () => {
    await runSpectral(job({ detectedSpecs: { openapi: ['/scan-target/backend/openapi.yaml'] } } as Partial<ScanJobData>));
    expect(argvOf('spectral')).toContain('/scan-target/backend/openapi.yaml');
    expect(doubled()).toEqual([]);
  });

  it('pact reads the contract the detector found', async () => {
    await runPact(job({ detectedSpecs: { pactContracts: ['/scan-target/pacts/consumer-provider.json'] } } as Partial<ScanJobData>));
    expect(argvOf('cat')).toContain('/scan-target/pacts/consumer-provider.json');
    expect(doubled()).toEqual([]);
  });

  it('RESTler names the spec the detector found, never a doubled path', async () => {
    const r = await runRESTler(job({ detectedSpecs: { openapi: ['/scan-target/backend/openapi.yaml'] } } as Partial<ScanJobData>));
    expect(JSON.stringify(r) + JSON.stringify(calls)).not.toMatch(/scan-target\/+scan-target/);
  });
});
