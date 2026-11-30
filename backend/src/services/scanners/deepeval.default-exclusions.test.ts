/**
 * deepeval: discovery reads the scan's file listing, and what its caps, exclusions and test-file
 * exemptions leave out is in the result.
 *
 * Measured 2026-11-15 in the scanner image (codehardener-scanner-extended:local, node 22) on a fixture of
 * 510 one-line src/m*.js, src/a.test.js (`"https://example.com/api"` and a one-method class), src/b.js
 * (the same URL), a 650 kB src/big.js, coverage/lcov.js and src/app.min.js (both with the URL):
 *  - the 0.2.1 adapter: 1 finding (src/b.js DEEPEVAL-004), filesAnalyzed 500; the files past 500 in
 *    find's order, the big, coverage and minified files and the test file's placeholder and
 *    single-method class are nowhere in the result. (The test below adds src/c.spec.ts with three
 *    unhandled awaits, which DEEPEVAL-002 skipped in test files.)
 *  - the adapter from this tree: 3 findings, 2 marked deepeval.test-file-exemption (src/a.test.js);
 *    left out: coverage/lcov.js, src/app.min.js, src/big.js, and 12 files past the cap of 500.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root = mkdtempSync(path.join(tmpdir(), 'deepeval-left-out-'));
const state = vi.hoisted(() => ({ listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' } }));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));
vi.mock('./tracked-files.js', async (orig) => ({ ...(await orig<typeof import('./tracked-files.js')>()), loadTrackedFiles: async () => null }));
// The adapter reads `/scan-target/...`; the files live under a temporary root.
vi.mock('fs/promises', async (orig) => {
  const real = await orig<typeof import('fs/promises')>();
  return { ...real, readFile: (p: string, enc: BufferEncoding) => real.readFile(String(p).replace('/scan-target', root), enc) };
});
vi.mock('fs', async (orig) => {
  const real = await orig<typeof import('fs')>();
  return { ...real, statSync: (p: string) => real.statSync(String(p).replace('/scan-target', root)) };
});

import { runDeepEval } from './deepeval.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: ['deepeval'] } as ScanJobData;
const w = (rel: string, body: string) => { mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); writeFileSync(path.join(root, rel), body); return `/scan-target/${rel}`; };
const files = [
  ...Array.from({ length: 510 }, (_, i) => w(`src/m${String(i).padStart(3, '0')}.js`, `export const v${i} = ${i};\n`)),
  w('src/a.test.js', 'const url = "https://example.com/api";\nclass Only { run() { return 1; } }\n'),
  w('src/b.js', 'const url = "https://example.com/api";\n'),
  w('src/c.spec.ts', 'async function t() {\n  await a();\n  await b();\n  await c();\n}\n'),
  w('src/big.js', `// x\n${'const a = 1;\n'.repeat(50000)}`),
  w('coverage/lcov.js', 'const url = "https://example.com/x";\n'),
  w('src/app.min.js', 'const url = "https://example.com/x";\n'),
].sort();

describe('deepeval', () => {
  beforeEach(() => { state.listing = { paths: [...files], status: 'ok' }; });

  it('test-file exemptions are reported, marked; the rest stays open', async () => {
    const r = await runDeepEval(job);
    expect(r.findings.map((f) => [f.filePath, f.ruleId, defaultExclusionOf(f)?.rule ?? null]).sort()).toEqual([
      ['src/a.test.js', 'DEEPEVAL-004', 'deepeval.test-file-exemption'],
      ['src/a.test.js', 'DEEPEVAL-005', 'deepeval.test-file-exemption'],
      ['src/b.js', 'DEEPEVAL-004', null],
      ['src/c.spec.ts', 'DEEPEVAL-002', 'deepeval.test-file-exemption'],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'deepeval.test-file-exemption')).toMatchObject({ count: 3, unit: 'findings' });
  });

  it('the excluded directory, generated names, the size cap and the file cap are counted', async () => {
    const r = await runDeepEval(job);
    const list = r.evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'deepeval.excluded-dirs')).toMatchObject({ count: 1, examples: ['coverage/lcov.js'] });
    expect(list.find((e) => e.rule === 'deepeval.generated-names')).toMatchObject({ count: 1, examples: ['src/app.min.js'] });
    expect(list.find((e) => e.rule === 'deepeval.max-file-size')).toMatchObject({ count: 1, examples: ['src/big.js'] });
    expect(list.find((e) => e.rule === 'deepeval.max-files')).toMatchObject({ count: 13, unit: 'files' });
    expect(r.evidence?.filesAnalyzed).toBe(500);
  });

  it('a failed listing is a failed scan, never a clean one', async () => {
    state.listing = { paths: [], status: 'failed' };
    expect((await runDeepEval(job)).success).toBe(false);
  });
});
