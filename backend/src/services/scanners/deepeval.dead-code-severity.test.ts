/**
 * deepeval: DEEPEVAL-003 (dead/unreachable code) is informational (operator ruling 2026-11-29,
 * "Tune all four"): still reported, never blocking. The other rules keep their severities.
 */
import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root = mkdtempSync(path.join(tmpdir(), 'deepeval-dead-code-'));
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
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: ['deepeval'] } as ScanJobData;
const w = (rel: string, body: string) => { mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); writeFileSync(path.join(root, rel), body); return `/scan-target/${rel}`; };

describe('deepeval DEEPEVAL-003 severity', () => {
  it('dead code and unused imports are reported as info; a placeholder value stays medium', async () => {
    state.listing = {
      paths: [
        w('src/dead.ts', 'export function f(): number {\n  return 1;\n  console.log("never");\n}\n'),
        w('src/imports.ts', "import { unusedThing } from './x';\nexport const y = 2;\n"),
        w('src/b.js', 'const url = "https://example.com/api";\n'),
      ].sort(),
      status: 'ok',
    };
    const r = await runDeepEval(job);
    expect(r.success).toBe(true);
    const rows = r.findings.map((f) => [f.filePath, f.ruleId, f.severity, f.metadata?.type ?? null]).sort();
    expect(rows).toEqual([
      // Negative control: another rule's severity is unchanged.
      ['src/b.js', 'DEEPEVAL-004', 'medium', null],
      ['src/dead.ts', 'DEEPEVAL-003', 'info', 'unreachable-code'],
      ['src/imports.ts', 'DEEPEVAL-003', 'info', 'unused-import'],
    ]);
  });
});
