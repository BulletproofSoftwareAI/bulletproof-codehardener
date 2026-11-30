/**
 * keploy: KEPLOY-001 (untested API endpoint) is info (operator rulings 2026-11-29, "Tune all four"
 * and "Exclude info from done"): a test-coverage hint, not a vulnerability. Still reported, and it
 * does not count toward "zero open"; the other rules keep their severities.
 */
import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const root = mkdtempSync(path.join(tmpdir(), 'keploy-severity-'));
const w = (rel: string, body: string) => { mkdirSync(path.dirname(path.join(root, rel)), { recursive: true }); writeFileSync(path.join(root, rel), body); return `/scan-target/${rel}`; };
const files = [
  w('src/app.py', "@app.get('/covered')\ndef covered():\n    return 1\n\n@app.get('/uncovered')\ndef uncovered():\n    return 2\n"),
  w('tests/test_app.py', "def test_covered(client):\n    r = client.get('/covered')\n    assert r.status_code == 200\n"),
];

vi.mock('./tracked-files.js', async (orig) => ({ ...(await orig<typeof import('./tracked-files.js')>()), loadTrackedFiles: async () => null }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, _args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'find') { cb(null, files.map((f) => `${f}\n`).join(''), ''); return; }
    cb(Object.assign(new Error('not found'), { code: 127 }), '', '');
  },
}));
// The adapter reads `/scan-target/...`; the files live under a temporary root.
vi.mock('fs/promises', async (orig) => {
  const real = await orig<typeof import('fs/promises')>();
  return { ...real, readFile: (p: string, enc: BufferEncoding) => real.readFile(String(p).replace('/scan-target', root), enc) };
});
vi.mock('fs', async (orig) => {
  const real = await orig<typeof import('fs')>();
  return { ...real, existsSync: (p: string) => real.existsSync(String(p).replace('/scan-target', root)) };
});

import { runKeploy } from './keploy.js';
import { isActionableSeverity } from '../assurance/open-findings.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['keploy'] } as ScanJobData;

describe('keploy KEPLOY-001 severity', () => {
  it('an untested endpoint is reported as info; a tested one is not; another rule stays medium', async () => {
    const r = await runKeploy(job);
    expect(r.success).toBe(true);
    // One row per rule, severity and endpoint: each decorator is also extracted a second time as method ALL.
    const rows = [...new Set(r.findings.map((f) => JSON.stringify([f.ruleId, f.severity, f.metadata?.endpoint ?? null])))].map((x) => JSON.parse(x)).sort();
    expect(rows).toEqual([
      ['KEPLOY-001', 'info', '/uncovered'],
      // Negative controls: the tested endpoint's missing error-path and validation tests keep their severity.
      ['KEPLOY-002', 'medium', '/covered'],
      ['KEPLOY-003', 'medium', '/covered'],
    ]);
  });

  it('KEPLOY-001 does not count toward "zero open"; the medium rules still do', async () => {
    const r = await runKeploy(job);
    const of = (rule: string) => r.findings.filter((f) => f.ruleId === rule);
    expect(of('KEPLOY-001').length).toBeGreaterThan(0);
    expect(of('KEPLOY-001').every((f) => !isActionableSeverity(f.severity))).toBe(true);
    // Negative control: a finding of another rule from the same run still needs work.
    expect(of('KEPLOY-002').every((f) => isActionableSeverity(f.severity))).toBe(true);
  });
});
