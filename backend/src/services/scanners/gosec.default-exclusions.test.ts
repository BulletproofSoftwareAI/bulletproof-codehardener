/**
 * gosec: what its defaults and the adapter leave out is in the result, and scanner-configs/gosec-config.json
 * says only what gosec reads.
 *
 * Measured 2026-11-15 with gosec 2.29.0 in the scanner image (codehardener-scanner-extended:local), the same
 * `os.Chmod(..., 0777)` and `int32(n)` in f.go of 13 directories:
 *  - with the adapter's arguments, with or without the 0.2.1 config: analysed everywhere but vendor/v/ and
 *    testdata/ (so the config's `exclude-dir` list of test, tests, mocks, fixtures, generated,
 *    third_party, proto was not in force); G115 reported although the config's `include` does not
 *    name it; a 0640 file mode still reported against the config's per-rule `mode` settings.
 *  - The config without those keys (only `global`): byte-identical reports on both fixtures.
 *  - `// #nosec G302 -- reviewed` with the config as shipped until 0.2.2 (`nosec: false`,
 *    `nosec-tag: gosec:ignore`): `nosec: false`, no suppressions (an open finding). With the config as
 *    shipped now (`audit`, `show-ignored`) and the adapter's -track-suppressions: `nosec: true`,
 *    `suppressions: [{kind: "inSource", justification: "reviewed"}]`; a bare `// #nosec` on the line above
 *    gives `nosec: true`, `suppressions: [{kind: "inSource", justification: ""}]`. The report below has
 *    both shapes, and one issue with a tracked suppression but `nosec: false` (config without
 *    `show-ignored`), which stays open.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const state = vi.hoisted(() => ({
  stdout: '' as string,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, _args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    cb(null, file === 'gosec' ? state.stdout : '', '');
  },
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runGosec } from './gosec.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['gosec'] } as ScanJobData;
const issue = (file: string, line: string, rule: string, extra: Record<string, unknown> = {}) => ({
  severity: 'MEDIUM', confidence: 'HIGH', cwe: { id: '276', url: 'https://cwe.mitre.org/data/definitions/276.html' }, rule_id: rule,
  details: 'Expect file permissions to be 0600 or less', file: `/scan-target/${file}`, code: 'os.Chmod("/tmp/x", 0777)', line, column: '2', nosec: false, ...extra,
});

describe('gosec', () => {
  beforeEach(() => {
    state.stdout = JSON.stringify({
      Issues: [
        issue('f.go', '6', 'G302'),
        issue('nosec.go', '6', 'G302', { suppressions: [{ kind: 'inSource', justification: 'reviewed' }] }),
        issue('x.go', '3', 'G302', { nosec: true, suppressions: [{ kind: 'inSource', justification: 'reviewed' }] }),
        issue('y.go', '11', 'G302', { nosec: true, suppressions: [{ kind: 'inSource', justification: '' }] }),
      ],
      Stats: { files: 4, lines: 40, nosec: 2, found: 4 },
    });
    state.listing = { paths: ['/scan-target/f.go', '/scan-target/nosec.go', '/scan-target/x.go', '/scan-target/y.go', '/scan-target/vendor/v/f.go', '/scan-target/pkg/testdata/f.go', '/scan-target/test/f.go'], status: 'ok' };
  });

  it('an issue gosec marks nosec is emitted, marked, instead of dropped; a tracked suppression stays as it was', async () => {
    const r = await runGosec(job);
    expect(r.findings.map((f) => [f.filePath, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['f.go', null], ['nosec.go', null], ['x.go', 'gosec.nosec'], ['y.go', 'gosec.nosec'],
    ]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'gosec.nosec')).toMatchObject({ count: 2, examples: ['x.go', 'y.go'] });
  });

  it('the dismissal reason quotes the comment\'s justification, or says there is none', async () => {
    const r = await runGosec(job);
    const why = (file: string) => defaultExclusionOf(r.findings.find((f) => f.filePath === file)!)?.why;
    expect(why('x.go')).toBe('a `#nosec` comment in the source suppresses this issue; the comment says: "reviewed"');
    expect(why('y.go')).toBe('a `#nosec` comment in the source suppresses this issue; the comment gives no justification');
  });

  it('Go files under vendor/ and testdata/ are counted at any depth; test/ is analysed', async () => {
    const e = (await runGosec(job)).evidence?.leftOut?.find((x) => x.rule === 'gosec.exclude-dirs');
    expect(e).toMatchObject({ count: 2, unit: 'files', examples: ['pkg/testdata/f.go', 'vendor/v/f.go'] });
  });

  it('the shipped config holds only the `global` block gosec reads', () => {
    const cfg = JSON.parse(readFileSync(fileURLToPath(new URL('../../../../scanner-configs/gosec-config.json', import.meta.url)), 'utf8')) as Record<string, unknown>;
    expect(Object.keys(cfg).sort()).toEqual(['_comment', 'global']);
    // `nosec` and `nosec-tag` must stay out: with either present gosec honoured no comment at all (measured).
    expect(cfg.global).toEqual({ audit: true, 'show-ignored': true });
  });
});
