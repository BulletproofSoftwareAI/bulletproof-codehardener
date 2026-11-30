/**
 * checkov: the pre-gate sees IaC at any depth, and what its defaults leave out is in the result.
 *
 * Measured 2026-11-15 with checkov 3.4.0 in the scanner image (codehardener-scanner-extended:local), the
 * same S3 bucket in main.tf of 20 directories:
 *  - with scanner-configs/.checkov.yaml: checked in /, testing/, src/contest/, src/test-utils/,
 *    a/b/c/d/e/f/ and deep/a/b/c/d/e/; not in test/, sub/test/, tests/, __tests__/, spec/, fixtures/,
 *    mocks/, build/, dist/, coverage/, vendor/ (skip-path), nor node_modules/m/, sub/node_modules/,
 *    .terraform/ (checked in neither run: checkov's own default);
 *  - `# checkov:skip=CKV_AWS_18:access logs not needed` in skipme.tf: skipped_checks lists
 *    CKV_AWS_18 for /skipme.tf with suppress_comment "access logs not needed", summary skipped 1.
 *  - A project whose only IaC file is deep/a/b/c/d/e/only.tf: the 0.2.1 adapter (gate
 *    `find -maxdepth 4`) returned no_matching_files; the adapter from this tree ran checkov: 7 findings.
 * The report below is shaped like that output.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../../utils/logger.js', () => ({ createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }) }));
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));

const state = vi.hoisted(() => ({
  runs: [] as string[][],
  report: '' as string,
  mounted: true,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'checkov') state.runs.push(args);
    cb(null, file === 'checkov' ? state.report : '', '');
  },
}));
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const shipped = actual.readFileSync(new URL('../../../../scanner-configs/.checkov.yaml', import.meta.url), 'utf8');
  return {
    ...actual,
    existsSync: (p: string) => (p === '/configs/.checkov.yaml' ? state.mounted : typeof p === 'string' && p.startsWith('/scan-target') ? false : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (p === '/configs/.checkov.yaml' ? shipped : (actual.readFileSync as (...a: unknown[]) => unknown)(p, ...rest))) as typeof actual.readFileSync,
  };
});
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runCheckov, checkovSkipPaths } from './checkov.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
const check = (id: string, file: string, extra: Record<string, unknown> = {}) => ({
  check_id: id, bc_check_id: `BC_${id}`, check_name: `name of ${id}`, check_result: { result: 'FAILED' }, file_path: file,
  file_line_range: [1, 3], resource: 'aws_s3_bucket.b', guideline: 'https://example.invalid/g', ...extra,
});
const REPORT = JSON.stringify({
  check_type: 'terraform',
  results: {
    passed_checks: [check('CKV_AWS_93', '/main.tf', { check_result: { result: 'PASSED' } })],
    failed_checks: [check('CKV_AWS_18', '/main.tf'), check('CKV_AWS_18', '/deep/a/b/c/d/e/only.tf')],
    skipped_checks: [check('CKV_AWS_18', '/skipme.tf', { check_result: { result: 'SKIPPED', suppress_comment: 'access logs not needed' } })],
  },
  summary: { passed: 1, failed: 2, skipped: 1, parsing_errors: 0, resource_count: 3, checkov_version: '3.4.0' },
});
const FILES = ['main.tf', 'skipme.tf', 'deep/a/b/c/d/e/only.tf', 'test/main.tf', 'sub/test/main.tf', 'testing/main.tf', 'src/contest/main.tf',
  'node_modules/m/main.tf', '.terraform/main.tf', 'tests/README.md'].map((f) => `/scan-target/${f}`);

describe('checkov', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.report = REPORT;
    state.mounted = true;
    state.listing = { paths: [...FILES], status: 'ok' };
  });

  it('runs on a project whose only IaC file is deeper than the old gate looked', async () => {
    state.listing = { paths: ['/scan-target/deep/a/b/c/d/e/only.tf'], status: 'ok' };
    const r = await runCheckov(job);
    expect(r.skipped).not.toBe(true);
    expect(state.runs).toHaveLength(1);
  });

  it('skips only when every IaC file is in a directory checkov leaves out, and says so', async () => {
    state.listing = { paths: ['/scan-target/tests/main.tf', '/scan-target/node_modules/m/main.tf', '/scan-target/README.md'], status: 'ok' };
    const r = await runCheckov(job);
    expect(r).toMatchObject({ skipped: true, skipReason: 'no_matching_files' });
    expect(r.skipHint).toContain('The only IaC files (2)');
    expect(state.runs).toHaveLength(0);
    state.listing.status = 'truncated';
    expect((await runCheckov(job)).skipped).not.toBe(true);
    state.listing = { paths: [], status: 'failed' };
    expect((await runCheckov(job)).success).toBe(false);
  });

  it('a check a checkov:skip comment switched off is emitted, marked, with the comment\'s reason', async () => {
    const r = await runCheckov(job);
    const marked = r.findings.filter((f) => defaultExclusionOf(f));
    expect(marked).toHaveLength(1);
    expect(marked[0]).toMatchObject({ ruleId: 'CKV_AWS_18', filePath: '/skipme.tf', metadata: { suppressComment: 'access logs not needed' } });
    expect(defaultExclusionOf(marked[0])?.rule).toBe('checkov.inline-skip');
    expect(r.findings.filter((f) => !defaultExclusionOf(f))).toHaveLength(2);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'checkov.inline-skip')).toMatchObject({ count: 1, examples: ['skipme.tf'] });
  });

  it('the skip-path and checkov\'s own skipped directories are counted in the file listing', async () => {
    const list = (await runCheckov(job)).evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'checkov.skip-path')).toMatchObject({ count: 3, unit: 'files', examples: ['sub/test/main.tf', 'test/main.tf', 'tests/README.md'] });
    expect(list.find((e) => e.rule === 'checkov.default-skipped-dirs')).toMatchObject({ count: 2, examples: ['.terraform/main.tf', 'node_modules/m/main.tf'] });
  });

  it('without the shipped config there is no skip-path to report', async () => {
    state.mounted = false;
    const list = (await runCheckov(job)).evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'checkov.skip-path')).toBeUndefined();
    expect(state.runs[0]).not.toContain('--config-file');
  });

  it('the shipped skip-path patterns split the measured directories as checkov did', async () => {
    const actual = await vi.importActual<typeof import('fs')>('fs');
    const pats = checkovSkipPaths(actual.readFileSync(new URL('../../../../scanner-configs/.checkov.yaml', import.meta.url), 'utf8'))!;
    const hit = (f: string) => pats.some((re) => re.test(`/${f}`));
    for (const f of ['test/main.tf', 'sub/test/main.tf', 'tests/main.tf', '__tests__/main.tf', 'spec/main.tf', 'fixtures/main.tf', 'mocks/main.tf', 'build/main.tf', 'dist/main.tf', 'coverage/main.tf', 'vendor/main.tf']) expect(hit(f), f).toBe(true);
    for (const f of ['main.tf', 'testing/main.tf', 'src/contest/main.tf', 'src/test-utils/main.tf', 'a/b/c/d/e/f/main.tf']) expect(hit(f), f).toBe(false);
  });
});
