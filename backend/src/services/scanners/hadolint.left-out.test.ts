/**
 * hadolint: Dockerfiles at any depth are linted, and the ones left out are counted.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (hadolint 2.14.0, `--network none`):
 *  - a target whose only Dockerfile is a/b/c/d/Dockerfile: the old search
 *    (`find /scan-target -maxdepth 4 -name 'Dockerfile*' -type f -not -path '*\/node_modules/*'
 *    -not -path '*\/.git/*'`) printed nothing, so hadolint was skipped as
 *    `no_matching_files`, while `hadolint --format json a/b/c/d/Dockerfile` reports
 *    DL3007, DL3008 and DL3015;
 *  - on a tree with a/b/c/d/Dockerfile, node_modules/pkg/deep/Dockerfile,
 *    build/Dockerfile.prod and .git/Dockerfile, the old search found only
 *    build/Dockerfile.prod; `find /scan-target -name .git -prune -o -type f -name
 *    'Dockerfile*' -print0` finds the first three.
 * The `find` double below honours `-maxdepth` and the `.git` prune, and leaves out
 * `*\/node_modules/*` when the arguments ask for it, as find does.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let findKilled = false;
const linted: string[] = [];

const DL3007 = JSON.stringify([{ code: 'DL3007', column: 1, file: 'x', level: 'warning', line: 1, message: 'Using latest is prone to errors if the image will ever update. Pin the version explicitly to a release tag' }]);

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    if (file === 'find') {
      if (findKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      const skipNm = args.includes('*/node_modules/*');
      const sep = args.includes('-print0') ? '\0' : '\n';
      const out = files
        .filter((f) => f.split('/').length <= max)
        .filter((f) => !f.split('/').includes('.git'))
        .filter((f) => !(skipNm && f.split('/').includes('node_modules')))
        .filter((f) => /^Dockerfile/.test(f.split('/').pop() as string));
      cb(null, out.map((f) => `/scan-target/${f}${sep}`).join(''), '');
    } else if (file === 'hadolint') {
      linted.push(args[args.length - 1]);
      cb(null, DL3007, '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runHadolint } = await import('./hadolint.js');
const job = {} as ScanJobData;

beforeEach(() => {
  linted.length = 0;
  findKilled = false;
  files = ['a/b/c/d/Dockerfile'];
});

describe('hadolint: Dockerfiles at any depth', () => {
  it('a project whose only Dockerfile is five levels down is linted, not skipped', async () => {
    const r = await runHadolint(job);
    expect(r.skipped).toBeUndefined();
    expect(linted).toEqual(['/scan-target/a/b/c/d/Dockerfile']);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['DL3007']);
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  it('every Dockerfile outside node_modules/ and .git is linted, at any depth', async () => {
    files = ['a/b/c/d/Dockerfile', 'node_modules/pkg/deep/Dockerfile', 'build/Dockerfile.prod', '.git/Dockerfile'];
    await runHadolint(job);
    expect(linted.sort()).toEqual(['/scan-target/a/b/c/d/Dockerfile', '/scan-target/build/Dockerfile.prod']);
  });

  it('no Dockerfile: skipped as no_matching_files (control)', async () => {
    files = ['src/app.ts'];
    const r = await runHadolint(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(linted).toEqual([]);
  });

  it('a search that was stopped: failed, never no_matching_files', async () => {
    findKilled = true;
    const r = await runHadolint(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(linted).toEqual([]);
  });
});

describe('hadolint: the Dockerfiles under node_modules/ are counted as left out', () => {
  it('counted, with the paths', async () => {
    files = ['Dockerfile', 'node_modules/pkg/deep/Dockerfile', 'node_modules/b/Dockerfile.dev'];
    const r = await runHadolint(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'hadolint.node-modules'))
      .toMatchObject({ count: 2, unit: 'files', examples: ['node_modules/b/Dockerfile.dev', 'node_modules/pkg/deep/Dockerfile'] });
  });

  it('a rule that matched nothing is listed with count 0', async () => {
    const r = await runHadolint(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'hadolint.node-modules')).toMatchObject({ count: 0 });
  });

  it('only node_modules/ Dockerfiles: skipped, and the hint says where they are', async () => {
    files = ['node_modules/pkg/Dockerfile'];
    const r = await runHadolint(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(r.skipHint).toMatch(/The only Dockerfiles \(1\) are under node_modules\//);
  });
});
