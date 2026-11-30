/**
 * dockle (Dockerfile checks): Dockerfiles at any depth are read, and the ones left out are counted.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`) on a tree with
 * a/b/c/d/Dockerfile, node_modules/pkg/deep/Dockerfile, build/Dockerfile.prod and .git/Dockerfile:
 * the old search (`find /scan-target -maxdepth 3 -name 'Dockerfile*' -type f -not -path
 * '*\/node_modules/*'`) found build/Dockerfile.prod and .git/Dockerfile only, so a project whose
 * only Dockerfile is a/b/c/d/Dockerfile was skipped as having none; `find /scan-target -type f
 * -name 'Dockerfile*' -print0` finds all four. The `find` double below honours `-maxdepth` and
 * `*\/node_modules/*`, as find does; the Dockerfiles are read from a temporary copy.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let findKilled = false;
const read: string[] = [];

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
        .filter((f) => !(skipNm && f.split('/').includes('node_modules')));
      cb(null, out.map((f) => `/scan-target/${f}${sep}`).join(''), '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

vi.mock('fs/promises', async (orig) => ({
  ...(await orig<typeof import('fs/promises')>()),
  readFile: vi.fn(async (p: string) => { read.push(p); return 'FROM node:latest\nRUN apt-get install -y curl\n'; }),
}));

const { runDockle } = await import('./dockle.js');
const job = {} as ScanJobData;

beforeEach(() => {
  read.length = 0;
  findKilled = false;
  files = ['a/b/c/d/Dockerfile'];
});

describe('dockle: Dockerfiles at any depth', () => {
  it('a project whose only Dockerfile is five levels down is checked, not skipped', async () => {
    const r = await runDockle(job);
    expect(r.skipped).toBeUndefined();
    expect(read).toEqual(['/scan-target/a/b/c/d/Dockerfile']);
    expect(r.findings.map((f) => f.ruleId)).toContain('DKL-DI-0001');
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  it('no Dockerfile and no image: skipped as before (control)', async () => {
    files = [];
    const r = await runDockle(job);
    expect(r.skipReason).toBe('no_container_image');
  });

  it('a search that was stopped: failed, never "no Dockerfile"', async () => {
    findKilled = true;
    const r = await runDockle(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
  });
});

describe('dockle: the Dockerfiles under node_modules/ are counted as left out', () => {
  it('counted, with the paths, and not read', async () => {
    files = ['Dockerfile', 'node_modules/pkg/deep/Dockerfile'];
    const r = await runDockle(job);
    expect(read).toEqual(['/scan-target/Dockerfile']);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'dockle.node-modules'))
      .toMatchObject({ count: 1, unit: 'files', examples: ['node_modules/pkg/deep/Dockerfile'] });
  });

  it('a rule that matched nothing is listed with count 0', async () => {
    const r = await runDockle(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'dockle.node-modules')).toMatchObject({ count: 0 });
  });

  it('only node_modules/ Dockerfiles: skipped, and the hint says where they are', async () => {
    files = ['node_modules/pkg/Dockerfile'];
    const r = await runDockle(job);
    expect(r.skipReason).toBe('no_container_image');
    expect(r.skipHint).toMatch(/The only Dockerfiles \(1\) are under node_modules\//);
  });
});
