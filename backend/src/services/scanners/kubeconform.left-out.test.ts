/**
 * kubeconform: manifests at any depth are validated, and those past the cap are counted.
 *
 * The defect: the manifest search stopped at `maxDepth: 5` and at `limit: 500` manifests. Measured
 * 2026-11-15 on the reviewer's fixture (deploy/cm.yaml, deploy/k8s/overlays/prod/apps/deployment.yaml):
 * `findK8sManifests(root, { maxDepth: 5, limit: 500 })` returned only deploy/cm.yaml; a repository
 * whose only manifests are that deep got `no_k8s_manifests` (not applicable to the score). The
 * 501st manifest and later were neither read nor counted.
 *
 * The walk below is the real one (file-walk.ts) over a temporary tree, in place of /scan-target;
 * kubeconform's output is the summary kubeconform v0.8.0 printed for a valid Pod in the scanner image
 * (__fixtures__/k8s/kubeconform-valid-bridge.json).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';

const state = vi.hoisted(() => ({ root: '', argv: [] as string[][], findOpts: [] as unknown[] }));
const VALID = readFileSync(path.join(__dirname, '__fixtures__', 'k8s', 'kubeconform-valid-bridge.json'), 'utf8');

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    state.argv.push([file, ...args]);
    cb(null, file === 'kubeconform' ? VALID : '', '');
  },
}));
vi.mock('./file-walk.js', async (orig) => {
  const actual = await orig<typeof import('./file-walk.js')>();
  return {
    ...actual,
    findK8sManifests: (_root: string, opts: Parameters<typeof actual.findK8sManifests>[1]) => {
      state.findOpts.push(opts);
      return actual.findK8sManifests(state.root, opts);
    },
  };
});

import { runKubeconform, KUBECONFORM_MAX_MANIFESTS } from './kubeconform.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
const POD = 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: web\n    image: nginx:1.27\n';
const kubeconformArgs = () => state.argv.find((a) => a[0] === 'kubeconform')?.slice(1) ?? [];
const passed = () => { const a = kubeconformArgs(); return a.slice(a.indexOf('--') + 1).map((p) => path.relative(state.root, p)); };

beforeEach(() => {
  state.root = mkdtempSync(path.join(tmpdir(), 'kubeconform-depth-'));
  state.argv.length = 0;
  state.findOpts.length = 0;
});

describe('kubeconform: manifests at any depth, the cap counted', () => {
  it('a repository whose only manifest is six levels down is validated, not no_k8s_manifests', async () => {
    mkdirSync(path.join(state.root, 'deploy', 'k8s', 'overlays', 'prod', 'apps'), { recursive: true });
    writeFileSync(path.join(state.root, 'deploy', 'k8s', 'overlays', 'prod', 'apps', 'deployment.yaml'), POD);
    writeFileSync(path.join(state.root, 'deploy', 'notes.yaml'), 'a: 1\n');
    const r = await runKubeconform(job);
    expect(r.skipReason).toBeUndefined();
    expect(r.success).toBe(true);
    expect(passed()).toEqual(['deploy/k8s/overlays/prod/apps/deployment.yaml']);
    expect(state.findOpts[0]).not.toHaveProperty('maxDepth');
    expect(state.findOpts[0]).not.toHaveProperty('limit');
    expect(r.evidence?.leftOut).toBeUndefined();
  });

  it(`manifests past the first ${KUBECONFORM_MAX_MANIFESTS} are counted in evidence.leftOut`, async () => {
    mkdirSync(path.join(state.root, 'm'));
    for (let i = 0; i < KUBECONFORM_MAX_MANIFESTS + 3; i++) writeFileSync(path.join(state.root, 'm', `p${String(i).padStart(4, '0')}.yaml`), POD);
    const r = await runKubeconform(job);
    expect(passed()).toHaveLength(KUBECONFORM_MAX_MANIFESTS);
    const entry = r.evidence?.leftOut?.find((e) => e.rule === 'kubeconform.manifest-cap');
    expect(entry).toMatchObject({ count: 3, unit: 'files' });
    expect(entry?.what).toContain(`the target has ${KUBECONFORM_MAX_MANIFESTS + 3}, ${KUBECONFORM_MAX_MANIFESTS} were handed to kubeconform`);
  });
});
