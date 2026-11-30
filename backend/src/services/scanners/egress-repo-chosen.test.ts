/**
 * Reviewed-safe adapters that contacted hosts the scanned repository chose, in
 * the default mode (measured in an egress catcher): trivy (a pom.xml's
 * `<repositories>`, terraform module sources), kube-linter (a kustomization's
 * remote resources) and schemathesis (a remote `$ref`). This file pins what
 * each now does instead:
 *  - trivy runs with its own offline switches (TRIVY_OFFLINE_FLAGS) on both
 *    the filesystem and the image scan;
 *  - kube-linter is handed chart directories and YAML files, never a
 *    directory, and never a kustomization file (kubeLinterTargets);
 *  - schemathesis is not run on a spec with a `$ref` that names a URL or a
 *    file outside the target, followed through the local files it references
 *    (refsLeavingTarget), and is not started at all then.
 * What trivy still fetches (remote terraform modules) is disclosed in the
 * README; the in-image measurement is in the release notes.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const seen = vi.hoisted(() => ({ shell: [] as string[], argv: [] as string[][], spec: '' }));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    seen.shell.push(cmd);
    callback?.(null, { stdout: cmd.startsWith('trivy fs') ? '{"Results":[]}' : '', stderr: '' });
    return { on: vi.fn() };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    seen.argv.push([file, ...args]);
    callback(null, file === 'trivy' ? '{"Results":[]}' : '', '');
    return { on: vi.fn() };
  }),
}));
vi.mock('./scan-target-path.js', async (orig) => {
  const actual = await orig<typeof import('./scan-target-path.js')>();
  return { ...actual, confineToScanTarget: vi.fn((raw: string) => ({ ok: true, path: path.posix.join('/scan-target', raw), exists: true })) };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return { ...actual, readFile: ((p: string, ...rest: unknown[]) => (p === '/scan-target/openapi.yaml' ? Promise.resolve(seen.spec) : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile };
});

beforeEach(() => { seen.shell.length = 0; seen.argv.length = 0; });

describe('trivy: its own offline switches on every scan', () => {
  it('trivy fs and trivy image both carry --offline-scan, --skip-check-update, --skip-version-check, --disable-telemetry', async () => {
    const { runTrivy, TRIVY_OFFLINE_FLAGS } = await import('./trivy.js');
    expect(TRIVY_OFFLINE_FLAGS.split(' ').sort()).toEqual(['--disable-telemetry', '--offline-scan', '--skip-check-update', '--skip-version-check']);
    await runTrivy({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], containerImage: 'example/app:1' } as never);
    // Both scans are argv now (no shell): each flag is its own argv element.
    const fs = seen.argv.find((a) => a[0] === 'trivy' && a[1] === 'fs');
    const image = seen.argv.find((a) => a[0] === 'trivy' && a[1] === 'image');
    for (const f of TRIVY_OFFLINE_FLAGS.split(' ')) {
      expect(fs, 'trivy fs ran').toBeDefined();
      expect(fs, `trivy fs ${f}`).toContain(f);
      expect(image, `trivy image ${f}`).toContain(f);
    }
  });
});

describe('kube-linter: chart directories and files, never a kustomization', () => {
  it('kubeLinterTargets', async () => {
    const { kubeLinterTargets } = await import('./kube-linter.js');
    const T = '/scan-target';
    expect(kubeLinterTargets([
      `${T}/deploy.yaml`, `${T}/kustomization.yaml`, `${T}/overlay/Kustomization.yml`, `${T}/overlay/patch.yaml`,
      `${T}/chart/Chart.yaml`, `${T}/chart/values.yaml`, `${T}/chart/templates/d.yaml`, `${T}/-rf.yaml`,
    ])).toEqual(['./chart', './deploy.yaml', './overlay/patch.yaml', './-rf.yaml']);
  });
  it('the adapter starts kube-linter with those targets and no "." (argv, cwd the target)', async () => {
    vi.resetModules();
    vi.doMock('./file-walk.js', async (orig) => ({
      ...(await orig<typeof import('./file-walk.js')>()),
      scanK8sManifests: async () => ({
        yaml: ['/scan-target/k/kustomization.yaml', '/scan-target/k/deploy.yaml'],
        manifests: [{ file: '/scan-target/k/deploy.yaml', kinds: ['Deployment'], unparsed: false }],
        truncated: [], unread: [], docCapped: [],
      }),
    }));
    const { runKubeLinter } = await import('./kube-linter.js');
    await runKubeLinter({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as never);
    const kl = seen.argv.filter((a) => a[0] === 'kube-linter');
    expect(kl).toEqual([['kube-linter', 'lint', '--format', 'json', '--verbose', './k/deploy.yaml']]);
    expect(seen.shell.filter((c) => c.includes('kube-linter'))).toEqual([]);
    vi.doUnmock('./file-walk.js');
    vi.resetModules();
  });
});

describe('schemathesis: no $ref that leaves the target', () => {
  let root = '';
  const mk = (rel: string, text: string) => { const f = path.join(root, rel); mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, text); return f; };
  beforeEach(() => {
    if (root) rmSync(root, { recursive: true, force: true });
    root = realpathSync(mkdtempSync(path.join(tmpdir(), 'st-refs-')));
  });

  it.each([
    ['a remote https $ref', '{"paths":{"/a":{"$ref":"https://refs.example/x.yaml#/a"}}}', 1],
    ['a protocol-relative $ref', 'paths:\n  /a:\n    $ref: //refs.example/x.yaml\n', 1],
    ['a $ref hidden behind a JSON escape', '{"paths":{"/a":{"\\u0024ref":"http://refs.example/x"}}}', 1],
    ['a $ref to a file outside the target', 'paths:\n  /a:\n    $ref: "../../../../etc/os-release"\n', 1],
    ['local refs only', 'paths:\n  /a:\n    $ref: "#/components/x"\n  /b:\n    $ref: "./parts/b.yaml"\n', 0],
  ])('%s', async (_n, spec, n) => {
    const { refsLeavingTarget } = await import('./schemathesis.js');
    mk('parts/b.yaml', 'get: {}\n');
    const f = mk('openapi.yaml', spec as string);
    const r = refsLeavingTarget(f, spec as string, root);
    expect(r.unreadable).toBeNull();
    expect(r.refused).toHaveLength(n as number);
  });

  it('follows local files: a remote $ref in a referenced file, or a symlink out of the target, is refused', async () => {
    const { refsLeavingTarget } = await import('./schemathesis.js');
    mk('parts/b.yaml', 'get:\n  $ref: "https://refs.example/deep.yaml"\n');
    const outside = realpathSync(mkdtempSync(path.join(tmpdir(), 'st-out-')));
    writeFileSync(path.join(outside, 'o.yaml'), 'x: 1\n');
    symlinkSync(path.join(outside, 'o.yaml'), path.join(root, 'link.yaml'));
    const spec = 'paths:\n  /b:\n    $ref: "parts/b.yaml"\n  /l:\n    $ref: "link.yaml"\n';
    const r = refsLeavingTarget(mk('openapi.yaml', spec), spec, root);
    expect(r.refused.sort()).toEqual(['https://refs.example/deep.yaml', 'link.yaml']);
    rmSync(outside, { recursive: true, force: true });
  });

  it('a spec it cannot parse is not run', async () => {
    const { refsLeavingTarget } = await import('./schemathesis.js');
    const spec = 'paths: [unclosed\n';
    expect(refsLeavingTarget(mk('openapi.yaml', spec), spec, root).unreadable).toMatch(/openapi\.yaml/);
  });

  it('the adapter skips loudly (analysis_incomplete) and does not start schemathesis', async () => {
    seen.spec = 'openapi: 3.0.0\npaths:\n  /a:\n    $ref: "https://refs.example/x.yaml"\n';
    const { runSchemathesis } = await import('./schemathesis.js');
    const r = await runSchemathesis({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], openapiSpecPath: 'openapi.yaml', targetUrl: 'http://127.0.0.1:9/' } as never);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('https://refs.example/x.yaml');
    expect(seen.argv.filter((a) => a[0] === 'schemathesis')).toEqual([]);
  });
});
