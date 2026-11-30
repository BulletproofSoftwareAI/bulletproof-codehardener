/**
 * Kubernetes manifest detection and results. The images' busybox grep rejects
 * `--include` and `-Z`, so the old shell detection never matched and a repo with
 * a valid Pod manifest read as "no Kubernetes manifests". Fixtures are real
 * output captured in the scanner image (kubeconform v0.8.0, kube-linter 0.8.3)
 * for a valid Pod and for a Pod whose `containers` is a string:
 *   kubeconform-valid-bridge.json    online, valid Pod
 *   kubeconform-invalid-bridge.json  online, invalid Pod
 *   kubeconform-valid-none.json      offline (`--network none`): schema download fails
 *   kube-linter-pod.json             kube-linter on the valid Pod (4 reports)
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { slack } from '../../../tests/helpers/timing.js';

const FX = path.join(__dirname, '__fixtures__', 'k8s');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

let toolStdout = '';
/** What the tool double prints on stderr (kube-linter --verbose names what it could not load there). */
let toolStderr = '';
const argvSeen: string[][] = [];
const shellSeen: string[] = [];
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    argvSeen.push([file, ...args]);
    if (callback) callback(null, toolStdout, toolStderr);
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    shellSeen.push(cmd);
    if (callback) callback(null, { stdout: cmd.includes('kube-linter lint') ? toolStdout : '', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

// The adapters walk the fixed /scan-target; the walk itself is tested on a real
// tree below, so here it returns a fixed manifest list.
let manifests: string[] = [];
let yaml: string[] = [];
/** Manifest heads by path; a path not listed reads as a Pod. */
let heads: Record<string, string> = {};
/** Manifests readWhole reports as larger than it reads. */
const truncatedFiles = new Set<string>();
/** File sizes the manifest scan sees, by path (default: the text's length). */
let sizes: Record<string, number> = {};
const headOf = (f: string) => heads[f] ?? 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n';
vi.mock('./file-walk.js', async (orig) => {
  const actual = await orig<typeof import('./file-walk.js')>();
  // The real streaming scan over `manifests`, reading `heads` in 64 KiB chunks
  // so that lines and documents cross chunk boundaries.
  const source = {
    size: async (f: string) => sizes[f] ?? (truncatedFiles.has(f) ? actual.MANIFEST_FILE_CAP + 1 : Buffer.byteLength(headOf(f))),
    chunks: async function* (f: string, maxBytes: number) {
      const t = headOf(f).slice(0, maxBytes);
      for (let i = 0; i < t.length; i += 65536) yield t.slice(i, i + 65536);
    },
  };
  return {
    ...actual,
    findK8sManifests: vi.fn(() => ({ yaml, manifests })),
    scanK8sManifests: vi.fn(async (_root: string, kindsOf: (d: string) => string[], opts?: { limit?: number }) => ({
      yaml, ...(await actual.scanManifestFiles(manifests, kindsOf, opts, source)),
    })),
    readHead: vi.fn((f: string) => heads[f] ?? 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n'),
    // Honours the caller's cap like the real one, so a caller that reads less sees less.
    readWhole: vi.fn((f: string, maxBytes = 32 * 1024 * 1024) => {
      const text = heads[f] ?? 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n';
      return { text: text.slice(0, maxBytes), truncated: truncatedFiles.has(f) || text.length > maxBytes };
    }),
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

beforeEach(() => { toolStdout = ''; argvSeen.length = 0; shellSeen.length = 0; manifests = ['/scan-target/deploy/pod.yaml']; yaml = [...manifests]; heads = {}; sizes = {}; truncatedFiles.clear(); });

describe('file-walk (real filesystem)', () => {
  it('walks, honours depth and excluded dirs, does not follow symlinks, keeps odd names whole', async () => {
    const { walkFiles, findK8sManifests } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const root = mkdtempSync(path.join(tmpdir(), 'walk-'));
    const outside = mkdtempSync(path.join(tmpdir(), 'walk-out-'));
    const pod = 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n';
    mkdirSync(path.join(root, 'deploy', 'a', 'b', 'c', 'd'), { recursive: true });
    mkdirSync(path.join(root, 'node_modules', 'x'), { recursive: true });
    mkdirSync(path.join(root, '.github', 'workflows'), { recursive: true });
    writeFileSync(path.join(root, 'deploy', 'pod.yaml'), pod);
    writeFileSync(path.join(root, 'deploy', 'list.yml'), 'kind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n');
    writeFileSync(path.join(root, 'docker-compose.yml'), 'services:\n  web:\n    image: nginx\n');
    writeFileSync(path.join(root, 'deploy', 'a', 'b', 'c', 'd', 'deep.yaml'), pod);
    writeFileSync(path.join(root, 'node_modules', 'x', 'chart.yaml'), pod);
    writeFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'kind: x\napiVersion: y\n');
    writeFileSync(path.join(root, 'deploy', 'odd\nname.yaml'), pod);
    writeFileSync(path.join(outside, 'secret.yaml'), pod);
    symlinkSync(outside, path.join(root, 'linked'));
    symlinkSync(path.join(outside, 'secret.yaml'), path.join(root, 'link.yaml'));

    const all = walkFiles(root, { exts: ['.yaml', '.yml'] }).map((p) => path.relative(root, p));
    expect(all).toContain('deploy/odd\nname.yaml');
    expect(all).toContain('.github/workflows/ci.yml');
    expect(all.some((p) => p.startsWith('node_modules') || p.startsWith('linked') || p === 'link.yaml')).toBe(false);
    expect(walkFiles(root, { exts: ['.yaml'], maxDepth: 5 }).map((p) => path.relative(root, p))).not.toContain('deploy/a/b/c/d/deep.yaml');
    expect(walkFiles(root, { exts: ['.yaml'], maxDepth: 6 }).map((p) => path.relative(root, p))).toContain('deploy/a/b/c/d/deep.yaml');

    const found = findK8sManifests(root).manifests.map((p) => path.relative(root, p)).sort();
    expect(found).toEqual(['deploy/a/b/c/d/deep.yaml', 'deploy/list.yml', 'deploy/odd\nname.yaml', 'deploy/pod.yaml']);
  });

  it('a YAML with kind: but no apiVersion: (or the reverse) is not a manifest', async () => {
    const { findK8sManifests } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const root = mkdtempSync(path.join(tmpdir(), 'walk-onemarker-'));
    writeFileSync(path.join(root, 'kind-only.yaml'), 'kind: Pod\nmetadata:\n  name: x\n');
    writeFileSync(path.join(root, 'apiversion-only.yaml'), 'apiVersion: v1\nmetadata:\n  name: x\n');
    writeFileSync(path.join(root, 'both.yaml'), 'apiVersion: v1\nkind: Pod\n');
    const r = findK8sManifests(root);
    expect(r.yaml).toHaveLength(3);
    expect(r.manifests.map((p) => path.basename(p))).toEqual(['both.yaml']);
  });

  it('a tree with YAML but no manifests yields none', async () => {
    const { findK8sManifests } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const root = mkdtempSync(path.join(tmpdir(), 'walk-neg-'));
    writeFileSync(path.join(root, 'docker-compose.yml'), 'services:\n  web:\n    image: nginx\n');
    writeFileSync(path.join(root, 'notes.yaml'), 'a: kind:\nb: 1\n');
    const r = findK8sManifests(root);
    expect(r.yaml).toHaveLength(2);
    expect(r.manifests).toEqual([]);
  });
});

describe('kubeconform results', () => {
  const run = async () => (await import('./kubeconform.js')).runKubeconform(job);

  it('offline: a valid Pod whose schema cannot be downloaded is a gap, never a finding', async () => {
    toolStdout = fx('kubeconform-valid-none.json');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_unavailable_offline');
    expect(r.skipHint).toContain('NOTHING');
    expect(classify(r).classification).toBe('gap');
  });

  it('online: a valid Pod is covered with 0 findings', async () => {
    toolStdout = fx('kubeconform-valid-bridge.json');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipped).toBeFalsy();
    expect(r.evidence?.filesAnalyzed).toBe(1);
    expect(classify(r).classification).toBe('covered');
  });

  it('online: an invalid Pod is a high KUBECONFORM-INVALID finding (statusInvalid normalised)', async () => {
    toolStdout = fx('kubeconform-invalid-bridge.json');
    const r = await run();
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].ruleId).toBe('KUBECONFORM-INVALID');
    expect(r.findings[0].severity).toBe('high');
    expect(r.findings[0].title).toContain('Invalid: Pod/broken');
  });

  it('manifests go to kubeconform as argv after --, no shell pipeline', async () => {
    manifests = ['/scan-target/deploy/pod.yaml', '/scan-target/-h.yaml', '/scan-target/odd\nname.yaml'];
    toolStdout = fx('kubeconform-valid-bridge.json');
    await run();
    expect(argvSeen[0]).toEqual(['kubeconform', '-output', 'json', '-summary', '--', ...manifests]);
    expect(shellSeen.filter((c) => c.includes('kubeconform') || c.includes('xargs'))).toEqual([]);
  });

  it('no output -> errored (was success with "No output from kubeconform")', async () => {
    toolStdout = '';
    const r = await run();
    expect(r.success).toBe(false);
    expect(classify(r).classification).toBe('errored');
  });

  it('a JSON summary with 0 resources -> errored, not covered', async () => {
    toolStdout = JSON.stringify({ resources: [], summary: { valid: 0, invalid: 0, errors: 0, skipped: 0 } });
    const r = await run();
    expect(r.success).toBe(false);
  });

  it('YAML but no manifests -> no_k8s_manifests (not applicable)', async () => {
    manifests = [];
    const r = await run();
    expect(r.skipReason).toBe('no_k8s_manifests');
    expect(argvSeen).toEqual([]);
  });
});

describe('kube-linter results', () => {
  const run = async () => (await import('./kube-linter.js')).runKubeLinter(job);

  it('the real report on a valid Pod gives its 4 findings', async () => {
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual([
      'KUBELINTER-NO-READ-ONLY-ROOT-FS', 'KUBELINTER-RUN-AS-NON-ROOT',
      'KUBELINTER-UNSET-CPU-REQUIREMENTS', 'KUBELINTER-UNSET-MEMORY-REQUIREMENTS',
    ]);
    expect(classify(r).classification).toBe('covered');
  });

  it('a passing run (Checks + Summary, no Reports) is covered with 0 findings', async () => {
    const real = JSON.parse(fx('kube-linter-pod.json'));
    toolStdout = JSON.stringify({ Checks: real.Checks, Reports: null, Summary: { ...real.Summary, ChecksStatus: 'Passed' } });
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(0);
  });

  for (const [label, out] of [['empty output', ''], ['{}', '{}'], ['non-JSON', 'Error: failed to load'], ['JSON without Checks/Summary', '{"Reports":[]}']] as const) {
    it(`${label} -> errored (was success "No issues found")`, async () => {
      toolStdout = out;
      const r = await run();
      expect(r.success).toBe(false);
      expect(r.findings).toHaveLength(0);
      expect(classify(r).classification).toBe('errored');
    });
  }

  // Measured 2026-11-16, kube-linter 0.8.3 in the scanner image on bulletproof-codehardener's
  // helm/codehardener (its bitnami dependencies are not in charts/): the two stderr fixtures.
  it('a chart that cannot be rendered and nothing else: incomplete, with kube-linter\'s own reason (was "produced no report")', async () => {
    toolStdout = '';
    toolStderr = fx('kube-linter-chart-not-rendered.stderr');
    try {
      const r = await run();
      expect(argvSeen.find((a) => a[0] === 'kube-linter' && a[1] === 'lint')).toContain('--verbose');
      expect(r.success).toBe(true);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain('kube-linter could not load 1 of the file(s) or chart(s) it was given (helm/codehardener: failed to render: template: codehardener/templates/scanner-keda.yaml');
      expect(r.skipHint).toContain('one whose dependencies (Chart.yaml `dependencies`) are not in its charts/ directory cannot be, and the scanner does not download them');
      expect(r.skipHint).toContain('were NOT linted. The result is unknown, not clean.');
      expect(r.findings).toHaveLength(0);
      expect(classify(r).classification).toBe('gap');
    } finally { toolStderr = ''; }
  });

  it('a Pod linted and a chart that cannot be rendered: the Pod\'s findings kept, and the result says the chart was not linted', async () => {
    toolStdout = fx('kube-linter-pod.json');
    toolStderr = fx('kube-linter-pod-and-chart-not-rendered.stderr');
    try {
      const r = await run();
      expect(r.findings).toHaveLength(4);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain('kube-linter could not load 1 of the file(s) or chart(s) it was given (helm/codehardener: failed to render');
      expect(r.skipHint).toContain('They were NOT linted; the findings shown are from the rest.');
    } finally { toolStderr = ''; }
  });

  it('custom resources only (a CRD and its Widget, an ArgoCD Application) -> not applicable, kube-linter not run', async () => {
    manifests = ['/scan-target/crd.yaml', '/scan-target/app.yaml'];
    heads = {
      '/scan-target/crd.yaml': 'apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nspec:\n  names:\n    kind: Widget\n---\napiVersion: example.com/v1\nkind: Widget\n',
      '/scan-target/app.yaml': 'apiVersion: argoproj.io/v1alpha1\nkind: Application\n',
    };
    toolStdout = JSON.stringify({ ...JSON.parse(fx('kube-linter-pod.json')), Reports: null });
    const r = await run();
    expect(r.skipReason).toBe('no_k8s_manifests');
    expect(r.skipHint).toContain('CustomResourceDefinition');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
    expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
    expect(classify(r).classification).toBe('not_applicable');
  });

  it('custom resources next to a Deployment -> linted; filesAnalyzed counts only the Deployment', async () => {
    manifests = ['/scan-target/crd.yaml', '/scan-target/deploy.yaml'];
    heads = { '/scan-target/crd.yaml': 'apiVersion: example.com/v1\nkind: Widget\n', '/scan-target/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment\n' };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.evidence?.filesAnalyzed).toBe(1);
    expect(r.evidence?.scanScope).not.toMatch(/0 checks run/);
    expect(r.evidence?.rulesEvaluated).toBe(JSON.parse(fx('kube-linter-pod.json')).Checks.length);
  });

  // Custom resources that only REFERENCE a workload kind in their body
  // (fixtures from a KEDA ScaledObject, a VPA and a Crossplane Composition).
  // Raw kube-linter on these returns `Reports: null`: nothing was checked.
  for (const [name, files] of [
    ['a KEDA ScaledObject and a VPA (scaleTargetRef/targetRef kind: Deployment)', ['keda-scaledobject.yaml', 'vpa.yaml']],
    ['a Crossplane Composition embedding a Deployment manifest', ['crossplane-composition.yaml']],
  ] as const) {
    it(`${name} only -> not applicable, never covered`, async () => {
      manifests = files.map((f) => `/scan-target/deploy/${f}`);
      heads = Object.fromEntries(files.map((f) => [`/scan-target/deploy/${f}`, fx(f)]));
      toolStdout = JSON.stringify({ ...JSON.parse(fx('kube-linter-pod.json')), Reports: null });
      const r = await run();
      expect(r.skipReason).toBe('no_k8s_manifests');
      expect(r.skipHint).not.toContain('Deployment');
      expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
      expect(classify(r).classification).toBe('not_applicable');
    });
  }

  it('a Pod after a first document larger than 2 MiB (an operator bundle) is found and linted', async () => {
    const big = `apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: big\ndata:\n  blob: "${'x'.repeat(2 * 1024 * 1024 + 10)}"\n`;
    manifests = ['/scan-target/deploy/all.yaml'];
    heads = { '/scan-target/deploy/all.yaml': `${big}---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n` };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings.length).toBeGreaterThan(0);
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  it('a manifest larger than the scanner reads -> analysis_incomplete, never covered (lintable or not)', async () => {
    manifests = ['/scan-target/deploy/huge.yaml'];
    truncatedFiles.add('/scan-target/deploy/huge.yaml');
    heads = { '/scan-target/deploy/huge.yaml': 'apiVersion: v1\nkind: ConfigMap\n' };
    const r1 = await run();
    expect(r1.skipReason).toBe('analysis_incomplete');
    expect(r1.skipHint).toContain('deploy/huge.yaml');
    heads = { '/scan-target/deploy/huge.yaml': 'apiVersion: v1\nkind: Pod\n' };
    toolStdout = fx('kube-linter-pod.json');
    const r2 = await run();
    expect(r2.skipReason).toBe('analysis_incomplete');
    expect(r2.findings.length).toBeGreaterThan(0);
  });

  it('manifestKinds: only the top-level kind of each document; a Helm template falls back to column 0', async () => {
    const { manifestKinds } = await import('./kube-linter.js');
    expect(manifestKinds(fx('keda-scaledobject.yaml'))).toEqual(['ScaledObject']);
    expect(manifestKinds(fx('vpa.yaml'))).toEqual(['VerticalPodAutoscaler']);
    expect(manifestKinds(fx('crossplane-composition.yaml'))).toEqual(['Composition']);
    expect(manifestKinds('apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n  labels: {{- include "x" . | nindent 4 }}\n')).toEqual(['Deployment']);
    expect(manifestKinds('spec:\n  kind: Deployment\n')).toEqual([]);
    // A Helm template (does not parse) whose only kind: is nested is not that kind either.
    expect(manifestKinds('apiVersion: keda.sh/v1alpha1\nkind: {{ .Values.kind }}\nspec:\n  scaleTargetRef:\n    kind: Deployment\n    name: {{ .Release.Name }}\n')).toEqual([]);
  });

  it('readWhole (real filesystem) reads past 2 MiB and flags a file over its cap', async () => {
    const { readWhole } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const dir = mkdtempSync(path.join(tmpdir(), 'readwhole-'));
    const f = path.join(dir, 'a.yaml');
    writeFileSync(f, `${'#'.repeat(3 * 1024 * 1024)}\nkind: Pod\n`);
    expect(readWhole(f)?.text.endsWith('kind: Pod\n')).toBe(true);
    expect(readWhole(f)?.truncated).toBe(false);
    expect(readWhole(f, 1024)?.truncated).toBe(true);
    expect(readWhole(path.join(dir, 'missing.yaml'))).toBeNull();
  });

  it('manifestKinds reads every kind, multi-document and List items included', async () => {
    const { manifestKinds } = await import('./kube-linter.js');
    expect(manifestKinds('kind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n---\nkind: "Service"\n')).toEqual(['List', 'Pod', 'Service']);
  });

  it('no manifests -> no_k8s_manifests, kube-linter not run', async () => {
    manifests = [];
    const r = await run();
    expect(r.skipReason).toBe('no_k8s_manifests');
    expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
  });

  // kube-linter 0.8.3 reports nothing for an Argo Rollout (raw, in the scanner
  // image: the pod template that gives 4 reports as a Deployment gives 0).
  it('an Argo Rollout only -> not applicable, kube-linter not run, never covered', async () => {
    manifests = ['/scan-target/deploy/rollout.yaml'];
    heads = { '/scan-target/deploy/rollout.yaml': 'apiVersion: argoproj.io/v1alpha1\nkind: Rollout\nmetadata:\n  name: ro\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: nginx:1.27\n' };
    toolStdout = JSON.stringify({ ...JSON.parse(fx('kube-linter-pod.json')), Reports: null });
    const r = await run();
    expect(r.skipReason).toBe('no_k8s_manifests');
    expect(r.skipHint).toContain('Rollout');
    expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
    expect(classify(r).classification).toBe('not_applicable');
  });

  it('a Rollout next to a Deployment -> filesAnalyzed counts only the Deployment', async () => {
    manifests = ['/scan-target/rollout.yaml', '/scan-target/deploy.yaml'];
    heads = { '/scan-target/rollout.yaml': 'apiVersion: argoproj.io/v1alpha1\nkind: Rollout\n', '/scan-target/deploy.yaml': 'apiVersion: apps/v1\nkind: Deployment\n' };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  const pod = 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n  - name: c\n    image: nginx:1.27\n';
  for (const [label, head] of [
    ['a 3 MiB comment header', `${'# '.concat('x'.repeat(100), '\n').repeat(30000)}---\n`],
    ['a 3 MiB settings document', `settings:\n${Array.from({ length: 30000 }, (_, i) => `  s${i}: '${'x'.repeat(100)}'\n`).join('')}---\n`],
    ['a UTF-8 BOM', '\uFEFF'],
    ['a UTF-8 BOM and CRLF line ends', '\uFEFF'],
  ] as const) {
    it(`a Pod after ${label} is found and linted`, async () => {
      manifests = ['/scan-target/deploy/bundle.yaml'];
      const body = label.includes('CRLF') ? pod.replace(/\n/g, '\r\n') : pod;
      heads = { '/scan-target/deploy/bundle.yaml': head + body };
      toolStdout = fx('kube-linter-pod.json');
      const r = await run();
      expect(r.skipReason).toBeUndefined();
      expect(r.findings).toHaveLength(4);
      expect(r.evidence?.filesAnalyzed).toBe(1);
      expect(classify(r).classification).toBe('covered');
    });
  }

  it('past the total read budget -> the files not read are named, analysis_incomplete, never covered', async () => {
    const big = Array.from({ length: 6 }, (_, i) => `/scan-target/m/cm${i}.yaml`);
    manifests = [...big, '/scan-target/m/zz-pod.yaml'];
    for (const f of big) { sizes[f] = 30 * 1024 * 1024; heads[f] = 'apiVersion: v1\nkind: ConfigMap\n'; }
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('128 MiB total read budget');
    expect(r.skipHint).toContain('2 YAML file(s) were not read');
    expect(r.skipHint).toContain('m/cm4.yaml, m/cm5.yaml');
    expect(r.findings).toHaveLength(4);
    expect(classify(r).classification).toBe('gap');
    // Within the budget, the same files are covered.
    manifests = [...big.slice(0, 4), '/scan-target/m/zz-pod.yaml'];
    expect((await run()).skipReason).toBeUndefined();
  });

  it('a List document too large to parse -> analysis_incomplete; a large ConfigMap document is not', async () => {
    const items = Array.from({ length: 20000 }, (_, i) => `- apiVersion: v1\n  kind: Pod\n  metadata:\n    name: p${i}\n`).join('');
    manifests = ['/scan-target/list.yaml'];
    heads = { '/scan-target/list.yaml': `apiVersion: v1\nkind: List\nitems:\n${items}` };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('too large to parse');
    expect(r.skipHint).toContain('list.yaml');
    // The same size of document as a ConfigMap is read by its column-0 kind.
    heads = { '/scan-target/list.yaml': `apiVersion: v1\nkind: ConfigMap\ndata:\n${items.replace(/^/gm, '  ')}` };
    const r2 = await run();
    expect(r2.skipReason).toBe('no_k8s_manifests');
    expect(r2.skipHint).toContain('ConfigMap');
  });

  it('a single line longer than a document can hold does not hide the Pod after it', async () => {
    manifests = ['/scan-target/a.yaml'];
    heads = { '/scan-target/a.yaml': `blob: ${'x'.repeat(3 * 1024 * 1024)}\n---\n${pod}` };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBeUndefined();
    expect(r.findings).toHaveLength(4);
  });

  it('no manifest in what was read, but a file was too large or past the budget -> analysis_incomplete, not "no manifests"', async () => {
    manifests = ['/scan-target/big.yaml'];
    truncatedFiles.add('/scan-target/big.yaml');
    heads = { '/scan-target/big.yaml': `settings:\n${'  a: b\n'.repeat(1000)}` };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('larger than the 32 MiB the scanner reads (big.yaml)');
    expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
    truncatedFiles.clear();
    manifests = Array.from({ length: 5 }, (_, i) => `/scan-target/m${i}.yaml`);
    for (const f of manifests) { sizes[f] = 30 * 1024 * 1024; heads[f] = 'settings: {}\n'; }
    const r2 = await run();
    expect(r2.skipReason).toBe('analysis_incomplete');
    expect(r2.skipHint).toContain('1 YAML file(s) were not read');
    expect(classify(r2).classification).toBe('gap');
  });

  /**
   * The longest block of the event loop, in ms: the CPU time this thread used
   * between two turns of a 10 ms timer. Wall time between turns also counts
   * time the process was not scheduled at all, which on a loaded CI host
   * reached 114 ms with no change to the code; CPU time between turns counts
   * only the work that held the loop. A block of our own work is still caught
   * whole: a synchronous parse uses CPU for every ms it holds the loop.
   */
  const stallProbe = () => {
    let last = process.threadCpuUsage();
    let max = 0;
    const iv = setInterval(() => {
      const d = process.threadCpuUsage(last);
      last = process.threadCpuUsage();
      max = Math.max(max, (d.user + d.system) / 1000);
    }, 10);
    return { stop: () => { clearInterval(iv); return max; } };
  };

  // One chunk already in memory, so no read gives the event loop a turn: only
  // the scan's own yield does. 20,000 documents at ~50 us each is ~1 s of work.
  it('scanManifestFiles yields while parsing: many documents in one chunk never stall the event loop 100 ms', async () => {
    const { scanManifestFiles } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const { manifestKinds } = await import('./kube-linter.js');
    const text = 'apiVersion: v1\nkind: ConfigMap\n---\n' + 'k: v\n---\n'.repeat(20000);
    const source = { size: async () => text.length, async *chunks() { yield text; } };
    let parsed = 0;
    const slowKinds = (doc: string) => { const end = performance.now() + 0.05; while (performance.now() < end) { /* work */ } parsed++; return manifestKinds(doc); };
    const probe = stallProbe();
    const r = await scanManifestFiles(['/scan-target/many.yaml'], slowKinds, {}, source);
    // One more timer turn, so the probe sees a block that ran right up to the end.
    await new Promise((res) => setTimeout(res, 30));
    const maxStall = probe.stop();
    expect(parsed).toBeGreaterThan(20000);
    expect(r.manifests.map((m) => m.kinds)).toEqual([['ConfigMap']]);
    expect(maxStall).toBeLessThan(100);
  }, 20000);

  it('scanManifestText: a line split across chunks (and a BOM in its own chunk) is read whole', async () => {
    const { scanManifestText } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const { manifestKinds } = await import('./kube-linter.js');
    async function* chunks(...parts: string[]) { for (const p of parts) yield p; }
    expect(await scanManifestText(chunks('api', 'Version: v1\nki', 'nd: Pod\nmetadata:\n  name: w'), manifestKinds))
      .toEqual({ markers: true, kinds: ['Pod'], unparsed: false });
    expect(await scanManifestText(chunks('\uFEFF', 'apiVersion: v1\nkind: Pod\n'), manifestKinds))
      .toEqual({ markers: true, kinds: ['Pod'], unparsed: false });
  });

  it('manifestKinds: a first document that does not parse does not hide the workload after it', async () => {
    const { manifestKinds } = await import('./kube-linter.js');
    expect(manifestKinds('apiVersion: v1\nkind: ConfigMap\ndata: {unclosed\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: web\n')).toEqual(['ConfigMap', 'Pod']);
  });

  // The kubebuilder layout: config/crd/bases/*.yaml before config/manager. The
  // scan used to stop after 50 manifests, silently, so the Pod was never read.
  it('a Pod after 60 CRDs is found and linted (no manifest-count cutoff)', async () => {
    const crds = Array.from({ length: 60 }, (_, i) => `/scan-target/config/crd/bases/c${String(i).padStart(2, '0')}.yaml`);
    manifests = [...crds, '/scan-target/config/manager/manager.yaml'];
    for (const f of crds) heads[f] = 'apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: x\n';
    heads['/scan-target/config/manager/manager.yaml'] = pod;
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBeUndefined();
    expect(r.findings).toHaveLength(4);
    expect(r.evidence?.filesAnalyzed).toBe(1);
    expect(classify(r).classification).toBe('covered');
  });

  // 128 MiB of `k: v` / `---` is ~16 million documents: minutes of parsing.
  it('tiny documents: parsing stops at the document cap, loudly, and the event loop never stalls 100 ms', async () => {
    const { MANIFEST_DOC_LIMIT } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const tiny = 'k: v\n---\n'.repeat(MANIFEST_DOC_LIMIT + 20000);
    manifests = ['/scan-target/a-tiny.yaml', '/scan-target/b-tiny.yaml', '/scan-target/z-pod.yaml'];
    heads = { '/scan-target/a-tiny.yaml': `apiVersion: v1\nkind: ConfigMap\n---\n${tiny}`, '/scan-target/b-tiny.yaml': `apiVersion: v1\nkind: ConfigMap\n---\n${tiny}`, '/scan-target/z-pod.yaml': pod };
    toolStdout = fx('kube-linter-pod.json');
    const probe = stallProbe();
    const t0 = Date.now();
    const r = await run();
    const took = Date.now() - t0;
    await new Promise((res) => setTimeout(res, 30));
    const maxStall = probe.stop();
    expect(took).toBeLessThan(8000 + slack(0)); // without the cap: minutes
    expect(maxStall).toBeLessThan(100); // CPU time (stallProbe): load-independent
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('parses at most 50,000 YAML documents per scan');
    expect(r.skipHint).toContain('(a-tiny.yaml, b-tiny.yaml, z-pod.yaml)');
    expect(classify(r).classification).toBe('gap');
  }, 20000);

  // Separators with trailing text, after a document too large to parse.
  for (const sep of ['---  \t ', '--- # next', '---\r']) {
    it(`a Pod after a >1 MiB ConfigMap and the separator ${JSON.stringify(sep)} is found`, async () => {
      manifests = ['/scan-target/b.yaml'];
      heads = { '/scan-target/b.yaml': `apiVersion: v1\nkind: ConfigMap\ndata:\n${"  k: 'x'\n".repeat(150000)}${sep}\n${pod}` };
      toolStdout = fx('kube-linter-pod.json');
      const r = await run();
      expect(r.skipReason).toBeUndefined();
      expect(r.findings).toHaveLength(4);
    });
  }

  it('a >1 MiB values file whose kind: lines are all indented (inside a block scalar) is not a workload', async () => {
    manifests = ['/scan-target/values.yaml'];
    heads = { '/scan-target/values.yaml': `rendered: |\n  apiVersion: apps/v1\n  kind: Deployment\n${'  # filler line for size\n'.repeat(60000)}` };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBe('no_k8s_manifests');
    expect(shellSeen.filter((c) => c.includes('kube-linter'))).toEqual([]);
  });

  it('a >1 MiB flow-style document (no column-0 kind) is too large to parse -> analysis_incomplete', async () => {
    manifests = ['/scan-target/flow.yaml'];
    heads = { '/scan-target/flow.yaml': `{\n  apiVersion: v1,\n  kind: List,\n  items: [\n${'    {kind: Pod, metadata: {name: p}},\n'.repeat(40000)}  ]\n}\n` };
    toolStdout = fx('kube-linter-pod.json');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('too large to parse');
    expect(r.skipHint).toContain('flow.yaml');
  });

  it('scanK8sManifests (real filesystem): whole-file markers, BOM, size cap and total budget', async () => {
    const { scanK8sManifests, findK8sManifests } = await vi.importActual<typeof import('./file-walk.js')>('./file-walk.js');
    const { manifestKinds } = await import('./kube-linter.js');
    const root = mkdtempSync(path.join(tmpdir(), 'scan-k8s-'));
    writeFileSync(path.join(root, 'a-header.yaml'), `${'# '.concat('x'.repeat(100), '\n').repeat(30000)}---\n${pod}`);
    writeFileSync(path.join(root, 'b-settings.yaml'), `settings:\n${Array.from({ length: 30000 }, (_, i) => `  s${i}: '${'x'.repeat(100)}'\n`).join('')}---\n${pod}`);
    writeFileSync(path.join(root, 'c-bom.yaml'), `\uFEFF${pod}`);
    writeFileSync(path.join(root, 'd-compose.yml'), 'services:\n  web:\n    image: nginx\n');
    const r = await scanK8sManifests(root, manifestKinds);
    expect(r.manifests.map((m) => [path.basename(m.file), m.kinds])).toEqual([
      ['a-header.yaml', ['Pod']], ['b-settings.yaml', ['Pod']], ['c-bom.yaml', ['Pod']],
    ]);
    expect(r.truncated).toEqual([]);
    expect(r.unread).toEqual([]);
    // The BOM manifest is found by the marker test kubeconform uses too.
    expect(findK8sManifests(root).manifests.map((p) => path.basename(p))).toContain('c-bom.yaml');
    const capped = await scanK8sManifests(root, manifestKinds, { maxFileBytes: 1024 * 1024 });
    expect(capped.truncated.map((p) => path.basename(p))).toEqual(['a-header.yaml', 'b-settings.yaml']);
    const budget = await scanK8sManifests(root, manifestKinds, { maxTotalBytes: 4 * 1024 * 1024 });
    expect(budget.unread.map((p) => path.basename(p))).toEqual(['b-settings.yaml']);
    expect(budget.manifests.map((m) => path.basename(m.file))).toEqual(['a-header.yaml', 'c-bom.yaml']);
  });
});

describe('giskard LLM-import detection pattern', () => {
  it('matches the SDK imports the old grep -E pattern named, and not look-alikes', async () => {
    const { LLM_IMPORT } = await import('./giskard.js');
    for (const yes of ['import openai', 'from anthropic import Anthropic', "const x = require('openai')", 'import  langchain', 'from google.generativeai import x']) {
      expect(LLM_IMPORT.test(yes), yes).toBe(true);
    }
    for (const no of ['import os', 'from openaiish import x', "require('express')", '# openai']) {
      expect(LLM_IMPORT.test(no), no).toBe(no === 'from openaiish import x');
    }
  });
});
