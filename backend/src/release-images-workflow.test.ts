/**
 * No image is published without a scan, a signature and an SBOM, and nothing is pushed before
 * the scan. Checks .github/workflows/release-images.yml and scripts/check-image-scan.mjs.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { load as loadYaml } from 'js-yaml';
import { beforeAll, describe, expect, it } from 'vitest';

const ROOT = path.join(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'scripts', 'check-image-scan.mjs');
const SOURCE = readFileSync(path.join(ROOT, '.github', 'workflows', 'release-images.yml'), 'utf8');

type Step = { uses?: string; run?: string; if?: string; with?: Record<string, unknown>; env?: Record<string, string>; 'continue-on-error'?: unknown };
type Job = {
  needs?: string | string[]; if?: string; permissions?: Record<string, string>; steps: Step[]; 'continue-on-error'?: unknown;
  strategy?: { matrix: { image: string[]; arch: string[] } };
};
type Workflow = {
  on: { workflow_dispatch: { inputs: Record<string, unknown> } };
  permissions: Record<string, string>; env: Record<string, string>; jobs: Record<string, Job>;
};

const parse = (source: string) => loadYaml(source) as Workflow;
const needs = (job: Job) => ([] as string[]).concat(job.needs ?? []);
const text = (step: Step) => `${step.uses ?? ''}\n${step.run ?? ''}`;
const DRY_RUN_OFF = "${{ needs.prepare.outputs.dry_run == 'false' }}";
/** Every command and action that can change a registry or a release, or sign. */
const WRITES = /docker\/login-action|\bdocker push\b|imagetools create(?! --dry-run)|docker:\/\/|cosign (sign|attest) |gh release (create|upload)/;

/** Everything that would let an image out unscanned, unsigned or without SBOM; empty when sound. */
function problems(source: string): string[] {
  const workflow = parse(source);
  const build = workflow.jobs['build']!;
  const gate = workflow.jobs['gate']!;
  const publish = workflow.jobs['publish']!;
  const assets = workflow.jobs['assets']!;
  const found: string[] = [];
  const check = (ok: boolean, problem: string) => { if (!ok) found.push(problem); };

  const matrix = build.strategy!.matrix;
  const images = workflow.env['IMAGES']!.split(' ');
  check([...images].sort().join() === [...matrix.image].sort().join(), 'the signed images are not the built images');
  check(matrix.arch.join() === 'amd64,arm64', 'a platform is missing');

  // Build job: build locally, scan that folder, SBOM of that folder, rule, and only then push it.
  const at = (pattern: RegExp) => build.steps.findIndex((step) => pattern.test(text(step)));
  const order = [
    at(/^docker\/build-push-action@/),
    at(/^aquasecurity\/trivy-action@/),
    at(/"\$SYFT" scan "oci-dir:\$RUNNER_TEMP\/image"/),
    at(/node scripts\/check-image-scan\.mjs "\$IMAGE" "\$ARCH" "\$RUNNER_TEMP\/scan\.json"$/m),
  ];
  if (order.some((index) => index < 0)) return [...found, 'the build job lacks the build, the scan, the SBOM or the rule'];
  check(order.every((index, i) => i === 0 || index > order[i - 1]!), 'build, scan, SBOM and rule are out of order');
  for (const index of order) {
    const step = build.steps[index]!;
    check(!step.if && !step['continue-on-error'], `step ${index} of the build job can be skipped or ignored`);
  }
  const builder = build.steps[order[0]!]!.with!;
  check(builder['outputs'] === 'type=oci,dest=${{ runner.temp }}/image,tar=false' && !builder['push'], 'the build does not stay local');
  check(build.steps.filter((step) => /build-push-action|docker (buildx )?build /.test(text(step))).length === 1, 'the build job builds more than once');
  const scan = build.steps[order[1]!]!.with!;
  check(scan['input'] === '${{ runner.temp }}/image', 'the scan does not read the built image');
  check(scan['severity'] === 'HIGH,CRITICAL', 'the scan has another severity');
  check(!['ignore-unfixed', 'ignore-policy', 'trivyignores', 'trivy-config', 'skip-dirs', 'skip-files', 'vuln-type'].some((name) => name in scan), 'the scan hides findings');
  build.steps.forEach((step, index) => {
    if (WRITES.test(text(step))) check(index > order[3]!, `step ${index} of the build job writes before the rule`);
  });

  // Nothing after the build job runs unless every build passed and the gate looked at all of them.
  const gated = gate.steps.map(text).join('\n');
  check(needs(gate).includes('build') && !gate.if, 'the gate does not wait for every build');
  check(/for image in \$IMAGES/.test(gated) && /check-image-scan\.mjs/.test(gated) && /spdx\.json/.test(gated), 'the gate does not check every scan and SBOM');
  for (const job of ['secrets', 'build', 'gate']) check(needs(publish).includes(job), `publish does not wait for ${job}`);
  check(publish.if === DRY_RUN_OFF, 'publish has another condition');
  check(needs(assets).includes('publish') && !assets.if, 'the release files do not wait for publish');
  for (const job of Object.values(workflow.jobs)) check(!job['continue-on-error'], 'a job may fail without stopping the release');

  // Publish job: sign, attest and verify every image, then set the tags, last.
  const runs = publish.steps.map((step) => step.run ?? '');
  const sign = runs.findIndex((run) => [
    /for image in \$IMAGES/, /cosign sign --yes "\$ref"/, /for arch in amd64 arm64/, /cosign attest --yes --type spdxjson/,
    /cosign verify "\$ref" "\$\{signer\[@\]\}"/, /cosign verify-attestation "\$ref" --type spdxjson "\$\{signer\[@\]\}"/,
  ].every((pattern) => pattern.test(run)));
  const tag = runs.findIndex((run) => /imagetools create -t/.test(run));
  check(sign >= 0, 'an image is not signed, attested and verified');
  check(tag > sign && /for image in \$IMAGES/.test(runs[tag] ?? ''), 'the release tags are not set after the signature');
  check(!runs.some((run, index) => index !== tag && /imagetools create(?! --dry-run)/.test(run)), 'a tag is set elsewhere');
  check(publish.steps.every((step) => !step.if && !step['continue-on-error']), 'a step of publish can be skipped or ignored');

  // In the jobs that a dry run reaches, every writing step needs the dry run off.
  for (const [name, job] of Object.entries(workflow.jobs)) {
    if (name === 'publish' || name === 'assets') continue;
    for (const step of job.steps) if (WRITES.test(text(step))) check(step.if === DRY_RUN_OFF, `a dry run writes in ${name}`);
  }
  return found;
}

describe('the image release workflow', () => {
  it('scans, signs and describes every image before it is published', () => {
    expect(problems(SOURCE)).toEqual([]);
  });

  const scanStep = / {6}- name: Scan with trivy[\s\S]*?(?=\n {6}- uses: anchore)/;
  const ruleStep = / {6}- name: Apply the release rule[\s\S]*?\n\n/;
  const pushStep = / {6}- name: Push the scanned image[\s\S]*?\n\n/;
  /** Each change would let something out; the check above must notice it. */
  it.each<[string, (source: string) => string]>([
    ['an image built but not signed', (s) => s.replace('IMAGES: backend scanner scanner-extended', 'IMAGES: backend scanner')],
    ['a new image in the matrix only', (s) => s.replace('image: [backend,', 'image: [extra, backend,')],
    ['no scan', (s) => s.replace(scanStep, '')],
    ['no release rule', (s) => s.replace(ruleStep, '')],
    ['a scan whose failure is ignored', (s) => s.replace('        id: scan\n', '        id: scan\n        continue-on-error: true\n')],
    ['a rule that can be skipped', (s) => s.replace('        id: rule\n', '        id: rule\n        if: ${{ github.actor }}\n')],
    ['a rule whose result is ignored', (s) => s.replace('"$RUNNER_TEMP/scan.json"\n\n', '"$RUNNER_TEMP/scan.json" || true\n\n')],
    ['a blanket ignore', (s) => s.replace('          scanners: vuln\n', '          scanners: vuln\n          ignore-unfixed: true\n')],
    ['a build that pushes', (s) => s.replace(',tar=false', ',tar=false,push=true')],
    ['a push before the scan', (s) => {
      const push = pushStep.exec(s)![0];
      return s.replace(push, () => '').replace('      - name: Scan with trivy', () => `${push}      - name: Scan with trivy`);
    }],
    ['no SBOM', (s) => s.replace('"$SYFT" scan', '"$SYFT" version')],
    ['no SBOM attestation', (s) => s.replace('cosign attest --yes --type spdxjson', 'true')],
    ['no signature', (s) => s.replace('cosign sign --yes "$ref"', 'true')],
    ['no verification', (s) => s.replace('quiet cosign verify "$ref"', 'true')],
    ['publishing without the gate', (s) => s.replace('needs: [prepare, secrets, build, gate]', 'needs: [prepare, secrets, build]')],
    ['publishing without the builds', (s) => s.replace('needs: [prepare, secrets, build, gate]', 'needs: [prepare, secrets, gate]')],
    ['publishing after a failed build', (s) => s.replace(/(name: Sign and publish[\s\S]*?if: \$\{\{ )/, '$1always() && ')],
    ['a registry login on a dry run', (s) => s.replace("        if: ${{ needs.prepare.outputs.dry_run == 'false' }}\n", '')],
    ['tags set while joining', (s) => s.replace('imagetools create --dry-run', 'imagetools create -t x')],
  ])('the check notices %s', (_name, change) => {
    const changed = change(SOURCE);
    expect(changed).not.toBe(SOURCE);
    expect(problems(changed)).not.toEqual([]);
  });

  it('is a dry run by default when started by hand, and a release runs on its tag only', () => {
    const workflow = parse(SOURCE);
    expect(workflow.on.workflow_dispatch.inputs).toEqual({ dry_run: expect.objectContaining({ type: 'boolean', default: true }) });
    const step = workflow.jobs['prepare']!.steps.find(({ env }) => env?.['DRY_RUN'])!;
    expect(step.env!['DRY_RUN']).toBe("${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}");
    expect(step.run).toContain('[ "$GITHUB_REF" = "refs/tags/v$version" ]');
  });

  it('pins every action by commit, puts no expression in a script, and gives each job only its rights', () => {
    const workflow = parse(SOURCE);
    for (const step of Object.values(workflow.jobs).flatMap((job) => job.steps)) {
      if (step.uses) expect(step.uses).toMatch(/@[0-9a-f]{40}$/);
      expect(step.run ?? '').not.toContain('${{');
      if (step.uses?.startsWith('actions/checkout@')) expect(step.with?.['persist-credentials']).toBe(false);
    }
    expect(workflow.env['SKOPEO']).toMatch(/@sha256:[0-9a-f]{64}$/);
    expect(workflow.permissions).toEqual({ contents: 'read' });
    expect(Object.fromEntries(Object.entries(workflow.jobs).map(([name, job]) => [name, job.permissions]))).toEqual({
      prepare: { contents: 'read' },
      secrets: { contents: 'read' },
      build: { contents: 'read', packages: 'write' },
      gate: { contents: 'read' },
      publish: { packages: 'write', 'id-token': 'write' },
      assets: { contents: 'write' },
    });
  });
});

describe('the image release rule', () => {
  type Rule = {
    IMAGES: string[];
    acceptanceProblems: (file: unknown, today: string) => string[];
    judge: (report: unknown, image: string, acceptances: unknown[]) => Record<'blocking' | 'accepted' | 'unfixed', unknown[]>;
  };
  let rule: Rule;
  beforeAll(async () => { rule = (await import(pathToFileURL(SCRIPT).href)) as Rule; });

  const finding = (id: string, more = {}) => ({
    VulnerabilityID: id, PkgName: 'left-pad', InstalledVersion: '1.0.0', Severity: 'HIGH', Status: 'fixed', FixedVersion: '1.0.1', ...more,
  });
  const report = (...list: unknown[]) => ({
    Metadata: { OS: { Family: 'alpine' }, ImageConfig: { architecture: 'amd64' } },
    Results: [{ Target: 'alpine', Class: 'os-pkgs' }, { Target: 'Node.js', Class: 'lang-pkgs', Vulnerabilities: list }],
  });
  const entry = {
    image: 'scanner', id: 'CVE-2026-10001', package: 'left-pad', reason: 'the affected function is never called here',
    accepted: '2027-01-01', expires: '2027-03-01',
  };
  const run = (content: unknown, arch = 'amd64') => {
    const file = path.join(mkdtempSync(path.join(tmpdir(), 'image-scan-')), 'report.json');
    writeFileSync(file, typeof content === 'string' ? content : JSON.stringify(content));
    return spawnSync(process.execPath, [SCRIPT, 'scanner', arch, file], { encoding: 'utf8' });
  };

  it('knows the same images as the workflow', () => {
    expect([...rule.IMAGES].sort()).toEqual([...parse(SOURCE).jobs['build']!.strategy!.matrix.image].sort());
  });

  it('stops on a finding in an application package, with or without a fix', () => {
    const stopped = run(report(finding('CVE-2026-10001')));
    expect(stopped.status).toBe(1);
    expect(stopped.stdout).toContain('CVE-2026-10001 left-pad 1.0.0 (fixed in: 1.0.1)');
    const noFix = run(report(finding('CVE-2026-10002', { Status: 'affected', FixedVersion: undefined })));
    expect(noFix.status).toBe(1);
    expect(noFix.stdout).toContain('STOPS THE RELEASE: HIGH CVE-2026-10002 left-pad 1.0.0 (fixed in: none)');
  });

  it('stops on a finding in an operating-system package with a fix, and shows one without', () => {
    const system = (more = {}) => ({
      ...report(), Results: [{ Target: 'alpine', Class: 'os-pkgs', Vulnerabilities: [finding('CVE-2026-10004', more)] }],
    });
    expect(run(system()).status).toBe(1);
    const passed = run(system({ Status: 'affected', FixedVersion: undefined }));
    expect(passed.status).toBe(0);
    expect(passed.stdout).toContain('operating system, no fix yet: HIGH CVE-2026-10004');
  });

  it('stops on a finding without a fix when the kind of package is not known', () => {
    const unknown = { ...report(), Results: [{ Target: 'alpine', Class: 'os-pkgs' }, { Target: 'x', Vulnerabilities: [finding('CVE-2026-10005', { Status: 'affected', FixedVersion: undefined })] }] };
    expect(run(unknown).status).toBe(1);
  });

  it.each<[string, unknown, string?]>([
    ['no JSON', 'not json'],
    ['an empty report', {}],
    ['no package results', { ...report(), Results: [] }],
    ['the other platform', report(), 'arm64'],
  ])('stops on a report that is not usable: %s', (_name, content, arch) => {
    expect(run(content, arch).status).toBe(2);
  });

  it('accepts one advisory in one package of one image, no more', () => {
    const scanned = report(finding('CVE-2026-10001'), finding('CVE-2026-10003'), finding('CVE-2026-10001', { PkgName: 'other' }));
    const result = rule.judge(scanned, 'scanner', [entry]);
    expect([result.accepted.length, result.blocking.length]).toEqual([1, 2]);
    expect(rule.judge(scanned, 'backend', [entry]).accepted).toEqual([]);
  });

  it.each<[string, Record<string, unknown>]>([
    ['no reason', { reason: '' }],
    ['a pattern instead of an advisory', { id: 'CVE-*' }],
    ['a pattern instead of a package', { package: '*' }],
    ['no image', { image: undefined }],
    ['no end date', { expires: undefined }],
    ['an end date after more than 90 days', { expires: '2027-06-01' }],
    ['a date that does not exist', { expires: '2027-02-30' }],
  ])('refuses an exception with %s', (_name, change) => {
    expect(rule.acceptanceProblems({ acceptances: [{ ...entry, ...change }] }, '2027-01-15')).not.toEqual([]);
  });

  it('refuses an expired exception, and takes a complete one', () => {
    expect(rule.acceptanceProblems({ acceptances: [entry] }, '2027-03-01')).toEqual([]);
    expect(rule.acceptanceProblems({ acceptances: [entry] }, '2027-03-02').join()).toContain('expired');
  });

  it('can read the exceptions in the repository', () => {
    const file = JSON.parse(readFileSync(path.join(ROOT, '.github', 'image-scan-acceptances.json'), 'utf8')) as { acceptances: unknown };
    expect(Array.isArray(file.acceptances)).toBe(true);
  });
});
