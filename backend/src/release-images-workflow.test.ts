/**
 * No image is published without a scan, a signature and an SBOM, and nothing is pushed before
 * the scan. Checks .github/workflows/release-images.yml and scripts/check-image-scan.mjs.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { load as loadYaml } from 'js-yaml';
import { beforeAll, describe, expect, it } from 'vitest';

const ROOT = path.join(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'scripts', 'check-image-scan.mjs');
const SOURCE = readFileSync(path.join(ROOT, '.github', 'workflows', 'release-images.yml'), 'utf8');

type Step = {
  uses?: string; run?: string; if?: string; shell?: string; with?: Record<string, unknown>; env?: Record<string, string>; 'continue-on-error'?: unknown;
};
type Job = {
  needs?: string | string[]; if?: string; permissions?: Record<string, string>; steps: Step[]; 'continue-on-error'?: unknown;
  env?: Record<string, string>; outputs?: Record<string, string>; defaults?: unknown;
  strategy?: { matrix: { image: string[]; arch: string[] } };
};
type Workflow = {
  on: { workflow_dispatch: { inputs: Record<string, unknown> } };
  permissions: Record<string, string>; env: Record<string, string>; defaults?: unknown; jobs: Record<string, Job>;
};

const parse = (source: string) => loadYaml(source) as Workflow;
const needs = (job: Job) => ([] as string[]).concat(job.needs ?? []);
const text = (step: Step) => `${step.uses ?? ''}\n${step.run ?? ''}`;
const DRY_RUN_OFF = "${{ needs.prepare.outputs.dry_run == 'false' }}";
/** Every command and action that can change a registry or a release, or sign. */
const WRITES = /docker\/login-action|\bdocker push\b|imagetools create(?! --dry-run)|docker:\/\/|cosign (sign|attest) |gh release (create|upload)/;

/** The commands of a script: continued lines joined, comments and empty lines dropped. */
const commands = (step: Step) => (step.run ?? '').replace(/\\\n\s*/g, '').split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
/** Commands that reach a registry or a release, sign, verify or judge, and the loops and the identity they depend on. */
const SENSITIVE = /docker|skopeo|cosign|\b(crane|oras|regctl|podman|buildah|curl|wget|gh)\b|check-image-scan|\$SYFT|certificate|\bfor (image|arch|tag|try) in\b/i;
/** All of them, per job and in order. A new or changed one must be added here. */
const KNOWN: Record<string, string[]> = {
  prepare: [],
  secrets: ['curl -fsSLo "$RUNNER_TEMP/$tarball" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tarball}"'],
  build: [
    'docker image prune -af || true',
    '"$SYFT" scan "oci-dir:$RUNNER_TEMP/image" --platform "linux/$ARCH" --source-name "$IMAGE" --source-version "$VERSION" --output "spdx-json=$RUNNER_TEMP/sbom-full.json"',
    'node scripts/check-image-scan.mjs "$IMAGE" "$ARCH" "$RUNNER_TEMP/scan.json"',
    'docker run --rm -v "$RUNNER_TEMP/image:/image:ro" -v "$HOME/.docker/config.json:/auth.json:ro" "$SKOPEO" copy --all --preserve-digests --retry-times 3 --authfile /auth.json oci:/image "docker://$REF"',
  ],
  gate: [
    'for image in $IMAGES; do',
    'for arch in amd64 arm64; do',
    'node scripts/check-image-scan.mjs "$image" "$arch" "$base.linux-$arch.trivy.json"',
  ],
  publish: [
    // Join: by digest, without a tag.
    'for image in $IMAGES; do',
    'docker buildx imagetools create --dry-run --annotation "index:org.opencontainers.image.source=${SOURCE_URL}" --annotation "index:org.opencontainers.image.version=${VERSION}" --annotation "index:org.opencontainers.image.licenses=Apache-2.0" "$name@$(cat "$records.linux-amd64.digest")" "$name@$(cat "$records.linux-arm64.digest")" > "$layout/raw.json"',
    'docker run --rm -v "$layout:/image:ro" -v "$HOME/.docker/config.json:/auth.json:ro" "$SKOPEO" copy --multi-arch index-only --preserve-digests --retry-times 3 --authfile /auth.json oci:/image "docker://$name@sha256:$sum"',
    // Sign, attest, verify.
    'signer=(--certificate-identity "https://github.com/${GITHUB_WORKFLOW_REF}"',
    '--certificate-oidc-issuer https://token.actions.githubusercontent.com)',
    'for image in $IMAGES; do',
    'with_retry "cosign sign $image" cosign sign --yes "$ref"',
    'for arch in amd64 arm64; do',
    'with_retry "cosign attest $image $arch" cosign attest --yes --type spdxjson --predicate "$RUNNER_TEMP/records/codehardener-$image-$VERSION.linux-$arch.spdx.json" "$name@$digest"',
    'with_retry "cosign verify-attestation $image $arch" quiet cosign verify-attestation "$name@$digest" --type spdxjson "${signer[@]}"',
    'with_retry "cosign verify $image" quiet cosign verify "$ref" "${signer[@]}"',
    // Checksums.
    'for image in $IMAGES; do',
    // Tags.
    'for try in 1 2 3; do',
    'if docker buildx imagetools create -t "$name:$tag" "$ref" && got=$(docker buildx imagetools inspect "$name:$tag" --format \'{{.Manifest.Digest}}\') && [ "$name@$got" = "$ref" ]; then return 0; fi',
    'for tag in "$VERSION" latest; do',
    'for image in $IMAGES; do',
    'for image in $IMAGES; do',
  ],
  assets: [
    'if ! gh release view "$TAG" --repo "$GITHUB_REPOSITORY" > /dev/null 2>&1; then',
    'gh release create "$TAG" --verify-tag --title "$TAG" --notes-file "$RUNNER_TEMP/notes.md" --repo "$GITHUB_REPOSITORY"',
    'gh release upload "$TAG" "$RUNNER_TEMP"/dist/* --clobber --repo "$GITHUB_REPOSITORY"',
  ],
};
const ACTIONS: Record<string, string[]> = {
  prepare: ['actions/checkout'],
  secrets: ['actions/checkout'],
  build: [
    'actions/checkout', 'docker/setup-buildx-action', 'docker/build-push-action', 'aquasecurity/trivy-action',
    'anchore/sbom-action/download-syft', 'actions/upload-artifact', 'docker/login-action',
  ],
  gate: ['actions/checkout', 'actions/download-artifact'],
  publish: [
    'actions/download-artifact', 'docker/setup-buildx-action', 'sigstore/cosign-installer', 'docker/login-action', 'actions/upload-artifact',
  ],
  assets: ['actions/checkout', 'actions/download-artifact'],
};
/** The variables of each job, then those of each of its steps that has any. They decide what is judged, and where a push goes. */
const ENV: Record<string, unknown[]> = {
  prepare: [{ DRY_RUN: "${{ github.event_name == 'workflow_dispatch' && inputs.dry_run }}" }],
  secrets: [],
  build: [
    {
      SYFT: '${{ steps.syft.outputs.cmd }}', IMAGE: 'codehardener-${{ matrix.image }}', ARCH: '${{ matrix.arch }}',
      VERSION: '${{ needs.prepare.outputs.version }}', DIGEST: '${{ steps.build.outputs.digest }}',
    },
    { IMAGE: '${{ matrix.image }}', ARCH: '${{ matrix.arch }}' },
    { REF: '${{ env.REGISTRY }}/codehardener-${{ matrix.image }}@${{ steps.build.outputs.digest }}' },
  ],
  gate: [{ VERSION: '${{ needs.prepare.outputs.version }}', DRY_RUN: '${{ needs.prepare.outputs.dry_run }}' }],
  publish: [{ VERSION: '${{ needs.prepare.outputs.version }}' }, { RETRY_DELAYS: '30 60 120' }],
  assets: [{ GH_TOKEN: '${{ secrets.GITHUB_TOKEN }}', TAG: 'v${{ needs.prepare.outputs.version }}' }],
};
/** The one script between the scan and the rule: it reads the report, and writes only its own files. */
const SBOM_SCRIPT = [
  'set -euo pipefail',
  '[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::the build returned no digest"; exit 1; }',
  'record="$RUNNER_TEMP/record"',
  'mkdir -p "$record"',
  KNOWN['build']![1],
  `jq -c 'del(.files) | .relationships |= map(select([.spdxElementId, .relatedSpdxElement] | any(startswith("SPDXRef-File")) | not))' "$RUNNER_TEMP/sbom-full.json" > "$record/$IMAGE-$VERSION.linux-$ARCH.spdx.json"`,
  'cp "$RUNNER_TEMP/scan.json" "$record/$IMAGE.linux-$ARCH.trivy.json"',
  'echo "$DIGEST" > "$record/$IMAGE.linux-$ARCH.digest"',
  'ls -l "$record"',
];
const PUSH_SCRIPT = ['set -euo pipefail', KNOWN['build']![3], 'echo "pushed $REF"'];
/** The only variables that may configure the tools; TRIVY_IGNORE_UNFIXED, for one, would hide findings. */
const TOOL_VARIABLES = ['TRIVY_VERSION', 'COSIGN_VERSION', 'SYFT_VERSION'];
/** The only ways to go on after `||`: say what failed, and stop. */
const STOPS = /\|\| \{ (status=\$\?; )?echo "::error::[^"]*"; (exit 1|return "\$status"); \}$/;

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
  check(Object.keys(matrix).sort().join() === 'arch,image,include', 'the matrix leaves something out');

  check(workflow.env['REGISTRY'] === 'ghcr.io/bulletproofsoftwareai', 'the images go to another registry');
  check(JSON.stringify(workflow.jobs['prepare']!.outputs) === JSON.stringify({
    version: '${{ steps.check.outputs.version }}', revision: '${{ steps.check.outputs.revision }}', dry_run: '${{ steps.check.outputs.dry_run }}',
  }), 'the kind of run does not come from the check of the tag');

  // Every command and action that matters is a known one, and its failure stops the job.
  for (const [name, job] of Object.entries(workflow.jobs)) {
    const sensitive = job.steps.flatMap(commands).filter((line) => SENSITIVE.test(line));
    check(JSON.stringify(sensitive) === JSON.stringify(KNOWN[name]), `${name} has an unknown, changed or missing command`);
    check(job.steps.flatMap(({ uses }) => uses?.split('@')[0] ?? []).join() === ACTIONS[name]?.join(), `${name} has an unknown or missing action`);
    check(!job.defaults && !workflow.defaults && job.steps.every((step) => !step.shell && !step['continue-on-error']), `${name} can ignore a failure`);
    check(JSON.stringify([job, ...job.steps].flatMap(({ env }) => env ?? [])) === JSON.stringify(ENV[name]), `${name} has an unknown, changed or missing variable`);
    for (const env of [workflow.env, job.env, ...job.steps.map((step) => step.env)]) {
      for (const variable of Object.keys(env ?? {})) {
        check(!/^(TRIVY|COSIGN|SYFT|SIGSTORE|DOCKER|BUILDX|BASH)_/.test(variable) || TOOL_VARIABLES.includes(variable), `${name} sets ${variable}`);
      }
    }
    for (const step of job.steps) {
      const lines = commands(step);
      check(!/GITHUB_ENV|GITHUB_PATH|TRIVY_/.test(lines.join('\n')), `a script in ${name} sets variables for later steps`);
      if (name === 'prepare' || !lines.some((line) => SENSITIVE.test(line) && !line.startsWith('docker image prune'))) continue;
      check(lines.length === 1 || lines[0] === 'set -euo pipefail', `a script in ${name} does not stop on errors`);
      check(!lines.some((line) => /\bset \+|\btrap\b/.test(line)), `a script in ${name} stops stopping on errors`);
      check(lines.every((line) => !line.includes('||') || STOPS.test(line)), `a script in ${name} ignores a failure`);
    }
  }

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
  // Nothing may change the image before the scan, or the report before the rule.
  check(order[1] === order[0]! + 1, 'there is a step between the build and the scan');
  const between = build.steps.slice(order[1]! + 1, order[3]);
  check(between.map(({ uses }) => uses?.split('@')[0]).join() === 'anchore/sbom-action/download-syft,,actions/upload-artifact', 'there is another step between the scan and the rule');
  check(JSON.stringify(between.flatMap(commands)) === JSON.stringify(SBOM_SCRIPT), 'the script between the scan and the rule changed');
  check(commands(build.steps[order[3]!]!).length === 1, 'the rule step does more than judge');
  check(JSON.stringify(build.steps.filter((step) => step.env?.['REF']).flatMap(commands)) === JSON.stringify(PUSH_SCRIPT), 'the push script changed');
  const builder = build.steps[order[0]!]!.with!;
  check(builder['outputs'] === 'type=oci,dest=${{ runner.temp }}/image,tar=false' && !builder['push'], 'the build does not stay local');
  check(build.steps.filter((step) => /build-push-action|docker (buildx )?build /.test(text(step))).length === 1, 'the build job builds more than once');
  check(Object.keys(builder).sort().join() === 'context,file,labels,outputs,platforms,provenance,target', 'the build has another option');
  // Exactly these options: any other one could hide findings.
  check(JSON.stringify(build.steps[order[1]!]!.with) === JSON.stringify({
    version: '${{ env.TRIVY_VERSION }}', input: '${{ runner.temp }}/image', scanners: 'vuln', severity: 'HIGH,CRITICAL',
    timeout: '60m', format: 'json', output: '${{ runner.temp }}/scan.json', 'exit-code': '0',
  }), 'the scan has other options');
  build.steps.forEach((step, index) => {
    if (WRITES.test(text(step))) check(index > order[3]!, `step ${index} of the build job writes before the rule`);
  });

  // Nothing after the build job runs unless every build passed and the gate looked at all of them.
  check(needs(gate).includes('build') && !gate.if && gate.steps.every((step) => !step.if), 'the gate does not wait for every build');
  for (const job of ['secrets', 'build', 'gate']) check(needs(publish).includes(job), `publish does not wait for ${job}`);
  check(publish.if === DRY_RUN_OFF, 'publish has another condition');
  check(needs(assets).includes('publish') && !assets.if, 'the release files do not wait for publish');
  for (const job of Object.values(workflow.jobs)) check(!job['continue-on-error'], 'a job may fail without stopping the release');

  // Publish job: sign, attest and verify every image, then set the tags, last (the order is in KNOWN).
  check(publish.steps.every((step) => !step.if), 'a step of publish can be skipped');

  // In the jobs that a dry run reaches, every writing step needs the dry run off.
  for (const [name, job] of Object.entries(workflow.jobs)) {
    if (name === 'publish' || name === 'assets') continue;
    for (const step of job.steps) if (WRITES.test(text(step))) check(step.if === DRY_RUN_OFF, `a dry run writes in ${name}`);
  }
  return found.length > 0 ? found : rehearsal(workflow);
}

const VERSION = '1.2.3';
const PLATFORMS = ['amd64', 'arm64'];
const hex = (text: string) => createHash('sha256').update(text).digest('hex');
const nameOf = (image: string) => `registry.example/codehardener-${image}`;
const refOf = (image: string) => `${nameOf(image)}@sha256:${hex(image)}`;
const platformRef = (image: string, arch: string) => `${nameOf(image)}@sha256:${hex(image + arch)}`;
/** Stands in for docker, cosign, node and sleep: notes the call, fails on request, remembers tags. */
const STUB = `#!/bin/sh
call="\${0##*/} $*"
echo "$call" >> "$STUB_DIR/calls"
if [ -n "$FAIL" ] && echo "$call" | grep -Eq "$FAIL"; then
  echo x >> "$STUB_DIR/failed"
  [ "$(wc -l < "$STUB_DIR/failed")" -gt "$FAIL_TIMES" ] || exit 1
fi
case "$call" in
  *"imagetools create -t "*) echo "\${6#*@}" > "$STUB_DIR/tag-$(echo "$5" | tr '/:' '__')" ;;
  *"imagetools inspect "*) cat "$STUB_DIR/tag-$(echo "$4" | tr '/:' '__')" ;;
esac
`;

/** Runs the script of the one step that contains `command`, with the stubs. */
function play(job: Job, command: string, images: string[], options: { fail?: string; times?: number; dir?: string; prepare?: (dir: string) => void } = {}) {
  const dir = options.dir ?? mkdtempSync(path.join(tmpdir(), 'release-step-'));
  const write = (file: string, content: string, mode = 0o644) => {
    mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    writeFileSync(path.join(dir, file), content, { mode });
  };
  for (const tool of ['docker', 'cosign', 'node', 'sleep']) write(`bin/${tool}`, STUB, 0o755);
  write('calls', '');
  write('failed', '');
  for (const image of images) {
    write(`dist/codehardener-${image}.image-digest.txt`, `${refOf(image)}\n`);
    const manifests = PLATFORMS.map((architecture) => ({ digest: `sha256:${hex(image + architecture)}`, platform: { os: 'linux', architecture } }));
    const attestation = { digest: `sha256:${hex('other')}`, platform: { os: 'unknown', architecture: 'unknown' } };
    write(`index-${image}/blobs/sha256/${hex(image)}`, JSON.stringify({ manifests: [...manifests, attestation] }));
    for (const arch of PLATFORMS) {
      write(`records/codehardener-${image}-${VERSION}.linux-${arch}.spdx.json`, JSON.stringify({ spdxVersion: 'SPDX-2.3', packages: [1, 2] }));
      write(`records/codehardener-${image}.linux-${arch}.digest`, `sha256:${hex(image + arch)}\n`);
    }
  }
  options.prepare?.(dir);
  const step = job.steps.find(({ run }) => run?.includes(command))!;
  const result = spawnSync('bash', ['-e', '-c', step.run!], {
    encoding: 'utf8',
    env: {
      ...process.env, ...step.env, PATH: `${dir}/bin:${process.env['PATH']}`, STUB_DIR: dir, FAIL: options.fail ?? '', FAIL_TIMES: String(options.times ?? 999),
      RUNNER_TEMP: dir, GITHUB_STEP_SUMMARY: `${dir}/summary`, GITHUB_WORKFLOW_REF: 'o/r/w.yml@refs/tags/v1.2.3',
      REGISTRY: 'registry.example', IMAGES: images.join(' '), VERSION, DRY_RUN: 'false',
    },
  });
  const calls = readFileSync(path.join(dir, 'calls'), 'utf8').split('\n').filter((call) => call && !call.startsWith('sleep '));
  return { dir, status: result.status, output: result.stdout + result.stderr, calls };
}
/** Runs the check of the tag for version 1.2.3; git is a stub. */
function prepare(workflow: Workflow, ref: string, dryRun: string) {
  const dir = mkdtempSync(path.join(tmpdir(), 'release-tag-'));
  for (const folder of ['bin', 'backend']) mkdirSync(path.join(dir, folder));
  writeFileSync(path.join(dir, 'bin', 'git'), '#!/bin/sh\necho 0123abc\n', { mode: 0o755 });
  writeFileSync(path.join(dir, 'backend', 'package.json'), JSON.stringify({ version: VERSION }));
  writeFileSync(path.join(dir, 'output'), '');
  const step = workflow.jobs['prepare']!.steps.find(({ env }) => env?.['DRY_RUN'])!;
  const { status } = spawnSync('bash', ['-e', '-c', step.run!], {
    cwd: dir, encoding: 'utf8',
    env: {
      ...process.env, PATH: `${dir}/bin:${path.dirname(process.execPath)}:${process.env['PATH']}`,
      DRY_RUN: dryRun, GITHUB_REF: ref, GITHUB_OUTPUT: path.join(dir, 'output'),
    },
  });
  return { status, output: readFileSync(path.join(dir, 'output'), 'utf8').split('\n').filter((line) => line.startsWith('dry_run=')).join() };
}
const SIGN = 'cosign sign --yes';
const TAGS = 'imagetools create -t';
const GATE = 'check-image-scan.mjs';

/** Runs the gate, the signing and the tags with stubs: each failing call must stop the script. */
function rehearsal(workflow: Workflow): string[] {
  const images = workflow.env['IMAGES']!.split(' ');
  const gate = workflow.jobs['gate']!;
  const publish = workflow.jobs['publish']!;
  const found: string[] = [];
  const check = (ok: boolean, problem: string) => { if (!ok) found.push(problem); };
  const last = images[images.length - 1]!;

  const tagRef = `refs/tags/v${VERSION}`;
  const release = prepare(workflow, tagRef, 'false');
  check(release.status === 0 && release.output === 'dry_run=false', 'a release does not run on its tag');
  for (const ref of ['refs/heads/main', `refs/heads/v${VERSION}`, 'refs/tags/v1.2.4', `${tagRef}-rc1`]) {
    const refused = prepare(workflow, ref, 'false');
    check(refused.status !== 0 && refused.output === '', `a release runs on ${ref}`);
  }
  for (const ref of ['refs/heads/main', tagRef]) {
    const dry = prepare(workflow, ref, 'true');
    check(dry.status === 0 && dry.output === 'dry_run=true', `a dry run on ${ref} is not one`);
  }

  const judged = play(gate, GATE, images);
  const expected = images.flatMap((image) => PLATFORMS.map((arch) => `${image} ${arch} `));
  check(judged.status === 0 && expected.every((pair, i) => judged.calls[i]?.startsWith(`node scripts/check-image-scan.mjs ${pair}`)), 'the gate does not judge every image and platform');
  for (const arch of PLATFORMS) {
    check(play(gate, GATE, images, { fail: `mjs ${images[0]} ${arch} ` }).status !== 0, `the gate ignores a finding on ${arch}`);
    const prepare = (dir: string) => writeFileSync(path.join(dir, `records/codehardener-${images[0]}-${VERSION}.linux-${arch}.spdx.json`), '{}');
    check(play(gate, GATE, images, { prepare }).status !== 0, `the gate ignores a missing SBOM on ${arch}`);
  }

  const signed = play(publish, SIGN, images);
  check(signed.status === 0, `signing fails: ${signed.output}`);
  const has = (...parts: string[]) => signed.calls.some((call) => parts.every((part) => call.includes(part)));
  for (const image of images) {
    check(has('cosign sign ', refOf(image)) && has('cosign verify ', refOf(image)), `${image} is not signed and verified`);
    for (const arch of PLATFORMS) {
      check(has('cosign attest ', `linux-${arch}.spdx.json ${platformRef(image, arch)}`), `${image} ${arch} has no SBOM attestation`);
      check(has('cosign verify-attestation ', platformRef(image, arch)), `the SBOM attestation of ${image} ${arch} is not verified`);
    }
  }
  const first = images[0]!;
  for (const fail of [`sign .*${refOf(first)}`, `verify ${refOf(first)}`, ...PLATFORMS.flatMap((arch) => [`attest .*${platformRef(first, arch)}`, `verify-attestation ${platformRef(first, arch)}`])]) {
    check(play(publish, SIGN, [first, last], { fail: `^cosign ${fail}` }).status !== 0, `a failed "cosign ${fail}" is ignored`);
  }

  const sets = (calls: string[]) => calls.filter((call) => call.includes(TAGS)).map((call) => call.split(' ').slice(5).join(' '));
  const tagged = play(publish, TAGS, images);
  check(tagged.status === 0 && sets(tagged.calls).join() === [VERSION, 'latest'].flatMap((tag) => images.map((image) => `${nameOf(image)}:${tag} ${refOf(image)}`)).join(), 'the tags are not set to the signed digests, all versions first');
  for (const fail of [`create -t ${nameOf(last)}:${VERSION} `, `inspect ${nameOf(last)}:${VERSION} `]) {
    const stopped = play(publish, TAGS, images, { fail });
    check(stopped.status !== 0 && !sets(stopped.calls).some((set) => set.includes(':latest ')), 'latest moves although a version tag is missing');
  }
  return found;
}

describe('the image release workflow', () => {
  it('scans, signs and describes every image before it is published', () => {
    expect(problems(SOURCE)).toEqual([]);
  }, 60_000);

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
    ['an ignored failure to sign', (s) => s.replace('cosign sign --yes "$ref"\n', 'cosign sign --yes "$ref" || true\n')],
    ['an ignored failure to attest', (s) => s.replace('.spdx.json" "$name@$digest"\n', '.spdx.json" "$name@$digest" || true\n')],
    ['an ignored failure to verify', (s) => s.replace('cosign verify "$ref" "${signer[@]}"\n', 'cosign verify "$ref" "${signer[@]}" || true\n')],
    ['errors switched off', (s) => s.replace('          quiet() {', '          set +e\n          quiet() {')],
    ['a step of the gate that may fail', (s) => s.replace('      - name: Check the scan, the SBOM', '      - continue-on-error: true\n        name: Check the scan, the SBOM')],
    ['retries that end well anyway', (s) => s.replace('return "$status"; }', 'true; }')],
    ['any signer', (s) => s.replace('--certificate-identity "https://github.com/${GITHUB_WORKFLOW_REF}"', "--certificate-identity-regexp '.*'")],
    ['any issuer', (s) => s.replace('--certificate-oidc-issuer https://token.actions.githubusercontent.com)', "--certificate-oidc-issuer-regexp '.*')")],
    ['a gate that ignores the rule', (s) => s.replace('"$base.linux-$arch.trivy.json"\n', '"$base.linux-$arch.trivy.json" || true\n')],
    ['a gate for one platform', (s) => s.replace('for arch in amd64 arm64; do\n              base=', 'for arch in amd64; do\n              base=')],
    ['a variable that hides findings, on the scan', (s) => s.replace('        id: scan\n', '        id: scan\n        env:\n          TRIVY_IGNORE_UNFIXED: "true"\n')],
    ['a variable that hides findings, for all jobs', (s) => s.replace('  TRIVY_VERSION:', '  TRIVY_SKIP_DIRS: /app\n  TRIVY_VERSION:')],
    ['a variable set by an earlier step', (s) => s.replace('          df -h /\n', '          echo "TRIVY_IGNORE_UNFIXED=true" >> "$GITHUB_ENV"\n')],
    ['a scan for something else', (s) => s.replace('scanners: vuln', 'scanners: secret')],
    ['a platform left out of the matrix', (s) => s.replace('        arch: [amd64, arm64]\n', '        arch: [amd64, arm64]\n        exclude:\n          - image: scanner\n            arch: arm64\n')],
    ['another copy to the registry', (s) => s.replace('echo "pushed $REF"', 'docker run --rm "$SKOPEO" copy oci:/image docker://$REGISTRY/x:edge')],
    ['a docker push', (s) => s.replace('echo "signed and verified $ref"', 'docker push "$name:edge"')],
    ['a cosign copy', (s) => s.replace('echo "signed and verified $ref"', 'cosign copy "$ref" "$name:edge"')],
    ['a tag on another image', (s) => s.replace('create -t "$name:$tag" "$ref"', 'create -t "$name:$tag" "$name:edge"')],
    ['latest before the versions', (s) => s.replace('for tag in "$VERSION" latest', 'for tag in latest "$VERSION"')],
    ['a script that ends before it verifies', (s) => s.replace('          for image in $IMAGES; do\n            ref=', '          for image in $IMAGES; do\n            exit 0\n            ref=')],
    ['a push to a tag', (s) => s.replace('codehardener-${{ matrix.image }}@${{ steps.build.outputs.digest }}', 'codehardener-${{ matrix.image }}:edge')],
    ['a push to a tag set in the script', (s) => s.replace('          docker run --rm -v "$RUNNER_TEMP/image', '          REF="${REF%@*}:edge"\n          docker run --rm -v "$RUNNER_TEMP/image')],
    ['another variable on the signing', (s) => s.replace('          RETRY_DELAYS:', '          IMAGES: backend\n          RETRY_DELAYS:')],
    ['a variable on the tags', (s) => s.replace('      - name: Set the release tags\n', '      - name: Set the release tags\n        env:\n          VERSION: edge\n')],
    ['another registry', (s) => s.replace('REGISTRY: ghcr.io/bulletproofsoftwareai', 'REGISTRY: ghcr.io/other')],
    ['a report changed before the rule', (s) => s.replace('          cp "$RUNNER_TEMP/scan.json"', '          echo "{}" > "$RUNNER_TEMP/scan.json"\n          cp "$RUNNER_TEMP/scan.json"')],
    ['a step between the scan and the rule', (s) => s.replace('      - name: Apply the release rule', '      - run: echo "{}" > "$RUNNER_TEMP/scan.json"\n\n      - name: Apply the release rule')],
    ['a dry run that publishes', (s) => s.replace('echo "dry_run=$DRY_RUN"', 'echo "dry_run=false"')],
    ['a dry run that publishes, by the output of the job', (s) => s.replace('dry_run: ${{ steps.check.outputs.dry_run }}', "dry_run: 'false'")],
    ['a release from any branch', (s) => s.replace(/\|\| \{ echo "::error::a release runs on the tag .*\}/, '|| true')],
    ['a shell that goes on after an error', (s) => s.replace('        id: rule\n', '        id: rule\n        shell: bash {0}\n')],
  ])('the check notices %s', (_name, change) => {
    const changed = change(SOURCE);
    expect(changed).not.toBe(SOURCE);
    expect(problems(changed)).not.toEqual([]);
  }, 60_000);

  it('tries each tag three times, and a second run completes a stopped one', () => {
    const images = ['backend', 'scanner'];
    const publish = parse(SOURCE).jobs['publish']!;
    const count = (calls: string[], tag: string) => calls.filter((call) => call.includes(`${TAGS} ${tag} `)).length;
    const version = `${nameOf('scanner')}:${VERSION}`;
    const late = play(publish, TAGS, images, { fail: `create -t ${version} `, times: 2 });
    expect([late.status, count(late.calls, version)]).toEqual([0, 3]);

    const stopped = play(publish, TAGS, images, { fail: `create -t ${version} ` });
    expect([stopped.status, count(stopped.calls, version)]).toEqual([1, 3]);
    expect(existsSync(path.join(stopped.dir, `tag-registry.example_codehardener-backend_${VERSION}`))).toBe(true);
    const again = play(publish, TAGS, images, { dir: stopped.dir });
    expect(again.status).toBe(0);
    for (const image of images) {
      for (const tag of [VERSION, 'latest']) {
        expect(readFileSync(path.join(stopped.dir, `tag-registry.example_codehardener-${image}_${tag}`), 'utf8').trim()).toBe(`sha256:${hex(image)}`);
      }
    }
    // A second attempt of the same run uploads the same names again; without this, that fails.
    for (const step of Object.values(parse(SOURCE).jobs).flatMap((job) => job.steps)) {
      if (step.uses?.startsWith('actions/upload-artifact@')) expect(step.with?.['overwrite']).toBe(true);
    }
  }, 60_000);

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
    accepted: '2027-01-01', expires: '2027-03-01', confirmed_by: 'a maintainer', confirmed_on: '2027-01-02',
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

  it('judges a CRITICAL finding like a HIGH one', () => {
    const noFix = { Severity: 'CRITICAL', Status: 'affected', FixedVersion: undefined };
    for (const more of [{ Severity: 'CRITICAL' }, noFix]) {
      const stopped = run(report(finding('CVE-2026-10006', more)));
      expect(stopped.status).toBe(1);
      expect(stopped.stdout).toContain('STOPS THE RELEASE: CRITICAL CVE-2026-10006');
    }
    const system = (more: object) => run({ ...report(), Results: [{ Target: 'alpine', Class: 'os-pkgs', Vulnerabilities: [finding('CVE-2026-10007', more)] }] });
    expect(system({ Severity: 'CRITICAL' }).status).toBe(1);
    expect(system(noFix).stdout).toContain('operating system, no fix yet: CRITICAL CVE-2026-10007');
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

  it('stops on an operating system past its end of life', () => {
    const old = report();
    const ended = run({ ...old, Metadata: { ...old.Metadata, OS: { Family: 'alpine', Name: '3.10.9', EOSL: true } } });
    expect(ended.status).toBe(2);
    expect(ended.stdout).toContain('end of life');
    expect(run({ ...old, Metadata: { ...old.Metadata, OS: { Family: 'alpine', EOSL: false } } }).status).toBe(0);
  });

  it.each(['.trivyignore', '.trivyignore.yaml', 'trivy.yaml'])('stops when %s is in the repository', (name) => {
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'image-scan-root-')));
    for (const dir of ['scripts', '.github']) mkdirSync(path.join(root, dir));
    copyFileSync(SCRIPT, path.join(root, 'scripts', 'check-image-scan.mjs'));
    writeFileSync(path.join(root, '.github', 'image-scan-acceptances.json'), '{"acceptances":[]}');
    writeFileSync(path.join(root, 'report.json'), JSON.stringify(report()));
    const judge = () => spawnSync(process.execPath, [path.join(root, 'scripts', 'check-image-scan.mjs'), 'scanner', 'amd64', path.join(root, 'report.json')], { encoding: 'utf8' });
    expect(judge().status).toBe(0);
    writeFileSync(path.join(root, name), '');
    const stopped = judge();
    expect(stopped.status).toBe(2);
    expect(stopped.stdout).toContain(`${name} is not allowed`);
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
    ['nobody who confirmed it', { confirmed_by: undefined }],
    ['an empty name', { confirmed_by: ' ' }],
    ['no confirmation date', { confirmed_on: undefined }],
    ['an empty confirmation date', { confirmed_on: '' }],
    ['a confirmation date that does not exist', { confirmed_on: '2027-02-30' }],
    ['a confirmation in the future', { confirmed_on: '2027-01-16' }],
    ['a list as confirmation date', { confirmed_on: ['2027-01-02'] }],
    ['a list as end date', { expires: ['2027-03-01'] }],
    ['a confirmation after the end date', { expires: '2027-01-10', confirmed_on: '2027-01-11' }],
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
