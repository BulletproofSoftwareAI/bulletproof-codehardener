/**
 * What trivy's defaults leave out is in the scan result ("nothing hidden", 2026-11-14).
 *
 * Measured 2026-11-15 with trivy 0.76.0 in the scanner image (codehardener-scanner-extended:local):
 *
 *  - Development dependencies: a package-lock.json with minimist 1.2.0 and lodash 4.17.15 as a
 *    devDependency -> 2 vulnerabilities (minimist) and lodash absent from the package list; with
 *    --include-dev-deps 8, lodash listed with `"Dev": true`.
 *  - Secret allow rules: one fake token in each of 80 probe paths, 36 reported; switching each
 *    built-in allow rule off by id (`disable-allow-rules` in a secret config) made exactly its paths
 *    reported (tests: Test/a.py, testing/a.py, src/x_test.py, ...; markdown: a.md; vendor:
 *    pkg/vendor/y.go; locale-dir: src/locale/x.py; ...); all off: 57. Still never reported: files
 *    under node_modules/, go.mod, go.sum, package-lock.json, yarn.lock, Pipfile.lock, Gemfile.lock,
 *    pnpm-lock.yaml, 13 extensions (.bin .deb .doc .gif .gz .jpg .pdf .png .rpm .socket .svg .tar
 *    .zip) and a file with a NUL byte.
 *  - A `# trivy:ignore:AVD-DS-0001` comment above `FROM ubuntu:latest`: DS-0001 not reported; its twin
 *    Dockerfile without the comment: reported. `--show-suppressed` does not list it.
 *  - The 0.2.2 license lists: MIT, Apache-2.0, ISC, BSD-3-Clause and `MIT AND ISC` packages give no
 *    license finding; LGPL-2.1 and WTFPL come out in category `unknown` (trivy's own lists: restricted,
 *    forbidden). 0.2.3 ships trivy's own lists plus this product's additions (measured with trivy
 *    0.76.2: LGPL-2.1-only reciprocal, WTFPL forbidden; trivy.license-lists.test.ts).
 *
 * The adapter built from this tree, run in that image on a fixture with all of these, returned 56
 * findings: 32 open, 6 trivy.dev-dependencies, 7 tests, 3 examples, 3 markdown, 2 vendor,
 * 1 locale-dir and 2 other (the AWS documentation key, a token ending in EXAMPLE) secret-allow ones.
 * The reports below are shaped like that output, with made-up values.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const state = vi.hoisted(() => ({
  runs: [] as { args: readonly string[] }[],
  first: '' as string,
  second: '' as string | Error,
  config: null as string | null,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (_file: string, args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    state.runs.push({ args });
    if (args.includes('--secret-config')) {
      const out = state.second;
      if (out instanceof Error) { cb(Object.assign(out, { code: 1 }), '', 'FATAL boom'); return; }
      cb(null, out, '');
      return;
    }
    cb(null, state.first, '');
  },
}));

vi.mock('fs', async () => {
  const real = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...real,
    existsSync: (p: string) => (p === '/configs/trivy.yaml' ? state.config !== null : real.existsSync(p)),
    readFileSync: ((p: string, enc?: BufferEncoding) => (p === '/configs/trivy.yaml' && state.config !== null ? state.config : real.readFileSync(p, enc))) as typeof real.readFileSync,
  };
});

vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { fileURLToPath } from 'node:url';
import { runTrivy, countInlineIgnores, secretsSetAsideByAllowRules, trivySecretConfigWithoutAllowRules, TRIVY_SECRET_ALLOW_RULES } from './trivy.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const SHIPPED = (await vi.importActual<typeof import('fs')>('fs')).readFileSync(fileURLToPath(new URL('../../../../scanner-configs/trivy.yaml', import.meta.url)), 'utf8');
const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['trivy'] } as ScanJobData;
const MASKED = 'gh = "****************************************"';
const secret = (line = 1, rule = 'github-pat') => ({ RuleID: rule, Category: 'GitHub', Severity: 'CRITICAL', Title: 'GitHub Personal Access Token', StartLine: line, EndLine: line, Match: MASKED });

const FIRST = {
  SchemaVersion: 2, ArtifactType: 'filesystem',
  Results: [
    {
      Target: 'package-lock.json', Class: 'lang-pkgs', Type: 'npm',
      Packages: [
        { ID: 'lodash@4.17.15', Name: 'lodash', Dev: true, Licenses: ['MIT'], Identifier: { UID: 'u-lodash' } },
        { ID: 'minimist@1.2.0', Name: 'minimist', Licenses: ['MIT'], Identifier: { UID: 'u-minimist' } },
        { ID: 'b-gpl@1.0.0', Name: 'b-gpl', Licenses: ['GPL-3.0'], Identifier: { UID: 'u-bgpl' } },
      ],
      Vulnerabilities: [
        { VulnerabilityID: 'CVE-2021-44906', PkgID: 'minimist@1.2.0', PkgName: 'minimist', InstalledVersion: '1.2.0', FixedVersion: '1.2.6', Severity: 'CRITICAL', Title: 't', Description: 'd', PkgIdentifier: { UID: 'u-minimist', PURL: 'pkg:npm/minimist@1.2.0' } },
        { VulnerabilityID: 'CVE-2021-23337', PkgID: 'lodash@4.17.15', PkgName: 'lodash', InstalledVersion: '4.17.15', FixedVersion: '4.17.21', Severity: 'HIGH', Title: 't', Description: 'd', PkgIdentifier: { UID: 'u-lodash', PURL: 'pkg:npm/lodash@4.17.15' } },
      ],
    },
    {
      Target: 'package-lock.json', Class: 'license',
      Licenses: [
        { Severity: 'HIGH', Category: 'restricted', PkgName: 'b-gpl', FilePath: '', Name: 'GPL-3.0-only', Confidence: 1, Link: '' },
        { Severity: 'UNKNOWN', Category: 'unknown', PkgName: 'd-lgpl', FilePath: '', Name: 'LGPL-2.1-only', Confidence: 1, Link: '' },
        { Severity: 'LOW', Category: 'unencumbered', PkgName: 'lodash', FilePath: '', Name: 'Unlicense', Confidence: 1, Link: '' },
      ],
    },
    { Target: 'src/app.py', Class: 'secret', Secrets: [secret(1)] },
  ],
};
const SECOND = {
  SchemaVersion: 2, ArtifactType: 'filesystem',
  Results: [
    { Target: 'src/app.py', Class: 'secret', Secrets: [secret(1)] },
    { Target: 'tests/t_app.py', Class: 'secret', Secrets: [secret(1)] },
    { Target: 'README.md', Class: 'secret', Secrets: [secret(3)] },
    { Target: 'pkg/vendor/y.go', Class: 'secret', Secrets: [secret(1)] },
    { Target: 'src/aws.py', Class: 'secret', Secrets: [secret(1, 'aws-access-key-id')] },
  ],
};

const leftOut = async () => (await runTrivy(job)).evidence?.leftOut ?? [];
const entry = (list: Awaited<ReturnType<typeof leftOut>>, rule: string) => list.find((e) => e.rule === rule);

describe('trivy: what the defaults leave out', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.first = JSON.stringify(FIRST);
    state.second = JSON.stringify(SECOND);
    state.config = SHIPPED;
    state.listing = { paths: ['/scan-target/src/app.py', '/scan-target/go.sum', '/scan-target/package-lock.json', '/scan-target/web/node_modules/x/i.js', '/scan-target/web/yarn.lock', '/scan-target/img.svg', '/scan-target/img.SVG', '/scan-target/svg'], status: 'ok' };
  });

  it('the filesystem scan asks for development dependencies and marks what they bring', async () => {
    const r = await runTrivy(job);
    expect(state.runs[0].args).toContain('--include-dev-deps');
    const byRule = (id: string) => r.findings.filter((f) => f.ruleId === id).map((f) => defaultExclusionOf(f)?.rule ?? null);
    expect(byRule('CVE-2021-44906')).toEqual([null]);
    expect(byRule('CVE-2021-23337')).toEqual(['trivy.dev-dependencies']);
    // lodash's license: only a development dependency carries it here.
    expect(byRule('LICENSE-Unlicense')).toEqual(['trivy.dev-dependencies']);
    expect(byRule('LICENSE-GPL-3.0-only')).toEqual([null]);
    expect(entry(r.evidence?.leftOut ?? [], 'trivy.dev-dependencies')).toMatchObject({ count: 2, unit: 'findings' });
  });

  it('a second secret run with every allow rule off reports what they set aside, marked with the rule', async () => {
    const r = await runTrivy(job);
    const second = state.runs.find((x) => x.args.includes('--secret-config'))!;
    expect(second.args).toEqual(expect.arrayContaining(['--scanners', 'secret']));
    const marks = r.findings.filter((f) => f.cweId === 'CWE-798').map((f) => [f.filePath, defaultExclusionOf(f)?.rule ?? null]);
    expect(marks).toEqual([
      ['src/app.py', null],
      ['tests/t_app.py', 'trivy.secret-allow-tests'],
      ['README.md', 'trivy.secret-allow-markdown'],
      ['pkg/vendor/y.go', 'trivy.secret-allow-vendor'],
      ['src/aws.py', 'trivy.secret-allow-other'],
    ]);
    const list = r.evidence?.leftOut ?? [];
    expect(entry(list, 'trivy.secret-allow-tests')).toMatchObject({ count: 1, examples: ['tests/t_app.py'] });
    // Every path rule is listed, also when it set nothing aside.
    expect(entry(list, 'trivy.secret-allow-dist-info')).toMatchObject({ count: 0 });
  });

  it('the second run failing leaves the first run\'s findings and says the rules were not counted', async () => {
    state.second = new Error('Command failed');
    const r = await runTrivy(job);
    expect(r.success).toBe(true);
    expect(r.findings.filter((f) => f.cweId === 'CWE-798')).toHaveLength(1);
    expect(entry(r.evidence?.leftOut ?? [], 'trivy.secret-allow-rules')).toMatchObject({ count: null });
    expect(entry(r.evidence?.leftOut ?? [], 'trivy.secret-allow-tests')).toBeUndefined();
  });

  it('what the secret analyzer never reads is counted in the file listing', async () => {
    const list = await leftOut();
    expect(entry(list, 'trivy.secret-skip-lock-files')).toMatchObject({ count: 3, examples: ['go.sum', 'package-lock.json', 'web/yarn.lock'] });
    // The scan's file listing never holds node_modules/ files (measured on a git checkout with them committed).
    expect(entry(list, 'trivy.secret-skip-node-modules')).toMatchObject({ count: null, unit: 'files' });
    expect(entry(list, 'trivy.secret-skip-node-modules')?.what).toContain('never enters dependency directories');
    // Measured lower-case extensions only; a file named `svg` has none.
    expect(entry(list, 'trivy.secret-skip-extensions')).toMatchObject({ count: 1, examples: ['img.svg'] });
    expect(entry(list, 'trivy.secret-skip-binary')).toMatchObject({ count: null });
    state.listing = { paths: [], status: 'failed' };
    expect(entry(await leftOut(), 'trivy.secret-skip-lock-files')).toMatchObject({ count: null });
  });

  it('the shipped license settings: ignored packages are counted, and no list drops one of trivy\'s own', async () => {
    const list = await leftOut();
    expect(entry(list, 'trivy.license-ignored')).toMatchObject({ count: 2, unit: 'packages', examples: ['package-lock.json: lodash', 'package-lock.json: minimist'] });
    expect(entry(list, 'trivy.license-lists-replaced')).toBeUndefined();
    expect(entry(list, 'trivy.license-confidence')).toMatchObject({ count: null });
  });

  it('a config whose lists drop some of trivy\'s own: the licenses it drops are named and their unknown findings counted', async () => {
    // The 0.2.2 shape: forbidden and restricted name only the additions.
    state.config = 'license:\n  forbidden:\n    - AGPL-3.0-only\n  restricted:\n    - GPL-3.0-only\n    - SSPL-1.0\n';
    const e = entry(await leftOut(), 'trivy.license-lists-replaced');
    expect(e).toMatchObject({ count: 1, examples: ['d-lgpl: LGPL-2.1-only'] });
    expect(e?.what).toContain('WTFPL');
    expect(e?.what).toContain('LGPL-2.1');
  });

  it('without the shipped config there is no ignored list and no replaced lists to report', async () => {
    state.config = null;
    const list = await leftOut();
    expect(entry(list, 'trivy.license-ignored')).toBeUndefined();
    expect(entry(list, 'trivy.license-lists-replaced')).toBeUndefined();
    expect(state.runs[0].args).not.toContain('--config');
  });
});

describe('trivy: the helpers, against what was measured', () => {
  it('the allow-rule patterns split the probe paths as trivy did', () => {
    const rule = (p: string) => TRIVY_SECRET_ALLOW_RULES.find((r) => r.path.test(p))?.id ?? null;
    const setAside: Record<string, string> = {
      'Test/a.py': 'tests', 'TEST.py': 'tests', 'testing/a.py': 'tests', 'src/test_x.py': 'tests', 'src/x-test.py': 'tests',
      'src/x.TEST.py': 'tests', 'src/x.test': 'tests', 'src/x_test.py': 'tests', 'src/counterexample.py': 'examples',
      'pkg/vendor/y.go': 'vendor', 'a.md': 'markdown', 'src/locale/x.py': 'locale-dir', 'src/locales/x.py': 'locale-dir',
      'lib/foo-1.0.dist-info/x.py': 'dist-info', 'usr/share/x.py': 'usr-dirs', 'usr/lib/y.py': 'usr-dirs',
      'usr/local/lib/python3.11/z.py': 'python', 'opt/yarn-v1.22.0/a.js': 'node.js',
    };
    for (const [p, id] of Object.entries(setAside)) expect(rule(p), p).toBe(id);
    for (const p of ['src/app.py', 'src/attestation.py', 'src/latest/x.py', 'src/mytest.py', 'Example/a.py', 'src/EXAMPLE.py', 'vendor/x.go', 'b.MD', 'c.markdown', 'locale/y.py']) expect(rule(p), p).toBeNull();
  });

  it('the secret config switches every rule off by id', () => {
    const cfg = trivySecretConfigWithoutAllowRules();
    expect(cfg.startsWith('disable-allow-rules:\n')).toBe(true);
    for (const id of ['tests', 'examples', 'vendor', 'usr-dirs', 'locale-dir', 'markdown', 'node.js', 'python', 'dist-info', 'golang', 'rubygems', 'wordpress', 'anaconda-log']) expect(cfg).toContain(`  - ${id}\n`);
  });

  it('a secret in both runs is not set aside; the same file on another line is', () => {
    const a = { Results: [{ Target: 'x.py', Type: '', Secrets: [secret(1)] }] };
    const b = { Results: [{ Target: 'x.py', Type: '', Secrets: [secret(1), secret(2)] }] };
    const got = secretsSetAsideByAllowRules(a, b);
    expect(got.findings.map((f) => f.lineNumber)).toEqual([2]);
  });

  it('trivy:ignore comments are counted in IaC files only', () => {
    const root = mkdtempSync(join(tmpdir(), 'trivy-ignore-'));
    mkdirSync(join(root, 'b'));
    writeFileSync(join(root, 'b', 'Dockerfile'), '# trivy:ignore:AVD-DS-0001\nFROM ubuntu:latest\n');
    writeFileSync(join(root, 'main.tf'), '#trivy:ignore:AVD-AWS-0086\n#trivy:ignore:AVD-AWS-0087\nresource "x" "y" {}\n');
    writeFileSync(join(root, 'notes.txt'), 'trivy:ignore:AVD-DS-0001\n');
    const got = countInlineIgnores([join(root, 'b', 'Dockerfile'), join(root, 'main.tf'), join(root, 'notes.txt'), join(root, 'gone.yaml')], root);
    expect(got).toEqual({ count: 3, files: ['b/Dockerfile', 'main.tf'], unread: 1 });
  });
});
