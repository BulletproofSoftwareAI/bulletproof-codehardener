/**
 * Caps on the results kept: what is cut is counted in the scan result (`evidence.leftOut`), and
 * the other defaults these adapters apply are listed with what they left out.
 *
 * Each adapter kept only the first N results and said nothing of the rest: socket 200, giskard
 * 200, kube-linter 200, actionlint 100, typos 100, poutine 100, vale 100, knip 50/30/30/50 and 50
 * per row. The outputs below are the measured fixtures in __fixtures__/fabrication-lint/ and
 * __fixtures__/k8s/ (real tool output, see fabrication-lint.test.ts and k8s-detection.test.ts),
 * with their entries repeated past the cap. Measured 2026-11-15 in
 * codehardener-scanner-extended:local (`--network none`):
 *  - typos-cli 1.44.0 on a tree with two binary files, a hidden directory and a gitignored one:
 *    one `{"type":"binary_file","path":"./blob.bin"}` record per binary file; .hidden/h.md not
 *    checked; ignoredir/i.md (named by .gitignore) checked only once .git was moved away;
 *  - kube-linter 0.8.3: `kube-linter checks list --format json` lists 63 checks; a lint of a
 *    Pod with no configuration reports 31 in `Checks` (the adapter said "all built-in rules");
 *  - knip 6.16.0 (fixture): every issue row also carries unresolved, binaries, duplicates,
 *    enumMembers, namespaceMembers, optionalPeerDependencies and catalog, which the adapter
 *    never turned into findings.
 * socket's report shape is the one its adapter tests use (the CLI needs an API key and the
 * network, so it was not measured here).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const fx = (dir: string, n: string) => readFileSync(path.join(__dirname, '__fixtures__', dir, n), 'utf8');

const world = vi.hoisted(() => ({
  /** argv replies: first match on `<file> <args...>` wins. */
  argv: [] as Array<{ match: RegExp; stdout: string }>,
  /** shell replies (the gated adapters' command strings). */
  shell: [] as Array<{ match: RegExp; stdout: string }>,
  /** Paths under /scan-target that exist. */
  files: new Set<string>(),
  llmFiles: [] as string[],
}));

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    const line = [file, ...args].join(' ');
    const r = world.argv.find((x) => x.match.test(line));
    if (r) cb(null, r.stdout, '');
    else if (file === 'find') cb(null, [...world.files].map((f) => `${f}\n`).join(''), '');
    else cb(Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' }), '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    const r = world.shell.find((x) => x.match.test(cmd));
    callback(null, { stdout: r?.stdout ?? '', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const inTarget = (p: unknown): p is string => typeof p === 'string' && (p === '/scan-target' || p.startsWith('/scan-target/'));
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const has = (p: string) => world.files.has(p) || [...world.files].some((k) => k.startsWith(`${p}/`));
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? has(p) : actual.existsSync(p)),
    lstatSync: ((p: string, o?: { throwIfNoEntry?: boolean }) => {
      if (!inTarget(p)) return actual.lstatSync(p, o as never);
      if (world.files.has(p)) return { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false };
      if (o?.throwIfNoEntry === false) return undefined;
      throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
    }) as typeof actual.lstatSync,
  };
});

vi.mock('./file-walk.js', async (orig) => ({
  ...(await orig<typeof import('./file-walk.js')>()),
  walkFiles: () => [],
  filesMatchingAll: () => world.llmFiles,
  scanK8sManifests: async () => ({
    yaml: ['/scan-target/deploy/pod.yaml'],
    manifests: [{ file: '/scan-target/deploy/pod.yaml', kinds: ['Pod'] }],
    truncated: [], unread: [], docCapped: [],
  }),
}));

vi.mock('./extended-image.js', async (orig) => ({
  ...(await orig<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
  isOnPath: () => true,
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'comprehensive', branch: 'main', scanners: [] } as unknown as ScanJobData;
const argv = (match: RegExp, stdout: string) => world.argv.push({ match, stdout });
const sh = (match: RegExp, stdout: string) => world.shell.push({ match, stdout });
const entry = (r: ScannerResult, rule: string) => r.evidence?.leftOut?.find((e) => e.rule === rule);
const times = <T>(n: number, f: (i: number) => T) => Array.from({ length: n }, (_, i) => f(i));

beforeEach(() => {
  world.argv.length = 0;
  world.shell.length = 0;
  world.files.clear();
  world.llmFiles = [];
});

describe('actionlint: errors past 100 are counted', () => {
  const run = async () => (await import('./actionlint.js')).runActionlint(job);
  beforeEach(() => world.files.add('/scan-target/.github/workflows/ci.yml'));
  const errors = (n: number) => { const one = JSON.parse(fx('fabrication-lint', 'actionlint-dirty.json'))[0]; return JSON.stringify(times(n, (i) => ({ ...one, line: i + 1 }))); };

  it('103 errors: 100 findings, 3 left out by actionlint.result-cap', async () => {
    const { ACTIONLINT_MAX_FINDINGS } = await import('./actionlint.js');
    argv(/^actionlint /, errors(ACTIONLINT_MAX_FINDINGS + 3));
    const r = await run();
    expect(r.findings).toHaveLength(ACTIONLINT_MAX_FINDINGS);
    expect(entry(r, 'actionlint.result-cap')).toMatchObject({ count: 3, unit: 'findings' });
  });

  it('the measured report (3 errors): nothing cut, nothing listed', async () => {
    argv(/^actionlint /, fx('fabrication-lint', 'actionlint-dirty.json'));
    expect(entry(await run(), 'actionlint.result-cap')).toBeUndefined();
  });
});

describe('typos: typos past 100 are counted, and what typos skips is listed', () => {
  const run = async () => (await import('./typos.js')).runTypos(job);
  const typo = (i: number) => JSON.stringify({ type: 'typo', path: './a.txt', line_num: i + 1, byte_offset: 0, typo: 'teh', corrections: ['the'] });

  it('105 typos: 100 findings, 5 left out by typos.result-cap', async () => {
    const { TYPOS_MAX_FINDINGS } = await import('./typos.js');
    argv(/^typos --format json \.$/, times(TYPOS_MAX_FINDINGS + 5, typo).join('\n') + '\n');
    const r = await run();
    expect(r.findings).toHaveLength(TYPOS_MAX_FINDINGS);
    expect(entry(r, 'typos.result-cap')).toMatchObject({ count: 5 });
  });

  it('binary files are counted from typos\'s own binary_file records; hidden files from the file listing', async () => {
    argv(/^typos --format json \.$/, [typo(0), '{"type":"binary_file","path":"./bin2.dat"}', '{"type":"binary_file","path":"./blob.bin"}'].join('\n') + '\n');
    for (const f of ['x.md', '.hidden/h.md', 'a/.env.sample', 'blob.bin']) world.files.add(`/scan-target/${f}`);
    const r = await run();
    expect(entry(r, 'typos.binary-files')).toMatchObject({ count: 2, unit: 'files', examples: ['bin2.dat', 'blob.bin'] });
    expect(entry(r, 'typos.hidden-files')).toMatchObject({ count: 2, examples: ['.hidden/h.md', 'a/.env.sample'] });
    expect(entry(r, 'typos.gitignore')?.count).toBeNull();
    expect(entry(r, 'typos.result-cap')).toBeUndefined();
  });
});

describe('poutine: results past 100 are counted; the repository config not loaded is counted', () => {
  const run = async () => (await import('./poutine.js')).runPoutine(job);
  beforeEach(() => world.files.add('/scan-target/.github/workflows/pr.yml'));
  const report = (n: number) => { const d = JSON.parse(fx('fabrication-lint', 'poutine-dirty.json')); d.findings = times(n, (i) => ({ ...d.findings[0], meta: { ...d.findings[0].meta, line: i + 1 } })); return JSON.stringify(d); };

  it('104 results: 100 findings, 4 left out by poutine.result-cap', async () => {
    const { POUTINE_MAX_FINDINGS } = await import('./poutine.js');
    argv(/^poutine analyze_local/, report(POUTINE_MAX_FINDINGS + 4));
    const r = await run();
    expect(r.findings).toHaveLength(POUTINE_MAX_FINDINGS);
    expect(entry(r, 'poutine.result-cap')).toMatchObject({ count: 4 });
  });

  it('a .poutine.yml in the repository is counted as not loaded; none: count 0', async () => {
    argv(/^poutine analyze_local/, fx('fabrication-lint', 'poutine-dirty.json'));
    expect(entry(await run(), 'poutine.repo-config-not-loaded')).toMatchObject({ count: 0 });
    world.files.add('/scan-target/.poutine.yml');
    expect(entry(await run(), 'poutine.repo-config-not-loaded')).toMatchObject({ count: 1, examples: ['.poutine.yml'] });
  });
});

describe('giskard: issues past 200 are counted', () => {
  it('201 issues: 200 findings, 1 left out by giskard.result-cap', async () => {
    const { runGiskard, GISKARD_MAX_FINDINGS } = await import('./giskard.js');
    world.llmFiles = ['/scan-target/app.py'];
    argv(/^python3 -I -c /, JSON.stringify({ vulnerabilities: times(GISKARD_MAX_FINDINGS + 1, (i) => ({ name: 'Prompt injection', description: `case ${i}`, severity: 'major', category: 'prompt-injection', details: '' })) }));
    const r = await runGiskard(job);
    expect(r.findings).toHaveLength(GISKARD_MAX_FINDINGS);
    expect(entry(r, 'giskard.result-cap')).toMatchObject({ count: 1 });
  });
});

describe('knip: issues past the caps are counted, and the issue types not reported', () => {
  const run = async () => (await import('./knip.js')).runKnip(job);
  beforeEach(() => { world.files.add('/scan-target/package.json'); sh(/npm install/, ''); });

  it('the measured knip 6.16 report: nothing cut, and its issue types are all reported', async () => {
    sh(/npx --yes knip/, fx('fabrication-lint', 'knip-6.16.json'));
    const r = await run();
    expect(entry(r, 'knip.result-cap')).toBeUndefined();
    expect(entry(r, 'knip.issue-types-not-reported')).toMatchObject({ count: 0 });
  });

  it('60 unused exports in one row: 50 findings (the per-row cap), 10 left out by knip.result-cap', async () => {
    sh(/npx --yes knip/, JSON.stringify({ issues: [{ file: 'src/a.js', exports: times(60, (i) => ({ name: `e${i}` })) }] }));
    const r = await run();
    expect(r.findings).toHaveLength(50);
    expect(entry(r, 'knip.result-cap')).toMatchObject({ count: 10 });
  });

  it('rows past 50 findings are not read: their items are counted', async () => {
    sh(/npx --yes knip/, JSON.stringify({ issues: times(60, (i) => ({ file: `src/f${i}.js`, files: [{ name: `src/f${i}.js` }] })) }));
    const r = await run();
    expect(r.findings).toHaveLength(50);
    expect(entry(r, 'knip.result-cap')).toMatchObject({ count: 10 });
  });

  it('unresolved imports and binaries are counted as issue types no finding is made from', async () => {
    sh(/npx --yes knip/, JSON.stringify({ issues: [{ file: 'src/a.js', unresolved: [{ name: './missing' }], binaries: [{ name: 'tsx' }, { name: 'jest' }] }] }));
    const r = await run();
    expect(entry(r, 'knip.issue-types-not-reported')).toMatchObject({ count: 3, examples: ['binaries', 'unresolved'] });
  });
});

describe('vale: alerts past 100 are counted', () => {
  const run = async () => (await import('./vale.js')).runVale(job);
  const optIn = process.env.CODEHARDENER_RUN_REPO_CODE;
  afterEach(() => { process.env.CODEHARDENER_RUN_REPO_CODE = optIn; });
  const alerts = (n: number) => { const one = JSON.parse(fx('fabrication-lint', 'vale-dirty.json'))['README.md'][0]; return JSON.stringify({ 'README.md': times(n, (i) => ({ ...one, Line: i + 1 })) }); };
  beforeEach(() => { world.files.add('/scan-target/README.md'); argv(/^find /, '/scan-target/README.md\n'); });

  it('102 alerts: 100 findings, 2 left out by vale.result-cap', async () => {
    const { VALE_MAX_FINDINGS } = await import('./vale.js');
    argv(/^vale /, alerts(VALE_MAX_FINDINGS + 2));
    const r = await run();
    expect(r.findings).toHaveLength(VALE_MAX_FINDINGS);
    expect(entry(r, 'vale.result-cap')).toMatchObject({ count: 2 });
  });

  it('without the opt-in, the repository .vale.ini is counted as not loaded', async () => {
    delete process.env.CODEHARDENER_RUN_REPO_CODE;
    world.files.add('/scan-target/.vale.ini');
    argv(/^vale /, alerts(1));
    const r = await run();
    expect(entry(r, 'vale.repo-config-not-loaded')).toMatchObject({ count: 1, examples: ['.vale.ini'] });
  });
});

describe('socket: issues past 200 are counted', () => {
  const key = process.env.SOCKET_API_KEY;
  afterEach(() => { if (key === undefined) delete process.env.SOCKET_API_KEY; else process.env.SOCKET_API_KEY = key; });

  it('206 issues: 200 findings, 6 left out by socket.result-cap', async () => {
    const { runSocket, SOCKET_MAX_FINDINGS } = await import('./socket.js');
    world.files.add('/scan-target/package.json');
    process.env.SOCKET_API_KEY = 'placeholder-for-test';
    argv(/^socket scan create/, JSON.stringify({ issues: times(SOCKET_MAX_FINDINGS + 6, (i) => ({ type: 'malware', category: 'supply-chain', severity: 'critical', title: 'Known malware', package: `evil-${i}`, version: '1.0.0' })) }));
    const r = await runSocket(job);
    expect(r.findings).toHaveLength(SOCKET_MAX_FINDINGS);
    expect(entry(r, 'socket.result-cap')).toMatchObject({ count: 6 });
  });
});

describe('kube-linter: reports past 200 are counted, and the checks that did not run', () => {
  const run = async () => (await import('./kube-linter.js')).runKubeLinter(job);
  const pod = () => JSON.parse(fx('k8s', 'kube-linter-pod.json'));
  const checks63 = JSON.stringify(times(63, (i) => ({ name: `check-${i}` })));

  it('the measured Pod report: 31 of 63 checks ran, so 32 are listed as left out; nothing cut', async () => {
    argv(/^kube-linter checks list/, checks63);
    argv(/^kube-linter lint/, fx('k8s', 'kube-linter-pod.json'));
    const r = await run();
    expect(entry(r, 'kube-linter.default-checks')).toMatchObject({ count: 32, unit: 'checks' });
    expect(entry(r, 'kube-linter.result-cap')).toBeUndefined();
    expect(r.evidence?.configuration).toBe('kube-linter checks: 31 of 63 enabled');
  });

  it('205 reports: 200 findings, 5 left out by kube-linter.result-cap', async () => {
    const { KUBE_LINTER_MAX_FINDINGS } = await import('./kube-linter.js');
    const d = pod();
    d.Reports = times(KUBE_LINTER_MAX_FINDINGS + 5, (i) => d.Reports[i % d.Reports.length]);
    argv(/^kube-linter checks list/, checks63);
    argv(/^kube-linter lint/, JSON.stringify(d));
    const r = await run();
    expect(r.findings).toHaveLength(KUBE_LINTER_MAX_FINDINGS);
    expect(entry(r, 'kube-linter.result-cap')).toMatchObject({ count: 5 });
  });

  it('checks list says nothing readable: the checks are listed as not counted', async () => {
    argv(/^kube-linter lint/, fx('k8s', 'kube-linter-pod.json'));
    argv(/^kube-linter checks list/, 'not json');
    expect(entry(await run(), 'kube-linter.default-checks')?.count).toBeNull();
  });
});
