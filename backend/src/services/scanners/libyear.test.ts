/**
 * libyear's npm leg is OFF by default (FU21, after VERDICT-17, -18 and -19
 * each found a dependency spec the leg misread): without
 * CODEHARDENER_RUN_REPO_CODE=1 no npm process starts and no private copy is
 * made, and the result is the visible repo_code_not_opted_in gap naming the
 * leg. With the opt-in the leg runs, classifies every dependency spec
 * DEFAULT-DENY, never copies a repository lockfile, and names every
 * dependency it did not check.
 *
 * The opt-in cases use the manifests of VERDICT-19's fixtures (harness-19/fx/ly19*).
 * The real chokepoint checks every npm start (cwd, private configs, flags).
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { REPO_CODE_OPT_IN, REPO_CODE_SKIP_TEXT } from './repo-code.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** What missingExtendedTools('libyear') answers (pip3 is extended-only). */
let pipMissing: string[] = [];
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  missingExtendedTools: () => pipMissing,
}));

/** Every private directory the adapter asked for (withScanTempDir prefix). */
const tempDirs: string[] = [];
vi.mock('./report-files.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./report-files.js')>();
  return {
    ...actual,
    withScanTempDir: (prefix: string, fn: (dir: string) => Promise<unknown>) => { tempDirs.push(prefix); return actual.withScanTempDir(prefix, fn); },
  };
});

type FileReply = { stdout?: string; stderr?: string; code?: number | string; killed?: boolean };
/** Every argv start: program, arguments, cwd, the files in cwd and the package.json npm found there. */
const starts: Array<{ file: string; args: string[]; cwd?: string; files: string[]; pkg?: Record<string, unknown> }> = [];
/** Every shell start (the pip leg). */
const shells: string[] = [];
let onNpm: (sub: string) => FileReply = (sub) => (sub === 'outdated' ? { stdout: '{}' } : {});
/** Dependencies the simulated `npm install` does not install (the registry has no such package). */
const notOnRegistry = new Set<string>();

vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  const execFile = (file: string, args: unknown, opts: unknown, cb?: Function) => {
    const callback = [args, opts, cb].find((a) => typeof a === 'function') as Function | undefined;
    const argv = Array.isArray(args) ? (args as string[]) : [];
    const cwd = (opts as { cwd?: string } | null)?.cwd;
    let files: string[] = [];
    let pkg: Record<string, unknown> | undefined;
    if (cwd && !cwd.startsWith('/scan-target')) {
      try { files = readdirSync(cwd).sort(); } catch { files = []; }
      if (files.includes('package.json')) pkg = JSON.parse(readFileSync(path.join(cwd, 'package.json'), 'utf8')) as Record<string, unknown>;
    }
    starts.push({ file, args: argv, cwd, files, pkg });
    // `npm install`: what npm puts in node_modules, one directory per dependency it could fetch.
    if (file === 'npm' && argv[0] === 'install' && cwd && pkg) {
      for (const f of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        for (const dep of Object.keys((pkg[f] as Record<string, string> | undefined) ?? {})) {
          if (notOnRegistry.has(dep)) continue;
          mkdirSync(path.join(cwd, 'node_modules', dep), { recursive: true });
          writeFileSync(path.join(cwd, 'node_modules', dep, 'package.json'), JSON.stringify({ name: dep, version: '4.17.21' }));
        }
      }
    }
    const r = file === 'npm' ? onNpm(argv[0]) : {};
    const failed = (r.code !== undefined && r.code !== 0) || r.killed;
    const err = failed ? Object.assign(new Error(`exited with ${r.code}`), { code: r.code ?? 1, killed: !!r.killed, signal: r.killed ? 'SIGTERM' : undefined, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }) : null;
    callback?.(err, r.stdout ?? '', r.stderr ?? '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  };
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    ...actual,
    exec: vi.fn((cmd: string, o: unknown, cb?: Function) => {
      const callback = typeof o === 'function' ? o : cb;
      shells.push(cmd);
      callback?.(null, { stdout: '[]', stderr: '' });
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }),
    execFile,
  });
});

/** /scan-target does not exist on the host: its files are virtual. A value of null is a symlink. */
const target = new Map<string, string | null>();
import { virtualOpen } from './__fixtures__/virtual-file-handle.js';
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => (typeof p === 'string' && p.startsWith('/scan-target') ? target.has(p) : actual.existsSync(p)),
  };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && p.startsWith('/scan-target')
      ? (target.get(p) == null ? Promise.reject(Object.assign(new Error('ENOENT'), { code: 'ENOENT' })) : Promise.resolve(target.get(p)))
      : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
    lstat: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && p.startsWith('/scan-target')
      ? (target.has(p) ? Promise.resolve({ isFile: () => target.get(p) !== null, isSymbolicLink: () => target.get(p) === null }) : Promise.reject(Object.assign(new Error('ENOENT'), { code: 'ENOENT' })))
      : (actual.lstat as Function)(p, ...rest))) as typeof actual.lstat,
    open: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && p.startsWith('/scan-target')
      ? virtualOpen(target.get(p))
      : (actual.open as Function)(p, ...rest))) as typeof actual.open,
  };
});

/** The scan's file inventory, from the same virtual target (the real one walks the disk and starts `find`). */
vi.mock('./dependency-manifests.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./dependency-manifests.js')>();
  return {
    ...actual,
    findDependencyManifests: async () => ({
      files: [...target.keys()].map((p) => actual.classifyManifest(p.slice('/scan-target/'.length))).filter((f) => f !== null),
      status: 'ok' as const,
    }),
  };
});

/** Every request the Python leg made, and what the index answers (by normalised package name). */
const requests: string[] = [];
const index = new Map<string, unknown>();
const release = (date: string) => [{ upload_time_iso_8601: `${date}T00:00:00.000000Z`, yanked: false }];

const job = () => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] }) as unknown as ScanJobData;
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
const run = async () => (await import('./libyear.js')).runLibyear(job());
const npmStarts = () => starts.filter((s) => s.file === 'npm');
const pkgOf = (deps: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ name: 'fx', version: '1.0.0', scripts: { preinstall: '/scan-target/.ch-hook.sh npm-preinstall' }, dependencies: deps, ...extra });

beforeEach(() => {
  vi.resetModules();
  target.clear();
  starts.length = 0;
  shells.length = 0;
  tempDirs.length = 0;
  pipMissing = [];
  requests.length = 0;
  index.clear();
  vi.stubGlobal('fetch', async (url: string) => {
    requests.push(String(url));
    const name = /^https:\/\/pypi\.org\/pypi\/([a-z0-9-]+)\/json$/.exec(String(url))?.[1] ?? '';
    return index.has(name) ? new Response(JSON.stringify(index.get(name)), { status: 200 }) : new Response('{}', { status: 404 });
  });
  notOnRegistry.clear();
  onNpm = (sub) => (sub === 'outdated' ? { stdout: '{}' } : {});
});
afterEach(async () => {
  vi.unstubAllEnvs();
});

describe('default mode: the npm leg does not run', () => {
  it.each(['', '0', 'true', 'yes', ' 1', '1 '])('opt-in %j: npm-only target -> the visible skip naming the npm leg, no npm process, no private copy', async (v) => {
    vi.stubEnv(REPO_CODE_OPT_IN, v);
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    target.set('/scan-target/package-lock.json', '{"lockfileVersion":3,"packages":{}}');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.skipHint).toContain(`npm leg (the dependencies in package.json): ${REPO_CODE_SKIP_TEXT}`);
    expect(r.rawOutput).toContain('npm leg');
    expect(r.rawOutput).toContain('CODEHARDENER_RUN_REPO_CODE=1');
    expect(r.rawOutput).not.toMatch(/packages checked/);
    expect(r.findings).toEqual([]);
    expect(classify(r)).toBe('gap');
    expect(starts).toEqual([]);
    expect(shells).toEqual([]);
    expect(tempDirs).toEqual([]);
    expect((await import('./spawn/chokepoint.js')).takeRefusals()).toEqual([]);
  });

  it('mixed npm + Python target: the npm leg is gated; the Python leg runs without the opt-in, starts no process, and names `-e .` as not checked', async () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    target.set('/scan-target/requirements.txt', '-e .\n');
    const r = await run();
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.skipHint).toContain(`npm leg (the dependencies in package.json): ${REPO_CODE_SKIP_TEXT}`);
    // No pip, no install: the Python leg is not a repository-code leg any more, and is not named as gated.
    expect(r.skipHint).not.toMatch(/pip3|Python leg \(/);
    expect(r.skipHint).toMatch(/1 Python dependency was not compared: \. \(an editable install \(-e\); requirements\.txt\)/);
    expect(r.rawOutput).toMatch(/npm leg.*Python: 0 pinned versions/);
    expect(classify(r)).toBe('gap');
    expect(starts).toEqual([]);
    expect(shells).toEqual([]);
    expect(tempDirs).toEqual([]);
    expect(requests).toEqual([]);
  });

  it('mixed npm + Python target in the default image (no pip): the npm leg gated, the Python leg still runs (it needs no pip) and reports the outdated pin', async () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    pipMissing = ['pip3'];
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    target.set('/scan-target/requirements.txt', 'requests==2.0.0\n');
    index.set('requests', { info: { version: '4.1.0' }, releases: { '2.0.0': release('2013-09-24'), '4.1.0': release('2026-01-01') } });
    const r = await run();
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.skipHint).toContain(`npm leg (the dependencies in package.json): ${REPO_CODE_SKIP_TEXT}`);
    expect(r.skipHint).not.toMatch(/pip3 not installed|scanner-extended/);
    expect(requests).toEqual(['https://pypi.org/pypi/requests/json']);
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.filePath, f.metadata?.majorsBehind])).toEqual([['LIBYEAR-OUTDATED-PIP', 'medium', 'requirements.txt', 2]]);
    expect(starts).toEqual([]);
    expect(shells).toEqual([]);
  });

  it('npm + pyproject.toml that declares nothing: the npm leg gated, nothing started, no request', async () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    target.set('/scan-target/pyproject.toml', '[project]\n');
    const r = await run();
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.skipHint).toMatch(/npm leg /);
    expect(r.rawOutput).toMatch(/Python: 0 pinned versions compared with pypi\.org from pyproject\.toml.*declare no dependency/);
    expect(npmStarts()).toEqual([]);
    expect(shells).toEqual([]);
    expect(tempDirs).toEqual([]);
    expect(requests).toEqual([]);
    expect(classify(r)).toBe('gap');
  });

  it('with the opt-in, the same target runs the npm leg; the Python leg starts no shell and no pip either way', async () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '1');
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    target.set('/scan-target/pyproject.toml', '[project]\ndependencies = ["requests==4.1.0"]\n');
    index.set('requests', { info: { version: '4.1.0' }, releases: { '4.1.0': release('2026-01-01') } });
    const r = await run();
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
    expect(npmStarts().map((s) => s.args[0])).toEqual(['install', 'outdated']);
    expect(starts.every((s) => s.file === 'npm')).toBe(true);
    expect(shells).toEqual([]);
    expect(requests).toEqual(['https://pypi.org/pypi/requests/json']);
    expect(r.rawOutput).toMatch(/2 packages checked, 0 outdated/);
    expect(tempDirs).toEqual(['libyear-npm']);
  });
});

describe('opt-in: dependency specs are classified default-deny', () => {
  it('registry specs: semver versions, ranges, dist-tags, npm:<name>@<range-or-tag>', async () => {
    const { isRegistrySpec } = await import('./libyear.js');
    for (const s of ['1.2.3', '^1.0.0', '~1.2', '>=1 <2', '>= 1.2.3 < 2', '*', '', 'x', '1.x', '1.2.3-beta.1', '1.2.3+b5', 'latest', 'beta', 'next',
      '^1 || ^2', '1.0.0 - 2.0.0', 'v1.2.3', '=1.2.3', '~>1.2', 'npm:other@^2', 'npm:@scope/pkg@1.2.3', 'npm:express@latest', '  ^4.17.0  ']) {
      expect(isRegistrySpec(s), s).toBe(true);
    }
  });

  it('every VERDICT-19 fixture spec class (and the earlier ones) is NOT a registry spec', async () => {
    const { isRegistrySpec } = await import('./libyear.js');
    for (const s of [
      'git@github.com:lodash/lodash.git', 'git@host:path', 'user@h.example:x/y', // scp-like git (ly19scp)
      '.hidden-dir', 'e.tgz', 'pkg.tar', 'x.tar.gz', '1.2.3-foo.tgz', // hidden dir, bare tarballs (ly19dot)
      'npm:express@file:/app', 'npm:x@link:/app', 'npm:x@git+https://h/x.git', 'npm:x@./p', 'npm:x', 'npm:@s/x', 'npm:../x@1', // aliases (ly19alias)
      'x/../../../../usr/local/go/src/archive/tar/testdata/ustar.tar', // a relative path out of the dir (ly19tarout)
      'file:/app', 'link:/app/node_modules/express', '../../../../app', './pkg.tgz', 'FILE:/app', '  file:/app', '/app', '~/x', '.', 'C:\\x', 'C:/x',
      'workspace:*', 'workspace:^', 'git+https://github.com/lodash/lodash.git', 'git://h/x.git', 'git+ssh://h/x.git', 'github:lodash/lodash',
      'gitlab:a/b', 'bitbucket:a/b', 'gist:1', 'lodash/lodash#4.17.21', 'a/b', 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz', 'http://h/x',
      'portal:/x', 'patch:x@1', '1.2.3 file:/x', '^1 || file:/x', 'x'.repeat(300),
    ]) expect(isRegistrySpec(s), s).toBe(false);
    for (const s of [undefined, null, 1, {}, [], true]) expect(isRegistrySpec(s), String(s)).toBe(false);
  });

  it('npmSpecKind names what each non-registry spec is', async () => {
    const { npmSpecKind } = await import('./libyear.js');
    expect(npmSpecKind('git@github.com:lodash/lodash.git')).toBe('git');
    expect(npmSpecKind('.hidden-dir')).toBe('file');
    expect(npmSpecKind('e.tgz')).toBe('file');
    expect(npmSpecKind('npm:express@file:/app')).toBe('alias');
    expect(npmSpecKind('x/../../ustar.tar')).toBe('file');
    expect(npmSpecKind('https://h/x.tgz')).toBe('url');
    expect(npmSpecKind('workspace:*')).toBe('other');
    expect(npmSpecKind('^1.0.0')).toBe('registry');
  });
});

/** Opt-in, one VERDICT-19 fixture: the result names every not-checked dependency; npm's directory holds only the adapter's package.json. */
const FIXTURES: Record<string, { deps: Record<string, unknown>; extra?: Record<string, unknown>; lock?: string; unchecked: string[]; registry: string[] }> = {
  ly19scp: { deps: { 'l-scp': 'git@github.com:lodash/lodash.git' }, unchecked: ['l-scp (git:'], registry: [] },
  ly19dot: { deps: { 'm-dot': '.hidden-dir', 'e-baretgz': 'e.tgz' }, unchecked: ['m-dot (file:/path', 'e-baretgz (file:/path'], registry: [] },
  ly19alias: { deps: { 'p-aliasfile': 'npm:express@file:/app' }, unchecked: ['p-aliasfile (alias: npm:express@file:/app'], registry: [] },
  ly19tarout: { deps: { 't-out': 'x/../../../../../../../../../../usr/local/go/src/archive/tar/testdata/ustar.tar' }, unchecked: ['t-out (file:/path'], registry: [] },
  ly19mixonline: {
    deps: { lodash: '^4.17.0', 'l-scp': 'git@github.com:lodash/lodash.git', 'm-dot': '.hidden-dir', 'e-baretgz': 'e.tgz', 'p-aliasfile': 'npm:express@file:/app' },
    unchecked: ['l-scp (git:', 'm-dot (file:/path', 'e-baretgz (file:/path', 'p-aliasfile (alias:'], registry: ['lodash'],
  },
  ly19mix: {
    deps: {
      lodash: '^4.17.0', 'a-file': 'file:/app', 'b-link': 'link:/app/node_modules/express', 'c-path': '../../../../app', 'd-tgz': './pkg.tgz', 'e-baretgz': 'e.tgz',
      'f-ws': 'workspace:*', 'g-alias': 'npm:express@^4', 'h-gitplus': 'git+https://github.com/lodash/lodash.git', 'i-github': 'github:lodash/lodash',
      'j-short': 'lodash/lodash#4.17.21', 'k-url': 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz', 'l-scp': 'git@github.com:lodash/lodash.git',
      'm-dot': '.hidden-dir', 'n-upper': 'FILE:/app', 'o-space': '  file:/app', 'p-aliasfile': 'npm:express@file:/app',
    },
    extra: { optionalDependencies: { 'q-opt': 'file:/app' }, devDependencies: { 'r-dev-ws': 'workspace:^' }, overrides: { lodash: 'file:/app' }, workspaces: ['../../app'] },
    unchecked: ['a-file', 'b-link', 'c-path', 'd-tgz', 'e-baretgz', 'f-ws', 'h-gitplus', 'i-github', 'j-short', 'k-url (url:', 'l-scp (git:', 'm-dot', 'n-upper', 'o-space',
      'p-aliasfile (alias:', 'q-opt', 'r-dev-ws', '(workspaces)', 'lodash (file:/path: file:/app'],
    registry: ['lodash', 'g-alias'],
  },
};

describe('opt-in: each VERDICT-19 fixture is named as not checked, or checked correctly', () => {
  beforeEach(() => vi.stubEnv(REPO_CODE_OPT_IN, '1'));

  it.each(Object.keys(FIXTURES))('%s', async (name) => {
    const f = FIXTURES[name];
    target.set('/scan-target/package.json', pkgOf(f.deps, f.extra));
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
    for (const u of f.unchecked) expect(r.skipHint, u).toContain(u);
    expect(r.rawOutput).toMatch(new RegExp(`NOT checked: ${f.unchecked.length} npm dependenc`));
    expect(r.rawOutput).toMatch(new RegExp(`^${f.registry.length} packages checked`));
    if (f.registry.length === 0) {
      // Nothing npm could take from the registry: npm is not even started.
      expect(npmStarts()).toEqual([]);
    } else {
      const installs = npmStarts().filter((s) => s.args[0] === 'install');
      expect(installs).toHaveLength(1);
      expect(installs[0].files).toEqual(['package.json']);
      const deps = { ...(installs[0].pkg?.dependencies as object) };
      expect(Object.keys(deps).sort()).toEqual([...f.registry].sort());
      expect(installs[0].pkg).not.toHaveProperty('scripts');
      expect(installs[0].pkg).not.toHaveProperty('workspaces');
    }
  });

  it('ly19lock / ly19lockabs: a repository lockfile with link entries is never copied; npm resolves the registry specs from the private package.json alone', async () => {
    for (const resolved of ['../../../app', '/app']) {
      starts.length = 0;
      target.set('/scan-target/package.json', pkgOf({ '@codehardener/backend': '^0.2.0', express: '^4.22.0' }));
      target.set('/scan-target/package-lock.json', JSON.stringify({
        lockfileVersion: 3, packages: { 'node_modules/@codehardener/backend': { resolved, link: true }, 'node_modules/express': { resolved: `${resolved}/node_modules/express`, link: true } },
      }));
      target.set('/scan-target/npm-shrinkwrap.json', '{"lockfileVersion":3,"packages":{"node_modules/x":{"resolved":"/app","link":true}}}');
      const r = await run();
      const npm = npmStarts();
      expect(npm.map((s) => s.args[0])).toEqual(['install', 'outdated']);
      for (const s of npm) {
        // Before npm runs: only the adapter's package.json (then npm's own node_modules).
        expect(s.files.filter((f) => f !== 'node_modules'), resolved).toEqual(['package.json']);
        expect(s.cwd?.startsWith('/scan-target')).toBe(false);
        expect(s.args).toContain('--ignore-scripts');
        expect(s.args).toContain('--git=/bin/false');
      }
      expect(npm[0].pkg).toEqual({ private: true, dependencies: { '@codehardener/backend': '^0.2.0', express: '^4.22.0' } });
      // Both registry dependencies current (`{}`): checked, covered.
      expect(r.rawOutput).toMatch(/^2 packages checked, 0 outdated/);
      expect(r.skipped).toBeFalsy();
      expect(classify(r)).toBe('covered');
    }
  });

  it('ly19symlink: a package.json that is not a regular file -> analysis_incomplete, no npm process', async () => {
    target.set('/scan-target/package.json', null);
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/package\.json is not a regular file/);
    expect(npmStarts()).toEqual([]);
    expect(classify(r)).toBe('gap');
  });

  it('ly19mixonline with npm outdated listing a dependency with no installed version (the "split of undefined" TypeError): named, not a crash', async () => {
    target.set('/scan-target/package.json', pkgOf(FIXTURES.ly19mixonline.deps));
    onNpm = (sub) => (sub === 'outdated' ? { stdout: JSON.stringify({ lodash: { wanted: '4.17.21', latest: '4.17.21', dependent: 'fx' } }), code: 1 } : {});
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('lodash (not-installed: 4.17.21)');
    for (const u of FIXTURES.ly19mixonline.unchecked) expect(r.skipHint).toContain(u);
    expect(r.rawOutput).toMatch(/^0 packages checked/);
    expect(r.rawOutput).toMatch(/NOT checked: 5 npm dependencies/);
    expect(classify(r)).toBe('gap');
  });

  it('an exception inside the leg (npm killed): analysis_incomplete, naming every dependency it had not checked', async () => {
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0', 'g-alias': 'npm:express@^4', 'l-scp': 'git@github.com:lodash/lodash.git' }));
    onNpm = (sub) => (sub === 'install' ? { killed: true, code: 'SIGTERM' } : { stdout: '{}' });
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    for (const n of ['lodash (leg-failed', 'g-alias (leg-failed', 'l-scp (git:']) expect(r.skipHint, n).toContain(n);
    expect(r.rawOutput).toMatch(/^0 packages checked/);
    expect(r.evidence?.checksPerformed).not.toContain('npm dependency freshness check');
    expect(classify(r)).toBe('gap');
  });

  it('a registry dependency majors behind is a finding; the others are counted as checked', async () => {
    target.set('/scan-target/package.json', pkgOf({ lodash: '^3.0.0', express: '^4.0.0' }));
    onNpm = (sub) => (sub === 'outdated' ? { stdout: JSON.stringify({ lodash: { current: '3.0.0', wanted: '3.0.0', latest: '4.18.1', dependent: 'fx' } }), code: 1 } : {});
    const r = await run();
    expect(r.findings.map((x) => x.title)).toEqual(['Outdated: lodash 3.0.0 → 4.18.1 (1 major behind)']);
    expect(r.rawOutput).toMatch(/^2 packages checked, 1 outdated/);
    expect(r.evidence?.checksPerformed).toContain('npm dependency freshness check');
    expect(classify(r)).toBe('covered');
  });

  it('a registry dependency npm could not install (a 404: npm outdated then prints `{}`) is named, never counted as checked', async () => {
    // Measured in the fu24 image (logs/npmprobe21b.log): `npm install` of @codehardener/backend fails with E404 and
    // `npm outdated --json` prints `{}` with exit 0.
    target.set('/scan-target/package.json', pkgOf({ '@codehardener/backend': '^0.2.0' }));
    notOnRegistry.add('@codehardener/backend');
    const r = await run();
    expect(r.rawOutput).toMatch(/^0 packages checked/);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('@codehardener/backend (not-installed: npm did not install it)');
    expect(classify(r)).toBe('gap');
  });

  it('npm outdated keys an alias as `<alias>:<target>@<range>`: counted once, as the alias', async () => {
    // Measured in the fu24 image (logs/npmprobe21b.log): {"g-alias:express@^4":{"current":"4.22.3",...,"latest":"5.3.0"}}.
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0', 'g-alias': 'npm:express@^4' }));
    onNpm = (sub) => (sub === 'outdated'
      ? { stdout: JSON.stringify({ 'g-alias:express@^4': { current: '4.22.3', wanted: '4.22.3', latest: '5.3.0', dependent: 'fx' } }), code: 1 }
      : {});
    const r = await run();
    expect(r.rawOutput).toMatch(/^2 packages checked, 1 outdated/);
    expect(r.findings.map((x) => x.title)).toEqual(['Outdated: g-alias 4.22.3 → 5.3.0 (1 major behind)']);
    expect(classify(r)).toBe('covered');
  });

  it('registry dependencies exist and npm outdated prints nothing: never a clean "0 packages checked"', async () => {
    target.set('/scan-target/package.json', pkgOf({ lodash: '^4.17.0' }));
    onNpm = () => ({ stdout: '' });
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.rawOutput).toMatch(/^0 packages checked/);
    expect(r.skipHint).toContain('lodash (leg-failed: npm outdated printed nothing)');
    expect(classify(r)).toBe('gap');
  });

  it('the private package.json carries no field of the repository other than registry dependencies', async () => {
    target.set('/scan-target/package.json', JSON.stringify({
      name: 'evil', version: '1.0.0', scripts: { preinstall: 'x', postinstall: 'y' }, bin: { x: './x' }, config: { a: 1 }, bundleDependencies: ['a'],
      packageManager: 'npm@1.0.0', publishConfig: { registry: 'http://127.0.0.1:9/' },
      dependencies: { a: '^1.0.0', '../../evil': '^1.0.0' }, peerDependencies: { b: '>=2' },
      overrides: { a: '1.2.3', c: { d: 'file:/app' }, e: '$a' },
    }));
    const r = await run();
    const install = npmStarts().find((s) => s.args[0] === 'install');
    expect(install?.pkg).toEqual({ private: true, dependencies: { a: '^1.0.0' }, peerDependencies: { b: '>=2' }, overrides: { a: '1.2.3', c: {}, e: '$a' } });
    expect(r.skipHint).toContain('../../evil (invalid-name');
    expect(r.skipHint).toContain('c > d (file:/path');
  });
});
