/**
 * A dependency manifest anywhere in the project is found.
 *
 * Measured 2026-11-14 on a repository whose dependency files are
 * `requirements-dev.txt`, `home/requirements.txt`,
 * `build/components/event-router.requirements.txt`, `build/caddy/go.mod` and
 * `build/caddy/go.sum`: libyear and package-validator looked for
 * `requirements.txt` / `package.json` / `go.mod` at the top only and reported
 * a project without dependencies; syft told it to "commit a lockfile" without
 * naming the files it had got no package from.
 *
 * The finder is tested on the names, then on that repository's shape, then
 * through libyear and syft.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScanTargetFileList } from './scan-target-files.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** The scan's file inventory (scan-target-files.ts), set per test. */
let inventory: ScanTargetFileList = { paths: [], status: 'ok' };
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => inventory,
}));
const target = (...rel: string[]): ScanTargetFileList => ({ paths: rel.map((r) => `/scan-target/${r}`).sort(), status: 'ok' });

/** The shape of the measured repository (names only). */
const MEASURED = [
  'README.md', 'requirements-dev.txt', 'home/requirements.txt', 'home/app.py',
  'build/components/event-router.requirements.txt', 'build/caddy/go.mod', 'build/caddy/go.sum', 'build/caddy/main.go',
];

/** What `syft dir:/scan-target -o json` printed. */
let syftJson = '{"artifacts":[]}';
const started: string[] = [];
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: unknown, _opts: unknown, cb: Function) => {
    started.push(file);
    cb(null, file === 'syft' && Array.isArray(args) && args.includes('json') ? syftJson : '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));
// /scan-target does not exist on the host: nothing is at its top.
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return { ...actual, existsSync: (p: string) => (typeof p === 'string' && p.startsWith('/scan-target') ? false : actual.existsSync(p)) };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    writeFile: ((p: unknown, ...rest: unknown[]) => (p === '/tmp/sbom-cyclonedx.json' ? Promise.resolve() : (actual.writeFile as Function)(p, ...rest))) as typeof actual.writeFile,
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;

beforeEach(() => {
  inventory = { paths: [], status: 'ok' };
  syftJson = '{"artifacts":[]}';
  started.length = 0;
});

describe('which file names are dependency files', () => {
  it.each([
    ['requirements.txt', 'pypi', 'requirements', false],
    ['requirements-dev.txt', 'pypi', 'requirements', false],
    ['dev-requirements.txt', 'pypi', 'requirements', false],
    ['requirements_test.txt', 'pypi', 'requirements', false],
    ['requirements.in', 'pypi', 'requirements', false],
    ['build/components/event-router.requirements.txt', 'pypi', 'requirements', false],
    ['requirements/base.txt', 'pypi', 'requirements', false],
    ['services/api/pyproject.toml', 'pypi', 'pyproject', false],
    ['uv.lock', 'pypi', 'uv-lock', true],
    ['poetry.lock', 'pypi', 'poetry-lock', true],
    ['Pipfile', 'pypi', 'pipfile', false],
    ['web/package.json', 'npm', 'package.json', false],
    ['web/pnpm-lock.yaml', 'npm', 'pnpm-lock', true],
    ['build/caddy/go.mod', 'go', 'go.mod', false],
    ['build/caddy/go.sum', 'go', 'go.sum', true],
    ['go.work', 'go', 'go.work', false],
    ['Cargo.toml', 'rust', 'cargo', false],
    ['Gemfile.lock', 'ruby', 'gemfile-lock', true],
    ['src/App/App.csproj', 'dotnet', 'dotnet-project', false],
  ])('%s is a %s %s file', async (rel, ecosystem, format, lockfile) => {
    const { classifyManifest } = await import('./dependency-manifests.js');
    expect(classifyManifest(rel)).toEqual({ rel, ecosystem, format, lockfile });
  });

  it.each([
    'constraints.txt', 'requirements/constraints.txt', 'docs/requirements.md', 'notes.txt', 'README.txt',
    'src/requirements.py', 'package.json.bak', 'tsconfig.json', 'go.mod.orig', 'docs/system-requirements-overview.pdf',
    'toString', 'constructor', '__proto__',
  ])('%s is not a dependency file', async (rel) => {
    const { classifyManifest } = await import('./dependency-manifests.js');
    expect(classifyManifest(rel)).toBeNull();
  });
});

describe('the dependency files of a project, wherever they are', () => {
  it('finds all five of the measured repository, none of which is one of the top-level names that were looked for', async () => {
    inventory = target(...MEASURED);
    const { findDependencyManifests } = await import('./dependency-manifests.js');
    const found = await findDependencyManifests();
    expect(found.status).toBe('ok');
    expect(found.files.map((f) => f.rel)).toEqual([
      'build/caddy/go.mod', 'build/caddy/go.sum', 'build/components/event-router.requirements.txt', 'home/requirements.txt', 'requirements-dev.txt',
    ]);
    expect(found.files.filter((f) => f.ecosystem === 'pypi')).toHaveLength(3);
  });

  it('a project without one has none (control), and an incomplete listing says so', async () => {
    const { findDependencyManifests } = await import('./dependency-manifests.js');
    inventory = target('README.md', 'skills/a/SKILL.md', 'hooks/run.sh');
    expect(await findDependencyManifests()).toEqual({ files: [], status: 'ok' });
    inventory = { paths: [], status: 'failed' };
    expect((await findDependencyManifests()).status).toBe('failed');
    inventory = { ...target('a.md'), status: 'truncated' };
    expect((await findDependencyManifests()).status).toBe('truncated');
  });

  it('never names a path outside the scan target', async () => {
    inventory = { paths: ['/etc/requirements.txt', '/scan-target-other/package.json', '/scan-target/package.json'], status: 'ok' };
    const { findDependencyManifests } = await import('./dependency-manifests.js');
    expect((await findDependencyManifests()).files.map((f) => f.rel)).toEqual(['package.json']);
  });

  it('a hint names at most five files and counts the rest', async () => {
    const { nameManifests, classifyManifest } = await import('./dependency-manifests.js');
    const files = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((d) => classifyManifest(`${d}/package.json`)!);
    expect(nameManifests(files)).toBe('a/package.json, b/package.json, c/package.json, d/package.json, e/package.json and 2 more');
    expect(nameManifests(files.slice(0, 2))).toBe('a/package.json, b/package.json');
  });
});

describe('libyear: "no dependency file" is said only when the project has none anywhere', () => {
  it('the measured repository is not reported as having no dependency file', async () => {
    inventory = target(...MEASURED);
    const r = await (await import('./libyear.js')).runLibyear(job);
    expect(r.skipReason).not.toBe('no_package_manifest');
    expect(r.rawOutput ?? '').not.toMatch(/^No package\.json/);
  });

  it('package.json files only below the top: not checked, each named, never "no dependency file"', async () => {
    inventory = target('README.md', 'web/package.json', 'api/package.json', 'api/package-lock.json');
    const r = await (await import('./libyear.js')).runLibyear(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/NOT checked/);
    expect(r.skipHint).toContain('api/package.json, web/package.json');
    expect(r.findings).toEqual([]);
  });

  it('a project with none anywhere: no_package_manifest (control)', async () => {
    inventory = target('README.md', 'skills/a/SKILL.md');
    const r = await (await import('./libyear.js')).runLibyear(job);
    expect(r.skipReason).toBe('no_package_manifest');
    expect(r.skipHint).toMatch(/anywhere in the project/);
  });

  it.each(['failed', 'truncated'] as const)('a %s file listing with none found is "unknown", not "none"', async (status) => {
    inventory = { paths: ['/scan-target/README.md'], status };
    const r = await (await import('./libyear.js')).runLibyear(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/file listing of the project was incomplete/);
  });
});

describe('syft: 0 packages says which dependency files it got nothing from', () => {
  it('the measured repository: the files are named and the hint says what syft needs', async () => {
    inventory = target(...MEASURED);
    const r = await (await import('./syft.js')).runSyft(job);
    expect(started).toContain('syft');
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('build/caddy/go.mod, build/caddy/go.sum, build/components/event-router.requirements.txt, home/requirements.txt, requirements-dev.txt');
    expect(r.skipHint).toMatch(/lockfile|pin versions/);
  });

  it('a project with no dependency file anywhere is told that, and stays a gap', async () => {
    inventory = target('README.md', 'skills/a/SKILL.md');
    const r = await (await import('./syft.js')).runSyft(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/No dependency manifest or lockfile .* was found anywhere in the project/);
  });

  it('an incomplete file listing is not read as "the project has none"', async () => {
    inventory = { paths: [], status: 'failed' };
    const r = await (await import('./syft.js')).runSyft(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/file listing of the project was incomplete/);
    expect(r.skipHint).not.toMatch(/was found anywhere/);
  });
});
