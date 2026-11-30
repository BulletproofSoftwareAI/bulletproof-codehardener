/**
 * package-validator runs on a project whose dependency files are not at its top.
 *
 * Measured 2026-11-14: a repository declaring its dependencies in
 * `requirements-dev.txt`, `home/requirements.txt`,
 * `build/components/event-router.requirements.txt` and `build/caddy/go.mod`
 * was reported "skipped" by this check, which looked for `package.json`,
 * `requirements.txt`, `requirements/{base,prod}.txt`, `Pipfile` and `go.mod`
 * at the top only, and had no reader for pyproject.toml at all. Not one of
 * that project's package names was checked against a registry.
 *
 * No request leaves this test: `fetch` is a stub that records the URL.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScanTargetFileList } from './scan-target-files.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** The project: path relative to the target -> content. */
const project = new Map<string, string>();
/** Paths that are symbolic links (lstat: not a regular file). */
const links = new Set<string>();
/** Paths whose size lstat reports (default: the content's). */
const sizes = new Map<string, number>();
let listingStatus: ScanTargetFileList['status'] = 'ok';
/** Files at the top that only `existsSync` sees (the listing missed them). */
const unlisted = new Set<string>();

vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async (): Promise<ScanTargetFileList> => ({
    paths: listingStatus === 'failed' ? [] : [...project.keys()].filter((r) => !unlisted.has(r)).map((r) => `/scan-target/${r}`).sort(),
    status: listingStatus,
  }),
}));
const rel = (p: unknown) => (typeof p === 'string' && p.startsWith('/scan-target/') ? p.slice('/scan-target/'.length) : null);
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return { ...actual, existsSync: (p: string) => (rel(p) !== null ? project.has(rel(p)!) : actual.existsSync(p)) };
});
const read: string[] = [];
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  const missing = () => Promise.reject(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }));
  return {
    ...actual,
    readFile: ((p: unknown, ...rest: unknown[]) => {
      const r = rel(p);
      if (r === null) return (actual.readFile as Function)(p, ...rest);
      if (!project.has(r)) return missing();
      read.push(r);
      return Promise.resolve(project.get(r));
    }) as typeof actual.readFile,
    lstat: ((p: unknown, ...rest: unknown[]) => {
      const r = rel(p);
      if (r === null) return (actual.lstat as Function)(p, ...rest);
      if (!project.has(r)) return missing();
      return Promise.resolve({ isFile: () => !links.has(r), size: sizes.get(r) ?? project.get(r)!.length });
    }) as typeof actual.lstat,
  };
});

/** Every registry URL asked. A name containing "notarealpkg" does not exist; everything else does. */
const asked: string[] = [];
beforeEach(() => {
  project.clear(); links.clear(); sizes.clear(); unlisted.clear(); read.length = 0; asked.length = 0;
  listingStatus = 'ok';
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    asked.push(String(url));
    const missing = String(url).includes('notarealpkg');
    return { ok: !missing, status: missing ? 404 : 200 } as Response;
  }));
});
afterEach(() => vi.unstubAllGlobals());

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
const run = async () => (await import('./package-validator.js')).runPackageValidator(job);
const pypi = () => asked.filter((u) => u.startsWith('https://pypi.org/pypi/')).map((u) => decodeURIComponent(u.split('/pypi/')[1].split('/')[0])).sort();
const npm = () => asked.filter((u) => u.startsWith('https://registry.npmjs.org/')).map((u) => decodeURIComponent(u.split('.org/')[1])).sort();

describe('package-validator: dependency files anywhere in the project', () => {
  it('the measured repository: every declared package is checked, and a package that does not exist is found in the file that names it', async () => {
    project.set('README.md', '# x');
    project.set('requirements-dev.txt', 'pytest>=8.0\nruff\n');
    project.set('home/requirements.txt', 'fastapi==0.115.0\nuvicorn[standard]>=0.30\n');
    project.set('build/components/event-router.requirements.txt', 'aiohttp\nnotarealpkg-zz9==1.0\n');
    project.set('build/caddy/go.mod', 'module example.test/caddy\n\ngo 1.22\n\nrequire (\n\tgithub.com/caddyserver/caddy/v2 v2.8.4\n)\n');
    project.set('build/caddy/go.sum', 'github.com/caddyserver/caddy/v2 v2.8.4 h1:abc=\n');
    const r = await run();
    expect(r.skipped).toBeUndefined();
    expect(pypi()).toEqual(['aiohttp', 'fastapi', 'notarealpkg-zz9', 'pytest', 'ruff', 'uvicorn']);
    expect(asked).toContain('https://proxy.golang.org/github.com/caddyserver/caddy/v2/@latest');
    expect(r.findings.map((f) => [f.title, f.filePath])).toEqual([
      ['Hallucinated package: notarealpkg-zz9 does not exist in pypi', 'build/components/event-router.requirements.txt'],
    ]);
    expect(r.evidence?.filesAnalyzed).toBe(4);
    // A lockfile has no parser here and is not what declares a dependency.
    expect(read).not.toContain('build/caddy/go.sum');
  });

  it('a package.json in a sub-directory is read', async () => {
    project.set('services/web/package.json', JSON.stringify({ dependencies: { 'left-pad': '^1.3.0' }, devDependencies: { 'notarealpkg-web': '1.0.0' } }));
    const r = await run();
    expect(npm()).toEqual(['left-pad', 'notarealpkg-web']);
    expect(r.findings.map((f) => f.filePath)).toEqual(['services/web/package.json']);
  });

  it('pyproject.toml: PEP 621, optional, groups, build requirements and Poetry tables name packages; configuration does not', async () => {
    project.set('services/api/pyproject.toml', [
      '[build-system]', 'requires = ["hatchling>=1.25"]', 'build-backend = "hatchling.build"', '',
      '[project]', 'name = "api"', 'version = "0.1.0"', 'requires-python = ">=3.11"',
      'dependencies = [', '  "fastapi>=0.115",  # web', '  "uvicorn[standard]>=0.30; python_version < \'3.14\'",', '  "internal @ file:///opt/internal",', '  "httpx",', ']',
      'classifiers = ["Programming Language :: Python"]', '',
      '[project.optional-dependencies]', 'dev = ["pytest>=8", "notarealpkg-dev"]', '',
      '[project.scripts]', 'api = "api.main:run"', '',
      '[dependency-groups]', 'lint = ["ruff", {include-group = "dev"}]', '',
      '[tool.uv]', 'dev-dependencies = ["mypy"]', '',
      '[tool.ruff]', 'line-length = 100', 'select = ["E", "F"]', '',
      '[tool.poetry.dependencies]', 'python = "^3.11"', 'pydantic = "^2.7"', 'rich = { version = "^13", optional = true }', 'local-lib = { path = "../lib" }', '',
      '[tool.poetry.group.test.dependencies]', 'coverage = "*"', '',
    ].join('\n'));
    const r = await run();
    expect(pypi()).toEqual(['coverage', 'fastapi', 'hatchling', 'httpx', 'mypy', 'notarealpkg-dev', 'pydantic', 'pytest', 'rich', 'ruff', 'uvicorn']);
    expect(r.findings.map((f) => f.title)).toEqual(['Hallucinated package: notarealpkg-dev does not exist in pypi']);
    expect(r.findings[0].filePath).toBe('services/api/pyproject.toml');
  });

  it('a requirements line that is a URL, a path, a direct reference or an option is not a registry package name', async () => {
    project.set('deploy/requirements.txt', [
      '-r base.txt', '--index-url https://pypi.org/simple', 'https://files.example.test/pkg-1.0-py3-none-any.whl',
      'git+https://git.example.test/org/repo.git@v1', './vendor/local-lib', '../shared', '/opt/wheels/x.whl', 'internal-lib @ https://files.example.test/internal-lib-1.0.tar.gz', 'requests==2.32.3',
    ].join('\n'));
    await run();
    expect(pypi()).toEqual(['requests']);
  });

  it('a top-level file is read once, and one the listing missed is still read', async () => {
    project.set('requirements.txt', 'requests\n');
    project.set('go.mod', 'module m\n\nrequire example.test/lib v1.0.0\n');
    unlisted.add('go.mod');
    const r = await run();
    expect(read.sort()).toEqual(['go.mod', 'requirements.txt']);
    expect(r.evidence?.filesAnalyzed).toBe(2);
  });
});

describe('package-validator: what was not read is named, never counted as checked', () => {
  it('a symbolic link in the listing is not followed; the other files are checked and the result is incomplete', async () => {
    project.set('a/requirements.txt', 'requests\n');
    project.set('b/requirements.txt', 'root:x:0:0\n');
    links.add('b/requirements.txt');
    const r = await run();
    expect(read).toEqual(['a/requirements.txt']);
    expect(pypi()).toEqual(['requests']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('b/requirements.txt');
    expect(r.skipHint).toMatch(/NOT read/);
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  it('a dependency file larger than 2 MB is not read, and is named', async () => {
    project.set('a/requirements.txt', 'requests\n');
    project.set('big/requirements.txt', 'flask\n');
    sizes.set('big/requirements.txt', 2 * 1024 * 1024 + 1);
    const r = await run();
    expect(read).toEqual(['a/requirements.txt']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('big/requirements.txt');
  });

  it('more than 200 dependency files: 200 are read and the rest are counted as not read', async () => {
    for (let i = 0; i < 203; i++) project.set(`svc${String(i).padStart(3, '0')}/requirements.txt`, `pkg${i}\n`);
    const r = await run();
    expect(read).toHaveLength(200);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/^3 dependency file\(s\) were NOT read/);
    expect(r.skipHint).toContain('svc200/requirements.txt');
  });

  it('dependency files only in formats this check does not read: incomplete, each named, never "no dependency file"', async () => {
    project.set('Cargo.toml', '[dependencies]\nserde = "1"\n');
    project.set('lib/pom.xml', '<project/>');
    const r = await run();
    expect(asked).toEqual([]);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('Cargo.toml, lib/pom.xml');
  });

  it('an incomplete file listing with nothing found is "unknown"; with packages checked it is still incomplete', async () => {
    listingStatus = 'failed';
    let r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/file listing of the project was incomplete/);
    listingStatus = 'truncated';
    project.set('requirements.txt', 'requests\n');
    r = await run();
    expect(pypi()).toEqual(['requests']);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/dependency files may have been missed/);
  });

  it('a project with no dependency file anywhere: no_package_manifest, nothing asked (control)', async () => {
    project.set('README.md', '# x');
    project.set('skills/a/SKILL.md', 'x');
    const r = await run();
    expect(asked).toEqual([]);
    expect(r.skipReason).toBe('no_package_manifest');
    expect(r.skipHint).toMatch(/anywhere in the project/);
  });
});
