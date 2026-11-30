/**
 * libyear's Python leg: the versions a project pins, compared with the PyPI
 * release dates, with no pip, no install and nothing of the repository run.
 *
 * The leg it replaces ran `pip3 install -r requirements.txt
 * --break-system-packages` into the scanner's own Python and then
 * `pip3 list --outdated` under a 30 s bound it never met (measured: more than
 * 90 s in the scanner-extended image), so it never produced a result.
 *
 * The HTTP layer is a stub here. One real run against pypi.org, in a throwaway
 * scanner container, is recorded in the commit that added this file.
 */
import { describe, it, expect, vi, beforeAll, afterAll, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { classifyManifest, type ManifestFile } from './dependency-manifests.js';
import {
  askIndex, checkPythonFreshness, normalisePackageName, parseLockPackages, parsePipfileLock, parsePyprojectFile,
  parseRequirement, parseRequirementsFile, readIndexDocument, MAX_PYTHON_PACKAGES, PYPI_CONCURRENCY, PYPI_MAX_RESPONSE_BYTES, PYPI_UNREACHABLE_GIVE_UP,
  type IndexAnswer,
} from './python-freshness.js';

const release = (date: string) => [{ upload_time_iso_8601: `${date}T00:00:00.000000Z`, yanked: false }];
const found = (latest: string, releases: Record<string, string>): IndexAnswer =>
  readIndexDocument({ info: { version: latest }, releases: Object.fromEntries(Object.entries(releases).map(([v, d]) => [v, release(d)])) });
const pins = (deps: ReturnType<typeof parseRequirementsFile>) => deps.map((d) => [d.name, d.kind, d.version]);

describe('a package name is validated before it can reach a URL', () => {
  it.each([
    ['requests', 'requests'], ['Django', 'django'], ['ruamel.yaml', 'ruamel-yaml'], ['typing_extensions', 'typing-extensions'],
    ['a', 'a'], ['Foo__Bar..baz', 'foo-bar-baz'], ['zope.interface', 'zope-interface'],
  ])('%s -> %s (PEP 503)', (name, normalised) => {
    expect(normalisePackageName(name)).toBe(normalised);
  });

  it.each(['', '-x', 'x-', '.x', '../etc/passwd', 'a/b', 'a b', 'a?b=c', 'a#b', 'a%2f..', 'a@b', 'ü', 'x'.repeat(101), 'a\nb', 'https://evil.example/x', null, 7, {}])('%j is not a name', (name) => {
    expect(normalisePackageName(name)).toBeNull();
  });

  it('askIndex refuses anything but a normalised name, without a request', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    for (const bad of ['Requests', '../x', 'a/b', 'a_b', 'a.b', 'a--b', '']) expect((await askIndex(bad)).kind).toBe('error');
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
});

describe('what each dependency file pins', () => {
  it('requirements.txt: only `==` is a pin; a range, a bare name, a wildcard and two clauses are not', () => {
    const deps = parseRequirementsFile([
      '# comment', 'requests==2.31.0', 'Flask[async]==3.0.0 ; python_version >= "3.8"  # why', 'urllib3===1.26.18',
      'fastapi>=0.100', 'uvicorn', 'django~=4.2', 'numpy==1.*', 'pandas>=1,<3', 'attrs==23.1.0,!=23.1.1',
      'six==1.16.0 \\', '    --hash=sha256:8abb2f1d86890a2dfb989f9a77cfcfd3e47c2a354b01111771326f8aa26e0254',
      '-r other.txt', '--index-url https://example.invalid/simple', '-c constraints.txt',
    ].join('\n'), 'requirements.txt');
    expect(pins(deps)).toEqual([
      ['requests', 'pinned', '2.31.0'], ['flask', 'pinned', '3.0.0'], ['urllib3', 'pinned', '1.26.18'],
      ['fastapi', 'unpinned', null], ['uvicorn', 'unpinned', null], ['django', 'unpinned', null], ['numpy', 'unpinned', null],
      ['pandas', 'unpinned', null], ['attrs', 'unpinned', null], ['six', 'pinned', '1.16.0'],
    ]);
  });

  it('requirements.txt: an editable install, a path, a URL and a direct reference are not index packages', () => {
    const deps = parseRequirementsFile(['-e .', '--editable=./pkgs/a', './local/pkg', 'https://example.invalid/x-1.0.whl', 'git+https://example.invalid/r.git@v1#egg=r', 'pkg @ https://example.invalid/pkg-1.0.whl'].join('\n'), 'r.txt');
    expect(deps.map((d) => d.kind)).toEqual(['direct', 'direct', 'direct', 'direct', 'direct', 'direct']);
    expect(deps.every((d) => d.version === null)).toBe(true);
  });

  it('a requirement that is not a name is invalid, never a request', () => {
    expect(parseRequirement('==1.0', 'r.txt')?.kind).toBe('invalid');
    expect(parseRequirement('requests==1.0/../../x', 'r.txt')?.kind).toBe('invalid');
    expect(parseRequirement('requests==1.0?x=1', 'r.txt')?.kind).toBe('invalid');
  });

  it('pyproject.toml: PEP 621, optional dependencies, dependency groups and Poetry (a bare Poetry version is exact; ^ and ~ are ranges)', () => {
    const deps = parsePyprojectFile([
      '[project]', 'name = "app"', 'dependencies = [', '  "fastapi==0.110.0",', '  "httpx>=0.27",', ']', '',
      '[project.optional-dependencies]', 'test = ["pytest==8.0.0"]', '',
      '[dependency-groups]', 'dev = ["ruff"]', '',
      '[tool.poetry.dependencies]', 'python = "^3.11"', 'pendulum = "3.0.0"', 'rich = "^13.0"', 'local = { path = "../local" }', 'click = { version = "8.1.7", extras = ["x"] }', '',
      '[tool.ruff]', 'line-length = 100',
    ].join('\n'), 'pyproject.toml');
    expect(pins(deps)).toEqual([
      ['fastapi', 'pinned', '0.110.0'], ['httpx', 'unpinned', null], ['pytest', 'pinned', '8.0.0'], ['ruff', 'unpinned', null],
      ['pendulum', 'pinned', '3.0.0'], ['rich', 'unpinned', null], ['click', 'pinned', '8.1.7'],
    ]);
  });

  it('poetry.lock and uv.lock: the locked version of every index package; the project itself and path/git packages are not index packages', () => {
    const poetry = parseLockPackages([
      '[[package]]', 'name = "anyio"', 'version = "4.3.0"', 'description = ""', '', '[package.dependencies]', 'idna = ">=2.8"', '',
      '[[package]]', 'name = "mylib"', 'version = "0.1.0"', '', '[package.source]', 'type = "directory"', 'url = "../mylib"', '',
      '[metadata]', 'lock-version = "2.0"',
    ].join('\n'), 'poetry.lock');
    expect(pins(poetry)).toEqual([['anyio', 'pinned', '4.3.0'], ['mylib', 'direct', null]]);
    const uv = parseLockPackages([
      'version = 1', '', '[[package]]', 'name = "app"', 'version = "0.1.0"', 'source = { virtual = "." }', '',
      '[[package]]', 'name = "starlette"', 'version = "0.37.2"', 'source = { registry = "https://pypi.org/simple" }', '',
      '[[package]]', 'name = "forked"', 'version = "1.0"', 'source = { git = "https://example.invalid/f.git" }',
    ].join('\n'), 'uv.lock');
    expect(pins(uv)).toEqual([['app', 'direct', null], ['starlette', 'pinned', '0.37.2'], ['forked', 'direct', null]]);
  });

  it('Pipfile.lock: default and develop; an entry with no version is not an index package; not JSON is an error', () => {
    const deps = parsePipfileLock(JSON.stringify({ _meta: {}, default: { requests: { version: '==2.31.0' }, mine: { git: 'https://example.invalid/m.git' } }, develop: { pytest: { version: '==8.0.0' } } }), 'Pipfile.lock');
    expect(pins(deps)).toEqual([['requests', 'pinned', '2.31.0'], ['mine', 'direct', null], ['pytest', 'pinned', '8.0.0']]);
    expect(() => parsePipfileLock('not json', 'Pipfile.lock')).toThrow();
  });
});

describe('what the index document says', () => {
  it('the latest version and the first upload of each release', () => {
    const answer = readIndexDocument({ info: { version: '2.0.0' }, releases: { '1.0': [{ upload_time_iso_8601: '2020-02-01T00:00:00Z' }, { upload_time_iso_8601: '2020-01-01T00:00:00Z' }], '2.0.0': release('2024-01-01'), '3.0.0rc1': [] } });
    expect(answer.kind).toBe('found');
    if (answer.kind !== 'found') return;
    expect(answer.latest).toBe('2.0.0');
    // `1.0` and `1.0.0` are one version; a release with no file has no date.
    expect(new Date(answer.released.get('1')!).toISOString()).toBe('2020-01-01T00:00:00.000Z');
    expect(answer.released.has('3.0.0rc1')).toBe(false);
  });

  it.each([null, 'x', [], {}, { info: {} }, { info: { version: 1 }, releases: {} }, { info: { version: '1' }, releases: [] }])('%j is an error, not an empty answer', (doc) => {
    expect(readIndexDocument(doc).kind).toBe('error');
  });
});

describe('one request to the index', () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it('GET https://pypi.org/pypi/<normalised name>/json, no redirect followed, with a time bound', async () => {
    const seen: Array<{ url: string; init: RequestInit }> = [];
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => { seen.push({ url, init }); return new Response(JSON.stringify({ info: { version: '1.0' }, releases: { '1.0': release('2024-01-01') } })); });
    expect((await askIndex('ruamel-yaml')).kind).toBe('found');
    expect(seen).toHaveLength(1);
    expect(seen[0].url).toBe('https://pypi.org/pypi/ruamel-yaml/json');
    expect(seen[0].init.method).toBe('GET');
    expect(seen[0].init.redirect).toBe('error');
    expect(seen[0].init.signal).toBeInstanceOf(AbortSignal);
  });

  it('404 is "not on the index"; another status is an error; neither is "unreachable"', async () => {
    vi.stubGlobal('fetch', async () => new Response('{}', { status: 404 }));
    expect(await askIndex('nope')).toEqual({ kind: 'not_found' });
    vi.stubGlobal('fetch', async () => new Response('busy', { status: 503 }));
    expect(await askIndex('nope')).toEqual({ kind: 'error', message: 'the index answered HTTP 503' });
  });

  it.each([
    ['DNS failure', Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }), 'ENOTFOUND'],
    ['connection refused', Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNREFUSED' } }), 'ECONNREFUSED'],
    ['the time bound', Object.assign(new Error('The operation was aborted due to timeout'), { name: 'TimeoutError' }), 'no answer within 15 s'],
  ])('%s is "unreachable", with the reason', async (_name, error, message) => {
    vi.stubGlobal('fetch', async () => { throw error; });
    expect(await askIndex('requests')).toEqual({ kind: 'unreachable', message });
  });

  it('an answer larger than the bound is refused, by its declared length or while it is read', async () => {
    vi.stubGlobal('fetch', async () => new Response('{}', { headers: { 'content-length': String(PYPI_MAX_RESPONSE_BYTES + 1) } }));
    expect((await askIndex('big')).kind).toBe('error');
    // Twice the bound, with no declared length. (Finite, so that a reader with no bound ends too, and fails here.)
    const CHUNK = 8 * 1024 * 1024;
    const chunks = (2 * PYPI_MAX_RESPONSE_BYTES) / CHUNK;
    let sent = 0;
    const oversized = new ReadableStream<Uint8Array>({ pull(controller) { if (sent >= chunks) { controller.close(); return; } sent += 1; controller.enqueue(new Uint8Array(CHUNK)); } });
    vi.stubGlobal('fetch', async () => new Response(oversized));
    const answer = await askIndex('big');
    expect(answer).toEqual({ kind: 'error', message: `the index answer is larger than ${PYPI_MAX_RESPONSE_BYTES} bytes` });
    // It stopped reading at the bound (a few chunks past it at most).
    expect(sent).toBeLessThan(PYPI_MAX_RESPONSE_BYTES / CHUNK + 4);
  });

  it('an answer that is not JSON is an error', async () => {
    vi.stubGlobal('fetch', async () => new Response('<html>'));
    expect((await askIndex('x')).kind).toBe('error');
  });
});

describe('the leg, on real files in a directory', () => {
  let root: string;
  beforeAll(() => { root = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-pyfresh-'))); });
  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  let n = 0;
  function project(files: Record<string, string>): { dir: string; manifests: ManifestFile[] } {
    const dir = path.join(root, `p${n++}`);
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    }
    return { dir, manifests: Object.keys(files).map((rel) => classifyManifest(rel)).filter((f): f is ManifestFile => f !== null) };
  }
  const INDEX: Record<string, IndexAnswer> = {
    requests: found('2.32.0', { '2.0.0': '2013-09-24', '2.31.0': '2023-05-22', '2.32.0': '2024-05-20' }),
    django: found('5.0.0', { '2.2.0': '2019-04-01', '5.0.0': '2023-12-04' }),
    flask: found('3.0.0', { '3.0.0': '2023-09-30' }),
  };
  const asked: string[] = [];
  const ask = async (name: string): Promise<IndexAnswer> => { asked.push(name); return INDEX[name] ?? { kind: 'not_found' }; };
  afterEach(() => { asked.length = 0; });

  it('a pinned version behind by majors is a finding with its release dates and libyears; one at the latest is checked and clean', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'Django==2.2.0\nflask==3.0.0\nrequests==2.31.0\n' });
    const r = await checkPythonFreshness(dir, manifests, { ask });
    expect(r.filesRead).toEqual(['requirements.txt']);
    expect(r.checked).toBe(3);
    expect(r.outdated).toBe(1);
    expect(r.findings).toHaveLength(1);
    const f = r.findings[0];
    expect([f.ruleId, f.severity, f.filePath]).toEqual(['LIBYEAR-OUTDATED-PIP', 'high', 'requirements.txt']);
    expect(f.title).toBe('Outdated: django 2.2.0 → 5.0.0 (3 majors behind)');
    expect(f.metadata).toMatchObject({ package: 'django', current: '2.2.0', latest: '5.0.0', majorsBehind: 3, releasedAt: '2019-04-01T00:00:00.000Z', latestReleasedAt: '2023-12-04T00:00:00.000Z' });
    // django 4.68 years + requests 0.99 years + flask 0.
    expect(r.libyears).toBeCloseTo(5.67, 1);
    expect(r.unpinned).toEqual([]);
    expect(r.notChecked).toEqual([]);
    expect(r.indexUnreachable).toBe(false);
    expect(asked.sort()).toEqual(['django', 'flask', 'requests']);
  });

  it('a range or a bare name is "no pinned version, freshness unknown": named, never asked about, never counted as checked', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'requests>=2.0\nflask\n' });
    const r = await checkPythonFreshness(dir, manifests, { ask });
    expect(r.checked).toBe(0);
    expect(r.findings).toEqual([]);
    expect(r.unpinned.map((u) => [u.name, u.why, u.source])).toEqual([['requests', 'no pinned version (>=2.0)', 'requirements.txt'], ['flask', 'no pinned version', 'requirements.txt']]);
    expect(asked).toEqual([]);
  });

  it('a range in a manifest that a lockfile pins is checked at the locked version, in a sub-directory too', async () => {
    const { dir, manifests } = project({
      'services/api/pyproject.toml': '[project]\ndependencies = ["requests>=2.0"]\n',
      'services/api/uv.lock': '[[package]]\nname = "requests"\nversion = "2.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    });
    const r = await checkPythonFreshness(dir, manifests, { ask });
    expect(r.unpinned).toEqual([]);
    expect(r.checked).toBe(1);
    expect(r.findings).toEqual([]); // 2.0.0 -> 2.32.0: same major
    expect(r.libyears).toBeGreaterThan(10);
    expect(asked).toEqual(['requests']);
  });

  it('not on the index, a version the index does not have, a direct reference and an invalid name are each named as not checked', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'no-such-pkg==1.0.0\nrequests==9.9.9\n-e .\nbad..name/==1.0\n' });
    const r = await checkPythonFreshness(dir, manifests, { ask });
    expect(r.checked).toBe(0);
    expect(r.notChecked.map((x) => [x.name, x.why]).sort()).toEqual([
      ['.', 'an editable install (-e)'],
      ['bad..name/==1.0', 'not a valid package name or version'],
      ['no-such-pkg==1.0.0', 'not on the index (pypi.org)'],
      ['requests==9.9.9', 'the index has no release with this version'],
    ].sort());
  });

  it('the index never answers: nothing is checked, every package is named, and the leg says the index is unreachable', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'requests==2.31.0\nflask==3.0.0\n' });
    const r = await checkPythonFreshness(dir, manifests, { ask: async () => ({ kind: 'unreachable', message: 'ENOTFOUND' }) });
    expect(r.indexUnreachable).toBe(true);
    expect(r.indexError).toBe('ENOTFOUND');
    expect(r.checked).toBe(0);
    expect(r.findings).toEqual([]);
    expect(r.notChecked.map((x) => x.name).sort()).toEqual(['flask==3.0.0', 'requests==2.31.0']);
  });

  it('an index that is not there is not asked about every package: after a round with no answer the rest are named without a request', async () => {
    const { dir, manifests } = project({ 'requirements.txt': Array.from({ length: 40 }, (_, i) => `pkg-${i}==1.0.0`).join('\n') });
    let calls = 0;
    const r = await checkPythonFreshness(dir, manifests, { ask: async () => { calls++; return { kind: 'unreachable', message: 'EAI_AGAIN' }; } });
    expect(calls).toBeLessThanOrEqual(PYPI_UNREACHABLE_GIVE_UP + PYPI_CONCURRENCY);
    expect(r.indexUnreachable).toBe(true);
    expect(r.notChecked).toHaveLength(40);
    expect(r.notChecked.every((x) => /^the index did not answer/.test(x.why))).toBe(true);
  });

  it('one request without an answer does not stop the rest when the index answers others', async () => {
    const { dir, manifests } = project({ 'requirements.txt': Array.from({ length: 30 }, (_, i) => `pkg-${i}==1.0.0`).join('\n') });
    let calls = 0;
    const r = await checkPythonFreshness(dir, manifests, { ask: async () => (++calls % 2 ? found('1.0.0', { '1.0.0': '2024-01-01' }) : { kind: 'unreachable', message: 'ECONNRESET' }) });
    expect(calls).toBe(30);
    expect(r.checked).toBe(15);
    expect(r.indexUnreachable).toBe(false);
  });

  it('a symbolic link, a file that is not valid, setup.py and a path outside the target are not read, and said', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'requests==2.31.0\n', 'Pipfile.lock': 'not json', 'setup.py': 'import os\n' });
    writeFileSync(path.join(root, 'outside.txt'), 'django==2.2.0\n');
    symlinkSync(path.join(root, 'outside.txt'), path.join(dir, 'requirements-dev.txt'));
    const extra: ManifestFile[] = [
      { rel: 'requirements-dev.txt', ecosystem: 'pypi', format: 'requirements', lockfile: false },
      { rel: '../outside.txt', ecosystem: 'pypi', format: 'requirements', lockfile: false },
    ];
    const r = await checkPythonFreshness(dir, [...manifests, ...extra], { ask });
    expect(r.filesRead).toEqual(['requirements.txt']);
    expect(Object.fromEntries(r.filesNotRead.map((f) => [f.file, f.why]))).toMatchObject({
      'setup.py': 'setup.py is a program; it is not run',
      'requirements-dev.txt': 'not a regular file (a symbolic link is not followed)',
      '../outside.txt': 'not a path inside the scan target',
    });
    expect(r.filesNotRead.find((f) => f.file === 'Pipfile.lock')).toBeDefined();
    // Nothing of the file outside the target was read.
    expect(asked).toEqual(['requests']);
  });

  it('bounded: at most MAX_PYTHON_PACKAGES packages are asked about and at most PYPI_CONCURRENCY requests are in flight', async () => {
    const lines = Array.from({ length: MAX_PYTHON_PACKAGES + 7 }, (_, i) => `pkg-${i}==1.0.0`).join('\n');
    const { dir, manifests } = project({ 'requirements.txt': lines });
    let inFlight = 0;
    let peak = 0;
    let calls = 0;
    const r = await checkPythonFreshness(dir, manifests, {
      ask: async () => { calls++; inFlight++; peak = Math.max(peak, inFlight); await new Promise((res) => setTimeout(res, 1)); inFlight--; return found('1.0.0', { '1.0.0': '2024-01-01' }); },
    });
    expect(calls).toBe(MAX_PYTHON_PACKAGES);
    expect(peak).toBeLessThanOrEqual(PYPI_CONCURRENCY);
    expect(peak).toBeGreaterThan(1);
    expect(r.checked).toBe(MAX_PYTHON_PACKAGES);
    expect(r.notChecked.filter((x) => /package bound/.test(x.why))).toHaveLength(7);
  });

  it('bounded in time: a package whose turn comes after the bound is named as not asked', async () => {
    const { dir, manifests } = project({ 'requirements.txt': 'requests==2.31.0\nflask==3.0.0\n' });
    let t = 0;
    const r = await checkPythonFreshness(dir, manifests, { ask, now: () => (t += 100_000) });
    expect(r.checked).toBeLessThan(2);
    expect(r.notChecked.some((x) => /not asked: the 120 s bound/.test(x.why))).toBe(true);
  });
});
