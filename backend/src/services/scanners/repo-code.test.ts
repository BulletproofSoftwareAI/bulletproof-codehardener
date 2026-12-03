/**
 * Scanners that run the scanned repository's own code are off unless the
 * operator sets CODEHARDENER_RUN_REPO_CODE=1 (repo-code.ts).
 *
 * Every scanner in REPO_CODE_SCANNERS runs here against a target where it
 * applies (every probe answers "found", every /scan-target file exists):
 *  - opt-in unset: the result is the loud `repo_code_not_opted_in` skip, whose
 *    hint names the flag, it is a coverage GAP in the quality score, and no
 *    command that runs repository code was started;
 *  - opt-in set (positive control): the scanner gets past the gate and starts
 *    the step that runs repository code.
 * vitest.config.ts sets the opt-in for the other adapter tests; this file
 * clears it before every test.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { isDeniedToolVar } from './tool-env.js';
import {
  REPO_CODE_OPT_IN, REPO_CODE_SCANNERS, REPO_CODE_SKIP_TEXT, repoCodeAllowed, repoCodeSkip, type RepoCodeScanner,
} from './repo-code.js';
import { SCANNER_FILE_CLASSES } from './repo-code-classes.js';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
// The scanners that ship only in the scanner-extended image get past that gate here.
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
  missingExtendedTools: () => [],
}));

/** Every command started: shell commands as written, argv commands joined. */
const started: string[] = [];
/** The environment each started command got (what the child would see). */
const envs: Array<Record<string, string> | undefined> = [];
/** The files in npm's working directory each time npm started. */
const npmDirs: string[][] = [];
/** The text of each capabilities file opa started with. */
const opaCaps: string[] = [];
/** The cwd each started command got (index-aligned with `started`). */
const cwds: Array<string | undefined> = [];
const cwdOf = (opts: unknown) => (opts && typeof opts === 'object' ? (opts as { cwd?: string }).cwd : undefined);
/** Every variable name an adapter asked toolEnv to pass on (`explicit`), before any filtering. */
const named = new Set<string>();
vi.mock('./tool-env.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./tool-env.js')>();
  return {
    ...actual,
    toolEnv: (explicit: NodeJS.ProcessEnv | undefined, ...rest: [Record<string, string>, Record<string, string>?]) => {
      for (const k of Object.keys(explicit ?? {})) named.add(k);
      return actual.toolEnv(explicit, ...rest);
    },
  };
});
const envOf = (opts: unknown) => (opts && typeof opts === 'object' ? (opts as { env?: Record<string, string> }).env : undefined);
/** Paths under /scan-target that do NOT exist in a test (everything else does). */

// libyear's Python leg asks pypi.org for release dates. No unit test reaches the network: the index does not answer here.
beforeEach(() => {
  vi.stubGlobal('fetch', async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }); });
});

const absent = new Set<string>();

const T = '/scan-target';
/** What any `find` in /scan-target answers: a file of every kind an adapter looks for. */
const FOUND = [
  'src/a.test.js', 'src/a.property.test.js', 'tests/test_a.py', 'tests/test_prop.py',
  'src/test/java/ATest.java', 'artillery.yml', 'locustfile.py', 'tests/e2e.spec.ts',
  'src/a.php', 'api.postman_collection.json', 'policy/a.rego', 'Dockerfile',
  'main.c', 'CMakeLists.txt', 'Makefile', 'fuzz/fuzz_a.c', 'README.md',
].map((f) => `${T}/${f}`).join('\n') + '\n';
const PKG = JSON.stringify({
  name: 't', scripts: { test: 'jest' },
  devDependencies: { jest: '29.7.0', 'fast-check': '3.0.0', '@stryker-mutator/core': '8.0.0', '@playwright/test': '1.0.0', knip: '5.0.0' },
});
const fileText = (p: string): string => {
  if (p.endsWith('package.json')) return PKG;
  if (p.endsWith('.pa11yci') || p.endsWith('.pa11yci.json')) return JSON.stringify({ urls: ['http://127.0.0.1:9/'] });
  if (p.endsWith('requirements.txt')) return '-e .\n';
  // hypothesis reads its dependency in-process now (was `cat ... | grep -i hypothesis`, answered by `answer`).
  if (p.endsWith('pyproject.toml')) return '[project]\ndependencies = ["hypothesis"]\n';
  if (p.endsWith('backstop.json')) return JSON.stringify({ id: 't', scenarios: [] });
  return '';
};
const inTarget = (p: unknown): p is string => typeof p === 'string' && (p === T || p.startsWith(`${T}/`));
const exists = (p: string) => !absent.has(p);

function answer(cmd: string): string {
  // A config that would make the scanner not apply (Vitest instead of Jest).
  if (/vitest\.config/.test(cmd)) return '';
  const grepFor = /grep -i (\w+)/.exec(cmd);
  if (grepFor) return `${grepFor[1]}\n`;
  if (/\bnpm outdated\b/.test(cmd)) return '{}';
  if (/^opa capabilities --current$/.test(cmd)) return '{"builtins":[{"name":"http.send"}],"features":[]}';
  if (/\bfind\b/.test(cmd)) return FOUND;
  if (/\btest -[fd]\b/.test(cmd)) return 'exists';
  if (/\bwhich\b|command -v/.test(cmd)) return '/usr/bin/tool\n';
  if (/\bls\b/.test(cmd)) return FOUND;
  return '';
}

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    started.push(cmd);
    envs.push(envOf(opts));
    cwds.push(cwdOf(opts));
    callback?.(null, { stdout: answer(cmd), stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const line = [file, ...args].join(' ');
    started.push(line);
    // What npm finds in its working directory when it starts (libyear's private copy).
    const cwd = cwdOf(opts);
    if (file === 'npm' && cwd && !inTarget(cwd)) npmDirs.push(readdirSync(cwd).sort());
    // The capabilities file opa gets (read while it exists: it is removed after the run).
    const caps = args.indexOf('--capabilities');
    if (file === 'opa' && caps >= 0 && !inTarget(args[caps + 1])) opaCaps.push(readFileSync(args[caps + 1], 'utf8'));
    envs.push(envOf(opts));
    cwds.push(cwdOf(opts));
    if (file === process.execPath) callback?.(null, { stdout: answer(line), stderr: '' });
    else callback?.(null, answer(line), '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFileSync: vi.fn((file: string, args: string[]) => { const line = [file, ...args].join(' '); started.push(line); envs.push(undefined); cwds.push(undefined); return answer(line); }),
  spawn: vi.fn((file: string, args: string[]) => {
    started.push([file, ...args].join(' '));
    envs.push(undefined);
    cwds.push(undefined);
    return { on: vi.fn(), unref: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    // The image's own pinned tools (playwright's runner) exist too.
    existsSync: (p: string) => (inTarget(p) ? exists(p) : String(p).startsWith('/opt/scanner-tools/') || actual.existsSync(p)),
    lstatSync: ((p: string, ...rest: unknown[]) => (inTarget(p)
      ? (exists(p) ? { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false } : undefined)
      : (actual.lstatSync as Function)(p, ...rest))) as typeof actual.lstatSync,
    // `test -f` / `test -d` are in-process now (argv-exec testFile/testDir): a name with an extension is a file, else a directory.
    statSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.statSync as Function)(p, ...rest);
      if (!exists(p)) throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
      const file = path.extname(p) !== '';
      return { isFile: () => file, isDirectory: () => !file, isSymbolicLink: () => false };
    }) as typeof actual.statSync,
    readFileSync: ((p: string, ...rest: unknown[]) =>
      inTarget(p) ? fileText(p) : (actual.readFileSync as Function)(p, ...rest)) as typeof actual.readFileSync,
    readdirSync: ((p: string, ...rest: unknown[]) =>
      inTarget(p) ? ['package.json', 'src', 'tests', 'chromium-1200'] : (actual.readdirSync as Function)(p, ...rest)) as typeof actual.readdirSync,
  };
});
// Moving a committed report aside renames inside /scan-target, which the host does not have.
vi.mock('./report-files.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./report-files.js')>()),
  moveAsidePlanted: () => null,
}));
import { virtualOpen } from './__fixtures__/virtual-file-handle.js';
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) =>
      inTarget(p) ? fileText(p) : (actual.readFile as Function)(p, ...rest)) as typeof actual.readFile,
    access: (async (p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.access as Function)(p, ...rest);
      if (!exists(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    }) as typeof actual.access,
    lstat: (async (p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.lstat as Function)(p, ...rest);
      if (!exists(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return { isFile: () => true, isDirectory: () => false, isSymbolicLink: () => false };
    }) as typeof actual.lstat,
    open: (async (p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.open as Function)(p, ...rest);
      return virtualOpen(exists(p) ? fileText(p) : undefined);
    }) as typeof actual.open,
  };
});

/** Steps that run repository code (or a build/install of it): none may start without the opt-in. */
const RUNS_REPO_CODE = [
  /\bnpm (install|ci)\b(?!.*--ignore-scripts)/, /\bnpx\b/, /\bjest\b.*--json/, /\bpip3? install\b/,
  /python3? -m pytest\b/, /\bmutmut run\b/, /\bstryker run\b/, /\bmvn\b/, /\bgradlew?\b.*pitest/,
  /\bcmake\b/, /(^|[\s;&|])make\b/, /\bafl-(fuzz|cc|clang)/, /\bartillery run\b/, /\blocust\b.*(-f|--headless)/,
  /\bbackstop test\b/, /\bplaywright test\b/, /\bphpstan analyse\b/, /\bcdxgen\b.*-o/, /\blicense_finder\b(?!.*--version)/,
  /\bnewman run\b/, /\bconftest (test|verify)\b/, /\bcheckov -d\b/, /\bpa11y-ci\b(?!.*--version)/,
  /\bpython3? -m restler\b/,
];
const repoCodeSteps = () => started.filter((c) => !/^which /.test(c) && RUNS_REPO_CODE.some((re) => re.test(c)));

const job = (extra: Partial<ScanJobData> = {}) =>
  ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [], ...extra }) as unknown as ScanJobData;

/** The runner for each gated scanner, and the job it needs to apply. */
const RUNNERS: Record<RepoCodeScanner, { run: () => Promise<ScannerResult>; setup?: () => void }> = {
  jest: { run: async () => (await import('./jest.js')).runJest(job()) },
  c8: { run: async () => (await import('./c8.js')).runC8(job()) },
  stryker: { run: async () => (await import('./stryker.js')).runStryker(job()) },
  'fast-check': { run: async () => (await import('./fast-check.js')).runFastCheck(job()) },
  knip: { run: async () => (await import('./knip.js')).runKnip(job()) },
  pytest: { run: async () => (await import('./pytest.js')).runPytest(job()) },
  hypothesis: { run: async () => (await import('./hypothesis.js')).runHypothesis(job()) },
  mutmut: { run: async () => (await import('./mutmut.js')).runMutmut(job()) },
  pitest: { run: async () => (await import('./pitest.js')).runPitest(job()) },
  aflpp: { run: async () => (await import('./aflpp.js')).runAFLpp(job()) },
  artillery: { run: async () => (await import('./artillery.js')).runArtillery(job({ targetUrl: 'http://127.0.0.1:9/' } as never)) },
  locust: { run: async () => (await import('./locust.js')).runLocust(job({ targetUrl: 'http://127.0.0.1:9/' } as never)) },
  backstop: { run: async () => (await import('./backstop.js')).runBackstop(job()) },
  playwright: { run: async () => (await import('./playwright.js')).runPlaywright(job()) },
  phpstan: { run: async () => (await import('./phpstan.js')).runPhpstan(job()) },
  cdxgen: { run: async () => (await import('./cdxgen.js')).runCdxgen(job()) },
  'license-finder': { run: async () => (await import('./license-finder.js')).runLicenseFinder(job()) },
  newman: { run: async () => (await import('./newman.js')).runNewman(job()) },
  conftest: { run: async () => (await import('./conftest.js')).runConftest(job()) },
  // Gated when the repository has a .checkov.yaml (which can load Python checks from it).
  checkov: { run: async () => (await import('./checkov.js')).runCheckov(job()), setup: () => absent.delete(`${T}/.checkov.yaml`) },
  pa11y: { run: async () => (await import('./pa11y.js')).runPa11y(job()) },
  // npm-only target: the npm leg is the gated one (the Python leg installs and runs nothing, and is not gated).
  libyear: { run: async () => (await import('./libyear.js')).runLibyear(job()), setup: () => { for (const f of ['requirements.txt', 'setup.py', 'pyproject.toml']) absent.add(`${T}/${f}`); } },
  restler: { run: async () => (await import('./restler.js')).runRESTler(job({ targetUrl: 'http://127.0.0.1:9/', openapiSpecPath: `${T}/openapi.json` } as never)) },
};

/** What the pipeline records: the non-vacuity gate, then the coverage classifier. */
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

const savedOptIn = process.env[REPO_CODE_OPT_IN];
const savedBrowsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
afterAll(() => {
  if (savedOptIn === undefined) delete process.env[REPO_CODE_OPT_IN]; else process.env[REPO_CODE_OPT_IN] = savedOptIn;
  if (savedBrowsers === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH; else process.env.PLAYWRIGHT_BROWSERS_PATH = savedBrowsers;
});
beforeEach(() => {
  delete process.env[REPO_CODE_OPT_IN];
  // playwright looks for its browser directory before anything else.
  process.env.PLAYWRIGHT_BROWSERS_PATH = '/scan-target/.browsers';
  started.length = 0;
  envs.length = 0;
  cwds.length = 0;
  npmDirs.length = 0;
  opaCaps.length = 0;
  named.clear();
  absent.clear();
  // Repository configs that would change a scanner's mode; tests add them back.
  for (const f of ['.checkov.yaml', '.checkov.yml']) absent.add(`${T}/${f}`);
  vi.resetModules();
});

describe('the opt-in', () => {
  it('is CODEHARDENER_RUN_REPO_CODE, and only exactly `1` enables it', () => {
    expect(REPO_CODE_OPT_IN).toBe('CODEHARDENER_RUN_REPO_CODE');
    expect(repoCodeAllowed()).toBe(false);
    for (const v of ['0', 'true', 'yes', ' 1', '1 ', '']) {
      process.env[REPO_CODE_OPT_IN] = v;
      expect(repoCodeAllowed(), JSON.stringify(v)).toBe(false);
    }
    process.env[REPO_CODE_OPT_IN] = '1';
    expect(repoCodeAllowed()).toBe(true);
  });

  it('the skip is loud: skipped, its reason, the flag named in hint and output, and a coverage gap', () => {
    const r = repoCodeSkip('jest', Date.now());
    expect(r).toMatchObject({ scanner: 'jest', skipped: true, skipReason: 'repo_code_not_opted_in', findings: [] });
    expect(REPO_CODE_SKIP_TEXT).toBe('skipped: runs repository code; opt-in with CODEHARDENER_RUN_REPO_CODE=1');
    expect(r.skipHint).toContain(REPO_CODE_SKIP_TEXT);
    expect(r.skipHint).toMatch(/untrusted code/);
    // Until 0.2.1 the hint warned that the code ran inside the scanner and could outlive the run. It no
    // longer runs there (docs/security/repo-code-isolation.md); the hint now says where it does run.
    expect(r.skipHint).toMatch(/runs in the repo-runner container, never in the scanner/);
    expect(r.skipHint).toMatch(/docker compose --profile repo-code up -d/);
    expect(r.rawOutput).toContain(REPO_CODE_SKIP_TEXT);
    expect(classify(r)).toBe('gap');
  });

  it('the dashboard labels the reason as a gap and quotes the flag', () => {
    const page = readFileSync(path.join(__dirname, '..', '..', '..', '..', 'dashboard', 'src', 'app', 'scans', '[id]', 'page.tsx'), 'utf8');
    const entry = /repo_code_not_opted_in: \{[\s\S]*?\n {2}\},/.exec(page)?.[0] ?? '';
    expect(entry).toContain(REPO_CODE_SKIP_TEXT);
    expect(entry).toMatch(/kind: 'gap'/);
  });
});

describe('every scanner that runs repository code', () => {
  const names = Object.keys(RUNNERS) as RepoCodeScanner[];

  it('has a runner here (the list in repo-code.ts and this test agree)', () => {
    expect(names.sort()).toEqual((Object.keys(REPO_CODE_SCANNERS) as RepoCodeScanner[]).sort());
  });

  it.each(names)('%s: without the opt-in, the loud skip, and no step that runs repository code started', async (name) => {
    RUNNERS[name].setup?.();
    const r = await RUNNERS[name].run();
    expect(r.skipReason, r.error ?? r.rawOutput).toBe('repo_code_not_opted_in');
    expect(r.skipped).toBe(true);
    expect(r.skipHint).toContain(REPO_CODE_SKIP_TEXT);
    expect(r.findings).toEqual([]);
    expect(classify(r)).toBe('gap');
    expect(repoCodeSteps()).toEqual([]);
    // The adapter's own gate stops it: it did not even TRY a gated start (the chokepoint's refusal is the backstop).
    // The chokepoint instance the adapter loaded after vi.resetModules().
    expect((await import('./spawn/chokepoint.js')).takeRefusals(), 'a gated start was attempted without the opt-in').toEqual([]);
  });

  it.each(names)('%s: with CODEHARDENER_RUN_REPO_CODE=1, it gets past the gate and starts its repository-code step', async (name) => {
    process.env[REPO_CODE_OPT_IN] = '1';
    RUNNERS[name].setup?.();
    const r = await RUNNERS[name].run();
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
    // libyear's one gated leg is its npm leg, which runs neutralised (--ignore-scripts) also with the opt-in, so
    // RUNS_REPO_CODE does not count it: what the opt-in starts for libyear is that npm install. (Its Python leg
    // used to supply a `pip3 install` here; it installs nothing now.)
    const steps = name === 'libyear' ? started.filter((c) => /^npm (install|outdated) /.test(c)) : repoCodeSteps();
    expect(steps.length, `${JSON.stringify(r).slice(0, 300)}\n${started.join('\n')}`).toBeGreaterThan(0);
  });
});

describe('with the opt-in, the repository code gets no credential', () => {
  // Credentials an operator's worker may hold that are not on the worker-secret list.
  const CREDS = ['GITHUB_TOKEN', 'GH_TOKEN', 'AWS_SECRET_ACCESS_KEY', 'AWS_ACCESS_KEY_ID', 'NPM_TOKEN', 'OPENAI_API_KEY', 'NODE_OPTIONS'];
  const saved: Record<string, string | undefined> = {};
  beforeEach(() => { for (const k of CREDS) { saved[k] = process.env[k]; process.env[k] = `sentinel-repo-code-${k}`; } });
  afterAll(() => { for (const k of CREDS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

  it.each(Object.keys(REPO_CODE_SCANNERS) as RepoCodeScanner[])('%s: no adapter names a denied variable, and no started step sees a sentinel', async (name) => {
    process.env[REPO_CODE_OPT_IN] = '1';
    RUNNERS[name].setup?.();
    await RUNNERS[name].run();
    expect([...named].filter((k) => isDeniedToolVar(k))).toEqual([]);
    for (const env of envs) {
      for (const v of Object.values(env ?? {})) expect(v).not.toMatch(/sentinel-repo-code-/);
    }
    expect(envs.length).toBeGreaterThan(0);
  });
});

describe('scanners gated only when the repository supplies code', () => {
  it('checkov without a repository .checkov.yaml runs by default, offline (no Prisma Cloud download, no PyPI version check)', async () => {
    const r = await (await import('./checkov.js')).runCheckov(job());
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
    const i = started.findIndex((c) => /\bcheckov -d\b/.test(c));
    expect(i).toBeGreaterThan(-1);
    expect(started[i]).toMatch(/ --skip-download /);
    expect(envs[i]?.CKV_SKIP_PACKAGE_UPDATE_CHECK).toBe('true');
  });

  it.each(['.checkov.yaml', '.checkov.yml'])('checkov with a repository %s is gated', async (f) => {
    absent.delete(`${T}/${f}`);
    const r = await (await import('./checkov.js')).runCheckov(job());
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(started.some((c) => /\bcheckov -d\b/.test(c))).toBe(false);
  });

  it('pa11y with a target URL (its own config) runs by default', async () => {
    const r = await (await import('./pa11y.js')).runPa11y(job({ targetUrl: 'http://127.0.0.1:9/' } as never));
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
  });

  it('libyear on a mixed target without the opt-in: no npm and no pip starts, and the skip names the npm leg (the Python leg runs nothing of the repository, so it is not gated)', async () => {
    const r = await (await import('./libyear.js')).runLibyear(job());
    expect(started.some((c) => /^npm /.test(c)), started.join('\n')).toBe(false);
    expect(started.some((c) => /\bpip3?\b/.test(c))).toBe(false);
    expect(started.some((c) => /\b(python3?|sh|bash)\b/.test(c.split(' ')[0])), started.join('\n')).toBe(false);
    expect(npmDirs).toEqual([]);
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.skipHint).toContain(`npm leg (the dependencies in package.json): ${REPO_CODE_SKIP_TEXT}`);
    expect(r.skipHint).not.toMatch(/pip3? install/);
    expect(r.rawOutput).toMatch(/Python: \d+ pinned versions? compared with pypi\.org/);
    expect(classify(r)).toBe('gap');
  });

  it('libyear on an npm-only target without the opt-in: no npm process, the skip names the npm leg', async () => {
    for (const f of ['requirements.txt', 'setup.py', 'pyproject.toml']) absent.add(`${T}/${f}`);
    const r = await (await import('./libyear.js')).runLibyear(job());
    // The file inventory may be listed (find / git ls-files, read-only); nothing else starts.
    expect(started.filter((c) => !/^(find|git) /.test(c))).toEqual([]);
    expect(r.skipReason).toBe('repo_code_not_opted_in');
    expect(r.rawOutput).toBe(`libyear NOT RUN: npm leg (the dependencies in package.json): ${REPO_CODE_SKIP_TEXT}`);
    expect(classify(r)).toBe('gap');
  });

  it('libyear with the opt-in: the npm leg runs neutralised, in a private directory holding only the adapter\'s package.json', async () => {
    process.env[REPO_CODE_OPT_IN] = '1';
    await (await import('./libyear.js')).runLibyear(job());
    const runs = started.map((line, i) => ({ line, cwd: cwds[i] })).filter((c) => /^npm (install|outdated) /.test(c.line));
    expect(runs.map((c) => c.line.split(' ')[1])).toEqual(['install', 'outdated']);
    for (const c of runs) {
      expect(outsideTarget(c.cwd), c.cwd).toBe(true);
      expect(outsideTarget(argAfter(c.line, '--userconfig')), c.line).toBe(true);
      expect(outsideTarget(argAfter(c.line, '--globalconfig')), c.line).toBe(true);
      // Two files: npm 11 exits 1 on one file named for both ("double-loading config"; VERDICT-17 H7).
      expect(argAfter(c.line, '--userconfig'), c.line).not.toBe(argAfter(c.line, '--globalconfig'));
      expect(c.line).toContain('--ignore-scripts');
      expect(c.line).toContain('--git=/bin/false');
    }
    // Every target path exists in this test (lockfiles and .npmrc included): none of them is in npm's directory.
    expect(npmDirs).toEqual([['package.json'], ['package.json']]);
  });

  it('libyear never installs the requirements, with the opt-in either: no pip and no shell starts', async () => {
    process.env[REPO_CODE_OPT_IN] = '1';
    const r = await (await import('./libyear.js')).runLibyear(job());
    expect(started.some((c) => /\bpip3?\b/.test(c)), started.join('\n')).toBe(false);
    expect(started.some((c) => /^(\/bin\/)?(sh|bash) /.test(c)), started.join('\n')).toBe(false);
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
  });
});

describe('oxlint loads no configuration or plugin from the repository by default', () => {
  const oxlintCmd = () => started.find((c) => /\boxlint\b.*--format json/.test(c)) ?? '';

  it('without the opt-in: a private empty config and --disable-nested-config', async () => {
    const r = await (await import('./oxlint.js')).runOxlint(job());
    const cmd = oxlintCmd();
    expect(cmd, started.join('\n')).toMatch(/oxlint -c \S+\/oxlintrc\.json --disable-nested-config --format json \./);
    expect(cmd).not.toMatch(/-c \/scan-target/);
    expect(r.skipReason).not.toBe('repo_code_not_opted_in');
  });

  it('with the opt-in: oxlint reads the repository configuration as before', async () => {
    process.env[REPO_CODE_OPT_IN] = '1';
    await (await import('./oxlint.js')).runOxlint(job());
    // argv in the repository (cwd), with no private config: oxlint finds the repository's own.
    const i = started.findIndex((c) => /\boxlint\b.*--format json/.test(c));
    expect(started[i]).toBe('oxlint --format json .');
    expect(cwds[i]).toBe(T);
  });
});

describe('giskard runs python in isolated mode', () => {
  it('python3 -I, so the repository (its current directory) is not on sys.path', () => {
    const s = readFileSync(path.join(__dirname, 'giskard.ts'), 'utf8');
    // argv: python3 with -I first, then -c and the script (the chokepoint's giskard rule checks the same at run time).
    expect(s).toMatch(/execArgvTolerant\('giskard', 'python3', \['-I', '-c', /);
    expect(s).not.toMatch(/'python3', \['-c'/);
  });
});

/**
 * Every neutralised tool (repo-code-classes.ts), run WITHOUT the opt-in: what
 * it started must carry the neutralisation, and it must have started (a
 * check that ran nothing would prove nothing). `elsewhere`: the adapter needs a
 * real file tree this harness does not fake; the named test file runs it and
 * fails without the neutralisation.
 */
type Started = { line: string; cwd?: string };
const outsideTarget = (p: string | undefined) => !!p && !inTarget(p);
const argAfter = (line: string, flag: string) => { const w = line.split(' '); const i = w.indexOf(flag); return i < 0 ? undefined : w[i + 1]; };
const NEUTRALISED: Record<string, { run?: () => Promise<ScannerResult>; tool?: RegExp; check?: (c: Started) => void; elsewhere?: [string, string] }> = {
  'jscpd.ts': {
    run: async () => (await import('./jscpd.js')).runJscpd(job()),
    tool: /^jscpd /,
    check: (c) => {
      expect(outsideTarget(c.cwd), c.cwd).toBe(true);
      expect(outsideTarget(argAfter(c.line, '--config')), c.line).toBe(true);
      expect(c.line).not.toMatch(/--store|--reporters (?!json)/);
      expect(c.line.endsWith(' /scan-target')).toBe(true);
    },
  },
  'opa.ts': {
    run: async () => (await import('./opa.js')).runOPA(job()),
    tool: /^opa (check|test) /,
    check: (c) => {
      expect(outsideTarget(argAfter(c.line, '--capabilities')), c.line).toBe(true);
      // allow_net: [] -- http.send and net.lookup_ip_addr may reach no host at all.
      expect(opaCaps.length).toBeGreaterThan(0);
      for (const t of opaCaps) expect((JSON.parse(t) as { allow_net?: unknown }).allow_net).toEqual([]);
    },
  },
  'eslint-security.ts': {
    run: async () => (await import('./eslint-security.js')).runESLintSecurity(job()),
    tool: /^node \S+\/run-eslint\.cjs \/opt\/scanner-tools\/node_modules \/scan-target/,
    check: (c) => {
      expect(outsideTarget(c.cwd), c.cwd).toBe(true);
      // ESLint and its plugins come from the image's root-owned tool directory, by absolute path.
      expect(c.line).toContain(' /opt/scanner-tools/node_modules ');
      expect(started.some((l) => /^eslint\b/.test(l))).toBe(false);
    },
  },
  'oxlint.ts': {
    run: async () => (await import('./oxlint.js')).runOxlint(job()),
    tool: /\boxlint\b.*--format json/,
    check: (c) => {
      expect(c.line).toMatch(/oxlint -c \S+ --disable-nested-config/);
      expect(c.line).not.toMatch(/-c \/scan-target/);
    },
  },
  'vale.ts': {
    run: async () => (await import('./vale.js')).runVale(job()),
    tool: /^vale /,
    check: (c) => {
      expect(c.line).toMatch(/^vale --no-global /);
      expect(outsideTarget(argAfter(c.line, '--config')), c.line).toBe(true);
    },
  },
  'poutine.ts': {
    run: async () => (await import('./poutine.js')).runPoutine(job()),
    tool: /^poutine analyze_local /,
    check: (c) => {
      expect(outsideTarget(c.cwd), c.cwd).toBe(true);
      expect(outsideTarget(argAfter(c.line, '--config')), c.line).toBe(true);
      expect(c.line).toContain('--disable-version-check');
    },
  },
  // libyear.ts: its npm leg runs only with the opt-in (the opt-in test above pins its neutralisation).
  'spectral.ts': { elsewhere: ['spectral.test.ts', 'the shipped ruleset is passed with --ruleset, from a private temp dir, never the repo'] },
  'giskard.ts': { elsewhere: ['giskard.test.ts', "call.args[0] !== '-I' || call.args[1] !== '-c'"] },
  'pa11y.ts': {
    // The single-URL branch (no repository .pa11yci): a private config, the built-in json reporter.
    run: async () => {
      for (const f of ['.pa11yci', '.pa11yci.json', '.pa11yci.yml', '.pa11yci.yaml', '.pa11yci.js', '.pa11yci.cjs']) absent.add(`${T}/${f}`);
      return (await import('./pa11y.js')).runPa11y(job({ targetUrl: 'http://127.0.0.1:9/' } as never));
    },
    tool: /^pa11y /,
    check: (c) => {
      expect(outsideTarget(argAfter(c.line, '--config')), c.line).toBe(true);
      expect(argAfter(c.line, '--reporter')).toBe('json');
      expect(c.line).not.toMatch(/--runner/);
    },
  },
  'checkov.ts': {
    // The default leg (beforeEach: no repository .checkov.yaml/.yml): argv, offline, no repository checks.
    run: async () => (await import('./checkov.js')).runCheckov(job()),
    tool: /^checkov -d /,
    check: (c) => {
      expect(c.line).toMatch(/^checkov -d \/scan-target /);
      expect(c.line).toContain(' --skip-download ');
      expect(c.line).not.toMatch(/--external-checks|--config-file \/scan-target/);
    },
  },
};

describe('every neutralised tool, without the opt-in', () => {
  it('this table covers exactly the neutralised files of repo-code-classes.ts', () => {
    const declared = Object.entries(SCANNER_FILE_CLASSES)
      .filter(([, c]) => c.kind === 'neutralised' || (c.kind === 'gated' && c.alsoNeutralised))
      .map(([f]) => f).sort();
    expect(Object.keys(NEUTRALISED).sort()).toEqual(declared);
  });

  it.each(Object.keys(NEUTRALISED))('%s', async (file) => {
    const n = NEUTRALISED[file];
    if (n.elsewhere) {
      const text = readFileSync(path.join(__dirname, n.elsewhere[0]), 'utf8');
      expect(text, `${n.elsewhere[0]} must run ${file} and pin its neutralisation`).toContain(n.elsewhere[1]);
      return;
    }
    await n.run!();
    const runs: Started[] = started.map((line, i) => ({ line, cwd: cwds[i] })).filter((c) => n.tool!.test(c.line));
    expect(runs.length, `${file} started no ${n.tool}: ${started.join(' | ')}`).toBeGreaterThan(0);
    for (const c of runs) n.check!(c);
    // Nothing else that runs repository code started (the neutralised runs themselves were checked above).
    expect(repoCodeSteps().filter((l) => !n.tool!.test(l)), started.join('\n')).toEqual([]);
  });
});


describe('every gated adapter claims the scratch paths it creates (repo-code-scratch.ts)', () => {
  // A TRIPWIRE, not a proof: it sees that a file which makes a temporary path also calls the claim, not
  // that every such path is claimed. An unclaimed path a step names is refused by the chokepoint at run
  // time (viaRunner), loudly; this catches the omission before a scan does.
  const MAKES_TEMP = /scanTempDir\(|withScanTempDir\(|mkdtempSync\(|tmpdir\(\)|\/tmp\//;
  const gatedFiles = Object.entries(SCANNER_FILE_CLASSES).filter(([, c]) => c.kind === 'gated').map(([f]) => f);

  it.each(gatedFiles)('%s', (file) => {
    const text = readFileSync(path.join(__dirname, file), 'utf8');
    if (MAKES_TEMP.test(text)) expect(text, `${file} makes a temporary path but never calls claimRepoCodeScratch(`).toContain('claimRepoCodeScratch(');
  });

  it('the tripwire is not vacuous: it applies to the adapters that make report directories', () => {
    const applies = gatedFiles.filter((f) => MAKES_TEMP.test(readFileSync(path.join(__dirname, f), 'utf8')));
    expect(applies).toEqual(expect.arrayContaining(['aflpp.ts', 'artillery.ts', 'jest.ts', 'pa11y.ts', 'restler.ts', 'stryker.ts']));
    expect(applies.length).toBeGreaterThanOrEqual(16);
  });
});
