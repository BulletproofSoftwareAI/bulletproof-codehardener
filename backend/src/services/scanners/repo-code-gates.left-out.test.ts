/**
 * The adapters that run repository code: their "does this project have X" gates look at every
 * depth, and what they leave out by default is in the scan result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`), each old gate
 * on a tree whose only matching file sits deeper than it looked (all printed 0 lines):
 *  - pitest  `find -maxdepth 5 -path '*\/test*\/*.java' ...`: src/test/java/com/example/foo/BarTest.java
 *    (Maven's own layout, depth 7) -> the HIGH finding "No Java test files found";
 *  - jest and stryker `find -maxdepth 4 ( -name '*.test.ts' ... )`: src/app/components/foo/Bar.test.ts
 *    -> "No Jest tests found" / "No test files found" (HIGH); their vitest probe
 *    `-maxdepth 3 -name 'vitest.config.*'`: packages/web/app/x/vitest.config.ts;
 *  - hypothesis and c8 `find -maxdepth 4 -name '*.py' ...`: a/b/c/d/deep.py -> `no_matching_files`;
 *  - fast-check `find -maxdepth 4 ( -name '*.property.test.*' ... )`: src/lib/math/sum/sum.property.test.ts
 *    -> `no_property_tests`;
 *  - locust and artillery `find -maxdepth 3 ...`: load/k6/perf/x/locustfile.py and .../artillery.yml
 *    -> `no_test_config`;
 *  - aflpp `find -maxdepth 3 ( -name '*.c' ... )`: src/lib/core/parse.c -> `no_c_project`;
 *  - aflpp's binary search after the build (`find -maxdepth 2 -type f -executable ... | head -1;
 *    echo "deeper:$(find -mindepth 3 ... | wc -l)"`) on a tree whose executables are
 *    out/bin/x/tool and out/bin/x/y/app printed only `deeper:2`.
 * The gates now read the scan's one file walk, which runs in the scanner as the old argv `find`
 * did (a read-only reviewed tool); no step moved to or from the repo-runner. The `find` double
 * below honours `-maxdepth`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const toolFx = (n: string) => readFileSync(path.join(__dirname, '__fixtures__', 'tool-errors', n), 'utf8');
const runnerFx = (n: string) => readFileSync(path.join(__dirname, '__fixtures__', 'fabrication-runners', n), 'utf8');

const world = vi.hoisted(() => ({
  /** Every file under /scan-target, target-relative: what the file walk lists. */
  tree: [] as string[],
  walkFails: false,
  /** Files the adapters read or test for (absolute), with their content. */
  files: new Map<string, string>(),
  dirs: new Map<string, string[]>(),
  onExec: (_cmd: string): string | undefined => undefined,
  /** After a shell step: files it "wrote". */
  afterExec: (_cmd: string): void => undefined,
  onArgv: (_file: string, _args: readonly string[]): string | undefined => undefined,
  argv: [] as string[][],
  shell: [] as string[],
}));

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    world.shell.push(cmd);
    const out = world.onExec(cmd) ?? '';
    world.afterExec(cmd);
    callback(null, { stdout: out, stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    world.argv.push([file, ...args]);
    if (file === 'find' && args[0] === '/scan-target') {
      if (world.walkFails) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      cb(null, world.tree.filter((f) => f.split('/').length <= max).map((f) => `/scan-target/${f}\n`).join(''), '');
      return;
    }
    cb(null, world.onArgv(file, args) ?? '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => world.files.has(p) || world.dirs.has(p) || actual.existsSync(p),
    readFileSync: ((p: string, ...rest: unknown[]) => (world.files.has(p) ? world.files.get(p) : (actual.readFileSync as Function)(p, ...rest))) as typeof actual.readFileSync,
    statSync: ((p: string, ...rest: unknown[]) => (world.files.has(p) || world.dirs.has(p)
      ? { isFile: () => world.files.has(p), isDirectory: () => world.dirs.has(p), mtimeMs: Date.now() }
      : (actual.statSync as Function)(p, ...rest))) as typeof actual.statSync,
    lstatSync: ((p: string, ...rest: unknown[]) => (world.files.has(p)
      ? { isFile: () => true, isSymbolicLink: () => false, mtimeMs: Date.now() }
      : (actual.lstatSync as Function)(p, ...rest))) as typeof actual.lstatSync,
    readdirSync: ((p: string, ...rest: unknown[]) => (p === '/scan-target' ? world.tree.filter((f) => !f.includes('/')) : (actual.readdirSync as Function)(p, ...rest))) as typeof actual.readdirSync,
  };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) => (world.files.has(p) ? world.files.get(p) : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
    readdir: (async (p: string, ...rest: unknown[]) => (world.dirs.has(p) ? world.dirs.get(p) : (actual.readdir as Function)(p, ...rest))) as typeof actual.readdir,
  };
});

const job = (over: Partial<ScanJobData> = {}) => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], ...over }) as unknown as ScanJobData;
const entry = (r: ScannerResult, rule: string) => r.evidence?.leftOut?.find((e) => e.rule === rule);
const ruleIds = (r: ScannerResult) => r.findings.map((f) => f.ruleId);

beforeEach(() => {
  world.tree = [];
  world.walkFails = false;
  world.files.clear();
  world.dirs.clear();
  world.onExec = () => undefined;
  world.afterExec = () => undefined;
  world.onArgv = () => undefined;
  world.argv.length = 0;
  world.shell.length = 0;
});

describe('pitest', () => {
  const REPORT = '/scan-target/target/pit-reports/mutations.xml';
  const mutant = (status: string, cls: string, line: number) =>
    `<mutation detected="${status === 'KILLED'}" status="${status}" numberOfTestsRun="1"><sourceFile>Calc.java</sourceFile>`
    + `<mutatedClass>${cls}</mutatedClass><mutatedMethod>add</mutatedMethod><methodDescription>(II)I</methodDescription>`
    + `<lineNumber>${line}</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.MathMutator</mutator>`
    + '<description>Replaced integer addition with subtraction</description></mutation>';
  const run = async () => (await import('./pitest.js')).runPitest(job());
  beforeEach(() => {
    world.files.set('/scan-target/pom.xml', '<project/>');
    world.tree = ['pom.xml', 'src/test/java/com/example/foo/BarTest.java'];
  });

  it('a test seven levels down (Maven layout) is found: pitest runs, no "No Java test files" finding', async () => {
    const r = await run();
    expect(ruleIds(r)).not.toContain('MUTATION-003');
    expect(world.shell.some((c) => c.includes('pitest-maven:mutationCoverage'))).toBe(true);
  });

  it('no test file at any depth: the "No Java test files" finding, as before (control)', async () => {
    world.tree = ['pom.xml', 'src/main/java/com/example/foo/Bar.java'];
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['No Java test files found for mutation testing']);
  });

  it('a file walk that failed: an error, never the finding', async () => {
    world.walkFails = true;
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toHaveLength(0);
  });

  it('survived mutants past 3 per class and 20 in all are counted', async () => {
    const { PITEST_MAX_FINDINGS } = await import('./pitest.js');
    const xml = `<mutations>${mutant('KILLED', 'com.x.A', 1)}`
      + Array.from({ length: 10 }, (_, c) => Array.from({ length: 4 }, (_, i) => mutant('SURVIVED', `com.x.C${c}`, i + 2)).join('')).join('')
      + '</mutations>';
    world.afterExec = (cmd) => { if (cmd.includes('pitest-maven:mutationCoverage')) world.files.set(REPORT, xml); };
    const r = await run();
    expect(r.findings).toHaveLength(PITEST_MAX_FINDINGS);
    expect(entry(r, 'pitest.result-cap')).toMatchObject({ count: 40 - PITEST_MAX_FINDINGS, unit: 'mutants' });
  });
});

describe('jest and stryker', () => {
  const pkg = JSON.stringify({ name: 't', devDependencies: { mocha: '1' } });
  beforeEach(() => { world.files.set('/scan-target/package.json', pkg); });

  it('jest: a test five levels down is found, no "No Jest tests found" finding', async () => {
    world.tree = ['package.json', 'src/app/components/foo/Bar.test.ts'];
    const r = await (await import('./jest.js')).runJest(job());
    expect(ruleIds(r)).not.toContain('JEST-NO-TESTS');
    expect(world.shell.some((c) => c.includes('npx --yes jest'))).toBe(true);
  });

  it('stryker: a test five levels down is found, no "No test files found" finding', async () => {
    world.tree = ['package.json', 'src/app/components/foo/Bar.test.ts'];
    const r = await (await import('./stryker.js')).runStryker(job());
    expect(ruleIds(r)).not.toContain('MUTATION-001');
    expect(world.shell.some((c) => c.includes('@stryker-mutator/core run'))).toBe(true);
  });

  it('a vitest config four levels down is found, and the skip names it', async () => {
    world.tree = ['package.json', 'src/a.test.ts', 'packages/web/app/x/vitest.config.ts'];
    const j = await (await import('./jest.js')).runJest(job());
    const s = await (await import('./stryker.js')).runStryker(job());
    for (const r of [j, s]) {
      expect(r.skipReason).toBe('no_matching_files');
      expect(r.skipHint).toContain('packages/web/app/x/vitest.config.ts');
    }
  });

  it('stryker: survived mutants past 5 per file and in files at or above 70% are counted', async () => {
    const { STRYKER_MAX_PER_FILE } = await import('./stryker.js');
    world.tree = ['package.json', 'src/sum.test.js'];
    const m = (id: number, status: string) => ({ id: String(id), mutatorName: 'ArithmeticOperator', replacement: '-', status, location: { start: { line: id, column: 1 }, end: { line: id, column: 2 } } });
    const report = {
      schemaVersion: '1', thresholds: { high: 80, low: 60, break: null },
      files: {
        // 0 of 7 killed: below the floor, 7 survived, 5 become findings.
        'src/low.js': { language: 'javascript', source: '', mutants: Array.from({ length: 7 }, (_, i) => m(i + 1, 'Survived')) },
        // 9 of 10 killed (90%): at or above the floor, its survivor is no finding.
        'src/high.js': { language: 'javascript', source: '', mutants: [...Array.from({ length: 9 }, (_, i) => m(i + 1, 'Killed')), m(10, 'Survived')] },
      },
    };
    world.afterExec = (cmd) => { if (cmd.includes('@stryker-mutator/core run')) world.files.set('/scan-target/reports/mutation/mutation.json', JSON.stringify(report)); };
    const r = await (await import('./stryker.js')).runStryker(job({ options: { mutationScoreThreshold: 0 } } as never));
    expect(r.findings.filter((f) => f.title.startsWith('Survived mutant'))).toHaveLength(STRYKER_MAX_PER_FILE);
    expect(entry(r, 'stryker.result-cap')).toMatchObject({ count: 2, unit: 'mutants' });
    expect(entry(r, 'stryker.file-score-floor')).toMatchObject({ count: 1, unit: 'mutants' });
  });

  it('stryker: the measured report keeps its findings, and lists the floor with count 0 when nothing is above it', async () => {
    world.tree = ['package.json', 'src/sum.test.js'];
    world.afterExec = (cmd) => { if (cmd.includes('@stryker-mutator/core run')) world.files.set('/scan-target/reports/mutation/mutation.json', toolFx('stryker-real-mutation.json')); };
    const r = await (await import('./stryker.js')).runStryker(job());
    expect(r.success).toBe(true);
    expect(entry(r, 'stryker.file-score-floor')).toMatchObject({ count: 0 });
  });
});

describe('hypothesis, c8 and fast-check', () => {
  it('hypothesis: Python five levels down passes the gate (the next check decides)', async () => {
    world.tree = ['a/b/c/d/deep.py'];
    const r = await (await import('./hypothesis.js')).runHypothesis(job());
    expect(r.skipReason).toBe('no_property_tests');
  });

  it('hypothesis: no Python at any depth is no_matching_files (control); a failed walk is an error', async () => {
    world.tree = ['README.md', '.venv/lib/x.py'];
    expect((await (await import('./hypothesis.js')).runHypothesis(job())).skipReason).toBe('no_matching_files');
    world.walkFails = true;
    expect((await (await import('./hypothesis.js')).runHypothesis(job())).success).toBe(false);
  });

  it('c8: a project with no package.json and Python five levels down is not no_matching_files', async () => {
    world.tree = ['a/b/c/d/deep.py'];
    const r = await (await import('./c8.js')).runC8(job());
    expect(r.skipReason).not.toBe('no_matching_files');
    world.tree = ['README.md'];
    expect((await (await import('./c8.js')).runC8(job())).skipReason).toBe('no_matching_files');
  });

  it('fast-check: a property test five levels down passes the gate, and jest runs', async () => {
    world.files.set('/scan-target/package.json', '{"name":"t"}');
    world.tree = ['package.json', 'src/lib/math/sum/sum.property.test.ts'];
    const r = await (await import('./fast-check.js')).runFastCheck(job());
    expect(r.skipReason).not.toBe('no_property_tests');
    expect(world.shell.some((c) => c.includes('npx --yes jest --testPathPattern'))).toBe(true);
  });
});

describe('locust and artillery', () => {
  const url = 'http://target.example/';

  it('locust: a locustfile four levels down is run, by its path', async () => {
    world.tree = ['load/k6/perf/x/locustfile.py'];
    await (await import('./locust.js')).runLocust(job({ targetUrl: url }));
    const call = world.argv.find((a) => a[0] === 'locust');
    expect(call?.slice(0, 3)).toEqual(['locust', '-f', '/scan-target/load/k6/perf/x/locustfile.py']);
  });

  it('locust: the shallowest is run, and the other locustfiles are counted as not run', async () => {
    world.tree = ['tests/load/locust_api.py', 'locustfile.py', 'tests/locustfile_web.py'];
    world.onArgv = (file) => (file === 'locust' ? '[]' : undefined);
    const r = await (await import('./locust.js')).runLocust(job({ targetUrl: url }));
    expect(world.argv.find((a) => a[0] === 'locust')?.[2]).toBe('/scan-target/locustfile.py');
    expect(entry(r, 'locust.one-locustfile')).toMatchObject({ count: 2, examples: ['tests/load/locust_api.py', 'tests/locustfile_web.py'] });
  });

  it('locust: none at any depth is no_test_config (control); a failed walk is an error, not no_test_config', async () => {
    world.tree = ['app.py'];
    expect((await (await import('./locust.js')).runLocust(job({ targetUrl: url }))).skipReason).toBe('no_test_config');
    world.walkFails = true;
    const r = await (await import('./locust.js')).runLocust(job({ targetUrl: url }));
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
  });

  it('artillery: a config four levels down is run; the others are counted; node_modules is left out as before', async () => {
    world.tree = ['load/k6/perf/x/artillery.yml', 'node_modules/x/artillery.yml', 'load/k6/perf/y/artillery-soak.yaml'];
    world.onArgv = (file, args) => {
      if (file === 'artillery') world.files.set(args[args.indexOf('--output') + 1], readFileSync(path.join(__dirname, '__fixtures__', 'fabrication-web', 'artillery-ok.json'), 'utf8'));
      return undefined;
    };
    const r = await (await import('./artillery.js')).runArtillery(job({ targetUrl: url }));
    expect(world.argv.find((a) => a[0] === 'artillery')?.slice(0, 3)).toEqual(['artillery', 'run', '/scan-target/load/k6/perf/x/artillery.yml']);
    expect(entry(r, 'artillery.one-config')).toMatchObject({ count: 1, examples: ['load/k6/perf/y/artillery-soak.yaml'] });
  });
});

describe('aflpp', () => {
  const run = async () => (await import('./aflpp.js')).runAFLpp(job());
  const statsFx = () => runnerFx('afl-fuzzer_stats');
  function project(opts: { binaryOut: string; crashes?: number }) {
    world.files.set('/scan-target/Makefile', 'all:\n');
    world.tree = ['Makefile', 'src/lib/core/parse.c'];
    world.onExec = (cmd) => (cmd.includes('find ') ? opts.binaryOut : undefined);
    world.onArgv = (file, args) => {
      if (file === 'timeout' && args.includes('afl-fuzz')) {
        const out = args[args.indexOf('-o') + 1];
        world.files.set(`${out}/default/fuzzer_stats`, statsFx());
        const crashes = Array.from({ length: opts.crashes ?? 0 }, (_, i) => `id:${String(i).padStart(6, '0')},sig:11`);
        world.dirs.set(`${out}/default/crashes`, crashes);
        for (const c of crashes) world.files.set(`${out}/default/crashes/${c}`, 'ZQAA');
      }
      return undefined;
    };
  }

  it('C source four levels down passes the gate (was no_c_project)', async () => {
    project({ binaryOut: '/scan-target/app\ndeeper:0\n' });
    const r = await run();
    expect(r.skipReason).not.toBe('no_c_project');
  });

  it('a failed file walk is an error, not no_c_project', async () => {
    project({ binaryOut: '' });
    world.walkFails = true;
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
  });

  it('no binary within two levels, two deeper (measured output): the gap says so', async () => {
    project({ binaryOut: 'deeper:2\n' });
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/2 executable file\(s\) lie deeper and were not considered/);
  });

  it('a fuzzed binary: the deeper executables are counted; crashes past 10 are counted', async () => {
    const { AFLPP_MAX_CRASH_FINDINGS } = await import('./aflpp.js');
    project({ binaryOut: '/scan-target/app\ndeeper:3\n', crashes: AFLPP_MAX_CRASH_FINDINGS + 2 });
    const r = await run();
    expect(r.findings.filter((f) => f.title.startsWith('Crash found'))).toHaveLength(AFLPP_MAX_CRASH_FINDINGS);
    expect(entry(r, 'aflpp.result-cap')).toMatchObject({ count: 2, unit: 'crashes' });
    expect(entry(r, 'aflpp.binary-search-depth')).toMatchObject({ count: 3, unit: 'files' });
  });
});
