/**
 * Test runners, mutation testers, fuzzers and coverage tools: a finding must be
 * something the tool found in the project, and "covered" must mean the tool
 * demonstrably tested something. Each adapter below gets
 *   - the empty / placeholder / failed-probe input: 0 findings, never covered;
 *   - a real result (positive control): the same findings as before.
 *
 * Fixtures in `__fixtures__/fabrication-runners/` are REAL outputs captured in
 * the scanner image (`--network none`):
 *   pytest-no-tests.json        pytest + pytest-json-report on a dir with no tests (exitcode 5)
 *   pytest-one-failing.json     the same with 1 passing + 1 failing test (exitcode 1)
 *   afl-fuzzer_stats            afl-fuzz -V 5 on an afl-cc instrumented binary (execs_done 60847)
 *   c8-summary.json             c8 --reporter json-summary over a 3-line script
 *   mutmut3-results.out         `mutmut results --all true` from mutmut 3.8.1 (the image's version)
 *   mutmut3-adapter-command.out the 0.2.1 adapter's 2.x command under mutmut 3.8.1 (rejected)
 * `jest-real-report.json` and `stryker-real-mutation.json` are the real reports in
 * `__fixtures__/tool-errors/`. Inputs written inline are shapes the tool's format
 * allows but that we did not capture (stated at each one).
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'fabrication-runners');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const TOOL_FX = path.join(__dirname, '__fixtures__', 'tool-errors');
const toolFx = (n: string) => readFileSync(path.join(TOOL_FX, n), 'utf8');

// ---------------------------------------------------------------------------
// Tool doubles. /scan-target does not exist on the host, so the files a tool
// "writes" and the project files an adapter probes live in `virtualFiles`.
// ---------------------------------------------------------------------------
type Reply = { stdout?: string; stderr?: string; error?: Error };
/** Answer for a shell command (exec). Return undefined for the default (empty output). */
let onExec: (cmd: string) => Reply | undefined = () => undefined;
/** Answer for an argv command (execFile). */
let onExecFile: (file: string, args: string[]) => Reply | undefined = () => undefined;
/** Answer for the synchronous `find` probes (execFileSync): output, or throw. */
let onFindSync: (args: string[]) => string = () => '';
const execCalls: string[] = [];

const virtualFiles = new Map<string, string>();
const virtualDirs = new Map<string, string[]>();

function probeError(): Error {
  // What execFileSync / exec raise when `find` is killed by its timeout.
  return Object.assign(new Error('spawnSync find ETIMEDOUT'), { code: 'ETIMEDOUT', killed: true, signal: 'SIGTERM', stdout: '', stderr: '' });
}

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    execCalls.push(cmd);
    const r = onExec(cmd) ?? {};
    if (callback) {
      if (r.error) callback(Object.assign(r.error, { stdout: r.stdout ?? '', stderr: r.stderr ?? '' }));
      else callback(null, { stdout: r.stdout ?? '', stderr: r.stderr ?? '' });
    }
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    execCalls.push([file, ...args].join(' '));
    const r = onExecFile(file, args) ?? {};
    if (callback) {
      if (r.error) callback(Object.assign(r.error, { stdout: r.stdout ?? '', stderr: r.stderr ?? '' }), r.stdout ?? '', r.stderr ?? '');
      else callback(null, r.stdout ?? '', r.stderr ?? '');
    }
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFileSync: vi.fn((_file: string, args: string[]) => onFindSync(args)),
}));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => virtualFiles.has(p) || virtualDirs.has(p) || actual.existsSync(p),
    readFileSync: ((p: string, ...rest: unknown[]) =>
      virtualFiles.has(p) ? virtualFiles.get(p) : (actual.readFileSync as Function)(p, ...rest)) as typeof actual.readFileSync,
    lstatSync: ((p: string, ...rest: unknown[]) => (virtualFiles.has(p)
      ? { isFile: () => true, isSymbolicLink: () => false, mtimeMs: Date.now() }
      : (actual.lstatSync as Function)(p, ...rest))) as typeof actual.lstatSync,
    // The in-process `test -f` / `test -d` probes (argv-exec testFile/testDir).
    statSync: ((p: string, ...rest: unknown[]) => (virtualFiles.has(p) || virtualDirs.has(p)
      ? { isFile: () => virtualFiles.has(p), isDirectory: () => virtualDirs.has(p), mtimeMs: Date.now() }
      : (actual.statSync as Function)(p, ...rest))) as typeof actual.statSync,
  };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) =>
      virtualFiles.has(p) ? virtualFiles.get(p) : (actual.readFile as Function)(p, ...rest)) as typeof actual.readFile,
    readdir: (async (p: string, ...rest: unknown[]) =>
      virtualDirs.has(p) ? virtualDirs.get(p) : (actual.readdir as Function)(p, ...rest)) as typeof actual.readdir,
  };
});

vi.mock('../test-generator/code-analyzer/index.js', () => ({ analyzeCode: vi.fn() }));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;

/** What the pipeline would record: the non-vacuity gate, then the coverage classifier. */
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

/** The path a command names after `flag` (`--outputFile=X`, `--reports-dir X`, ...). */
function argAfter(cmd: string, re: RegExp): string {
  const m = cmd.match(re);
  if (!m) throw new Error(`no match for ${re} in ${cmd}`);
  return m[1];
}

const savedBrowsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
afterAll(() => {
  if (savedBrowsers === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
  else process.env.PLAYWRIGHT_BROWSERS_PATH = savedBrowsers;
});
beforeEach(() => {
  onExec = () => undefined; onExecFile = () => undefined; onFindSync = () => '';
  execCalls.length = 0; virtualFiles.clear(); virtualDirs.clear();
});

// ---------------------------------------------------------------------------
describe('jest', () => {
  const pkgNoJest = JSON.stringify({ name: 't', scripts: { test: 'node x.js' } });
  const pkgJest = JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0' } });
  function jestWrites(report: string) {
    onExec = (cmd) => {
      if (cmd.includes('npx --yes jest')) virtualFiles.set(argAfter(cmd, /--outputFile=(\S+)/), report);
      return undefined;
    };
  }
  async function run() { const { runJest } = await import('./jest.js'); return runJest(job); }

  it('a test-file probe that times out is an error, never a "No Jest tests found" finding', async () => {
    virtualFiles.set('/scan-target/package.json', pkgNoJest);
    // The test-file search is the scan's file walk (an argv `find`).
    onExecFile = (file) => (file === 'find' ? { error: probeError() } : undefined);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/search for Jest test files failed/);
    expect(classify(r)).toBe('errored');
    expect(execCalls.some((c) => c.includes('npx --yes jest'))).toBe(false);
  });

  it('a probe that ran and found nothing still reports "No Jest tests found" (unchanged)', async () => {
    virtualFiles.set('/scan-target/package.json', pkgNoJest);
    onFindSync = () => '';
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['JEST-NO-TESTS']);
  });

  it('0 tests (--passWithNoTests) is analysis_incomplete, not a clean pass', async () => {
    virtualFiles.set('/scan-target/package.json', pkgJest);
    const real = JSON.parse(toolFx('jest-real-report.json'));
    jestWrites(JSON.stringify({ ...real, success: true, numTotalTests: 0, numPassedTests: 0, numFailedTests: 0,
      numTotalTestSuites: 0, numFailedTestSuites: 0, testResults: [] }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('a report with no test count (`{}`) is errored', async () => {
    virtualFiles.set('/scan-target/package.json', pkgJest);
    jestWrites('{}');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('a failed suite with no name and a failed test with no name are not findings; the run is a gap', async () => {
    virtualFiles.set('/scan-target/package.json', pkgJest);
    // Inline: entries with the identifying fields missing.
    jestWrites(JSON.stringify({ numTotalTests: 1, numTotalTestSuites: 2, numFailedTests: 1, testResults: [
      { status: 'failed', message: 'x', assertionResults: [] },
      { name: '/scan-target/a.test.js', status: 'failed', assertionResults: [{ status: 'failed', failureMessages: ['boom'] }] },
    ] }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    for (const f of r.findings) expect(f.title).not.toMatch(/undefined|run: $/);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: the real report (1 failing of 3) -> 1 JEST-FAIL finding, covered', async () => {
    virtualFiles.set('/scan-target/package.json', pkgJest);
    jestWrites(toolFx('jest-real-report.json'));
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['Test failed: broken on purpose']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('pytest', () => {
  function pytestFinds(testProbe: () => string) {
    // The gates read the scan's file walk (an argv `find`): a Python file, and what testProbe lists.
    onExecFile = (file, args) => {
      if (file !== 'find' || args[0] !== '/scan-target') return undefined;
      try { return { stdout: `/scan-target/mod.py\n${testProbe()}` }; } catch (e) { return { error: e as Error }; }
    };
  }
  function pytestWrites(report: string) {
    onExec = (cmd) => {
      // The step writes its report into its report directory, the first word of `set -- '<dir>' ...` (python-env.ts).
      if (cmd.includes('python3 -m pytest')) virtualFiles.set(`${argAfter(cmd, /^set -- '([^']+)'/)}/results.json`, report);
      return undefined;
    };
  }
  async function run() { const { runPytest } = await import('./pytest.js'); return runPytest(job); }

  it('a test-file probe that times out is an error, never PYTEST-NO-TESTS', async () => {
    pytestFinds(() => { throw probeError(); });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/search for pytest test files failed/);
    expect(classify(r)).toBe('errored');
  });

  it('real "no tests ran" report (exitcode 5, total 0) is analysis_incomplete, not clean', async () => {
    virtualFiles.set('/scan-target/pytest.ini', '[pytest]\n');
    pytestFinds(() => '');
    pytestWrites(fx('pytest-no-tests.json'));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('exit code 5');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: real report with 1 failing test -> 1 PYTEST-FAIL finding, covered', async () => {
    virtualFiles.set('/scan-target/pytest.ini', '[pytest]\n');
    pytestFinds(() => '');
    pytestWrites(fx('pytest-one-failing.json'));
    const r = await run();
    expect(r.findings.map((f) => `${f.ruleId} ${f.title}`)).toEqual(['PYTEST-FAIL Test failed: test_bad']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('mutmut', () => {
  /** The stand-in step writes what mutmut 3 left in the step's report directory (mutmut.ts). */
  function mutmutLeaves(files: Record<string, string>) {
    // The gates read the scan's file walk (an argv `find`): a test file and the package.
    onExecFile = (file, args) => (file === 'find' && args[0] === '/scan-target'
      ? { stdout: '/scan-target/src/calc/__init__.py\n/scan-target/tests/test_calc.py\n' } : undefined);
    onExec = (cmd) => {
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1];
      if (dir && cmd.includes('python3 -m mutmut run')) for (const [f, text] of Object.entries(files)) writeFileSync(path.join(dir, f), text);
      return undefined;
    };
  }
  async function run() { const { runMutmut } = await import('./mutmut.js'); return runMutmut(job); }
  beforeEach(() => {
    // A pyproject.toml with tool settings only: nothing to install, so the run needs no pip.
    virtualFiles.set('/scan-target/pyproject.toml', '[tool.pytest.ini_options]\npythonpath = ["src"]\n');
    virtualFiles.set('/scan-target/src/calc/__init__.py', '');
    virtualDirs.set('/scan-target/src', ['calc']);
  });

  it('a test-file probe that times out is an error, never "No Python test files found"', async () => {
    onExecFile = (file) => (file === 'find' ? { error: probeError() } : undefined);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('mutants that were never checked are not a 0% score; nothing is a finding', async () => {
    // Measured shape (mutmut 3.8.1): an interrupted run leaves every mutant "not checked".
    mutmutLeaves({ 'results.txt': '    calc.x_add__mutmut_1: not checked\n    calc.x_add__mutmut_2: not checked\n', 'run.log': 'Aborted!\n', 'run.status': '1\n' });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('the old 2.x command is gone: mutmut 3.8.1 rejected it (measured), the driver never sends it', async () => {
    expect(fx('mutmut3-adapter-command.out')).toContain("No such option '--paths-to-mutate'");
    mutmutLeaves({ 'results.txt': fx('mutmut3-results.out'), 'run.status': '0\n' });
    await run();
    expect(execCalls.some((c) => c.includes('--paths-to-mutate'))).toBe(false);
  });

  it('positive control: the image\'s `mutmut results --all true` (1 killed, 2 "no tests") -> a 33% low-score finding', async () => {
    mutmutLeaves({ 'results.txt': fx('mutmut3-results.out'), 'run.status': '0\n' });
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['Low mutation score: 33% (1/3 mutants detected)']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('pitest', () => {
  const REPORT = '/scan-target/target/pit-reports/mutations.xml';
  const mutant = (status: string, cls: string, line: number) =>
    `<mutation detected="${status === 'KILLED'}" status="${status}" numberOfTestsRun="1"><sourceFile>Calc.java</sourceFile>`
    + `<mutatedClass>${cls}</mutatedClass><mutatedMethod>add</mutatedMethod><methodDescription>(II)I</methodDescription>`
    + `<lineNumber>${line}</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.MathMutator</mutator>`
    + '<description>Replaced integer addition with subtraction</description></mutation>';
  function pitestWrites(xml: string) {
    onExecFile = (file) => (file === 'find' ? { stdout: '/scan-target/src/test/java/CalcTest.java\n' } : undefined);
    onExec = (cmd) => {
      if (cmd.includes('pitest-maven:mutationCoverage')) virtualFiles.set(REPORT, xml);
      return undefined;
    };
  }
  async function run() { const { runPitest } = await import('./pitest.js'); return runPitest(job); }
  beforeEach(() => { virtualFiles.set('/scan-target/pom.xml', '<project/>'); });

  it('a test-file probe that times out is an error, never MUTATION-003', async () => {
    onExecFile = (file) => (file === 'find' ? { error: probeError() } : undefined);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('a <mutation> with empty fields is not "Survived mutant:  in :0"', async () => {
    // Inline: an entry with no class, method or line.
    pitestWrites(`<mutations>${mutant('KILLED', 'com.x.Calc', 5)}<mutation detected="false" status="SURVIVED" numberOfTestsRun="0"></mutation></mutations>`);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(JSON.parse(r.rawOutput!)).toMatchObject({ totalMutants: 1, killed: 1, survived: 0 });
    expect(classify(r)).toBe('covered');
  });

  it('a report with 0 mutants (`<mutations/>`) is errored, not clean', async () => {
    pitestWrites('<?xml version="1.0" encoding="UTF-8"?>\n<mutations/>\n');
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('positive control: a real survived mutant -> its MUTATION-003 finding', async () => {
    pitestWrites(`<mutations>${mutant('KILLED', 'com.x.Calc', 5)}${mutant('SURVIVED', 'com.x.Calc', 9)}</mutations>`);
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['Survived mutant: MathMutator in com.x.Calc:9']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('stryker', () => {
  const REPORT = '/scan-target/reports/mutation/mutation.json';
  function strykerWrites(report: string) {
    // The test-file search is the scan's file walk (an argv `find`).
    onExecFile = (file) => (file === 'find' ? { stdout: '/scan-target/src/sum.test.js\n' } : undefined);
    onExec = (cmd) => {
      if (cmd.includes('@stryker-mutator/core run')) virtualFiles.set(REPORT, report);
      return undefined;
    };
  }
  async function run() { const { runStryker } = await import('./stryker.js'); return runStryker(job); }
  beforeEach(() => { virtualFiles.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0' } })); });

  it('a test-file probe that times out is an error, never MUTATION-001', async () => {
    onExecFile = (file) => (file === 'find' ? { error: probeError() } : undefined);
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('every mutant a CompileError -> no 0% MUTATION-THRESHOLD; the score is unknown', async () => {
    const real = JSON.parse(toolFx('stryker-real-mutation.json'));
    for (const m of real.files['src/sum.js'].mutants) m.status = 'CompileError';
    strykerWrites(JSON.stringify(real));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('8 mutant(s) and none was tested');
    expect(classify(r)).toBe('gap');
  });

  it('a fresh report with no mutants (`{"files":{}}`) is a gap, not covered', async () => {
    strykerWrites(JSON.stringify({ schemaVersion: '2', thresholds: { high: 80, low: 60, break: null }, files: {} }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: the real report (3 killed, 5 survived) -> the same findings as before', async () => {
    strykerWrites(toolFx('stryker-real-mutation.json'));
    const r = await run();
    expect(r.findings.filter((f) => f.ruleId === 'MUTATION-001')).toHaveLength(5);
    expect(r.findings.filter((f) => f.ruleId === 'MUTATION-THRESHOLD')).toHaveLength(0); // 38% >= the 20% default
    expect(JSON.parse(r.rawOutput!)).toMatchObject({ mutationScore: 38, totalMutants: 8, killed: 3, survived: 5 });
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('aflpp', () => {
  function aflProject(opts: { binary: string; stats: string | null; crashes?: string[] }) {
    virtualFiles.set('/scan-target/Makefile', 'all:\n');
    onExec = (cmd) => (cmd.includes('find ') ? { stdout: opts.binary } : undefined);
    onExecFile = (file, args) => {
      // The C source search is the scan's file walk (an argv `find`).
      if (file === 'find') return { stdout: '/scan-target/main.c\n' };
      if (file === 'timeout' && args.includes('afl-fuzz') && opts.stats !== null) {
        const out = args[args.indexOf('-o') + 1];
        virtualFiles.set(`${out}/default/fuzzer_stats`, opts.stats);
        virtualDirs.set(`${out}/default/crashes`, opts.crashes ?? []);
        for (const c of opts.crashes ?? []) virtualFiles.set(`${out}/default/crashes/${c}`, 'ZQAA');
      }
      return undefined;
    };
  }
  async function run() { const { runAFLpp } = await import('./aflpp.js'); return runAFLpp(job); }

  it('a project that could not be built is a gap, never a FUZZ-001 finding', async () => {
    aflProject({ binary: '', stats: null });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('NOT fuzzed');
    expect(classify(r)).toBe('gap');
  });

  it('fuzzer_stats with execs_done 0 is a gap, not a clean fuzz run', async () => {
    // The real fuzzer_stats with its execution count set to 0.
    aflProject({ binary: '/scan-target/app\n', stats: fx('afl-fuzzer_stats').replace(/execs_done\s*:\s*\d+/, 'execs_done        : 0') });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: the real fuzzer_stats (60847 execs), no crashes -> covered with 0 findings', async () => {
    aflProject({ binary: '/scan-target/app\n', stats: fx('afl-fuzzer_stats') });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipped).toBeFalsy();
    expect(classify(r)).toBe('covered');
  });

  it('positive control: a saved crash -> its critical FUZZ-001 finding', async () => {
    aflProject({ binary: '/scan-target/app\n', stats: fx('afl-fuzzer_stats'), crashes: ['id:000000,sig:11'] });
    const r = await run();
    expect(r.findings.map((f) => `${f.severity} ${f.title}`)).toEqual(['critical Crash found by fuzzer: id:000000,sig:11']);
  });
});

// ---------------------------------------------------------------------------
describe('c8', () => {
  function c8Writes(summary: string) {
    virtualFiles.set('/scan-target/package.json', '{"name":"t"}');
    onExec = (cmd) => {
      if (cmd.includes('npx --yes c8')) virtualFiles.set(`${argAfter(cmd, /--reports-dir (\S+)/)}/coverage-summary.json`, summary);
      return undefined;
    };
  }
  async function run() { const { runC8 } = await import('./c8.js'); return runC8(job); }
  const real = () => JSON.parse(fx('c8-summary.json'));
  const full = { lines: { total: 10, covered: 10, pct: 100 }, statements: { total: 10, covered: 10, pct: 100 },
    functions: { total: 2, covered: 2, pct: 100 }, branches: { total: 2, covered: 2, pct: 100 } };

  it('a per-file entry `{}` is not "Low test coverage: src/a.js (0.0%)"', async () => {
    c8Writes(JSON.stringify({ total: full, '/scan-target/src/a.js': {} }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a total with no line/branch/function figures is not "Overall test coverage below threshold: 0.0%"', async () => {
    c8Writes(JSON.stringify({ total: { statements: { total: 10, covered: 10, pct: 100 } }, '/scan-target/src/a.js': full }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a summary in which no entry has real figures is a gap, not covered', async () => {
    c8Writes(JSON.stringify({ total: { lines: { pct: 'Unknown' } }, '/scan-target/src/a.js': {} }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: the real summary (61% per file, 61% overall, under 70) -> both findings as before', async () => {
    c8Writes(JSON.stringify(real()));
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual([
      'Overall test coverage below threshold: 61.1%',
      'Low test coverage: a.js (61.1%)',
    ]);
  });

  it('isMeasuredCoverageEntry needs numeric total and pct for lines, branches and functions', async () => {
    const { isMeasuredCoverageEntry } = await import('./c8.js');
    for (const bad of [{}, null, 'x', { lines: {} }, { lines: full.lines, branches: full.branches }, { ...full, functions: { total: 0, pct: 'Unknown' } }]) {
      expect(isMeasuredCoverageEntry(bad)).toBe(false);
    }
    expect(isMeasuredCoverageEntry(full)).toBe(true);
    expect(isMeasuredCoverageEntry(real()['/scan-target/a.js'])).toBe(true);
  });
});

// ---------------------------------------------------------------------------
describe('playwright', () => {
  function browsers() {
    const root = mkdtempSync(path.join(tmpdir(), 'pw-fab-'));
    mkdirSync(path.join(root, 'chromium_headless_shell-1243'));
    process.env.PLAYWRIGHT_BROWSERS_PATH = root;
    virtualFiles.set('/opt/scanner-tools/node_modules/.bin/playwright', '');
  }
  const report = (stats: Record<string, number>, suites: unknown[] = []) =>
    JSON.stringify({ config: {}, errors: [], suites, stats: { startTime: '', duration: 1, ...stats } });
  function suiteRuns(stdout: string) {
    browsers();
    virtualFiles.set('/scan-target/playwright.config.ts', ''); // the config probe is an in-process stat now
    onExecFile = (file) => (file === 'find' ? { stdout: '/scan-target/tests/home.spec.ts\n' } : undefined);
    onExec = (cmd) => {
      if (cmd.includes('playwright')) return { stdout }; // the run and the read-back of its output file
      return undefined;
    };
  }

  it('runPlaywright: an all-skipped run (expected 0, unexpected 0, skipped 5) is analysis_incomplete', async () => {
    suiteRuns(report({ expected: 0, unexpected: 0, flaky: 0, skipped: 5 }));
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('5 skipped');
    expect(classify(r)).toBe('gap');
  });

  it('runPlaywright positive control: a run with passing tests (and some skipped) stays covered', async () => {
    suiteRuns(report({ expected: 2, unexpected: 0, flaky: 0, skipped: 1 }));
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipped).toBeFalsy();
    expect(classify(r)).toBe('covered');
  });

  async function smoke(stdout: string) {
    onExecFile = (file, args) => (file === 'node' && args[0] === '-e' ? { stdout } : undefined);
    const { runSmokeTests } = await import('./playwright.js');
    return runSmokeTests('https://app.example.test/', Date.now());
  }

  for (const [label, out] of [['`{}`', '{}'], ['status 0 with no headers', '{"status":0,"headers":{},"consoleErrors":[]}']] as const) {
    it(`runSmokeTests: ${label} is no HTTP response -> no "Missing Security Headers", a gap`, async () => {
      const r = await smoke(`${out}\n`);
      expect(r.findings).toHaveLength(0);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain('no HTTP response');
      expect(classify(r)).toBe('gap');
    });
  }

  it('runSmokeTests positive control: a real 200 response without the headers -> the header finding', async () => {
    const r = await smoke(`${JSON.stringify({ status: 200, headers: { 'content-type': 'text/html' }, consoleErrors: [], title: 'x' })}\n`);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['PLAYWRIGHT-SMOKE-HEADERS']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('selenium-gen', () => {
  it('no endpoints: a declared skip with no synthesised SELENIUM-GEN-SKIPPED finding', async () => {
    const { analyzeCode } = await import('../test-generator/code-analyzer/index.js');
    vi.mocked(analyzeCode).mockResolvedValue({ result: { languages: [], frameworks: [], endpoints: [], authPatterns: [], dataFlows: [] }, metadata: { durationMs: 1 } } as never);
    const { runSeleniumGen } = await import('./selenium-gen.js');
    const r = await runSeleniumGen(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_web_endpoints');
  });

  it('positive control: detected endpoints still produce the generated-test findings', async () => {
    const { analyzeCode } = await import('../test-generator/code-analyzer/index.js');
    vi.mocked(analyzeCode).mockResolvedValue({ result: { languages: [], frameworks: [{ name: 'Express' }],
      endpoints: [{ method: 'GET', path: '/api/users', file: 'src/routes.ts', line: 10 }], authPatterns: [], dataFlows: [] }, metadata: { durationMs: 1 } } as never);
    const { runSeleniumGen } = await import('./selenium-gen.js');
    const r = await runSeleniumGen(job);
    expect(r.findings.map((f) => f.ruleId)).toContain('SELENIUM-GEN-FUNCTIONAL');
  });
});

// ---------------------------------------------------------------------------
describe('fast-check', () => {
  function jestWrites(results: unknown) {
    virtualFiles.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { 'fast-check': '3.0.0' } }));
    onExec = (cmd) => {
      if (cmd.includes('npx --yes jest')) virtualFiles.set(argAfter(cmd, /--outputFile=(\S+)/), JSON.stringify(results));
      return undefined;
    };
  }
  async function run() { const { runFastCheck } = await import('./fast-check.js'); return runFastCheck(job); }
  const passing = { name: '/scan-target/ok.property.test.js', status: 'passed', message: '', assertionResults: [
    { fullName: 'sorts', title: 'sorts', status: 'passed', ancestorTitles: [], failureMessages: [] }] };

  it('numTotalTests 0 is analysis_incomplete, not clean', async () => {
    jestWrites({ numTotalTests: 0, numPassedTests: 0, numFailedTests: 0, numTotalTestSuites: 0, testResults: [] });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('a suite that failed to load (status failed, no assertions) is a gap, not a clean pass', async () => {
    jestWrites({ numTotalTests: 1, numPassedTests: 1, numFailedTests: 0, numTotalTestSuites: 2, testResults: [
      passing,
      { name: '/scan-target/bad.property.test.js', status: 'failed', message: 'SyntaxError: Unexpected token', assertionResults: [] },
    ] });
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('bad.property.test.js');
    expect(classify(r)).toBe('gap');
  });

  it('results with no test count are errored', async () => {
    jestWrites({ testResults: [] });
    const r = await run();
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('positive control: a failing property -> its FASTCHECK-COUNTEREXAMPLE finding, covered', async () => {
    jestWrites({ numTotalTests: 2, numPassedTests: 1, numFailedTests: 1, numTotalTestSuites: 1, testResults: [
      { ...passing, status: 'failed', assertionResults: [...passing.assertionResults,
        { fullName: 'reverse twice', title: 'reverse twice', status: 'failed', ancestorTitles: [], failureMessages: ['Property failed after 1 tests\nCounterexample: [[1,2]]'] }] },
    ] });
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['Property test failure: reverse twice']);
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('allure', () => {
  function allureSummary(summary: string) {
    // `allure generate <dir> -o <reportDir>` writes the widgets the adapter then reads in-process.
    onExecFile = (file, args) => {
      if (file === 'find' && args[0] === '/scan-target') return { stdout: '/scan-target/allure-results\n' };
      if (file === 'allure' && args[0] === 'generate') {
        const reportDir = args[args.indexOf('-o') + 1];
        virtualFiles.set(`${reportDir}/widgets/summary.json`, summary);
        virtualFiles.set(`${reportDir}/widgets/flaky.json`, '[]');
        virtualFiles.set(`${reportDir}/widgets/duration.json`, '[]');
      }
      return undefined;
    };
  }
  async function run() { const { runAllure } = await import('./allure.js'); return runAllure(job); }

  it('a summary over 0 tests is analysis_incomplete, not clean', async () => {
    allureSummary(JSON.stringify({ statistic: { failed: 0, broken: 0, skipped: 0, passed: 0, unknown: 0, total: 0 }, time: {} }));
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('positive control: 1 failed of 10 -> the ALLURE-FAILURES finding as before', async () => {
    allureSummary(JSON.stringify({ statistic: { failed: 1, broken: 0, skipped: 0, passed: 9, unknown: 0, total: 10 }, time: { duration: 5 } }));
    const r = await run();
    expect(r.findings.map((f) => `${f.ruleId} ${f.severity}`)).toEqual(['ALLURE-FAILURES medium']);
    expect(classify(r)).toBe('covered');
  });
});
