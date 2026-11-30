/**
 * Playwright launch failures, empty suites, and the jest/stryker report readers.
 * Fixtures are REAL outputs captured 2026-10-29 in the scanner image
 * (`__fixtures__/tool-errors/`):
 *   pw-pinned-launch-failure.out  pinned runner 1.63.0, browser dir present but no executable
 *   pw-pinned-no-tests.out        pinned runner, a suite with no tests ("No tests found")
 *   jest-real-report.json      `npx --yes jest --json` on a project with 2 passing, 1 failing test
 *   stryker-real-mutation.json the fixed stryker.ts command: 8 mutants, 3 killed, 5 survived
 *   stryker-old-option.log     the OLD command: "unknown option '--jsonReporter.fileName'"
 * Captured 2026-11-16 in the scanner image (0.2.2) on bulletproof-agentic-data-plane:
 *   jest-coverage-threshold-crash.stderr  the end of jest's stderr: 78 tests passed, then the coverage threshold check threw
 *   stryker-typescript-not-found.{stdout,stderr}  Stryker run from npx's cache in a TypeScript project: it cannot import `typescript`
 *   stryker-stopped-at-limit.stdout       Stryker installed in the project, stopped at 300 s with 3869 mutants to test
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'tool-errors');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

const execCalls: string[] = [];
let toolReply: { match: string; stdout: string; stderr: string } = { match: '', stdout: '', stderr: '' };
let hasTestFiles = true;
/** Report the tool "writes" when its command runs (null = the tool writes nothing). */
let jestReportOnRun: string | null = null;
let strykerReportOnRun: string | null = null;
/** What `npm install` prints when it fails (null = it succeeds). */
let npmInstallFails: string | null = null;
/** What Stryker had printed when its run is stopped at the time limit (null = it is not stopped). */
let strykerStoppedAfter: string | null = null;
/** The time limit each `npm install` step was started with, in call order. */
const npmInstallTimeouts: Array<number | undefined> = [];
vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...actual,
  // Argv calls (playwright's `find` probe, its `node -e` smoke step), recorded
  // in execCalls as the argv joined with spaces.
  execFile: vi.fn((file: string, args: readonly string[], opts: unknown, cb: Function) => {
    const argv = [file, ...args].join(' ');
    execCalls.push(argv);
    if (toolReply.match && argv.includes(toolReply.match)) { cb(null, toolReply.stdout, toolReply.stderr); return; }
    if (argv.includes('vitest.config')) { cb(null, '', ''); return; } // jest/stryker: not a vitest project
    if (file === 'find') { cb(null, hasTestFiles ? '/scan-target/tests/home.spec.js\n' : '', ''); return; }
    return (actual.execFile as Function)(file, args, opts, cb);
  }),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    execCalls.push(cmd);
    if (cmd.includes('npm install')) npmInstallTimeouts.push((opts as { timeout?: number } | undefined)?.timeout);
    const outFile = cmd.match(/--outputFile=(\S+)/);
    if (cmd.includes('npx --yes jest') && outFile && jestReportOnRun !== null) virtualFiles.set(outFile[1], jestReportOnRun);
    if (cmd.includes('@stryker-mutator/core run') && strykerReportOnRun !== null) {
      virtualFiles.set('/scan-target/reports/mutation/mutation.json', strykerReportOnRun);
    }
    const callback = typeof opts === 'function' ? opts : cb;
    if (npmInstallFails !== null && cmd.includes('npm install')) {
      if (callback) callback(Object.assign(new Error('exit 1'), { code: 1 }), { stdout: npmInstallFails, stderr: '' });
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }
    if (strykerStoppedAfter !== null && cmd.includes('@stryker-mutator/core run')) {
      if (callback) callback(Object.assign(new Error('stopped'), { killed: true, signal: 'SIGTERM' }), { stdout: strykerStoppedAfter, stderr: '' });
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }
    let out = { stdout: '', stderr: '' };
    if (toolReply.match && cmd.includes(toolReply.match)) out = { stdout: toolReply.stdout, stderr: toolReply.stderr };
    else if (cmd.includes('vitest.config')) out = { stdout: '', stderr: '' };
    else if (cmd.startsWith('find ')) out = { stdout: hasTestFiles ? '/scan-target/tests/home.spec.js\n' : '', stderr: '' };
    else if (cmd.includes('exists')) out = { stdout: hasTestFiles ? 'exists\n' : '', stderr: '' };
    if (callback) callback(null, out);
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  // jest/stryker test-file probe (`find` with an argument array).
  execFileSync: vi.fn(() => (hasTestFiles ? '/scan-target/src/sum.test.js\n' : '')),
  });
});

const virtualFiles = new Map<string, string>();
const virtualMtime = new Map<string, number>();
const renamed: string[] = [];
let pinnedBinPresent = true;
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => {
      if (p === '/opt/scanner-tools/node_modules/.bin/playwright') return pinnedBinPresent;
      return virtualFiles.has(p) || actual.existsSync(p);
    },
    // playwright's config probe (testFile) is in-process now; the shell `test -f` answered "exists" when hasTestFiles.
    statSync: ((p: string, ...rest: unknown[]) => (p === '/scan-target/playwright.config.ts'
      ? (hasTestFiles ? { isFile: () => true, isDirectory: () => false } : (() => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); })())
      : (actual.statSync as Function)(p, ...rest))) as typeof actual.statSync,
    lstatSync: ((p: string, ...rest: unknown[]) => (virtualFiles.has(p)
      ? { isFile: () => true, mtimeMs: virtualMtime.get(p) ?? Date.now() }
      : (actual.lstatSync as Function)(p, ...rest))) as typeof actual.lstatSync,
    renameSync: ((from: string, to: string) => {
      if (virtualFiles.has(from)) { renamed.push(from); virtualFiles.delete(from); return; }
      return actual.renameSync(from, to);
    }) as typeof actual.renameSync,
    readFileSync: ((p: string, ...rest: unknown[]) =>
      virtualFiles.has(p) ? virtualFiles.get(p) : (actual.readFileSync as Function)(p, ...rest)) as typeof actual.readFileSync,
  };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) =>
      virtualFiles.has(p) ? virtualFiles.get(p) : (actual.readFile as Function)(p, ...rest)) as typeof actual.readFile,
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

const savedBrowsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
function browsers(present: boolean) {
  const root = mkdtempSync(path.join(tmpdir(), 'pw-'));
  if (present) mkdirSync(path.join(root, 'chromium_headless_shell-1243'));
  process.env.PLAYWRIGHT_BROWSERS_PATH = root;
}
afterAll(() => {
  if (savedBrowsers === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
  else process.env.PLAYWRIGHT_BROWSERS_PATH = savedBrowsers;
});
beforeEach(() => {
  toolReply = { match: '', stdout: '', stderr: '' };
  execCalls.length = 0; hasTestFiles = true; pinnedBinPresent = true; virtualFiles.clear();
  virtualMtime.clear(); renamed.length = 0; jestReportOnRun = null; strykerReportOnRun = null; npmInstallFails = null; strykerStoppedAfter = null;
});

describe('playwright: every mode is loud when the tests did not run', () => {
  it('smoke path (targetUrl, no tests), no browser -> tool_not_installed, no fabricated finding', async () => {
    browsers(false); hasTestFiles = false;
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright({ ...job, targetUrl: 'http://127.0.0.1:9/' } as ScanJobData);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('gap');
    expect(execCalls.some((c) => c.includes('node -e'))).toBe(false);
  });

  it('browser dir present, real launch failure from the pinned runner -> tool_not_installed', async () => {
    browsers(true);
    toolReply = { match: 'playwright test', stdout: fx('pw-pinned-launch-failure.out'), stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain("Executable doesn't exist");
    expect(classify(r).classification).toBe('gap');
  });

  it('the runner is the pinned binary, never an npx download', async () => {
    browsers(true);
    toolReply = { match: 'playwright test', stdout: fx('pw-pinned-launch-failure.out'), stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    await runPlaywright(job);
    const run = execCalls.find((c) => c.includes('playwright test')) ?? '';
    expect(run).toContain('/opt/scanner-tools/node_modules/.bin/playwright test');
    expect(run).not.toMatch(/npx/);
  });

  it('real "No tests found" (0 tests, top-level error) -> analysis_incomplete', async () => {
    browsers(true);
    toolReply = { match: 'playwright test', stdout: fx('pw-pinned-no-tests.out'), stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('No tests found');
    expect(classify(r).classification).toBe('gap');
  });

  it('no JSON report with a registry failure -> tool_unavailable_offline', async () => {
    browsers(true);
    toolReply = { match: 'playwright test', stdout: fx('knip-offline.stderr'), stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipReason).toBe('tool_unavailable_offline');
  });

  it('pinned runner missing -> tool_not_installed', async () => {
    browsers(true); pinnedBinPresent = false;
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain('pinned Playwright runner');
  });
});

describe('jest and stryker produce results when their tool runs (positive controls)', () => {
  it('jest reads assertionResults from the real report: 1 failing test -> 1 JEST-FAIL finding, success', async () => {
    virtualFiles.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0' } }));
    jestReportOnRun = fx('jest-real-report.json');
    const { runJest } = await import('./jest.js');
    const r = await runJest(job);
    expect(r.error).toBeUndefined();
    expect(r.success).toBe(true);
    expect(r.findings.filter((f) => f.ruleId === 'JEST-FAIL')).toHaveLength(1);
    expect(execCalls.some((c) => c.includes('npm install --include=dev'))).toBe(true);
  });

  it('stryker parses the real report from reports/mutation/mutation.json, and no longer passes the rejected option', async () => {
    expect(fx('stryker-old-option.log')).toContain("unknown option '--jsonReporter.fileName'");
    virtualFiles.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0', '@stryker-mutator/core': '9.0.0' } }));
    strykerReportOnRun = fx('stryker-real-mutation.json');
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(r.error).toBeUndefined();
    expect(r.success).toBe(true);
    expect(r.findings.length).toBeGreaterThan(0);
    const run = execCalls.find((c) => c.includes('@stryker-mutator/core run')) ?? '';
    expect(run).not.toContain('--jsonReporter.fileName');
    expect(execCalls.some((c) => c.includes('npm install --include=dev'))).toBe(true);
  });
});

describe('jest and stryker: the project\'s dependencies cannot be installed (measured 2026-11-16, bulletproof-agentic-data-plane)', () => {
  // The scan recorded "Command failed: cd /scan-target && npm install --include=dev 2>/dev/null" for
  // both. The log is npm's own output for the cause (node-gyp fetching the Node headers), from the image.
  const npmLog = readFileSync(path.join(__dirname, '__fixtures__', 'npm-install', 'node-gyp-headers-unreachable.log'), 'utf8');
  const pkg = JSON.stringify({ name: 't', dependencies: { 'better-sqlite3': '^13.0.1' }, devDependencies: { jest: '29.7.0', '@stryker-mutator/core': '9.0.0' } });

  it('jest: a failed result that quotes npm, never the bare shell text; jest is not started', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    npmInstallFails = npmLog;
    const { runJest } = await import('./jest.js');
    const r = await runJest(job);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/^npm install of the project's dependencies failed \(exit 1\), so its tests were NOT run\. npm reported: /);
    expect(r.error).toContain('path /scan-target/node_modules/better-sqlite3');
    expect(r.error).toContain('gyp http GET https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz');
    expect(r.error).not.toMatch(/Command failed|\/dev\/null/);
    expect(execCalls.some((c) => c.includes('npx --yes jest'))).toBe(false);
    expect(classify(r).classification).toBe('errored');
  });

  it('stryker: the same, and no mutation run', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    npmInstallFails = npmLog;
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/^npm install of the project's dependencies failed \(exit 1\), so mutation testing did NOT run\. npm reported: /);
    expect(r.error).toContain('gyp ERR! not ok');
    expect(execCalls.some((c) => c.includes('@stryker-mutator/core run'))).toBe(false);
  });

  it('the install step points node-gyp at the image\'s own Node headers and keeps npm\'s output', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    jestReportOnRun = fx('jest-real-report.json');
    const { runJest } = await import('./jest.js');
    await runJest(job);
    const install = execCalls.find((c) => c.includes('npm install --include=dev')) ?? '';
    expect(install).toContain('if [ -f "$ch_nd/include/node/node.h" ]; then npm_config_nodedir=$ch_nd; export npm_config_nodedir; fi');
    expect(install).toContain('npm install --include=dev 2>&1');
    expect(install).not.toContain('/dev/null');
  });
});

describe('jest: a run that writes no report says why (measured 2026-11-16, bulletproof-agentic-data-plane)', () => {
  // jest 29.7 with the project's `coverageThreshold` and `overrides.glob ^11`: 78 tests passed, then
  // the threshold check threw and no JSON report was written. The fixture is the end of jest's own
  // stderr for that run, from the scanner image under the repo-runner's conditions.
  const pkg = JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0' } });

  it('the error quotes jest\'s own error and the file that threw, not a fixed sentence', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    toolReply = { match: 'npx --yes jest', stdout: '', stderr: fx('jest-coverage-threshold-crash.stderr') };
    const { runJest } = await import('./jest.js');
    const r = await runJest(job);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/^Jest wrote no JSON report, so whether the project's tests pass is unknown\. Jest reported: /);
    expect(r.error).toContain("TypeError: Cannot read properties of undefined (reading 'sync')");
    expect(r.error).toContain('@jest/reporters/build/CoverageReporter.js:375:27');
    expect(r.error).not.toMatch(/ts-jest\[config\]|\u001b|Ensure jest is configured correctly/);
    expect(classify(r).classification).toBe('errored');
  });

  it('the run does not apply the project\'s coverage thresholds, and keeps jest\'s stderr', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    jestReportOnRun = fx('jest-real-report.json');
    const { runJest } = await import('./jest.js');
    await runJest(job);
    const run = execCalls.find((c) => c.includes('npx --yes jest')) ?? '';
    expect(run).toContain("--coverageThreshold='{}'");
    expect(run).not.toContain('/dev/null');
  });

  it('a run that printed nothing says so', async () => {
    virtualFiles.set('/scan-target/package.json', pkg);
    const { runJest } = await import('./jest.js');
    const r = await runJest(job);
    expect(r.success).toBe(false);
    expect(r.error).toBe("Jest wrote no JSON report, so whether the project's tests pass is unknown. Jest printed no error.");
  });
});

describe('stryker: it can load the project\'s TypeScript, and a run with no report says why (measured 2026-11-16, bulletproof-agentic-data-plane)', () => {
  const withoutStryker = JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0', typescript: '^5.7.0' } });
  const withStryker = JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0', '@stryker-mutator/core': '9.0.0' } });
  const installOf = () => execCalls.find((c) => c.includes('npm install --include=dev')) ?? '';

  it('a project that does not declare Stryker gets it installed into its copy, unsaved, in the one install that keeps devDependencies', async () => {
    virtualFiles.set('/scan-target/package.json', withoutStryker);
    strykerReportOnRun = fx('stryker-real-mutation.json');
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(r.success).toBe(true);
    expect(installOf()).toContain('npm install --include=dev --no-save @stryker-mutator/core 2>&1');
    expect(execCalls.filter((c) => c.includes('npm install'))).toHaveLength(1);
  });

  it('stryker allows its install 300 s (it carries Stryker too); jest keeps the shared 120 s', async () => {
    virtualFiles.set('/scan-target/package.json', withoutStryker);
    strykerReportOnRun = fx('stryker-real-mutation.json');
    npmInstallTimeouts.length = 0;
    const { runStryker } = await import('./stryker.js');
    await runStryker(job);
    expect(npmInstallTimeouts).toEqual([300_000]);
  });

  it('a project that declares Stryker installs its own version: nothing is added', async () => {
    virtualFiles.set('/scan-target/package.json', withStryker);
    strykerReportOnRun = fx('stryker-real-mutation.json');
    const { runStryker } = await import('./stryker.js');
    await runStryker(job);
    expect(installOf()).toContain('npm install --include=dev 2>&1');
    expect(installOf()).not.toContain('--no-save');
  });

  it('no report: the error quotes Stryker\'s own error, not a fixed sentence about a config file', async () => {
    virtualFiles.set('/scan-target/package.json', withoutStryker);
    toolReply = { match: '@stryker-mutator/core run', stdout: fx('stryker-typescript-not-found.stdout'), stderr: fx('stryker-typescript-not-found.stderr') };
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/^Stryker wrote no report, so there is no mutation score: the result is unknown\. Stryker reported: /);
    expect(r.error).toContain("Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'typescript' imported from");
    expect(r.error).not.toMatch(/\u001b|Ensure a stryker\.conf\.js|triggerUncaughtException/);
    expect(execCalls.find((c) => c.includes('@stryker-mutator/core run'))).not.toContain('/dev/null');
    expect(classify(r).classification).toBe('errored');
  });

  it('stopped at the time limit: says so, with the number of mutants, never the step\'s shell text', async () => {
    virtualFiles.set('/scan-target/package.json', withoutStryker);
    strykerStoppedAfter = fx('stryker-stopped-at-limit.stdout');
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toBe('Stryker did not finish within the 300 s this step allows and was stopped. '
      + 'It had 3869 mutant(s) in 59 source file(s) to test, and it runs the project\'s tests again for each one. '
      + 'Mutation testing did NOT complete, so there is no mutation score: the result is unknown.');
    expect(classify(r).classification).toBe('errored');
  });
});

describe('reports must come from THIS run', () => {
  const pkg = JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0' } });

  it('jest: two scans in sequence; the second writes no report -> loud error, never the first scan\'s results', async () => {
    const { runJest } = await import('./jest.js');
    virtualFiles.set('/scan-target/package.json', pkg);
    jestReportOnRun = fx('jest-real-report.json');
    const first = await runJest(job);
    expect(first.findings.filter((f) => f.ruleId === 'JEST-FAIL')).toHaveLength(1);
    const firstPath = execCalls.find((c) => c.includes('--outputFile='))!.match(/--outputFile=(\S+)/)![1];

    execCalls.length = 0;
    jestReportOnRun = null; // the second project's jest crashes before writing a report
    const second = await runJest(job);
    expect(second.success).toBe(false);
    expect(second.findings).toHaveLength(0);
    expect(classify(second).classification).toBe('errored');
    const secondPath = execCalls.find((c) => c.includes('--outputFile='))!.match(/--outputFile=(\S+)/)![1];
    expect(secondPath).not.toBe(firstPath);
    expect(firstPath.startsWith('/tmp/jest-results.json')).toBe(false);
  });

  it('stryker: a report committed in the repo, stryker writes nothing -> loud error, planted report moved aside', async () => {
    virtualFiles.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { jest: '29.7.0', '@stryker-mutator/core': '9.0.0' } }));
    virtualFiles.set('/scan-target/reports/mutation/mutation.json', fx('stryker-real-mutation.json'));
    strykerReportOnRun = null; // the project's tests fail Stryker's dry run: no report
    const { runStryker } = await import('./stryker.js');
    const r = await runStryker(job);
    expect(renamed).toContain('/scan-target/reports/mutation/mutation.json');
    expect(r.success).toBe(false);
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('errored');
  });

  it('stryker isFreshReport rejects a report older than the run, and a missing one', async () => {
    const { isFreshReport } = await import('./stryker.js');
    virtualFiles.set('/x/old.json', '{}'); virtualMtime.set('/x/old.json', Date.now() - 60_000);
    virtualFiles.set('/x/new.json', '{}'); virtualMtime.set('/x/new.json', Date.now());
    const since = Date.now() - 5_000;
    expect(isFreshReport('/x/old.json', since)).toBe(false);
    expect(isFreshReport('/x/new.json', since)).toBe(true);
    expect(isFreshReport('/x/missing.json', since)).toBe(false);
  });
});

describe('Playwright JSON statuses', () => {
  it('a nested suite with an "unexpected" test (result "failed") is a PLAYWRIGHT-FAIL finding, not clean', async () => {
    browsers(true);
    const report = {
      config: {}, errors: [], stats: { startTime: '', duration: 1, expected: 1, unexpected: 1, flaky: 0, skipped: 0 },
      suites: [{ title: 'home.spec.js', file: 'home.spec.js', specs: [], suites: [{ title: 'group', file: 'home.spec.js', specs: [
        { title: 'passes', ok: true, tests: [{ status: 'expected', results: [{ status: 'passed' }] }] },
        { title: 'fails', ok: false, tests: [{ status: 'unexpected', results: [{ status: 'failed', errors: [{ message: 'expected ok, got nope' }] }] }] },
      ] }] }],
    };
    // 'playwright' matches both the run and the adapter's read-back of its output file.
    toolReply = { match: 'playwright', stdout: JSON.stringify(report), stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipped).toBeFalsy();
    const fails = r.findings.filter((f) => f.ruleId === 'PLAYWRIGHT-FAIL');
    expect(fails).toHaveLength(1);
    expect(fails[0].description).toContain('expected ok, got nope');
  });
});

describe('Playwright smoke path never touches a shell', () => {
  it('parseHttpUrl accepts only http(s)', async () => {
    const { parseHttpUrl } = await import('./playwright.js');
    expect(parseHttpUrl('https://example.com/a')).toBe('https://example.com/a');
    expect(parseHttpUrl('file:///etc/passwd')).toBeNull();
    expect(parseHttpUrl('javascript:alert(1)')).toBeNull();
    expect(parseHttpUrl('not a url')).toBeNull();
  });

  it('the smoke script is constant: the URL is not part of its source', async () => {
    const { SMOKE_SCRIPT } = await import('./playwright.js');
    expect(SMOKE_SCRIPT).toContain('process.argv[1]');
    expect(SMOKE_SCRIPT).not.toMatch(/\$\{/);
  });

  it('browser dir present + smoke + unlaunchable browser -> tool_not_installed, no header finding', async () => {
    browsers(true); hasTestFiles = false;
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright({ ...job, targetUrl: 'http://127.0.0.1:9/' } as ScanJobData);
    // On the host the real node -e cannot launch a Playwright browser either.
    expect(['tool_not_installed', 'analysis_incomplete']).toContain(r.skipReason);
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('gap');
  });
});
