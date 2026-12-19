/**
 * Playwright's JSON report, read back after the run: a report that cannot be read is never a
 * clean pass.
 *
 * The adapter runs `playwright test --reporter=json 2>&1 | tee <file>` and then reads <file> back
 * through the same shell path (the step may run in the repo-runner). The read was
 * `cat <file> 2>/dev/null || echo "{}"`: a missing or unreadable file became `{}`, the parser
 * skipped `{}`, and the run returned success with 0 findings, a clean pass for a report that never
 * existed. Output that was not JSON was a clean pass too.
 *
 * Measured 2026-12-19 with @playwright/test 1.63.0, `playwright test --reporter=json 2>&1 | tee`,
 * in a project whose global setup prints one line and emits a Node warning, with one passing and
 * one failing test (no browser needed): the tee'd file starts with the setup's line and Node's
 * warning, then the report, so `JSON.parse` of the whole file fails. The file is
 * `__fixtures__/tool-errors/pw-report-after-setup-output.out` (paths rewritten to /scan-target).
 * What the tests themselves print is kept inside the report, not in that output.
 *
 * The shell steps are answered by a mock of `child_process.exec` (execShell's `/bin/sh -c`);
 * results are classified with the real pipeline functions.
 */
import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const REAL = readFileSync(path.join(__dirname, '__fixtures__', 'tool-errors', 'pw-report-after-setup-output.out'), 'utf8');
/** The same report without the setup's output in front of it. */
const REPORT_ONLY = REAL.slice(REAL.indexOf('{'));

interface Reply { stdout?: string; stderr?: string; code?: number }
/** What the run (`playwright test ...`) prints, and what the read-back (`cat <file>`) answers. */
const world = vi.hoisted(() => ({ run: {} as Reply, read: {} as Reply, shell: [] as string[] }));

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    world.shell.push(cmd);
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    const r = cmd.includes('playwright test') ? world.run : cmd.startsWith('cat ') ? world.read : {};
    if (r.code) callback(Object.assign(new Error(`exit ${r.code}`), { code: r.code, stdout: r.stdout ?? '', stderr: r.stderr ?? '' }));
    else callback(null, { stdout: r.stdout ?? '', stderr: r.stderr ?? '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  // The test-file probe (`find`, argv).
  execFile: vi.fn((file: string, _args: readonly string[], _opts: unknown, cb: Function) => {
    if (file === 'find') cb(null, '/scan-target/tests/a.spec.js\n', '');
    else cb(Object.assign(new Error(`spawn ${file} ENOENT`), { code: 'ENOENT' }), '', '');
  }),
}));

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => p === '/opt/scanner-tools/node_modules/.bin/playwright' || actual.existsSync(p),
    statSync: ((p: string, ...rest: unknown[]) => (p === '/scan-target/playwright.config.ts'
      ? { isFile: () => true, isDirectory: () => false }
      : (actual.statSync as Function)(p, ...rest))) as typeof actual.statSync,
  };
});

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
async function run() {
  const { runPlaywright } = await import('./playwright.js');
  return runPlaywright(job);
}

const savedBrowsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
afterAll(() => {
  if (savedBrowsers === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
  else process.env.PLAYWRIGHT_BROWSERS_PATH = savedBrowsers;
});
beforeEach(() => {
  const root = mkdtempSync(path.join(tmpdir(), 'pw-no-report-'));
  mkdirSync(path.join(root, 'chromium_headless_shell-1243'));
  process.env.PLAYWRIGHT_BROWSERS_PATH = root;
  world.run = { stdout: REAL };
  world.read = {};
  world.shell.length = 0;
});

describe('playwright: the tests ran, but the report cannot be read back', () => {
  const unreadable: Array<[string, Reply]> = [
    ['the read fails (no such file)', { code: 1, stderr: 'cat: /tmp/playwright-results-1.json: No such file or directory\n' }],
    ['the read returns nothing', { stdout: '' }],
    ['the read returns `{}`', { stdout: '{}\n' }],
    ['the read returns text that is not JSON', { stdout: 'Global setup: seeding the test database\n' }],
    ['the read returns JSON that is not a Playwright report', { stdout: '{"ok":true}\n' }],
  ];
  for (const [label, read] of unreadable) {
    it(`${label} -> errored, never success with 0 findings`, async () => {
      world.read = read;
      const r = await run();
      expect(r.success && r.findings.length === 0).toBe(false);
      expect(r.success).toBe(false);
      expect(r.error).toContain('no readable JSON report');
      expect(classify(r)).toBe('errored');
    });
  }

  it('the cat error is quoted in the result', async () => {
    world.read = { code: 1, stderr: 'cat: /tmp/playwright-results-1.json: Permission denied\n' };
    const r = await run();
    expect(r.error).toContain('Permission denied');
  });

  it('the read-back is a plain `cat` of the report file: no `2>/dev/null`, no `|| echo`', async () => {
    world.read = { stdout: REAL };
    await run();
    const read = world.shell.find((c) => c.startsWith('cat ')) ?? '';
    expect(read).toMatch(/^cat \S+playwright-results-\d+\.json$/);
  });
});

describe('playwright: a readable report still gives its findings (positive controls)', () => {
  it('real report with one failing test, setup output in front of it -> one PLAYWRIGHT-FAIL finding, covered', async () => {
    world.read = { stdout: REAL };
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    const fails = r.findings.filter((f) => f.ruleId === 'PLAYWRIGHT-FAIL');
    expect(fails).toHaveLength(1);
    expect(fails[0].title).toBe('Playwright: Test Failed - fails');
    expect(fails[0].lineNumber).toBe(3);
    expect(classify(r)).toBe('covered');
  });

  it('the same report alone -> one PLAYWRIGHT-FAIL finding, covered', async () => {
    world.run = { stdout: REPORT_ONLY };
    world.read = { stdout: REPORT_ONLY };
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings.filter((f) => f.ruleId === 'PLAYWRIGHT-FAIL')).toHaveLength(1);
    expect(classify(r)).toBe('covered');
  });
});

describe('playwright: a report with zero tests (the existing rule in playwrightRunGap)', () => {
  it('stats with 0 expected, unexpected and flaky -> analysis_incomplete, not a clean pass', async () => {
    const zero = JSON.stringify({ config: {}, suites: [], errors: [], stats: { startTime: '', duration: 1, expected: 0, unexpected: 0, flaky: 0, skipped: 0 } });
    world.run = { stdout: zero };
    world.read = { stdout: zero };
    const r = await run();
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('ran 0 test(s)');
    expect(classify(r)).toBe('gap');
  });
});
