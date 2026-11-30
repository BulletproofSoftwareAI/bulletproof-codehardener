/**
 * Five adapters reported a CLEAN, covered result with 0 findings
 * when their tool did not run or could not analyse its input. Each case below
 * feeds the adapter the REAL output its tool produced for that failure, captured
 * 2026-10-29 inside the scanner images (`--network none`):
 *   bandit-parse-error.json      bandit: the only bad .py in `errors[]`
 *   pmd-processing-error.json    PMD: ParseException in `processingErrors`
 *   checkov-parsing-error.json   checkov 3.4.0: `summary.parsing_errors: 1`
 *   knip-offline.stderr          `npx --yes knip` offline: EAI_AGAIN
 *   pw-pinned-launch-failure.out pinned runner: browserType.launch, the
 *                                headless shell does not exist
 * and asserts the result is a loud gap -- never `covered` with 0 findings.
 */
import { describe, it, expect, vi, beforeAll, beforeEach, afterAll } from 'vitest';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { __testOnly } from './spawn/chokepoint.js';

const FX = path.join(__dirname, '__fixtures__', 'tool-errors');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** Per-test answer for the tool's own command: [matcher, stdout, stderr]. */
let toolReply: { match: string; stdout: string; stderr: string } = { match: '', stdout: '', stderr: '' };
/** The summary c8 "writes" into its --reports-dir when its command runs. */
let c8SummaryOnRun: string | null = null;

vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...actual,
  // Argv calls (the `find` gates, bandit and pmd themselves): same answers the
  // shell strings got, matched on the argv joined with spaces.
  execFile: vi.fn((file: string, args: readonly string[], opts: unknown, cb: Function) => {
    const argv = [file, ...args].join(' ');
    if (toolReply.match && argv.includes(toolReply.match)) { cb(null, toolReply.stdout, toolReply.stderr); return; }
    // The file walk of the target (scan-target-files.ts), which the bandit, PMD and checkov gates read:
    // one file of each kind they look for.
    if (file === 'find') { cb(null, '/scan-target/found\n/scan-target/bandit/bad.py\n/scan-target/pmd/Bad.java\n/scan-target/checkov/main.tf\n', ''); return; }
    return (actual.execFile as Function)(file, args, opts, cb);
  }),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    let out = { stdout: '', stderr: '' };
    const rd = cmd.match(/--reports-dir (\S+)/);
    if (rd && c8SummaryOnRun !== null) virtualFiles.set(`${rd[1]}/coverage-summary.json`, c8SummaryOnRun);
    if (toolReply.match && cmd.includes(toolReply.match)) out = { stdout: toolReply.stdout, stderr: toolReply.stderr };
    else if (cmd.startsWith('find ')) out = { stdout: '/scan-target/found\n', stderr: '' };
    else if (cmd.includes('exists')) out = { stdout: 'exists\n', stderr: '' };
    if (callback) callback(null, out);
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  });
});

// knip/c8 applicability checks need /scan-target/package.json to "exist"; c8
// reads its summary from a fixed path. Both are served from this table.
const virtualFiles = new Map<string, string>();
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => p === '/scan-target/package.json' || p === '/opt/scanner-tools/node_modules/.bin/playwright' || virtualFiles.has(p) || actual.existsSync(p),
    readFileSync: ((p: string, ...rest: unknown[]) =>
      virtualFiles.has(p) ? virtualFiles.get(p) : (actual.readFileSync as Function)(p, ...rest)) as typeof actual.readFileSync,
    // playwright's config probe (testFile) is in-process now; the shell `test -f` used to answer "exists".
    statSync: ((p: string, ...rest: unknown[]) =>
      p === '/scan-target/playwright.config.ts'
        ? { isFile: () => true, isDirectory: () => false }
        : (actual.statSync as Function)(p, ...rest)) as typeof actual.statSync,
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;

/** What the pipeline would record: the non-vacuity gate, then the coverage classifier. */
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

let savedPath: string | undefined;
let savedBrowsers: string | undefined;
let fakeBin = '';
beforeAll(() => {
  savedPath = process.env.PATH;
  savedBrowsers = process.env.PLAYWRIGHT_BROWSERS_PATH;
  // checkov is extended-image-only; its gate probes PATH for the executable.
  fakeBin = mkdtempSync(path.join(tmpdir(), 'tool-errors-bin-'));
  writeFileSync(path.join(fakeBin, 'checkov'), '#!/bin/sh\nexit 0\n');
  chmodSync(path.join(fakeBin, 'checkov'), 0o755);
  process.env.PATH = `${fakeBin}:${savedPath}`;
  __testOnly.trustTestDir(fakeBin); // fixture dir: exempt from the chokepoint's writable-root rule
});
afterAll(() => {
  process.env.PATH = savedPath;
  if (savedBrowsers === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
  else process.env.PLAYWRIGHT_BROWSERS_PATH = savedBrowsers;
});
beforeEach(() => { toolReply = { match: '', stdout: '', stderr: '' }; });

describe('analysis_incomplete: the tool ran but could not analyse part of the input', () => {
  it('bandit errors[] -> gap, keeps the findings it produced', async () => {
    toolReply = { match: 'bandit -r', stdout: fx('bandit-parse-error.json'), stderr: '' };
    const { runBandit } = await import('./bandit.js');
    const r = await runBandit(job);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/bandit reported 1 file\(s\) it could not parse/);
    expect(r.skipHint).toContain('bandit/bad.py');
    expect(r.findings.length).toBeGreaterThan(0);
    expect(classify(r).classification).toBe('gap');
  });

  it('PMD processingErrors -> gap, not covered/0', async () => {
    toolReply = { match: 'pmd check', stdout: fx('pmd-processing-error.json'), stderr: '' };
    const { runPMD } = await import('./pmd.js');
    const r = await runPMD(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/PMD reported 1 file\(s\) it could not process.*ParseException/);
    expect(classify(r).classification).toBe('gap');
  });

  it('checkov summary.parsing_errors -> gap, not covered/0', async () => {
    toolReply = { match: 'checkov -d', stdout: fx('checkov-parsing-error.json'), stderr: '' };
    const { runCheckov } = await import('./checkov.js');
    const r = await runCheckov(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/checkov reported 1 file\(s\) with parsing errors/);
    expect(classify(r).classification).toBe('gap');
  });
});

describe('the tool did not run', () => {
  it('knip fetched offline (EAI_AGAIN) -> tool_unavailable_offline gap', async () => {
    toolReply = { match: 'npx --yes knip', stdout: '', stderr: fx('knip-offline.stderr') };
    const { runKnip } = await import('./knip.js');
    const r = await runKnip(job);
    expect(r.skipReason).toBe('tool_unavailable_offline');
    expect(r.skipHint).toContain('EAI_AGAIN');
    expect(classify(r)).toEqual({ classification: 'gap', reason: 'tool_unavailable_offline' });
  });

  it('knip with no report and no network error -> errored, never covered', async () => {
    toolReply = { match: 'npx --yes knip', stdout: '', stderr: 'Error: something else broke' };
    const { runKnip } = await import('./knip.js');
    const r = await runKnip(job);
    expect(r.success).toBe(false);
    expect(classify(r).classification).toBe('errored');
  });

  it('c8 whose `npx jest` could not be fetched offline (real summary: total only, 0 lines) -> gap', async () => {
    c8SummaryOnRun = fx('c8-offline-summary.json');
    toolReply = { match: 'npx --yes c8', stdout: '', stderr: fx('c8-offline.stderr') };
    try {
      const { runC8 } = await import('./c8.js');
      const r = await runC8(job);
      expect(r.findings).toHaveLength(0);
      expect(r.skipReason).toBe('tool_unavailable_offline');
      expect(r.skipHint).toContain('EAI_AGAIN');
      expect(classify(r).classification).toBe('gap');
    } finally {
      virtualFiles.clear();
      c8SummaryOnRun = null;
    }
  });

  it('playwright with no browser installed -> tool_not_installed before running', async () => {
    process.env.PLAYWRIGHT_BROWSERS_PATH = mkdtempSync(path.join(tmpdir(), 'pw-none-'));
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toMatch(/No usable Playwright browser/);
    expect(classify(r).classification).toBe('gap');
  });

  it('playwright whose browser cannot launch (real output) -> tool_not_installed', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'pw-some-'));
    mkdirSync(path.join(root, 'chromium_headless_shell-1248'));
    process.env.PLAYWRIGHT_BROWSERS_PATH = root;
    const out = fx('pw-pinned-launch-failure.out'); // captured from the CURRENT image (pinned runner)
    toolReply = { match: 'playwright', stdout: out, stderr: '' };
    const { runPlaywright } = await import('./playwright.js');
    const r = await runPlaywright(job);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(r.skipHint).toContain("Executable doesn't exist");
    expect(classify(r).classification).toBe('gap');
  });
});
