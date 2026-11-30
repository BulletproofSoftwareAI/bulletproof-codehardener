/**
 * oxlint: the JS/TS gate looks at every depth, and what oxlint leaves out is in the result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (oxlint 1.78.0, `--network none`):
 *  - a target whose only JS file is a/b/c/d/deep.js: the old gate
 *    (`find /scan-target -maxdepth 4 ( -name '*.js' -o ... ) ...`) printed nothing, so
 *    oxlint was skipped as `no_matching_files`, while `oxlint -c <empty> --disable-nested-config
 *    --format json .` reports no-unused-vars and no-debugger there (number_of_files 1);
 *  - `oxlint .` lints .mjs, .cjs, .mts, .cts and .vue files, and node_modules/, dist/,
 *    .next/, build/, vendor/ and hidden directories; it leaves out what .gitignore names,
 *    with or without a .git (12 of 13 files linted in both cases), and `--no-ignore`
 *    does not change that;
 *  - its report says `number_of_rules: 96`; `oxlint --rules` ends with "Total: 849";
 *  - the parser kept the first 200 diagnostics and said nothing of the rest.
 * The report below has the shape oxlint 1.78 printed; the file walk is served
 * by a `find` double that honours `-maxdepth`.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';

let files: string[] = [];
let report: object = {};
/** oxlint's stdout as text, when a test needs more than a JSON object (null = `report`). */
let rawReport: string | null = null;
let walkKilled = false;
let rulesOut = 'Default: 111\nTotal: 849\n';
const calls: Array<{ file: string; args: readonly string[] }> = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    calls.push({ file, args });
    if (file === 'find') {
      if (walkKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      cb(null, files.filter((f) => f.split('/').length <= max).map((f) => `/scan-target/${f}\n`).join(''), '');
    } else if (file === 'oxlint' && args.includes('--rules')) {
      cb(null, rulesOut, '');
    } else if (file === 'oxlint') {
      cb(null, rawReport ?? JSON.stringify(report), '');
    } else cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runOxlint, OXLINT_MAX_FINDINGS } = await import('./oxlint.js');
const job = {} as ScanJobData;
const lintRuns = () => calls.filter((c) => c.file === 'oxlint' && c.args.includes('--format')).length;
const diag = (n: number) => ({
  message: "Variable 'a' is declared but never used. Unused variables should start with a '_'.",
  code: 'eslint(no-unused-vars)', severity: 'warning',
  url: 'https://oxc.rs/docs/guide/usage/linter/rules/eslint/no-unused-vars.html',
  help: 'Consider removing this declaration.', filename: 'a/b/c/d/deep.js',
  labels: [{ label: "'a' is declared here", span: { offset: 14, length: 1, line: n, column: 5 } }],
});
const reportOf = (n: number) => ({ diagnostics: Array.from({ length: n }, (_, i) => diag(i + 1)), number_of_files: 1, number_of_rules: 96, threads_count: 12, start_time: 0.43 });

// The default run (no opt-in to run repository code): oxlint gets the run's own empty config.
const optIn = process.env.CODEHARDENER_RUN_REPO_CODE;
afterEach(() => { process.env.CODEHARDENER_RUN_REPO_CODE = optIn; });

beforeEach(() => {
  delete process.env.CODEHARDENER_RUN_REPO_CODE;
  calls.length = 0;
  walkKilled = false;
  rulesOut = 'Default: 111\nTotal: 849\n';
  files = ['a/b/c/d/deep.js'];
  report = reportOf(1);
  rawReport = null;
});

describe('oxlint: the gate looks at every depth', () => {
  it('a project whose only JS file is five levels down is linted, not skipped', async () => {
    const r = await runOxlint(job);
    expect(r.skipped).toBeUndefined();
    expect(r.success).toBe(true);
    expect(lintRuns()).toBe(1);
    expect(r.findings).toHaveLength(1);
  });

  it('a project with only .mjs/.vue source is linted (oxlint lints them; the old gate did not look for them)', async () => {
    files = ['src/x.mjs', 'src/c.vue'];
    const r = await runOxlint(job);
    expect(r.skipReason).toBeUndefined();
    expect(lintRuns()).toBe(1);
  });

  it('no JS/TS file: skipped as no_matching_files (control)', async () => {
    files = ['main.py', 'README.md'];
    const r = await runOxlint(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(lintRuns()).toBe(0);
  });

  it('a file walk that failed: failed, oxlint not run, never no_matching_files', async () => {
    walkKilled = true;
    const r = await runOxlint(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(r.error).toMatch(/file walk of the scan target failed/);
    expect(lintRuns()).toBe(0);
  });
});

describe('oxlint: what it leaves out is in the result', () => {
  it('diagnostics past the cap are counted as left out', async () => {
    report = reportOf(OXLINT_MAX_FINDINGS + 3);
    const r = await runOxlint(job);
    expect(r.findings).toHaveLength(OXLINT_MAX_FINDINGS);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'oxlint.result-cap')).toMatchObject({ count: 3, unit: 'findings' });
  });

  it('a cap that did not bite is not listed', async () => {
    const r = await runOxlint(job);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'oxlint.result-cap')).toBeUndefined();
  });

  it('the rules outside the default set are counted from oxlint\'s own numbers', async () => {
    const r = await runOxlint(job);
    const e = r.evidence?.leftOut?.find((x) => x.rule === 'oxlint.default-rule-set');
    expect(e).toMatchObject({ count: 849 - 96, unit: 'rules' });
    expect(e?.what).toMatch(/it ran 96 of the 849 rules/);
    // the count run carries the same private config (the chokepoint refuses oxlint without it)
    const rulesCall = calls.find((c) => c.file === 'oxlint' && c.args.includes('--rules'));
    expect(rulesCall?.args).toContain('--disable-nested-config');
  });

  it('oxlint --rules says no total: the rule set is listed as not counted', async () => {
    rulesOut = '';
    const r = await runOxlint(job);
    expect(r.evidence?.leftOut?.find((x) => x.rule === 'oxlint.default-rule-set')?.count).toBeNull();
  });

  it('the repository oxlint config files that were not loaded are counted', async () => {
    files = ['a/b/c/d/deep.js', '.oxlintrc.json', 'packages/x/.oxlintrc.json'];
    const r = await runOxlint(job);
    expect(r.evidence?.leftOut?.find((x) => x.rule === 'oxlint.repo-config-not-loaded'))
      .toMatchObject({ count: 2, unit: 'files', examples: ['.oxlintrc.json', 'packages/x/.oxlintrc.json'] });
  });

  it('.gitignore is listed, not counted', async () => {
    const r = await runOxlint(job);
    expect(r.evidence?.leftOut?.find((x) => x.rule === 'oxlint.gitignore')).toMatchObject({ count: null, unit: 'files' });
  });

  it('no longer claims the performance and suspicious categories it does not run', async () => {
    const r = await runOxlint(job);
    expect(r.evidence?.checksPerformed?.join(' ')).not.toMatch(/Performance|Suspicious/);
  });

  it('with the opt-in the repository configuration is in force: neither the default rule set nor the config files are listed', async () => {
    process.env.CODEHARDENER_RUN_REPO_CODE = '1';
    files = ['a/b/c/d/deep.js', '.oxlintrc.json'];
    const r = await runOxlint(job);
    const rules = (r.evidence?.leftOut ?? []).map((e) => e.rule);
    expect(rules).not.toContain('oxlint.default-rule-set');
    expect(rules).not.toContain('oxlint.repo-config-not-loaded');
    expect(calls.some((c) => c.file === 'oxlint' && c.args.includes('--rules'))).toBe(false);
  });
});

describe('oxlint: no file linted (measured 2026-11-16, oxlint 1.78 on bulletproof-conductor-kernel)', () => {
  // Its only JS file is in its own .oxlintrc.json `ignorePatterns`. The fixture is oxlint's stdout:
  // the sentence "No files found to lint. ..." and then the JSON report. The scan recorded a failed
  // scanner: "oxlint output is not a JSON report with a diagnostics list, so the result cannot be read".
  const measured = readFileSync(path.join(__dirname, '__fixtures__', 'oxlint', 'no-files-to-lint.stdout'), 'utf8');

  it('the sentence before the report is set aside: incomplete (number_of_files 0), not a failed scanner', async () => {
    process.env.CODEHARDENER_RUN_REPO_CODE = '1';
    files = ['scripts/lib/code-mode-template.js', '.oxlintrc.json'];
    rawReport = measured;
    expect(measured.startsWith('No files found to lint. Please check your paths and ignore patterns.\n{')).toBe(true);
    const r = await runOxlint(job);
    expect(r.error).toBeUndefined();
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('oxlint reported number_of_files: 0, so no JS/TS file was linted');
  });

  it('any other text before the report is still unreadable (control)', async () => {
    rawReport = `Something else went wrong.\n${JSON.stringify(reportOf(1))}`;
    const r = await runOxlint(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('so the result cannot be read');
  });
});
