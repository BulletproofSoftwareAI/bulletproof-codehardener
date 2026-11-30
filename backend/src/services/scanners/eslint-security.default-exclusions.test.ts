/**
 * eslint-security: the pre-gate sees JS/TS at any depth, and what its defaults leave out is in the result.
 *
 * Measured 2026-11-15 in the scanner image (codehardener-scanner-extended:local, the image's ESLint and
 * plugins), the same `fs.readFileSync(p)` in a.js of several directories:
 *  - the 0.2.1 adapter with scanner-configs/eslint-security.json: 7 files linted, 2 findings (src/a.js,
 *    a/b/c/d/e/a.js); tests/a.js, src/__tests__/a.js, src/a.test.js and webpack.config.js were linted
 *    but the config's overrides switched detect-non-literal-fs-filename off there; src/dis.js carries
 *    `// eslint-disable-next-line ... -- reviewed`; sub/node_modules/ and dist/ were not linted.
 *  - A project whose only JS file is a/b/c/d/e/a.js: the 0.2.1 adapter (gate `find -maxdepth 4`)
 *    returned no_matching_files.
 *  - The adapter from this tree: 7 findings, 2 open, 4 marked eslint-security.config-override, 1
 *    eslint-security.disable-directive; on the deep project 1 finding. Without the config: 6 open, 1
 *    disable-directive.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, realpathSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import path from 'node:path';

vi.mock('../../utils/logger.js', () => ({ createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }) }));

const state = vi.hoisted(() => ({
  stdout: '' as string,
  ran: 0,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, _args: string[], opts: unknown, cb?: Function) => {
    const callback = (typeof opts === 'function' ? opts : cb) as Function;
    if (file === 'node') state.ran++;
    callback(null, file === 'node' ? state.stdout : '', '');
    return { on: vi.fn() };
  }),
}));
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runESLintSecurity, ESLINT_RUNNER } from './eslint-security.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [] } as unknown as ScanJobData;
const RULE = 'security/detect-non-literal-fs-filename';
const m = (extra: Record<string, unknown> = {}) => ({ ruleId: RULE, severity: 2, message: 'Found readFileSync from package "fs" with non literal argument at index 0', line: 2, column: 31, ...extra });
const file = (rel: string, messages: unknown[], suppressed: unknown[] = []) => ({ filePath: `/scan-target/${rel}`, messages, suppressedMessages: suppressed, errorCount: messages.length, warningCount: 0, fatalErrorCount: 0 });
const OUTPUT = JSON.stringify({ results: [
  file('src/a.js', [m()]),
  file('tests/a.js', [m({ offByOverride: true })]),
  file('webpack.config.js', [m({ offByOverride: true })]),
  file('src/dis.js', [], [m({ line: 3, suppressions: [{ kind: 'directive', justification: 'reviewed' }] })]),
] });

describe('eslint-security', () => {
  beforeEach(() => {
    state.stdout = OUTPUT;
    state.ran = 0;
    state.listing = { paths: ['/scan-target/src/a.js', '/scan-target/a/b/c/d/e/a.js', '/scan-target/sub/node_modules/x/a.js', '/scan-target/dist/a.js', '/scan-target/README.md'], status: 'ok' };
  });

  it('runs on a project whose only JS file is deeper than the old gate looked; skips when the only ones are ignored', async () => {
    state.listing = { paths: ['/scan-target/a/b/c/d/e/a.js'], status: 'ok' };
    expect((await runESLintSecurity(job)).skipped).not.toBe(true);
    expect(state.ran).toBe(1);
    state.listing = { paths: ['/scan-target/dist/a.js', '/scan-target/node_modules/x/i.js'], status: 'ok' };
    const r = await runESLintSecurity(job);
    expect(r).toMatchObject({ skipped: true, skipReason: 'no_matching_files' });
    expect(r.skipHint).toContain('The only JS/TS files (2)');
    state.listing.status = 'truncated';
    expect((await runESLintSecurity(job)).skipped).not.toBe(true);
    state.listing = { paths: [], status: 'failed' };
    expect((await runESLintSecurity(job)).success).toBe(false);
  });

  it('messages the overrides switch off and eslint-disable comments switch off are emitted, marked', async () => {
    const r = await runESLintSecurity(job);
    expect(r.findings.map((f) => [f.filePath, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['src/a.js', null],
      ['tests/a.js', 'eslint-security.config-override'],
      ['webpack.config.js', 'eslint-security.config-override'],
      ['src/dis.js', 'eslint-security.disable-directive'],
    ]);
    expect(r.findings[3].metadata).toMatchObject({ suppressionJustification: 'reviewed' });
    const list = r.evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'eslint-security.disable-directive')).toMatchObject({ count: 1, examples: ['src/dis.js'] });
    expect(list.find((e) => e.rule === 'eslint-security.ignored-dirs')).toMatchObject({ count: 2, examples: ['dist/a.js', 'sub/node_modules/x/a.js'] });
    expect(r.evidence?.scanScope).toContain('1 with issues');
  });
});

describe('the runner marks what the config\'s overrides switch off', () => {
  it('lints without the overrides\' "off" entries and asks the full config per file', () => {
    const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'eslint-override-')));
    try {
      const tools = path.join(root, 'tools', 'node_modules');
      const pkg = (name: string, body: string) => { mkdirSync(path.join(tools, name), { recursive: true }); writeFileSync(path.join(tools, name, 'index.js'), body); };
      // A stand-in ESLint: it reports RULE in every file whose config has it on, and answers
      // calculateConfigForFile from the override whose `files` names the file's directory.
      pkg('eslint', `
        const on = (v) => !(v === 0 || v === 'off' || (Array.isArray(v) && (v[0] === 0 || v[0] === 'off')));
        const effective = (cfg, f) => { const r = {}; for (const c of cfg) { if (c.ignores && !c.rules) continue; if (c.files && !c.files.some((g) => g === '**' || f.includes(g.replace(/\\*/g, '')))) continue; Object.assign(r, c.rules || {}); } return r; };
        module.exports = { ESLint: class {
          constructor(o) { this.cfg = o.overrideConfig; }
          async lintFiles() { return ['/t/src/a.js', '/t/tests/a.js'].map((f) => ({ filePath: f, messages: on(effective(this.cfg, f)['${RULE}']) ? [{ ruleId: '${RULE}', severity: 2, message: 'm', line: 1, column: 1 }] : [], suppressedMessages: [], errorCount: 0, warningCount: 0, fatalErrorCount: 0 })); }
          async calculateConfigForFile(f) { return { rules: effective(this.cfg, f) }; }
        } };`);
      pkg('eslint-plugin-security', "module.exports = { configs: { recommended: { rules: {} } } };");
      pkg('eslint-plugin-no-unsanitized', "module.exports = { configs: { recommended: { rules: {} } } };");
      const operator = path.join(root, 'cfg.json');
      writeFileSync(operator, JSON.stringify({ plugins: ['security'], rules: { [RULE]: 'error' }, overrides: [{ files: ['tests/'], rules: { [RULE]: 'off' } }] }));
      const runner = path.join(root, 'run.cjs');
      writeFileSync(runner, ESLINT_RUNNER);
      const r = spawnSync(process.execPath, [runner, tools, path.join(root, 't'), operator], { cwd: root, env: { PATH: process.env.PATH ?? '/usr/bin:/bin' }, encoding: 'utf8', timeout: 20000 });
      expect(r.status, r.stderr).toBe(0);
      const out = JSON.parse(r.stdout).results as Array<{ filePath: string; messages: Array<{ offByOverride?: boolean }> }>;
      expect(out.map((x) => [x.filePath, x.messages.map((mm) => mm.offByOverride ?? false)])).toEqual([['/t/src/a.js', [false]], ['/t/tests/a.js', [true]]]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
