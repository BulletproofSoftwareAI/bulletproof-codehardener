/**
 * opengrep: an empty, partial or altered baked rule set fails the scan, and the evidence states the rules
 * semgrep loaded.
 *
 * Measured with semgrep 1.190.0 in the scanner image, no network: an empty rules directory beside a custom
 * rule file gives exit 0, `errors: []` and `results: []`, so semgrep's report alone looks like a clean scan.
 * With `-v` stderr lists the rules it loaded, also when nothing is found. A rule that needs a newer semgrep is
 * missing from that list, with exit 0 and only an info-level error (semgrep 1.189.0).
 *
 * The rule sets below are real directories and their MANIFEST is written by scanner-rules/write-manifest.sh,
 * the script the image build runs.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({ rules: '', stderr: '', runs: 0, args: [] as string[] }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file !== 'semgrep') { cb(null, '', ''); return; }
    state.runs++;
    state.args = args;
    cb(null, JSON.stringify({ results: [], errors: [], paths: { scanned: ['/scan-target/a.py'] } }), state.stderr);
  },
}));
vi.mock('./tool-env.js', async (original) => {
  const actual = await original<typeof import('./tool-env.js')>();
  return { ...actual, BAKED: { ...actual.BAKED, get sastRules() { return state.rules || actual.BAKED.sastRules; } } };
});

import { runOpengrep } from './opengrep.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const { execFileSync, spawnSync } = await vi.importActual<typeof import('node:child_process')>('node:child_process');
const BACKEND = path.resolve(__dirname, '../../..');
const script = (name: string) => path.join(BACKEND, 'scanner-rules', name);
const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['opengrep'] } as ScanJobData;

const MIT = 'MIT (c) GitLab Inc.';
const rule = (id: string, licence: string | null = MIT) => `${licence === null ? '' : `# License: ${licence}\n`}rules:\n- id: ${id}\n  languages: [python]\n  message: m\n  severity: ERROR\n  pattern: f(...)\n`;

const BAKED_IDS = ['go.c', 'python.a', 'python.b1', 'python.b2'].map((id) => `opt.codehardener-rules.rules.${id}`);
/** What semgrep 1.189.0 writes to stderr with `-v`. */
const says = (...ids: string[]) => `running ${ids.length} rules from 3 configs\nRules:\n${ids.map((id) => `- ${id}\n`).join('')}               \n  Scanning 1 file\n`;

/** Three files with four rules, as the image build leaves them. */
function ruleSet(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'baked-rules-'));
  for (const d of ['LICENSES', 'rules/python', 'rules/go']) mkdirSync(path.join(dir, d), { recursive: true });
  writeFileSync(path.join(dir, 'VERSION'), 'v2.10.2 (commit abc)\n');
  writeFileSync(path.join(dir, 'LICENSES/files.tsv'), 'x\n');
  writeFileSync(path.join(dir, 'rules/python/a.yml'), rule('a'));
  writeFileSync(path.join(dir, 'rules/python/b.yml'), `${rule('b1')}- id: b2\n  languages: [python]\n  message: m\n  severity: ERROR\n  pattern: g(...)\n`);
  writeFileSync(path.join(dir, 'rules/go/c.yml'), rule('c'));
  execFileSync('sh', [script('write-manifest.sh'), dir]);
  return dir;
}
const aside = () => path.join(mkdtempSync(path.join(tmpdir(), 'baked-rules-aside-')), 'x');

describe('opengrep: the baked rule set', () => {
  beforeEach(() => {
    state.rules = ruleSet();
    state.stderr = says(...BAKED_IDS);
    state.runs = 0;
  });

  it('an intact set: the scan runs and a clean result counts', async () => {
    const r = await runOpengrep(job);
    expect(r).toMatchObject({ success: true, findings: [] });
    expect(r.skipped).toBeFalsy();
  });

  it.each<[string, (dir: string) => void, RegExp]>([
    ['missing', (d) => renameSync(d, aside()), /MANIFEST/],
    ['empty', (d) => { renameSync(d, aside()); mkdirSync(d); }, /MANIFEST/],
    ['without any rule file, its MANIFEST left', (d) => { renameSync(`${d}/rules/python`, aside()); renameSync(`${d}/rules/go`, aside()); }, /0 files.*3/],
    ['with one file removed', (d) => renameSync(`${d}/rules/go/c.yml`, aside()), /2 files.*3/],
    ['with one file changed', (d) => writeFileSync(`${d}/rules/go/c.yml`, rule('c').replace('f(...)', 'never(...)')), /changed/],
    ['with one file emptied', (d) => writeFileSync(`${d}/rules/go/c.yml`, ''), /changed/],
    ['with one file renamed', (d) => renameSync(`${d}/rules/go/c.yml`, `${d}/rules/go/c.txt`), /changed/],
    ['with a file added', (d) => writeFileSync(`${d}/rules/go/d.yml`, rule('d')), /4 files.*3/],
    ['with a rule file under a folder named LICENSES', (d) => { mkdirSync(`${d}/rules/LICENSES`); writeFileSync(`${d}/rules/LICENSES/d.yml`, rule('d')); }, /4 files.*3/],
    ['with a hidden rule file', (d) => writeFileSync(`${d}/rules/.d.yml`, rule('d')), /4 files.*3/],
    ['with a file named VERSION among the rules', (d) => writeFileSync(`${d}/rules/VERSION`, rule('d')), /4 files.*3/],
    ['whose MANIFEST states fewer rules', (d) => writeFileSync(`${d}/MANIFEST`, readFileSync(`${d}/MANIFEST`, 'utf8').replace('rules 4', 'rules 1')), /changed/],
    ['with a file replaced by a link', (d) => { const to = aside(); renameSync(`${d}/rules/go/c.yml`, to); symlinkSync(to, `${d}/rules/go/c.yml`); }, /not a regular file/],
    ['without its MANIFEST', (d) => renameSync(`${d}/MANIFEST`, aside()), /MANIFEST/],
    ['with an unreadable MANIFEST', (d) => writeFileSync(`${d}/MANIFEST`, 'files 3\n'), /MANIFEST/],
    ['with a MANIFEST of nothing', (d) => writeFileSync(`${d}/MANIFEST`, `files 0\nrules 0\nsha256 ${'0'.repeat(64)}\n`), /MANIFEST/],
  ])('a set %s fails the scan and semgrep is not started', async (_what, damage, why) => {
    damage(state.rules);
    const r = await runOpengrep(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/NOT scanned/);
    expect(r.error).toMatch(why);
    expect(state.runs).toBe(0);
  });

  it('the set is checked before every scan, not once', async () => {
    expect((await runOpengrep(job)).success).toBe(true);
    appendFileSync(`${state.rules}/rules/go/c.yml`, '# x\n');
    expect((await runOpengrep(job)).success).toBe(false);
  });

  it('semgrep loading fewer rules than the image ships fails the scan', async () => {
    state.stderr = says(...BAKED_IDS.slice(1));
    const r = await runOpengrep(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/loaded 3 of the 4 rules/);
  });

  it('custom rules do not stand in for a baked rule that did not load', async () => {
    state.stderr = says(...BAKED_IDS.slice(1), 'configs.mine', 'configs.mine-too');
    const r = await runOpengrep(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/loaded 3 of the 4 rules/);
  });

  it.each([['', 'nothing'], ['running 4 rules from 3 configs\nRules:\n<SKIPPED DATA (too many entries; use --max-log-list-entries)>\n', 'only their number']])(
    'semgrep not listing the rules it loaded fails the scan (%#)', async (stderr) => {
      state.stderr = stderr;
      const r = await runOpengrep(job);
      expect(r.success).toBe(false);
      expect(r.error).toMatch(/did not list the rules/);
    });

  it('semgrep reads only the folder whose every file is checked, and lists more rules than its default of 100', async () => {
    await runOpengrep(job);
    const own = '--config=/configs/semgrep-rules.yml'; // added when the machine that runs the tests has this file
    expect(state.args.filter((a) => a.startsWith('--config=') && a !== own)).toEqual([`--config=${state.rules}/rules`]);
    expect(state.args).toContain('--max-log-list-entries=10000');
  });

  it('rulesEvaluated is the number semgrep loaded, also for a clean scan', async () => {
    state.stderr = says(...BAKED_IDS, 'configs.mine', 'configs.mine-too');
    const { evidence } = await runOpengrep(job);
    expect(evidence?.rulesEvaluated).toBe(6);
    expect(evidence?.configuration).toContain('4 rules shipped');
  });

  it('rulesEvaluated includes custom rules of severity EXPERIMENT, which semgrep lists apart', async () => {
    state.stderr = `${says(...BAKED_IDS)}Experimental Rules:\n- configs.trial\n`;
    expect((await runOpengrep(job)).evidence?.rulesEvaluated).toBe(5);
  });
});

describe('check-licences.sh', () => {
  const check = (dir: string, ...counts: number[]) => {
    const r = spawnSync('sh', [script('check-licences.sh'), dir, ...counts.map(String)], { encoding: 'utf8' });
    return { code: r.status, out: r.stdout + r.stderr };
  };

  it('counts the files per licence', () => {
    const dir = ruleSet();
    writeFileSync(`${dir}/rules/go/c.yml`, rule('c', 'Apache 2.0 (c) gosec'));
    expect(check(dir, 2, 1, 0)).toEqual({ code: 0, out: '2 files: MIT\n1 files: Apache-2.0\n0 files: LGPL-3.0\n' });
    expect(check(dir, 3, 0, 0).code).toBe(1);
  });

  it.each<[string, string]>([
    ['no licence header', rule('c', null)],
    ['an unknown licence', rule('c', 'GPL-2.0')],
    ['two different licences', `# License: Apache 2.0 (c) gosec\n${rule('c')}`],
    ['a restricted licence in its text', `# Commons Clause\n${rule('c')}`],
  ])('a file with %s fails, and is named', (_what, content) => {
    const dir = ruleSet();
    writeFileSync(`${dir}/rules/go/c.yml`, content);
    const r = check(dir, 2, 0, 0);
    expect(r.code).toBe(1);
    expect(r.out).toContain('./go/c.yml');
  });
});

describe('Dockerfile.scanner: semgrep and its rules', () => {
  const dockerfile = readFileSync(path.join(BACKEND, 'Dockerfile.scanner'), 'utf8').split('\n').filter((l) => !l.trimStart().startsWith('#')).join('\n');

  it('installs one exact semgrep version, with every dependency hash-locked', () => {
    expect(dockerfile).toContain('pip3 install --no-cache-dir --require-hashes -r /app/scanner-requirements/semgrep.txt');
    expect(dockerfile).not.toMatch(/pip3 install[^\n]* semgrep\b/);
    const pin = readFileSync(path.join(BACKEND, 'scanner-requirements/semgrep.in'), 'utf8').match(/^semgrep==\d+\.\d+\.\d+(?= |$)/m)?.[0];
    expect(pin).toBeTruthy();
    expect(readFileSync(path.join(BACKEND, 'scanner-requirements/semgrep.txt'), 'utf8')).toMatch(new RegExp(`^${pin!.replace(/\./g, '\\.')} \\\\$`, 'm'));
  });

  it('writes the manifest, and checks the licence counts that NOTICE states', () => {
    expect(dockerfile).toContain('sh /build/write-manifest.sh /out');
    const counts = dockerfile.match(/check-licences\.sh \/opt\/codehardener-rules (\d+) (\d+) (\d+)/)?.slice(1);
    const notice = readFileSync(path.join(BACKEND, '../NOTICE'), 'utf8');
    expect(counts).toEqual(['MIT', 'Apache License 2\\.0', 'GNU Lesser'].map((l) => notice.match(new RegExp(`- (\\d+) files: ${l}`))?.[1]));
  });
});
