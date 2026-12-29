/**
 * opengrep: an empty, partial or altered baked rule set fails the scan, and the evidence states the rules
 * semgrep loaded.
 *
 * Measured with semgrep 1.190.0 in the scanner image, no network: an empty rules directory beside a custom
 * rule file gives exit 0, `errors: []` and `results: []`, so semgrep's report alone looks like a clean scan.
 * With `-v` stderr says `running 425 rules from 425 configs`, also when nothing is found.
 *
 * The rule sets below are real directories and their MANIFEST is written by scanner-rules/write-manifest.sh,
 * the script the image build runs.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({ rules: '', stderr: '', runs: 0 }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, _args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file !== 'semgrep') { cb(null, '', ''); return; }
    state.runs++;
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

/** Three files with four rules, as the image build leaves them. */
function ruleSet(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'baked-rules-'));
  for (const d of ['LICENSES', 'python', 'go']) mkdirSync(path.join(dir, d));
  writeFileSync(path.join(dir, 'VERSION'), 'v2.10.2 (commit abc)\n');
  writeFileSync(path.join(dir, 'LICENSES/files.tsv'), 'x\n');
  writeFileSync(path.join(dir, 'python/a.yml'), rule('a'));
  writeFileSync(path.join(dir, 'python/b.yml'), `${rule('b1')}- id: b2\n  languages: [python]\n  message: m\n  severity: ERROR\n  pattern: g(...)\n`);
  writeFileSync(path.join(dir, 'go/c.yml'), rule('c'));
  execFileSync('sh', [script('write-manifest.sh'), dir]);
  return dir;
}
const aside = () => path.join(mkdtempSync(path.join(tmpdir(), 'baked-rules-aside-')), 'x');

describe('opengrep: the baked rule set', () => {
  beforeEach(() => {
    state.rules = ruleSet();
    state.stderr = 'running 4 rules from 3 configs\n';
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
    ['without any rule file, its MANIFEST left', (d) => { renameSync(`${d}/python`, aside()); renameSync(`${d}/go`, aside()); }, /0 files.*3/],
    ['with one file removed', (d) => renameSync(`${d}/go/c.yml`, aside()), /2 files.*3/],
    ['with one file changed', (d) => writeFileSync(`${d}/go/c.yml`, rule('c').replace('f(...)', 'never(...)')), /changed/],
    ['with one file emptied', (d) => writeFileSync(`${d}/go/c.yml`, ''), /changed/],
    ['with one file renamed', (d) => renameSync(`${d}/go/c.yml`, `${d}/go/c.txt`), /changed/],
    ['with a file added', (d) => writeFileSync(`${d}/go/d.yml`, rule('d')), /4 files.*3/],
    ['with a file replaced by a link', (d) => { const to = aside(); renameSync(`${d}/go/c.yml`, to); symlinkSync(to, `${d}/go/c.yml`); }, /not a regular file/],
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
    appendFileSync(`${state.rules}/go/c.yml`, '# x\n');
    expect((await runOpengrep(job)).success).toBe(false);
  });

  it('semgrep loading fewer rules than the image ships fails the scan', async () => {
    state.stderr = 'running 3 rules from 2 configs\n';
    const r = await runOpengrep(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/loaded 3 rules.*4/);
  });

  it('rulesEvaluated is the number semgrep loaded, also for a clean scan', async () => {
    state.stderr = 'running 6 rules from 4 configs\n'; // with two custom rules
    expect((await runOpengrep(job)).evidence?.rulesEvaluated).toBe(6);
  });

  it('when semgrep does not say, no number is claimed as evaluated: the evidence names the rules shipped', async () => {
    state.stderr = '';
    const { evidence } = await runOpengrep(job);
    expect(evidence?.rulesEvaluated).toBeUndefined();
    expect(evidence?.configuration).toContain('4 rules shipped');
  });
});

describe('check-licences.sh', () => {
  const check = (dir: string, ...counts: number[]) => {
    const r = spawnSync('sh', [script('check-licences.sh'), dir, ...counts.map(String)], { encoding: 'utf8' });
    return { code: r.status, out: r.stdout + r.stderr };
  };

  it('counts the files per licence', () => {
    const dir = ruleSet();
    writeFileSync(`${dir}/go/c.yml`, rule('c', 'Apache 2.0 (c) gosec'));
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
    writeFileSync(`${dir}/go/c.yml`, content);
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
