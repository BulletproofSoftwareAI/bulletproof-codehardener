/**
 * gitleaks must be asked to write its report to stdout with `--report-path -`,
 * and a run that wrote no report is a FAILED scanner.
 *
 * The defect: gitleaks.ts sent `--report-path /dev/stdout`. A tool spawned from
 * node gets a socket for stdout, opening /dev/stdout on a socket fails (ENXIO),
 * and gitleaks stopped with "Report path is not writable" before scanning: exit 1,
 * nothing on stdout, for every repository. The adapter tolerated the exit code and
 * returned `success: true` with an empty frame, which the non-vacuity gate then
 * reported as `vacuous_success`. Secrets were never detected in the worker.
 *
 * Measured 2026-11-13 with gitleaks 8.30.1 in the scanner image (see the comment
 * in gitleaks.ts). These tests pin the argv and the three outcomes; they do not
 * replace that measurement, because the socket behaviour is the real tool's.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const calls = vi.hoisted(() => ({
  argv: [] as { file: string; args: readonly string[] }[],
  gitleaks: { code: 0, stdout: '[]\n', stderr: '' },
}));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (
    file: string,
    args: readonly string[],
    _opts: unknown,
    cb: (e: Error | null, stdout?: string, stderr?: string) => void,
  ) => {
    calls.argv.push({ file, args });
    if (file !== 'gitleaks') { cb(null, '/scan-target/a.txt\n', ''); return; }
    const { code, stdout, stderr } = calls.gitleaks;
    cb(code === 0 ? null : Object.assign(new Error('exit'), { code }), stdout, stderr);
  },
}));

const present = vi.hoisted(() => ({ paths: new Set<string>() }));
vi.mock('fs', () => ({ existsSync: (p: string) => present.paths.has(p) }));

import { runGitleaks, historyScope } from './gitleaks.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'standard', branch: 'main', scanners: ['gitleaks'],
  } as ScanJobData;
}

const gitleaksArgs = () => calls.argv.find(c => c.file === 'gitleaks')!.args;

describe('gitleaks report path', () => {
  beforeEach(() => {
    calls.argv.length = 0;
    calls.gitleaks = { code: 0, stdout: '[]\n', stderr: '' };
    present.paths.clear();
  });

  it('asks for the report on stdout with `--report-path -`, never /dev/stdout', async () => {
    await runGitleaks(jobData());
    const args = gitleaksArgs();
    const i = args.indexOf('--report-path');
    expect(i).toBeGreaterThan(-1);
    expect(args[i + 1]).toBe('-');
    expect(args).not.toContain('/dev/stdout');
  });

  it('a clean run (`[]`) is a success the non-vacuity gate lets through', async () => {
    const result = applyNonVacuityGate(await runGitleaks(jobData()));
    expect(result.success).toBe(true);
    expect(result.skipped).not.toBe(true);
    expect(result.findings).toHaveLength(0);
  });

  it('exit 1 with a report is "leaks found": the findings are returned', async () => {
    calls.gitleaks = {
      code: 1,
      stdout: JSON.stringify([{
        Description: 'GitHub Personal Access Token', StartLine: 1, EndLine: 1, StartColumn: 7, EndColumn: 46,
        Match: 'gh = "REDACTED"', Secret: 'REDACTED', File: 'cfg.py', Commit: 'abc', Entropy: 4.5,
        Author: 't', Email: 't@t', Date: '2026-11-13', Message: 'c', Tags: [], RuleID: 'github-pat',
        Fingerprint: 'abc:cfg.py:github-pat:1',
      }]),
      stderr: 'WRN leaks found: 1',
    };
    const result = await runGitleaks(jobData());
    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ ruleId: 'github-pat', filePath: 'cfg.py', lineNumber: 1 });
  });

  it('a run that wrote no report fails, naming gitleaks\' own last stderr line', async () => {
    calls.gitleaks = {
      code: 1,
      stdout: '',
      stderr: '\u001b[90m11:50PM\u001b[0m \u001b[32mINF\u001b[0m starting\n'
        + '\u001b[90m11:50PM\u001b[0m \u001b[31mFTL\u001b[0m Report path is not writable: /dev/stdout\n',
    };
    const result = await runGitleaks(jobData());
    expect(result.success).toBe(false);
    expect(result.findings).toHaveLength(0);
    expect(result.error).toBe('gitleaks wrote no report: 11:50PM FTL Report path is not writable: /dev/stdout');
  });
});

/**
 * The evidence says how much history gitleaks read. Lines as gitleaks 8.30.1 printed them in the scanner
 * image on 2026-11-15 (a 3-commit checkout, and its depth-1 clone), with its colour codes.
 */
describe('gitleaks history scope', () => {
  beforeEach(() => {
    calls.argv.length = 0;
    present.paths.clear();
    present.paths.add('/scan-target/.git');
  });

  it('a shallow clone: the commits read are counted and the result says the earlier ones were NOT read', async () => {
    calls.gitleaks = { code: 0, stdout: '[]\n', stderr: '\u001b[90m5:44AM\u001b[0m \u001b[32mINF\u001b[0m 1 commits scanned.\n5:44AM INF no leaks found\n' };
    present.paths.add('/scan-target/.git/shallow');
    const scope = (await runGitleaks(jobData())).evidence?.scanScope ?? '';
    expect(scope).toContain('1 commit(s) of the checkout\'s git history scanned');
    expect(scope).toContain('shallow clone');
    expect(scope).toContain('NOT read');
    expect(scope).not.toMatch(/every commit of every ref/);
  });

  it('a full checkout: every commit of every ref, with the count gitleaks gave', async () => {
    calls.gitleaks = { code: 0, stdout: '[]\n', stderr: '5:44AM INF 3 commits scanned.\n' };
    const scope = (await runGitleaks(jobData())).evidence?.scanScope ?? '';
    expect(scope).toContain('3 commit(s) of the checkout\'s git history scanned (every commit of every ref in the checkout)');
    expect(scope).not.toContain('shallow');
  });

  it('no count on stderr is said, not guessed', () => {
    expect(historyScope('', false)).toContain('gitleaks did not say how many commits it scanned');
    expect(historyScope('', true)).toContain('NOT read');
  });
});
