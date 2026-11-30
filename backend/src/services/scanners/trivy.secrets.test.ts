/**
 * trivy's secret findings reach the scan result.
 *
 * The defect: the adapter asked trivy for secrets (`--scanners
 * vuln,misconfig,secret,license`) and listed "Secret detection" in its
 * evidence, but `parseTrivyResults` had no branch for `Results[].Secrets`, so
 * every secret trivy found was dropped without a trace.
 *
 * The report below has the shape trivy 0.76.0 in the scanner image wrote on
 * 2026-11-15 for a two-file fixture with a planted token (`trivy fs --format
 * json --scanners secret`): `Match` carries the matching line with the secret
 * replaced by `*`, and `Code.Lines` carries the lines around it as they are in
 * the file. The neighbouring line here stands for a second secret that trivy
 * did not match and therefore did not mask.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const NEIGHBOUR = 'other_setting = NEIGHBOUR-LINE-AS-IN-THE-FILE';
const MASKED = 'token = "****************************************"';

function report(): Record<string, unknown> {
  return {
    SchemaVersion: 2,
    ArtifactName: '/scan-target',
    ArtifactType: 'filesystem',
    Results: [
      {
        Target: 'src/app.py',
        Class: 'secret',
        Secrets: [
          {
            RuleID: 'github-pat',
            Category: 'GitHub',
            Severity: 'CRITICAL',
            Title: 'GitHub Personal Access Token',
            StartLine: 7,
            EndLine: 7,
            Code: {
              Lines: [
                { Number: 7, Content: MASKED, IsCause: true, Highlighted: MASKED, FirstCause: true, LastCause: true },
                { Number: 8, Content: NEIGHBOUR, IsCause: false, Highlighted: NEIGHBOUR, FirstCause: false, LastCause: false },
              ],
            },
            Match: MASKED,
            Offset: 9,
          },
        ],
      },
    ],
  };
}

const calls = vi.hoisted(() => ({
  trivy: { code: 0, stdout: '{"Results":[]}', stderr: '' },
}));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (
    _file: string,
    _args: readonly string[],
    _opts: unknown,
    cb: (e: Error | null, stdout?: string, stderr?: string) => void,
  ) => {
    const { code, stdout, stderr } = calls.trivy;
    cb(code === 0 ? null : Object.assign(new Error('exit'), { code }), stdout, stderr);
  },
}));

import { runTrivy } from './trivy.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'quick', branch: 'main', scanners: ['trivy'],
  } as ScanJobData;
}

describe('trivy secret findings', () => {
  beforeEach(() => {
    calls.trivy = { code: 0, stdout: JSON.stringify(report(), null, 2), stderr: '' };
  });

  it('a secret trivy reports becomes a finding with its file, line, rule and severity', async () => {
    const result = await runTrivy(jobData());
    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
    const f = result.findings[0];
    expect(f).toMatchObject({
      ruleId: 'github-pat',
      severity: 'critical',
      title: 'Secret Detected: GitHub Personal Access Token',
      filePath: 'src/app.py',
      lineNumber: 7,
      cweId: 'CWE-798',
      owaspCategory: 'A07:2021-Identification and Authentication Failures',
    });
    expect(f.metadata).toMatchObject({ scanSource: 'filesystem', secretCategory: 'GitHub', endLine: 7 });
  });

  it('the finding shows only the line trivy masked, never the lines around it', async () => {
    const result = await runTrivy(jobData());
    expect(result.findings[0].codeSnippet).toBe(`Line 7: ${MASKED}`);
    expect(JSON.stringify(result.findings)).not.toContain('NEIGHBOUR');
  });

  it('the stored report keeps the finding but not the unmasked lines around it', async () => {
    const result = await runTrivy(jobData());
    expect(result.rawOutput).not.toContain('NEIGHBOUR');
    const stored = JSON.parse(result.rawOutput as string) as { Results: Array<{ Secrets: Array<Record<string, unknown>> }> };
    expect(stored.Results[0].Secrets[0]).toMatchObject({ RuleID: 'github-pat', StartLine: 7, Match: MASKED });
    expect(stored.Results[0].Secrets[0]).not.toHaveProperty('Code');
  });

  it('a report with no secret finding is stored byte for byte', async () => {
    const plain = '{\n  "Results": [ { "Target": "package-lock.json", "Type": "npm" } ]\n}';
    calls.trivy = { code: 0, stdout: plain, stderr: '' };
    const result = await runTrivy(jobData());
    expect(result.rawOutput).toBe(plain);
  });

  it('a secret without a title or a line still becomes a finding, named by its rule', async () => {
    const r = report() as { Results: Array<{ Secrets: Array<Record<string, unknown>> }> };
    const s = r.Results[0].Secrets[0];
    delete s.Title; delete s.StartLine; delete s.EndLine; delete s.Match;
    calls.trivy = { code: 0, stdout: JSON.stringify(r), stderr: '' };
    const result = await runTrivy(jobData());
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ title: 'Secret Detected: github-pat', lineNumber: null, codeSnippet: null });
  });
});
