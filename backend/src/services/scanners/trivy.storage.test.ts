/**
 * The stored trivy report (`rawOutput`, returned by the n8n hook and uploaded to
 * DefectDojo) carries no source line of the target.
 *
 * The defect: `trivyReportForStorage` removed `Code` from secret findings only.
 * Every misconfiguration also carries `CauseMetadata.Code.Lines`: the file's
 * lines around the cause, as they are in the file. Measured 2026-11-15, trivy
 * 0.76.0 in the scanner image (`trivy fs --format json --scanners
 * vuln,misconfig,secret,license`), on a fixture with a fake token in a
 * Dockerfile `ENV`/`ARG` and a fake password in a Kubernetes `env` value and a
 * terraform `password` argument: the token came back unmasked in `Content` and
 * in the ANSI-coloured `Highlighted` of both DS-0031 results, and the password in
 * those of every KSV-/AWS- result on the resource; in no other field (`Message`
 * names the variable only). The report below has that shape, with made-up values.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const VALUE = 'MADE-UP-VALUE-AS-IN-THE-FILE';
const ESC = '\u001b';

function report(): Record<string, unknown> {
  return {
    SchemaVersion: 2,
    ArtifactName: '/scan-target',
    ArtifactType: 'filesystem',
    Results: [
      {
        Target: 'Dockerfile',
        Class: 'config',
        Type: 'dockerfile',
        Misconfigurations: [
          {
            Type: 'Dockerfile Security Check',
            ID: 'DS-0002',
            Title: "Image user should not be 'root'",
            Description: "Running containers with 'root' user can lead to a container escape situation.",
            Message: 'Specify at least 1 USER command in Dockerfile with non-root user as argument',
            Severity: 'HIGH',
            Status: 'FAIL',
            CauseMetadata: { Provider: 'Dockerfile', Service: 'general' },
          },
          {
            Type: 'Dockerfile Security Check',
            ID: 'DS-0031',
            Title: 'Secrets passed via `build-args` or envs or copied secret files',
            Description: 'Passing secrets via `build-args` or envs or copying secret files can leak them out',
            Message: 'Possible exposure of secret env "APP_SETTING" in ENV',
            Resolution: 'Use secret mount if secrets are needed during image build.',
            Severity: 'CRITICAL',
            Status: 'FAIL',
            CauseMetadata: {
              Provider: 'Dockerfile',
              Service: 'general',
              StartLine: 2,
              EndLine: 2,
              Code: {
                Lines: [{
                  Number: 2,
                  Content: `ENV APP_SETTING=${VALUE}`,
                  IsCause: true,
                  Annotation: '',
                  Truncated: false,
                  Highlighted: `${ESC}[38;5;64mENV${ESC}[0m ${ESC}[38;5;33mAPP_SETTING${ESC}[0m${ESC}[38;5;245m=${ESC}[0m${VALUE}`,
                  FirstCause: true,
                  LastCause: true,
                }],
              },
            },
          },
        ],
      },
      {
        Target: 'k8s/dep.yaml',
        Class: 'config',
        Type: 'kubernetes',
        Misconfigurations: [{
          Type: 'Kubernetes Security Check',
          ID: 'KSV-0001',
          Title: 'Can elevate its own privileges',
          Description: 'A program inside the container can elevate its own privileges.',
          Message: "Container 'web' of Deployment 'web' should set 'securityContext.allowPrivilegeEscalation' to false",
          Severity: 'MEDIUM',
          Status: 'FAIL',
          CauseMetadata: {
            Provider: 'Kubernetes',
            Service: 'general',
            StartLine: 9,
            EndLine: 13,
            Code: {
              Lines: [
                { Number: 9, Content: '      - name: web', IsCause: true, Highlighted: '      - name: web' },
                { Number: 13, Content: `          value: "${VALUE}"`, IsCause: true, Highlighted: `          value: "${VALUE}"`, LastCause: true },
              ],
            },
          },
        }],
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

import { runTrivy, trivyReportForStorage } from './trivy.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'quick', branch: 'main', scanners: ['trivy'],
  } as ScanJobData;
}

type Stored = { Results: Array<{ Misconfigurations: Array<{ ID: string; CauseMetadata: Record<string, unknown> }> }> };

describe('trivy stored report: misconfiguration source lines', () => {
  beforeEach(() => {
    calls.trivy = { code: 0, stdout: JSON.stringify(report(), null, 2), stderr: '' };
  });

  it('the stored report carries no line of the file a misconfiguration points at', async () => {
    const result = await runTrivy(jobData());
    expect(result.success).toBe(true);
    expect(result.rawOutput).not.toContain(VALUE);
    const stored = JSON.parse(result.rawOutput as string) as Stored;
    for (const t of stored.Results) for (const m of t.Misconfigurations) expect(m.CauseMetadata).not.toHaveProperty('Code');
  });

  it('the stored report keeps every misconfiguration and where it is', async () => {
    const result = await runTrivy(jobData());
    const stored = JSON.parse(result.rawOutput as string) as Stored;
    expect(stored.Results.map((t) => t.Misconfigurations.map((m) => m.ID))).toEqual([['DS-0002', 'DS-0031'], ['KSV-0001']]);
    expect(stored.Results[0].Misconfigurations[1].CauseMetadata).toMatchObject({ StartLine: 2, EndLine: 2, Provider: 'Dockerfile' });
    expect(stored.Results[1].Misconfigurations[0].CauseMetadata).toMatchObject({ StartLine: 9, EndLine: 13 });
  });

  it('the findings built from those misconfigurations do not carry the value either', async () => {
    const result = await runTrivy(jobData());
    const ds31 = result.findings.find((f) => f.ruleId === 'DS-0031');
    expect(ds31).toMatchObject({ severity: 'critical', filePath: 'Dockerfile', codeSnippet: null });
    expect(JSON.stringify(result.findings)).not.toContain(VALUE);
  });

  it('a report with no source lines is stored byte for byte', () => {
    const r = report() as Stored;
    for (const t of r.Results) for (const m of t.Misconfigurations) delete m.CauseMetadata.Code;
    const plain = JSON.stringify(r, null, 2);
    expect(trivyReportForStorage(plain, JSON.parse(plain))).toBe(plain);
  });
});
