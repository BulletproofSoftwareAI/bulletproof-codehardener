/**
 * conftest: a run in which no file matched its patterns checked nothing, so it is a skip that says
 * so, never a clean pass.
 *
 * Measured by reading conftest.ts: with a policy/ directory and the repository-code opt-in, the
 * adapter runs one `find` per pattern and tests each file it lists. When every `find` prints
 * nothing, the loop tests no file (filesTested 0, nothing untested) and the adapter returned
 * `success: true`, 0 findings, no skip: a clean pass for a run that tested nothing. Here every
 * `find` prints nothing (the shell is mocked), and the result is run through the real pipeline
 * functions (`applyNonVacuityGate` then `classifyScannerEntry`). The positive control is the
 * conftest 0.71.1 report captured in the scanner image (__fixtures__/fabrication-lint/conftest-pod.json).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const state = vi.hoisted(() => ({
  /** What each `find` prints, by the -name pattern it was given. */
  found: {} as Record<string, string>,
  /** What `conftest test <file>` prints, by file. */
  reports: {} as Record<string, string>,
  conftestCalls: [] as string[][],
}));

vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  testDir: (p: string) => p === '/scan-target/policy',
  execShell: async (_adapter: string, cmd: string) => {
    const pattern = /-name "([^"]+)"/.exec(cmd)?.[1] ?? '';
    return { stdout: state.found[pattern] ?? '', stderr: '' };
  },
  execArgvTolerant: async (_adapter: string, file: string, args: readonly string[]) => {
    state.conftestCalls.push([file, ...args]);
    return { stdout: state.reports[args[1]] ?? '', stderr: '' };
  },
}));
vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeGate: () => null }));

import { runConftest } from './conftest.js';

const job = () => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] }) as unknown as ScanJobData;

/** What the pipeline records: the non-vacuity gate, then the coverage classifier. */
function classify(r: ScannerResult) {
  return classifyScannerEntry({ scanner: r.scanner, success: r.success, skipped: r.skipped, skipReason: r.skipReason, error: r.error } as never).classification;
}

beforeEach(() => {
  state.found = {};
  state.reports = {};
  state.conftestCalls = [];
});

describe('conftest with no file matching its patterns', () => {
  it('is a no_config_files skip naming the patterns, not a clean pass', async () => {
    const r = await runConftest(job());
    expect(state.conftestCalls).toEqual([]);
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_config_files');
    expect(r.findings).toHaveLength(0);
    expect(r.skipHint).toContain('Dockerfile*');
    expect(r.skipHint).toContain('kubernetes/*.yaml');
    expect(r.skipHint).toMatch(/checked nothing/);
    expect(typeof r.duration).toBe('number');
    expect(typeof r.rawOutput).toBe('string');

    // The non-vacuity gate leaves a skip as it is; the classifier counts it as not run, not covered.
    const gated = applyNonVacuityGate(r);
    expect(gated).toEqual(r);
    expect(classify(gated)).toBe('not_applicable');
  });

  it('a file conftest tests with a JSON array report still gives a normal result (positive control)', async () => {
    const report = readFileSync(path.join(__dirname, '__fixtures__', 'fabrication-lint', 'conftest-pod.json'), 'utf8')
      .replace('/w/pod.yaml', '/scan-target/pod.yaml');
    state.found['*.yaml'] = '/scan-target/pod.yaml\n';
    state.reports['/scan-target/pod.yaml'] = report;
    const r = await runConftest(job());
    expect(state.conftestCalls).toHaveLength(1);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(r.skipReason).toBeUndefined();
    expect(r.findings.map((f) => [f.ruleId, f.description, f.filePath])).toEqual([
      ['CONFTEST-FAIL', 'pods are not allowed', 'pod.yaml'],
      ['CONFTEST-WARN', 'pod warning', 'pod.yaml'],
    ]);
    expect(classify(applyNonVacuityGate(r))).toBe('covered');
  });
});
