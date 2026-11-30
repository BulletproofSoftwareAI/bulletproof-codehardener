/**
 * trivy must find the database baked into the scanner image, and a run that wrote
 * no report is a FAILED scanner that says why.
 *
 * The defect: scanner-configs/trivy.yaml (mounted at /configs by docker-compose.yml
 * and passed with `--config`) set `cache.dir: /tmp/trivy-cache`. The worker runs
 * trivy with `--skip-db-update` and a per-run HOME whose `.cache/trivy/db` links to
 * the baked database (TRIVY_HOME_LINKS). The config's cache directory took trivy
 * away from that link, so it found no database and stopped with
 * "--skip-db-update cannot be specified on the first run": exit 1, nothing on
 * stdout, for every repository. The adapter then reported JSON.parse's
 * "Unexpected end of JSON input".
 *
 * Measured 2026-11-13 with trivy 0.69.1 in the scanner image, same argv, same
 * per-run HOME: shipped config -> exit 1, 0 bytes; no config -> exit 0, 32
 * vulnerabilities; shipped config without the `dir` line -> exit 0, 32. The first
 * test pins the config file; it does not replace that measurement.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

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

describe('shipped scanner-configs/trivy.yaml', () => {
  it('sets no cache directory, so trivy keeps the database baked into the image', () => {
    const path = fileURLToPath(new URL('../../../../scanner-configs/trivy.yaml', import.meta.url));
    const active = readFileSync(path, 'utf8').split('\n').filter((l) => !l.trim().startsWith('#'));
    expect(active.filter((l) => /^\s*(dir|cache-dir)\s*:/.test(l))).toEqual([]);
  });
});

describe('trivy filesystem scan report', () => {
  beforeEach(() => {
    calls.trivy = { code: 0, stdout: '{"Results":[]}', stderr: '' };
  });

  it('a report with no results is a success', async () => {
    const result = await runTrivy(jobData());
    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(0);
  });

  it('a run that wrote no report fails, naming trivy\'s own FATAL line', async () => {
    calls.trivy = {
      code: 1,
      stdout: '',
      stderr: '2026-11-13T12:46:05Z\tERROR\t[vulndb] The first run cannot skip downloading DB\n'
        + '2026-11-13T12:46:05Z\tFATAL\tFatal error\trun error: init error: DB error: database error: '
        + '--skip-db-update cannot be specified on the first run\n',
    };
    const result = await runTrivy(jobData());
    expect(result.success).toBe(false);
    expect(result.findings).toHaveLength(0);
    expect(result.error).toBe(
      'trivy wrote no report: 2026-11-13T12:46:05Z FATAL Fatal error run error: init error: DB error: '
      + 'database error: --skip-db-update cannot be specified on the first run',
    );
  });

  it('a run that wrote nothing at all still fails as "no report"', async () => {
    calls.trivy = { code: 1, stdout: '', stderr: '' };
    const result = await runTrivy(jobData());
    expect(result.success).toBe(false);
    expect(result.error).toBe('trivy wrote no report');
  });
});
