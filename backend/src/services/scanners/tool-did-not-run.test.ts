/**
 * A tool that did not run is a failed result that says so, never a clean run.
 *
 * Measured 2026-11-15 in the scanner image (chiso-scanner-extended:0.2.2, `--network none`), the
 * adapters built from release/0.2.2 with each binary hidden (a directory mounted in its place, so the
 * start fails with EACCES; cargo-audit is absent from the image, so its start fails with ENOENT):
 * cargo-audit, bandit, PMD, ruff and syft returned `success: true`, 0 findings (cargo-audit
 * `filesAnalyzed: 1`). By reading, socket (empty output), newman (no report file) and RESTler (a
 * compile or fuzz that failed) did the same. Measured in the same image with the tools present, on a
 * clean fixture, each prints a report when there is nothing to report: bandit a JSON report with an
 * empty `results` (exit 0, 732 bytes), ruff `[]`, PMD 7.28.0 a JSON report (193 bytes), syft a JSON
 * document with `"artifacts":[]` (5238 bytes); newman given a collection it cannot load exits 1,
 * writes no report and says `error: collection could not be loaded`. Node 22 in the image: a name not
 * on PATH fails with ENOENT, a directory with EACCES, an empty executable file with ENOEXEC.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

type Mode = 'enoent' | 'eacces' | 'empty' | 'report';
const state = vi.hoisted(() => ({
  mode: 'report' as string,
  /** What a tool in mode `report` prints, by binary. */
  reports: {} as Record<string, string>,
  /** The status a tool in mode `report` or `empty` exits with. */
  status: 0,
  stderr: '',
  present: [] as string[],
  reportFile: '',
  calls: [] as string[][],
  listing: [] as string[],
  /** The status `python3 -m restler fuzz-lean` exits with (others: `status`). */
  fuzzStatus: 0,
}));

vi.mock('fs', async (orig) => {
  const real = await orig<typeof import('fs')>();
  return { ...real, existsSync: (p: string) => state.present.includes(String(p)) || real.existsSync(p) };
});

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  exec: (_cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    callback?.(null, { stdout: '', stderr: '' });
    return { on: vi.fn() };
  },
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    state.calls.push([file, ...args]);
    if (file === 'find') { cb(null, '', ''); return; }
    if (state.mode === 'enoent' || state.mode === 'eacces') {
      const code = state.mode === 'enoent' ? 'ENOENT' : 'EACCES';
      cb(Object.assign(new Error(`spawn ${file} ${code}`), { code }), '', '');
      return;
    }
    const out = state.mode === 'report' ? (state.reports[file] ?? '') : '';
    const status = args.includes('fuzz-lean') ? state.fuzzStatus : state.status;
    cb(status === 0 ? null : Object.assign(new Error('exit'), { code: status }), out, status === 0 ? '' : state.stderr);
  },
}));

vi.mock('./scan-target-files.js', () => ({
  enumerateScanTargetFiles: async () => ({ paths: [...state.listing], status: 'ok' }),
}));
vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeGate: () => null }));
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));
vi.mock('./repo-code-scratch.js', async (orig) => ({ ...(await orig<typeof import('./repo-code-scratch.js')>()), claimRepoCodeScratch: (_a: string, p: string) => p }));
vi.mock('./scan-target-path.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-path.js')>()),
  confineToScanTarget: (raw: string) => ({ ok: true, path: raw.startsWith('/') ? raw : `/scan-target/${raw}` }),
}));
vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  readFileOr: async (_p: string, fallback: string) => state.reportFile || fallback,
}));

import { runCargoAudit } from './cargo-audit.js';
import { runBandit } from './bandit.js';
import { runPMD } from './pmd.js';
import { runRuff } from './ruff.js';
import { runSyft } from './syft.js';
import { runSocket } from './socket.js';
import { runNewman } from './newman.js';
import { runRESTler } from './restler.js';
import { runLocust } from './locust.js';
import { runArtillery } from './artillery.js';

const job = (extra: Partial<ScanJobData> = {}) => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [], ...extra } as ScanJobData);

/** Each adapter, what it is given, and a report its tool prints on a clean run (shaped like the measured output). */
const ADAPTERS: Array<{ name: string; run: () => Promise<ScannerResult>; bin: string; clean: string; notChecked: RegExp; present?: string[] }> = [
  {
    name: 'cargo-audit', run: () => runCargoAudit(job()), bin: 'cargo-audit', present: ['/scan-target/Cargo.lock'],
    clean: JSON.stringify({ vulnerabilities: { found: false, count: 0, list: [] } }), notChecked: /the Rust dependencies in Cargo\.lock were NOT checked/,
  },
  {
    name: 'bandit', run: () => runBandit(job()), bin: 'bandit',
    clean: JSON.stringify({ errors: [], results: [], metrics: { _totals: {}, '/scan-target/app/m.py': {} } }), notChecked: /the 1 Python file\(s\) found were NOT checked/,
  },
  {
    name: 'pmd', run: () => runPMD(job()), bin: 'pmd',
    clean: JSON.stringify({ formatVersion: 0, pmdVersion: '7.28.0', files: [], suppressedViolations: [], processingErrors: [], configurationErrors: [] }), notChecked: /the Java and JavaScript source was NOT checked/,
  },
  { name: 'ruff', run: () => runRuff(job()), bin: 'ruff', clean: '[]', notChecked: /the Python files were NOT checked/ },
  {
    name: 'syft', run: () => runSyft(job()), bin: 'syft',
    clean: JSON.stringify({ artifacts: [{ name: 'd', version: '1.0.0', type: 'npm', licenses: [{ value: 'MIT', spdxExpression: 'MIT' }] }], source: { name: '/scan-target' } }),
    notChecked: /no SBOM was generated, and the dependency licenses were NOT checked/,
  },
  {
    name: 'socket', run: () => runSocket(job()), bin: 'socket', present: ['/scan-target/package.json'],
    clean: JSON.stringify({ issues: [], score: 1, packages: 3 }), notChecked: /the dependencies were NOT checked/,
  },
];

beforeEach(() => {
  state.mode = 'report';
  state.status = 0;
  state.fuzzStatus = 0;
  state.stderr = '';
  state.calls.length = 0;
  state.reportFile = '';
  state.listing = ['/scan-target/app/m.py', '/scan-target/src/A.java'];
  state.present = [];
  state.reports = {};
  // socket runs only with an API key set; a placeholder, the CLI is a test double.
  vi.stubEnv('SOCKET_API_KEY', 'EXAMPLE-placeholder');
});

describe.each(ADAPTERS)('$name: a tool that did not run', ({ run, bin, clean, notChecked, present }) => {
  beforeEach(() => {
    state.present = present ?? [];
    state.reports = { [bin]: clean };
  });

  it.each<Mode>(['enoent', 'eacces'])('a binary that cannot be started (%s) is a failed result that says what was NOT checked', async (mode) => {
    state.mode = mode;
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(new RegExp(`could not be started \\(${mode.toUpperCase()}: not installed in this scanner image, or not executable\\)`));
    expect(r.error).toMatch(notChecked);
    expect(r.evidence).toBeUndefined();
  });

  it('a run that printed nothing is a failed result, with its exit status and what it said', async () => {
    state.mode = 'empty';
    state.status = 2;
    state.stderr = 'something went wrong\nsecond line\n';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/printed no report \(exit status 2; it said: something went wrong\)/);
    expect(r.error).toMatch(notChecked);
  });

  it('a clean report is still a successful run (control)', async () => {
    const r = await run();
    expect(r.error).toBeUndefined();
    expect(r.success).toBe(true);
  });
});

describe('newman: no report file is a failed result', () => {
  const nm = () => runNewman(job({ detectedSpecs: { postmanCollections: ['api.postman_collection.json'] } } as Partial<ScanJobData>));

  it('newman cannot be started', async () => {
    state.mode = 'enoent';
    const r = await nm();
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^newman could not be started \(ENOENT.*so the API tests in api\.postman_collection\.json were NOT checked$/);
  });

  it('a collection newman cannot load: exit 1, no report, its stderr line in the error', async () => {
    state.mode = 'empty';
    state.status = 1;
    state.stderr = 'error: collection could not be loaded\n  unable to read data from file "/scan-target/api.postman_collection.json"\n';
    const r = await nm();
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toBe('newman printed no report (exit status 1; it said: error: collection could not be loaded), so the API tests in api.postman_collection.json were NOT checked');
  });

  it('a report with requests sent is still read (control)', async () => {
    state.reportFile = JSON.stringify({ run: { stats: { requests: { total: 2, failed: 0 }, assertions: { total: 2, failed: 0 } }, failures: [] } });
    const r = await nm();
    expect(r).toMatchObject({ success: true, findings: [] });
  });
});

describe('locust and artillery: a load test that did not run is a failed result', () => {
  // Measured 2026-11-15 in the scanner image: locust 2.47.0 `--json` against a closed port exits 1 and
  // prints its stats array (952 bytes); a locustfile it cannot find exits 1, prints nothing, and says
  // "Could not find '/w/nope.py'. ...". Artillery 2.0.21 against a closed port exits 0 and writes its
  // report; a config it cannot load exits 1 and writes none.
  const withTarget = () => job({ targetUrl: 'http://127.0.0.1:8080/' } as Partial<ScanJobData>);

  it.each<Mode>(['enoent', 'eacces'])('locust cannot be started (%s)', async (mode) => {
    state.listing = ['/scan-target/locustfile.py'];
    state.mode = mode;
    const r = await runLocust(withTarget());
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(new RegExp(`^locust could not be started \\(${mode.toUpperCase()}.*so the endpoints of http://127\\.0\\.0\\.1:8080/ were NOT checked$`));
  });

  it('locust prints nothing (a locustfile it cannot load): failed, with what it said', async () => {
    state.listing = ['/scan-target/locustfile.py'];
    state.mode = 'empty';
    state.status = 1;
    state.stderr = "Could not find '/scan-target/locustfile.py'. Ensure your locustfile ends with '.py'\n";
    const r = await runLocust(withTarget());
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^locust printed no report \(exit status 1; it said: Could not find/);
  });

  it('locust stats are still read (control)', async () => {
    state.listing = ['/scan-target/locustfile.py'];
    state.status = 1;
    state.reports = { locust: JSON.stringify([{ name: '/', method: 'GET', num_requests: 10, num_failures: 10, avg_response_time: 5, max_response_time: 9, requests_per_sec: 2 }]) };
    state.reportFile = state.reports.locust; // the adapter writes stdout to its stats file and reads it back (readFileOr, mocked)
    const r = await runLocust(withTarget());
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['LOAD-001']);
  });

  it.each<Mode>(['enoent', 'eacces'])('artillery cannot be started (%s)', async (mode) => {
    state.listing = ['/scan-target/artillery.yml'];
    state.mode = mode;
    const r = await runArtillery(withTarget());
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(new RegExp(`^artillery could not be started \\(${mode.toUpperCase()}.*so the endpoints in artillery\\.yml were NOT checked$`));
  });

  it('artillery writes no report (a config it cannot load): failed', async () => {
    state.listing = ['/scan-target/artillery.yml'];
    state.mode = 'empty';
    state.status = 1;
    const r = await runArtillery(withTarget());
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^artillery printed no report \(exit status 1; nothing on stderr\), so the endpoints in artillery\.yml were NOT checked$/);
  });

  it('an artillery report is still read (control)', async () => {
    state.listing = ['/scan-target/artillery.yml'];
    state.reportFile = JSON.stringify({ aggregate: { counters: { 'vusers.created': 2, 'vusers.failed': 0, 'http.requests': 2 }, summaries: { 'http.response_time': { min: 1, max: 2, mean: 1.5, p95: 2, p99: 2 } } } });
    const r = await runArtillery(withTarget());
    expect(r.error).toBeUndefined();
    expect(r.success).toBe(true);
  });
});

describe('RESTler: a compile or fuzz that did not run is a failed result', () => {
  const rl = () => runRESTler(job({ targetUrl: 'http://127.0.0.1:8080/', openapiSpecPath: 'openapi.json' } as Partial<ScanJobData>));

  it('python3 cannot be started', async () => {
    state.mode = 'enoent';
    const r = await rl();
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^RESTler compile could not be started \(ENOENT.*so the API described by openapi\.json was NOT checked$/);
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(false);
  });

  it('a compile that exits non-zero (not the missing-module case) stops before the fuzz', async () => {
    state.mode = 'empty';
    state.status = 1;
    state.stderr = 'Error: the API spec could not be parsed\n';
    const r = await rl();
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^RESTler compile printed no report \(exit status 1; it said: Error: the API spec could not be parsed\)/);
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(false);
  });

  it('a fuzz run that exits non-zero is a failed result, not a fuzz run that found nothing', async () => {
    state.fuzzStatus = 1;
    state.stderr = 'Traceback (most recent call last):\n';
    const r = await rl();
    expect(r).toMatchObject({ success: false, findings: [] });
    expect(r.error).toMatch(/^RESTler fuzz-lean printed no report \(exit status 1; it said: Traceback \(most recent call last\):\), so the API described by openapi\.json was NOT checked$/);
  });

  it('a compile that succeeds runs the fuzz step (control)', async () => {
    const r = await rl();
    expect(state.calls.some((c) => c.includes('fuzz-lean'))).toBe(true);
    expect(r.success).toBe(true);
  });
});
