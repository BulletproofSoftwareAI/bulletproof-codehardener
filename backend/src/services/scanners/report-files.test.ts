/**
 * A report a scanner reads back must
 * come from THIS run. Three layers:
 *  1. report-files.ts helpers on the REAL filesystem (no mocks);
 *  2. adapters run twice in sequence, the tool writing a report only the first
 *     time: the second run must never surface the first run's results;
 *  3. a static guard: no adapter source names a fixed /tmp report file again.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import {
  mkdtempSync, mkdirSync, writeFileSync, existsSync, statSync, symlinkSync, utimesSync, readdirSync, readFileSync,
  chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { isFreshReport, moveAsidePlanted, removeScanTempDir, scanTempDir, withScanTempDir } from './report-files.js';
import { __testOnly } from './spawn/chokepoint.js';

// ---------------------------------------------------------------------------
// The tool doubles: a command that matches `rule.match` "writes" `rule.content`
// to the path captured by `rule.path` (a real file, in the adapter's real temp
// dir), or writes nothing when content is null. Covers exec (shell) and
// execFile (argv) adapters.
// ---------------------------------------------------------------------------
/** `suffix` appends a file name when the captured path is the tool's output DIRECTORY. */
type Rule = { match: string; path: RegExp; content: string | null; suffix?: string };
let rules: Rule[] = [];
const seen: string[] = [];
/** Canned stdout for probe commands (`find …`, `test -f …`). */
let replies: Array<{ match: string; stdout: string }> = [];
/** stderr an argv (execFile) tool prints, by executable name. */
let execFileStderr: Record<string, string> = {};
function act(cmd: string): void {
  for (const r of rules) {
    if (!cmd.includes(r.match)) continue;
    const m = cmd.match(r.path);
    if (!m) continue;
    const file = r.suffix ? path.join(m[1], r.suffix) : m[1];
    seen.push(file);
    if (r.content !== null) {
      mkdirSync(path.dirname(file), { recursive: true });
      writeFileSync(file, r.content);
    }
  }
}
vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    act(cmd);
    const reply = replies.find((r) => cmd.includes(r.match));
    if (callback) callback(null, { stdout: reply?.stdout ?? '', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const cmd = [file, ...args].join(' ');
    act(cmd);
    // Probes that are now argv (`find …`) get their canned stdout here.
    const reply = replies.find((r) => cmd.includes(r.match));
    if (callback) callback(null, reply?.stdout ?? '', execFileStderr[file] ?? '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

// /scan-target does not exist on the host: its applicability files are virtual.
const virtualTarget = new Map<string, string>();
const targetReads: string[] = [];
const movedAside: string[] = [];
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => virtualTarget.has(p) || actual.existsSync(p),
    lstatSync: ((p: string, ...rest: unknown[]) => (virtualTarget.has(p)
      ? { isFile: () => true, isSymbolicLink: () => false, mtimeMs: Date.now() }
      : (actual.lstatSync as Function)(p, ...rest))) as typeof actual.lstatSync,
    // `test -f` probes are in-process now (argv-exec's testFile: statSync).
    statSync: ((p: string, ...rest: unknown[]) => (virtualTarget.has(p)
      ? { isFile: () => true, isDirectory: () => false, mtimeMs: Date.now() }
      : (actual.statSync as Function)(p, ...rest))) as typeof actual.statSync,
    renameSync: ((from: string, to: string) => {
      if (virtualTarget.has(from)) { movedAside.push(from); virtualTarget.delete(from); return; }
      return actual.renameSync(from, to);
    }) as typeof actual.renameSync,
    readFileSync: ((p: string, ...rest: unknown[]) => {
      if (typeof p === 'string' && p.startsWith('/scan-target/')) targetReads.push(p);
      return virtualTarget.has(p) ? virtualTarget.get(p) : (actual.readFileSync as Function)(p, ...rest);
    }) as typeof actual.readFileSync,
  };
});

const job = {
  scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [],
  targetUrl: 'http://127.0.0.1:9/',
} as unknown as ScanJobData;

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

let savedPath: string | undefined;
beforeAll(() => {
  // cdxgen, dalfox and backstop are extended-image tools; their gate probes PATH.
  savedPath = process.env.PATH;
  const bin = mkdtempSync(path.join(tmpdir(), 'report-files-bin-'));
  for (const t of ['cdxgen', 'dalfox', 'ffuf', 'backstop']) {
    writeFileSync(path.join(bin, t), '#!/bin/sh\nexit 0\n');
    chmodSync(path.join(bin, t), 0o755);
  }
  process.env.PATH = `${bin}:${savedPath}`;
  __testOnly.trustTestDir(bin); // fixture dir: exempt from the chokepoint's writable-root rule
});
afterAll(() => { process.env.PATH = savedPath; });
beforeEach(() => { rules = []; replies = []; execFileStderr = {}; seen.length = 0; virtualTarget.clear(); targetReads.length = 0; movedAside.length = 0; });

// ---------------------------------------------------------------------------
describe('report-files helpers (real filesystem)', () => {
  it('scanTempDir: a new private directory each call; removeScanTempDir removes it', () => {
    const a = scanTempDir('t'); const b = scanTempDir('t');
    expect(a).not.toBe(b);
    expect(statSync(a).mode & 0o777).toBe(0o700);
    removeScanTempDir(a);
    expect(existsSync(a)).toBe(false);
    removeScanTempDir(b);
    removeScanTempDir(null); // never throws
  });

  it('withScanTempDir removes the directory even when the run throws', async () => {
    let seenDir = '';
    await expect(withScanTempDir('t', async (d) => { seenDir = d; writeFileSync(path.join(d, 'r.json'), '{}'); throw new Error('boom'); }))
      .rejects.toThrow('boom');
    expect(seenDir).not.toBe('');
    expect(existsSync(seenDir)).toBe(false);
  });

  it('moveAsidePlanted moves a planted file, directory or symlink out of the way; null when absent', () => {
    const repo = mkdtempSync(path.join(tmpdir(), 'planted-'));
    const f = path.join(repo, 'mutation.json'); writeFileSync(f, '{"planted":true}');
    const d = path.join(repo, '.mutmut-cache'); mkdirSync(d); writeFileSync(path.join(d, 'x'), '1');
    const l = path.join(repo, 'link.json'); symlinkSync('/etc/hosts', l);
    for (const p of [f, d, l]) {
      const moved = moveAsidePlanted(p);
      expect(moved).toMatch(/\.codehardener-preexisting-[0-9a-f]{12}$/);
      expect(existsSync(p)).toBe(false);
    }
    expect(moveAsidePlanted(path.join(repo, 'missing.json'))).toBeNull();
    expect(readdirSync(repo).every((n) => n.includes('.codehardener-preexisting-'))).toBe(true);
  });

  it('isFreshReport: only a regular file written at or after the run start', () => {
    const d = mkdtempSync(path.join(tmpdir(), 'fresh-'));
    const old = path.join(d, 'old.json'); writeFileSync(old, '{}');
    const past = new Date(Date.now() - 60_000); utimesSync(old, past, past);
    const now = path.join(d, 'new.json'); writeFileSync(now, '{}');
    const link = path.join(d, 'link.json'); symlinkSync(now, link);
    const since = Date.now() - 5_000;
    expect(isFreshReport(old, since)).toBe(false);
    expect(isFreshReport(now, since)).toBe(true);
    expect(isFreshReport(link, since)).toBe(false);
    expect(isFreshReport(path.join(d, 'missing.json'), since)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
/** Run the adapter twice; the tool writes a report only on the first run. */
async function twoScans(rule: Omit<Rule, 'content'>, report: string, run: () => Promise<ScannerResult>) {
  rules = [{ ...rule, content: report }];
  const first = await run();
  const firstPath = seen[seen.length - 1];
  rules = [{ ...rule, content: null }];
  const second = await run();
  const secondPath = seen[seen.length - 1];
  return { first, second, firstPath, secondPath };
}

function expectIsolated(firstPath: string, secondPath: string) {
  expect(firstPath).toBeTruthy();
  expect(secondPath).not.toBe(firstPath);
  expect(firstPath.startsWith(tmpdir())).toBe(true);
  // The first run's directory is gone, so nothing later can read it.
  expect(existsSync(path.dirname(firstPath))).toBe(false);
}

describe('adapters: the second scan never reads the first scan\'s report', () => {
  it('jscpd: second run wrote nothing -> errored (was success, 0 findings)', async () => {
    const report = JSON.stringify({ statistics: { total: { percentage: '30' } }, duplicates: [
      { format: 'javascript', lines: 20, fragment: 'x', firstFile: { name: '/scan-target/a.js', startLoc: { line: 1 } }, secondFile: { name: '/scan-target/b.js', startLoc: { line: 1 } } },
    ] });
    const { runJscpd } = await import('./jscpd.js');
    const { first, second, firstPath, secondPath } = await twoScans(
      { match: 'jscpd --reporters json', path: /--output (\S+) /, suffix: 'jscpd-report.json' }, report, () => runJscpd(job));
    expect(first.success).toBe(true);
    expect(first.findings.length).toBeGreaterThan(0);
    expect(second.success).toBe(false);
    expect(second.findings).toHaveLength(0);
    expect(classify(second).classification).toBe('errored');
    expectIsolated(firstPath, secondPath);
  });

  it('cdxgen: second run wrote no SBOM -> errored, never the first SBOM', async () => {
    virtualTarget.set('/scan-target/package.json', '{"name":"t"}');
    const bom = JSON.stringify({ components: [{ name: 'left-pad', version: '1.0.0', purl: 'pkg:npm/left-pad@1.0.0' }], vulnerabilities: [] });
    const { runCdxgen } = await import('./cdxgen.js');
    const { first, second, firstPath, secondPath } = await twoScans(
      { match: 'cdxgen -o', path: /cdxgen -o (\S+) / }, bom, () => runCdxgen(job));
    expect(first.success).toBe(true);
    expect(second.success).toBe(false);
    expect(second.findings).toHaveLength(0);
    expect(classify(second).classification).toBe('errored');
    expectIsolated(firstPath, secondPath);
  });

  it('fast-check: second run wrote no results -> errored (was success, 0 findings)', async () => {
    virtualTarget.set('/scan-target/package.json', JSON.stringify({ name: 't', devDependencies: { 'fast-check': '3.0.0' } }));
    const results = JSON.stringify({ numTotalTests: 1, numPassedTests: 0, numFailedTests: 1, testResults: [
      { name: '/scan-target/prop.test.js', status: 'failed', assertionResults: [
        { fullName: 'reverse twice', title: 'reverse twice', status: 'failed', ancestorTitles: [], failureMessages: ['Property failed after 1 tests\nCounterexample: [[1,2]]'] },
      ] },
    ] });
    const { runFastCheck } = await import('./fast-check.js');
    const { first, second, firstPath, secondPath } = await twoScans(
      { match: 'npx --yes jest --testPathPattern', path: /--outputFile=(\S+)/ }, results, () => runFastCheck(job));
    expect(first.findings.length).toBeGreaterThan(0);
    expect(second.success).toBe(false);
    expect(second.findings).toHaveLength(0);
    expect(classify(second).classification).toBe('errored');
    expectIsolated(firstPath, secondPath);
  });

  it('dalfox: second run wrote no output -> errored, never the first run\'s XSS finding', async () => {
    // dalfox 3's report: the finding plus `meta`, whose target_summary is the evidence that the run reached the target.
    const out = JSON.stringify({
      findings: [{ type: 'V', inject_type: 'inHTML', detection_method: 'reflection', method: 'GET', data: 'http://127.0.0.1:9/?q=x', param: 'q', payload: '<svg>', evidence: 'e', cwe: 'CWE-79', severity: 'High' }],
      meta: { dalfox_version: '3.2.4', findings_count: 1, incomplete: false, target_summary: [{ target: 'http://127.0.0.1:9/?q=x', status: 'findings', findings_count: 1 }] },
    });
    const { runDalfox } = await import('./dalfox.js');
    const { first, second, firstPath, secondPath } = await twoScans(
      { match: 'dalfox scan', path: /--output (\S+)/ }, out, () => runDalfox(job));
    expect(first.findings.length).toBeGreaterThan(0);
    expect(second.findings).toHaveLength(0);
    // The tool writes its file on every completed run, so none means it never ran.
    expect(second.success).toBe(false);
    expect(classify(second).classification).toBe('errored');
    expectIsolated(firstPath, secondPath);
  });

  it('ffuf: second run wrote no output -> errored, never the first run\'s endpoints', async () => {
    execFileStderr = { ffuf: ':: Progress: [4752/4752] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:01] :: Errors: 0 ::\n' };
    const out = JSON.stringify({ results: [{ input: { FUZZ: 'admin' }, position: 1, status: 200, length: 10, words: 1, lines: 1, content_type: 'text/html', redirectlocation: '', url: 'http://127.0.0.1:9/admin', resultfile: '', host: '127.0.0.1:9' }], config: { matchers: { IsCalibrated: true } } });
    const { runFfuf } = await import('./ffuf.js');
    const { first, second, firstPath, secondPath } = await twoScans(
      { match: 'ffuf -u', path: / -o (\S+) / }, out, () => runFfuf(job));
    expect(first.findings.length).toBeGreaterThan(0);
    expect(second.findings).toHaveLength(0);
    // The tool writes its file on every completed run, so none means it never ran.
    expect(second.success).toBe(false);
    expect(classify(second).classification).toBe('errored');
    expectIsolated(firstPath, secondPath);
  });

  it('c8: a coverage summary committed in the repo is never read; c8 writing nothing is not coverage', async () => {
    virtualTarget.set('/scan-target/package.json', '{"name":"t"}');
    const perfect = JSON.stringify({ total: { lines: { total: 10, covered: 10, pct: 100 }, branches: { pct: 100 }, functions: { pct: 100 } } });
    virtualTarget.set('/scan-target/coverage/coverage-summary.json', perfect);
    virtualTarget.set('/scan-target/.nyc_output/coverage-summary.json', perfect);
    rules = [{ match: 'npx --yes c8', path: /--reports-dir (\S+) /, content: null }];
    const { runC8 } = await import('./c8.js');
    const r = await runC8(job);
    expect(targetReads.filter((p) => p.includes('coverage'))).toEqual([]);
    expect(r.skipped).toBe(true);
    expect(r.findings).toHaveLength(0);
    expect(r.rawOutput).not.toContain('100');
    expect(seen[0]?.startsWith(tmpdir())).toBe(true);
  });
});

describe('adapters: a report committed in the repo is never trusted', () => {
  it('pitest: a planted all-killed mutations.xml, pitest writes nothing -> moved aside, errored', async () => {
    virtualTarget.set('/scan-target/pom.xml', '<project/>');
    const planted = '/scan-target/target/pit-reports/mutations.xml';
    virtualTarget.set(planted, '<mutations><mutation detected="true" status="KILLED" numberOfTestsRun="1">'
      + '<sourceFile>A.java</sourceFile><mutatedClass>A</mutatedClass><mutatedMethod>f</mutatedMethod><lineNumber>1</lineNumber>'
      + '<mutator>org.pitest.mutationtest.engine.gregor.mutators.MathMutator</mutator><description>d</description></mutation></mutations>');
    replies = [{ match: 'find /scan-target', stdout: '/scan-target/src/test/java/ATest.java\n' }];
    const { runPitest } = await import('./pitest.js');
    const r = await runPitest(job);
    expect(movedAside).toContain(planted);
    expect(r.success).toBe(false);
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('errored');
  });

  it('backstop (repo config): a planted report with a failure is moved aside; nothing written -> errored', async () => {
    const planted = '/scan-target/backstop_data/json_report/jsonReport.json';
    virtualTarget.set(planted, JSON.stringify({ testSuite: 'x', tests: [{ pair: { label: 'home', viewportLabel: 'desktop', diff: { misMatchPercentage: '50' }, url: 'u' }, status: 'fail' }] }));
    virtualTarget.set('/scan-target/backstop.json', '{}'); // the repo's own config (in-process `test -f`)
    const { runBackstop } = await import('./backstop.js');
    const r = await runBackstop({ ...job, targetUrl: undefined } as unknown as ScanJobData);
    expect(movedAside).toContain(planted);
    expect(targetReads).not.toContain(planted);
    expect(r.success).toBe(false);
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('errored');
  });

  it('backstop (auto config for the target URL): no report from the test run -> errored, not "baseline captured"', async () => {
    // No /scan-target/backstop.json in the virtual target: the in-process `test -f` finds none.
    rules = [{ match: 'backstop test --config=', path: /--config=(\S+)/, content: null }];
    const { runBackstop } = await import('./backstop.js');
    const r = await runBackstop(job);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/no report/);
    expect(seen[0]?.startsWith(tmpdir())).toBe(true);
  });
});

// ---------------------------------------------------------------------------
describe('static guard: no adapter reads a fixed /tmp report file', () => {
  const dir = path.dirname(new URL(import.meta.url).pathname);
  const sources = readdirSync(dir).filter((n) => n.endsWith('.ts') && !n.endsWith('.test.ts'));
  // A fixed file or directory name under /tmp, quoted or inside a command template.
  // Date.now()-suffixed names are unique per run and are not matched.
  const FIXED = /\/tmp\/[A-Za-z0-9_.-]+(?:\.(?:json|xml|txt)|-out(?:-auth)?|-coverage|-seeds|_data)\b(?!-\$\{)/;

  // Fixed paths that are NOT report reads, each with the reason. Exact lines, so
  // any other use of these names (a read-back added later) still fails.
  const NOT_A_REPORT_READ: Record<string, string> = {
    "const OUTPUT_FILE = '/tmp/schemathesis-report.json';":
      'schemathesis: --cassette-path is written, never read back (results come from stdout)',
    ".then(({ stdout: sbom }) => writeFile('/tmp/sbom-cyclonedx.json', sbom, { mode: 0o600, flag: SBOM_WRITE_FLAGS }))":
      'syft: the CycloneDX file is write-only (writeFile truncates it; nothing reads it)',
  };

  it('scanner sources contain no fixed /tmp report path', () => {
    const offenders = sources.flatMap((n) => readFileSync(path.join(dir, n), 'utf8').split('\n')
      .map((l, i) => ({ n, i: i + 1, l }))
      .filter(({ l }) => FIXED.test(l) && !/^\s*(\/\/|\*)/.test(l) && !(l.trim() in NOT_A_REPORT_READ)));
    expect(offenders.map(({ n, i, l }) => `${n}:${i}: ${l.trim()}`)).toEqual([]);
  });

  it('the guard itself matches the old shapes', () => {
    for (const old of ["'/tmp/jest-results.json'", '--outputFile=/tmp/fc-results.json', "'/tmp/afl-out'",
      "'/tmp/sqlmap-out-auth'", '/tmp/c8-coverage/coverage-summary.json', "'/tmp/backstop_data/bitmaps_test'"]) {
      expect(FIXED.test(old)).toBe(true);
    }
    expect(FIXED.test('`/tmp/locust-stats-${Date.now()}.json`')).toBe(false);
  });
});
