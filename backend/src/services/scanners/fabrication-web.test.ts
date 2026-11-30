/**
 * Web/DAST adapters: a finding must be something the tool found, and "covered"
 * must mean the tool's own report shows it analysed something.
 *
 * Fixtures under __fixtures__/fabrication-web/ are real tool output captured in
 * the scanner images (`--network none`, a local Python test server in the
 * container): ffuf 2.3.0, newman 6.2.3, lychee 0.23.0, Artillery 2.0.21,
 * axe 4.13.0, pa11y 9.1.1 / pa11y-ci 4.1.1, ZAP 2.17.0 (daemon), sqlmap 1.10.9,
 * locust 2.47.0. "unreach" fixtures ran against a closed port (127.0.0.1:9).
 */
import { describe, it, expect, vi, beforeAll, beforeEach } from 'vitest';
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { __testOnly } from './spawn/chokepoint.js';

const FX = path.join(__dirname, '__fixtures__', 'fabrication-web');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** What one fake tool invocation does: files it writes, what it prints, how it exits. */
interface Reply { stdout?: string; stderr?: string; code?: number; files?: Record<string, string> }
type Responder = (file: string, args: string[]) => Reply;

const state = vi.hoisted(() => ({
  responder: null as null | ((file: string, args: string[]) => { stdout?: string; stderr?: string; code?: number; files?: Record<string, string> }),
  execResponder: null as null | ((cmd: string) => string),
  calls: [] as Array<{ file: string; args: string[] }>,
  pa11yCiConfig: null as string | null,
}));

vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  const { writeFileSync: write, mkdirSync: mkdir } = await import('node:fs');
  const { dirname } = await import('node:path');
  const { promisify: p } = await import('node:util');
  const answer = (file: string, args: string[]) => {
    state.calls.push({ file, args });
    const r = state.responder ? state.responder(file, args) : {};
    for (const [f, body] of Object.entries(r.files ?? {})) {
      mkdir(dirname(f), { recursive: true });
      write(f, body);
    }
    return { stdout: r.stdout ?? '', stderr: r.stderr ?? '', code: r.code ?? 0 };
  };
  const execFile = vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const r = answer(file, args);
    const err = r.code ? Object.assign(new Error(`Command failed: ${file}`), { code: r.code, stdout: r.stdout, stderr: r.stderr }) : null;
    if (callback) callback(err, r.stdout, r.stderr);
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  });
  // runTool reaches execFile through util.promisify, which resolves {stdout, stderr}.
  (execFile as unknown as Record<symbol, unknown>)[p.custom] = (file: string, args: string[]) => {
    const r = answer(file, args);
    if (r.code) return Promise.reject(Object.assign(new Error(`Command failed: ${file}`), { code: r.code, stdout: r.stdout, stderr: r.stderr }));
    return Promise.resolve({ stdout: r.stdout, stderr: r.stderr });
  };
  const exec = vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    const stdout = state.execResponder ? state.execResponder(cmd) : '';
    if (callback) callback(null, { stdout, stderr: '' });
    return { on: vi.fn() };
  });
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({ ...actual, execFile, exec, spawn: vi.fn(() => ({ on: vi.fn(), unref: vi.fn() })) });
});

// pa11y-ci reads the project's config from /scan-target, which a test host does not have.
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return { ...actual, existsSync: vi.fn((f: string) => (f === '/scan-target/.pa11yci' ? state.pa11yCiConfig !== null : actual.existsSync(f))) };
});
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: vi.fn((f: string, enc?: unknown) => (f === '/scan-target/.pa11yci' && state.pa11yCiConfig !== null
      ? Promise.resolve(state.pa11yCiConfig)
      : (actual.readFile as (a: string, b?: unknown) => Promise<string>)(f, enc))),
  };
});
// The newman and pa11y binaries are extended-image tools; these tests are the tool path.
vi.mock('./extended-image.js', async (orig) => ({
  ...(await orig<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

function job(over: Partial<ScanJobData> = {}): ScanJobData {
  return { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8099/', ...over } as unknown as ScanJobData;
}

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

const argAfter = (args: string[], flag: string) => args[args.indexOf(flag) + 1];
const respond = (fn: Responder) => { state.responder = fn; };

beforeAll(() => {
  // zap.ts reads ZAP_TOOLS_DIR when it is first imported.
  const tools = mkdtempSync(path.join(tmpdir(), 'fab-web-zap-'));
  mkdirSync(path.join(tools, 'ZAP_2.17.0'));
  writeFileSync(path.join(tools, 'ZAP_2.17.0', 'zap-baseline.py'), '#!/usr/bin/env python3\n');
  process.env.ZAP_TOOLS_DIR = tools;
  __testOnly.trustTestDir(tools); // fixture dir: exempt from the chokepoint's writable-root rule
});
beforeEach(() => {
  state.responder = null;
  state.execResponder = null;
  state.calls.length = 0;
  state.pa11yCiConfig = null;
});

// ─── ffuf ────────────────────────────────────────────────────────────────────
describe('ffuf results', () => {
  // ffuf 2.3.0 in the scanner image against loopback servers, run with the
  // adapter's argv (`-ac`): __fixtures__/ffuf/ffuf-<case>-ac.{json,stderr}.
  //   catchall  every path 200 with one body, plus a real /admin page
  //   normal    404 except /admin
  //   closed    nothing listening
  //   dies      the server exits after 200 requests
  const FF = path.join(__dirname, '__fixtures__', 'ffuf');
  const ff = (n: string) => readFileSync(path.join(FF, n), 'utf8');
  const OK_STDERR = ':: Progress: [4752/4752] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:01] :: Errors: 0 ::\n';
  const runWith = async (json: string, stderr = OK_STDERR) => {
    respond((file, args) => (file === 'ffuf' ? { stderr, files: { [argAfter(args, '-o')]: json } } : {}));
    const { runFfuf } = await import('./ffuf.js');
    return runFfuf(job());
  };
  const real = (c: string) => runWith(ff(`ffuf-${c}-ac.json`), ff(`ffuf-${c}-ac.stderr`));

  it('an empty result entry `{}` is not an endpoint: 0 findings, never "/unknown (HTTP undefined)"', async () => {
    const r = await runWith('{"results":[{}],"config":{"matchers":{"IsCalibrated":true}}}');
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(true);
  });

  it('real ffuf output: /admin 200 and /boom 500 are findings with their content type', async () => {
    const r = await runWith(fx('ffuf-found.json'));
    expect(r.findings.map((f) => [f.title, f.severity])).toEqual([
      ['Hidden endpoint discovered: /admin (HTTP 200)', 'medium'],
      ['Server error on hidden path: /boom (HTTP 500)', 'high'],
    ]);
    expect(r.findings[0].description).toContain('Content-Type: text/html.');
    expect(r.findings[0].metadata).toMatchObject({ contentType: 'text/html', statusCode: 200 });
    // Captured before `-ac`: ffuf did not calibrate, so the run is not complete.
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('did not auto-calibrate');
  });

  it('runs ffuf with auto-calibration (-ac)', async () => {
    await real('normal');
    const call = state.calls.find((c) => c.file === 'ffuf');
    expect(call?.args).toContain('-ac');
  });

  it('a catch-all server (every path 200) -> only the real page, covered (calibrated)', async () => {
    const r = await real('catchall');
    expect(r.findings.map((f) => f.metadata?.path)).toEqual(['/admin']);
    expect(classify(r)).toBe('covered');
    expect(r.evidence?.configuration).toContain('4752/4752 requests sent, 0 failed');
  });

  it('a normal server with one hidden page -> one finding, covered (positive control)', async () => {
    const r = await real('normal');
    expect(r.findings.map((f) => f.title)).toEqual(['Hidden endpoint discovered: /admin (HTTP 200)']);
    expect(classify(r)).toBe('covered');
  });

  it('a closed port (every request failed) -> target_unreachable gap, not covered 0', async () => {
    const r = await real('closed');
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('4752 error');
    expect(classify(r)).toBe('gap');
  });

  it('a target that dies mid-scan -> analysis_incomplete, not covered', async () => {
    const r = await real('dies');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('4559 failed');
    expect(classify(r)).toBe('gap');
  });

  it('ffuf stopped early (sent < total) with 0 errors -> analysis_incomplete, not covered', async () => {
    const stderr = ':: Progress: [2000/4752] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:01] :: Errors: 0 ::\n';
    const r = await runWith(ff('ffuf-normal-ac.json'), stderr);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('sent 2000 of 4752');
    expect(r.findings.length).toBeGreaterThan(0);
    expect(classify(r)).toBe('gap');
  });

  it('no progress line on stderr -> errored: nothing shows a request was sent', async () => {
    const r = await runWith(ff('ffuf-normal-ac.json'), 'Encountered error(s): 1 errors occured.\n');
    expect(r.success).toBe(false);
    expect(r.error).toContain('printed no request count');
    expect(classify(r)).toBe('errored');
  });

  it('ffufRunEvidence reads the last progress line', async () => {
    const { ffufRunEvidence } = await import('./ffuf.js');
    expect(ffufRunEvidence(ff('ffuf-dies-ac.stderr'))).toEqual({ sent: 4752, total: 4752, errors: 4559 });
    expect(ffufRunEvidence(ff('ffuf-closed-ac.stderr'))).toEqual({ sent: 4752, total: 4752, errors: 4752 });
    expect(ffufRunEvidence('')).toBeNull();
  });

  it('isRealFfufResult needs the fuzzed word and a numeric status', async () => {
    const { isRealFfufResult } = await import('./ffuf.js');
    for (const junk of [{}, null, 'x', { input: {} }, { input: { FUZZ: 'a' } }, { status: 200 }, { input: { FUZZ: ' ' }, status: 200 }, { input: { FUZZ: 'a' }, status: '200' }]) {
      expect(isRealFfufResult(junk)).toBe(false);
    }
    expect(isRealFfufResult({ input: { FUZZ: 'admin' }, status: 200 })).toBe(true);
  });
});

// ─── newman ──────────────────────────────────────────────────────────────────
describe('newman results', () => {
  const runWith = async (json: string) => {
    respond((file, args) => (file === 'newman' ? { code: 1, files: { [argAfter(args, '--reporter-json-export')]: json } } : {}));
    const { runNewman } = await import('./newman.js');
    return runNewman(job({ detectedSpecs: { postmanCollections: ['api.postman_collection.json'] } } as Partial<ScanJobData>));
  };

  it('a failure with an empty error `{"error":{}}` is not a failed test: 0 findings', async () => {
    const r = await runWith(JSON.stringify({ run: { stats: { requests: { total: 2, pending: 0, failed: 0 }, assertions: { total: 2, pending: 0, failed: 0 } }, failures: [{ error: {} }] } }));
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(0);
    expect(r.findings.map((f) => f.title).join()).not.toMatch(/Unknown|undefined/);
  });

  it('a collection with no request (real report, requests.total 0) -> analysis_incomplete gap, never covered', async () => {
    const r = await runWith(fx('newman-empty.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('every request refused (real report) -> target_unreachable gap, not "Test Failed" findings', async () => {
    const r = await runWith(fx('newman-unreach.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('ECONNREFUSED');
    expect(classify(r)).toBe('gap');
  });

  it('a real failing assertion (positive control) is a finding named after its request', async () => {
    const r = await runWith(fx('newman-fail.json'));
    const fail = r.findings.filter((f) => f.ruleId === 'NEWMAN-FAIL');
    expect(fail).toHaveLength(1);
    expect(fail[0].title).toBe('Newman: Test Failed - boom should be 200');
    expect(fail[0].description).toBe('AssertionError: expected response to have status code 200 but got 500');
    expect(r.findings.map((f) => f.ruleId)).toEqual(['NEWMAN-FAIL', 'NEWMAN-HIGH-FAIL']);
    expect(classify(r)).toBe('covered');
  });

  it('isRealNewmanFailure needs an error message and a request or test name', async () => {
    const { isRealNewmanFailure } = await import('./newman.js');
    for (const junk of [{}, null, { error: {} }, { error: { message: '' } }, { error: { message: 'x' } }, { error: { message: 'x' }, source: { name: ' ' } }]) {
      expect(isRealNewmanFailure(junk)).toBe(false);
    }
    expect(isRealNewmanFailure({ error: { message: 'x' }, source: { name: 'req' } })).toBe(true);
    expect(isRealNewmanFailure({ error: { message: 'x', test: 'status 200' } })).toBe(true);
  });
});

// ─── sqlmap ──────────────────────────────────────────────────────────────────
describe('sqlmap results', () => {
  it('real vulnerable output (positive control): findings name the parameter, none is \'unknown\'', async () => {
    respond((file, args) => (file === 'sqlmap'
      ? { stdout: fx('sqlmap-vuln.stdout'), files: { [path.join(argAfter(args, '--output-dir'), '127.0.0.1', 'log')]: fx('sqlmap-vuln.log') } }
      : {}));
    const { runSqlmap } = await import('./sqlmap.js');
    const r = await runSqlmap(job({ targetUrl: 'http://127.0.0.1:8099/form' }));
    expect(r.findings.length).toBeGreaterThan(0);
    for (const f of r.findings) expect(f.title).not.toContain('unknown');
    const fromStdout = r.findings.filter((f) => (f.metadata as Record<string, unknown>).source !== 'sqlmap-log');
    expect(fromStdout.map((f) => (f.metadata as Record<string, unknown>).injectionType)).toEqual(['boolean-based blind', 'UNION query']);
    expect(fromStdout.every((f) => f.title === "SQL Injection: parameter 'id' is injectable")).toBe(true);
    expect(classify(r)).toBe('covered');
  });

  it('parseSqlmapStdout: a vulnerable line that names no parameter is not a finding; a named one is', async () => {
    const { parseSqlmapStdout } = await import('./sqlmap.js');
    expect(parseSqlmapStdout('[INFO] the target is vulnerable to something\n', 'http://t/')).toHaveLength(0);
    const named = parseSqlmapStdout("POST parameter 'q' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N\n", 'http://t/');
    expect(named.map((f) => f.title)).toEqual(["SQL Injection: parameter 'q' is injectable"]);
  });

  it('a parameter named in the login run is not carried into the main run\'s Type/Payload', async () => {
    respond((file, args) => {
      if (file !== 'sqlmap') return {};
      return args.some((a) => a.startsWith('--data='))
        ? { stdout: 'Parameter: user (POST)\n' }
        : { stdout: '    Type: boolean-based blind\n    Payload: id=1 AND 1=1\n' };
    });
    const { runSqlmap } = await import('./sqlmap.js');
    const r = await runSqlmap(job({
      authConfig: { loginUrl: 'http://127.0.0.1:8099/login', username: 'a', password: 'b', usernameField: 'u', passwordField: 'p' },
    } as Partial<ScanJobData>));
    expect(state.calls.filter((c) => c.file === 'sqlmap')).toHaveLength(2);
    expect(r.findings).toHaveLength(0);
  });

  // sqlmap 1.10.9 in the scanner image against loopback servers, adapter argv:
  // sqlmap-{clean,noform,dies,closed}.stdout. sqlmap exits 0 in every case.
  const runOn = async (stdout: string) => {
    respond((file) => (file === 'sqlmap' ? { stdout } : {}));
    const { runSqlmap } = await import('./sqlmap.js');
    return runSqlmap(job({ targetUrl: 'http://127.0.0.1:8301/' }));
  };

  it('a clean form ("all tested parameters do not appear to be injectable") -> covered with 0 findings (negative control)', async () => {
    const r = await runOn(fx('sqlmap-clean.stdout'));
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a closed port ("unable to connect" before any test) -> target_unreachable gap, not covered', async () => {
    const r = await runOn(fx('sqlmap-closed.stdout'));
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain("unable to connect to the target URL ('Connection refused')");
    expect(classify(r)).toBe('gap');
  });

  it('the target goes away mid-scan -> analysis_incomplete, not covered', async () => {
    const r = await runOn(fx('sqlmap-dies.stdout'));
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('lost the target mid-scan');
    expect(classify(r)).toBe('gap');
  });

  it('no forms at the target URL -> nothing was tested: analysis_incomplete, not covered', async () => {
    const r = await runOn(fx('sqlmap-noform.stdout'));
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('found no forms there');
    expect(classify(r)).toBe('gap');
  });

  it('another [CRITICAL] line -> errored, quoting sqlmap', async () => {
    const r = await runOn('[10:00:00] [INFO] testing connection to the target URL\n[10:00:00] [CRITICAL] invalid target URL\n\n[*] ending @ 10:00:00 /2026-10-29/\n');
    expect(r.success).toBe(false);
    expect(r.error).toContain('[CRITICAL] invalid target URL');
    expect(classify(r)).toBe('errored');
  });

  it('no "ending @" line (sqlmap did not finish) or no output at all -> errored', async () => {
    expect(classify(await runOn(fx('sqlmap-clean.stdout').replace(/\[\*\] ending @.*/, '')))).toBe('errored');
    expect(classify(await runOn(''))).toBe('errored');
  });

  // With authConfig sqlmap runs twice: the login form (`--data=`) and the target.
  const AUTH = { authConfig: { loginUrl: 'http://127.0.0.1:8302/login', username: 'a', password: 'b', usernameField: 'u', passwordField: 'p' } } as Partial<ScanJobData>;
  const runAuthMain = async (loginStdout: string, mainStdout: string) => {
    respond((file, args) => (file !== 'sqlmap' ? {} : { stdout: args.some((a) => a.startsWith('--data=')) ? loginStdout : mainStdout }));
    const { runSqlmap } = await import('./sqlmap.js');
    return runSqlmap(job({ targetUrl: 'http://127.0.0.1:8301/', ...AUTH }));
  };

  it('login run unreachable, main run tested clean -> analysis_incomplete (one run reached it), never target_unreachable', async () => {
    const r = await runAuthMain(fx('sqlmap-closed.stdout'), fx('sqlmap-clean.stdout'));
    expect(state.calls.filter((c) => c.file === 'sqlmap')).toHaveLength(2);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('login run tested clean, main run unreachable -> analysis_incomplete, never covered', async () => {
    const r = await runAuthMain(fx('sqlmap-clean.stdout'), fx('sqlmap-closed.stdout'));
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('both runs unreachable -> target_unreachable', async () => {
    const r = await runAuthMain(fx('sqlmap-closed.stdout'), fx('sqlmap-closed.stdout'));
    expect(r.skipReason).toBe('target_unreachable');
  });

  it('a finding in the login run with the main run untested (no forms) -> analysis_incomplete WITH the finding kept', async () => {
    const r = await runAuthMain(fx('sqlmap-vuln.stdout'), fx('sqlmap-noform.stdout'));
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings.length).toBeGreaterThan(0);
    expect(r.findings.every((f) => f.title.startsWith('SQL Injection: parameter'))).toBe(true);
    expect(classify(r)).toBe('gap');
  });

  it('sqlmapRunOutcome: a retry notice alone is not a failure', async () => {
    const { sqlmapRunOutcome } = await import('./sqlmap.js');
    expect(sqlmapRunOutcome("[INFO] searching for forms\n[CRITICAL] unable to connect to the target URL. sqlmap is going to retry the request(s)\n[*] ending @ x\n")).toEqual({ kind: 'tested' });
    expect(sqlmapRunOutcome(fx('sqlmap-vuln.stdout'))).toEqual({ kind: 'tested' });
  });
});

// ─── artillery ───────────────────────────────────────────────────────────────
describe('artillery results', () => {
  const runWith = async (json: string) => {
    respond((file, args) => {
      if (file === 'find') return { stdout: '/scan-target/artillery.yml\n' }; // the config search is argv now
      return file === 'artillery' ? { files: { [argAfter(args, '--output')]: json } } : {};
    });
    const { runArtillery } = await import('./artillery.js');
    return runArtillery(job());
  };

  it('every request refused (real report: http.requests 4, no response) -> target_unreachable gap', async () => {
    const r = await runWith(fx('artillery-unreach.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('ECONNREFUSED x4');
    expect(classify(r)).toBe('gap');
  });

  it('no request counted (the audit input) -> analysis_incomplete gap', async () => {
    const r = await runWith('{"aggregate":{"counters":{"vusers.failed":10,"errors.ECONNREFUSED":10}}}');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('a report with no aggregate block -> errored', async () => {
    const r = await runWith('{"intermediate":[]}');
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('real responses (positive control): the 500s are an error-rate finding', async () => {
    const r = await runWith(fx('artillery-ok.json'));
    expect(r.findings.map((f) => f.ruleId)).toEqual(['ARTILLERY-ERR']);
    expect(classify(r)).toBe('covered');
  });
});

// ─── axe-core ────────────────────────────────────────────────────────────────
describe('axe-core results', () => {
  const runWith = async (json: string, targetUrl = 'http://127.0.0.1:8099/') => {
    respond((file, args) => (file === 'axe' ? { files: { [path.join(argAfter(args, '--dir'), argAfter(args, '--save'))]: json } } : {}));
    const { runAxeCore } = await import('./axe-core.js');
    return runAxeCore(job({ targetUrl }));
  };

  it('unreachable target (real report of Chrome\'s error page) -> target_unreachable, not 3 violations', async () => {
    const r = await runWith(fx('axe-unreach.json'), 'http://127.0.0.1:9/');
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(r.skipHint).toContain('chrome-error://');
    expect(classify(r)).toBe('gap');
  });

  it('a page result in which no rule was evaluated -> analysis_incomplete gap', async () => {
    const r = await runWith('[{"url":"http://127.0.0.1:8099/","violations":[],"passes":[],"incomplete":[],"inapplicable":[]}]');
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('real clean page -> covered with 0 findings', async () => {
    const r = await runWith(fx('axe-clean.json'));
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real page with violations (positive control) -> its two violations', async () => {
    const r = await runWith(fx('axe-img.json'), 'http://127.0.0.1:8099/img');
    expect(r.findings.map((f) => f.ruleId)).toEqual(['AXECORE-IMAGE-ALT', 'AXECORE-PAGE-HAS-HEADING-ONE']);
    expect(classify(r)).toBe('covered');
  });
});

// ─── lychee ──────────────────────────────────────────────────────────────────
describe('lychee results', () => {
  const runWith = async (stdout: string) => {
    // Both the file search and lychee itself are argv now.
    respond((file) => (file === 'find' ? { stdout: '/scan-target/README.md\n' } : file === 'lychee' ? { stdout } : {}));
    const { runLychee } = await import('./lychee.js');
    return runLychee(job());
  };

  it('real report with total 0 (docs with no link) -> analysis_incomplete gap, never covered', async () => {
    const r = await runWith(fx('lychee-nolinks.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('every link excluded -> analysis_incomplete gap', async () => {
    const r = await runWith('{"total":2,"successful":0,"excludes":2,"errors":0,"error_map":{}}');
    expect(r.skipReason).toBe('analysis_incomplete');
  });

  it('no output -> errored', async () => {
    const r = await runWith('');
    expect(r.success).toBe(false);
    expect(r.error).toContain('printed no report');
    expect(classify(r)).toBe('errored');
  });

  it('an empty failure entry `{}` is dropped, not a crash or a finding', async () => {
    const r = await runWith('{"total":1,"excludes":0,"errors":1,"error_map":{"/scan-target/a.md":[{}]}}');
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(0);
  });

  it('real broken links (positive control): lychee 0.23 `error_map` entries are findings', async () => {
    const r = await runWith(fx('lychee-links.json'));
    expect(r.findings.map((f) => (f.metadata as Record<string, unknown>).url)).toEqual(['file:///p/lyc-links/nothere.md', 'http://127.0.0.1:8099/missing']);
    expect(r.findings[1].description).toContain('HTTP 404');
    expect(classify(r)).toBe('covered');
  });
});

// ─── pa11y ───────────────────────────────────────────────────────────────────
describe('pa11y results', () => {
  const single = async (stdout: string, code: number) => {
    respond((file) => (file === 'pa11y' ? { stdout, code } : {}));
    const { runPa11y } = await import('./pa11y.js');
    return runPa11y(job());
  };
  const ci = async (report: string, code = 0) => {
    state.pa11yCiConfig = JSON.stringify({ urls: ['http://127.0.0.1:8099/'] });
    respond((file) => (file === 'pa11y-ci' ? { stdout: report, code } : {}));
    const { runPa11y } = await import('./pa11y.js');
    return runPa11y(job({ targetUrl: undefined }));
  };

  it('single URL `[{}]` -> 0 findings and not covered, never "Pa11y: Accessibility Issue"', async () => {
    const r = await single('[{}]', 2);
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('REQ-SB-SEC-028: the unreadable-page list in `error` carries no URL userinfo', async () => {
    // The page URL is the target's, and a DAST target reached as `https://user:pass@host`
    // put the credential into `error` verbatim (the list is built from pa11y's report).
    respond((file) => (file === 'pa11y' ? { stdout: '[{}]', code: 2 } : {}));
    const { runPa11y } = await import('./pa11y.js');
    const r = await runPa11y(job({ targetUrl: 'https://user:secret@127.0.0.1:8099/' }));
    expect(r.error, 'the unreadable-page branch did not run — the arm would be vacuous').toMatch(/neither accessibility issues/);
    expect(r.error).not.toContain('user:secret@');
    expect(r.error).toContain('https://[REDACTED]@127.0.0.1:8099/');
  });

  it('single URL: an empty entry next to a real issue is dropped, the issue is kept', async () => {
    const real = (JSON.parse(fx('pa11y-img.json')) as unknown[])[0];
    const r = await single(JSON.stringify([real, {}]), 2);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['WCAG2AA.Principle1.Guideline1_1.1_1_1.H37']);
  });

  it('single URL real issue (positive control) -> the H37 finding', async () => {
    const r = await single(fx('pa11y-img.json'), 2);
    expect(r.findings.map((f) => [f.ruleId, f.title])).toEqual([['WCAG2AA.Principle1.Guideline1_1.1_1_1.H37', 'Pa11y: Missing Image Alt Text']]);
    expect(classify(r)).toBe('covered');
  });

  it('pa11y-ci `{"results":{"<url>":[{}]}}` -> errored, no finding', async () => {
    const r = await ci('{"total":1,"results":{"http://127.0.0.1:8099/":[{}]}}', 2);
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it('pa11y-ci report listing no page while a URL was configured -> errored', async () => {
    const r = await ci('{"total":1,"passes":1,"errors":0,"results":{}}');
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it('pa11y-ci page mapped to `{}` or `null` -> errored, not a clean page', async () => {
    for (const entry of ['{}', 'null']) {
      const r = await ci(`{"total":1,"passes":1,"errors":0,"results":{"http://127.0.0.1:8099/":${entry}}}`);
      expect(classify(r)).toBe('errored');
    }
  });

  it('pa11y-ci real reports: clean -> covered 0; mixed (positive control) -> the H37 finding', async () => {
    const clean = await ci(fx('pa11yci-clean.json'));
    expect(clean.findings).toHaveLength(0);
    expect(classify(clean)).toBe('covered');
    const mixed = await ci(fx('pa11yci-mixed.json'), 2);
    expect(mixed.findings.map((f) => f.filePath)).toEqual(['http://127.0.0.1:8099/img']);
    expect(classify(mixed)).toBe('covered');
  });

  it('isRealPa11yIssue needs a code and a message', async () => {
    const { isRealPa11yIssue } = await import('./pa11y.js');
    for (const junk of [{}, null, { type: 'error' }, { code: 'X' }, { message: 'm' }, { code: '', message: 'm' }]) {
      expect(isRealPa11yIssue(junk)).toBe(false);
    }
    expect(isRealPa11yIssue({ code: 'X', message: 'm' })).toBe(true);
  });
});

// ─── zap ─────────────────────────────────────────────────────────────────────
describe('zap results', () => {
  const runWith = async (json: string) => {
    respond((file, args) => (file === 'timeout' ? { files: { [argAfter(args, '-J')]: json } } : {}));
    const { runZAP } = await import('./zap.js');
    return runZAP(job());
  };

  it('unreachable target (real report: "site":[] and 100% network failure) -> target_unreachable gap', async () => {
    const r = await runWith(fx('zap-unreach.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(classify(r)).toBe('gap');
  });

  it('a parsable report with no site (the audit input) -> analysis_incomplete gap, never covered', async () => {
    const r = await runWith('{"@version":"2.17.0","@generated":"now","site":[]}');
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('an empty alert instance `{}` is not a finding (no "ZAP: undefined")', async () => {
    const r = await runWith('{"site":[{"@name":"http://127.0.0.1:8099","alerts":[{"instances":[{}]},{"pluginid":"1","name":"N","instances":[{}]}]}]}');
    expect(r.findings).toHaveLength(0);
  });

  it('real site scanned with no alerts -> covered with 0 findings', async () => {
    const r = await runWith(fx('zap-noalerts.json'));
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('real alerts (positive control) -> one finding per instance, every one named', async () => {
    const report = JSON.parse(fx('zap-alerts.json')) as { site: Array<{ alerts: Array<{ instances: unknown[] }> }> };
    const instances = report.site.flatMap((s) => s.alerts).reduce((n, a) => n + a.instances.length, 0);
    const r = await runWith(fx('zap-alerts.json'));
    expect(instances).toBeGreaterThan(0);
    expect(r.findings).toHaveLength(instances);
    for (const f of r.findings) {
      expect(f.title).not.toContain('undefined');
      expect(f.filePath).toMatch(/^http:\/\/127\.0\.0\.1:8099/);
    }
    expect(r.findings.map((f) => f.title)).toContain('ZAP: Content Security Policy (CSP) Header Not Set');
    expect(classify(r)).toBe('covered');
  });
});

// ─── locust (no change needed) ───────────────────────────────────────────────
describe('locust: a run that sent no request is already not covered', () => {
  it('real `--json` output of a locustfile whose task sends nothing is `[]`, which the gate catches', async () => {
    state.execResponder = () => '/scan-target/locustfile.py\n';
    respond((file) => (file === 'locust' ? { stdout: fx('locust-notask.json') } : {}));
    const { runLocust } = await import('./locust.js');
    const r = await runLocust(job());
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).not.toBe('covered');
  });
});
