import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { RunToolOptions, ToolRun } from './run-tool.js';
import { __testOnly } from './spawn/chokepoint.js';

/**
 * REQ-SB-074 … REQ-SB-077 — per-requirement acceptance for the four scanners
 * that had never produced a finding.
 *
 * ── What is mocked here, and what deliberately is not ───────────────────────
 * `runTool` is mocked; `fs` is NOT. Every one of these scanners now decides its
 * verdict from an artefact on disk, and the fabricated frames this increment
 * removes (`|| echo "[]"`, `catch { stdout = '{}' }`) all lived in the gap
 * between "the tool ran" and "a report exists". Mocking the filesystem as well
 * would mock away exactly that gap. So the `runTool` stubs WRITE THE REPORT the
 * real tools write, at the path the scanner asked for, and the scanner then
 * reads it for real — which is what makes "no report was produced" a case these
 * tests can actually reach.
 *
 * `runTool` itself is covered against real subprocesses in `run-tool.test.ts`.
 */

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
// These tests exercise the TOOL path, i.e. the tool is installed (the opt-in
// scanner-extended image). The default image, where it is absent, is pinned by
// extended-image.test.ts.
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

const runToolMock = vi.hoisted(() => vi.fn());
vi.mock('./run-tool.js', () => ({ runTool: runToolMock }));

const spawnMock = vi.hoisted(() => vi.fn(() => ({ on: vi.fn(), unref: vi.fn() })));
vi.mock('child_process', async () => {
  const actual = await vi.importActual<typeof import('child_process')>('child_process');
  const { isArgvExecSpawn } = await import('./__fixtures__/spawn-from-execfile.js');
  const spawn = (file: string, args: string[], opts: unknown) =>
    isArgvExecSpawn(opts) ? actual.spawn(file, args, opts as import('child_process').SpawnOptions) : (spawnMock as (...a: unknown[]) => unknown)(file, args, opts);
  return { ...actual, spawn };
});

function toolRun(overrides: Partial<ToolRun> = {}): ToolRun {
  return {
    outcome: 'clean',
    success: true,
    stdout: '',
    stderr: '',
    code: 0,
    killed: false,
    signal: null,
    durationMs: 5,
    ...overrides,
  };
}

function jobData(overrides: Partial<ScanJobData> = {}): ScanJobData {
  return {
    scanId: 'test-scan',
    projectId: 'test-project',
    userId: 'test-user',
    profile: 'full',
    branch: 'main',
    scanners: [],
    ...overrides,
  } as ScanJobData;
}

/** Every argv `runTool` was called with, flattened, so flag assertions read plainly. */
// runTool(adapter, command, args, options): the adapter id comes first.
function argvOf(callIndex = 0): string[] {
  return (runToolMock.mock.calls[callIndex]?.[2] ?? []) as string[];
}

function optionsOf(callIndex = 0): RunToolOptions {
  return (runToolMock.mock.calls[callIndex]?.[3] ?? {}) as RunToolOptions;
}

/**
 * Read a file with the REAL `fs`, bypassing any `vi.doMock('fs/promises')` a
 * describe block has installed for the scanner under test.
 */
async function readTestFile(file: string): Promise<string> {
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises');
  return fs.readFile(file, 'utf-8');
}

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  __testOnly.trustTestDir(dir); // fixture dir: exempt from the chokepoint's writable-root rule
  tempDirs.push(dir);
  return dir;
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.resetModules();
});

/**
 * nuclei pins its DNS to the container's nameservers (read from resolv.conf)
 * and refuses to run without one; point it at a fixture so the result does not
 * depend on the machine running the tests. Call after vi.resetModules.
 */
async function pinNucleiResolver(text = 'nameserver 192.0.2.53\n'): Promise<string> {
  const f = path.join(tempDir('nuclei-resolv-'), 'resolv.conf');
  writeFileSync(f, text);
  const n = await import('./nuclei.js');
  n.NUCLEI_SCOPE_PATHS.resolvConf = f;
  // No operator mount and no first-party mount: the roots are the test's own.
  n.NUCLEI_SCOPE_PATHS.operatorMount = path.join(path.dirname(f), 'no-mount');
  n.NUCLEI_SCOPE_PATHS.firstPartyDir = path.join(path.dirname(f), 'no-configs');
  return f;
}

afterEach(() => {
  vi.unstubAllEnvs();
  while (tempDirs.length) rmSync(tempDirs.pop() as string, { recursive: true, force: true });
});

// ═══════════════════════════════════════════════════════════════════════════
// REQ-SB-074 — zap
// ═══════════════════════════════════════════════════════════════════════════

/** A minimal ZAP JSON report in the shape `parseAlerts()` already handles. */
const ZAP_REPORT = JSON.stringify({
  '@version': '2.17.0',
  '@generated': 'now',
  site: [{
    '@name': 'http://target', '@host': 'target', '@port': '80', '@ssl': 'false',
    alerts: [{
      pluginid: '10038', alertRef: '10038', alert: 'CSP', name: 'Content Security Policy Header Not Set',
      riskcode: '1', confidence: '3', riskdesc: 'Medium', desc: 'No CSP header',
      instances: [{ uri: 'http://target/', method: 'GET' }],
      count: '1', solution: 'Set the header', cweid: '693', wascid: '15', sourceid: '3',
    }],
  }],
});

async function loadZap(toolsDir: string) {
  vi.stubEnv('ZAP_TOOLS_DIR', toolsDir);
  vi.resetModules();
  // The reset re-instantiates the chokepoint zap.js will import: trust the fake install on THAT one.
  (await import('./spawn/chokepoint.js')).__testOnly.trustTestDir(toolsDir);
  return import('./zap.js');
}

describe('REQ-SB-074 — zap resolves ZAP_HOME by discovery', () => {
  it('resolves the install that EXISTS, and reports its real version', async () => {
    const tools = tempDir('zap-tools-');
    mkdirSync(path.join(tools, 'ZAP_2.17.0'));
    const { resolveZapHome } = await loadZap(tools);

    expect(resolveZapHome()).toEqual({
      home: path.join(tools, 'ZAP_2.17.0'),
      version: '2.17.0',
    });
  });

  it('picks the highest version NUMERICALLY when several match', async () => {
    // Lexically `'2.9.0' > '2.17.0'`, so a string sort picks 2.9.0 — a bug that
    // bites exactly once, the day a second install appears, and looks fine
    // forever after.
    const tools = tempDir('zap-tools-');
    mkdirSync(path.join(tools, 'ZAP_2.9.0'));
    mkdirSync(path.join(tools, 'ZAP_2.17.0'));
    const { resolveZapHome } = await loadZap(tools);

    expect(resolveZapHome()?.version).toBe('2.17.0');
  });

  it('an EMPTY tools dir fails loudly, naming the searched pattern', async () => {
    const tools = tempDir('zap-tools-');
    const { runZAP } = await loadZap(tools);

    const result = await runZAP(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain(`${tools}/ZAP_*`);
    expect(result.findings).toEqual([]);
    // The absence of findings must not read as a clean DAST scan.
    expect(result.skipped).not.toBe(true);
  });

  it('does NOT pay the ~60 s daemon dead-wait before failing', async () => {
    // The old code carried the broken ${ZAP_HOME} into BOTH fallbacks, so a
    // missing install cost a full daemon readiness loop and then returned
    // `success: true`. Nothing may be executed at all on this path.
    const tools = tempDir('zap-tools-');
    const { runZAP } = await loadZap(tools);

    const started = Date.now();
    await runZAP(jobData({ targetUrl: 'http://target/' }));

    expect(Date.now() - started).toBeLessThan(1000);
    expect(runToolMock).not.toHaveBeenCalled();
    expect(spawnMock).not.toHaveBeenCalled();
  });

  it('reaches zap.sh under the RESOLVED version and attests to that version', async () => {
    const tools = tempDir('zap-tools-');
    const zapHome = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(zapHome);
    // The chokepoint starts only the launcher that EXISTS in a discovered install.
    writeFileSync(path.join(zapHome, 'zap.sh'), '#!/bin/sh\n');
    const { runZAP } = await loadZap(tools);

    // Daemon comes up; spider and active scan report complete immediately; the
    // export writes the report the way curl -o does.
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      if (args.includes('-o')) {
        await writeFile(args[args.indexOf('-o') + 1], ZAP_REPORT, 'utf-8');
        return toolRun();
      }
      if (args.some((a) => a.includes('/view/status/'))) {
        return toolRun({ stdout: '{"status":"100"}', outcome: 'findings' });
      }
      return toolRun();
    });

    const result = await runZAP(jobData({ targetUrl: 'http://target/' }));

    // `zap.sh` under the discovered home is what actually gets launched.
    expect(spawnMock).toHaveBeenCalledWith(
      path.join(zapHome, 'zap.sh'),
      expect.arrayContaining(['-daemon']),
      expect.objectContaining({ detached: true }),
    );
    // site[0].alerts is non-empty and maps to findings.
    expect(result.success).toBe(true);
    expect(result.findings.length).toBeGreaterThan(0);
    expect(result.findings[0].cweId).toBe('CWE-693');
    // The FIFTH stale-version site: a report string, not a path, so it survives
    // fixing the other four.
    expect(result.evidence?.configuration).toContain('2.17.0');
    expect(result.evidence?.configuration).not.toContain('2.16.0');
  });

  it('a missing report is a LOUD failure, never a fabricated `{}`', async () => {
    const tools = tempDir('zap-tools-');
    mkdirSync(path.join(tools, 'ZAP_2.17.0'));
    // The chokepoint starts only the launcher that EXISTS in a discovered install.
    writeFileSync(path.join(tools, 'ZAP_2.17.0', 'zap.sh'), '#!/bin/sh\n');
    const { runZAP } = await loadZap(tools);

    // Everything "succeeds" but nothing writes a report — the shape that used
    // to reach `catch { stdout = '{}' }` and return success with zero findings.
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) =>
      (args.some((a) => a.includes('/view/status/'))
        ? toolRun({ stdout: '{"status":"100"}' })
        : toolRun()));

    const result = await runZAP(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/no readable report/);
    expect(result.rawOutput).not.toBe('{}');
  });

  it('every heavy scan site passes an explicit 330 s bound and a 50 MB ceiling', async () => {
    const tools = tempDir('zap-tools-');
    const zapHome = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(zapHome);
    // A baseline script present routes to the heavy python branch.
    writeFileSync(path.join(zapHome, 'zap-baseline.py'), '#!/usr/bin/env python3\n');
    const { runZAP } = await loadZap(tools);

    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      const jIndex = args.indexOf('-J');
      if (jIndex !== -1) await writeFile(args[jIndex + 1], ZAP_REPORT, 'utf-8');
      return toolRun();
    });

    await runZAP(jobData({ targetUrl: 'http://target/' }));

    // The INNER `timeout 300` survives conversion: without it the ordering
    // invariant `inner < exec < SCANNER_TIMEOUT_MS` collapses and an overrun
    // stops being attributable.
    expect(runToolMock).toHaveBeenCalledWith('zap', 'timeout', expect.arrayContaining(['300']), expect.anything());
    expect(argvOf(0)[0]).toBe('300');
    expect(argvOf(0)[1]).toBe('python3');
    expect(argvOf(0)[2]).toBe(path.join(zapHome, 'zap-baseline.py'));
    // Explicit, not inherited: `execFileNoThrow` defaults to 10 MB, which would
    // cut ZAP's ceiling 5×. And NOT harmonised to SCANNER_EXEC_TIMEOUT_MS's
    // 240 s, which would fire before the inner 300 s.
    expect(optionsOf(0).timeout).toBe(330_000);
    expect(optionsOf(0).maxBuffer).toBe(50 * 1024 * 1024);
  });

  it('a failed scan carries the tool stderr into `error` instead of /dev/null', async () => {
    const tools = tempDir('zap-tools-');
    const zapHome = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(zapHome);
    writeFileSync(path.join(zapHome, 'zap-baseline.py'), '#!/usr/bin/env python3\n');
    const { runZAP } = await loadZap(tools);

    runToolMock.mockResolvedValue(toolRun({
      outcome: 'failure',
      success: false,
      failureReason: 'nonzero_exit',
      code: 3,
      stderr: 'ZAP failed to start: java not found',
      error: 'timeout exited 3: ZAP failed to start: java not found',
    }));

    const result = await runZAP(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('java not found');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// REQ-SB-075 — nuclei
// ═══════════════════════════════════════════════════════════════════════════

const NUCLEI_WRN = '[WRN] Loading 1 unsigned templates for scan. Use with caution.';

function nucleiRecord(id: string, severity: string): string {
  return JSON.stringify({
    'template-id': id,
    'template-path': `/t/${id}.yaml`,
    info: { name: id, author: ['x'], tags: ['t'], severity },
    host: 'target', matched: 'http://target/', 'matched-at': 'http://target/',
    timestamp: 'now',
  });
}

/** A template root holding one real template. */
function templateRoot(prefix: string): string {
  const dir = tempDir(prefix);
  writeFileSync(path.join(dir, 'check.yaml'), 'id: check\n');
  return dir;
}

describe('REQ-SB-075 — nuclei template discovery', () => {
  it('a directory holding only .gitkeep does NOT count as a template root', async () => {
    // `existsSync('/nuclei-templates')` is TRUE for exactly this directory. The
    // old guard passed, `-t` contributed zero templates, and the scan reported
    // clean.
    const empty = tempDir('nuclei-empty-');
    writeFileSync(path.join(empty, '.gitkeep'), '');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', empty);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');

    const { resolveTemplateRoots } = await import('./nuclei.js');
    expect(resolveTemplateRoots()).toEqual([]);
  });

  it('discovery is ADDITIVE — every root holding a template contributes a -t', async () => {
    // First-match-wins would bind to the big upstream store and SILENTLY DROP
    // the first-party custom ruleset.
    const store = templateRoot('nuclei-store-');
    const custom = templateRoot('nuclei-custom-');
    const empty = tempDir('nuclei-empty-');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', `${store},${empty},${custom}`);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');

    const { resolveTemplateRoots } = await import('./nuclei.js');
    expect(resolveTemplateRoots()).toEqual([store, custom]);
  });

  it("the image's own template store is a default root, and the image makes it readable there", async () => {
    const { defaultTemplateCandidates, IMAGE_NUCLEI_TEMPLATES } = await import('./nuclei.js');
    expect(IMAGE_NUCLEI_TEMPLATES).toBe('/opt/nuclei-templates');
    expect(defaultTemplateCandidates()).toContain(IMAGE_NUCLEI_TEMPLATES);
    expect(defaultTemplateCandidates()).toContain('/nuclei-templates');
    expect(defaultTemplateCandidates()).toContain('/configs/nuclei-custom');
    // nuclei's own install store (unpinned, written by a networked run) is not a root.
    expect(defaultTemplateCandidates().some((c) => c.endsWith('/nuclei-templates') && c !== '/nuclei-templates' && c !== IMAGE_NUCLEI_TEMPLATES)).toBe(false);
    // The Dockerfile unpacks the pinned release at that path, readable by the
    // non-root scanner user, and checks it as that user.
    const dockerfile = readFileSync(path.join(__dirname, '..', '..', '..', 'Dockerfile.scanner'), 'utf8');
    expect(dockerfile).toContain(`org.codehardener.nuclei-templates.path="${IMAGE_NUCLEI_TEMPLATES}"`);
    expect(dockerfile).toContain(`chmod -R a+rX,go-w ${IMAGE_NUCLEI_TEMPLATES}`);
    expect(dockerfile).toContain('echo "${NUCLEI_TEMPLATES_SHA256}  /tmp/nuclei-templates.tar.gz" | sha256sum -c -');
    expect(dockerfile).toMatch(/^ARG NUCLEI_TEMPLATES_SHA256=[0-9a-f]{64}$/m);
    // The pin itself, as measured independently (shasum of the v10.5.1 release tarball).
    expect(dockerfile).toContain('ARG NUCLEI_TEMPLATES_VERSION=10.5.1\nARG NUCLEI_TEMPLATES_SHA256=30fe1cfaced4635f886e4a2673641bba86998dceec28e468274524e789aa56eb\n');
    // The build fails on an empty store, and nothing makes the store writable again.
    expect(dockerfile).toMatch(/echo "nuclei-templates v\$\{NUCLEI_TEMPLATES_VERSION\}: \$n templates"; \\\n\s*test "\$n" -gt 0/);
    // The only other chmod naming it is the off-target list: root-owned, 0644.
    expect(dockerfile.match(/chmod [^;\n&]*nuclei-templates/g)).toEqual([`chmod -R a+rX,go-w ${IMAGE_NUCLEI_TEMPLATES}`, 'chmod 0644 /opt/nuclei-templates']);
    expect(dockerfile.match(/nuclei templates readable by \$\(id -un\)/g)).toHaveLength(2);
    expect(dockerfile).not.toMatch(/^RUN .*-update-templates/m);
  });

  it('finds templates nested below the root', async () => {
    const store = tempDir('nuclei-nested-');
    mkdirSync(path.join(store, 'http', 'technologies'), { recursive: true });
    writeFileSync(path.join(store, 'http', 'technologies', 'tech.yaml'), 'id: tech\n');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', store);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');

    const { resolveTemplateRoots } = await import('./nuclei.js');
    expect(resolveTemplateRoots()).toEqual([store]);
  });

  it('no resolvable root is a LOUD skip, not a clean DAST scan', async () => {
    const empty = tempDir('nuclei-empty-');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', empty);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_scanner_templates');
    expect(result.skipHint).toBeTruthy();
    expect(runToolMock).not.toHaveBeenCalled();
  });
});

describe('REQ-SB-075 — nuclei invocation and non-vacuity evidence', () => {
  beforeEach(async () => {
    const store = templateRoot('nuclei-store-');
    const custom = templateRoot('nuclei-custom-');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', `${store},${custom}`);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');
    await pinNucleiResolver();
  });

  it('uses valid v3 flags and drops the ones that caused the blindness', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: `${NUCLEI_WRN}\n${nucleiRecord('tech-detect', 'info')}`,
      stderr: '[INF] Templates loaded for current scan: 10618',
    }));

    const { runNuclei } = await import('./nuclei.js');
    await runNuclei(jobData({ targetUrl: 'http://target/' }));

    const argv = argvOf();
    expect(argv).toContain('-jsonl');   // -json was removed in nuclei v3
    expect(argv).toContain('-omit-raw'); // each raw record embeds a full HTTP exchange
    expect(argv).toContain('-nc');
    expect(argv).not.toContain('-json');
    expect(argv).not.toContain('-silent'); // suppresses the templates-loaded line
  });

  it('never updates or installs templates (-duc) and excludes fuzz,dos,intrusive by default', async () => {
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
    const { runNuclei, NUCLEI_DEFAULT_EXCLUDED_TAGS } = await import('./nuclei.js');
    const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    const argv = argvOf();
    expect(argv).toContain('-duc');
    expect(NUCLEI_DEFAULT_EXCLUDED_TAGS).toBe('fuzz,dos,intrusive');
    expect(argv[argv.indexOf('-etags') + 1]).toBe('fuzz,dos,intrusive');
    expect(r.evidence?.configuration).toContain('templates tagged fuzz,dos,intrusive excluded (NUCLEI_FULL_TEMPLATES=1 runs them)');
  });

  it('NUCLEI_FULL_TEMPLATES=1 runs the full set: no -etags, still -duc, and the evidence says so', async () => {
    vi.stubEnv('NUCLEI_FULL_TEMPLATES', '1');
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 13899' }));
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    expect(argvOf()).not.toContain('-etags');
    expect(argvOf()).toContain('-duc');
    expect(r.evidence?.configuration).toContain('full template set (NUCLEI_FULL_TEMPLATES=1)');
  });

  // The 5 s request timeout is what keeps a run against a slow server inside
  // nuclei's 300 s limit (README, measured); 1 retry is nuclei's own default,
  // passed explicitly so the evidence's "retries 1" is what ran.
  it('passes -timeout 5 and -retries 1, and the evidence states both', async () => {
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    const argv = argvOf();
    expect(argv[argv.indexOf('-timeout') + 1]).toBe('5');
    expect(argv[argv.indexOf('-retries') + 1]).toBe('1');
    expect(r.evidence?.configuration).toContain('request timeout 5s, retries 1');
  });

  for (const value of ['true', 'yes', '0', '']) {
    it(`NUCLEI_FULL_TEMPLATES=${JSON.stringify(value)} does not opt in: -etags stays (only "1" does)`, async () => {
      vi.stubEnv('NUCLEI_FULL_TEMPLATES', value);
      runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
      const { runNuclei } = await import('./nuclei.js');
      const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
      expect(argvOf()[argvOf().indexOf('-etags') + 1]).toBe('fuzz,dos,intrusive');
      expect(r.evidence?.configuration).toContain('templates tagged fuzz,dos,intrusive excluded');
    });
  }

  // Interactsh registers with a third-party server and makes the target call it.
  it('disables Interactsh (-ni) by default, and the evidence says so', async () => {
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    expect(argvOf()).toContain('-ni');
    expect(r.evidence?.configuration).toContain('Interactsh out-of-band testing off (-ni; NUCLEI_INTERACTSH=1 turns it on)');
  });

  it('NUCLEI_INTERACTSH=1 turns out-of-band testing on (no -ni); any other value keeps it off', async () => {
    const { runNuclei } = await import('./nuclei.js');
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
    vi.stubEnv('NUCLEI_INTERACTSH', '1');
    const on = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    expect(argvOf()).not.toContain('-ni');
    expect(argvOf()).toContain('-duc');
    expect(on.evidence?.configuration).toContain('Interactsh out-of-band testing ON');
    // Exactly "1": a padded value is not an opt-in either.
    for (const value of ['true', '0', '', ' 1', '1 ']) {
      runToolMock.mockClear();
      vi.stubEnv('NUCLEI_INTERACTSH', value);
      await runNuclei(jobData({ targetUrl: 'http://target/' }));
      expect(argvOf(), value).toContain('-ni');
    }
  });

  it('NUCLEI_FULL_TEMPLATES=1 does not turn Interactsh on: -ni stays unless NUCLEI_INTERACTSH=1', async () => {
    const { runNuclei } = await import('./nuclei.js');
    runToolMock.mockResolvedValue(toolRun({ stdout: NUCLEI_WRN, stderr: '[INF] Templates loaded for current scan: 10350' }));
    vi.stubEnv('NUCLEI_FULL_TEMPLATES', '1');
    vi.stubEnv('NUCLEI_INTERACTSH', '');
    const r = await runNuclei(jobData({ targetUrl: 'http://target/' }));
    expect(argvOf()).toContain('-ni');
    expect(argvOf()).not.toContain('-etags');
    expect(r.evidence?.configuration).toContain('Interactsh out-of-band testing off');
    runToolMock.mockClear();
    vi.stubEnv('NUCLEI_INTERACTSH', '1');
    await runNuclei(jobData({ targetUrl: 'http://target/' }));
    expect(argvOf()).not.toContain('-ni');
  });

  it('carries NO severity filter — a count near 6,828 is that filter\'s signature', async () => {
    // Measured on one target: with the filter, 6,828 templates and 0 findings;
    // without it, 10,618 templates and 3 findings, every one severity `info`.
    // The filter discarded the entire result set of a live target while still
    // exiting 0 — the vacuity mechanism itself.
    runToolMock.mockResolvedValue(toolRun({
      stdout: NUCLEI_WRN,
      stderr: '[INF] Templates loaded for current scan: 10618',
    }));

    const { runNuclei } = await import('./nuclei.js');
    await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(argvOf()).not.toContain('-severity');
    expect(argvOf().join(' ')).not.toMatch(/critical,high,medium,low/);
  });

  it('passes one -t per resolved root, and names every one in the evidence', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: NUCLEI_WRN,
      stderr: '[INF] Templates loaded for current scan: 10618',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    const roots = (process.env.NUCLEI_TEMPLATES_DIR as string).split(',');
    expect(argvOf().filter((a) => a === '-t')).toHaveLength(2);
    for (const root of roots) {
      expect(argvOf()).toContain(root);
      // A dropped root must be visible in the report, not inferable only from a
      // template count that moved.
      expect(result.evidence?.configuration).toContain(root);
    }
  });

  it('parses the template count off STDERR into evidence.rulesEvaluated', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: `${NUCLEI_WRN}\n${nucleiRecord('a', 'info')}\n${nucleiRecord('b', 'high')}`,
      stderr: '[INF] Templates loaded for current scan: 10618\n',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(true);
    // Asserted `> 0`, not `== 10618`: the count is target-independent but
    // image-dependent.
    expect(result.evidence?.rulesEvaluated).toBeGreaterThan(0);
    expect(result.findings).toHaveLength(2);
    // Per-finding severity is preserved — that is what makes dropping the CLI
    // filter safe.
    expect(result.findings.map((f) => f.severity).sort()).toEqual(['high', 'info']);
  });

  it('N == 0 is a FAILURE, not a clean scan', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr: '[INF] Templates loaded for current scan: 0',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('0 templates');
    expect(result.findings).toEqual([]);
  });

  it('the templates-loaded line missing, with nothing found, is also a failure', async () => {
    runToolMock.mockResolvedValue(toolRun({ stdout: '', stderr: '' }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/Templates loaded for current scan/);
  });

  it('the unsigned-template warning is the ONE tolerated non-JSON line', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: `${NUCLEI_WRN}\n${nucleiRecord('a', 'info')}`,
      stderr: '[INF] Templates loaded for current scan: 10618',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
  });

  it('any OTHER unparseable stdout line reaches `error` instead of a silent catch', async () => {
    // nuclei routes fatals to STDOUT — `flag provided but not defined: -json`
    // was 37 bytes there, exit 2, stderr empty. A bare `catch {}` over the JSONL
    // stream is exactly what let that read as a clean scan.
    runToolMock.mockResolvedValue(toolRun({
      stdout: 'flag provided but not defined: -json',
      stderr: '[INF] Templates loaded for current scan: 10618',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('flag provided but not defined');
  });

  // ═════════════════════════════════════════════════════════════════════════
  // ADV-G4 — templates loaded is not the same claim as target answered.
  //
  // Every stderr string below is REAL, copied from runs in
  // codehardener-scanner-1 (nuclei v3.7.0, full template root). Measured:
  //   unreachable http://127.0.0.1:1     → exit 0, stdout 0 B, templates 10725
  //   reachable   http://backend:4000/…  → exit 0, stdout 4025 B, templates 10725
  // Both load templates. Both exit 0. Only the address nuclei ABANDONS differs.
  // ═════════════════════════════════════════════════════════════════════════

  it('ADV-G4: a target abandoned as unresponsive is a coverage gap, not a clean scan', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped target:80 from target list as found unresponsive permanently: '
        + 'Get "http://target/": cause="port closed or filtered" address=target:80 '
        + 'chain="connection refused"\n'
        + '[INF] Scan completed in 2.712164793s. No results found.',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target/' }));

    // Before ADV-G4 this returned success:true with zero findings: 10,725 > 0
    // satisfied the templates-loaded guard, and nothing else asked whether the
    // target had answered.
    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('target_unreachable');
    expect(result.findings).toEqual([]);
    expect(result.skipHint).toContain('unresponsive');
  });

  it('ADV-G4: abandoning OTHER ports on a reachable target does NOT fail the scan', async () => {
    // The false-positive this guard had to avoid. On the REACHABLE run the same
    // "unresponsive permanently" line appeared twice — for backend:4040 and
    // backend:5814, ports that templates probe — while backend:4000 answered.
    // Keying on the marker alone would have failed a healthy scan; the guard
    // keys on the target's OWN host:port.
    //
    // stdout is EMPTY on purpose, and that is the whole point of this test
    // (gate (e) round 4, HIGH). Its first version carried a nucleiRecord, which
    // made `parsed.records.length === 0` FALSE and short-circuited the candidate
    // block before `candidates.find()` ran — the identical vacuity round 3 fixed
    // in this test's sibling and, wrongly, only in that sibling. It is also the
    // ONLY test pairing a MATCHING host with a NON-matching port, so with it
    // vacuous a hostname-only matcher was invisible: mutating the matcher to
    // `[...abandoned].some(a => a.split(':')[0] === c.split(':')[0])` left all 51
    // tests in this file — and all 1,476 under src/services/scanners/ — GREEN.
    // The bug that mutation hides is not hypothetical: a reachable, genuinely
    // clean target with these routine other-port abandonment lines would be
    // reported `target_unreachable` and priced as a coverage gap, which is
    // exactly the false positive the guard's own comment says it exists to avoid.
    // Empty stdout forces the guard to evaluate its candidates and find no match.
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped target:4040 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" address=target:4040 chain="connection refused"\n'
        + '[INF] Skipped target:5814 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" address=target:5814 chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target:4000/' }));

    expect(result.skipped).toBeUndefined();
    expect(result.success).toBe(true);
  });

  it('ADV-G4: a late abandonment does NOT retract findings the scan already holds', async () => {
    // Pins the `parsed.records.length === 0` precondition at nuclei.ts:363, which
    // its own comment calls load-bearing but which nothing tested (gate (e) round
    // 4, MEDIUM): deleting it left all 51 tests in this file green. Here the
    // target's OWN address is abandoned AND records exist — nuclei plainly reached
    // the target, so the abandonment is a late-scan artefact and the evidence
    // stands. Without the precondition this returns `target_unreachable` and
    // discards a real finding.
    //
    // This gap COMPOUNDED with the one above: the precondition is what made the
    // hostname-only mutation invisible, so applying both mutations together fails
    // the previous test while either alone stayed silent. Each is now pinned by
    // exactly one test.
    runToolMock.mockResolvedValue(toolRun({
      stdout: `${NUCLEI_WRN}\n${nucleiRecord('http-missing-security-headers', 'info')}`,
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped target:4000 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" address=target:4000 chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target:4000/' }));

    expect(result.skipped).toBeUndefined();
    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
  });

  /**
   * Gate (e) re-review, HIGH — the guard above FAILED OPEN on this input.
   *
   * `targetAddress()` built its key with the WHATWG URL parser, which normalises
   * the host, while nuclei receives the RAW `targetUrl` and Go does not. MEASURED
   * in codehardener-scanner-1: `nuclei -u http://BACKEND:4040/` prints
   * `Skipped BACKEND:4040 from target list` — uppercase preserved — so the
   * lookup missed and the dead target was reported as a clean scan again. Every
   * measurement behind the original guard used a lowercase host, which is how it
   * shipped. A capitalised Application URL is an ordinary operator input.
   */
  it('ADV-G4: a CAPITALISED host still matches — the guard must not fail open', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped BACKEND:4040 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" address=BACKEND:4040 chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://BACKEND:4040/' }));

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('target_unreachable');
  });

  it('ADV-G4: matches when nuclei echoes a host the URL parser would have rewritten', async () => {
    // The raw-authority half of the candidate set. `new URL()` punycodes this
    // host to `xn--exmple-cua.com`; nuclei prints what the operator typed.
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped exämple.com:80 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://exämple.com/' }));

    expect(result.skipReason).toBe('target_unreachable');
  });

  it('ADV-G4: a DIFFERENT host that merely differs in case is still not the target', async () => {
    // Case-insensitivity must not become "matches anything": an unrelated host
    // abandoned still leaves the scan un-skipped.
    //
    // stdout is EMPTY on purpose. The first version of this test carried a
    // nuclei record, which made `parsed.records.length === 0` FALSE and
    // short-circuited the whole candidate block before `candidates.find()` was
    // ever reached — so it asserted nothing about matching and would have passed
    // with the matcher deleted. Proven: mutating the matcher to
    // `abandoned.size > 0 ? [...abandoned][0] : undefined` (skip on ANY abandoned
    // address) left all 50 tests in this file green. With empty stdout the guard
    // actually evaluates its candidate set, finds no match, and falls through to
    // the normal success return.
    //
    // The abandoned address shares the target's PORT and differs only in HOST
    // (gate (e) round 4). With `OTHERHOST:4040` this test was strictly subsumed
    // by the de-vacuumed other-ports test above — a leave-one-out run showed
    // every mutation still caught without it. Colliding the port isolates the
    // host dimension on its own: a matcher that compares only ports skips here
    // while the other-ports test (whose ports genuinely differ) stays green, so
    // this is now the sole pin for that mutation.
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped OTHERHOST:4000 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://TARGET:4000/' }));

    expect(result.skipped).toBeUndefined();
    expect(result.success).toBe(true);
  });

  it('ADV-G4: the target address is matched on its EXPLICIT port when the URL carries one', async () => {
    runToolMock.mockResolvedValue(toolRun({
      stdout: '',
      stderr:
        '[INF] Templates loaded for current scan: 10725\n'
        + '[INF] Skipped target:4000 from target list as found unresponsive permanently: '
        + 'cause="port closed or filtered" address=target:4000 chain="connection refused"',
    }));

    const { runNuclei } = await import('./nuclei.js');
    const result = await runNuclei(jobData({ targetUrl: 'http://target:4000/' }));

    expect(result.skipReason).toBe('target_unreachable');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// REQ-SB-076 — pa11y
// ═══════════════════════════════════════════════════════════════════════════

const PA11Y_ISSUES = JSON.stringify([
  {
    code: 'WCAG2AA.Principle2.Guideline2_4.2_4_2.H25.1.NoTitleEl',
    type: 'error', typeCode: 1, message: 'The html element should have a title',
    context: '<html>', selector: 'html', runner: 'htmlcs', runnerExtras: {},
  },
  {
    code: 'WCAG2AA.Principle1.Guideline1_3.1_3_1.H57.2',
    type: 'error', typeCode: 1, message: 'The html element should have a lang attribute',
    context: '<html>', selector: 'html', runner: 'htmlcs', runnerExtras: {},
  },
]);

describe('REQ-SB-076 — pa11y single-URL branch', () => {
  it('a live URL with issues yields findings, with exit 2 tolerated by the CLASSIFIER', async () => {
    // pa11y exits 2 when it FINDS issues. That tolerance now lives in a declared
    // exit code, where "found issues" and "crashed" stay distinguishable —
    // rather than in a shell `||` that erased both.
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2, stdout: PA11Y_ISSUES,
    }));

    const { runPa11y } = await import('./pa11y.js');
    const result = await runPa11y(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(true);
    expect(result.findings.length).toBeGreaterThanOrEqual(1);
    expect(optionsOf().findingsExitCodes).toEqual([2]);
  });

  it('ADV-G1: declares stdout as its findings channel, which is what BINDS the guard', async () => {
    // `runTool`'s contradictory-exit guard is scoped to callers that declared
    // stdout to be where findings appear — correctly, since zap and axe-core
    // write reports to files. That scoping means this scanner's protection lives
    // in these two options and nowhere else: delete them and the CRITICAL
    // ADV-G1 defect returns HERE, silently, with `run-tool.test.ts` still green
    // because the helper itself is unchanged. This is the assertion that fails.
    runToolMock.mockResolvedValue(toolRun({ stdout: '[]', outcome: 'clean' }));

    const { runPa11y } = await import('./pa11y.js');
    await runPa11y(jobData({ targetUrl: 'http://target/' }));

    const options = optionsOf();
    expect(options.alwaysEmitsOutput).toBe(true);
    expect(typeof options.parse).toBe('function');
    // And the parser must actually count issues, in both shapes pa11y emits.
    expect(options.parse!('[]')).toBe(0);
    expect(options.parse!('[{"code":"H37"},{"code":"H30"}]')).toBe(2);
    expect(options.parse!('{"pageUrl":"u","documentTitle":"t","issues":[{"code":"H37"}]}')).toBe(1);

    // Gate (e) re-review — it must THROW, not return 0, on a foreign payload.
    // Returning 0 made a well-formed but unrecognised frame classify `clean` on
    // exit 0: the silent zero this module exists to remove, inside its own fix.
    // `RunToolOptions.parse` is documented to throw to declare output unreadable.
    expect(() => options.parse!('{"error":"browser execution context destroyed"}')).toThrow(/unrecognised shape/);
    expect(() => options.parse!('null')).toThrow(/unrecognised shape/);
    expect(() => options.parse!('42')).toThrow(/unrecognised shape/);
  });

  it('launches Chromium unsandboxed with an explicit binary, via --config', async () => {
    // Read INSIDE the mock: the scanner removes its scan-scoped config on every
    // path, so by the time the call returns the file is correctly gone.
    let written: { chromeLaunchConfig: { args: string[]; executablePath: string } } | null = null;
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      written = JSON.parse(await readTestFile(args[args.indexOf('--config') + 1]));
      return toolRun({ stdout: '[]', outcome: 'findings' });
    });

    const { runPa11y } = await import('./pa11y.js');
    await runPa11y(jobData({ targetUrl: 'http://target/' }));

    expect(argvOf()).toContain('--config');
    // The real cause was the SANDBOX, not an unset PUPPETEER_EXECUTABLE_PATH:
    // the container runs unprivileged, so the zygote cannot enter a new
    // namespace and Chromium aborts before pa11y sees anything.
    expect(written!.chromeLaunchConfig.args).toEqual(['--no-sandbox', '--disable-dev-shm-usage']);
    expect(written!.chromeLaunchConfig.executablePath).toBe('/usr/bin/chromium');
  });

  it('a bad executable path fails loudly with the launcher stderr in `error`', async () => {
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'failure', success: false, failureReason: 'nonzero_exit', code: 1,
      stderr: 'Error: Failed to launch the browser process! spawn /nope/chromium ENOENT',
      error: 'pa11y exited 1: Error: Failed to launch the browser process! spawn /nope/chromium ENOENT',
    }));

    const { runPa11y } = await import('./pa11y.js');
    const result = await runPa11y(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('Failed to launch the browser process');
    // NOT the fabricated `[]` the old `|| echo "[]"` substituted here.
    expect(result.rawOutput).not.toBe('[]');
  });

  it('unparseable reporter output is a failure, never an empty pass', async () => {
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 0, stdout: 'Error: Protocol error (Page.navigate)',
    }));

    const { runPa11y } = await import('./pa11y.js');
    const result = await runPa11y(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/could not be parsed/);
  });
});

describe('REQ-SB-076 — pa11y-ci branch (the two-stage pipeline)', () => {
  /**
   * The pa11y-ci branch is reached only when `/scan-target` carries a config, so
   * `existsSync` and the config read are stubbed. Everything downstream — the
   * report write, the report read, and all three of its outcomes — runs for
   * real against the filesystem, because that gap is where the fabricated `{}`
   * used to live.
   */
  async function loadPa11yCi(configBody: string) {
    vi.doMock('fs', async () => {
      const actual = await vi.importActual<typeof import('fs')>('fs');
      return { ...actual, existsSync: vi.fn((p: string) => String(p).includes('.pa11yci')) };
    });
    vi.doMock('fs/promises', async () => {
      const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
      return {
        ...actual,
        readFile: vi.fn(async (p: string, enc?: BufferEncoding) =>
          (String(p).includes('.pa11yci') ? configBody : actual.readFile(p, enc ?? 'utf-8'))),
      };
    });
    vi.resetModules();
    return import('./pa11y.js');
  }

  afterEach(() => {
    vi.doUnmock('fs');
    vi.doUnmock('fs/promises');
    vi.resetModules();
  });

  it("MERGES chromeLaunchConfig into the project's own config, keeping its urls", async () => {
    // pa11y-ci's `--config` is the WHOLE config. Passing a fresh one would drop
    // the project's `urls` and scan nothing — a different way of reporting a
    // clean run for a scan that never happened.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/","http://b/"],"defaults":{"timeout":9}}');
    let merged: {
      urls: string[];
      defaults: { timeout: number; chromeLaunchConfig: { args: string[] } };
    } | null = null;
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      merged = JSON.parse(await readTestFile(args[args.indexOf('--config') + 1]));
      return toolRun({
        outcome: 'findings', code: 1,
        stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
      });
    });

    await runPa11y(jobData());

    expect(merged!.urls).toEqual(['http://a/', 'http://b/']);
    expect(merged!.defaults.timeout).toBe(9);
    expect(merged!.defaults.chromeLaunchConfig.args).toEqual(['--no-sandbox', '--disable-dev-shm-usage']);
  });

  it('CR-INC4-01: exit 2 with a populated report is PARSED AND RETURNED, not discarded as a failure', async () => {
    // pa11y-ci@4.1.1 exits 2 on findings (measured in-container,
    // bin/pa11y-ci.js:101-112: 2=findings, 0=clean, 1=caught exception). This
    // mock reproduces run-tool.ts's own step-3 classification — a code outside
    // the caller's DECLARED `findingsExitCodes` is a `failure`/`nonzero_exit` —
    // so the test is sensitive to what pa11y.ts declares, not just to what we
    // hand back directly.
    //
    // Confirmed both directions by hand: with the pre-fix declaration
    // (`findingsExitCodes: [1]`), `declared.includes(2)` is false, this mock
    // returns `failure`, and pa11y.ts's `if (!run.success)` branch returns
    // `findings: []` even though a well-formed report sat on stdout — this
    // test FAILS (`result.success` is `false`, not `true`). With the fix
    // (`findingsExitCodes: [2]`) declared.includes(2) is true, the mock
    // returns `outcome: 'findings'`, and the report is parsed — this test
    // PASSES.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    const report = JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } });
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, _args: string[], options: RunToolOptions) => {
      const declared = options.findingsExitCodes ?? [];
      // Widened to number: the check below mirrors run-tool.ts's general rule, so
      // the literal type 2 would make `code !== 0` a TS2367 no-overlap error.
      const code: number = 2;
      if (code !== 0 && !declared.includes(code)) {
        return toolRun({
          outcome: 'failure', success: false, failureReason: 'nonzero_exit', code,
          stderr: 'errors >= threshold', error: `pa11y-ci exited ${code}: errors >= threshold`,
        });
      }
      return toolRun({ outcome: 'findings', success: true, code, stdout: report });
    });

    const result = await runPa11y(jobData());

    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(2);
  });

  it('the pa11y-ci branch DECLARES [2] — pa11y-ci@4.1.1 exits 2 on findings (bin/pa11y-ci.js:101-112)', async () => {
    // Precedent: the single-URL branch asserts the same shape at :522.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
    }));

    await runPa11y(jobData());

    expect(optionsOf().findingsExitCodes).toEqual([2]);
  });

  it('ADV-G1 at the SIBLING site: pa11y-ci declares stdout as its findings channel too', async () => {
    // The original remediation excluded this branch, reasoning that it "reads a
    // report FILE afterwards". Wrong: `run.stdout` is what gets WRITTEN to that
    // file, so stdout is the findings channel here as well, and the stage-2 read
    // defends absent/empty — not an exit-2 run whose envelope carries no
    // `results`. Without `parse` that returned success with zero findings.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
    }));

    await runPa11y(jobData());

    const parse = optionsOf().parse;
    expect(typeof parse).toBe('function');
    // Sums issues across every URL in the envelope, both pa11y-ci shapes.
    expect(parse!(JSON.stringify({ results: { 'http://a/': [{ code: 'H37' }, { code: 'H30' }] } }))).toBe(2);
    expect(parse!(JSON.stringify({ results: { 'http://a/': { issues: [{ code: 'H37' }] } } }))).toBe(1);
    expect(parse!(JSON.stringify({ results: {} }))).toBe(0);
    // Empty stdout stays 0 so stage 2's own "no report produced" path survives.
    expect(parse!('')).toBe(0);
    // A well-formed envelope with no `results` is unreadable, not zero issues.
    expect(() => parse!('{"totals":{"errors":7}}')).toThrow(/no `results` envelope/);
  });

  it('a pa11y-ci config naming NO urls is a skip, not a clean scan', async () => {
    // MEASURED (pa11y-ci 4.1.1): no `urls` -> exit 0, `{"total":0,...,"results":{}}`.
    // `{}` is a truthy object, so both the parse envelope check and the stage-2
    // `if (ciResult.results)` accept it and the scan returned success with zero
    // findings having assessed no page. runTool is never reached now.
    const { runPa11y } = await loadPa11yCi('{"defaults":{"timeout":30000}}');
    runToolMock.mockClear();

    const result = await runPa11y(jobData());

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(result.findings).toEqual([]);
    expect(runToolMock).not.toHaveBeenCalled();
  });

  it('an explicitly EMPTY `urls` array is the same skip — not just an absent key', async () => {
    // The other half of the guard, and the more common shape in practice: a
    // templated `.pa11yci` that ships `"urls": []` for the operator to fill in.
    // Unpinned until now (gate (e) round 4, MEDIUM) — the test above covers only
    // an ABSENT key, so narrowing the guard to `projectConfig.urls === undefined`
    // left all 51 tests in this file green while an empty array sailed through to
    // pa11y-ci and came back `{"total":0,…,"results":{}}`: a clean scan of nothing.
    const { runPa11y } = await loadPa11yCi('{"urls":[],"defaults":{"timeout":30000}}');
    runToolMock.mockClear();

    const result = await runPa11y(jobData());

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('no_target_url');
    expect(runToolMock).not.toHaveBeenCalled();
  });

  // Gate (e) round 5, HIGH — the round-4 normalisation REINTRODUCED the vacuous
  // clean it was written to remove. It tested `=== undefined || === null` while
  // upstream's `config.urls || []` collapses EVERY falsy value, so these three
  // wrapped into a length-1 array, sailed past the gate, and pa11y-ci resolved
  // them to zero pages. MEASURED through this module before the fix:
  //   {"urls":""} / {"urls":0} / {"urls":false}
  //     -> skipped=undefined success=true findings=0 ranTool=1
  // and pa11y-ci 4.1.1 itself prints `{"total":0,…,"results":{}}` exit 0 for each
  // — byte-identical to the `{"urls":[]}` envelope the test above pins. A
  // templated `.pa11yci` carrying `"urls": ""` is the same operator population as
  // one carrying `"urls": []`.
  for (const falsy of ['""', '0', 'false', 'null']) {
    it(`a FALSY scalar \`urls\` (${falsy}) is a skip, not a clean scan of nothing`, async () => {
      const { runPa11y } = await loadPa11yCi(`{"urls":${falsy},"defaults":{"timeout":30000}}`);
      runToolMock.mockClear();

      const result = await runPa11y(jobData());

      expect(result.skipped).toBe(true);
      expect(result.skipReason).toBe('no_target_url');
      expect(result.findings).toEqual([]);
      expect(runToolMock).not.toHaveBeenCalled();
    });
  }

  it('the config HANDED TO pa11y-ci carries the normalised `urls`, not the raw value', async () => {
    // Gate (e) round 5, structural. The gate used to normalise a local copy while
    // the written config kept the raw value, so the check and the run applied two
    // different rules — the reason a falsy scalar could pass the gate and then
    // collapse to zero pages downstream. They now agree by construction.
    const { runPa11y } = await loadPa11yCi('{"urls":"http://a/"}');
    let written: { urls: unknown } | null = null;
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      written = JSON.parse(await readTestFile(args[args.indexOf('--config') + 1]));
      return toolRun({
        outcome: 'findings', code: 1,
        stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
      });
    });

    await runPa11y(jobData());

    expect(written!.urls).toEqual(['http://a/']);
  });

  it('a page pa11y-ci could NOT LOAD is a target_unreachable skip, not a crash', async () => {
    // INC-4 backlog, the pa11y twin of nuclei's ADV-G4 case. pa11y-ci stores the
    // thrown Error for a page it cannot load (lib/pa11y-ci.js:132) and the json
    // reporter serialises it to `{message}` — no `code`, no `type`. MEASURED: a run
    // against an unreachable URL exits 2 with
    // `{"<url>":[{"message":"net::ERR_UNSAFE_PORT …"}]}`.
    //
    // Before this the parse counted that as ONE issue (so the contradictory-exit
    // gate stayed quiet), the mapper then read `issue.code` — undefined — into
    // `getWCAGTitle`, `code.split('.')` THREW, and the outer catch reported
    // `success:false, "Cannot read properties of undefined (reading 'split')"`.
    // An unreachable target surfaced as an internal crash rather than as the
    // coverage gap it is.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({
        results: { 'http://a/': [{ message: 'net::ERR_UNSAFE_PORT at http://a/' }] },
      }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipped).toBe(true);
    expect(result.skipReason).toBe('target_unreachable');
    expect(result.success).toBe(true);
    expect(result.findings).toEqual([]);
    expect(result.skipHint).toContain('ERR_UNSAFE_PORT');
    // Specifically NOT the crash it used to be.
    expect(result.error).toBeUndefined();
  });

  it('an unreachable page alongside real issues yields NO false finding, and states the gap', async () => {
    // The mixed page. Some page was genuinely assessed, so the scan is NOT skipped
    // and that evidence stands.
    //
    // THE FIRST VERSION OF THIS TEST ASSERTED THE BUG (gate (e) round 7, HIGH).
    // It expected 3 findings — 2 real issues plus the load error — and so PINNED a
    // fabricated finding as correct behaviour. Measured, that third entry was
    // `{ruleId: undefined, title: 'Pa11y: Accessibility Issue',
    //   fixDescription: 'Fix accessibility issue for selector: undefined'}`:
    // it violates `NormalizedFinding.ruleId: string` at runtime, persists as a
    // NULL `rule_id`, and invents an accessibility defect for a page that was
    // never loaded — while ALSO masking the gap, because the page then counted as
    // scanned. A test that encodes wrong behaviour is worse than no test.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/","http://b/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({
        results: {
          'http://a/': [{ message: 'net::ERR_CONNECTION_REFUSED at http://a/' }],
          'http://b/': JSON.parse(PA11Y_ISSUES),
        },
      }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipped).toBeUndefined();
    expect(result.success).toBe(true);
    // ONLY the two real issues. The load error is not a finding.
    expect(result.findings).toHaveLength(2);
    expect(result.findings.every((f) => typeof f.ruleId === 'string')).toBe(true);
    expect(result.findings.map((f) => f.title)).not.toContain('Pa11y: Accessibility Issue');
    // …and the unassessed page is STATED rather than silently dropped.
    expect(result.evidence?.scanScope).toContain('http://a/');
    expect(result.evidence?.scanScope).toContain('1 of 2 page(s) assessed');
  });

  it('a CLEAN page keeps the scan alive when a sibling page is unreachable', async () => {
    // Gate (e) round 7, CRITICAL — and the shape my own design could not see. The
    // guard tested the FLATTENED issue corpus, and a page that loads with zero
    // accessibility issues contributes ZERO entries, so it could not vote. One
    // unreachable page among otherwise-clean pages therefore made
    // `allIssues.every(isLoadError)` true and discarded the entire assessment.
    // MEASURED before the fix: 9 clean pages + 1 unreachable returned
    // `skipped:true, skipReason:'target_unreachable'` with a hint claiming
    // pa11y-ci "could not load any of the 10 target pages" — untrue for nine.
    // The decision is per page now, and the count in the hint is the FAILED count.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/","http://b/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({
        results: {
          'http://a/': [],
          'http://b/': [{ message: 'net::ERR_CONNECTION_REFUSED at http://b/' }],
        },
      }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipped).toBeUndefined();
    expect(result.success).toBe(true);
    expect(result.findings).toEqual([]);
    // A clean page is a real assessment; partial coverage is stated, not implied.
    expect(result.evidence?.scanScope).toContain('1 of 2 page(s) assessed');
    expect(result.evidence?.scanScope).toContain('http://b/');
  });

  it('the unreachable-page list in evidence is BOUNDED, and says how many it elided', async () => {
    // Gate (e) round 8, MEDIUM. A `.pa11yci` may name arbitrarily many URLs and
    // this string is persisted into the `scanners_executed` JSONB column, sent to
    // the dashboard and rendered into reports — the same unbounded-attacker-
    // authored-data hazard the codebase already bounds for `filesReadLog`. The cut
    // is STATED rather than silent, which is that field's own invariant.
    const pages: Record<string, unknown> = { 'http://ok/': [] };
    for (let i = 0; i < 25; i++) {
      pages[`http://dead${i}/`] = [{ message: `net::ERR_CONNECTION_REFUSED at http://dead${i}/` }];
    }
    const { runPa11y } = await loadPa11yCi('{"urls":["http://ok/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2, stdout: JSON.stringify({ results: pages }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipped).toBeUndefined();
    const scope = result.evidence!.scanScope!;
    expect(scope).toContain('25 could NOT be loaded');
    expect(scope).toContain('… and 5 more');
    // 20 listed, not 25.
    expect(scope.match(/http:\/\/dead\d+\//g)).toHaveLength(20);
  });

  it('a page URL carrying USERINFO does not write the credential into findings', async () => {
    // Gate (e) round 9 (Claude MEDIUM, confirmed by Gemini on debate). The
    // threat round 8's skipHint fix named — a DAST target reached as
    // `https://user:pass@host` — also reached every finding's `filePath` and
    // `metadata.pageUrl`, i.e. the findings table, SARIF results, DefectDojo and
    // the executor route, with no redaction anywhere on the finding path.
    const credUrl = 'https://admin:EXAMPLEpw@staging.example/';
    const { runPa11y } = await loadPa11yCi(JSON.stringify({ urls: [credUrl] }));
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({ results: { [credUrl]: JSON.parse(PA11Y_ISSUES) } }),
    }));

    const result = await runPa11y(jobData());

    expect(result.findings.length, 'no findings mapped — the arm would be vacuous').toBeGreaterThan(0);
    expect(JSON.stringify(result.findings)).not.toContain('EXAMPLEpw');
    for (const finding of result.findings) {
      // The host — the diagnosis — survives.
      expect(finding.filePath).toBe('https://[REDACTED]@staging.example/');
      expect((finding.metadata as { pageUrl: string }).pageUrl).toBe('https://[REDACTED]@staging.example/');
    }
  });

  it('EVERY page unreachable is still the whole-target skip, naming the count', async () => {
    // The all-failed path, which the per-page rewrite must not regress.
    //
    // NOT CLAIMED HERE, because it is not observable: the round-7 review asked for
    // the hint to count FAILED pages rather than TOTAL pages, and the code now says
    // `unreachablePages.length`. But reaching this branch requires
    // `assessedPages === 0`, and a page that loads contributes to `assessedPages`
    // whether or not it has issues — so on this path
    // `unreachablePages.length === results.length` BY CONSTRUCTION. Mutating the
    // hint back to `results.length` leaves every test green, and I checked: it
    // survives the mutation set. The count complaint was true of the OLD flattened
    // guard, where the skip could fire with clean pages present; the per-page fix
    // subsumes it. `unreachablePages.length` is kept because it means what it says,
    // not because a test can tell the difference — saying otherwise would be the
    // vacuous-assertion defect this file exists to prevent.
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/","http://b/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 2,
      stdout: JSON.stringify({
        results: {
          'http://a/': [{ message: 'net::ERR_CONNECTION_REFUSED at http://a/' }],
          'http://b/': [{ message: 'net::ERR_CONNECTION_REFUSED at http://b/' }],
        },
      }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipReason).toBe('target_unreachable');
    expect(result.skipHint).toContain('any of the 2 target pages');
  });

  it('a BARE STRING `urls` is a valid one-page config and MUST still be scanned', async () => {
    // The positive counterpart, and a regression test for the guard's own first
    // form (gate (e) round 4, MEDIUM). `Array.isArray(projectConfig.urls)` is
    // narrower than pa11y-ci's acceptance: `bin/pa11y-ci.js:87` does
    // `urls.concat(config.urls || [])` and `[].concat('http://a/')` yields one
    // entry. MEASURED (pa11y-ci 4.1.1): `{"urls":"http://127.0.0.1:9/"}` prints
    // `{"total":1,…}` and exits 2 — it really scans the page. The Array.isArray
    // form skipped it AND told the operator the file "contains no `urls` entries",
    // which was false. runTool MUST be reached.
    const { runPa11y } = await loadPa11yCi('{"urls":"http://a/"}');
    runToolMock.mockClear();
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 1,
      stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
    }));

    const result = await runPa11y(jobData());

    expect(result.skipped).toBeUndefined();
    expect(result.skipReason).toBeUndefined();
    expect(runToolMock).toHaveBeenCalled();
    expect(result.findings).toHaveLength(2);
  });

  it('a bare {url} OBJECT `urls` is a valid one-page config and MUST still be scanned', async () => {
    // The OTHER non-array shape the invariant names, and the one nothing pinned
    // (gate (e) round 6, LOW). `[].concat({url: …})` yields a single entry, so
    // pa11y-ci scans it exactly as it scans a bare string. Narrowing the guard to
    // strings only — `typeof rawUrls === 'string' ? [rawUrls] : []` — left every
    // other test in this file green while skipping a config pa11y-ci would have
    // run: the identical regression round 4 was written to catch, one shape over.
    // Asserts the WRITTEN config too, because the normalised value is what the
    // child process actually receives.
    const { runPa11y } = await loadPa11yCi('{"urls":{"url":"http://a/"}}');
    runToolMock.mockClear();
    let written: { urls: unknown } | null = null;
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      written = JSON.parse(await readTestFile(args[args.indexOf('--config') + 1]));
      return toolRun({
        outcome: 'findings', code: 1,
        stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
      });
    });

    const result = await runPa11y(jobData());

    expect(result.skipped).toBeUndefined();
    expect(runToolMock).toHaveBeenCalled();
    expect(written!.urls).toEqual([{ url: 'http://a/' }]);
  });

  it('stage 1 keeps its own classifier outcome — the exit code is its only signal', async () => {
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'failure', success: false, failureReason: 'nonzero_exit', code: 2,
      stderr: 'pa11y-ci: config error', error: 'pa11y-ci exited 2: pa11y-ci: config error',
    }));

    const result = await runPa11y(jobData());

    // Stage 2 must NEVER run as though stage 1 succeeded.
    expect(result.success).toBe(false);
    expect(result.error).toContain('config error');
  });

  it('a run that leaves NO report fails naming the path, and never fabricates `{}`', async () => {
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      code: 0, stdout: '', stderr: 'pa11y-ci: Error: connect ECONNREFUSED',
    }));

    const result = await runPa11y(jobData());

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/pa11y-results-.*\.json/);
    // The literal-frame assertion, not a byte-count one: `{}` is 2 bytes and
    // passes any byte-count gate, which is how this crash stayed invisible.
    expect(result.rawOutput).not.toBe('{}');
  });

  it('a TRUNCATED report is a failure, never an empty pass', async () => {
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      code: 0, stdout: '{"results":{"http://a/":[{"code":"X"',
    }));

    const result = await runPa11y(jobData());

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/could not be parsed as JSON/);
  });

  it('a real report parses into findings', async () => {
    const { runPa11y } = await loadPa11yCi('{"urls":["http://a/"]}');
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'findings', code: 1,
      stdout: JSON.stringify({ results: { 'http://a/': JSON.parse(PA11Y_ISSUES) } }),
    }));

    const result = await runPa11y(jobData());

    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0].filePath).toBe('http://a/');
  });

  it('an unreadable project config fails rather than scanning nothing', async () => {
    const { runPa11y } = await loadPa11yCi('this is not json');

    const result = await runPa11y(jobData());

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/could not be read as JSON/);
    expect(runToolMock).not.toHaveBeenCalled();
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// REQ-SB-077 — axe-core
// ═══════════════════════════════════════════════════════════════════════════

const AXE_REPORT = JSON.stringify([{
  url: 'http://target/',
  violations: [{
    id: 'html-has-lang', impact: 'serious',
    description: 'Ensures every HTML document has a lang attribute',
    help: '<html> element must have a lang attribute',
    helpUrl: 'https://dequeuniversity.com/rules/axe/4.13/html-has-lang',
    tags: ['cat.language', 'wcag2a', 'wcag311'],
    nodes: [{ target: ['html'], html: '<html>', failureSummary: 'Fix: add lang' }],
  }],
  passes: [], incomplete: [], inapplicable: [],
}]);

describe('REQ-SB-077 — axe-core', () => {
  it('uses the file-based JSON contract, not the non-existent --format', async () => {
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      await writeFile(path.join(args[args.indexOf('--dir') + 1], args[args.indexOf('--save') + 1]), AXE_REPORT, 'utf-8');
      return toolRun();
    });

    const { runAxeCore } = await import('./axe-core.js');
    const result = await runAxeCore(jobData({ targetUrl: 'http://target/' }));

    const argv = argvOf();
    // axe 4.13 has NO JSON-to-stdout mode at all; `--format` is not an option.
    expect(argv).not.toContain('--format');
    expect(argv).toContain('--dir');
    expect(argv).toContain('--save');
    // Load-bearing: without --chromedriver-path selenium dies with SIGTRAP
    // BEFORE Chrome starts, so --chrome-options never takes effect.
    expect(argv).toContain('--chromedriver-path');
    expect(argv).toContain('--chrome-options=no-sandbox,disable-dev-shm-usage');

    expect(result.success).toBe(true);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].severity).toBe('high');
    expect(result.findings[0].ruleId).toBe('AXECORE-HTML-HAS-LANG');
  });

  it('uses a collision-resistant report name — concurrent scans share /tmp', async () => {
    const names: string[] = [];
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      const name = args[args.indexOf('--save') + 1];
      names.push(name);
      await writeFile(path.join(args[args.indexOf('--dir') + 1], name), AXE_REPORT, 'utf-8');
      return toolRun();
    });

    const { runAxeCore } = await import('./axe-core.js');
    await Promise.all([
      runAxeCore(jobData({ targetUrl: 'http://target/' })),
      runAxeCore(jobData({ targetUrl: 'http://target/' })),
    ]);

    expect(names).toHaveLength(2);
    expect(new Set(names).size).toBe(2);
  });

  it('removes the report afterwards', async () => {
    let reportPath = '';
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      reportPath = path.join(args[args.indexOf('--dir') + 1], args[args.indexOf('--save') + 1]);
      await writeFile(reportPath, AXE_REPORT, 'utf-8');
      return toolRun();
    });

    const { runAxeCore } = await import('./axe-core.js');
    await runAxeCore(jobData({ targetUrl: 'http://target/' }));

    const { existsSync } = await import('node:fs');
    expect(existsSync(reportPath)).toBe(false);
  });

  it('a chromedriver failure yields success:false, not an empty pass', async () => {
    runToolMock.mockResolvedValue(toolRun({
      outcome: 'failure', success: false, failureReason: 'nonzero_exit', code: 2,
      stderr: 'WebDriverError: Server was killed with SIGTRAP',
      error: 'axe exited 2: WebDriverError: Server was killed with SIGTRAP',
    }));

    const { runAxeCore } = await import('./axe-core.js');
    const result = await runAxeCore(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toContain('SIGTRAP');
    expect(result.findings).toEqual([]);
  });

  it('a run that writes no report fails naming the path', async () => {
    // The old `2>/dev/null || true` turned exactly this into `rawOutput: ''`
    // with `success: true` — the only one of the four that even reached 0 bytes.
    runToolMock.mockResolvedValue(toolRun({ stderr: 'chrome not reachable' }));

    const { runAxeCore } = await import('./axe-core.js');
    const result = await runAxeCore(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/wrote no report to .*axe-.*\.json/);
    expect(result.rawOutput).toContain('chrome not reachable');
  });

  it('a truncated report is a failure, not zero violations', async () => {
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      await writeFile(
        path.join(args[args.indexOf('--dir') + 1], args[args.indexOf('--save') + 1]),
        '[{"url":"http://target/","violations":[',
        'utf-8',
      );
      return toolRun();
    });

    const { runAxeCore } = await import('./axe-core.js');
    const result = await runAxeCore(jobData({ targetUrl: 'http://target/' }));

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/could not be parsed as JSON/);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// CISO F4 — shell-metacharacter regression canary (zap, nuclei, pa11y, axe-core)
// ═══════════════════════════════════════════════════════════════════════════

/**
 * Protection today is STRUCTURAL, not sanitization: every converted scanner
 * calls `runTool` -> `execFileNoThrow` -> `execFile`, which never spawns a
 * shell, so there is no interpreter present to expand `$(...)`, backticks,
 * `;`, or quotes in the first place. These tests do not exercise any escaping
 * logic — there is none, and there should not be one. They are a REGRESSION
 * CANARY: if a future change reintroduces a shell (`exec`, a shelled-out
 * `spawn`, string-built commands), `targetUrl` stops arriving at the mocked
 * `runTool` as a single, byte-identical argv element, and one of these fails.
 */
const SHELL_METACHAR_URL = 'http://x/?a=$(id)&b=`id`;rm -rf /&c="quoted"';

describe('CISO F4 — shell metacharacters in targetUrl reach runTool inert', () => {
  it('pa11y (single-URL branch): targetUrl is the byte-identical first argv element', async () => {
    runToolMock.mockResolvedValue(toolRun({ outcome: 'clean', code: 0, stdout: '[]' }));

    const { runPa11y } = await import('./pa11y.js');
    await runPa11y(jobData({ targetUrl: SHELL_METACHAR_URL }));

    expect(argvOf()[0]).toBe(SHELL_METACHAR_URL);
  });

  it('nuclei: targetUrl is the byte-identical argv element after -u', async () => {
    const store = templateRoot('nuclei-canary-');
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', store);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');
    await pinNucleiResolver();
    runToolMock.mockResolvedValue(toolRun({
      stdout: NUCLEI_WRN,
      stderr: '[INF] Templates loaded for current scan: 1',
    }));

    const { runNuclei } = await import('./nuclei.js');
    await runNuclei(jobData({ targetUrl: SHELL_METACHAR_URL }));

    const argv = argvOf();
    expect(argv[argv.indexOf('-u') + 1]).toBe(SHELL_METACHAR_URL);
  });

  it('axe-core: targetUrl is the byte-identical first argv element', async () => {
    runToolMock.mockImplementation(async (_adapter: string, _cmd: string, args: string[]) => {
      await writeFile(
        path.join(args[args.indexOf('--dir') + 1], args[args.indexOf('--save') + 1]),
        AXE_REPORT,
        'utf-8',
      );
      return toolRun();
    });

    const { runAxeCore } = await import('./axe-core.js');
    await runAxeCore(jobData({ targetUrl: SHELL_METACHAR_URL }));

    expect(argvOf()[0]).toBe(SHELL_METACHAR_URL);
  });

  it('zap (baseline mode): targetUrl is the byte-identical argv element after -t', async () => {
    const tools = tempDir('zap-canary-');
    const zapHome = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(zapHome);
    writeFileSync(path.join(zapHome, 'zap-baseline.py'), '#!/usr/bin/env python3\n');
    const { runZAP } = await loadZap(tools);

    runToolMock.mockResolvedValue(toolRun());

    await runZAP(jobData({ targetUrl: SHELL_METACHAR_URL }));

    const argv = argvOf();
    expect(argv[argv.indexOf('-t') + 1]).toBe(SHELL_METACHAR_URL);
  });
});
