/**
 * The default scanner image does not ship the tools listed in
 * `EXTENDED_IMAGE_REQUIREMENTS` (they live in the opt-in scanner-extended image).
 * These tests pin that every such scanner, on an image WITHOUT its tool, returns
 * a LOUD skip -- `skipped: true`, `skipReason: 'tool_not_installed'`, a hint
 * naming the scanner-extended image, classified as a coverage GAP -- and never a
 * clean result, and that it never tries to execute the missing tool.
 *
 * "An image without the tool" is simulated with the real probe: PATH points at an
 * empty temp directory (missing) or at a directory of fake executables (present).
 * child_process is mocked so no real tool runs either way.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest';
import { mkdtempSync, writeFileSync, chmodSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

// Every exec "finds something" (IaC files, Dockerfiles, collections), so each
// scanner gets past its own applicability checks and reaches the image gate.
// `npm outdated --json` answers as the real tool does for an up-to-date tree: `{}`.
const execCalls: string[] = [];
vi.mock('child_process', async () => {
  const mockExec = vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    execCalls.push(cmd);
    const callback = typeof opts === 'function' ? opts : cb;
    if (callback) callback(null, { stdout: cmd.includes('npm outdated --json') ? '{}' : '/scan-target/found', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  });
  const mockExecFile = Object.assign(
    vi.fn((cmd: string, args: unknown, opts: unknown, cb?: Function) => {
      execCalls.push(`${cmd} ${Array.isArray(args) ? args.join(' ') : ''}`);
      const callback = [args, opts, cb].find((a) => typeof a === 'function') as Function | undefined;
      // libyear's npm leg (opt-in; vitest.config.ts sets it) runs as argv in a private directory.
      const npmOutdated = cmd === 'npm' && Array.isArray(args) && args[0] === 'outdated';
      // Applicability checks that are now `find` argv (no shell) find something too; the scan's
      // file walk (`find /scan-target -type f ...`) also lists the .py file the sync probes did.
      const walk = cmd === 'find' && Array.isArray(args) && args[0] === '/scan-target' && args.includes('-type');
      if (callback) callback(null, npmOutdated ? '{}' : walk ? '/scan-target/found\n/scan-target/found.py\n' : cmd === 'find' ? '/scan-target/found\n' : '', '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }),
    {
      [Symbol.for('nodejs.util.promisify.custom')]: async (cmd: string, args: string[] = []) => {
        execCalls.push(`${cmd} ${args.join(' ')}`);
        return { stdout: '', stderr: '' };
      },
    },
  );
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({ exec: mockExec, execFile: mockExecFile, execSync: vi.fn(() => ''), execFileSync: vi.fn(() => '/scan-target/found.py\n'), spawn: vi.fn() });
});

// Manifests, CI config, collections: present. Overridable per test.
const existing = { all: true, only: new Set<string>() };
vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  return {
    ...actual,
    existsSync: vi.fn((p: string) =>
      String(p).startsWith('/scan-target') || String(p).startsWith('/configs')
        ? existing.all || existing.only.has(String(p))
        : actual.existsSync(p)),
  };
});

import { virtualOpen } from './__fixtures__/virtual-file-handle.js';
// libyear reads package.json (a regular file) before its npm leg runs.
vi.mock('fs/promises', async () => {
  const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
  const present = (p: unknown) => typeof p === 'string' && p.startsWith('/scan-target') && (existing.all || existing.only.has(p));
  return {
    ...actual,
    lstat: (async (p: string, ...rest: unknown[]) => (present(p) ? { isFile: () => true } : (actual.lstat as Function)(p, ...rest))) as typeof actual.lstat,
    readFile: (async (p: string, ...rest: unknown[]) => (present(p) ? '{"name":"t"}' : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
    open: (async (p: string, ...rest: unknown[]) => (present(p) ? virtualOpen('{"name":"t"}') : (actual.open as Function)(p, ...rest))) as typeof actual.open,
  };
});

// Adapters whose pre-gate reads the scan's file listing (checkov) must reach the image gate: a listing
// cut at its limit shows nothing conclusive, so no listing gate skips on it.
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ paths: ['/scan-target/main.tf'], status: 'truncated' }) }));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

import {
  EXTENDED_IMAGE_REQUIREMENTS,
  extendedImageGate,
  isOnPath,
  missingExtendedTools,
  type ExtendedImageScanner,
} from './extended-image.js';
import { GAP_REASONS, classifyScannerEntry } from '../assurance/quality-score.js';
import { SCANNER_MAP, PROFILE_SCANNERS } from './pipeline.js';

const job = (overrides: Partial<ScanJobData> = {}): ScanJobData => ({
  scanId: 'ext-test', projectId: 'p', userId: 'u', profile: 'comprehensive', branch: 'main', scanners: [],
  // Applicable context for every gated scanner, so none skips for its own reason.
  targetUrl: 'http://app.example.com',
  containerImage: 'example/app:1.0',
  detectedSpecs: { postmanCollections: ['api.postman_collection.json'] },
  ...overrides,
} as unknown as ScanJobData);

const ALL_BINS = [...new Set(Object.values(EXTENDED_IMAGE_REQUIREMENTS).flatMap((r) => r.bins))];
let emptyDir: string;
let fakeBinDir: string;
const realPath = process.env.PATH;

beforeAll(() => {
  emptyDir = mkdtempSync(path.join(tmpdir(), 'ch-ext-empty-'));
  fakeBinDir = mkdtempSync(path.join(tmpdir(), 'ch-ext-bin-'));
  for (const b of ALL_BINS) {
    const f = path.join(fakeBinDir, b);
    writeFileSync(f, '#!/bin/sh\nexit 0\n');
    chmodSync(f, 0o755);
  }
});
afterAll(() => { process.env.PATH = realPath; });
beforeEach(() => {
  execCalls.length = 0;
  existing.all = true;
  existing.only = new Set();
  process.env.PATH = emptyDir; // the default image: none of the extended tools
});

/** The scanners whose TOOL is extended-only (pytest/mutmut/hypothesis only need pip; libyear is not in the map). */
const TOOL_SCANNERS = (Object.keys(EXTENDED_IMAGE_REQUIREMENTS) as ExtendedImageScanner[])
  .filter((s) => s !== 'pytest' && s !== 'mutmut' && s !== 'hypothesis');

function expectLoudSkip(result: ScannerResult, scanner: string, bins: readonly string[]): void {
  expect(result.scanner).toBe(scanner);
  expect(result.skipped).toBe(true);
  expect(result.skipReason).toBe('tool_not_installed');
  expect(result.skipHint).toMatch(/requires the scanner-extended image/i);
  for (const b of bins) expect(result.skipHint).toContain(b);
  expect(result.findings).toEqual([]);
  expect(result.rawOutput).toMatch(/NOT RUN/);
  // Never a clean result: the scorer must read this as a coverage gap.
  expect(GAP_REASONS.has(result.skipReason!)).toBe(true);
  expect(classifyScannerEntry({ scanner, success: result.success, skipped: result.skipped, skipReason: result.skipReason })
    .classification).toBe('gap');
}

describe('isOnPath — the probe the gate trusts', () => {
  it('finds an executable regular file on PATH', () => {
    expect(isOnPath('grype', fakeBinDir)).toBe(true);
  });
  it('does not find a tool on an empty PATH or an empty directory', () => {
    expect(isOnPath('grype', '')).toBe(false);
    expect(isOnPath('grype', emptyDir)).toBe(false);
  });
  it('ignores a non-executable file and a directory with the tool name', () => {
    const d = mkdtempSync(path.join(tmpdir(), 'ch-ext-noexec-'));
    writeFileSync(path.join(d, 'grype'), 'not executable');
    chmodSync(path.join(d, 'grype'), 0o644);
    mkdirSync(path.join(d, 'dockle'));
    expect(isOnPath('grype', d)).toBe(false);
    expect(isOnPath('dockle', d)).toBe(false);
  });
});

describe('extendedImageGate', () => {
  it('returns the loud skip when a required tool is missing', () => {
    const r = extendedImageGate('grype', Date.now());
    expect(r).not.toBeNull();
    expectLoudSkip(r!, 'grype', ['grype']);
  });
  it('returns null (run the tool) when every required tool is present', () => {
    process.env.PATH = fakeBinDir;
    for (const s of Object.keys(EXTENDED_IMAGE_REQUIREMENTS) as ExtendedImageScanner[]) {
      expect(extendedImageGate(s, Date.now())).toBeNull();
      expect(missingExtendedTools(s)).toEqual([]);
    }
  });
  it('pa11y needs BOTH pa11y and pa11y-ci: one missing still skips', () => {
    const d = mkdtempSync(path.join(tmpdir(), 'ch-ext-half-'));
    writeFileSync(path.join(d, 'pa11y'), '#!/bin/sh\n');
    chmodSync(path.join(d, 'pa11y'), 0o755);
    process.env.PATH = d;
    expect(missingExtendedTools('pa11y')).toEqual(['pa11y-ci']);
    expectLoudSkip(extendedImageGate('pa11y', Date.now())!, 'pa11y', ['pa11y-ci']);
  });
});

describe('default image: every extended-only scanner skips LOUDLY through SCANNER_MAP', () => {
  for (const scanner of TOOL_SCANNERS) {
    it(`${scanner}: tool_not_installed, and the tool is never executed`, async () => {
      const result = await SCANNER_MAP[scanner](job());
      const { bins } = EXTENDED_IMAGE_REQUIREMENTS[scanner];
      expectLoudSkip(result, scanner, bins);
      for (const b of bins) {
        const ran = execCalls.filter((c) => new RegExp(`(^|[\\s/;&|])${b.replace('-', '\\-')}(\\s|$)`).test(c));
        expect(ran, `${scanner} must not execute ${b}`).toEqual([]);
      }
    });
  }

  it('a scanner that would not apply keeps its own not-applicable reason (pa11y, no target URL, no pa11y-ci config)', async () => {
    existing.all = false; // no .pa11yci file either, so pa11y has nothing to test
    const result = await SCANNER_MAP.pa11y(job({ targetUrl: undefined } as Partial<ScanJobData>));
    expect(result.skipReason).toBe('no_target_url');
  });

  it('dalfox is a default-image tool again (2026-11-05): not gated on the extended image', () => {
    expect(Object.keys(EXTENDED_IMAGE_REQUIREMENTS)).not.toContain('dalfox');
  });

  it('dockle without a container image runs its Dockerfile checks, which never needed the binary', async () => {
    const result = await SCANNER_MAP.dockle(job({ containerImage: undefined } as Partial<ScanJobData>));
    expect(result.skipReason).not.toBe('tool_not_installed');
  });

  it('extended image: with the tools present the gate lets the scanner run its tool', async () => {
    process.env.PATH = fakeBinDir;
    const result = await SCANNER_MAP.newman(job());
    expect(result.skipReason).not.toBe('tool_not_installed');
    expect(execCalls.some((c) => /(^|[\s/])newman(\s|$)/.test(c))).toBe(true);
  });
});

describe('libyear: its Python leg needs no pip, so it is not an extended-image scanner', () => {
  // No unit test reaches the network: the index does not answer here.
  beforeEach(() => {
    vi.stubGlobal('fetch', async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }); });
  });

  it('libyear has no extended-image requirement', () => {
    expect(Object.keys(EXTENDED_IMAGE_REQUIREMENTS)).not.toContain('libyear');
  });

  it('Python-only target in the default image (no pip): never tool_not_installed, and pip is never started', async () => {
    existing.all = false;
    existing.only = new Set(['/scan-target/requirements.txt']);
    const result = await SCANNER_MAP.libyear(job());
    expect(result.skipReason).not.toBe('tool_not_installed');
    expect(result.skipHint ?? '').not.toMatch(/scanner-extended image/i);
    expect(result.rawOutput).toMatch(/Python: \d+ pinned versions? compared with pypi\.org from requirements\.txt/);
    expect(execCalls.some((c) => c.includes('pip3'))).toBe(false);
  });

  it('npm + Python target in the default image: the result does not say Python needs the extended image, and pip is never started', async () => {
    existing.all = false;
    existing.only = new Set(['/scan-target/requirements.txt', '/scan-target/package.json']);
    const result = await SCANNER_MAP.libyear(job());
    expect(result.rawOutput).not.toMatch(/Python dependencies NOT checked/);
    expect(result.skipHint ?? '').not.toMatch(/requires the scanner-extended image/i);
    expect(result.evidence?.checksPerformed).not.toContain('pip dependency freshness check');
    expect(execCalls.some((c) => c.includes('pip3'))).toBe(false);
  });
});

describe('pytest: pip is an extended-only dependency', () => {
  it('a target that DECLARES Python dependencies, no pip: loud skip, nothing pip-installed', async () => {
    const result = await SCANNER_MAP.pytest(job());
    expectLoudSkip(result, 'pytest', ['pip3']);
    expect(execCalls.some((c) => c.includes('pip3'))).toBe(false);
  });
});

describe('scan profiles still run on the default image', () => {
  const extendedOnly = new Set<string>(TOOL_SCANNERS);
  for (const [profile, scanners] of Object.entries(PROFILE_SCANNERS)) {
    it(`${profile}: every member resolves, and it keeps at least one default-image scanner`, () => {
      for (const s of scanners) expect(SCANNER_MAP[s], `${profile}/${s}`).toBeTypeOf('function');
      expect(scanners.filter((s) => !extendedOnly.has(s)).length).toBeGreaterThan(0);
    });
  }
});

describe('Dockerfile.scanner agrees with EXTENDED_IMAGE_REQUIREMENTS', () => {
  const df = readFileSync(path.resolve(__dirname, '../../../Dockerfile.scanner'), 'utf8');
  const stages = df.split(/^FROM /m).slice(1);
  const stage = (name: string) => stages.find((s) => new RegExp(`^\\S+ AS ${name}\\s*$`, 'm').test(s.split('\n')[0]))!;

  it('the default `scanner` stage is the LAST stage, so an untargeted build produces it', () => {
    expect(stages[stages.length - 1].split('\n')[0]).toMatch(/ AS scanner\s*$/);
  });

  it('the default stage asserts every extended-only executable is absent', () => {
    const loop = stage('scanner').match(/for t in ([^;]+); do/);
    expect(loop).not.toBeNull();
    const asserted = loop![1].trim().split(/\s+/);
    for (const b of ALL_BINS) expect(asserted, `absence check for ${b}`).toContain(b);
  });

  it('the scanner-extended stage installs and verifies every extended-only tool', () => {
    const ext = stage('scanner-extended');
    expect(ext).toBeDefined();
    for (const cmd of ['grype version', 'checkov --version', 'newman --version', 'backstop --version',
      'pa11y --version', 'pa11y-ci --version', 'dockle --version', 'poutine version',
      'license_finder version', 'cdxgen --version', 'pip3 --version']) {
      expect(ext, cmd).toContain(cmd);
    }
  });

  it('dalfox is installed into and verified by the default stage, and not by scanner-extended', () => {
    // dalfox 3 is a Rust release binary (2026-11-20), no longer built in the `gotools` stage.
    const base = stage('scanner-base');
    const copy = base.match(/COPY --from=gotools \/out\/gosec[\s\S]*?\/usr\/local\/bin\//);
    expect(copy?.[0]).not.toContain('/out/dalfox');
    expect(base).toContain('releases/download/v3.2.4/');
    expect(base).toContain('dalfox --version');
    expect(stage('scanner-extended')).not.toContain('dalfox');
    // The default stage's absence check must not list it, or the default build fails.
    const absent = stage('scanner').match(/for t in ([^;]+); do/)![1].trim().split(/\s+/);
    expect(absent).not.toContain('dalfox');
  });
});
