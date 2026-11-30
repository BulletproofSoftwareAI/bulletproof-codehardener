/**
 * API spec paths stay inside the scan target. `openapiSpecPath` is free-text
 * project configuration and a detected spec can be a symlink committed in the
 * repo; `../../etc/passwd` used to reach schemathesis and come back covered.
 *  1. confineToScanTarget on the REAL filesystem (temp root, real symlinks);
 *  2. spectral, RESTler and schemathesis refuse an escaping path loudly and
 *     never start their tool.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { confineToScanTarget } from './scan-target-path.js';

const toolCalls: string[] = [];
vi.mock('child_process', async (orig) => ({
  ...(await orig<typeof import('child_process')>()),
  exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    toolCalls.push(cmd);
    if (callback) callback(null, { stdout: '', stderr: '' });
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
  execFile: vi.fn((file: string, args: string[], opts: unknown, cb?: Function) => {
    const callback = typeof opts === 'function' ? opts : cb;
    toolCalls.push([file, ...args].join(' '));
    if (callback) callback(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

// /scan-target does not exist on the host. For the committed-symlink case it is
// made to "contain" openapi.json whose realpath is /etc/passwd.
let plantedLink = false;
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const LINK = '/scan-target/openapi.json';
  return {
    ...actual,
    existsSync: (p: string) => (plantedLink && p === LINK) || actual.existsSync(p),
    realpathSync: ((p: string, ...rest: unknown[]) => {
      if (plantedLink && p === '/scan-target') return '/scan-target';
      if (plantedLink && p === LINK) return '/etc/passwd';
      return (actual.realpathSync as Function)(p, ...rest);
    }) as typeof actual.realpathSync,
  };
});

const job = (spec?: string) => ({
  scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [],
  targetUrl: 'http://127.0.0.1:9/', ...(spec === undefined ? {} : { openapiSpecPath: spec }),
} as unknown as ScanJobData);

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

beforeEach(() => { toolCalls.length = 0; plantedLink = false; });

describe('confineToScanTarget (real filesystem)', () => {
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), 'confine-root-')));
  const outside = mkdtempSync(path.join(tmpdir(), 'confine-outside-'));
  writeFileSync(path.join(outside, 'secret.txt'), 'x');
  mkdirSync(path.join(root, 'docs'));
  writeFileSync(path.join(root, 'docs', 'openapi.yaml'), 'openapi: 3.0.0\n');
  symlinkSync(path.join(outside, 'secret.txt'), path.join(root, 'openapi.json'));
  symlinkSync(outside, path.join(root, 'api'));
  symlinkSync(path.join(root, 'docs', 'openapi.yaml'), path.join(root, 'inner-link.yaml'));

  it('refuses a sibling directory that only shares the root as a string prefix (/scan-target-evil)', () => {
    const sibling = `${root}-evil`;
    mkdirSync(sibling, { recursive: true });
    writeFileSync(path.join(sibling, 'openapi.json'), '{}');
    for (const raw of [path.join(sibling, 'openapi.json'), `../${path.basename(sibling)}/openapi.json`]) {
      const r = confineToScanTarget(raw, root);
      expect(r.ok, raw).toBe(false);
      if (!r.ok) expect(r.error).toContain('outside the scan target');
    }
    // The literal production shape, which is not on disk here: refused lexically.
    expect(confineToScanTarget('/scan-target-evil/openapi.json', '/scan-target').ok).toBe(false);
  });

  it('accepts a relative or absolute path inside the root, and an in-root symlink', () => {
    expect(confineToScanTarget('docs/openapi.yaml', root)).toEqual({ ok: true, path: path.join(root, 'docs', 'openapi.yaml'), exists: true });
    expect(confineToScanTarget(path.join(root, 'docs', 'openapi.yaml'), root)).toMatchObject({ ok: true, exists: true });
    expect(confineToScanTarget('docs/../docs/openapi.yaml', root)).toMatchObject({ ok: true, exists: true });
    expect(confineToScanTarget('inner-link.yaml', root)).toEqual({ ok: true, path: path.join(root, 'docs', 'openapi.yaml'), exists: true });
  });

  it('a missing file inside the root is ok:true, exists:false (the caller\'s not-found path)', () => {
    expect(confineToScanTarget('docs/missing.yaml', root)).toEqual({ ok: true, path: path.join(root, 'docs', 'missing.yaml'), exists: false });
  });

  it('refuses `..` escapes and absolute paths outside the root', () => {
    for (const bad of ['../../etc/passwd', '../x', 'docs/../../x', '/etc/passwd', path.join(outside, 'secret.txt'), '.', root]) {
      const r = confineToScanTarget(bad, root);
      expect(r.ok, bad).toBe(false);
    }
  });

  it('refuses a symlink, or a symlinked parent directory, that points out of the root', () => {
    const file = confineToScanTarget('openapi.json', root);
    expect(file.ok).toBe(false);
    expect(file.ok === false && file.error).toContain('is a link to');
    expect(confineToScanTarget('api/secret.txt', root).ok).toBe(false);
  });

  it('refuses empty and control-character paths', () => {
    expect(confineToScanTarget('', root).ok).toBe(false);
    expect(confineToScanTarget('docs/openapi.yaml\n', root).ok).toBe(false);
  });

  it('follows a symlinked root itself', () => {
    const linkRoot = path.join(mkdtempSync(path.join(tmpdir(), 'confine-linkroot-')), 'root');
    symlinkSync(root, linkRoot);
    expect(confineToScanTarget('docs/openapi.yaml', linkRoot)).toMatchObject({ ok: true, exists: true });
    expect(confineToScanTarget('openapi.json', linkRoot).ok).toBe(false);
  });
});

const ADAPTERS: Array<[string, string, string]> = [
  ['schemathesis', './schemathesis.js', 'runSchemathesis'],
  ['spectral', './spectral.js', 'runSpectral'],
  ['restler', './restler.js', 'runRESTler'],
];

describe('API-spec adapters refuse a spec path outside the scan target', () => {
  for (const [name, mod, fn] of ADAPTERS) {
    for (const bad of ['../../etc/passwd', '/etc/passwd']) {
      it(`${name}: openapiSpecPath ${JSON.stringify(bad)} -> errored "refused to run", tool never started`, async () => {
        const m = await import(mod);
        const r: ScannerResult = await m[fn](job(bad));
        expect(r.success).toBe(false);
        expect(r.error).toMatch(/refused to run .*outside the scan target/);
        expect(r.findings).toHaveLength(0);
        expect(classify(r).classification).toBe('errored');
        expect(toolCalls.filter((c) => c.startsWith(name) || c.includes(` ${name} `) || c.includes('restler compile'))).toEqual([]);
      });
    }
  }

  for (const [name, mod, fn] of ADAPTERS.filter(([n]) => n !== 'restler')) {
    it(`${name}: a committed openapi.json that links to /etc/passwd is refused`, async () => {
      plantedLink = true;
      const m = await import(mod);
      const r: ScannerResult = await m[fn](job());
      expect(r.success).toBe(false);
      expect(r.error).toMatch(/refused to run .*is a link to \/etc\/passwd/);
      expect(classify(r).classification).toBe('errored');
    });
  }

  it('restler: a detected spec that links to /etc/passwd is refused', async () => {
    plantedLink = true;
    const { runRESTler } = await import('./restler.js');
    const r = await runRESTler({ ...job(), detectedSpecs: { openapi: ['openapi.json'] } } as unknown as ScanJobData);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/refused to run .*is a link to \/etc\/passwd/);
  });
});
