/**
 * license-finder: what it leaves out by default is in the scan result, and a project whose only
 * manifests sit below the root is a gap, not "no manifest".
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`, license_finder 7.2.1):
 *  - __fixtures__/license-finder-left-out/npm-600.stdout: a package.json with 600 dependencies, each
 *    installed in node_modules (every 100th GPL-3.0, the rest MIT). The report is 602 lines: the
 *    "LicenseFinder::NPM: is active" line and 601 package rows (the 600 and the project itself).
 *    The adapter parses the first 500 lines: 499 rows; the 102 after them, two of them GPL-3.0
 *    (pkg-499 at line 501, pkg-599 at line 601), were never checked;
 *  - nested-root.stdout: package.json and web/package.json, each with its node_modules: the report
 *    lists the root's left-pad (and the root project itself), never web/'s isarray.
 *    `--recursive` lists isarray too, but also runs the NPM manager in every installed package
 *    under node_modules.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'license-finder-left-out');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const PY_FX = path.join(__dirname, '__fixtures__', 'license-finder-python');

const target = new Map<string, string>();
/** What the scan's file inventory lists as dependency files (target-relative). */
const manifests: string[] = [];
let inventory: 'ok' | 'failed' = 'ok';
let rootStdout = '';
let pyStdout = '';
const shellCalls: string[] = [];

vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const inTarget = (p: unknown) => typeof p === 'string' && (p === '/scan-target' || p.startsWith('/scan-target/'));
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? target.has(p) || [...target.keys()].some((k) => k.startsWith(`${p}/`)) : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (inTarget(p)
      ? (() => { if (!target.has(p)) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); return target.get(p); })()
      : (actual.readFileSync as Function)(p, ...rest))) as typeof actual.readFileSync,
    readdirSync: ((p: string, ...rest: unknown[]) => {
      if (!inTarget(p)) return (actual.readdirSync as Function)(p, ...rest);
      const names = new Set<string>();
      for (const k of target.keys()) if (k.startsWith(`${p}/`)) names.add(k.slice(p.length + 1).split('/')[0]);
      if (names.size === 0) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return [...names];
    }) as typeof actual.readdirSync,
  };
});
vi.mock('./dependency-manifests.js', async (orig) => {
  const actual = await orig<typeof import('./dependency-manifests.js')>();
  return {
    ...actual,
    findDependencyManifests: async () => (inventory === 'failed'
      ? { files: [], status: 'failed' as const }
      : { files: manifests.map((rel) => actual.classifyManifest(rel)!).filter(Boolean), status: 'ok' as const }),
  };
});
vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_a: string, cmd: string) => {
      shellCalls.push(cmd);
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      writeFileSync(path.join(dir, 'lf.status'), '0\n');
      return { stdout: pyStdout, stderr: '' };
    },
    execArgvTolerant: async () => ({ stdout: rootStdout, stderr: '' }),
  };
});
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'comprehensive', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run(): Promise<ScannerResult> { const { runLicenseFinder } = await import('./license-finder.js'); return runLicenseFinder(job); }
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
const entry = (r: ScannerResult, rule: string) => r.evidence?.leftOut?.find((e) => e.rule === rule);

beforeEach(() => {
  target.clear();
  manifests.length = 0;
  inventory = 'ok';
  rootStdout = '';
  pyStdout = '';
  shellCalls.length = 0;
});

describe('the report line cap', () => {
  it('measured 602-line report: 499 packages checked, the 102 after line 500 counted, with the 2 flagged licenses among them', async () => {
    target.set('/scan-target/package.json', '{}');
    manifests.push('package.json');
    rootStdout = fx('npm-600.stdout');
    const r = await run();
    expect(r.evidence?.rulesEvaluated).toBe(499);
    expect(r.findings.map((f) => f.metadata?.package)).toEqual(['pkg-099', 'pkg-199', 'pkg-299', 'pkg-399']);
    const cap = entry(r, 'license-finder.output-line-cap');
    expect(cap).toMatchObject({ count: 102, unit: 'packages' });
    expect(cap!.what).toContain('2 of them have a license this scanner flags');
  });

  it('a report inside the cap: no entry', async () => {
    target.set('/scan-target/package.json', '{}');
    manifests.push('package.json');
    rootStdout = fx('nested-root.stdout');
    expect(entry(await run(), 'license-finder.output-line-cap')).toBeUndefined();
  });
});

describe('manifests below the root', () => {
  it('measured: web/package.json is never read: counted (lockfiles and Python manifests are not), and the root\'s packages are checked', async () => {
    target.set('/scan-target/package.json', '{}');
    manifests.push('package.json', 'web/package.json', 'web/package-lock.json', 'svc/go.mod');
    rootStdout = fx('nested-root.stdout');
    const r = await run();
    expect(r.findings.map((f) => f.metadata?.package)).not.toContain('isarray');
    expect(entry(r, 'license-finder.root-only')).toMatchObject({ count: 2, unit: 'files', examples: ['svc/go.mod', 'web/package.json'] });
  });

  it('none below the root: listed with count 0', async () => {
    target.set('/scan-target/package.json', '{}');
    manifests.push('package.json');
    rootStdout = fx('nested-root.stdout');
    expect(entry(await run(), 'license-finder.root-only')).toMatchObject({ count: 0 });
  });

  it('the inventory failed: listed, not counted', async () => {
    target.set('/scan-target/package.json', '{}');
    inventory = 'failed';
    rootStdout = fx('nested-root.stdout');
    expect(entry(await run(), 'license-finder.root-only')).toMatchObject({ count: null });
  });

  it('a manifest only below the root is a gap naming it, never "No package manifest found" (not applicable)', async () => {
    manifests.push('web/package.json', 'web/package-lock.json');
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('web/package.json');
    expect(r.skipHint).toContain('NOT checked');
    expect(classify(r)).toBe('gap');
  });

  it('no manifest anywhere: no_matching_files, as before (control)', async () => {
    const r = await run();
    expect(r.skipReason).toBe('no_matching_files');
    expect(classify(r)).toBe('not_applicable');
  });
});

describe('the Python caps', () => {
  const dir = (files: Record<string, string>) => {
    const d = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-lf-cap-')));
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(d, f)), { recursive: true });
      writeFileSync(path.join(d, f), text);
    }
    return d;
  };

  it('22 Python project directories: the first 20 are installed, the 2 after them are named', async () => {
    const { pythonLicenseInstall, MAX_PYTHON_PROJECT_DIRS } = await import('./license-finder.js');
    const files: Record<string, string> = {};
    for (let i = 0; i < 22; i++) files[`svc${String(i).padStart(2, '0')}/requirements.txt`] = 'six\n';
    const d = dir(files);
    manifests.push(...Object.keys(files));
    const plan = await pythonLicenseInstall(d);
    expect(plan.dirs).toHaveLength(MAX_PYTHON_PROJECT_DIRS);
    expect(plan.capped).toEqual(['svc20', 'svc21']);
  });

  it('a directory with nothing to install (a setup.cfg alone) does not take one of the 20 places', async () => {
    const { pythonLicenseInstall } = await import('./license-finder.js');
    const files: Record<string, string> = { 'a/setup.cfg': '[metadata]\nname = a\n' };
    for (let i = 0; i < 20; i++) files[`svc${String(i).padStart(2, '0')}/requirements.txt`] = 'six\n';
    const d = dir(files);
    manifests.push(...Object.keys(files));
    const plan = await pythonLicenseInstall(d);
    expect(plan.dirs).toHaveLength(20);
    expect(plan.capped).toEqual([]);
  });

  it('the adapter: the capped directories and the requirements files past 12 are in the scan result', async () => {
    // The root (it has requirements files) and svc00..svc18 fill the 20 places.
    for (let i = 0; i < 21; i++) {
      target.set(`/scan-target/svc${String(i).padStart(2, '0')}/requirements.txt`, 'six\n');
      manifests.push(`svc${String(i).padStart(2, '0')}/requirements.txt`);
    }
    for (let i = 0; i < 13; i++) target.set(`/scan-target/requirements-${String(i).padStart(2, '0')}.txt`, 'six\n');
    pyStdout = readFileSync(path.join(PY_FX, 'requirements.stdout'), 'utf8');
    const r = await run();
    expect(shellCalls).toHaveLength(1);
    expect(entry(r, 'license-finder.python-project-dir-cap')).toMatchObject({ count: 2, unit: 'directories' });
    expect(entry(r, 'license-finder.python-project-dir-cap')!.what).toContain('svc19, svc20');
    expect(entry(r, 'license-finder.requirements-file-cap')).toMatchObject({ count: 1, examples: ['requirements-12.txt'] });
  });
});

describe('the scanned project itself', () => {
  // license_finder's NPM manager lists the project among its packages: nested-root.stdout ends with
  // `root,1.0.0,unknown` for a package.json named root@1.0.0 that names no license (measured).
  it('measured: the project\'s own row is not checked, so its missing license is no finding', async () => {
    target.set('/scan-target/package.json', JSON.stringify({ name: 'root', version: '1.0.0' }));
    manifests.push('package.json');
    rootStdout = fx('nested-root.stdout');
    const r = await run();
    // left-pad (WTFPL) is listed but is not a license this scanner flags.
    expect(r.findings.map((f) => f.metadata?.package)).toEqual([]);
    expect(r.evidence?.rulesEvaluated).toBe(1);
  });

  it('a dependency that shares the name but not the version is still checked', async () => {
    target.set('/scan-target/package.json', JSON.stringify({ name: 'root', version: '2.0.0' }));
    manifests.push('package.json');
    rootStdout = fx('nested-root.stdout');
    expect((await run()).findings.map((f) => f.metadata?.package)).toEqual(['root']);
  });

  it('a package.json without a name or version drops nothing', async () => {
    target.set('/scan-target/package.json', '{}');
    manifests.push('package.json');
    rootStdout = fx('nested-root.stdout');
    expect((await run()).findings.map((f) => f.metadata?.package)).toEqual(['root']);
  });

  it('the project\'s row past the line cap is not counted among the packages left unchecked', async () => {
    target.set('/scan-target/package.json', JSON.stringify({ name: 'root', version: '1.0.0' }));
    manifests.push('package.json');
    rootStdout = fx('npm-600.stdout');
    const cap = entry(await run(), 'license-finder.output-line-cap');
    expect(cap).toMatchObject({ count: 101, unit: 'packages' });
  });
});
