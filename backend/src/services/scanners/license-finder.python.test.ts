/**
 * license-finder lists a Python project's dependencies.
 *
 * Measured 2026-11-15 in the scanner-extended image (license_finder 7.2.1, pip 26.3 system, pip
 * 25.0.1 in a venv from ensurepip, Python 3.12.16):
 *  - before: every Python project "pip3 install: did not succeed" with
 *    `ModuleNotFoundError: No module named 'pip._vendor.six'` from bin/license_finder_pip.py
 *    (__fixtures__/fabrication-supply/lf-pyproj.stdout); with that line patched (Dockerfile.scanner)
 *    but nothing installed, the helper fails at pkg_resources' resolve (DistributionNotFound);
 *    a nested `svc/requirements.txt` alone: "No active and installed package managers found";
 *  - after, the adapter's step text (patched helper, a venv with the dependencies first on PATH):
 *    `requirements.stdout` (requirements.txt: six==1.16.0, idna==3.7), the same two packages for a
 *    pyproject.toml-only project (the project itself, editable, is left out), `nested.stdout`
 *    (svc/requirements.txt only);
 *  - `pypi-unreachable.stdout`: license_finder with an unreachable proxy: it stops at the first
 *    PyPI lookup.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'license-finder-python');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const SUPPLY_FX = path.join(__dirname, '__fixtures__', 'fabrication-supply');

const target = new Map<string, string>();
const nested: string[] = [];
const shellCalls: string[] = [];
const argvCalls: string[][] = [];
let onShell: (dir: string) => string = () => '';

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
    findDependencyManifests: async () => ({ files: nested.map((rel) => actual.classifyManifest(rel)!).filter(Boolean), status: 'complete' }),
  };
});
vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_a: string, cmd: string) => {
      shellCalls.push(cmd);
      return { stdout: onShell(/^set -- '([^']+)'/.exec(cmd)?.[1] ?? ''), stderr: '' };
    },
    execArgvTolerant: async (_a: string, file: string, args: readonly string[]) => {
      argvCalls.push([file, ...args]);
      return { stdout: readFileSync(path.join(SUPPLY_FX, 'lf-npmlock.stdout'), 'utf8'), stderr: '' };
    },
  };
});
// license_finder is on PATH: the scanner-extended image.
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), extendedImageGate: () => null }));

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'comprehensive', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run(): Promise<ScannerResult> { const { runLicenseFinder } = await import('./license-finder.js'); return runLicenseFinder(job); }
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
/** The step's own files: what license_finder exited with, and what the environment left. */
function stepLeaves(stdout: string, files: Record<string, string> = {}) {
  onShell = (dir) => {
    writeFileSync(path.join(dir, 'lf.status'), '0\n');
    for (const [f, text] of Object.entries(files)) writeFileSync(path.join(dir, f), text);
    return stdout;
  };
}

beforeEach(() => {
  target.clear();
  nested.length = 0;
  shellCalls.length = 0;
  argvCalls.length = 0;
  onShell = () => '';
});

describe('what is installed for the listing', () => {
  const dir = (files: Record<string, string>) => {
    const d = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-lf-plan-')));
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(path.dirname(path.join(d, f)), { recursive: true });
      writeFileSync(path.join(d, f), text);
    }
    return d;
  };

  it('the root requirements files, an installable project (no extras), and the nested Python projects', async () => {
    const { pythonLicenseInstall } = await import('./license-finder.js');
    const d = dir({ 'requirements.txt': 'six\n', 'pyproject.toml': '[project]\nname = "x"\n', 'svc/requirements.txt': 'idna\n', 'tools/setup.py': '', 'web/package.json': '{}' });
    nested.push('requirements.txt', 'pyproject.toml', 'svc/requirements.txt', 'tools/setup.py', 'web/package.json', 'svc/poetry.lock');
    expect(await pythonLicenseInstall(d)).toEqual({
      dirs: ['.', 'svc', 'tools'],
      capped: [],
      items: [
        { kind: 'requirements', path: './requirements.txt' },
        { kind: 'project', path: '.' },
        { kind: 'requirements', path: './svc/requirements.txt' },
        { kind: 'project', path: './tools' },
      ],
    });
  });

  it('no Python manifest: nothing to install', async () => {
    const { pythonLicenseInstall } = await import('./license-finder.js');
    expect((await pythonLicenseInstall(dir({ 'package.json': '{}' }))).items).toEqual([]);
  });
});

describe('the license-finder adapter on a Python project', () => {
  it('one repo-runner step: an EMPTY environment, the dependencies, their freeze, license_finder with it first on PATH', async () => {
    target.set('/scan-target/requirements.txt', 'six==1.16.0\nidna==3.7\n');
    stepLeaves(fx('requirements.stdout'));
    const r = await run();
    expect(argvCalls).toEqual([]);
    expect(shellCalls).toHaveLength(1);
    const cmd = shellCalls[0];
    expect(cmd).toMatch(/^set -- '[^']+' 'r' '\.\/requirements\.txt' '--'\n/);
    expect(cmd).toContain('python3 -m venv "$HOME/pyenv"');
    expect(cmd).not.toContain('--system-site-packages');
    expect(cmd).not.toContain('--break-system-packages');
    expect(cmd).toContain('python3 -m pip freeze --exclude-editable > "$ch_out/python-deps.txt"');
    expect(cmd.indexOf('pip freeze')).toBeLessThan(cmd.indexOf('license_finder report'));
    expect(cmd).toContain('--pip-requirements-path="$ch_out/python-deps.txt"');
    expect(cmd).toContain('--log-directory="$ch_out/logs"');
    // Measured: both packages are listed, with their licenses.
    expect(r.rawOutput).toBe('2 packages scanned, 0 concerning licenses');
    expect(r.skipped).toBeUndefined();
    expect(classify(r)).toBe('covered');
  });

  it('a project that declares its dependencies only in pyproject.toml is a Python project now', async () => {
    target.set('/scan-target/pyproject.toml', '[project]\nname = "calcx"\ndependencies = ["six==1.16.0", "idna==3.7"]\n');
    stepLeaves(fx('requirements.stdout'));
    const r = await run();
    expect(shellCalls[0].split('\n')[0]).toMatch(/'p' '\.' '--'$/);
    expect(r.rawOutput).toBe('2 packages scanned, 0 concerning licenses');
  });

  it('a Python project only in a subdirectory is not "no manifest" any more', async () => {
    target.set('/scan-target/svc/requirements.txt', 'six==1.16.0\n');
    nested.push('svc/requirements.txt');
    stepLeaves(fx('nested.stdout'));
    const r = await run();
    expect(shellCalls[0].split('\n')[0]).toMatch(/'r' '\.\/svc\/requirements\.txt' '--'$/);
    expect(r.rawOutput).toBe('1 packages scanned, 0 concerning licenses');
  });

  it('a failed install: what was listed is shown, and the result is incomplete, quoting pip', async () => {
    target.set('/scan-target/requirements.txt', 'six==1.16.0\nno-such-package-codehardener-zz==9.9.9\n');
    stepLeaves(fx('nested.stdout'), {
      'pyenv.failed': 'pip install -r ./requirements.txt\n',
      'pyenv.log': readFileSync(path.join(__dirname, '__fixtures__', 'python-env', 'pip-no-such-package.log'), 'utf8'),
    });
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('pip could not install some of the Python dependencies (pip install -r ./requirements.txt)');
    expect(r.skipHint).toContain('ERROR: No matching distribution found for no-such-package-codehardener-zz==9.9.9');
    expect(classify(r)).toBe('gap');
  });

  it('measured: PyPI unreachable ends license_finder at the first lookup -> unknown, naming why', async () => {
    target.set('/scan-target/requirements.txt', 'six==1.16.0\n');
    onShell = (dir) => { writeFileSync(path.join(dir, 'lf.status'), '1\n'); return fx('pypi-unreachable.stdout'); };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('Unable to read package from pypi.org six 1.16.0');
    expect(r.skipHint).toContain('license_finder exited 1.');
  });

  it('a project with no Python manifest still runs license_finder directly, as before', async () => {
    target.set('/scan-target/package.json', '{"name":"t"}');
    await run();
    expect(shellCalls).toEqual([]);
    expect(argvCalls[0].slice(0, 2)).toEqual(['license_finder', 'report']);
  });
});

describe('the image: license_finder\'s pip helper runs', () => {
  const dockerfile = readFileSync(path.resolve(__dirname, '../../../Dockerfile.scanner'), 'utf8');
  it('the six import is replaced after license_finder is installed, and the build checks the helper runs', () => {
    const install = dockerfile.indexOf('gem install license_finder -v 7.2.1');
    const patch = dockerfile.indexOf("sed -i 's/^from pip\\._vendor\\.six import print_$/print_ = print/'");
    expect(install).toBeGreaterThan(0);
    expect(patch).toBeGreaterThan(install);
    const step = dockerfile.slice(patch, dockerfile.indexOf('\n\n', patch));
    expect(step).toContain("! grep -q 'pip._vendor.six' \"$H\"");
    expect(step).toContain('test "$(python3 "$H" /tmp/lf-empty-requirements.txt)" = "[]"');
  });
});
