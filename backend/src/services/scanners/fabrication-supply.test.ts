/**
 * Supply-chain adapters: a finding must be something the tool found, and a
 * clean ("covered") result must mean the tool analysed something.
 *
 * Fixtures under __fixtures__/fabrication-supply/ are real tool output captured
 * in the scanner images (`--network none` unless noted):
 *   syft 1.x (default image)          syft-empty.json (empty dir), syft-npmnolic.json
 *                                     (a lockfile whose packages carry no license)
 *   cdxgen 12.8.6 (extended)          cdx-npmlock.json (lockfile: 1 component),
 *                                     cdx-npmdep.json (package.json, npm install failed)
 *   cosign v3.1.3 (default)           cosign-*.std{out,err}; online (`--network bridge`)
 *                                     except cosign-offline.stderr. cg-strict: a
 *                                     GitHub-Actions-signed image; dl-*: a Google-signed
 *                                     image (strict fails, wildcard verifies);
 *                                     unsigned-*: an unsigned image; missing-wild: an
 *                                     image that does not exist
 *   scorecard v5.1.0 (default)        scorecard-offline.json (5 checks score -1, one
 *                                     of them an "internal error")
 *   grype 0.120.1 (extended)          grype-vuln.json (lodash 4.17.15), grype-empty.json
 *   trivy 0.76.0 (extended)           trivy-vuln.json, trivy-img-off.stderr
 *   scancode 32.0.2 (default)         scn-gpl.json (a GPL-2.0+ header), scn-empty.json
 *   license_finder 7.2.1 (extended)   lf-*.stdout
 *   npm (default)                     npm-outdated-offline.json; npm-outdated-lodash.json
 *                                     is `--network bridge`
 *   socket CLI 1.1.158 (default)      socket-no-target.stdout (what the adapter's
 *                                     command prints)
 * The socket issue-list shape and the legacy (pre-32) scancode `licenses` shape are
 * the adapters' own declared shapes; neither could be produced in the images.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach, afterEach } from 'vitest';
import { readFileSync, readdirSync, writeFileSync, mkdtempSync, chmodSync, mkdirSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { __testOnly } from './spawn/chokepoint.js';

const FX = path.join(__dirname, '__fixtures__', 'fabrication-supply');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

// ---------------------------------------------------------------------------
// Tool doubles. `onExec` answers shell commands (exec); `onExecFile` answers
// argv invocations (execFile, including execFileNoThrow's promisified form).
// ---------------------------------------------------------------------------
type ExecReply = { stdout?: string; stderr?: string; fail?: boolean };
type FileReply = { stdout?: string; stderr?: string; code?: number | string };
let onExec: (cmd: string) => ExecReply = () => ({});
let onExecFile: (file: string, args: string[]) => FileReply = () => ({});
const execFileOpts: Array<{ file: string; args: string[]; cwd?: string }> = [];

function fileError(r: FileReply): Error & { code: number | string; stdout: string; stderr: string } {
  return Object.assign(new Error(`exited with ${r.code}`), { code: r.code!, stdout: r.stdout ?? '', stderr: r.stderr ?? '' });
}

vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  const execFile = Object.assign(
    (file: string, args: unknown, opts: unknown, cb?: Function) => {
      const callback = [args, opts, cb].find((a) => typeof a === 'function') as Function | undefined;
      execFileOpts.push({ file, args: Array.isArray(args) ? (args as string[]) : [], cwd: (opts as { cwd?: string } | null)?.cwd });
      const r = onExecFile(file, Array.isArray(args) ? (args as string[]) : []);
      const failed = r.code !== undefined && r.code !== 0;
      if (callback) callback(failed ? fileError(r) : null, r.stdout ?? '', r.stderr ?? '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    },
    {
      [Symbol.for('nodejs.util.promisify.custom')]: async (file: string, args: unknown) => {
        const r = onExecFile(file, Array.isArray(args) ? (args as string[]) : []);
        if (r.code !== undefined && r.code !== 0) throw fileError(r);
        return { stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
      },
    },
  );
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    ...actual,
    exec: vi.fn((cmd: string, opts: unknown, cb?: Function) => {
      const callback = typeof opts === 'function' ? opts : cb;
      const r = onExec(cmd);
      if (callback) {
        if (r.fail) callback(Object.assign(new Error('Command failed: killed (timeout)'), { killed: true, signal: 'SIGTERM' }));
        else callback(null, { stdout: r.stdout ?? '', stderr: r.stderr ?? '' });
      }
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }),
    execFile,
  });
});

// /scan-target does not exist on the host: its files are virtual.
const virtualTarget = new Map<string, string>();
/** Files an adapter writes to a fixed /tmp path (syft's CycloneDX SBOM): kept here, off the host's /tmp. */
const virtualWrites = new Map<string, string>();
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  return {
    ...actual,
    existsSync: (p: string) => (typeof p === 'string' && p.startsWith('/scan-target') ? virtualTarget.has(p) : actual.existsSync(p)),
  };
});
import { virtualOpen } from './__fixtures__/virtual-file-handle.js';
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && virtualTarget.has(p)
      ? Promise.resolve(virtualTarget.get(p))
      : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
    lstat: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && virtualTarget.has(p)
      ? Promise.resolve({ isFile: () => true })
      : (actual.lstat as Function)(p, ...rest))) as typeof actual.lstat,
    open: ((p: unknown, ...rest: unknown[]) => (typeof p === 'string' && virtualTarget.has(p)
      ? virtualOpen(virtualTarget.get(p))
      : (actual.open as Function)(p, ...rest))) as typeof actual.open,
    writeFile: ((p: unknown, data: unknown, ...rest: unknown[]) => (p === '/tmp/sbom-cyclonedx.json'
      ? Promise.resolve(void virtualWrites.set(p, String(data)))
      : (actual.writeFile as Function)(p, data, ...rest))) as typeof actual.writeFile,
  };
});

/** Write `content` to the path the command names after `flag` (a real temp file). */
function writeAt(cmd: string, re: RegExp, content: string): void {
  const m = cmd.match(re);
  if (!m) throw new Error(`no output path in: ${cmd}`);
  mkdirSync(path.dirname(m[1]), { recursive: true });
  writeFileSync(m[1], content);
}

const job = (over: Partial<ScanJobData> = {}) => ({
  scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [], ...over,
}) as unknown as ScanJobData;

function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}

const noUndefined = (r: ScannerResult) => {
  for (const f of r.findings) {
    expect(f.title).not.toMatch(/undefined|unknown@unknown|\(-1\/10\)/);
    expect(f.description ?? '').not.toMatch(/undefined/);
  }
};

let savedPath: string | undefined;
const savedSocketKey = process.env.SOCKET_API_KEY;
beforeAll(() => {
  // cdxgen, grype and license_finder are extended-image tools and libyear's pip
  // leg needs pip3: their gates probe PATH for the executable.
  savedPath = process.env.PATH;
  const bin = mkdtempSync(path.join(tmpdir(), 'fabrication-supply-bin-'));
  for (const t of ['cdxgen', 'grype', 'license_finder', 'pip3']) {
    writeFileSync(path.join(bin, t), '#!/bin/sh\nexit 0\n');
    chmodSync(path.join(bin, t), 0o755);
  }
  process.env.PATH = `${bin}:${savedPath}`;
  __testOnly.trustTestDir(bin); // fixture dir: exempt from the chokepoint's writable-root rule
});
afterAll(() => {
  process.env.PATH = savedPath;
  if (savedSocketKey === undefined) delete process.env.SOCKET_API_KEY;
  else process.env.SOCKET_API_KEY = savedSocketKey;
});
beforeEach(() => {
  onExec = () => ({});
  onExecFile = () => ({});
  execFileOpts.length = 0;
  virtualTarget.clear();
  virtualWrites.clear();
});
afterEach(() => { vi.unstubAllGlobals(); });

// ---------------------------------------------------------------------------
describe('cdxgen', () => {
  const run = async (bom: string) => {
    virtualTarget.set('/scan-target/package.json', '{"name":"t"}');
    onExec = (cmd) => { if (cmd.includes('cdxgen -o')) writeAt(cmd, /cdxgen -o (\S+) /, bom); return {}; };
    const { runCdxgen } = await import('./cdxgen.js');
    return runCdxgen(job());
  };
  const withVulns = (vulns: unknown[]) => JSON.stringify({ ...JSON.parse(fx('cdx-npmlock.json')), vulnerabilities: vulns });
  const REAL_VULN = { id: 'CVE-2099-0001', ratings: [{ severity: 'high' }], affects: [{ ref: 'pkg:npm/left-pad@1.3.0' }] };

  it('an empty vulnerability entry is not a finding; the real one beside it still is', async () => {
    const r = await run(withVulns([{}, { id: '' }, { affects: [{ ref: 'pkg:npm/left-pad@1.3.0' }] }, REAL_VULN]));
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].ruleId).toBe('CVE-2099-0001');
    expect(r.findings[0].title).toBe('CVE-2099-0001: Vulnerability in left-pad@1.3.0');
    expect(r.findings[0].severity).toBe('high');
    noUndefined(r);
    expect(classify(r)).toBe('covered');
  });

  it('a real SBOM with components and no vulnerabilities is covered with 0 findings', async () => {
    const r = await run(fx('cdx-npmlock.json'));
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('an SBOM with 0 components (npm install failed) is a gap, never covered', async () => {
    const r = await run(fx('cdx-npmdep.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });
});

// ---------------------------------------------------------------------------
describe('syft', () => {
  const run = async (stdout: string) => {
    // argv (no shell): the JSON leg answers; the CycloneDX leg's stdout goes to virtualWrites.
    onExecFile = (file, args) => (file === 'syft' && args.join(' ') === 'dir:/scan-target -o json --quiet' ? { stdout } : {});
    const { runSyft } = await import('./syft.js');
    return runSyft(job());
  };

  it('packages without license data are reported by name@version (positive control)', async () => {
    const r = await run(fx('syft-npmnolic.json'));
    expect(r.findings.map((f) => f.title).sort()).toEqual(['Unknown License: left-pad@1.3.0', 'Unknown License: t@1.0.0']);
    expect(classify(r)).toBe('covered');
  });

  it('an empty artifact `{}` is not a package and not a finding', async () => {
    const report = JSON.parse(fx('syft-npmnolic.json'));
    report.artifacts.push({}, { name: '' });
    const r = await run(JSON.stringify(report));
    expect(r.findings).toHaveLength(2);
    noUndefined(r);
    expect(r.evidence?.filesAnalyzed).toBe(2);
  });

  it('0 packages catalogued (empty directory) is a gap, never a clean license scan', async () => {
    const r = await run(fx('syft-empty.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });
});

// ---------------------------------------------------------------------------
describe('cosign', () => {
  const STRICT = '--certificate-oidc-issuer=https://token.actions.githubusercontent.com';
  type Leg = FileReply;
  const run = async (strict: Leg, wild: Leg) => {
    onExecFile = (file, args) => (file !== 'cosign' ? {} : args.includes(STRICT) ? strict : wild);
    const { runCosign } = await import('./cosign.js');
    return runCosign(job({ containerImage: 'registry.example/app:1' }));
  };
  const leg = (name: string, code: number): Leg => ({ stdout: fx(`cosign-${name}.stdout`), stderr: fx(`cosign-${name}.stderr`), code });

  it('strict verification succeeds: covered, no finding', async () => {
    const r = await run(leg('cg-strict', 0), { code: 99 });
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('strict fails, wildcard verifies (positive control): the wildcard-issuer advisory', async () => {
    const r = await run({ stderr: fx('cosign-dl-strict.stderr'), code: 12 }, leg('dl-wild', 0));
    expect(r.findings.map((f) => f.ruleId)).toEqual(['COSIGN-WILDCARD-ISSUER']);
    expect(classify(r)).toBe('covered');
  });

  it('cosign not installed (ENOENT, no output): no "signature is valid" finding; a gap', async () => {
    const r = await run({ code: 'ENOENT' }, { code: 'ENOENT' });
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_not_installed');
    expect(classify(r)).toBe('gap');
  });

  it('an unrecognised failure is errored, never a verified signature or a finding', async () => {
    const r = await run({ stderr: 'Error: something cosign has never said before', code: 1 }, { stderr: 'Error: something cosign has never said before', code: 1 });
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('exit 0 without cosign\'s "checks were performed" block is not a verification', async () => {
    const r = await run({ stderr: 'Error: x', code: 1 }, { stdout: '', stderr: '', code: 0 });
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('errored');
  });

  it('a strict leg that exits 0 and prints nothing is not a verification either', async () => {
    const r = await run({ stdout: '', stderr: '', code: 0 }, { stdout: '', stderr: '', code: 0 });
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('an unsigned image (cosign v3: "no signatures found") is COSIGN-UNSIGNED', async () => {
    const r = await run({ stderr: fx('cosign-unsigned-strict.stderr'), code: 10 }, leg('unsigned-wild', 10));
    expect(r.findings.map((f) => f.ruleId)).toEqual(['COSIGN-UNSIGNED']);
    expect(classify(r)).toBe('covered');
  });

  it('no network (Sigstore trust root unreachable): a gap, not a failed verification', async () => {
    const off = { stderr: fx('cosign-offline.stderr'), code: 1 };
    const r = await run(off, off);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_unavailable_offline');
    expect(classify(r)).toBe('gap');
  });

  it('an image the registry will not serve: target_unreachable, not a failed verification', async () => {
    const r = await run(leg('missing-wild', 1), leg('missing-wild', 1));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('target_unreachable');
    expect(classify(r)).toBe('gap');
  });

  it('signatures present but none verifies under the wildcard: COSIGN-VERIFY-FAIL', async () => {
    const bad = { stderr: 'Error: no matching signatures: crypto/ecdsa: verification error\n', code: 12 };
    const r = await run(bad, bad);
    expect(r.findings.map((f) => f.ruleId)).toEqual(['COSIGN-VERIFY-FAIL']);
  });
});

// ---------------------------------------------------------------------------
describe('package-validator', () => {
  const PIPFILE = [
    '[[source]]', 'url = "https://pypi.org/simple"', 'verify_ssl = true', 'name = "pypi"', '',
    '[packages]', 'requests = "*"', 'flask = {version = ">=2.0", extras = ["async"]}', '',
    '[dev-packages]', 'pytest = "==8.0.0"', '',
    '[requires]', 'python_version = "3.12"', '',
  ].join('\n');
  const REAL = new Set(['requests', 'flask', 'pytest']);
  const asked: string[] = [];
  const registry = (fail: (name: string) => boolean) => vi.fn(async (url: string) => {
    const name = decodeURIComponent(String(url).split('/pypi/')[1]?.split('/')[0] ?? '');
    asked.push(name);
    if (fail(name)) throw new TypeError('fetch failed');
    return { ok: REAL.has(name), status: REAL.has(name) ? 200 : 404 } as Response;
  });
  const run = async (pipfile: string, fail: (name: string) => boolean = () => false) => {
    asked.length = 0;
    virtualTarget.set('/scan-target/Pipfile', pipfile);
    vi.stubGlobal('fetch', registry(fail));
    const { runPackageValidator } = await import('./package-validator.js');
    return runPackageValidator(job());
  };

  it('a standard Pipfile: only [packages]/[dev-packages] are looked up; TOML keys are not packages', async () => {
    const r = await run(PIPFILE);
    expect(asked.sort()).toEqual(['flask', 'pytest', 'requests']);
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('a non-existent package in a Pipfile is still a critical finding (positive control)', async () => {
    const r = await run(PIPFILE.replace('[dev-packages]', 'notarealpkg-zz9 = "*"\n\n[dev-packages]'));
    expect(r.findings.map((f) => f.title)).toEqual(['Hallucinated package: notarealpkg-zz9 does not exist in pypi']);
    expect(r.findings[0].severity).toBe('critical');
    expect(classify(r)).toBe('covered');
  });

  it('no registry answers (offline): a loud gap, never "all packages exist"', async () => {
    const r = await run(PIPFILE, () => true);
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_unavailable_offline');
    expect(classify(r)).toBe('gap');
  });

  it('some registry requests fail: the findings stand and the result is incomplete', async () => {
    const r = await run(PIPFILE.replace('[dev-packages]', 'notarealpkg-zz9 = "*"\n\n[dev-packages]'), (n) => n === 'flask');
    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });
});

// ---------------------------------------------------------------------------
describe('scorecard', () => {
  const run = async (stdout: string) => {
    virtualTarget.set('/scan-target/.git', '');
    onExecFile = (file, args) => {
      // Only the export writes a file (`git archive --output <tar>`); scorecard's other git calls (config, rev-parse) do not.
      if (file === 'git' && args.includes('--output')) { const i = args.indexOf('--output'); writeFileSync(args[i + 1], ''); }
      return file === 'scorecard' ? { stdout } : {};
    };
    const { runScorecard } = await import('./scorecard.js');
    return runScorecard(job());
  };
  /** The real offline report with its one errored check given an ordinary result. */
  const completed = () => {
    const rep = JSON.parse(fx('scorecard-offline.json'));
    for (const c of rep.checks) if (c.name === 'Fuzzing') { c.score = 0; c.reason = 'project is not fuzzed'; }
    return JSON.stringify(rep);
  };

  it('checks scored -1 (inconclusive) are not findings; scored checks below 8 still are', async () => {
    const r = await run(completed());
    expect(r.findings.map((f) => f.title).sort()).toEqual([
      'OpenSSF Scorecard: Dependency-Update-Tool (0/10)',
      'OpenSSF Scorecard: Fuzzing (0/10)',
      'OpenSSF Scorecard: SAST (0/10)',
      'OpenSSF Scorecard: Security-Policy (0/10)',
    ]);
    noUndefined(r);
    expect(classify(r)).toBe('covered');
  });

  it('a check scorecard could not run ("internal error") makes the result incomplete', async () => {
    const r = await run(fx('scorecard-offline.json'));
    expect(r.findings).toHaveLength(3);
    noUndefined(r);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('Fuzzing');
    expect(classify(r)).toBe('gap');
  });

  it('no report on stdout is errored, not a clean scan', async () => {
    const r = await run('');
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('a non-JSON report is errored, not a clean scan', async () => {
    const r = await run('Error: one or more checks failed during execution');
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('a report with no scored check is a gap', async () => {
    for (const out of ['{"score":-1,"checks":[]}', JSON.stringify({ score: -1, checks: [{ name: 'Packaging', score: -1, reason: 'packaging workflow not detected' }] })]) {
      const r = await run(out);
      expect(r.findings).toHaveLength(0);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(classify(r)).toBe('gap');
    }
  });
});

// ---------------------------------------------------------------------------
describe('grype', () => {
  const run = async (fs: string, image: FileReply | null) => {
    // Both legs are argv now: the filesystem leg is `grype dir:/scan-target …`.
    onExecFile = (file, args) => (file !== 'grype' ? {} : args[0] === 'dir:/scan-target' ? { stdout: fs } : image ?? {});
    const { runGrype } = await import('./grype.js');
    return runGrype(job(image ? { containerImage: 'docker.io/library/alpine:3.20' } : {}));
  };

  it('a real report gives its matches (positive control)', async () => {
    const r = await run(fx('grype-vuln.json'), null);
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(['CVE-2020-28500', 'CVE-2020-8203', 'CVE-2021-23337', 'CVE-2025-13465', 'CVE-2026-2950', 'CVE-2026-4800']);
    expect(classify(r)).toBe('covered');
  });

  it('both legs print nothing: errored (was rawOutput "---", read as covered)', async () => {
    const r = await run('', { stdout: '', stderr: '', code: 1 });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/filesystem scan/);
    expect(classify(r)).toBe('errored');
  });

  it('the image leg fails: filesystem findings kept, image not claimed, result incomplete', async () => {
    const r = await run(fx('grype-vuln.json'), { stdout: '', stderr: '', code: 1 });
    expect(r.findings).toHaveLength(6);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.evidence?.checksPerformed?.some((c) => c.startsWith('Container image scan'))).toBe(false);
    expect(classify(r)).toBe('gap');
  });

  it('the filesystem leg prints nothing but the image leg reports: image findings kept, incomplete', async () => {
    const r = await run('', { stdout: fx('grype-vuln.json') });
    expect(r.findings).toHaveLength(6);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toMatch(/filesystem was NOT scanned/);
    expect(classify(r)).toBe('gap');
  });

  it('both legs report: covered, image scan claimed', async () => {
    const r = await run(fx('grype-vuln.json'), { stdout: fx('grype-empty.json') });
    expect(r.findings).toHaveLength(6);
    expect(r.evidence?.checksPerformed).toContain('Container image scan: docker.io/library/alpine:3.20');
    expect(classify(r)).toBe('covered');
  });
});

// ---------------------------------------------------------------------------
describe('trivy', () => {
  const run = async (image: FileReply | null) => {
    // Both legs are argv now: `trivy fs …` and `trivy image …`.
    onExecFile = (file, args) => (file !== 'trivy' ? {} : args[0] === 'fs' ? { stdout: fx('trivy-vuln.json') } : args[0] === 'image' && image ? image : {});
    const { runTrivy } = await import('./trivy.js');
    return runTrivy(job(image ? { containerImage: 'docker.io/library/alpine:3.20' } : {}));
  };

  it('filesystem only (positive control): its 7 findings, covered', async () => {
    const r = await run(null);
    expect(r.findings).toHaveLength(7);
    expect(classify(r)).toBe('covered');
  });

  it('the image leg fails: filesystem findings kept, image not claimed, result incomplete', async () => {
    const r = await run({ stdout: '', stderr: fx('trivy-img-off.stderr'), code: 1 });
    expect(r.findings).toHaveLength(7);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('unable to find the specified image');
    expect(r.evidence?.checksPerformed?.some((c) => c.startsWith('Container image scan'))).toBe(false);
    expect(classify(r)).toBe('gap');
  });
});

// ---------------------------------------------------------------------------
describe('socket', () => {
  const run = async (stdout: string) => {
    virtualTarget.set('/scan-target/package.json', '{"name":"t"}');
    process.env.SOCKET_API_KEY = 'placeholder-for-test';
    onExecFile = (file, args) => (file === 'socket' && args[0] === 'scan' && args[1] === 'create' ? { stdout } : {});
    const { runSocket } = await import('./socket.js');
    return runSocket(job());
  };
  const REAL_ISSUE = { type: 'malware', category: 'supply-chain', severity: 'critical', title: 'Known malware', package: 'evil-pkg', version: '1.0.0' };

  it('the CLI prints a prompt / input error instead of a report: errored, never clean', async () => {
    const r = await run(fx('socket-no-target.stdout'));
    expect(r.findings).toHaveLength(0);
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('JSON without an issues list is errored', async () => {
    const r = await run('{"ok":false,"message":"Input error"}');
    expect(r.success).toBe(false);
  });

  it('an issue naming its package is a finding (positive control)', async () => {
    const r = await run(JSON.stringify({ issues: [REAL_ISSUE] }));
    expect(r.findings.map((f) => f.title)).toEqual(['Known malware: evil-pkg@1.0.0']);
    expect(classify(r)).toBe('covered');
  });

  it('an issue with no package is not a finding, and the result says so', async () => {
    const r = await run(JSON.stringify({ issues: [{ category: 'supply-chain', severity: 'high' }, REAL_ISSUE] }));
    expect(r.findings).toHaveLength(1);
    noUndefined(r);
    expect(r.skipReason).toBe('analysis_incomplete');
  });
});

// ---------------------------------------------------------------------------
describe('scancode', () => {
  const run = async (report: string) => {
    // argv now: `which scancode`; the size probe is `find` (its lines counted in-process, was `| wc -l`).
    onExecFile = (file, args) => {
      if (file === 'which' && args[0] === 'scancode') return { stdout: '/usr/local/bin/scancode\n' };
      if (file === 'find' && args[0] === '/scan-target') return { stdout: '/scan-target/gpl/a.c\n/scan-target/gpl/b.py\n' };
      if (file === 'scancode' && args[0] === '--license') writeAt([file, ...args].join(' '), /--json-pp (\S+)/, report);
      return {};
    };
    const { runScancode } = await import('./scancode.js');
    return runScancode(job());
  };

  it('scancode 32.x output: a GPL-2.0+ header is a finding (was skipped: wrong key)', async () => {
    const r = await run(fx('scn-gpl.json'));
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].title).toBe('GPL license detected: GPL-2.0-or-later in gpl/a.c');
    expect(r.findings[0].lineNumber).toBe(2);
    expect(r.evidence?.filesAnalyzed).toBe(2);
    expect(classify(r)).toBe('covered');
  });

  it('the pre-32 `licenses` shape still gives the same finding as before', async () => {
    const legacy = JSON.stringify({ headers: [{}], files: [{ path: '/scan-target/x.c', licenses: [
      { key: 'gpl-3.0', spdx_license_key: 'GPL-3.0-only', score: 100, name: 'GNU GPL 3.0', category: 'Copyleft', start_line: 1, end_line: 3 },
    ] }] });
    const r = await run(legacy);
    expect(r.findings.map((f) => f.title)).toEqual(['GPL license detected: GPL-3.0-only in x.c']);
  });

  it('0 files scanned is a gap, not a clean license scan', async () => {
    const r = await run(fx('scn-empty.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(classify(r)).toBe('gap');
  });

  it('a file scancode could not scan makes the result incomplete; the finding stands', async () => {
    const rep = JSON.parse(fx('scn-gpl.json'));
    rep.files.find((f: { path: string }) => f.path === 'gpl/b.py').scan_errors = ['ERROR: for scanner: licenses: timeout'];
    const r = await run(JSON.stringify(rep));
    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).toBe('analysis_incomplete');
  });
});

// ---------------------------------------------------------------------------
describe('license-finder', () => {
  const run = async (stdout: string, manifest = 'package.json') => {
    virtualTarget.set(`/scan-target/${manifest}`, '');
    onExecFile = (file, args) => (file === 'license_finder' && args[0] === 'report' ? { stdout } : {});
    const { runLicenseFinder } = await import('./license-finder.js');
    return runLicenseFinder(job());
  };

  it('runs in the target with --log-directory in a private temp dir, removed afterwards (not ./lf_logs)', async () => {
    const r = await run(fx('lf-npmlock.stdout'));
    expect(classify(r)).toBe('covered');
    const call = execFileOpts.find((c) => c.file === 'license_finder')!;
    expect(call.cwd).toBe('/scan-target');
    const flag = call.args.find((a) => a.startsWith('--log-directory='))!;
    const dir = flag.slice('--log-directory='.length);
    expect(path.isAbsolute(dir)).toBe(true);
    expect(dir.startsWith('/scan-target')).toBe(false);
    expect(path.basename(dir)).toMatch(/^license-finder-logs-/);
    expect(existsSync(dir)).toBe(false);
  });


  it('a listed package with an unknown license is a finding (positive control)', async () => {
    const r = await run(fx('lf-npmnodep.stdout'));
    expect(r.findings.map((f) => f.title)).toEqual(['Unknown license: t@1.0.0 (unknown)']);
    expect(classify(r)).toBe('covered');
  });

  it('a listed package with a permissive license: covered with 0 findings', async () => {
    const r = await run(fx('lf-npmlock.stdout'));
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('no output is errored', async () => {
    const r = await run('');
    expect(r.success).toBe(false);
    expect(classify(r)).toBe('errored');
  });

  it('0 packages listed (go.mod offline; failed pip step) is a gap', async () => {
    for (const [out, manifest] of [[fx('lf-gomod.stdout'), 'go.mod'], [fx('lf-pyproj.stdout'), 'requirements.txt']]) {
      const r = await run(out, manifest);
      expect(r.findings).toHaveLength(0);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(classify(r)).toBe('gap');
    }
  });

  it('a failed package-manager step beside a listed package makes the result incomplete', async () => {
    const r = await run(`${fx('lf-npmlock.stdout')}${fx('lf-pyproj.stdout')}`);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('did not succeed');
  });
});

// ---------------------------------------------------------------------------
describe('libyear', () => {
  /** What `npm install` leaves in the private directory: node_modules/<dep>/package.json per dependency. */
  const npmInstalls = (cwd: string) => {
    const pkg = JSON.parse(readFileSync(path.join(cwd, 'package.json'), 'utf8')) as Record<string, Record<string, string> | undefined>;
    for (const f of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
      for (const dep of Object.keys(pkg[f] ?? {})) {
        mkdirSync(path.join(cwd, 'node_modules', dep), { recursive: true });
        writeFileSync(path.join(cwd, 'node_modules', dep, 'package.json'), JSON.stringify({ name: dep, version: '1.0.0' }));
      }
    }
  };
  const run = async (npmStdout: string, opts: { python?: boolean } = {}) => {
    virtualTarget.set('/scan-target/package.json', '{"name":"t","dependencies":{"lodash":"^3.0.0"}}');
    if (opts.python) virtualTarget.set('/scan-target/requirements.txt', 'requests==2.0.0\n');
    onExec = () => ({});
    // The npm leg (opt-in only; vitest.config.ts sets the opt-in) runs as argv in a private directory (libyear.ts).
    onExecFile = (file, args) => {
      if (file === 'npm' && args[0] === 'install') npmInstalls(execFileOpts[execFileOpts.length - 1]?.cwd ?? '');
      return file === 'npm' && args[0] === 'outdated' ? { stdout: npmStdout } : {};
    };
    const { runLibyear } = await import('./libyear.js');
    return runLibyear(job());
  };

  it('a package majors behind is a finding (positive control)', async () => {
    const r = await run(fx('npm-outdated-lodash.json'));
    expect(r.findings.map((f) => f.title)).toEqual(['Outdated: lodash 3.0.0 → 4.18.1 (1 major behind)']);
    expect(classify(r)).toBe('covered');
  });

  it('`{}` (everything current) is covered with 0 findings', async () => {
    const r = await run('{}');
    expect(r.findings).toHaveLength(0);
    expect(classify(r)).toBe('covered');
  });

  it('npm outdated offline (`{"error":{"code":"EAI_AGAIN"}}`): a gap, never "packages checked"', async () => {
    const r = await run(fx('npm-outdated-offline.json'));
    expect(r.findings).toHaveLength(0);
    expect(r.skipReason).toBe('tool_unavailable_offline');
    expect(r.rawOutput).toContain('0 packages checked');
    expect(r.evidence?.checksPerformed).not.toContain('npm dependency freshness check');
    expect(classify(r)).toBe('gap');
  });

  it('npm outdated prints nothing or non-JSON: incomplete', async () => {
    for (const out of ['', 'npm ERR! something']) {
      const r = await run(out);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(classify(r)).toBe('gap');
    }
  });

  it('file:, link:, path, github:, git and URL dependencies: counted, reported as NOT checked (a gap), and no file: path is installed', async () => {
    const pkg = {
      name: 't',
      dependencies: { lodash: '~3.10.1', appself: 'file:/app', up: '../../../../app/node_modules/express', h: 'github:evil/x', g: 'git+https://evil.test/x.git', short: 'evil/repo#main', u: 'https://evil.test/u.tgz' },
      devDependencies: { l: 'link:/app/node_modules/stripe', ok: '^1.0.0' },
      overrides: { lodash: 'file:/app' },
      workspaces: ['../../app'],
    };
    virtualTarget.set('/scan-target/package.json', JSON.stringify(pkg));
    virtualTarget.set('/scan-target/package-lock.json', '{"lockfileVersion":3,"packages":{"node_modules/appself":{"resolved":"../../app","link":true}}}');
    const installed: Array<{ pkg: Record<string, Record<string, string>>; files: string[] }> = [];
    onExec = () => ({});
    onExecFile = (file, args) => {
      if (file === 'npm' && args[0] === 'install') {
        const cwd = execFileOpts[execFileOpts.length - 1]?.cwd ?? '';
        installed.push({ pkg: JSON.parse(readFileSync(path.join(cwd, 'package.json'), 'utf8')), files: readdirSync(cwd).sort() });
        npmInstalls(cwd);
      }
      return file === 'npm' && args[0] === 'outdated' ? { stdout: '{}' } : {};
    };
    const { runLibyear } = await import('./libyear.js');
    const r = await runLibyear(job());
    // What npm installed: the registry dependencies only (a URL is not a registry spec either); no lockfile (it would put the links back).
    expect(installed).toHaveLength(1);
    expect(installed[0].pkg.dependencies).toEqual({ lodash: '~3.10.1' });
    expect(installed[0].pkg.devDependencies).toEqual({ ok: '^1.0.0' });
    expect(installed[0].pkg.overrides).toEqual({});
    expect(installed[0].pkg).not.toHaveProperty('workspaces');
    expect(installed[0].files).toEqual(['package.json']);
    // The result: a visible gap that names every dependency it did not check, never "0 packages checked" and clean.
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.rawOutput).toMatch(/NOT checked: 9 npm dependencies not from the registry or not installed/);
    for (const name of ['appself', 'up', 'h', 'g', 'short', 'u', 'l', '(workspaces)', 'lodash (file']) expect(r.skipHint).toContain(name);
    expect(classify(r)).toBe('gap');
  });

  it('npmSpecKind: ranges, tags and npm: aliases are registry specs; paths, git and URLs are not', async () => {
    const { npmSpecKind } = await import('./libyear.js');
    for (const s of ['1.2.3', '^1.0.0', '~1.2', '>=1 <2', '*', '', 'latest', 'beta', 'npm:other@^2', '1.0.0 - 2.0.0']) expect(npmSpecKind(s), s).toBe('registry');
    for (const s of ['file:../x', 'link:/app', './x', '../x', '/app', '~/x', '.']) expect(npmSpecKind(s), s).toBe('file');
    for (const s of ['github:a/b', 'gitlab:a/b', 'bitbucket:a/b', 'gist:1', 'git://h/x.git', 'git+ssh://h/x.git', 'git+https://h/x.git', 'a/b', 'a/b#v1']) expect(npmSpecKind(s), s).toBe('git');
    for (const s of ['https://h/x.tgz', 'http://h/x.tgz']) expect(npmSpecKind(s), s).toBe('url');
    expect(npmSpecKind('workspace:*')).toBe('other');
    expect(npmSpecKind({})).toBe('other');
  });

  it('the package index does not answer for the Python leg: a gap, never a clean Python result, and no freshness check is claimed', async () => {
    vi.stubGlobal('fetch', async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ENOTFOUND' } }); });
    const r = await run('{}', { python: true });
    vi.unstubAllGlobals();
    expect(r.skipped).toBe(true);
    expect(['analysis_incomplete', 'tool_unavailable_offline']).toContain(r.skipReason);
    expect(r.skipHint).toMatch(/pypi\.org\) could not be reached \(ENOTFOUND\)/);
    expect((r.evidence?.checksPerformed ?? []).some((c) => /Python dependency freshness/.test(c))).toBe(false);
    expect(classify(r)).toBe('gap');
  });
});
