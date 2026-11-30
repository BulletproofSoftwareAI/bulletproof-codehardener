/**
 * spectral results. spectral ships no default ruleset: without `--ruleset` it
 * exits 2 ("No ruleset has been found") and lints nothing, which the adapter read
 * as a clean run. Fixtures are real spectral 6.16.3 output from the scanner image
 * (`--network none`), run with the adapter's shipped ruleset:
 *   spectral-issues.stdout      a minimal 3.0 spec: 6 warnings (info-contact, oas3-api-servers, ...), exit 0
 *   spectral-clean.stdout       a complete spec: `[]` plus spectral's "No results ..." trailer, exit 0
 *   spectral-broken.stdout      truncated JSON: parser + unrecognized-format, exit 1
 *   spectral-no-ruleset.stderr  the old invocation (no --ruleset), exit 2
 *   spectral-refused-remote.stdout / spectral-refused-escape.stdout
 *       the adapter's --resolver refusing `$ref: http://127.0.0.1:8101/…` and
 *       `$ref: ../../../../etc/os-release` (exit 1; `source` rewritten to
 *       /scan-target, where the adapter runs)
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync, existsSync, mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'spectral');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

/** Per spec file (by basename): what the spectral double prints and its exit code. */
let replies: Record<string, { stdout: string; stderr?: string; code: number }> = {};
let spawnError: (Error & { code?: string }) | null = null;
const calls: string[][] = [];
const rulesetsSeen: Array<{ path: string; content: string | null }> = [];
const resolversSeen: Array<{ path: string; content: string | null; root: string | undefined }> = [];

vi.mock('child_process', async (orig) => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  ...(await orig<typeof import('child_process')>()),
  execFile: vi.fn((file: string, args: string[], opts: { env?: Record<string, string | undefined> } | undefined, cb?: Function) => {
    calls.push([file, ...args]);
    const rv = args.indexOf('--resolver') >= 0 ? args[args.indexOf('--resolver') + 1] : null;
    if (rv) resolversSeen.push({ path: rv, content: existsSync(rv) ? readFileSync(rv, 'utf8') : null, root: opts?.env?.CODEHARDENER_SPECTRAL_REF_ROOT });
    if (spawnError) { cb?.(spawnError, '', ''); return { on: vi.fn() }; }
    const rs = args.indexOf('--ruleset') >= 0 ? args[args.indexOf('--ruleset') + 1] : null;
    if (rs) rulesetsSeen.push({ path: rs, content: existsSync(rs) ? readFileSync(rs, 'utf8') : null });
    const r = replies[path.basename(args[args.length - 1])] ?? { stdout: '', stderr: fx('spectral-no-ruleset.stderr'), code: 2 };
    const err = r.code === 0 ? null : Object.assign(new Error(`exit ${r.code}`), { code: r.code });
    cb?.(err, r.stdout, r.stderr ?? '');
    return { on: vi.fn() };
  }),
}));

const job = (o: Partial<ScanJobData> = {}) => ({ scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], openapiSpecPath: 'openapi.json', ...o } as unknown as ScanJobData);
const run = async (o: Partial<ScanJobData> = {}) => (await import('./spectral.js')).runSpectral(job(o));
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never);
}

beforeEach(() => { replies = {}; spawnError = null; calls.length = 0; rulesetsSeen.length = 0; resolversSeen.length = 0; });

describe('spectral results', () => {
  it('a spec with lint issues -> one finding per issue, covered (positive control)', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-issues.stdout'), code: 0 } };
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual([
      'SPECTRAL-info-contact', 'SPECTRAL-info-description', 'SPECTRAL-oas3-api-servers',
      'SPECTRAL-operation-description', 'SPECTRAL-operation-operationId', 'SPECTRAL-operation-tags',
    ]);
    expect(r.evidence?.filesAnalyzed).toBe(1);
    expect(classify(r).classification).toBe('covered');
  });

  it('a clean spec (`[]` + "No results" trailer) -> covered with 0 findings, not a vacuous frame', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-clean.stdout'), code: 0 } };
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings).toHaveLength(0);
    expect(classify(r).classification).toBe('covered');
  });

  it('the shipped ruleset is passed with --ruleset, from a private temp dir, never the repo', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-clean.stdout'), code: 0 } };
    const { SPECTRAL_RULESET } = await import('./spectral.js');
    const r = await run();
    expect(rulesetsSeen).toHaveLength(1);
    expect(rulesetsSeen[0].content).toBe(SPECTRAL_RULESET);
    expect(rulesetsSeen[0].path.startsWith('/scan-target')).toBe(false);
    expect(existsSync(rulesetsSeen[0].path)).toBe(false); // removed after the run
    expect(r.evidence?.configuration).toContain('spectral:oas, recommended');
    expect(r.evidence?.configuration).toContain('repository rulesets are not loaded');
  });

  it('exit 2 with no JSON (no ruleset found) -> errored in the adapter, quoting spectral', async () => {
    replies = { 'openapi.json': { stdout: '', stderr: fx('spectral-no-ruleset.stderr'), code: 2 } };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('No ruleset has been found');
    expect(classify(r).classification).toBe('errored');
  });

  it('an exit code other than 0/1 is errored even with a JSON array on stdout', async () => {
    replies = { 'openapi.json': { stdout: '[]', stderr: 'Error running Spectral!', code: 2 } };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('exit 2');
  });

  it('non-JSON stdout with exit 0 -> errored', async () => {
    replies = { 'openapi.json': { stdout: 'Error: something odd', code: 0 } };
    const r = await run();
    expect(r.success).toBe(false);
  });

  it('a file spectral cannot read as OpenAPI (unrecognized-format) -> errored when it is the only spec', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-broken.stdout'), code: 1 } };
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('unrecognized format');
    expect(r.findings).toHaveLength(0);
  });

  it('one spec linted and one unreadable -> analysis_incomplete, findings of the linted one kept', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-issues.stdout'), code: 0 }, 'swagger.json': { stdout: fx('spectral-broken.stdout'), code: 1 } };
    const r = await run({ detectedSpecs: { openapi: ['swagger.json'] } } as Partial<ScanJobData>);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings).toHaveLength(6);
    expect(r.skipHint).toContain('swagger.json');
  });

  it('spectral missing (ENOENT) -> tool_not_installed gap', async () => {
    spawnError = Object.assign(new Error('spawn spectral ENOENT'), { code: 'ENOENT' });
    const r = await run();
    expect(r.skipReason).toBe('tool_not_installed');
    expect(classify(r).classification).toBe('gap');
  });

  it('the confined $ref resolver is passed with --resolver from the private temp dir, rooted at the scan target', async () => {
    replies = { 'openapi.json': { stdout: fx('spectral-clean.stdout'), code: 0 } };
    const { SPECTRAL_REF_RESOLVER } = await import('./spectral.js');
    const r = await run();
    expect(resolversSeen).toHaveLength(1);
    expect(resolversSeen[0].content).toBe(SPECTRAL_REF_RESOLVER);
    expect(resolversSeen[0].path.startsWith('/scan-target')).toBe(false);
    expect(resolversSeen[0].root).toBe('/scan-target');
    expect(existsSync(resolversSeen[0].path)).toBe(false); // removed after the run
    expect(r.evidence?.configuration).toContain('remote refs are not fetched');
  });

  for (const [name, fixture, says] of [
    ['a remote $ref (http://…)', 'spectral-refused-remote.stdout', 'remote reference http://127.0.0.1:8101/v8-remote-ref-probe.yaml is not fetched'],
    ['a $ref that climbs out of the target (../../../../etc/os-release)', 'spectral-refused-escape.stdout', '/etc/os-release resolves outside the scan target'],
  ] as const) {
    it(`${name} refused by the resolver -> analysis_incomplete, never covered, and not a finding`, async () => {
      replies = { 'openapi.json': { stdout: fx(fixture), code: 1 } };
      const r = await run();
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain('did not follow 1 $ref(s)');
      expect(r.skipHint).toContain(says);
      expect(r.findings.map((f) => f.ruleId)).not.toContain('SPECTRAL-invalid-ref');
      expect(classify(r).classification).toBe('gap');
    });
  }

  it('a refused ref next to real lint issues: the issues are kept, the run is still incomplete', async () => {
    const issues = JSON.parse(fx('spectral-issues.stdout'));
    const refused = JSON.parse(fx('spectral-refused-remote.stdout'));
    replies = { 'openapi.json': { stdout: JSON.stringify([...issues, ...refused]), code: 1 } };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.findings).toHaveLength(6);
  });

  it('an invalid-ref the resolver did NOT refuse (a missing file in the repo) stays a finding', async () => {
    const missing = JSON.parse(fx('spectral-refused-escape.stdout'));
    missing[0].message = "ENOENT: no such file or directory, open '/scan-target/schemas/missing.yaml'";
    replies = { 'openapi.json': { stdout: JSON.stringify(missing), code: 1 } };
    const r = await run();
    expect(r.findings.map((f) => f.ruleId)).toEqual(['SPECTRAL-invalid-ref']);
    expect(classify(r).classification).toBe('covered');
  });

  describe('the resolver itself (run on a real temporary tree)', () => {
    type Res = { resolve: (ref: { href: () => string; toString: () => string }) => Promise<string> };
    const load = async (rootEnv: string | undefined) => {
      const { SPECTRAL_REF_RESOLVER } = await import('./spectral.js');
      let config: { resolvers: Record<string, Res> } | null = null;
      class FakeResolver { constructor(c: { resolvers: Record<string, Res> }) { config = c; } }
      const fakeRequire = Object.assign((m: string) => require(m), { main: { require: () => ({ Resolver: FakeResolver }) } });
      const mod = { exports: {} as unknown };
      const fakeProcess = { env: rootEnv === undefined ? {} : { CODEHARDENER_SPECTRAL_REF_ROOT: rootEnv } };
      new Function('require', 'module', 'process', SPECTRAL_REF_RESOLVER)(fakeRequire, mod, fakeProcess);
      return config!.resolvers;
    };
    const ref = (href: string) => ({ href: () => href, toString: () => href });
    let base: string;
    let root: string;
    beforeEach(() => {
      base = mkdtempSync(path.join(tmpdir(), 'spectral-ref-'));
      root = path.join(base, 'target');
      mkdirSync(path.join(root, 'schemas'), { recursive: true });
      writeFileSync(path.join(root, 'schemas', 'item.yaml'), 'type: string\n');
      writeFileSync(path.join(base, 'outside.yaml'), 'SECRET-OUTSIDE\n');
      symlinkSync(path.join(base, 'outside.yaml'), path.join(root, 'schemas', 'link.yaml'));
    });
    afterEach(() => rmSync(base, { recursive: true, force: true }));

    it('reads a file ref inside the target (the multi-file positive control)', async () => {
      const r = await load(root);
      await expect(r.file.resolve(ref(path.join(root, 'schemas', 'item.yaml')))).resolves.toBe('type: string\n');
    });
    it('refuses http and https refs without fetching', async () => {
      const r = await load(root);
      await expect(r.http.resolve(ref('http://127.0.0.1:8101/x.yaml'))).rejects.toThrow(/codehardener refused \$ref: remote reference http:\/\/127\.0\.0\.1:8101\/x\.yaml is not fetched/);
      await expect(r.https.resolve(ref('https://example.com/x.yaml'))).rejects.toThrow(/is not fetched/);
    });
    it('refuses a ../ escape, an absolute path outside, and a symlink inside that points outside', async () => {
      const r = await load(root);
      for (const p of [path.join(root, '..', 'outside.yaml'), path.join(base, 'outside.yaml'), path.join(root, 'schemas', 'link.yaml')]) {
        await expect(r.file.resolve(ref(p))).rejects.toThrow(/resolves outside the scan target/);
      }
    });
    it('a sibling directory sharing the root as a prefix is outside', async () => {
      mkdirSync(`${root}-evil`);
      writeFileSync(path.join(`${root}-evil`, 'x.yaml'), 'x\n');
      const r = await load(root);
      await expect(r.file.resolve(ref(path.join(`${root}-evil`, 'x.yaml')))).rejects.toThrow(/outside the scan target/);
    });
    it('with no root set it reads nothing', async () => {
      const r = await load(undefined);
      await expect(r.file.resolve(ref(path.join(root, 'schemas', 'item.yaml')))).rejects.toThrow(/no scan root is set/);
    });
  });

  it('parseSpectralStdout strips the trailer and rejects non-arrays', async () => {
    const { parseSpectralStdout } = await import('./spectral.js');
    expect(parseSpectralStdout(fx('spectral-clean.stdout'))).toEqual([]);
    expect(parseSpectralStdout('{}')).toBeNull();
    expect(parseSpectralStdout('')).toBeNull();
  });
});
