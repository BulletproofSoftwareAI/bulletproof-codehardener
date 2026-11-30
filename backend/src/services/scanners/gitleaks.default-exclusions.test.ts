/**
 * What gitleaks' defaults set aside is in the scan result ("nothing hidden", 2026-11-14).
 *
 * Measured 2026-11-15 with gitleaks 8.30.1 in the scanner image (codehardener-scanner-extended:local),
 * on a git checkout with the same kind of randomly generated fake GitHub token in 33 paths and in a
 * file of values, `--redact` on every run:
 *
 *   shipped config                                  11 findings (src/app.py, build/, dist/, src/notes.md, ...)
 *   + --ignore-gitleaks-allow                       + src/values.py:3 (a `gitleaks:allow` line)
 *   shipped config without [allowlist], same flag   34: + 20 in tests/, test/, spec/, fixtures/, mocks/,
 *                                                   docs/, doc/, documentation/, examples/, README.md,
 *                                                   CHANGELOG.md, *.example|sample|template, vendor/,
 *                                                   pkg/vendor/, *.test.ts, *.spec.js, src/__tests__/;
 *                                                   + 2 values (an EXAMPLE suffix, the AWS docs key)
 *   never reported (built-in allowlist)             node_modules/pkg/i.js, go.sum, package-lock.json,
 *                                                   img.svg, src/gitleaks.toml
 *   a .gitleaksignore listing one fingerprint       that finding not reported, with or without a config
 *   no config, repository .gitleaks.toml `^src/`    0 findings under src/; with GITLEAKS_CONFIG_TOML: 11
 *   a directory without .git                        "0 commits scanned", `[]`; with --no-git: 11 findings,
 *                                                   paths absolute (/scan-target/src/app.py)
 *
 * The adapter built from this tree, run in that image on the same checkout, returned 34 findings: 11
 * open, 1 marked gitleaks.inline-allow, 20 gitleaks.allowlist-paths, 2 gitleaks.allowlist-values, and
 * gitleaks.builtin-allowlist-paths counting go.sum, img.svg, package-lock.json, src/gitleaks.toml.
 *
 * The reports below are shaped like those runs' output, with made-up fingerprints.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

type Run = { args: readonly string[]; env: Record<string, string> };
const state = vi.hoisted(() => ({
  runs: [] as { args: readonly string[]; env: Record<string, string> }[],
  present: new Set<string>(),
  files: new Map<string, string>(),
  reports: { first: '[]', inlineIgnored: '[]', noAllowlist: '[]' } as Record<string, string | Error>,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: readonly string[], opts: { env?: Record<string, string> }, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file !== 'gitleaks') { cb(null, '/scan-target/a.txt\n', ''); return; }
    state.runs.push({ args, env: opts?.env ?? {} });
    const key = !args.includes('--ignore-gitleaks-allow') ? 'first'
      : args.some((a) => a.startsWith('--config=')) || !(opts?.env?.GITLEAKS_CONFIG_TOML ?? '').includes('[[rules]]') ? 'inlineIgnored' : 'noAllowlist';
    const out = state.reports[key];
    if (out instanceof Error) { cb(Object.assign(out, { code: 1 }), '', 'FTL boom'); return; }
    cb(null, out, '5:44AM INF 1 commits scanned.\n');
  },
}));

vi.mock('fs', () => ({
  existsSync: (p: string) => state.present.has(p),
  readFileSync: (p: string) => {
    const v = state.files.get(p);
    if (v === undefined) throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
    return v;
  },
}));

vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { fileURLToPath } from 'node:url';
import {
  runGitleaks, splitGlobalAllowlist, tomlStringArrays, goPattern,
  GITLEAKS_BUILTIN_ALLOWLIST_PATHS, GITLEAKS_BUILTIN_ONLY_CONFIG,
} from './gitleaks.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const SHIPPED = (await vi.importActual<typeof import('fs')>('fs')).readFileSync(fileURLToPath(new URL('../../../../scanner-configs/gitleaks.toml', import.meta.url)), 'utf8');
type GitleaksTestRecord = Record<string, unknown> & { File: string };
const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: ['gitleaks'] } as ScanJobData;

const COMMIT = '0123456789abcdef0123456789abcdef01234567';
function rec(file: string, line: number, rule = 'github-pat'): GitleaksTestRecord {
  return {
    RuleID: rule, Description: 'GitHub Personal Access Token', StartLine: line, EndLine: line, StartColumn: 7, EndColumn: 46,
    Match: 'REDACTED', Secret: 'REDACTED', File: file, SymlinkFile: '', Commit: COMMIT, Entropy: 4.9, Author: 't', Email: 't@t',
    Date: '2026-11-15T06:03:24Z', Message: 'c1', Tags: ['vcs', 'github', 'pat'], Fingerprint: `${COMMIT}:${file}:${rule}:${line}`,
  };
}
const report = (...r: GitleaksTestRecord[]) => JSON.stringify(r);
const leftOut = async () => (await runGitleaks(job)).evidence?.leftOut ?? [];
const entry = (list: Awaited<ReturnType<typeof leftOut>>, rule: string) => list.find((e) => e.rule === rule);

const FIRST = [rec('src/app.py', 1)];
const INLINE = [...FIRST, rec('src/values.py', 3)];
const NO_ALLOWLIST = [...INLINE, rec('tests/t_app.py', 1), rec('README.md', 1), rec('pkg/vendor/y.go', 1), rec('src/values.py', 2), rec('src/aws.py', 1, 'aws-access-key-id')];

describe('gitleaks: what the defaults set aside is reported', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.present = new Set(['/configs/gitleaks.toml', '/scan-target/.git']);
    state.files = new Map([['/configs/gitleaks.toml', SHIPPED]]);
    state.reports = { first: report(...FIRST), inlineIgnored: report(...INLINE), noAllowlist: report(...NO_ALLOWLIST) };
    state.listing = { paths: ['/scan-target/src/app.py', '/scan-target/go.sum', '/scan-target/img.svg', '/scan-target/package-lock.json', '/scan-target/README.md'], status: 'ok' };
  });

  it('a finding the allowlist or a gitleaks:allow comment set aside is still emitted, marked with the rule; the rest stay open', async () => {
    const r = await runGitleaks(job);
    expect(r.success).toBe(true);
    const marks = r.findings.map((f) => [`${f.filePath}:${f.lineNumber}`, defaultExclusionOf(f)?.rule ?? null]);
    expect(marks).toEqual([
      ['src/app.py:1', null],
      ['src/values.py:3', 'gitleaks.inline-allow'],
      ['tests/t_app.py:1', 'gitleaks.allowlist-paths'],
      ['README.md:1', 'gitleaks.allowlist-paths'],
      ['pkg/vendor/y.go:1', 'gitleaks.allowlist-paths'],
      ['src/values.py:2', 'gitleaks.allowlist-values'],
      ['src/aws.py:1', 'gitleaks.allowlist-values'],
    ]);
    // Severity is the rule's, as for an open finding.
    expect(r.findings.find((f) => f.filePath === 'src/aws.py')?.severity).toBe('critical');
  });

  it('the scan result counts each rule, a rule that set nothing aside with 0', async () => {
    state.reports.noAllowlist = report(...INLINE, rec('tests/t_app.py', 1));
    const list = await leftOut();
    expect(entry(list, 'gitleaks.inline-allow')).toMatchObject({ count: 1, unit: 'findings', examples: ['src/values.py'] });
    expect(entry(list, 'gitleaks.allowlist-paths')).toMatchObject({ count: 1, unit: 'findings', examples: ['tests/t_app.py'], source: 'scanner-configs/gitleaks.toml [allowlist] paths' });
    expect(entry(list, 'gitleaks.allowlist-values')).toMatchObject({ count: 0, unit: 'findings' });
    expect(entry(list, 'gitleaks.gitleaksignore')).toMatchObject({ count: 0, unit: 'fingerprints' });
  });

  it('the run without the allowlist gets the shipped config minus its [allowlist] through GITLEAKS_CONFIG_TOML, and still --redact', async () => {
    await runGitleaks(job);
    expect(state.runs).toHaveLength(3);
    const c = state.runs.find((r) => r.env.GITLEAKS_CONFIG_TOML)!;
    expect(c.args.some((a) => a.startsWith('--config'))).toBe(false);
    expect(c.args).toContain('--ignore-gitleaks-allow');
    expect(c.args).toContain('--redact');
    expect(c.env.GITLEAKS_CONFIG_TOML).not.toMatch(/^\[allowlist\]/m);
    expect(c.env.GITLEAKS_CONFIG_TOML).toMatch(/^useDefault = true$/m);
    expect(c.env.GITLEAKS_CONFIG_TOML.match(/^\[\[rules\]\]$/gm)?.length).toBe(SHIPPED.match(/^\[\[rules\]\]$/gm)?.length);
    for (const r of state.runs as Run[]) expect(r.args).toContain('--redact');
  });

  it('gitleaks\' built-in path allowlist is counted against the scan\'s file listing', async () => {
    const e = entry(await leftOut(), 'gitleaks.builtin-allowlist-paths');
    expect(e).toMatchObject({ count: 3, unit: 'files', examples: ['go.sum', 'img.svg', 'package-lock.json'] });
    expect(e?.what).not.toContain('lower bound');
    state.listing.status = 'truncated';
    expect(entry(await leftOut(), 'gitleaks.builtin-allowlist-paths')?.what).toContain('lower bound');
    state.listing = { paths: [], status: 'failed' };
    expect(entry(await leftOut(), 'gitleaks.builtin-allowlist-paths')).toMatchObject({ count: null });
  });

  it('the built-in value allowlist cannot be counted and says so', async () => {
    const e = entry(await leftOut(), 'gitleaks.builtin-allowlist-values');
    expect(e).toMatchObject({ count: null, unit: 'findings' });
    expect(e?.what).toContain('not counted');
  });

  it('a .gitleaksignore in the scan target: its fingerprints are counted and listed', async () => {
    state.present.add('/scan-target/.gitleaksignore');
    state.files.set('/scan-target/.gitleaksignore', `# reviewed\n${COMMIT}:src/app.py:github-pat:1\n\n${COMMIT}:src/b.py:github-pat:4\n`);
    expect(entry(await leftOut(), 'gitleaks.gitleaksignore')).toMatchObject({
      count: 2, unit: 'fingerprints', examples: [`${COMMIT}:src/app.py:github-pat:1`, `${COMMIT}:src/b.py:github-pat:4`],
    });
  });

  it('a second run that fails leaves the first run\'s findings and says the rule was not counted', async () => {
    state.reports.noAllowlist = new Error('Command failed');
    const r = await runGitleaks(job);
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => defaultExclusionOf(f)?.rule ?? null)).toEqual([null, 'gitleaks.inline-allow']);
    expect(entry(r.evidence?.leftOut ?? [], 'gitleaks.allowlist')).toMatchObject({ count: null });
    expect(entry(r.evidence?.leftOut ?? [], 'gitleaks.allowlist-paths')).toBeUndefined();
    state.reports.inlineIgnored = '';
    expect(entry(await leftOut(), 'gitleaks.inline-allow')).toMatchObject({ count: null });
  });

  it('a shallow clone: the commits not read are listed, uncounted', async () => {
    state.present.add('/scan-target/.git/shallow');
    expect(entry(await leftOut(), 'gitleaks.shallow-history')).toMatchObject({ count: null, unit: 'commits' });
    state.present.delete('/scan-target/.git/shallow');
    expect(entry(await leftOut(), 'gitleaks.shallow-history')).toBeUndefined();
  });

  it('the first run\'s evidence no longer claims a rule count nobody measured', async () => {
    expect((await runGitleaks(job)).evidence?.rulesEvaluated).toBeUndefined();
  });
});

describe('gitleaks: the repository never chooses the config', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.present = new Set(['/scan-target/.git', '/scan-target/.gitleaks.toml']);
    state.files = new Map();
    state.reports = { first: report(...FIRST), inlineIgnored: report(...INLINE), noAllowlist: report(...NO_ALLOWLIST) };
    state.listing = { paths: [], status: 'ok' };
  });

  it('without the shipped config every run gets the built-in rules through GITLEAKS_CONFIG_TOML, so the target\'s .gitleaks.toml is not loaded', async () => {
    const r = await runGitleaks(job);
    expect(state.runs).toHaveLength(2);
    for (const run of state.runs) {
      expect(run.args.some((a) => a.startsWith('--config'))).toBe(false);
      expect(run.env.GITLEAKS_CONFIG_TOML).toBe(GITLEAKS_BUILTIN_ONLY_CONFIG);
    }
    expect(r.evidence?.configuration).toContain('not used');
    expect(entry(r.evidence?.leftOut ?? [], 'gitleaks.allowlist-paths')).toBeUndefined();
    expect(r.findings.map((f) => defaultExclusionOf(f)?.rule ?? null)).toEqual([null, 'gitleaks.inline-allow']);
  });
});

describe('gitleaks: a scan target that is not a git checkout', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.present = new Set(['/configs/gitleaks.toml']);
    state.files = new Map([['/configs/gitleaks.toml', SHIPPED]]);
    state.reports = { first: report(rec('/scan-target/src/app.py', 1)), inlineIgnored: report(rec('/scan-target/src/app.py', 1)), noAllowlist: report(rec('/scan-target/src/app.py', 1), rec('/scan-target/tests/t.py', 1)) };
    state.listing = { paths: [], status: 'ok' };
  });

  it('is read with --no-git (its files), not as an empty history; paths are made target-relative', async () => {
    const r = await runGitleaks(job);
    for (const run of state.runs) {
      expect(run.args).toContain('--no-git');
      expect(run.args.some((a) => a.startsWith('--log-opts'))).toBe(false);
    }
    expect(r.findings.map((f) => [f.filePath, defaultExclusionOf(f)?.rule ?? null])).toEqual([['src/app.py', null], ['tests/t.py', 'gitleaks.allowlist-paths']]);
    expect(r.evidence?.scanScope).toContain('not a git checkout');
    expect(r.evidence?.scanScope).not.toContain('commit');
  });
});

describe('gitleaks: the config helpers', () => {
  it('the shipped config\'s global allowlist is split off whole; its rules and [extend] stay', () => {
    const split = splitGlobalAllowlist(SHIPPED)!;
    expect(split.allowlist.split('\n')[0]).toBe('[allowlist]');
    expect(split.rest).not.toMatch(/^\[allowlist\]/m);
    expect(split.rest).toMatch(/^\[extend\]$/m);
    expect(splitGlobalAllowlist('[extend]\nuseDefault = true\n')).toBeNull();
    // A rule's own allowlist is not the global one.
    expect(splitGlobalAllowlist('[[rules]]\nid = "x"\n[rules.allowlist]\npaths = [\'\'\'a\'\'\']\n')).toBeNull();
    expect(splitGlobalAllowlist('[[allowlists]]\npaths = [\'\'\'a\'\'\']\n[[rules]]\nid = "x"\n')).toEqual({ allowlist: '[[allowlists]]\npaths = [\'\'\'a\'\'\']', rest: '[[rules]]\nid = "x"\n' });
  });

  it('every path pattern of the shipped allowlist and of gitleaks\' built-in one translates, and matches as gitleaks matched', () => {
    const shippedPaths = tomlStringArrays(splitGlobalAllowlist(SHIPPED)!.allowlist, 'paths');
    expect(shippedPaths).toHaveLength(23);
    expect(shippedPaths.map(goPattern).every(Boolean)).toBe(true);
    const shippedHit = (f: string) => shippedPaths.some((p) => goPattern(p)!.test(f));
    // Measured reported / not reported with the shipped config (see the header).
    for (const f of ['tests/t_app.py', 'docs/a.py', 'README.md', 'pkg/vendor/y.go', 'src/a.test.ts', 'conf.example']) expect(shippedHit(f), f).toBe(true);
    for (const f of ['src/app.py', 'src/notes.md', 'src/testdata/z.py', 'src/a_test.go', 'build/b.py']) expect(shippedHit(f), f).toBe(false);
    expect(GITLEAKS_BUILTIN_ALLOWLIST_PATHS).toHaveLength(25);
    const builtinHit = (f: string) => GITLEAKS_BUILTIN_ALLOWLIST_PATHS.some((p) => goPattern(p)!.test(f));
    for (const f of ['node_modules/pkg/i.js', 'go.sum', 'package-lock.json', 'img.svg', 'src/gitleaks.toml', 'IMG.PNG']) expect(builtinHit(f), f).toBe(true);
    for (const f of ['src/app.py', 'vendor/lib/v.go', 'docs/a.py']) expect(builtinHit(f), f).toBe(false);
  });

  it('reads literal, multi-line literal and basic TOML strings, and skips comments', () => {
    expect(tomlStringArrays("paths = [\n  '''a]b''', # c\n  'x', \"y\\\\z\",\n]\nregexes = ['''q''']", 'paths')).toEqual(['a]b', 'x', 'y\\z']);
    expect(goPattern('(?i)\\.PNG$')!.test('a.png')).toBe(true);
    expect(goPattern('(?P<n>x)')).toBeNull();
  });
});
