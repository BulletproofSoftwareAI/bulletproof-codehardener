/**
 * PMD: the pre-gate sees Java at any depth, and what its defaults leave out is in the result.
 *
 * Measured 2026-11-15 with PMD 7.28.0 in the scanner image (codehardener-scanner-extended:local):
 *  - A project whose only Java file is a/b/c/d/e/f/A.java: the 0.2.1 adapter (gate `find -maxdepth 4`)
 *    returned no_matching_files; the adapter from this tree ran PMD: 6 findings.
 *  - A.java in 12 directories with scanner-configs/pmd-ruleset.xml: analysed in src/, src/testing/,
 *    a/b/c/d/e/f/; not in test/, sub/test/, tests/, spec/, target/, generated/, build/, vendor/.
 *  - `// NOPMD` on a catch line and `@SuppressWarnings("PMD")` on a class: `suppressedViolations` is
 *    empty without --show-suppressed and lists both files (4 violations each) with it; the reported
 *    violations are the same either way. --minimum-priority 5 and 3 gave the same violations (every
 *    rule of the shipped ruleset has priority 1-3).
 *  - The 0.2.1 ruleset's excludes BeanMembersShouldSerialize, DataflowAnomalyAnalysis,
 *    JUnitTestsShouldIncludeAssert, JUnitAssertionsShouldIncludeMessage: PMD said each "did not match
 *    any rule"; without them the report is byte-identical.
 * The adapter from this tree on that fixture: 29 findings, 8 marked pmd.suppressed; pmd.exclude-patterns
 * 6 files (build/ and vendor/ are not in an untracked listing), pmd.excluded-rules 2 rules.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const state = vi.hoisted(() => ({
  runs: [] as string[][],
  stdout: '' as string,
  stderr: '' as string,
  mounted: true,
  listing: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: string[], _opts: unknown, cb: (e: Error | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'pmd') state.runs.push(args);
    cb(null, file === 'pmd' ? state.stdout : '', file === 'pmd' ? state.stderr : '');
  },
}));
vi.mock('fs', async (orig) => {
  const actual = await orig<typeof import('fs')>();
  const shipped = actual.readFileSync(new URL('../../../../scanner-configs/pmd-ruleset.xml', import.meta.url), 'utf8');
  return {
    ...actual,
    existsSync: (p: string) => (p === '/configs/pmd-ruleset.xml' ? state.mounted : actual.existsSync(p)),
    readFileSync: ((p: string, ...rest: unknown[]) => (p === '/configs/pmd-ruleset.xml' ? shipped : (actual.readFileSync as (...a: unknown[]) => unknown)(p, ...rest))) as typeof actual.readFileSync,
  };
});
vi.mock('./scan-target-files.js', () => ({ enumerateScanTargetFiles: async () => ({ ...state.listing }) }));

import { runPMD, pmdExcludePatterns, pmdExcludedRules, pmdUnmatchedExcludes } from './pmd.js';
import { defaultExclusionOf } from './left-out.js';
import type { ScanJobData } from '../queue/scan.queue.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;
const v = (rule: string, priority: number, line = 3) => ({ beginline: line, begincolumn: 31, endline: line, endcolumn: 40, description: `d ${rule}`, rule, ruleset: 'Error Prone', priority, externalInfoUrl: 'https://docs.pmd-code.org/x' });
const REPORT = JSON.stringify({
  formatVersion: 0, pmdVersion: '7.28.0', timestamp: 't',
  files: [{ filename: '/scan-target/src/A.java', violations: [v('AvoidCatchingThrowable', 1), v('SystemPrintln', 2, 4), v('ShortVariable', 4, 5)] }],
  suppressedViolations: [
    { filename: '/scan-target/src/B.java', violations: [v('EmptyCatchBlock', 1), v('UnusedLocalVariable', 3)] },
  ],
  processingErrors: [], configurationErrors: [],
});
const FILES = ['src/A.java', 'src/B.java', 'a/b/c/d/e/f/A.java', 'test/A.java', 'sub/test/A.java', 'src/testing/A.java', 'generated/A.java', 'web/x.js', 'web/test/y.js', 'README.md'].map((f) => `/scan-target/${f}`);

describe('pmd', () => {
  beforeEach(() => {
    state.runs.length = 0;
    state.stdout = REPORT;
    state.stderr = '';
    state.mounted = true;
    state.listing = { paths: [...FILES], status: 'ok' };
  });

  it('runs on a project whose only Java file is deeper than the old gate looked', async () => {
    state.listing = { paths: ['/scan-target/a/b/c/d/e/f/A.java'], status: 'ok' };
    expect((await runPMD(job)).skipped).not.toBe(true);
    expect(state.runs).toHaveLength(1);
  });

  it('skips only when every Java file matches an exclude-pattern, and says so', async () => {
    state.listing = { paths: ['/scan-target/test/A.java', '/scan-target/README.md'], status: 'ok' };
    const r = await runPMD(job);
    expect(r).toMatchObject({ skipped: true, skipReason: 'no_matching_files' });
    expect(r.skipHint).toContain('The only .java files (1)');
    state.mounted = false;
    expect((await runPMD(job)).skipped).not.toBe(true);
    state.listing = { paths: [], status: 'failed' };
    expect((await runPMD(job)).success).toBe(false);
  });

  it('asks PMD for every priority and the suppressed violations; marks priority 4-5 and the suppressed ones', async () => {
    const r = await runPMD(job);
    expect(state.runs[0]).toEqual(expect.arrayContaining(['--minimum-priority', '5', '--show-suppressed']));
    expect(r.findings.map((f) => [f.ruleId, f.severity, defaultExclusionOf(f)?.rule ?? null])).toEqual([
      ['AvoidCatchingThrowable', 'critical', null],
      ['SystemPrintln', 'high', null],
      ['ShortVariable', 'low', 'pmd.minimum-priority'],
      ['EmptyCatchBlock', 'critical', 'pmd.suppressed'],
      ['UnusedLocalVariable', 'medium', 'pmd.suppressed'],
    ]);
    const list = r.evidence?.leftOut ?? [];
    expect(list.find((e) => e.rule === 'pmd.minimum-priority')).toMatchObject({ count: 1, examples: ['src/A.java'] });
    expect(list.find((e) => e.rule === 'pmd.suppressed')).toMatchObject({ count: 2, examples: ['src/B.java'] });
  });

  it('the files the exclude-patterns leave out are counted, Java and JavaScript', async () => {
    const e = (await runPMD(job)).evidence?.leftOut?.find((x) => x.rule === 'pmd.exclude-patterns');
    expect(e).toMatchObject({ count: 4, unit: 'files', examples: ['generated/A.java', 'sub/test/A.java', 'test/A.java', 'web/test/y.js'] });
  });

  it('the rules switched off are counted, less any PMD said match no rule', async () => {
    state.stderr = "[WARN] Exclude pattern 'NullAssignment' did not match any rule in ruleset 'category/java/errorprone.xml'\n";
    const e = (await runPMD(job)).evidence?.leftOut?.find((x) => x.rule === 'pmd.excluded-rules');
    expect(e).toMatchObject({ count: 1, unit: 'rules', examples: ['GuardLogStatement'] });
    expect(e?.what).toContain('NullAssignment');
  });

  it('the shipped ruleset holds no exclude PMD 7.28.0 said matched nothing, and its patterns split the measured directories', async () => {
    const actual = await vi.importActual<typeof import('fs')>('fs');
    const xml = actual.readFileSync(new URL('../../../../scanner-configs/pmd-ruleset.xml', import.meta.url), 'utf8');
    expect(pmdExcludedRules(xml).sort()).toEqual(['GuardLogStatement', 'NullAssignment']);
    expect(pmdUnmatchedExcludes("Exclude pattern 'X' did not match any rule in ruleset 'r'")).toEqual(new Set(['X']));
    const pats = pmdExcludePatterns(xml);
    const hit = (rel: string) => pats.some((re) => re.test(`/scan-target/${rel}`));
    for (const f of ['test/A.java', 'sub/test/A.java', 'tests/A.java', 'spec/A.java', 'target/A.java', 'generated/A.java', 'build/A.java', 'vendor/A.java']) expect(hit(f), f).toBe(true);
    for (const f of ['src/A.java', 'src/testing/A.java', 'a/b/c/d/e/f/A.java']) expect(hit(f), f).toBe(false);
  });
});
