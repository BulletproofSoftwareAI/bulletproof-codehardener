/**
 * Every skipped scanner says why (`skipReason`) and what to do (`skipHint`).
 *
 * Observed on 14 real full scans (2026-11-14): libyear and package-validator
 * were listed as skipped with no reason and no hint on four repositories each.
 * A search of every scanner source for a result with `skipped: true` and no
 * `skipReason` found five such returns: libyear (no manifest), package-validator
 * (no manifest; manifests that name no package), deepeval and threatmodel (no
 * source file). A skip with no reason is classified as an ambiguous coverage
 * gap and tells the reader nothing they can act on.
 *
 * Two checks: the source of every scanner (so a new bare skip fails here, not
 * on a customer's report), and the five results themselves.
 */
import { describe, it, expect, vi } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ScanJobData } from '../queue/scan.queue.js';
import { NOT_APPLICABLE_REASONS, GAP_REASONS } from '../assurance/quality-score.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** The object literal that encloses position `at` in `source` (to its matching braces). */
function enclosingLiteral(source: string, at: number): string {
  let i = at;
  for (let depth = 0; i > 0; i--) {
    if (source[i] === '}') depth++;
    else if (source[i] === '{') { if (depth === 0) break; depth--; }
  }
  let j = at;
  for (let depth = 0; j < source.length; j++) {
    if (source[j] === '{') depth++;
    else if (source[j] === '}') { if (depth === 0) break; depth--; }
  }
  return source.slice(i, j + 1);
}

/**
 * A literal that takes its reason and hint from a spread instead of naming
 * them. Each is listed with what the spread is, and checked below.
 */
const REASON_FROM_SPREAD: Record<string, { spread: string; from: RegExp }> = {
  // playwrightRunGap() returns `{ skipReason, skipHint }` or null; the literal is built only when it is not null.
  'playwright.ts': { spread: '...notRun', from: /function playwrightRunGap\([^)]*\)[^{]*\{[\s\S]*?skipReason[\s\S]*?skipHint/ },
};

describe('scanner sources: no result is skipped without a reason and a hint', () => {
  const files = readdirSync(HERE).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && !f.endsWith('.d.ts'));

  it('reads the scanner sources (control)', () => {
    expect(files.length).toBeGreaterThan(80);
    expect(files).toContain('libyear.ts');
  });

  it('every `skipped: true` literal names skipReason and skipHint', () => {
    const bare: string[] = [];
    let seen = 0;
    for (const file of files) {
      const source = readFileSync(path.join(HERE, file), 'utf8');
      for (const m of source.matchAll(/skipped:\s*true/g)) {
        seen++;
        const literal = enclosingLiteral(source, m.index!);
        if (/\bskipReason\b/.test(literal) && /\bskipHint\b/.test(literal)) continue;
        const viaSpread = REASON_FROM_SPREAD[file];
        if (viaSpread && literal.includes(viaSpread.spread) && viaSpread.from.test(source)) continue;
        bare.push(`${file}:${source.slice(0, m.index!).split('\n').length}`);
      }
    }
    expect(seen).toBeGreaterThan(150);
    expect(bare, 'a skipped result without skipReason and skipHint').toEqual([]);
  });

  it('the check itself finds a bare skip, and accepts a reasoned one (control)', () => {
    const bare = "return { scanner: 'x', success: true, skipped: true, findings: [], rawOutput: 'nothing' };";
    const reasoned = "return { scanner: 'x', success: true, skipped: true, skipReason: 'no_matching_files', skipHint: 'h', findings: [] };";
    const nested = "return { scanner: 'x', ...(gap ? { skipped: true, skipReason: 'analysis_incomplete' as const, skipHint: `h` } : {}), findings: [] };";
    const has = (s: string) => { const l = enclosingLiteral(s, s.indexOf('skipped:')); return /\bskipReason\b/.test(l) && /\bskipHint\b/.test(l); };
    expect(has(bare)).toBe(false);
    expect(has(reasoned)).toBe(true);
    expect(has(nested)).toBe(true);
  });
});

// ── the five results ─────────────────────────────────────────────────────────
// A target with nothing in it: no file exists, every `find` prints nothing.
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((_file: string, _args: unknown, _opts: unknown, cb: Function) => {
    cb(null, '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));
const present = new Map<string, string>();
vi.mock('fs', async () => {
  const actual = await vi.importActual<typeof import('fs')>('fs');
  const inTarget = (p: unknown) => typeof p === 'string' && p.startsWith('/scan-target');
  return {
    ...actual,
    existsSync: (p: string) => (inTarget(p) ? present.has(p) : actual.existsSync(p)),
    lstatSync: ((p: string, o?: object) => (inTarget(p) ? undefined : actual.lstatSync(p, o as never))) as typeof actual.lstatSync,
  };
});
vi.mock('fs/promises', async () => {
  const actual = await vi.importActual<typeof import('fs/promises')>('fs/promises');
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) => {
      if (typeof p === 'string' && p.startsWith('/scan-target')) {
        if (present.has(p)) return present.get(p)!;
        throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      }
      return (actual.readFile as Function)(p, ...rest);
    }) as typeof actual.readFile,
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;

describe('the five results that were skipped without a reason', () => {
  const cases: Array<[string, string, string, string, RegExp]> = [
    ['libyear', './libyear.js', 'runLibyear', 'no_package_manifest', /package\.json|requirements/],
    ['package-validator', './package-validator.js', 'runPackageValidator', 'no_package_manifest', /package\.json|requirements|go\.mod/],
    ['deepeval', './deepeval.js', 'runDeepEval', 'no_matching_files', /source file/],
    ['threatmodel', './threatmodel.js', 'runThreatModel', 'no_matching_files', /source file/],
  ];

  it.each(cases)('%s on a target with nothing for it: a reason from the shared vocabulary and a hint a reader can act on', async (name, mod, fn, reason, hint) => {
    present.clear();
    const run = (await import(mod))[fn] as (j: ScanJobData) => Promise<import('../../types/index.js').ScannerResult>;
    expect(run, `${fn} in ${mod}`).toBeTypeOf('function');
    const r = await run(job);
    expect(r.scanner).toBe(name);
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe(reason);
    expect(NOT_APPLICABLE_REASONS.has(reason) || GAP_REASONS.has(reason)).toBe(true);
    expect(r.skipHint).toMatch(hint);
    expect(r.skipHint!.length).toBeGreaterThan(40);
    expect(r.findings).toEqual([]);
  });

  it('package-validator: a manifest that names no package is "nothing to check", with the file named', async () => {
    present.clear();
    present.set('/scan-target/package.json', '{"name":"t","version":"1.0.0"}');
    const { runPackageValidator } = await import('./package-validator.js');
    const r = await runPackageValidator(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('no_package_manifest');
    expect(r.skipHint).toContain('package.json');
    expect(r.skipHint).toMatch(/declare no dependency/);
  });

  it('package-validator: a manifest that cannot be parsed is NOT "nothing to check": its packages are unknown', async () => {
    present.clear();
    present.set('/scan-target/package.json', '{"dependencies": {"left-pad": ');
    const { runPackageValidator } = await import('./package-validator.js');
    const r = await runPackageValidator(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('package.json');
    expect(r.skipHint).toMatch(/NOT checked/);
  });
});
