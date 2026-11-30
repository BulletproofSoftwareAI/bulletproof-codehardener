import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * REQ-SB-SEC-074 — the DETECTION half.
 *
 * `file-coverage-ceiling.test.ts` proves that a `truncated` / `failed` inventory
 * produces a gap and that the gap caps the score. It does NOT prove that a
 * truncated walk actually YIELDS `status: 'truncated'` — it hands
 * `fileCoverageGapResult` a status directly. The end-to-end check against the
 * running stack had the same shape: it injected the coverage entry into the
 * database, exercising consumption but never production.
 *
 * Coverage measurement made the hole explicit: `collectFileInventory`'s body
 * (pipeline.ts 708-790) was reported entirely uncovered. This file covers the
 * boundary, which is the only part that can silently be wrong — an off-by-one
 * here either misses real truncation (fail-open, the defect the requirement
 * exists to remove) or flags every repo of exactly LIMIT files (fail-closed but
 * wrong, which trains people to ignore the signal).
 */

const execMock = vi.hoisted(() => vi.fn());

// Spread the real module: pipeline.ts's import graph pulls in `execFile` (and
// potentially more), and a partial mock fails at import time rather than in an
// assertion — which reads as "the feature is broken" instead of "the harness is".
vi.mock('child_process', async () => {
  const actual = await vi.importActual<typeof import('child_process')>('child_process');
  // The walk is `find` run as argv (no shell): it reaches `execFile`, and
  // execMock gets the program and its argv.
  return (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
    ...actual,
    default: actual,
    execFile: (file: string, args: string[], opts: unknown, cb?: Function) => {
      const callback = typeof opts === 'function' ? (opts as Function) : cb;
      try {
        const out = execMock(file, args);
        if (callback) callback(null, out ?? '', '');
      } catch (err) {
        if (callback) callback(err, '', '');
      }
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    },
  });
});

/**
 * How a walk that did not complete reaches collectFileInventory: the run was
 * killed (its timeout or maxBuffer). A plain non-zero exit of `find` is
 * tolerated (execArgvTolerant), as `2>/dev/null | head` masked it before.
 */
function killedWalk(): never {
  throw Object.assign(new Error('find: killed at its timeout'), { killed: true, signal: 'SIGTERM' });
}

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** The cap in pipeline.ts. Duplicated deliberately: if it changes, this test must be revisited. */
const LIMIT = 50000;

/** `find` output with n paths, one per line. */
function walk(n: number): string {
  const lines = new Array(n);
  for (let i = 0; i < n; i++) lines[i] = `/scan-target/src/f${i}.ts`;
  return lines.join('\n') + '\n';
}

/** The individual paths `walk(n)` emits, in EMISSION order (f0, f1, f10, …). */
function walkPaths(n: number): string[] {
  return walk(n).trim().split('\n');
}

/** The order the module promises: UTF-16 code unit, not locale, not emission. */
const byCodeUnit = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

beforeEach(() => {
  vi.clearAllMocks();
});

describe('REQ-SB-SEC-074 — collectFileInventory truncation boundary', () => {
  it('keeps LIMIT + 1 lines of the walk (maxLines), which is what makes truncation detectable', async () => {
    // `find` itself is unbounded: this tree is far bigger than the cap. The cut
    // used to be `| head -${LIMIT + 1}` in a shell string; it is now execArgv's
    // `maxLines: LIMIT + 1`, applied before this process sorts anything.
    const big = LIMIT + 1000;
    execMock.mockReturnValue(walk(big));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    // find runs as argv, never through a shell.
    const [file, args] = execMock.mock.calls[0] as [string, string[]];
    expect(file).toBe('find');
    expect(args.slice(0, 3)).toEqual(['/scan-target', '-type', 'f']);

    // Requesting exactly LIMIT cannot distinguish "bigger than we looked" from
    // "exactly this big" — that ambiguity IS the fail-open.
    expect(inv.status).toBe('truncated');
    // The retained set pins the cut at exactly LIMIT + 1 emitted lines: the
    // first LIMIT + 1 in emission order, sorted, the probe row dropped. With no
    // cut (or LIMIT + 2) the sort would pull in f50001.. and drop different rows.
    const expected = walkPaths(big).slice(0, LIMIT + 1).sort(byCodeUnit).slice(0, LIMIT);
    expect(inv.paths.join('\n')).toBe(expected.join('\n'));
    expect(walkPaths(big).sort(byCodeUnit).slice(0, LIMIT).join('\n')).not.toBe(expected.join('\n'));
  });

  it('a small tree is ok, and totalFiles is the real count', async () => {
    execMock.mockReturnValue(walk(1200));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('ok');
    expect(inv.totalFiles).toBe(1200);
  });

  it('a tree of EXACTLY the limit is ok, not truncated', async () => {
    // The off-by-one that would make every large-but-complete repo look broken.
    execMock.mockReturnValue(walk(LIMIT));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('ok');
    expect(inv.totalFiles).toBe(LIMIT);
  });

  it('one file over the limit IS truncated, and totalFiles is clamped to the limit', async () => {
    execMock.mockReturnValue(walk(LIMIT + 1));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('truncated');
    // The extra probe row must not leak into the reported count.
    expect(inv.totalFiles).toBe(LIMIT);
  });

  it('reports failed — not a measured zero — when the walk throws', async () => {
    execMock.mockImplementation(killedWalk);
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('failed');
    expect(inv.totalFiles).toBe(0);
    // The distinction the _file_inventory audit row's comment says it cannot
    // make: this 0 is an ABSENCE of measurement, not a measurement of zero.
    expect(inv.status).not.toBe('ok');
  });
});

describe('REQ-SB-SEC-074 — detection feeds the ceiling end to end (in-process)', () => {
  it('a truncated walk produces a gap that caps an otherwise-perfect score at 600', async () => {
    execMock.mockReturnValue(walk(LIMIT + 1));
    const { collectFileInventory, fileCoverageGapResult } = await import('./pipeline.js');
    const { calculateQualityScore } = await import('../assurance/quality-score.js');
    const { toCoverageEntries } = await import('../assurance/scan-coverage.js');

    // Production side: a real walk -> a real gap entry.
    const inv = await collectFileInventory();
    const gap = fileCoverageGapResult(inv);
    expect(gap).not.toBeNull();

    // Consumption side, through the persisted JSONB shape.
    const entries = toCoverageEntries([
      { scanner: 'semgrep', success: true, skipped: false },
      gap,
    ]);
    const result = calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      entries
    );

    expect(result.score).toBe(600);
  });

  it('a complete walk produces no gap and leaves 1000 reachable', async () => {
    execMock.mockReturnValue(walk(LIMIT));
    const { collectFileInventory, fileCoverageGapResult } = await import('./pipeline.js');
    const { calculateQualityScore } = await import('../assurance/quality-score.js');

    const inv = await collectFileInventory();
    expect(fileCoverageGapResult(inv)).toBeNull();

    const result = calculateQualityScore(
      { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
      undefined,
      [{ scanner: 'semgrep', success: true, skipped: false, skipReason: null, error: null }]
    );
    expect(result.score).toBe(1000);
  });
});

/**
 * INC-C — the walk now RETAINS the paths it counted.
 *
 * The counts alone cannot support per-file coverage (`REQ-SB-SEC-074` third
 * path), the WS1 chunk ledger, or `REQ-SB-061`. Each of those would otherwise
 * run its own `find`, and two walks of a live target can disagree — a coverage
 * denominator that disagrees with its numerator is the defect class this whole
 * workstream exists to remove.
 */
describe('REQ-SB-SEC-074 / INC-C — the retained path list', () => {
  it('an untruncated walk retains every path it counted', async () => {
    execMock.mockReturnValue(walk(1200));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    // The stated AC: length === min(totalFiles, FILE_INVENTORY_LIMIT).
    expect(inv.paths).toHaveLength(Math.min(inv.totalFiles, LIMIT));
    expect(inv.paths).toHaveLength(1200);
    // Same SET as was emitted — retention, not sampling.
    expect([...inv.paths].sort(byCodeUnit)).toEqual(walkPaths(1200).sort(byCodeUnit));
  });

  it('a truncated walk retains exactly LIMIT — the probe row is counted, never kept', async () => {
    execMock.mockReturnValue(walk(LIMIT + 1));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('truncated');
    expect(inv.paths).toHaveLength(Math.min(inv.totalFiles, LIMIT));
    expect(inv.paths).toHaveLength(LIMIT);
    // The LIMIT + 1'th row exists ONLY to make truncation detectable. If it ever
    // leaks into the list, the list disagrees with `totalFiles` and every
    // per-file consumer inherits an off-by-one.
    expect(inv.paths.length).toBeLessThan(walkPaths(LIMIT + 1).length);
  });

  it('the list is sorted by code unit, which emission order is NOT', async () => {
    execMock.mockReturnValue(walk(1200));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    for (let i = 1; i < inv.paths.length; i++) {
      // Fail with the offending pair rather than a bare `false`.
      expect([inv.paths[i - 1], inv.paths[i]]).toEqual(
        [inv.paths[i - 1], inv.paths[i]].sort(byCodeUnit)
      );
    }
    // Non-vacuity guard on the assertion above: `find` emits f0, f1, f10, f100…
    // so a no-op sort CANNOT satisfy it. If this ever becomes true the loop has
    // stopped proving anything and must be rewritten.
    expect(walkPaths(1200)).not.toEqual([...walkPaths(1200)].sort(byCodeUnit));
  });

  it('sorts BEFORE the cut, so the retained set is a function of the walk, not of arrival order', async () => {
    execMock.mockReturnValue(walk(LIMIT + 1));
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    const expected = walkPaths(LIMIT + 1).sort(byCodeUnit).slice(0, LIMIT);
    // join() rather than toEqual: 50,000-element deep-equal diffs are unreadable.
    expect(inv.paths.join('\n')).toBe(expected.join('\n'));
  });

  it('a failed walk yields NO paths — an absence, consistent with totalFiles 0', async () => {
    execMock.mockImplementation(killedWalk);
    const { collectFileInventory } = await import('./pipeline.js');
    const inv = await collectFileInventory();

    expect(inv.status).toBe('failed');
    expect(inv.paths).toEqual([]);
    // An empty list under `failed` must not be readable as "the target has no
    // files"; `status` is the only thing that distinguishes them.
    expect(inv.paths).toHaveLength(inv.totalFiles);
  });
});

/**
 * NFR-SB-D005 — determinism, stated at its real boundary.
 *
 * CLOSED here: ordering. `find` emits in filesystem `readdir` order, which is
 * neither sorted nor guaranteed stable across hosts; the sort removes that as an
 * input to `paths` and to every count derived from it.
 *
 * NOT CLOSED — a DISCLOSED RESIDUAL, not an exception the requirement grants:
 * which files survive truncation. The last test in this block is a negative
 * control asserting that gap AS IT CURRENTLY BEHAVES, in the repo's disclosed-
 * residual style (inc1-round3-multiline.test.ts:206). Read its comment before
 * touching it — and read scan-target-files.ts before "fixing" the behavior, because
 * the obvious fix (pipe through `sort`) reintroduces an exit-status fail-open.
 */
describe('NFR-SB-D005 — ordering determinism, and the boundary of it', () => {
  const SET = [
    '/scan-target/z.ts',
    '/scan-target/a.py',
    '/scan-target/M.md',
    '/scan-target/Dockerfile',
    '/scan-target/nested/b.ts',
  ];

  async function inventoryFromOrder(order: string[]) {
    execMock.mockReturnValue(order.join('\n') + '\n');
    const { collectFileInventory } = await import('./pipeline.js');
    return collectFileInventory();
  }

  it('two emission orders of the same tree give identical paths AND identical counts', async () => {
    const forward = await inventoryFromOrder(SET);
    const reversed = await inventoryFromOrder([...SET].reverse());

    // Pin the VALUE first. `expect(a.paths).toEqual(b.paths)` alone is satisfied
    // by `undefined === undefined`, i.e. it passes on a build with no path list
    // at all — the precise vacuity class recorded in PRD §12.11 and §12.13.
    expect(forward.paths).toEqual([...SET].sort(byCodeUnit));
    expect(reversed.paths).toEqual([...SET].sort(byCodeUnit));
    expect(reversed.paths).toEqual(forward.paths);
    // The persisted coverage fields (`checksPerformed`/`targetsAnalyzed` at
    // pipeline.ts:1171-1177 are built from these two) must be byte-identical.
    expect(reversed.byExtension).toEqual(forward.byExtension);
    expect(reversed.byLanguage).toEqual(forward.byLanguage);
    expect(reversed.totalFiles).toBe(forward.totalFiles);
    expect(reversed.sourceFiles).toBe(forward.sourceFiles);
  });

  it('counts for an untruncated walk are byte-identical to the pre-INC-C tally', async () => {
    // CONTROL — this one is EXPECTED to pass before the change as well as after,
    // and is not offered as RED evidence. Its job is the opposite: to fail if the
    // extraction moved a number. Sorting reorders the list; for a complete walk
    // the SET is unchanged, so every count derived from it must be unchanged too.
    const inv = await inventoryFromOrder(SET);
    expect(inv.byExtension).toEqual({ ts: 2, py: 1, md: 1, dockerfile: 1 });
    expect(inv.byLanguage).toEqual({ 'JavaScript/TypeScript': 2, Python: 1, Markdown: 1, Docker: 1 });
    expect(inv.totalFiles).toBe(5);
    expect(inv.sourceFiles).toBe(3); // Config/Markdown/Docker excluded from "source"
  });

  it('RESIDUAL: the truncated SET is NOT deterministic — NFR-SB-D005 is unmet above the cap', async () => {
    /**
     * DISCLOSED RESIDUAL — asserted as it CURRENTLY behaves, not as it should.
     *
     * The requirement row, verbatim (docs/BRD-scanner-blindness.md:722):
     *
     *   "Coverage and skip data MUST be deterministic for a given scan input — no
     *    non-deterministic ordering or timing-dependent counts in persisted
     *    coverage."
     *
     * THE ROW GRANTS NO EXCEPTION FOR LARGE TARGETS. This test does not create one
     * either — it pins the breach so it cannot be lost, and so the next reader sees
     * a known gap rather than a passing suite implying compliance. NFR-SB-D005 is
     * MET at or under FILE_INVENTORY_LIMIT and UNMET above it, and the breach
     * reaches persisted coverage: `byExtension` / `byLanguage` below are tallies of
     * a filesystem-chosen set and become `checksPerformed` / `targetsAnalyzed` at
     * pipeline.ts:1281-1287.
     *
     * WHY THE ALTERNATIVE IS WORSE (full argument at scan-target-files.ts, the
     * DETERMINISM block): piping through `LC_ALL=C sort` makes the exit status
     * `head`'s, so a died `sort` returns `{ paths: [], status: 'ok' }` — a silent
     * claim that the target has no files — and it enumerates the whole tree anyway,
     * defeating the cap. Replacing `find` with an in-process sorted-DFS walk WOULD
     * close it honestly, but must reproduce the exclusion globs, symlink and
     * unreadable-directory semantics exactly; drift there moves the coverage
     * denominator silently on EVERY target, which is the worse trade.
     *
     * NOT AN IMPOSSIBILITY CLAIM: this gap is closeable, just not cheaply or
     * surgically here.
     *
     * WHAT WOULD CHANGE IT: the sorted-DFS walk being funded with an exclusion-
     * parity test against `find`; a real target at this deployment exceeding the
     * cap (acceptance rests on over-cap scans being rare AND already score-capped
     * to 600 via `file_inventory_truncated`); or any consumer starting to diff,
     * cache or attest on truncated coverage as a stable identity.
     *
     * If this assertion ever goes RED, someone has either closed the gap properly
     * (good — delete this test and the residual record) or reintroduced the
     * fail-open. Find out which before touching the fixture.
     */
    // ONE tree of LIMIT + 5 files. `maxLines` cuts it to LIMIT + 1 before
    // this process sees anything, and WHICH LIMIT + 1 depends on `find`'s readdir
    // order. So the two runs below are the same target, twice, with the cut
    // falling differently — which is exactly the real-world case.
    //
    // The last 4 files are `.py` ON PURPOSE. An all-`.ts` tree would show the SET
    // moving while every tally stayed put, which understates the breach: the row
    // is about PERSISTED coverage, so the fixture has to be able to move
    // `byLanguage` — the field that becomes `checksPerformed` (pipeline.ts:1281).
    const tree = Array.from({ length: LIMIT + 5 }, (_, i) =>
      i <= LIMIT ? `/scan-target/f${i}.ts` : `/scan-target/p${i}.py`
    );
    const cutA = tree.slice(0, LIMIT + 1);
    const cutB = tree.slice(4).concat(tree.slice(0, 4)).slice(0, LIMIT + 1);

    const a = await inventoryFromOrder(cutA);
    const b = await inventoryFromOrder(cutB);

    expect(a.status).toBe('truncated');
    expect(b.status).toBe('truncated');
    // Sorting cannot recover a file the shell never handed us — the breach itself.
    expect(a.paths).not.toEqual(b.paths);
    // …and it reaches PERSISTED coverage, which is what the row actually forbids.
    // Same target, same input, two repeat runs, two different coverage records.
    expect(a.byLanguage).toEqual({ 'JavaScript/TypeScript': LIMIT });
    expect(b.byLanguage).toEqual({ 'JavaScript/TypeScript': LIMIT - 3, Python: 3 });
    expect(b.byLanguage).not.toEqual(a.byLanguage);
    expect(b.byExtension).not.toEqual(a.byExtension);
    // Non-vacuity: both runs still report the SAME number of files, so a reader
    // comparing `totalFiles` across runs would see nothing wrong. The divergence
    // is only visible in the breakdown — which is why asserting it here matters.
    expect(b.totalFiles).toBe(a.totalFiles);
    // What IS still guaranteed under truncation: the shape and the ordering.
    expect(a.paths).toHaveLength(LIMIT);
    expect(b.paths).toHaveLength(LIMIT);
    expect(a.paths).toEqual([...a.paths].sort(byCodeUnit));
    expect(b.paths).toEqual([...b.paths].sort(byCodeUnit));
  });
});
