/**
 * mutmut: its gates look at every depth, a run cut at its time limit is "unknown" (never "the
 * tests could not run"), and what it leaves out by default is in the scan result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (`--network none`; mutmut 3.8.1,
 * pytest 9.1.1, the image's BusyBox `timeout`), each with this driver's own step text:
 *  - the old test probe `find -maxdepth 4 ( -name test_*.py -o -name *_test.py -o -name tests.py ) ...`
 *    printed 0 lines for a project whose only test is tests/unit/core/models/test_mod.py, and the
 *    old source probe `find -maxdepth 3 -name *.py ...` listed only scripts/tool.py for one whose
 *    source is src/company/pkg/mod.py. With `source_paths = src`, mutmut mutated that file
 *    (2 mutants, both survived): it walks a source path at any depth;
 *  - __fixtures__/mutmut3/time-limit-clean-run/: a test that sleeps 8 s, `timeout -s INT -k 30 4`:
 *    exit 1, "failed to collect stats. runner returned 2", all 22 mutants "not checked", 5 s;
 *  - a 1 s test with a 9 s limit: "Stopping..." mid-run, exit 0, 2 killed, 2 survived, 18 not
 *    checked, 10 s. Neither run printed "Aborted!", and timeout exited with mutmut's own status;
 *  - __fixtures__/mutmut3/do-not-mutate/: src/pkg/{__init__,mod,conftest}.py and
 *    src/pkg/tests/test_in.py with the driver's do_not_mutate: mutmut printed "(2 files mutated,
 *    2 ignored, 0 unmodified)", made no mutant in conftest.py or test_in.py, and none in the
 *    @functools.lru_cache function of mod.py.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, writeFileSync, mkdirSync, readdirSync, copyFileSync, mkdtempSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';

const FX = path.join(__dirname, '__fixtures__', 'mutmut3');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');

const target = new Map<string, string>();
const shellCalls: Array<{ cmd: string; cfg: string }> = [];
let walk: 'ok' | 'failed' = 'ok';
let replay: string | null = null;
let replayEdit: ((dir: string) => void) | null = null;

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
vi.mock('fs/promises', async (orig) => {
  const actual = await orig<typeof import('fs/promises')>();
  return {
    ...actual,
    readFile: (async (p: string, ...rest: unknown[]) => (typeof p === 'string' && target.has(p) ? target.get(p) : (actual.readFile as Function)(p, ...rest))) as typeof actual.readFile,
  };
});
vi.mock('./scan-target-files.js', async (orig) => ({
  ...(await orig<typeof import('./scan-target-files.js')>()),
  enumerateScanTargetFiles: async () => (walk === 'failed' ? { paths: [], status: 'failed' as const } : { paths: [...target.keys()].sort(), status: 'ok' as const }),
}));
vi.mock('./argv-exec.js', async (orig) => {
  const actual = await orig<typeof import('./argv-exec.js')>();
  return {
    ...actual,
    execShell: async (_adapter: string, cmd: string) => {
      const dir = /^set -- '([^']+)'/.exec(cmd)?.[1] ?? '';
      shellCalls.push({ cmd, cfg: readFileSync(path.join(dir, 'mutmut.cfg'), 'utf8') });
      if (replay) {
        const copy = (from: string, to: string) => {
          for (const e of readdirSync(from, { withFileTypes: true })) {
            if (e.isDirectory()) { mkdirSync(path.join(to, e.name), { recursive: true }); copy(path.join(from, e.name), path.join(to, e.name)); }
            else if (!e.name.endsWith('.src')) copyFileSync(path.join(from, e.name), path.join(to, e.name));
          }
        };
        copy(path.join(FX, replay), dir);
        replayEdit?.(dir);
      }
      return { stdout: '', stderr: '' };
    },
  };
});

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [] } as unknown as ScanJobData;
async function run(): Promise<ScannerResult> { const { runMutmut } = await import('./mutmut.js'); return runMutmut(job); }
function classify(r: ScannerResult) {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
}
const entry = (r: ScannerResult, rule: string) => r.evidence?.leftOut?.find((e) => e.rule === rule);
/** A pyproject.toml with tool settings only: nothing to install, so the run needs no pip. */
const TOOL_ONLY = '[tool.pytest.ini_options]\npythonpath = ["src"]\n';

function classProject(): void {
  target.set('/scan-target/pyproject.toml', '[project]\nname = "calc"\nversion = "0.1.0"\n\n[tool.pytest.ini_options]\npythonpath = ["src"]\ntestpaths = ["tests"]\n');
  target.set('/scan-target/src/calc/__init__.py', '');
  target.set('/scan-target/src/calc/core.py', fx('class/core.py.src'));
  target.set('/scan-target/src/calc/shop.py', fx('class/shop.py.src'));
  target.set('/scan-target/tests/test_core.py', '');
  target.set('/scan-target/tests/test_shop.py', '');
}

const bin = mkdtempSync(path.join(tmpdir(), 'ch-mutmut-lo-pip-'));
writeFileSync(path.join(bin, 'pip3'), '#!/bin/sh\nexit 0\n');
chmodSync(path.join(bin, 'pip3'), 0o755);
process.env.PATH = `${bin}:${process.env.PATH ?? ''}`;

beforeEach(() => {
  target.clear();
  shellCalls.length = 0;
  walk = 'ok';
  replay = null;
  replayEdit = null;
});

describe('the gates look at every depth', () => {
  it('measured: the only test five levels down, the source four -> mutmut runs on src, no "No Python test files" finding', async () => {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    target.set('/scan-target/src/company/pkg/__init__.py', '');
    target.set('/scan-target/src/company/pkg/mod.py', 'def clamp(x, lo, hi):\n    return x\n');
    target.set('/scan-target/tests/unit/core/models/test_mod.py', '');
    target.set('/scan-target/scripts/tool.py', '');
    replay = 'class';
    const r = await run();
    expect(r.findings.map((f) => f.title)).not.toContain('No Python test files found for mutation testing');
    expect(shellCalls).toHaveLength(1);
    expect(shellCalls[0].cfg).toContain('source_paths =\n    src\n');
  });

  it('no test file at any depth: the "No Python test files" finding, as before (control)', async () => {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    target.set('/scan-target/src/company/pkg/mod.py', '');
    const r = await run();
    expect(r.findings.map((f) => f.title)).toEqual(['No Python test files found for mutation testing']);
    expect(shellCalls).toHaveLength(0);
  });

  it('no source at any depth: no_matching_files, as before (control)', async () => {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    target.set('/scan-target/tests/test_a.py', '');
    target.set('/scan-target/setup.py', '');
    expect((await run()).skipReason).toBe('no_matching_files');
  });

  it('a file walk that failed: an error, never a finding or a skip', async () => {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    walk = 'failed';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.findings).toEqual([]);
    expect(r.error).toContain('mutmut was NOT run');
    expect(shellCalls).toHaveLength(0);
  });
});

describe('a run cut at the time limit is unknown, never "the tests could not run"', () => {
  function slowProject() {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    target.set('/scan-target/src/pkg/__init__.py', '');
    target.set('/scan-target/src/pkg/mod.py', '');
    target.set('/scan-target/tests/test_mod.py', '');
  }

  it('measured shape, cut in its stats run (exit 1, every mutant "not checked"), at the limit -> analysis_incomplete, naming the limit', async () => {
    slowProject();
    replay = 'time-limit-clean-run';
    // The measured run used a 4 s limit and took 5 s; here its seconds are the driver's limit.
    replayEdit = (dir) => writeFileSync(path.join(dir, 'run.seconds'), '1201\n');
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('mutmut generated 22 mutant(s) but checked none (22 not checked, 0 skipped): stopped at the 1200 s limit');
    expect(classify(r)).toBe('gap');
  });

  it('the same output well inside the limit is still the tests that could not run (control)', async () => {
    slowProject();
    replay = 'time-limit-clean-run';
    const r = await run();
    expect(r.success).toBe(false);
    expect(r.error).toContain('mutmut could not run the project\'s tests (exit 1)');
    expect(r.error).toContain('failed to collect stats');
  });

  it('cut while testing mutants ("Stopping...", exit 0, measured): what was checked is reported, incomplete, naming the limit', async () => {
    classProject();
    replay = 'class';
    replayEdit = (dir) => {
      const lines = readFileSync(path.join(dir, 'results.txt'), 'utf8').trimEnd().split('\n');
      writeFileSync(path.join(dir, 'results.txt'), `${lines.map((l, i) => (i >= lines.length - 4 ? l.replace(/: \w+$/, ': not checked') : l)).join('\n')}\n`);
      writeFileSync(path.join(dir, 'run.log'), '⠏ 14/18  🎉 9 🫥 0  ⏰ 0  🤔 0  🙁 5  🔇 0  🧙 0Stopping...\n');
      writeFileSync(path.join(dir, 'run.status'), '0\n');
      writeFileSync(path.join(dir, 'run.seconds'), '1200\n');
    };
    const r = await run();
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('mutmut checked 14 of 18 mutants before it stopped (the 1200 s limit)');
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it('the step records the run\'s seconds around mutmut run', async () => {
    const { mutmutStepBody } = await import('./mutmut.js');
    const body = mutmutStepBody();
    expect(body.indexOf('ch_t0=$(date +%s)')).toBeLessThan(body.indexOf('python3 -m mutmut run'));
    expect(body.indexOf('python3 -m mutmut run')).toBeLessThan(body.indexOf('> "$ch_out/run.seconds"'));
  });
});

describe('what mutmut leaves out by default is in the scan result', () => {
  function dnmProject() {
    target.set('/scan-target/pyproject.toml', TOOL_ONLY);
    target.set('/scan-target/src/pkg/__init__.py', '');
    target.set('/scan-target/src/pkg/mod.py', fx('do-not-mutate/mod.py.src'));
    target.set('/scan-target/src/pkg/tests/test_in.py', '');
    target.set('/scan-target/src/pkg/conftest.py', '');
    target.set('/scan-target/tests/test_mod.py', '');
    target.set('/scan-target/examples/demo.py', '');
  }

  it('measured run: the 2 files do_not_mutate set aside (mutmut\'s own count), the 1 outside the source paths, decorated functions (not counted)', async () => {
    dnmProject();
    replay = 'do-not-mutate';
    const r = await run();
    expect(r.success).toBe(true);
    expect(r.findings.map((f) => `${f.filePath}:${f.lineNumber}`)).toEqual(['src/pkg/mod.py:4']);
    expect(entry(r, 'mutmut.do-not-mutate')).toMatchObject({ count: 2, unit: 'files', examples: ['src/pkg/conftest.py', 'src/pkg/tests/test_in.py'] });
    expect(entry(r, 'mutmut.source-paths')).toMatchObject({ count: 1, examples: ['examples/demo.py'] });
    expect(entry(r, 'mutmut.decorated-functions')).toMatchObject({ count: null, unit: 'functions' });
    expect(entry(r, 'mutmut.result-cap')).toBeUndefined();
  });

  it('a run log without mutmut\'s count: do-not-mutate is listed, not counted', async () => {
    dnmProject();
    replay = 'do-not-mutate';
    replayEdit = (dir) => writeFileSync(path.join(dir, 'run.log'), '');
    expect(entry(await run(), 'mutmut.do-not-mutate')).toMatchObject({ count: null });
  });

  it('a project with its own [tool.mutmut]: what is mutated is its choice, so only mutmut\'s own rule is listed', async () => {
    dnmProject();
    target.set('/scan-target/pyproject.toml', `${TOOL_ONLY}\n[tool.mutmut]\nsource_paths = ["src"]\n`);
    replay = 'do-not-mutate';
    const r = await run();
    expect(r.evidence?.leftOut?.map((e) => e.rule)).toEqual(['mutmut.decorated-functions']);
  });

  it('25 survived (inline: the measured results with 18 more survived lines): 20 are shown, the 5 past the cap are counted', async () => {
    classProject();
    replay = 'class';
    replayEdit = (dir) => {
      const extra = Array.from({ length: 18 }, (_, i) => `    calc.core.x_total__mutmut_${100 + i}: survived`).join('\n');
      writeFileSync(path.join(dir, 'results.txt'), `${readFileSync(path.join(dir, 'results.txt'), 'utf8').trimEnd()}\n${extra}\n`);
    };
    const r = await run();
    expect(JSON.parse(r.rawOutput!)).toMatchObject({ survived: 25 });
    expect(entry(r, 'mutmut.result-cap')).toMatchObject({ count: 5, unit: 'mutants' });
  });
});
