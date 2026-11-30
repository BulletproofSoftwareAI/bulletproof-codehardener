/**
 * When vale is given the documentation files by name (after a file it cannot
 * parse), it must cover the files a run of the tree would have covered, or
 * the result must name the difference and be incomplete. Never a clean pass.
 *
 * Measured 2026-11-14 in the scanner image (vale 3.24.0, private default
 * config, one "the the" repetition per file):
 *  - `vale .` reported alerts in README.md, .github/g.md, .hidden/h.md,
 *    build/b.md, dist/d.md, vendor/v.md, .venv/v.md, venv/v.md, .tox/t.md,
 *    .next/n.md, __pycache__/p.md, target/t.md, bower_components/b.md,
 *    reports/r.md and docs/deep/a/b/c/d/e.md; NOT in node_modules/p/README.md,
 *    src/node_modules/n.md or .git/x.md. The scan's file inventory, which the
 *    run by name used, leaves out build/, dist/, vendor/, .venv/, .tox/, .next/
 *    (when untracked) and a root reports/: those files were not linted, not
 *    named, and the result was a success. (Confirmed below before the fix.)
 *  - `vale ./docs/-dash.md "./docs/sp ace.md" "./docs/gl*b[1].md"` linted the
 *    three files; `vale docs/-dash.md -dash.md` failed ("unknown shorthand
 *    flag: 'd' in -dash.md").
 *  - one .rst file: "E100: rst2html not found; it's needed to read
 *    reStructuredText", no report, exit 2, for every file. The same with one
 *    .adoc file (asciidoctor). The image has neither converter.
 */
import { describe, it, expect, vi, beforeEach, afterEach, type Mock } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const e201 = (p: string) => JSON.stringify({ Line: 1, Path: p, Text: 'yaml: line 4: mapping values are not allowed in this context', Code: 'E201', Span: 1 });
const alert = { Action: { Name: '', Params: [] }, Check: 'Vale.Repetition', Description: '', Line: 3, Link: '', Message: "'the' is repeated!", Severity: 'error', Span: [9, 15] };

let TARGET = '/scan-target-fixture';
/** Every documentation file in the tree (what `find` with no exclusion would print). */
let tree: string[] = [];
let unparseable = new Set<string>();
let converters = new Set<string>();
const valeCalls: string[][] = [];
const findCalls: string[][] = [];
let configSeen = '';

/** `find`'s `-not -path <glob>` and `-maxdepth`, as find applies them, so a narrower walk lists fewer files. */
function findAnswers(args: readonly string[]): string[] {
  const root = args[0];
  const globs = args.flatMap((a, i) => (a === '-path' && args[i - 1] === '-not' ? [args[i + 1]] : []));
  const res = globs.map((g) => new RegExp(`^${g.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*')}$`));
  const depthAt = args.indexOf('-maxdepth');
  const maxDepth = depthAt >= 0 ? Number(args[depthAt + 1]) : Infinity;
  return tree.map((f) => `${root}/${f}`).filter((p) => !res.some((r) => r.test(p)) && p.slice(root.length + 1).split('/').length <= maxDepth);
}

vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), isOnPath: (bin: string) => converters.has(bin) }));
vi.mock('./tracked-files.js', async (orig) => ({ ...(await orig<typeof import('./tracked-files.js')>()), loadTrackedFiles: async () => null }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    const done = (err: object | null, out: string, errText = '') => { cb(err, out, errText); return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } }; };
    if (file === 'find') {
      findCalls.push([...args]);
      const found = findAnswers(args);
      return done(null, args.includes('-print0') ? found.map((p) => `${p}\0`).join('') : found.map((p) => `${p}\n`).join(''));
    }
    if (file !== 'vale') return done({ code: 127 }, '');
    valeCalls.push([...args]);
    const config = args[args.indexOf('--config') + 1];
    try { configSeen = require('node:fs').readFileSync(config, 'utf8'); } catch { /* the project's own config */ }
    const lineByLine = args.includes('--ignore-syntax');
    const inputs = args.slice(args.indexOf('--config') + 2).filter((a) => a !== '--ignore-syntax');
    // `vale .` reads the whole tree except node_modules and .git (measured).
    const targets = inputs.length === 1 && inputs[0] === '.'
      ? tree.filter((f) => !f.split('/').includes('node_modules') && !f.startsWith('.git/'))
      : inputs;
    const report: Record<string, unknown[]> = {};
    for (const t of targets) {
      const name = t.replace(/^\.\//, '');
      if (!lineByLine && unparseable.has(name)) return done({ code: 2 }, '', e201(t));
      report[t] = [alert];
    }
    return done({ code: 1 }, JSON.stringify(report));
  }),
}));

const { runValeIn, valeFormats, valeDefaultConfig, VALE_MAX_DOCS } = await import('./vale.js');

let configDir: string;
beforeEach(() => {
  TARGET = '/scan-target-fixture';
  configDir = mkdtempSync(path.join(tmpdir(), 'ch-vale-scope-'));
  valeCalls.length = 0;
  findCalls.length = 0;
  configSeen = '';
  converters = new Set(['rst2html', 'asciidoctor']);
  unparseable = new Set(['docs/plan.md']);
  tree = ['README.md', 'docs/plan.md'];
});
afterEach(() => { rmSync(configDir, { recursive: true, force: true }); vi.unstubAllEnvs(); });

const inputsOf = (call: string[]) => call.slice(call.indexOf('--config') + 2);
const byName = () => valeCalls.map(inputsOf).filter((i) => !(i.length === 1 && i[0] === '.'));
const linted = (r: { findings: Array<{ filePath: string | null; ruleId: string }> }) => [...new Set(r.findings.filter((f) => f.ruleId === 'VALE-VALE-REPETITION').map((f) => f.filePath))].sort();

describe('vale by name covers what vale on the tree covers', () => {
  const EVERYWHERE = [
    'README.md', 'docs/plan.md', '.github/g.md', '.hidden/h.md', 'build/b.md', 'dist/d.md', 'vendor/v.md', '.venv/v.md', 'venv/v.md',
    '.tox/t.md', '.next/n.md', '__pycache__/p.md', '.cache/c.md', 'reports/r.md', 'backend/reports/r2.md', 'docs/deep/a/b/c/d/e.md',
  ];
  const NOT_BY_VALE = ['node_modules/p/README.md', 'src/node_modules/n.md', '.git/x.md'];

  it('every file the run of the tree reads is linted by name; node_modules and .git are not (as vale itself)', async () => {
    tree = [...EVERYWHERE, ...NOT_BY_VALE];
    const r = await runValeIn(TARGET, configDir);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(linted(r)).toEqual([...EVERYWHERE].sort());
    const named = byName().flat().filter((a) => a !== '--ignore-syntax');
    expect([...named].sort()).toEqual(EVERYWHERE.map((f) => `./${f}`).sort());
  });

  it('the list of documentation files is its own walk: any depth, only node_modules and .git left out, names never split', async () => {
    await runValeIn(TARGET, configDir);
    expect(findCalls).toHaveLength(1);
    const args = findCalls[0];
    expect(args).not.toContain('-maxdepth');
    expect(args.flatMap((a, i) => (a === '-path' ? [args[i + 1]] : []))).toEqual(['*/node_modules/*', '*/.git/*']);
    expect(args[args.length - 1]).toBe('-print0');
  });

  it('a project whose only documentation is deeper than four directories is checked, not skipped', async () => {
    tree = ['a/b/c/d/e/f/guide.md'];
    unparseable = new Set();
    const r = await runValeIn(TARGET, configDir);
    expect(r.skipped).toBeUndefined();
    expect(valeCalls).toHaveLength(1);
    expect(linted(r)).toEqual(['a/b/c/d/e/f/guide.md']);
  });

  it('no documentation file at all is still the reasoned skip, and vale is not started', async () => {
    tree = [];
    const r = await runValeIn(TARGET, configDir);
    expect(r.skipReason).toBe('no_matching_files');
    expect(valeCalls).toHaveLength(0);
  });
});

describe('vale by name: batches, the set-aside limit, and what is said about files not reached', () => {
  it('more than 200 files go in batches of 200, each file exactly once', async () => {
    tree = ['docs/plan.md', ...Array.from({ length: 450 }, (_, i) => `docs/f${String(i).padStart(4, '0')}.md`)];
    const r = await runValeIn(TARGET, configDir);
    const batches = byName().filter((i) => i[0] !== '--ignore-syntax');
    expect(batches.map((b) => b.length)).toEqual([200, 200, 50]);
    expect(new Set(batches.flat()).size).toBe(450);
    expect(byName().filter((i) => i[0] === '--ignore-syntax')).toEqual([['--ignore-syntax', './docs/plan.md']]);
    // (At most 100 alerts become findings, so the batches above are what shows every file was given to vale.)
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
  });

  it('past 50 unparseable files the rest is NOT checked: counted, the first named, and the result is incomplete', async () => {
    const bad = Array.from({ length: 60 }, (_, i) => `bad/b${String(i).padStart(2, '0')}.md`);
    const good = Array.from({ length: 300 }, (_, i) => `good/g${String(i).padStart(3, '0')}.md`);
    tree = [...bad, ...good];
    unparseable = new Set(bad);
    const r = await runValeIn(TARGET, configDir);
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    // 50 set aside (and linted line by line). The batch that held the 51st has no report, and the batch after it was never run.
    expect(r.findings.filter((f) => f.ruleId === 'VALE-E201')).toHaveLength(50);
    const notChecked = tree.length - linted(r).length;
    expect(notChecked).toBeGreaterThan(0);
    expect(r.skipHint).toContain(`${notChecked} file(s) not reached after 50 unparseable files were set aside`);
    expect(r.skipHint).toContain('bad/b50.md');
    expect(r.skipHint).toMatch(/NOT checked/);
    // Every file is either linted or counted as not reached: none is silently dropped.
    expect(linted(r).length + notChecked).toBe(360);
  });
});

describe('vale by name: file names are data', () => {
  it.each([
    ['a leading dash', '-dash.md'],
    ['a double dash that looks like an option', '--config=evil.md'],
    ['a space', 'sp ace.md'],
    ['a newline', 'new\nline.md'],
    ['glob characters', 'gl*b[1]?.md'],
    ['shell characters', '$(touch x);`id`.md'],
    ['a dash-named directory', '-dir/-rf.md'],
  ])('%s reaches vale as one ./-prefixed argument', async (_what, name) => {
    tree = ['docs/plan.md', name, `docs/${name}`];
    const r = await runValeIn(TARGET, configDir);
    const named = byName().flat().filter((a) => a !== '--ignore-syntax');
    expect([...named].sort()).toEqual(['./docs/plan.md', `./${name}`, `./docs/${name}`].sort());
    expect(named.every((a) => a.startsWith('./'))).toBe(true);
    expect(linted(r)).toEqual(['docs/plan.md', name, `docs/${name}`].sort());
  });

  it('the unparseable file itself is given by name too, ./-prefixed, also when its name begins with a dash', async () => {
    tree = ['README.md', '-plan.md'];
    unparseable = new Set(['-plan.md']);
    await runValeIn(TARGET, configDir);
    expect(byName().filter((i) => i[0] === '--ignore-syntax')).toEqual([['--ignore-syntax', './-plan.md']]);
  });

  it('a path that is not inside the target never becomes an argument', async () => {
    const cp = await import('child_process');
    (cp.execFile as unknown as ReturnType<typeof vi.fn>).mockImplementationOnce((_f: string, _a: readonly string[], _o: unknown, cb: Function) => {
      cb(null, [`${TARGET}/README.md`, `${TARGET}/docs/plan.md`, '/etc/outside.md', 'relative.md', `${TARGET}/../escape.md`, `${TARGET}/a/../../b.md`].map((p) => `${p}\0`).join(''), '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    });
    await runValeIn(TARGET, configDir);
    const named = byName().flat().filter((a) => a !== '--ignore-syntax');
    expect([...named].sort()).toEqual(['./README.md', './docs/plan.md']);
  });
});

describe('vale: formats it cannot read in this image', () => {
  it('names the converter per format', () => {
    expect(valeFormats(() => false)).toEqual({ checked: ['.md'], unsupported: [{ ext: '.rst', needs: 'rst2html' }, { ext: '.adoc', needs: 'asciidoctor' }] });
    expect(valeFormats((b) => b === 'rst2html.py')).toEqual({ checked: ['.md', '.rst'], unsupported: [{ ext: '.adoc', needs: 'asciidoctor' }] });
    expect(valeDefaultConfig(['.md'])).toBe('[*.md]\nBasedOnStyles = Vale\n');
    expect(valeDefaultConfig(['.md', '.rst', '.adoc'])).toBe('[*.{md,rst,adoc}]\nBasedOnStyles = Vale\n');
  });

  it('one .rst file without rst2html: the Markdown is still checked, vale is not given .rst, and the .rst file is named as NOT checked', async () => {
    converters = new Set();
    tree = ['README.md', 'docs/guide.rst', 'docs/a.md'];
    unparseable = new Set();
    const r = await runValeIn(TARGET, configDir);
    expect(configSeen).toBe('[*.{md,adoc}]\nBasedOnStyles = Vale\n');
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('1 .rst file(s) (docs/guide.rst)');
    expect(r.skipHint).toContain('rst2html');
    expect(r.skipHint).toMatch(/NOT checked/);
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it('clean Markdown beside an unreadable .adoc file is not a clean pass', async () => {
    converters = new Set(['rst2html']);
    tree = ['README.md', 'manual.adoc'];
    unparseable = new Set();
    const cp = await import('child_process');
    const real = (cp.execFile as unknown as Mock).getMockImplementation()!;
    (cp.execFile as unknown as ReturnType<typeof vi.fn>).mockImplementation((file: string, args: readonly string[], o: unknown, cb: Function) => {
      if (file === 'vale') { cb(null, '{}\n', ''); return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } }; }
      return real(file, args, o, cb);
    });
    try {
      const r = await runValeIn(TARGET, configDir);
      expect(r.skipped).toBe(true);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain('1 .adoc file(s) (manual.adoc)');
      expect(r.skipHint).toContain('asciidoctor');
    } finally {
      (cp.execFile as unknown as ReturnType<typeof vi.fn>).mockImplementation(real);
    }
  });

  it('only unreadable formats: vale is not started, and the result says nothing was checked and why', async () => {
    converters = new Set();
    tree = ['index.rst', 'api.rst'];
    const r = await runValeIn(TARGET, configDir);
    expect(valeCalls).toHaveLength(0);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('2 .rst file(s)');
    expect(r.skipHint).toContain('No Markdown file was found');
  });

  it('with the converters installed nothing is left out and the config names all three formats', async () => {
    tree = ['README.md', 'docs/guide.rst', 'manual.adoc'];
    unparseable = new Set();
    const r = await runValeIn(TARGET, configDir);
    expect(configSeen).toBe('[*.{md,rst,adoc}]\nBasedOnStyles = Vale\n');
    expect(r.skipped).toBeUndefined();
  });
});

describe('vale by name: a difference it cannot rule out is named', () => {
  it('more documentation files than are listed: incomplete, saying so', async () => {
    tree = ['a-plan.md', ...Array.from({ length: VALE_MAX_DOCS + 5 }, (_, i) => `d/f${String(i).padStart(6, '0')}.md`)];
    unparseable = new Set(['a-plan.md']);
    const r = await runValeIn(TARGET, configDir);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain(`past the first ${VALE_MAX_DOCS}`);
    expect(new Set(byName().flat()).size).toBeLessThanOrEqual(VALE_MAX_DOCS + 1);
  }, 60_000);

  it('the same number of files with nothing unparseable is one run of the tree and complete (control)', async () => {
    tree = Array.from({ length: VALE_MAX_DOCS + 5 }, (_, i) => `d/f${String(i).padStart(6, '0')}.md`);
    unparseable = new Set();
    const r = await runValeIn(TARGET, configDir);
    expect(valeCalls).toHaveLength(1);
    expect(r.skipped).toBeUndefined();
  }, 60_000);

  it('the project\'s own .vale.ini in use (opt-in): by name only .md/.rst/.adoc are checked, and the result says other formats may be missing', async () => {
    const real = mkdtempSync(path.join(tmpdir(), 'ch-vale-own-config-'));
    try {
      writeFileSync(path.join(real, '.vale.ini'), '[*.{md,txt,html}]\nBasedOnStyles = Vale\n');
      vi.stubEnv('CODEHARDENER_RUN_REPO_CODE', '1');
      TARGET = real;
      const r = await runValeIn(real, configDir);
      expect(valeCalls[0][valeCalls[0].indexOf('--config') + 1]).toBe(path.join(real, '.vale.ini'));
      expect(r.skipped).toBe(true);
      expect(r.skipReason).toBe('analysis_incomplete');
      expect(r.skipHint).toContain("the project's .vale.ini");
      expect(r.skipHint).toContain('.md, .rst, .adoc');
    } finally {
      rmSync(real, { recursive: true, force: true });
    }
  });
});
