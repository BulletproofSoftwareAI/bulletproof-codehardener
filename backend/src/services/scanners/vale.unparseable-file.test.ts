/**
 * One file vale cannot parse must not stop the documentation check.
 *
 * Measured 2026-11-14 in the scanner image (vale 3.24.0), private default
 * config, on a repository with six Markdown files: the YAML front matter of
 * `docs/plan.md` has a value containing `: ` on its fourth line, which is not
 * valid YAML. `vale .` printed nothing on stdout, the E201 object below on
 * stderr, exit 2 -- for the whole run. Each of the other five files linted
 * alone exits 1 with a report; `vale --ignore-syntax docs/plan.md` lints the
 * unparseable file line by line and prints a report too.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

/** vale's stderr for the file, verbatim (the Path is as it was given to vale). */
const e201 = (p: string) => JSON.stringify({ Line: 1, Path: p, Text: 'yaml: line 4: mapping values are not allowed in this context', Code: 'E201', Span: 1 }, null, 2);
const alert = (message: string) => ({ Action: { Name: '', Params: [] }, Check: 'Vale.Spelling', Description: '', Line: 3, Link: '', Message: message, Severity: 'error', Span: [1, 5] });

const TARGET = '/scan-target-fixture';
let docs: string[] = [];
/** Files vale cannot parse structurally; `lineByLineFails` also fail with --ignore-syntax. */
let unparseable = new Set<string>();
let lineByLineFails = new Set<string>();
const valeCalls: string[][] = [];

const strip = (p: string) => p.replace(/^\.\//, '');

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    const done = (err: object | null, out: string, errText = '') => { cb(err, out, errText); return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } }; };
    if (file === 'find') return done(null, docs.map((d) => `${TARGET}/${d}\n`).join(''));
    if (file !== 'vale') return done({ code: 127 }, '');
    valeCalls.push([...args]);
    const lineByLine = args.includes('--ignore-syntax');
    const inputs = args.slice(args.indexOf('--config') + 2).filter((a) => a !== '--ignore-syntax');
    const targets = inputs.length === 1 && inputs[0] === '.' ? docs : inputs;
    const report: Record<string, unknown[]> = {};
    for (const t of targets) {
      const name = strip(t);
      if (lineByLine ? lineByLineFails.has(name) : unparseable.has(name)) return done({ code: 2 }, '', e201(t));
      report[t] = [alert(`Did you really mean '${path.basename(name)}'?`)];
    }
    return done({ code: 1 }, JSON.stringify(report));
  }),
}));

const { runValeIn } = await import('./vale.js');

let configDir: string;
beforeEach(() => {
  configDir = mkdtempSync(path.join(tmpdir(), 'ch-vale-test-'));
  valeCalls.length = 0;
  docs = ['README.md', 'docs/design.md', 'docs/plan.md'];
  unparseable = new Set(['docs/plan.md']);
  lineByLineFails = new Set();
});
afterEach(() => { rmSync(configDir, { recursive: true, force: true }); });

describe('vale: a file with invalid front matter (E201)', () => {
  it('checks every other file, and the unparseable one line by line', async () => {
    const r = await runValeIn(TARGET, configDir);

    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    const byFile = (f: string) => r.findings.filter((x) => x.filePath === f).map((x) => x.ruleId);
    expect(byFile('README.md')).toEqual(['VALE-VALE-SPELLING']);
    expect(byFile('docs/design.md')).toEqual(['VALE-VALE-SPELLING']);
    // The file's prose was linted, and the parse error itself is a finding.
    expect(byFile('docs/plan.md').sort()).toEqual(['VALE-E201', 'VALE-VALE-SPELLING']);
    const parseFinding = r.findings.find((x) => x.ruleId === 'VALE-E201')!;
    expect(parseFinding.description).toContain('yaml: line 4: mapping values are not allowed in this context');
    expect(parseFinding.lineNumber).toBe(1);
    expect(r.evidence?.configuration).toMatch(/1 file\(s\) vale could not parse were set aside, 1 of them checked line by line/);
  });

  it('first asks vale for the whole tree, then for the files by name, never through a shell or a glob', async () => {
    await runValeIn(TARGET, configDir);
    const inputs = valeCalls.map((a) => a.slice(a.indexOf('--config') + 2));
    expect(inputs[0]).toEqual(['.']);
    expect(inputs[1]).toEqual(['./README.md', './docs/design.md']);
    expect(inputs[2]).toEqual(['--ignore-syntax', './docs/plan.md']);
    expect(valeCalls.every((a) => a[0] === '--no-global')).toBe(true);
  });

  it('several unparseable files are each set aside', async () => {
    docs = ['a.md', 'b.md', 'c.md', 'd.md'];
    unparseable = new Set(['b.md', 'd.md']);
    const r = await runValeIn(TARGET, configDir);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.findings.filter((x) => x.ruleId === 'VALE-E201').map((x) => x.filePath).sort()).toEqual(['b.md', 'd.md']);
    expect(new Set(r.findings.map((x) => x.filePath))).toEqual(new Set(['a.md', 'b.md', 'c.md', 'd.md']));
  });

  it('a file vale cannot lint even line by line is named as NOT checked; the rest stands', async () => {
    lineByLineFails = new Set(['docs/plan.md']);
    const r = await runValeIn(TARGET, configDir);
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('docs/plan.md');
    expect(r.skipHint).toMatch(/NOT checked/);
    expect(r.findings.some((x) => x.filePath === 'README.md')).toBe(true);
  });

  it('an error that names no file of the project still fails the scanner', async () => {
    docs = ['README.md'];
    unparseable = new Set(['README.md']);
    // vale names a path that is not a documentation file of the target (a style rule).
    const originalE201 = e201('styles/Custom/Rule.yml');
    const cp = await import('child_process');
    (cp.execFile as unknown as ReturnType<typeof vi.fn>).mockImplementationOnce((_f: string, _a: readonly string[], _o: unknown, cb: Function) => {
      cb(null, docs.map((d) => `${TARGET}/${d}\n`).join(''), '');
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    }).mockImplementationOnce((_f: string, _a: readonly string[], _o: unknown, cb: Function) => {
      cb({ code: 2 }, '', originalE201);
      return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
    });
    const r = await runValeIn(TARGET, configDir);
    // The failure itself is what a run did before files were given by name. What this case
    // guards is the condition for giving them by name: vale named no documentation file of
    // the project, so no further vale run is made (`valeCalls` records every run after the
    // two answered above). Without that condition the files would be linted by name and the
    // result would be a success with the style rule's path "set aside".
    expect(valeCalls).toEqual([]);
    expect(r.success).toBe(false);
    expect(r.error).toContain('E201');
    expect(r.error).toMatch(/NOT checked/);
  });
});
