/**
 * vale: Vale.Spelling is informational, and the repository's own vocabulary (its accepted words) is
 * honoured while the run's own config is used (operator ruling 2026-11-29, "Tune all four").
 *
 * Measured 2026-11-29 with the vale 3.26.0 release binary (the version scanner-go-tools/tools.txt
 * pins), on README.md "Codehardener will recieve data." and a repository .vale.ini with
 * `StylesPath = styles`, `Vocab = Proj` and styles/config/vocabularies/Proj/accept.txt `Codehardener`:
 *  - config `[*.md] BasedOnStyles = Vale`: Vale.Spelling (level error) on 'Codehardener' and 'recieve'.
 *  - the config valeDefaultConfig writes with the copied vocabulary (StylesPath in the run's temp dir,
 *    `Vocab = RepoVocabulary`, `Vale.Terms = NO`): Vale.Spelling on 'recieve' only.
 *  - the same without `Vale.Terms = NO`, accept.txt `GitHub`, text "Github": a Vale.Terms error.
 *  - an accept.txt line `foo(`: no report on stdout, exit 2, on stderr E100 "error parsing regexp:
 *    missing closing ) ...".
 * The vale double below reads the config and the vocabulary it names the way vale did there.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const state = vi.hoisted(() => ({
  words: [] as string[],
  valeCalls: [] as string[][],
  configs: [] as string[],
  repoCode: false,
}));

/** The accepted words of the vocabulary a config names (StylesPath + Vocab), as vale reads them. */
function acceptedBy(config: string): string[] {
  const styles = /^StylesPath = (.*)$/m.exec(config)?.[1];
  const vocab = /^Vocab = (.*)$/m.exec(config)?.[1];
  if (!styles || !vocab) return [];
  try {
    return readFileSync(path.join(styles, 'config', 'vocabularies', vocab, 'accept.txt'), 'utf8').split('\n').filter(Boolean);
  } catch {
    return [];
  }
}

vi.mock('./repo-code.js', async (orig) => ({ ...(await orig<typeof import('./repo-code.js')>()), repoCodeAllowed: () => state.repoCode }));
vi.mock('./extended-image.js', async (orig) => ({ ...(await orig<typeof import('./extended-image.js')>()), isOnPath: () => true }));
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (file: string, args: readonly string[], _opts: unknown, cb: (e: object | null, stdout?: string, stderr?: string) => void) => {
    if (file === 'find') { cb(null, `${args[0]}/README.md\0`, ''); return; }
    if (file !== 'vale') { cb({ code: 127 }, '', ''); return; }
    state.valeCalls.push([...args]);
    const config = readFileSync(args[args.indexOf('--config') + 1], 'utf8');
    state.configs.push(config);
    const accepted = acceptedBy(config);
    if (accepted.some((a) => a.includes('(') && !a.includes(')'))) {
      cb({ code: 2 }, '', JSON.stringify({ Line: 0, Path: '', Text: `error parsing regexp: missing closing ) in \`(?m)\\b(?:${accepted.map((a) => `(?-i)${a}`).join('|')})\\b\``, Code: 'E100', Span: 0 }));
      return;
    }
    const alerts = [
      ...state.words.filter((w) => !accepted.includes(w)).map((w, i) => ({
        Action: { Name: 'suggest', Params: ['spellings'] }, Check: 'Vale.Spelling', Description: '', Line: 3, Link: '',
        Message: `Did you really mean '${w}'?`, Severity: 'error', Span: [1 + i * 10, 8 + i * 10],
      })),
      { Action: { Name: '', Params: [] }, Check: 'Vale.Repetition', Description: '', Line: 5, Link: '', Message: "'the' is repeated!", Severity: 'error', Span: [1, 7] },
    ];
    cb({ code: 1 }, JSON.stringify({ 'README.md': alerts }), '');
  },
}));

const { runValeIn, repoValeVocabulary } = await import('./vale.js');

/** The run's own config with no vocabulary (valeDefaultConfig for .md, .rst, .adoc). */
const DEFAULT = '[*.{md,rst,adoc}]\nBasedOnStyles = Vale\n';

let target: string;
let configDir: string;
let outside: string;
const put = (rel: string, body: string) => { mkdirSync(path.dirname(path.join(target, rel)), { recursive: true }); writeFileSync(path.join(target, rel), body); };
const spelling = (r: Awaited<ReturnType<typeof runValeIn>>) => r.findings.filter((f) => f.ruleId === 'VALE-VALE-SPELLING').map((f) => f.title);

beforeEach(() => {
  target = mkdtempSync(path.join(tmpdir(), 'ch-vale-vocab-target-'));
  configDir = mkdtempSync(path.join(tmpdir(), 'ch-vale-vocab-config-'));
  outside = mkdtempSync(path.join(tmpdir(), 'ch-vale-vocab-outside-'));
  put('README.md', '# Title\n\nCodehardener will recieve data.\n');
  state.words = ['Codehardener', 'recieve'];
  state.valeCalls.length = 0;
  state.configs.length = 0;
  state.repoCode = false;
});
afterEach(() => { for (const d of [target, configDir, outside]) rmSync(d, { recursive: true, force: true }); });

describe('vale spelling severity', () => {
  it('a misspelling is reported as info, vale\'s own level kept in metadata; another check keeps its mapped severity', async () => {
    const r = await runValeIn(target, configDir);
    expect(r.success).toBe(true);
    const rows = r.findings.map((f) => [f.ruleId, f.severity, f.metadata?.valeSeverity]);
    expect(rows).toEqual([
      ['VALE-VALE-SPELLING', 'info', 'error'],
      ['VALE-VALE-SPELLING', 'info', 'error'],
      // Negative control: a non-spelling error is still medium.
      ['VALE-VALE-REPETITION', 'medium', 'error'],
    ]);
  });
});

describe('the repository\'s own vocabulary', () => {
  it('no .vale.ini: the run\'s config is exactly the default and nothing is accepted', async () => {
    const r = await runValeIn(target, configDir);
    expect(state.configs[0]).toBe(DEFAULT);
    expect(spelling(r)).toEqual(["Documentation: Did you really mean 'Codehardener'?", "Documentation: Did you really mean 'recieve'?"]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'vale.repo-vocabulary')).toBeUndefined();
  });

  it('accepted words are not reported; a misspelling still is, as info; only the accept list reaches vale', async () => {
    put('.vale.ini', 'StylesPath = styles\nVocab = Proj\nMinAlertLevel = suggestion\n\n[*.xml]\nTransform = t.xsl\n[*.md]\nBasedOnStyles = Proj\n');
    put('styles/config/vocabularies/Proj/accept.txt', 'Codehardener\n');
    put('styles/config/vocabularies/Proj/reject.txt', 'data\n');
    put('styles/Proj/Rule.yml', 'extends: script\n');
    const r = await runValeIn(target, configDir);
    expect(r.success).toBe(true);
    expect(spelling(r)).toEqual(["Documentation: Did you really mean 'recieve'?"]);
    expect(r.findings.find((f) => f.ruleId === 'VALE-VALE-SPELLING')?.severity).toBe('info');
    // vale is given the run's own config, never the repository's, and its StylesPath is the run's temp dir.
    const configArg = state.valeCalls[0][state.valeCalls[0].indexOf('--config') + 1];
    expect(configArg).toBe(path.join(configDir, 'vale.ini'));
    expect(state.configs[0]).toBe(`StylesPath = ${path.join(configDir, 'styles')}\nVocab = RepoVocabulary\n\n${DEFAULT}Vale.Terms = NO\n`);
    expect(readFileSync(path.join(configDir, 'styles/config/vocabularies/RepoVocabulary/accept.txt'), 'utf8')).toBe('Codehardener\n');
    expect(() => readFileSync(path.join(configDir, 'styles/config/vocabularies/RepoVocabulary/reject.txt'))).toThrow();
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'vale.repo-vocabulary')).toMatchObject({
      count: 1, unit: 'vocabulary entries', countKind: 'upper-bound', examples: ['styles/config/vocabularies/Proj/accept.txt'],
    });
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'vale.repo-config-not-loaded')?.what).toContain('only the accepted words');
    expect(r.evidence?.configuration).toContain("the project's accepted words were used (1 entries from styles/config/vocabularies/Proj/accept.txt)");
  });

  it('the project\'s own .vale.ini in use (opt-in): vale reads the vocabulary itself; nothing is copied', async () => {
    state.repoCode = true;
    put('.vale.ini', 'StylesPath = styles\nVocab = Proj\n[*.md]\nBasedOnStyles = Vale\n');
    put('styles/config/vocabularies/Proj/accept.txt', 'Codehardener\n');
    const r = await runValeIn(target, configDir);
    expect(state.valeCalls[0][state.valeCalls[0].indexOf('--config') + 1]).toBe(path.join(target, '.vale.ini'));
    expect(() => readFileSync(path.join(configDir, 'styles/config/vocabularies/RepoVocabulary/accept.txt'))).toThrow();
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'vale.repo-vocabulary')).toBeUndefined();
  });

  it('a StylesPath outside the repository, an unsafe Vocab name or a symlinked accept.txt is not read, and the result says so', async () => {
    writeFileSync(path.join(outside, 'accept.txt'), 'Codehardener\n');
    mkdirSync(path.join(outside, 'config/vocabularies/Proj'), { recursive: true });
    writeFileSync(path.join(outside, 'config/vocabularies/Proj/accept.txt'), 'Codehardener\n');
    for (const styles of [outside, `../${path.basename(outside)}`, 'styles/../..']) {
      put('.vale.ini', `StylesPath = ${styles}\nVocab = Proj\n[*.md]\nBasedOnStyles = Vale\n`);
      expect(repoValeVocabulary(target), styles).toEqual({ files: [], entries: [], notLoaded: ['the .vale.ini names no StylesPath that is a relative path inside the repository'] });
    }
    put('.vale.ini', 'StylesPath = styles\nVocab = ../Proj, Proj\n[*.md]\nBasedOnStyles = Vale\n');
    mkdirSync(path.join(target, 'styles/config/vocabularies/Proj'), { recursive: true });
    symlinkSync(path.join(outside, 'accept.txt'), path.join(target, 'styles/config/vocabularies/Proj/accept.txt'));
    const r = await runValeIn(target, configDir);
    expect(spelling(r)).toContain("Documentation: Did you really mean 'Codehardener'?");
    expect(state.configs[0]).toBe(DEFAULT);
    expect(r.evidence?.configuration).toContain("the project's Vale vocabulary was NOT fully loaded");
    expect(r.evidence?.configuration).toContain('a Vocab name with characters other than');
    expect(r.evidence?.configuration).toContain('styles/config/vocabularies/Proj/accept.txt: not a regular file');
    // A symlinked styles directory is not followed either.
    rmSync(path.join(target, 'styles'), { recursive: true, force: true });
    symlinkSync(outside, path.join(target, 'styles'));
    put('.vale.ini', 'StylesPath = styles\nVocab = Proj\n');
    expect(repoValeVocabulary(target)?.files).toEqual([]);
  });

  it('a vocabulary vale cannot read as patterns: the run is repeated without it, and the result says so', async () => {
    put('.vale.ini', 'StylesPath = styles\nVocab = Proj\n[*.md]\nBasedOnStyles = Vale\n');
    put('styles/config/vocabularies/Proj/accept.txt', 'Codehardener\nfoo(\n');
    const r = await runValeIn(target, configDir);
    expect(r.success).toBe(true);
    expect(state.valeCalls).toHaveLength(2);
    expect(state.configs[1]).toBe(DEFAULT);
    expect(spelling(r)).toEqual(["Documentation: Did you really mean 'Codehardener'?", "Documentation: Did you really mean 'recieve'?"]);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'vale.repo-vocabulary')).toBeUndefined();
    expect(r.evidence?.configuration).toContain('vale could not read its entries as patterns (E100: error parsing regexp');
  });
});
