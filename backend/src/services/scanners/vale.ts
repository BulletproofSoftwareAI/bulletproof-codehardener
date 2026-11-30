import { lstatSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import path from 'path';
// vale: Prose linter enforcing documentation style rules
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { repoCodeAllowed, REPO_CODE_OPT_IN } from './repo-code.js';
import { isOnPath } from './extended-image.js';
import { leftOutByCap, leftOutCounted, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
const logger = createLogger('scanner-vale');

const SCAN_TARGET = '/scan-target';

interface ValeAlert {
  Action: { Name: string; Params: string[] };
  Check: string;
  Description: string;
  Line: number;
  Link: string;
  Message: string;
  Severity: string;
  Span: [number, number];
}

type ValeOutput = Record<string, ValeAlert[]>;

const nonEmpty = (v: unknown): boolean => typeof v === 'string' && v.trim() !== '';

/**
 * An alert is a finding only when vale named the check AND said what is wrong.
 * A `{}` alert used to become "Documentation: undefined" under VALE-UNKNOWN.
 * Exported for the adapter test.
 */
export function isRealValeAlert(alert: unknown): alert is ValeAlert {
  if (!alert || typeof alert !== 'object' || Array.isArray(alert)) return false;
  const a = alert as Partial<ValeAlert>;
  return nonEmpty(a.Check) && nonEmpty(a.Message);
}

function mapSeverity(valeSeverity: string): Severity {
  switch (valeSeverity) {
    case 'error': return 'medium';
    case 'warning': return 'low';
    case 'suggestion': return 'info';
    default: return 'info';
  }
}

/**
 * A finding's severity. Vale.Spelling is informational whatever level vale gives it (operator
 * ruling 2026-11-29, "Tune all four": a spelling alert is a prose hint, not a defect); vale's own
 * level stays in `metadata.valeSeverity`.
 */
function alertSeverity(alert: ValeAlert): Severity {
  return alert.Check === 'Vale.Spelling' ? 'info' : mapSeverity(alert.Severity);
}

/**
 * The documentation formats this adapter has vale check, and the converter
 * vale needs on PATH to read each. Markdown needs none. Measured in the
 * scanner image (vale 3.24.0), which has neither converter: ONE .rst or .adoc
 * file made `vale .` stop for every file ("E100: rst2html not found; it's
 * needed to read reStructuredText", no report, exit 2).
 */
const DOC_FORMATS: ReadonlyArray<{ ext: string; converters: readonly string[] }> = [
  { ext: '.md', converters: [] },
  { ext: '.rst', converters: ['rst2html', 'rst2html.py'] },
  { ext: '.adoc', converters: ['asciidoctor'] },
];
const DOC_EXTENSIONS: readonly string[] = DOC_FORMATS.map((f) => f.ext);

/** The formats vale can read here (`checked`) and those whose converter is not installed. */
export function valeFormats(has: (bin: string) => boolean = isOnPath): { checked: string[]; unsupported: Array<{ ext: string; needs: string }> } {
  const checked: string[] = [];
  const unsupported: Array<{ ext: string; needs: string }> = [];
  for (const f of DOC_FORMATS) {
    if (f.converters.length === 0 || f.converters.some((c) => has(c))) checked.push(f.ext);
    else unsupported.push({ ext: f.ext, needs: f.converters[0] });
  }
  return { checked, unsupported };
}

/**
 * The style vale runs when the repository's own config is not used: the
 * formats this adapter looks for, without those vale cannot read here when the
 * target has such files. Not `[*]`: that also sends XML files to vale, which
 * then fails the whole run with "E100: no XSLT transform provided" (measured
 * in the scanner image on a repository with a .xml file).
 */
export function valeDefaultConfig(exts: readonly string[], vocabStylesPath: string | null = null): string {
  const names = exts.map((e) => e.replace(/^\./, ''));
  const section = `[*.${names.length === 1 ? names[0] : `{${names.join(',')}}`}]\nBasedOnStyles = Vale\n`;
  if (vocabStylesPath === null) return section;
  // The repository's accepted words (repoValeVocabulary), copied into the run's own StylesPath.
  // Vale.Terms, which a vocabulary also switches on (it reports other spellings of an accepted
  // word), stays off, as it is without a vocabulary: the vocabulary only stops spelling alerts.
  return `StylesPath = ${vocabStylesPath}\nVocab = ${VALE_REPO_VOCAB}\n\n${section}Vale.Terms = NO\n`;
}

/** The most alerts that become findings. */
export const VALE_MAX_FINDINGS = 100;

/** The most documentation files listed for one run. */
export const VALE_MAX_DOCS = 20000;

/**
 * Every documentation file `vale .` reads, relative to the target, in path
 * order. Measured (vale 3.24.0): it walks the whole tree, hidden directories,
 * `build/`, `dist/`, `vendor/`, `.venv/` and a root `reports/` included, and
 * leaves out only `node_modules` (at any depth) and `.git`. This list is the
 * same set, so a run by name covers what the run of the tree would have. (The
 * scan's file inventory is NOT that set: it leaves out those directories.)
 * `-print0`: a name is never split, whatever characters it holds.
 */
async function listDocs(target: string): Promise<{ files: string[]; truncated: boolean }> {
  const { stdout } = await execArgvTolerant('vale', 'find',
    [target, '-type', 'f', '(', ...DOC_EXTENSIONS.flatMap((e, i) => [...(i ? ['-o'] : []), '-name', `*${e}`]), ')',
      '-not', '-path', '*/node_modules/*', '-not', '-path', '*/.git/*', '-print0'],
    { timeout: 30000, maxBuffer: 20 * 1024 * 1024 },
  );
  const prefix = `${target}/`;
  const files = stdout.split(stdout.includes('\0') ? '\0' : '\n')
    .filter((p) => p.startsWith(prefix) && DOC_EXTENSIONS.includes(path.extname(p).toLowerCase()))
    .map((p) => p.slice(prefix.length))
    .filter((p) => p !== '' && !p.split('/').includes('..'))
    .sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  return { files: files.slice(0, VALE_MAX_DOCS), truncated: files.length > VALE_MAX_DOCS };
}

/**
 * The repository's own `.vale.ini`, only when it is a regular file in the
 * target. A symlink (dangling or not) is never followed: the adapter used to
 * `echo ... > /scan-target/.vale.ini` when `existsSync` said no file was there,
 * and `existsSync` is false for a dangling symlink, so a committed
 * `.vale.ini -> /somewhere/outside` made the scanner create that file.
 */
function repoValeConfig(target: string): string | null {
  const p = path.join(target, '.vale.ini');
  const st = lstatSync(p, { throwIfNoEntry: false });
  return st?.isFile() ? p : null;
}

/** The vocabulary name the run's own config gives the repository's accepted words. */
const VALE_REPO_VOCAB = 'RepoVocabulary';
/** The most bytes read of the repository's .vale.ini, and of each accept.txt. */
export const VALE_MAX_VOCAB_BYTES = 256 * 1024;
/** The most vocabularies read from one `Vocab =` line. */
const VALE_MAX_VOCABS = 20;

/** What was read of the repository's Vale vocabulary. */
export interface RepoVocabulary {
  /** The accept.txt files read, target-relative. */
  files: string[];
  /** Their lines, as written (blank lines dropped); vale reads each as a case-sensitive pattern. */
  entries: string[];
  /** Why a vocabulary the .vale.ini names was not read (adapter text naming validated names only). */
  notLoaded: string[];
}

/** `rel` (target-relative, forward slashes) when every component of it is a real directory in `target`, and the last a real directory or a regular file of at most VALE_MAX_VOCAB_BYTES: no symlink, nothing outside. */
function realInTarget(target: string, rel: string, last: 'dir' | 'file'): boolean {
  const parts = rel.split('/');
  for (let i = 0; i < parts.length; i++) {
    let st;
    try { st = lstatSync(path.join(target, ...parts.slice(0, i + 1)), { throwIfNoEntry: false }); } catch { return false; }
    if (!st) return false;
    if (i < parts.length - 1 || last === 'dir') { if (!st.isDirectory()) return false; } else if (!st.isFile() || st.size > VALE_MAX_VOCAB_BYTES) return false;
  }
  return true;
}

/**
 * The words the repository's own Vale vocabulary accepts, for the run's own config (used when the
 * repository's .vale.ini is not: see runValeIn). Vale's standard layout: the .vale.ini sets
 * `StylesPath = <dir>` and `Vocab = <name>[, <name>...]`, and each vocabulary's accepted words are
 * `<StylesPath>/config/vocabularies/<name>/accept.txt`, one per line.
 *
 * Only those two keys of the .vale.ini's top section are read, as text, and only accept.txt is
 * copied. Nothing else of the repository's config reaches vale: not its Transform (an XSLT
 * stylesheet vale runs through xsltproc), its styles and scripted rules, its file patterns, its
 * Packages (which `vale sync` downloads), nor reject.txt (which adds alerts). A StylesPath that is absolute
 * or leaves the target, a vocabulary name other than letters, digits, `.`, `_`, `-`, and any
 * symlink on the way are not read. Never throws: what cannot be read is named in `notLoaded`. Null
 * when the repository has no .vale.ini or it names no Vocab.
 */
export function repoValeVocabulary(target: string): RepoVocabulary | null {
  const ini = repoValeConfig(target);
  if (!ini || !realInTarget(target, '.vale.ini', 'file')) return null;
  const read = (p: string): string | null => { try { return readFileSync(p, 'utf8'); } catch { return null; } };
  const text = read(ini);
  if (text === null) return { files: [], entries: [], notLoaded: ['the .vale.ini could not be read'] };
  const core = text.split(/\r?\n/);
  const end = core.findIndex((l) => l.trim().startsWith('['));
  const keys = new Map<string, string>();
  for (const line of end < 0 ? core : core.slice(0, end)) {
    const m = /^\s*(StylesPath|Vocab)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) keys.set(m[1], m[2].replace(/^(["'])(.*)\1$/, '$2'));
  }
  const vocab = keys.get('Vocab');
  if (vocab === undefined || vocab === '') return null;
  const result: RepoVocabulary = { files: [], entries: [], notLoaded: [] };
  const rawStyles = keys.get('StylesPath') ?? '';
  const styles = path.posix.normalize(rawStyles.replace(/\\/g, '/')).replace(/\/+$/, '');
  if (rawStyles === '' || path.posix.isAbsolute(styles) || /^[A-Za-z]:/.test(styles) || styles.split('/').includes('..') || styles.includes('\0')) {
    result.notLoaded.push('the .vale.ini names no StylesPath that is a relative path inside the repository');
    return result;
  }
  const names = vocab.split(',').map((n) => n.trim()).filter(Boolean);
  for (const name of names.slice(0, VALE_MAX_VOCABS)) {
    if (!/^[A-Za-z0-9._-]+$/.test(name) || name === '.' || name === '..') {
      result.notLoaded.push('a Vocab name with characters other than letters, digits, ".", "_" and "-"');
      continue;
    }
    const rel = `${styles === '.' ? '' : `${styles}/`}config/vocabularies/${name}/accept.txt`;
    if (!realInTarget(target, rel, 'file')) {
      result.notLoaded.push(`${rel}: not a regular file of at most ${VALE_MAX_VOCAB_BYTES} bytes inside the repository (missing, a symlink, or under one)`);
      continue;
    }
    const words = read(path.join(target, rel));
    if (words === null) { result.notLoaded.push(`${rel}: could not be read`); continue; }
    result.files.push(rel);
    result.entries.push(...words.split(/\r?\n/).filter((l) => l.trim() !== ''));
  }
  if (names.length > VALE_MAX_VOCABS) result.notLoaded.push(`the ${names.length - VALE_MAX_VOCABS} Vocab name(s) past the first ${VALE_MAX_VOCABS}`);
  return result;
}

/** Files named to vale in one run when it is given files instead of the tree. */
const VALE_BATCH = 200;
/** Files vale cannot parse that are set aside one by one; past this the rest is reported as not checked. */
const VALE_MAX_UNPARSEABLE = 50;

/** vale's error object (`{"Code":"E201","Text":...,"Path":...,"Line":...}`), from stderr or stdout. */
interface ValeError { code: string; text: string; path: string; line: number | null }

function parseValeError(text: string): ValeError | null {
  try {
    const e = JSON.parse(text.trim()) as { Code?: unknown; Text?: unknown; Path?: unknown; Line?: unknown };
    if (!e || typeof e !== 'object' || !nonEmpty(e.Code) || typeof e.Text !== 'string') return null;
    return { code: String(e.Code), text: e.Text, path: typeof e.Path === 'string' ? e.Path : '', line: typeof e.Line === 'number' && e.Line > 0 ? e.Line : null };
  } catch {
    return null;
  }
}

/** A path as vale printed it (relative to the target, `./`-prefixed, or absolute), relative to the target. */
function relToTarget(target: string, p: string): string {
  return path.relative(target, path.resolve(target, p));
}

/** A file vale could not parse: what it said, and whether its prose was still linted line by line. */
interface UnparseableFile { file: string; error: ValeError; checkedLineByLine: boolean }

interface IsolatedRun {
  report: ValeOutput;
  unparseable: UnparseableFile[];
  /** Documentation files never given to vale because VALE_MAX_UNPARSEABLE was reached. */
  notReached: string[];
}

/**
 * One file vale cannot parse (measured, vale 3.24.0: Markdown whose YAML front
 * matter is not valid YAML, E201) makes `vale .` print no report for ANY file.
 * This lints the documentation around such files: the files are given to vale
 * by name (argv, `./`-prefixed, no glob), a file vale names in its error is
 * set aside and the batch is run again, and each file set aside is linted with
 * `--ignore-syntax` (line by line, without its markup structure) so its prose
 * is still checked. `docs` is every file the run of the tree would have read
 * (listDocs), so the run by name covers the same files. Returns null when the
 * error cannot be tied to one of them: the run then fails as it did.
 */
async function lintAroundUnparseable(target: string, baseArgs: readonly string[], first: ValeError, docs: readonly string[]): Promise<IsolatedRun | null> {
  if (!first.path || !docs.includes(relToTarget(target, first.path))) return null;

  const run = (inputs: readonly string[]) => execArgvTolerant('vale', 'vale', [...baseArgs, ...inputs], { cwd: target, maxBuffer: 10 * 1024 * 1024, timeout: 60000 });
  const readReport = (stdout: string): ValeOutput | null => {
    try {
      const parsed = JSON.parse(stdout.trim()) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parseValeError(stdout)) return null;
      return Object.values(parsed).every((v) => Array.isArray(v)) ? parsed as ValeOutput : null;
    } catch {
      return null;
    }
  };

  const report: ValeOutput = {};
  const setAside = new Map<string, ValeError>([[relToTarget(target, first.path), first]]);
  const notReached: string[] = [];
  const pending = docs.filter((d) => !setAside.has(d));
  for (let i = 0; i < pending.length; i += VALE_BATCH) {
    let batch = pending.slice(i, i + VALE_BATCH);
    while (batch.length > 0) {
      const { stdout, stderr } = await run(batch.map((f) => `./${f}`));
      const ok = readReport(stdout);
      if (ok) { Object.assign(report, ok); break; }
      const error = parseValeError(stderr || '') ?? parseValeError(stdout);
      const bad = error?.path ? relToTarget(target, error.path) : '';
      // Not an error about one of these files: nothing more can be set aside.
      if (!error || !batch.includes(bad)) return null;
      // The limit of files set aside: this batch (it has no report) and every later one were not checked.
      if (setAside.size >= VALE_MAX_UNPARSEABLE) { notReached.push(...batch, ...pending.slice(i + VALE_BATCH)); i = pending.length; break; }
      setAside.set(bad, error);
      batch = batch.filter((f) => f !== bad);
    }
  }

  const unparseable: UnparseableFile[] = [];
  for (const [file, error] of setAside) {
    const { stdout } = await run(['--ignore-syntax', `./${file}`]);
    const ok = readReport(stdout);
    if (ok) Object.assign(report, ok);
    unparseable.push({ file, error, checkedLineByLine: ok !== null });
  }
  return { report, unparseable, notReached };
}

export async function runVale(_jobData: ScanJobData): Promise<ScannerResult> {
  // Nothing is written into the scanned tree: the default config goes in a
  // private temp dir (0700, removed afterwards) and is passed with --config.
  return withScanTempDir('vale', (configDir) => runValeIn(SCAN_TARGET, configDir));
}

/** Exported for the symlink test, which runs against a real temporary target. */
export async function runValeIn(target: string, configDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // The documentation files, at any depth (the old `-maxdepth 4` gate
    // skipped a project whose docs are deeper, though vale reads them).
    const listed = await listDocs(target);

    if (listed.files.length === 0) {
      return {
        scanner: 'vale',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No documentation files (.md, .rst, .adoc) found',
        skipReason: 'no_matching_files',
        skipHint: 'No Markdown/RST/AsciiDoc files found',
      };
    }

    // The repository's own config only with the operator opt-in, and only when
    // it is a real file; otherwise the default, written outside the target
    // (`wx`: never through an existing path). A repository .vale.ini is code,
    // not just style: its `Transform` names an XSLT stylesheet that vale runs
    // through xsltproc, and EXSLT's `exsl:document` writes any file the
    // scanner user can (measured in the default image: a repository
    // stylesheet wrote /tmp/VALE-XSLT-MARKER). Its StylesPath also points vale
    // at the repository's own scripted rules. `--no-global` keeps a global
    // vale config out too.
    const repoConfig = repoCodeAllowed() ? repoValeConfig(target) : null;
    const repoConfigIgnored = !repoConfig && repoValeConfig(target) !== null;
    // With the default config vale is given only the formats it can read here;
    // the files of a format it cannot read are counted and named as not
    // checked instead of stopping the run for every file.
    const formats = valeFormats();
    const unreadable = formats.unsupported
      .map((u) => ({ ...u, files: repoConfig ? [] : listed.files.filter((f) => path.extname(f).toLowerCase() === u.ext) }))
      .filter((u) => u.files.length > 0);
    const unreadableExts = unreadable.map((u) => u.ext);
    const docs = listed.files.filter((f) => !unreadableExts.includes(path.extname(f).toLowerCase()));
    const unreadableText = unreadable
      .map((u) => `${u.files.length} ${u.ext} file(s) (${u.files.slice(0, 3).join(', ')}${u.files.length > 3 ? ', ...' : ''}): ${u.needs}, which vale needs to read ${u.ext}, is not installed in this scanner image`)
      .join('; ');
    if (docs.length === 0) {
      return {
        scanner: 'vale',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `Documentation was NOT checked: ${unreadableText}. No Markdown file was found.`,
        findings: [],
        duration: Date.now() - startTime,
      };
    }
    let configPath = repoConfig;
    // With the run's own config, the repository's vocabulary (accepted words only) is copied into
    // the run's temp dir; with the repository's own config vale reads it there itself.
    const vocabulary = repoConfig ? null : repoValeVocabulary(target);
    let loadedVocab = vocabulary && vocabulary.files.length > 0 ? vocabulary : null;
    const ownExts = DOC_EXTENSIONS.filter((e) => !unreadableExts.includes(e));
    if (!configPath) {
      configPath = path.join(configDir, 'vale.ini');
      let stylesPath: string | null = null;
      if (loadedVocab) {
        stylesPath = path.join(configDir, 'styles');
        const vocabDir = path.join(stylesPath, 'config', 'vocabularies', VALE_REPO_VOCAB);
        mkdirSync(vocabDir, { recursive: true, mode: 0o700 });
        writeFileSync(path.join(vocabDir, 'accept.txt'), loadedVocab.entries.map((e) => `${e}\n`).join(''), { flag: 'wx', mode: 0o600 });
      }
      writeFileSync(configPath, valeDefaultConfig(ownExts, stylesPath), { flag: 'wx', mode: 0o600 });
    }

    // Run Vale with JSON output (exit 1 when there are alerts).
    // stderr is kept: vale writes its error object (`{"Code":"E100",...}`) there.
    let baseArgs = ['--no-global', '--output', 'JSON', '--config', configPath];
    const runTree = () => execArgvTolerant('vale',
      'vale',
      [...baseArgs, '.'],
      { cwd: target, maxBuffer: 10 * 1024 * 1024, timeout: 60000 },
    );
    let whole = await runTree();
    // vale reads each vocabulary line as a pattern, and one it cannot compile stops it for every
    // file (measured, vale 3.26.0, an accept.txt line `foo(`: no report, exit 2, E100 "error
    // parsing regexp: missing closing )"). The run is repeated without the vocabulary, and says so.
    const vocabError = loadedVocab && (!whole.stdout.trim() || whole.stdout.trim() === 'null') ? parseValeError(whole.stderr || '') : null;
    if (loadedVocab && vocabError && /error parsing regexp/i.test(vocabError.text)) {
      // The same object as `vocabulary`: the reason reaches the result's configuration text.
      loadedVocab.notLoaded.push(`vale could not read its entries as patterns (${vocabError.code}: ${vocabError.text}); the documentation was checked without it`);
      loadedVocab = null;
      configPath = path.join(configDir, 'vale-no-vocabulary.ini');
      writeFileSync(configPath, valeDefaultConfig(ownExts), { flag: 'wx', mode: 0o600 });
      baseArgs = ['--no-global', '--output', 'JSON', '--config', configPath];
      whole = await runTree();
    }
    const vocabularyNotLoaded = vocabulary?.notLoaded.length
      ? `; the project's Vale vocabulary was NOT fully loaded: ${scrubDiagnostic(vocabulary.notLoaded.join('; '), 600)}`
      : '';
    let stdout = whole.stdout;
    const stderr = whole.stderr;

    // No report, and vale names a documentation file it cannot parse: lint
    // around that file instead of losing the whole run to it.
    let isolated: IsolatedRun | null = null;
    if (!stdout.trim() || stdout.trim() === 'null') {
      const first = parseValeError(stderr || '');
      if (first) isolated = await lintAroundUnparseable(target, baseArgs, first, docs);
      if (isolated) stdout = JSON.stringify(isolated.report);
    }
    const unparseable = isolated?.unparseable ?? [];
    const notLinted = unparseable.filter((u) => !u.checkedLineByLine).map((u) => u.file);
    const notReached = isolated?.notReached ?? [];
    // What the run by name could not be shown to cover as the run of the tree would have.
    const scopeUnknown = isolated !== null && (listed.truncated || repoConfig !== null);
    // Files whose prose vale never read: the result is incomplete for them.
    const gaps = [
      notLinted.length ? `${notLinted.length} file(s) vale could not parse even line by line (${notLinted.slice(0, 5).join(', ')}: ${unparseable.find((u) => !u.checkedLineByLine)?.error.code}: ${scrubDiagnostic(String(unparseable.find((u) => !u.checkedLineByLine)?.error.text), 200)})` : '',
      notReached.length ? `${notReached.length} file(s) not reached after ${VALE_MAX_UNPARSEABLE} unparseable files were set aside (${notReached.slice(0, 5).join(', ')}${notReached.length > 5 ? ', ...' : ''})` : '',
      unreadableText,
      isolated !== null && listed.truncated ? `the documentation files past the first ${VALE_MAX_DOCS} (after a file vale could not parse, the files are checked by name, and only that many are listed)` : '',
      isolated !== null && repoConfig !== null ? `any file of a format other than ${DOC_EXTENSIONS.join(', ')} that the project's .vale.ini has vale check (after a file vale could not parse, only files of those formats are checked by name)` : '',
    ].filter(Boolean);
    const incomplete = gaps.length > 0 || scopeUnknown
      ? {
          skipped: true,
          skipReason: 'analysis_incomplete' as const,
          skipHint: `Documentation was NOT checked for ${gaps.join(' and ')}; the findings shown cover the other files.`,
        }
      : {};
    /** vale's own parse error for each file set aside, as a finding on that file. */
    const parseFindings: NormalizedFinding[] = unparseable.map((u) => ({
      ruleId: `VALE-${u.error.code.toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
      severity: 'low',
      title: `Documentation: vale cannot parse this file (${u.error.code})`,
      description: `vale could not parse this file and stops on it: ${u.error.text.slice(0, 500)}. `
        + 'For Markdown this is usually YAML front matter that is not valid YAML (for example an unquoted value containing ": "). '
        + (u.checkedLineByLine
          ? 'Its prose was checked line by line instead, without its markup structure.'
          : 'Its prose was NOT checked.'),
      filePath: u.file,
      lineNumber: u.error.line,
      columnNumber: null,
      codeSnippet: null,
      cweId: null,
      owaspCategory: null,
      fixAvailable: true,
      fixDescription: 'Make the front matter valid YAML (quote values that contain ": " or start with a special character), or remove it.',
      metadata: { check: u.error.code, valeSeverity: 'error', checkedLineByLine: u.checkedLineByLine },
    }));

    // vale 3 prints `{}` for prose with no alerts; when it cannot run (no
    // config, a missing style) it prints nothing on stdout and a
    // `{"Code":"E100","Text":...}` object on stderr, exit 2 (both measured in
    // the scanner image). Empty output means vale did not check anything.
    if (!stdout.trim() || stdout.trim() === 'null') {
      let said = (stderr || '').trim();
      try {
        const e = JSON.parse(said) as { Code?: unknown; Text?: unknown };
        if (typeof e?.Text === 'string') said = `${String(e.Code ?? '')}: ${e.Text}`;
      } catch { /* not vale's error object: keep the text */ }
      return {
        scanner: 'vale',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'vale printed no report, so the documentation was NOT checked (it prints {} when there are no alerts). '
          + `vale said: ${scrubDiagnostic(said.split('\n').slice(0, 3).join(' | '), 300) || '(nothing)'}`,
      };
    }
    if (stdout.trim() === '{}' && unparseable.length === 0 && gaps.length === 0) {
      return {
        scanner: 'vale',
        success: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No issues found (vale printed {})',
      };
    }

    let valeResults: ValeOutput;
    try {
      valeResults = JSON.parse(stdout.trim());
    } catch {
      logger.warn('Failed to parse Vale JSON output');
      return {
        scanner: 'vale',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'Failed to parse Vale JSON output — vale may have produced non-JSON error output',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    // vale's own error object, or anything that is not a map of file -> alerts.
    const errorObject = valeResults as unknown as { Code?: unknown; Text?: unknown };
    if (valeResults && typeof valeResults === 'object' && !Array.isArray(valeResults)
      && nonEmpty(errorObject.Code) && typeof errorObject.Text === 'string') {
      return {
        scanner: 'vale',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `vale reported an error instead of a result (${String(errorObject.Code)}: ${scrubDiagnostic(errorObject.Text, 300)}), so the documentation was NOT checked`,
        rawOutput: stdout.slice(0, 5000),
      };
    }
    if (!valeResults || typeof valeResults !== 'object' || Array.isArray(valeResults)
      || Object.values(valeResults).some((v) => !Array.isArray(v))) {
      return {
        scanner: 'vale',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'vale output is not a map of files to alert lists, so the result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    let totalAlerts = 0;
    let droppedAlerts = 0;
    const filesWithIssues = Object.keys(valeResults);

    for (const filePath of filesWithIssues) {
      const alerts = valeResults[filePath];
      if (!Array.isArray(alerts)) continue;

      for (const alert of alerts) {
        if (!isRealValeAlert(alert)) { droppedAlerts++; continue; }
        totalAlerts++;
        if (findings.length >= VALE_MAX_FINDINGS) continue;

        const cleanPath = filePath.replace(`${target}/`, '').replace(/^\.?\//, '');
        const checkName = alert.Check;

        findings.push({
          ruleId: `VALE-${checkName.toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
          severity: alertSeverity(alert),
          title: `Documentation: ${alert.Message}`,
          description: `${alert.Message}${alert.Description ? `\n\n${alert.Description}` : ''}${alert.Link ? `\n\nReference: ${alert.Link}` : ''}`,
          filePath: cleanPath || null,
          lineNumber: alert.Line || null,
          columnNumber: alert.Span ? alert.Span[0] : null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: !!alert.Action?.Name,
          fixDescription: alert.Action?.Name
            ? `Apply action "${alert.Action.Name}"${alert.Action.Params?.length ? ` with params: ${alert.Action.Params.join(', ')}` : ''}`
            : null,
          metadata: {
            check: alert.Check,
            valeSeverity: alert.Severity,
            span: alert.Span,
          },
        });
      }
    }

    if (droppedAlerts > 0 && totalAlerts === 0) {
      return {
        scanner: 'vale',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `vale output had ${droppedAlerts} alert(s) but none named a check and a message, so the result cannot be read`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    const alertsKept = findings.length;
    findings.push(...parseFindings);
    logger.info({ findingsCount: findings.length, totalAlerts, droppedAlerts, filesScanned: filesWithIssues.length, unparseable: unparseable.length }, 'Vale scan completed');

    return {
      scanner: 'vale',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'vale.result-cap',
            what: `vale alerts past the first ${VALE_MAX_FINDINGS}: vale reported ${totalAlerts}, the first ${VALE_MAX_FINDINGS} became findings.`,
            why: 'Bounds the findings one prose linter adds to a scan.',
            source: `the adapter: VALE_MAX_FINDINGS (${VALE_MAX_FINDINGS}) in backend/src/services/scanners/vale.ts`,
          }, totalAlerts, alertsKept),
          loadedVocab
            ? leftOutCounted({
                rule: 'vale.repo-vocabulary',
                what: `Words the repository's own Vale vocabulary accepts are not reported as misspellings (${scrubDiagnostic(loadedVocab.files.join(', '), 600)}, named by Vocab in its .vale.ini). The count is of the entries those files list, not of the alerts they kept out of this scan.`,
                countKind: 'upper-bound',
                why: 'A project\'s accepted words (product names, terms of its domain) are not misspellings; Vale reads them from the same files.',
                source: 'the adapter (vale.ts, repoValeVocabulary): StylesPath and Vocab of the repository\'s .vale.ini, <StylesPath>/config/vocabularies/<name>/accept.txt copied into the run\'s own config',
              }, loadedVocab.entries.length, 'vocabulary entries', loadedVocab.files)
            : null,
          repoConfigIgnored
            ? leftOutCounted({
                rule: 'vale.repo-config-not-loaded',
                what: `The repository's own .vale.ini, with the styles, ${loadedVocab ? 'reject lists' : 'vocabularies'} and file patterns it sets, is not used: vale runs with the default Vale style${loadedVocab ? ' and only the accepted words of the vocabulary it names (vale.repo-vocabulary)' : ''}.`,
                why: 'A .vale.ini can name an XSLT transform and scripted rules, which run as code; without the operator opt-in to run repository code it is not loaded.',
                source: `the adapter: \`--config\` naming a config of the run's own unless ${REPO_CODE_OPT_IN}=1`,
              }, 1, 'files', ['.vale.ini'])
            : null,
        ),
        // C1 (CISO review 2026-08-15). `filesAnalyzed: filesWithIssues.length` was
        // here, and it is NOT a count of files analyzed — it is a count of files
        // WITH ISSUES. On clean prose it is 0, `applyFileInventoryCounts` then marks
        // that 0 `coverageSource: 'scanner'`, and REQ-SB-061 reads it as an analyzer
        // that read NOTHING. A perfect result voted for a hard FAIL.
        //
        // Vale never computes how many files it read, so the honest evidence is NO
        // COUNT. Absent means not measured (NFR-SB-C005) — a different fact from
        // zero, and the only one supportable here. The real quantity survives in
        // `rulesEvaluated` and `scanScope`, which is where it always belonged.
        rulesEvaluated: totalAlerts,
        checksPerformed: [
          'Prose style and consistency checks',
          'Spelling and grammar validation',
          'Documentation standard enforcement',
          'Readability analysis',
        ],
        scanScope: `Documentation quality analysis — ${filesWithIssues.length} files, ${totalAlerts} alerts found`,
        configuration: (repoConfig
          ? 'Project .vale.ini'
          : `Default Vale style (BasedOnStyles = Vale), passed with --config from outside the target${repoConfigIgnored ? `; the project's .vale.ini was not used (it can name an XSLT transform and scripted rules, which run as code; set ${REPO_CODE_OPT_IN}=1 to use it)` : ''}${loadedVocab ? `; the project's accepted words were used (${loadedVocab.entries.length} entries from ${scrubDiagnostic(loadedVocab.files.join(', '), 600)})` : ''}${vocabularyNotLoaded}`)
          + (unparseable.length ? `; ${unparseable.length} file(s) vale could not parse were set aside, ${unparseable.length - notLinted.length} of them checked line by line (--ignore-syntax): ${unparseable.slice(0, 5).map((u) => u.file).join(', ')}` : ''),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Vale scan failed');
    return {
      scanner: 'vale',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
