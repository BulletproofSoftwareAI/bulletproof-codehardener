import { existsSync, readFileSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { findExcludeArgv } from './scan-exclusions.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgvTolerant } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-gitleaks');

const SCAN_TARGET = '/scan-target';
const SHIPPED_CONFIG = '/configs/gitleaks.toml';
const GITLEAKS_MAX_BUFFER = 50 * 1024 * 1024;

/**
 * The config gitleaks runs with when the shipped one is not mounted: its built-in rules and nothing else.
 *
 * Given no config, gitleaks loads `<source>/.gitleaks.toml`, the scanned repository's own file, so the
 * repository chose which secrets were looked for. Measured 2026-11-15, gitleaks 8.30.1 in the scanner
 * image, on a checkout whose .gitleaks.toml allowlists `^src/` (11 fake tokens under src/): no config ->
 * "using existing gitleaks config /scan-target/.gitleaks.toml", 0 findings under src/; with
 * GITLEAKS_CONFIG_TOML set to this text -> "using gitleaks config from GITLEAKS_CONFIG_TOML env var
 * content", all 11. The variable comes after --config and before the repository's file in gitleaks'
 * order of precedence.
 */
export const GITLEAKS_BUILTIN_ONLY_CONFIG = '[extend]\nuseDefault = true\n';

/**
 * gitleaks 8.30.1's own global allowlist `paths` (its embedded default config, read from the binary in the
 * scanner image on 2026-11-15). `[extend] useDefault = true` keeps it in force: measured the same day, the
 * shipped config with its own [allowlist] removed still did not report a fake token in
 * `node_modules/pkg/i.js`, `go.sum`, `package-lock.json`, `img.svg` or `src/gitleaks.toml`, and did report
 * the same token everywhere else. It cannot be switched off without switching off the built-in rules, so
 * what it leaves out is counted against the scan's file listing, not reported as findings.
 */
export const GITLEAKS_BUILTIN_ALLOWLIST_PATHS: readonly string[] = Object.freeze([
  'gitleaks\\.toml',
  '(?i)\\.(?:bmp|gif|jpe?g|png|svg|tiff?)$',
  '(?i)\\.(?:eot|[ot]tf|woff2?)$',
  '(?i)\\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$',
  'go\\.(?:mod|sum|work(?:\\.sum)?)$',
  '(?:^|/)vendor/modules\\.txt$',
  '(?:^|/)vendor/(?:github\\.com|golang\\.org/x|google\\.golang\\.org|gopkg\\.in|istio\\.io|k8s\\.io|sigs\\.k8s\\.io)(?:/.*)?$',
  '(?:^|/)gradlew(?:\\.bat)?$',
  '(?:^|/)gradle\\.lockfile$',
  '(?:^|/)mvnw(?:\\.cmd)?$',
  '(?:^|/)\\.mvn/wrapper/MavenWrapperDownloader\\.java$',
  '(?:^|/)node_modules(?:/.*)?$',
  '(?:^|/)(?:deno\\.lock|npm-shrinkwrap\\.json|package-lock\\.json|pnpm-lock\\.yaml|yarn\\.lock)$',
  '(?:^|/)bower_components(?:/.*)?$',
  '(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\\.min)?\\.js(?:\\.map)?$',
  '(?:^|/)javascript\\.json$',
  '(?:^|/)(?:Pipfile|poetry)\\.lock$',
  '(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$',
  '(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\\.\\d{1,2})+|python/[23](?:\\.\\d{1,2})+/lib(?:64)?)(?:/.*)?$',
  '(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\\.dist-info(?:/.+)?$',
  '(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$',
  '\\.gem$',
  'verification-metadata\\.xml',
  'Database.refactorlog',
  '(?:^|/)\\.git$',
]);

/**
 * A gitleaks (Go RE2) pattern as a JavaScript RegExp, or null when it does not translate. Only a leading
 * `(?i)` is rewritten (to the `i` flag); a pattern using any other Go-only syntax is null.
 */
export function goPattern(src: string): RegExp | null {
  const insensitive = src.startsWith('(?i)');
  try {
    return new RegExp(insensitive ? src.slice(4) : src, insensitive ? 'i' : '');
  } catch {
    return null;
  }
}

/** A top-level table header (`[name]`, `[[name]]`), optionally followed by a comment. */
const TABLE_HEADER = /^\s*\[\[?\s*([A-Za-z0-9_.-]+)\s*\]\]?\s*(?:#.*)?$/;
/** The tables that are gitleaks' global allowlist (`[allowlist]`, and `[[allowlists]]` since 8.25). */
const GLOBAL_ALLOWLIST_TABLES: ReadonlySet<string> = new Set(['allowlist', 'allowlists']);

/**
 * A gitleaks config split into its global allowlist tables and everything else, or null when it has none.
 * A rule's own allowlist (`[rules.allowlist]`, `[[rules.allowlists]]`) stays with the rest.
 */
export function splitGlobalAllowlist(toml: string): { rest: string; allowlist: string } | null {
  const rest: string[] = [];
  const allow: string[] = [];
  let inAllow = false;
  let found = false;
  for (const line of toml.split('\n')) {
    const header = TABLE_HEADER.exec(line);
    if (header) {
      inAllow = GLOBAL_ALLOWLIST_TABLES.has(header[1]);
      found ||= inAllow;
    }
    (inAllow ? allow : rest).push(line);
  }
  return found ? { rest: rest.join('\n'), allowlist: allow.join('\n') } : null;
}

/** Every string of every `key = [ ... ]` array in `text` (TOML literal, multi-line literal and basic strings). */
export function tomlStringArrays(text: string, key: string): string[] {
  const out: string[] = [];
  const start = new RegExp(`^\\s*${key}\\s*=\\s*\\[`, 'gm');
  for (let m = start.exec(text); m; m = start.exec(text)) {
    let i = m.index + m[0].length;
    while (i < text.length && text[i] !== ']') {
      if (text[i] === '#') {
        const nl = text.indexOf('\n', i);
        i = nl < 0 ? text.length : nl + 1;
      } else if (text.startsWith("'''", i)) {
        const end = text.indexOf("'''", i + 3);
        if (end < 0) break;
        out.push(text.slice(i + 3, end).replace(/^\n/, ''));
        i = end + 3;
      } else if (text[i] === "'") {
        const end = text.indexOf("'", i + 1);
        if (end < 0) break;
        out.push(text.slice(i + 1, end));
        i = end + 1;
      } else if (text[i] === '"') {
        let j = i + 1;
        while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
        try { out.push(JSON.parse(text.slice(i, j + 1)) as string); } catch { out.push(text.slice(i + 1, j)); }
        i = j + 1;
      } else {
        i++;
      }
    }
    start.lastIndex = i;
  }
  return out;
}

interface GitleaksResult {
  Description: string;
  StartLine: number;
  EndLine: number;
  StartColumn: number;
  EndColumn: number;
  Match: string;
  Secret: string;
  File: string;
  Commit: string;
  Entropy: number;
  Author: string;
  Email: string;
  Date: string;
  Message: string;
  Tags: string[];
  RuleID: string;
  Fingerprint: string;
}

function getSeverity(ruleId: string): Severity {
  const critical = ['aws-access-key', 'aws-secret-key', 'github-token', 'private-key'];
  const high = ['api-key', 'password', 'secret', 'token', 'credential'];

  const ruleLower = ruleId.toLowerCase();
  if (critical.some(k => ruleLower.includes(k))) return 'critical';
  if (high.some(k => ruleLower.includes(k))) return 'high';
  return 'medium';
}

/** The last non-empty line of a tool's stderr, without ANSI colour codes, at most 300 characters. */
function lastLine(stderr: string): string {
  // eslint-disable-next-line no-control-regex
  const lines = stderr.replace(/\u001b\[[0-9;]*m/g, '').split('\n').map(l => l.trim()).filter(Boolean);
  return scrubDiagnostic(lines[lines.length - 1] ?? '', 300);
}

/**
 * The options of the `git log -p -U0` gitleaks runs itself (gitleaks splits `--log-opts` at spaces).
 *
 * `git log -p` runs a diff driver's `textconv` program by default. The driver is chosen by the
 * repository's .gitattributes and defined in its .git/config (`diff.<driver>.textconv`), so on a scan
 * target that carries its own .git/config, gitleaks' git started a program of the repository's choosing.
 * Measured 2026-11-14 with gitleaks 8.30.1 and git 2.52.1 in the scanner image, on a checkout whose
 * textconv only creates a marker file: `gitleaks detect` with no --log-opts, and with `--log-opts=--all`
 * (what this adapter passed for the deep profiles): the program ran. With these options: it did not, and
 * the same commits were scanned. The driver's NAME is the repository's, so the chokepoint's forced git
 * configuration cannot switch it off; the option can.
 *
 * `--no-ext-diff` and `--no-show-signature` are git's defaults for `log`, stated so that no
 * configuration of the checkout changes them. `--full-history --all` is what gitleaks adds when it is
 * given no --log-opts (every commit of every ref); giving any option drops gitleaks' own, so they are
 * repeated here. Every profile reads the whole history, as the profiles without --log-opts already did.
 *
 * `--text`: without it `git log -p` prints "Binary files differ" instead of the content of a file it
 * takes for binary, and the repository decides that too: a `.gitattributes` line `a.py -diff` makes any
 * file binary to git. Measured 2026-11-15, gitleaks 8.30.1 in the scanner image: a checkout with
 * `a.py -diff` and the same kind of fake token in a.py and b.py -> only b.py reported; with `--text`
 * both. A token in a file holding NUL bytes: not reported from the history without `--text`, reported
 * with it (and by `--no-git`, which reads files, always).
 */
export const GITLEAKS_LOG_OPTIONS: readonly string[] = Object.freeze(['--no-textconv', '--no-ext-diff', '--no-show-signature', '--text', '--full-history', '--all']);

/**
 * What the evidence says about the history gitleaks read.
 *
 * Until 0.2.2 it always said "Full git history scanned (every commit of every ref)". The product clones
 * a repository with `--depth 1` (scan-target.ts), so on every scan of a repository URL gitleaks read ONE
 * commit, and a secret removed in an earlier commit was not found while the result said the whole
 * history was. Measured 2026-11-15, gitleaks 8.30.1 in the scanner image with this adapter's log options:
 * a 3-commit checkout -> stderr "3 commits scanned."; its depth-1 clone -> "1 commits scanned.", and git
 * keeps a `.git/shallow` file there.
 */
export function historyScope(stderr: string, shallow: boolean): string {
  // eslint-disable-next-line no-control-regex
  const m = /(\d+) commits? scanned/.exec(stderr.replace(/\u001b\[[0-9;]*m/g, ''));
  const read = m ? `${m[1]} commit(s) of the checkout's git history scanned` : 'gitleaks did not say how many commits it scanned';
  return shallow
    ? `${read}. The scan target is a shallow clone (on every profile but deep and full a repository URL is cloned with --depth 1), so commits before it were NOT read: a secret that an earlier commit added and a later one removed is not found; a deep or full scan reads the whole history of the branch`
    : `${read} (every commit of every ref in the checkout)`;
}

/** A path as gitleaks reported it, relative to the scan target (`--no-git` reports absolute paths). */
function targetRelative(file: string): string {
  return file.startsWith(`${SCAN_TARGET}/`) ? file.slice(SCAN_TARGET.length + 1) : file;
}

/** One gitleaks result across the runs of one scan: its fingerprint (commit:file:rule:line) and column. */
const resultKey = (r: GitleaksResult): string => `${r.Fingerprint}:${r.StartColumn}`;

/**
 * Which file a history finding's line is in. In git mode gitleaks reads `git log -p`, so StartLine is the
 * line in the file as the commit it names has it, not in the file the checkout holds today (0.2.2 closure
 * triage, product defect 3: a finding read at its line in today's file showed unrelated text). Said in the
 * description; nothing when gitleaks named no commit (`--no-git` reads the files themselves).
 */
export function historyLineNote(leak: Pick<GitleaksResult, 'Commit' | 'StartLine'>): string {
  if (typeof leak.Commit !== 'string' || !/^[0-9a-f]{7,64}$/i.test(leak.Commit)) return '';
  return scrubDiagnostic(` Found in commit ${leak.Commit.slice(0, 12)}: line ${leak.StartLine} is the line in the file as that commit has it, which can differ from the file in the checkout.`, 300);
}

function toFinding(leak: GitleaksResult): NormalizedFinding {
  // Redact the actual secret
  const redactedSecret = leak.Secret.length > 8
    ? leak.Secret.slice(0, 4) + '****' + leak.Secret.slice(-4)
    : '****';
  return {
    ruleId: leak.RuleID,
    severity: getSeverity(leak.RuleID),
    title: `Secret Detected: ${leak.Description}`,
    description: `A potential secret was found in your codebase. Type: ${leak.Description}. This could lead to credential exposure and unauthorized access.${historyLineNote(leak)}`,
    filePath: targetRelative(leak.File),
    lineNumber: leak.StartLine,
    columnNumber: leak.StartColumn,
    codeSnippet: `Line ${leak.StartLine}: ${leak.Match.replace(leak.Secret, redactedSecret)}`,
    cweId: 'CWE-798',
    owaspCategory: 'A07:2021-Identification and Authentication Failures',
    fixAvailable: true,
    fixDescription: 'Remove the hardcoded secret and use environment variables or a secret management system instead. Rotate the exposed credential immediately.',
    metadata: {
      entropy: leak.Entropy,
      commit: leak.Commit,
      author: leak.Author,
      tags: leak.Tags,
      fingerprint: leak.Fingerprint,
    },
  };
}

/** A gitleaks JSON report, or null with the reason when the run wrote none. */
function parseReport(stdout: string, stderr: string): { results: GitleaksResult[] } | { error: string } {
  if (!stdout.trim()) return { error: `gitleaks wrote no report: ${lastLine(stderr) || 'no output on stderr'}` };
  try {
    const parsed: unknown = JSON.parse(stdout);
    if (!Array.isArray(parsed)) return { error: 'gitleaks\' report is not a JSON array' };
    return { results: parsed as GitleaksResult[] };
  } catch {
    return { error: 'gitleaks\' report is not JSON' };
  }
}

const SHIPPED_SOURCE = 'scanner-configs/gitleaks.toml';

const ALLOWLIST_PATHS = {
  rule: 'gitleaks.allowlist-paths',
  why: 'test, example and documentation files, and vendored or dependency code, often hold made-up or third-party credentials',
  source: `${SHIPPED_SOURCE} [allowlist] paths`,
};
const ALLOWLIST_VALUES = {
  rule: 'gitleaks.allowlist-values',
  why: 'the value looks like a placeholder (EXAMPLE, PLACEHOLDER, CHANGEME, a test/fake/mock key, a run of 0, x, _ or .)',
  source: `${SHIPPED_SOURCE} [allowlist] regexes`,
};
/** Used when a path pattern of the mounted config does not translate, so paths and values cannot be told apart. */
const ALLOWLIST_ANY = {
  rule: 'gitleaks.allowlist',
  why: 'the config\'s global allowlist sets it aside by its path or its value',
  source: `${SHIPPED_SOURCE} [allowlist]`,
};
const INLINE_ALLOW = {
  rule: 'gitleaks.inline-allow',
  why: 'the line carries a `gitleaks:allow` comment: the repository\'s author marked it as not a secret',
  source: 'gitleaks\' own default: a line with a `gitleaks:allow` comment is not reported (counted by a second run with --ignore-gitleaks-allow)',
};

export async function runGitleaks(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    const shipped = existsSync(SHIPPED_CONFIG);
    // Never the repository's own .gitleaks.toml (see GITLEAKS_BUILTIN_ONLY_CONFIG).
    const configArgs = shipped ? [`--config=${SHIPPED_CONFIG}`] : [];
    const configEnv = shipped ? undefined : { GITLEAKS_CONFIG_TOML: GITLEAKS_BUILTIN_ONLY_CONFIG };
    // gitleaks reads the history by running `git log -p -U0 <log options>` itself (GITLEAKS_LOG_OPTIONS).
    // A target that is not a git checkout (a directory scanned without a repository URL) has no history:
    // without `--no-git` gitleaks then read nothing and found nothing. Measured 2026-11-15, gitleaks
    // 8.30.1, a directory of 35 fake tokens without .git: "[git] fatal: not a git repository",
    // "0 commits scanned", exit 0, report `[]`; with `--no-git`: 11 findings, the same as its git
    // checkout. That empty report was a clean result.
    const gitMode = existsSync(`${SCAN_TARGET}/.git`);
    const modeArgs = gitMode ? [`--log-opts=${GITLEAKS_LOG_OPTIONS.join(' ')}`] : ['--no-git'];
    // `--report-path -` is gitleaks' own "write the report to stdout". It must not be
    // `/dev/stdout`: Node hands a spawned tool a SOCKET for stdout, and opening
    // /dev/stdout (-> /proc/self/fd/1) on a socket fails with ENXIO. gitleaks then
    // stops with "Report path is not writable" before scanning, exits 1 and prints
    // nothing, on a clean repository and on one full of secrets alike. Measured
    // 2026-11-13, gitleaks 8.30.1 in the scanner image, spawned from node with piped
    // stdio: /dev/stdout -> exit 1, 0 bytes; `-` -> `[]` (clean) or the findings.
    // A shell pipe is not a socket, which is why the same command line works from
    // `docker exec`.
    const gitleaks = (config: string[], env: Record<string, string> | undefined, extra: string[]) =>
      execArgvTolerant('gitleaks', 'gitleaks',
        ['detect', '--source', SCAN_TARGET, ...config, ...modeArgs, ...extra, '--report-format', 'json', '--report-path', '-', '--no-banner', '--redact'],
        { maxBuffer: GITLEAKS_MAX_BUFFER, timeout: SCANNER_EXEC_TIMEOUT_MS, ...(env ? { env } : {}) },
      );

    const { stdout, stderr } = await gitleaks(configArgs, configEnv, []);

    // A run that scanned always writes a JSON array, `[]` when clean. No report
    // means gitleaks stopped before or during the scan (exit 1 is also its "leaks
    // found" code, so the exit code cannot tell the two apart). That is a failed
    // scanner, never a clean one.
    if (!stdout.trim()) {
      throw new Error(`gitleaks wrote no report: ${lastLine(stderr) || 'no output on stderr'}`);
    }
    const results: GitleaksResult[] = JSON.parse(stdout);
    for (const leak of results) findings.push(toFinding(leak));

    // What the defaults set aside, reported by two more runs (redacted, like the first) and diffed
    // against it: (B) the same config with `gitleaks:allow` comments ignored, and (C) the shipped config
    // without its global [allowlist], comments also ignored. B minus the first run is what the comments
    // set aside; C minus B is what the allowlist set aside. Measured 2026-11-15, gitleaks 8.30.1, on a
    // checkout with the same kind of fake token in 33 paths and 5 values: first run 11 findings, C 34;
    // the 22 + 1 more were the allowlisted paths (tests/, docs/, README.md, *.example, vendor/, ...),
    // one EXAMPLE value and one line with `gitleaks:allow`.
    let shippedText: string | null = null;
    let shippedUnread: string | null = null;
    if (shipped) {
      try { shippedText = readFileSync(SHIPPED_CONFIG, 'utf8'); } catch (e) { shippedUnread = e instanceof Error ? e.message : String(e); }
    }
    const split = shippedText !== null ? splitGlobalAllowlist(shippedText) : null;
    const extraRun = async (config: string[], env: Record<string, string> | undefined): Promise<{ results: GitleaksResult[] } | { error: string }> => {
      try {
        const out = await gitleaks(config, env, ['--ignore-gitleaks-allow']);
        return parseReport(out.stdout, out.stderr);
      } catch (e) {
        return { error: e instanceof Error ? scrubDiagnostic(e.message, 300) : 'unknown error' };
      }
    };
    const [runB, runC] = await Promise.all([
      extraRun(configArgs, configEnv),
      split ? extraRun([], { GITLEAKS_CONFIG_TOML: split.rest }) : Promise.resolve(null),
    ]);

    const leftOut: Array<LeftOutByDefault | null> = [];
    const seenFirst = new Set(results.map(resultKey));
    if ('results' in runB) {
      const inline = runB.results.filter((r) => !seenFirst.has(resultKey(r)));
      for (const r of inline) findings.push(withDefaultExclusion(toFinding(r), INLINE_ALLOW));
      leftOut.push(leftOutCounted({
        ...INLINE_ALLOW,
        what: 'secrets on lines with a `gitleaks:allow` comment: reported in this scan\'s dismissed findings, marked with this rule',
      }, inline.length, 'findings', inline.map((r) => targetRelative(r.File))));
    } else {
      leftOut.push(leftOutUncounted({
        ...INLINE_ALLOW,
        what: `secrets on lines with a \`gitleaks:allow\` comment; not counted in this scan: the run with --ignore-gitleaks-allow failed (${runB.error})`,
      }, 'findings'));
    }

    if (shipped && !split) {
      if (shippedUnread !== null) {
        leftOut.push(leftOutUncounted({
          ...ALLOWLIST_ANY,
          what: `whatever the mounted config's global allowlist sets aside; not counted: the config could not be read (${shippedUnread.slice(0, 200)})`,
        }, 'findings'));
      }
      // A mounted config without a global allowlist sets nothing aside: no entry.
    } else if (split && runC) {
      const pathPatterns = tomlStringArrays(split.allowlist, 'paths').map(goPattern);
      const told = pathPatterns.every((p) => p !== null);
      if ('results' in runC && 'results' in runB) {
        const seenB = new Set(runB.results.map(resultKey));
        const allowlisted = runC.results.filter((r) => !seenB.has(resultKey(r)));
        const byPath = (r: GitleaksResult) => pathPatterns.some((p) => p?.test(r.File));
        const paths = told ? allowlisted.filter(byPath) : [];
        const values = told ? allowlisted.filter((r) => !byPath(r)) : [];
        if (told) {
          for (const r of paths) findings.push(withDefaultExclusion(toFinding(r), ALLOWLIST_PATHS));
          for (const r of values) findings.push(withDefaultExclusion(toFinding(r), ALLOWLIST_VALUES));
          leftOut.push(leftOutCounted({
            ...ALLOWLIST_PATHS,
            what: 'secrets in files the allowlist\'s path patterns set aside (test/, tests/, __tests__/, spec/, fixtures/, mocks/, *.test.* and *.spec.*, example(s)/, doc(s)/, documentation/, README.md, CHANGELOG.md, *.example, *.sample, *.template, node_modules/, vendor/ at any depth): reported in this scan\'s dismissed findings, marked with this rule',
          }, paths.length, 'findings', paths.map((r) => targetRelative(r.File))));
          leftOut.push(leftOutCounted({
            ...ALLOWLIST_VALUES,
            what: 'secrets whose value matches one of the allowlist\'s value patterns: reported in this scan\'s dismissed findings, marked with this rule',
          }, values.length, 'findings', values.map((r) => targetRelative(r.File))));
        } else {
          for (const r of allowlisted) findings.push(withDefaultExclusion(toFinding(r), ALLOWLIST_ANY));
          leftOut.push(leftOutCounted({
            ...ALLOWLIST_ANY,
            what: 'secrets the mounted config\'s global allowlist sets aside by path or value (a path pattern there is not one this adapter can evaluate, so the two are not told apart): reported in this scan\'s dismissed findings, marked with this rule',
          }, allowlisted.length, 'findings', allowlisted.map((r) => targetRelative(r.File))));
        }
      } else {
        const why = 'error' in runC ? runC.error : 'error' in runB ? `the run with --ignore-gitleaks-allow failed (${runB.error})` : 'unknown';
        leftOut.push(leftOutUncounted({
          ...ALLOWLIST_ANY,
          what: `secrets the config's global allowlist sets aside by path or value; not counted in this scan: the run without the allowlist failed (${why})`,
        }, 'findings'));
      }
    }

    // `.gitleaksignore` at the root of the scan target: gitleaks drops every finding whose fingerprint
    // is listed there, and no option switches that off. Measured 2026-11-15, gitleaks 8.30.1: "found
    // .gitleaksignore file path=/scan-target/.gitleaksignore", with the listed fingerprint not reported,
    // with the shipped config and without. The listed fingerprints are counted.
    let ignoreListed: string[] = [];
    let ignoreUnread: string | null = null;
    if (existsSync(`${SCAN_TARGET}/.gitleaksignore`)) {
      try {
        ignoreListed = readFileSync(`${SCAN_TARGET}/.gitleaksignore`, 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
      } catch (e) { ignoreUnread = e instanceof Error ? e.message : String(e); }
    }
    const ignoreRule = {
      rule: 'gitleaks.gitleaksignore',
      why: 'the repository lists findings it has reviewed and accepted',
      source: 'gitleaks\' own default: the scan target\'s .gitleaksignore (no option switches it off)',
    };
    leftOut.push(ignoreUnread !== null
      ? leftOutUncounted({ ...ignoreRule, what: `findings whose fingerprint the repository's .gitleaksignore lists; not counted: the file could not be read (${ignoreUnread.slice(0, 200)})` }, 'fingerprints')
      : leftOutCounted({
          ...ignoreRule,
          what: 'findings whose fingerprint (commit:file:rule:line) the repository\'s .gitleaksignore lists are not reported; the count is of the fingerprints listed, how many of them matched a secret in this scan is not counted',
          countKind: 'upper-bound',
        }, ignoreListed.length, 'fingerprints', ignoreListed));

    // gitleaks' built-in global allowlist, counted against the scan's file listing.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    const builtinRule = {
      rule: 'gitleaks.builtin-allowlist-paths',
      why: 'images, fonts, office documents and binaries, lock files, dependency trees (node_modules/, bower_components/, Python site-packages, vendored Go and Ruby) and build wrappers rarely hold a project\'s own secrets',
      source: 'gitleaks\' own default: the global allowlist `paths` of its built-in config (kept by [extend] useDefault = true; switched off only with the built-in rules)',
    };
    const builtinPatterns = GITLEAKS_BUILTIN_ALLOWLIST_PATHS.map(goPattern).filter((p): p is RegExp => p !== null);
    if (listing.status === 'failed') {
      leftOut.push(leftOutUncounted({ ...builtinRule, what: 'files whose path matches gitleaks\' built-in allowlist: their secrets are not reported; not counted in this scan: the file listing of the target failed' }, 'files'));
    } else {
      leftOut.push(leftOutFiles({
        ...builtinRule,
        what: 'files whose path matches gitleaks\' built-in allowlist (gitleaks 8.30.1): their secrets are not reported, and not shown as findings. Counted in the scan\'s file listing of the current tree'
          + (listing.status === 'truncated' ? ', which was cut at its limit, so the count is a lower bound' : '')
          + (gitMode
            ? '; files that exist only in earlier commits are not counted'
            : '; the listing leaves out untracked files under dist/, build/ and similar build directories and every file under node_modules/, vendor/, .venv/, venv/ and the other dependency directories, all of which gitleaks reads, so the count is a lower bound'),
        countKind: 'partial',
      }, listing.paths.map(targetRelative), (f) => builtinPatterns.some((p) => p.test(f))));
    }
    leftOut.push(leftOutUncounted({
      rule: 'gitleaks.builtin-allowlist-values',
      what: 'secrets whose value gitleaks\' built-in config allowlists (13 global value patterns such as true/false/null, a run of one letter, $VAR, ${VAR}, {{ template }}, %VAR%; 2 stopwords; and the allowlists of single built-in rules, such as an AWS key ending in EXAMPLE); not counted: gitleaks does not report them, and they cannot be switched off without the built-in rules',
      why: 'such values are placeholders and variable references, not credentials',
      source: 'gitleaks\' own default: the global allowlist `regexes`/`stopwords` and the per-rule allowlists of its built-in config',
    }, 'findings'));

    const shallow = gitMode && existsSync(`${SCAN_TARGET}/.git/shallow`);
    if (shallow) {
      leftOut.push(leftOutUncounted({
        rule: 'gitleaks.shallow-history',
        what: 'the commits before the shallow clone\'s boundary: a secret an earlier commit added and a later one removed is not found; not counted: the clone does not hold those commits',
        why: 'on every profile but deep and full a repository URL is cloned with one commit of history, which is fast and enough for the current tree; a deep or full scan clones the whole history of the branch',
        source: 'the pipeline: `git clone --depth 1` (scan-target.ts, FULL_HISTORY_PROFILES)',
      }, 'commits'));
    }

    // Extract audit evidence — count ALL files scanned, not just files with secrets
    const filesWithSecrets = new Set(results.map((r: GitleaksResult) => r.File));

    let totalFilesScanned = filesWithSecrets.size;
    try {
      const { stdout: fileList } = await execArgvTolerant('gitleaks', 'find',
        // NOTE — this counter is EVIDENCE ONLY. gitleaks itself still scans
        // /scan-target/reports/; a secret committed there is still reported. The
        // exclusion is here purely to keep this count comparable to the
        // collectFileInventory ceiling that applyFileInventoryCounts measures it
        // against. Without it this count (763 on the control scan) exceeds the
        // post-change ceiling (755) and gitleaks silently drops to
        // `not_measured` — a coverage regression caused by the inventory change,
        // not by anything wrong with gitleaks.
        //
        // This does NOT close the pre-existing gap that the rest of this
        // exclusion set (venv, __pycache__, .next, dist, build, .cache, .tox,
        // vendor) is still narrower than collectFileInventory's. That gap is
        // dormant only because a fresh clone contains none of those directories,
        // and it is deliberately left alone as out of scope.
        [SCAN_TARGET, '-type', 'f', '-not', '-path', '*/.git/*', '-not', '-path', '*/node_modules/*', '-not', '-path', '*/.venv/*', ...findExcludeArgv()],
        { timeout: 10000, maxBuffer: 64 * 1024 * 1024 },
      );
      // `| wc -l`: the number of lines find printed.
      const count = fileList.split('\n').length - 1;
      if (count > totalFilesScanned) totalFilesScanned = count;
    } catch { /* use findings-based count as fallback */ }

    logger.info({ findingsCount: findings.length, totalFilesScanned }, 'Gitleaks scan completed');

    return {
      scanner: 'gitleaks',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        filesAnalyzed: totalFilesScanned || undefined,
        checksPerformed: [
          'AWS credential detection', 'API key detection', 'Private key detection',
          'Generic secret patterns', 'High-entropy string analysis', 'Token detection',
        ],
        scanScope: gitMode
          ? `${historyScope(stderr, shallow)}; secret patterns with entropy analysis`
          : 'the files of the scan target (it is not a git checkout, so there is no history to read); secret patterns with entropy analysis',
        configuration: shipped ? 'Custom gitleaks.toml' : 'gitleaks\' built-in rules (the repository\'s own .gitleaks.toml is not used)',
        leftOut: leftOutList(...leftOut),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Gitleaks scan failed');
    return {
      scanner: 'gitleaks',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
