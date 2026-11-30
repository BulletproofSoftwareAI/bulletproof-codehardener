import { readdir } from 'fs/promises';
import path from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { lycheeExcludeHosts } from '../../config/env.js';
import { lycheeExcludeHostPattern, urlHostIsExcluded } from '../../config/lychee-exclude-hosts.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

const logger = createLogger('scanner-lychee');

const SCAN_TARGET = '/scan-target';
/** The most broken links that become findings. */
export const LYCHEE_MAX_FINDINGS = 200;
/**
 * The extensions lychee reads in a directory it is given (`lychee --help`,
 * lychee 0.23.0: `--extensions [default: md,mkd,mdx,mdown,mdwn,mkdn,mkdown,
 * markdown,html,htm,css,txt]`). Measured: it reads node_modules/, build/ and
 * venv/, and leaves out hidden files and directories (.hidden/, .venv/) and,
 * when the target has a .git, what .gitignore names. It does NOT read .rst.
 */
const LYCHEE_EXTENSIONS = ['md', 'mkd', 'mdx', 'mdown', 'mdwn', 'mkdn', 'mkdown', 'markdown', 'html', 'htm', 'css', 'txt'].map((e) => `.${e}`);
/** Documentation formats lychee does not read by default, counted so the result says so. */
const UNREAD_DOC_EXTENSIONS = ['.rst', '.adoc', '.asciidoc'];

const hasExt = (rel: string, exts: readonly string[]) => exts.some((e) => rel.toLowerCase().endsWith(e));
/** A path lychee does not enter by default: a segment (directory or file name) starting with `.`. */
const isHidden = (rel: string) => rel.split('/').some((seg) => seg.startsWith('.'));

interface LycheeOutput {
  // lychee 0.23.0 writes failures to `error_map`; older releases used `fail_map`.
  error_map?: Record<string, LycheeFailure[]>;
  fail_map?: Record<string, LycheeFailure[]>;
  total: number;
  successful: number;
  failures: number;
  timeouts: number;
  excludes: number;
  errors: number;
  /** With `-v`: every excluded link by input file (lychee 0.23.0). */
  excluded_map?: Record<string, Array<{ url?: unknown }>>;
}

interface LycheeFailure {
  url: string;
  status: { code?: number; text?: string };
}

/**
 * A failure entry is a broken link only when it names the URL and says what
 * went wrong (a status text or an HTTP code). `{}` is dropped, not reported.
 */
export function isRealLycheeFailure(failure: unknown): failure is LycheeFailure {
  if (!failure || typeof failure !== 'object') return false;
  const f = failure as { url?: unknown; status?: { code?: unknown; text?: unknown } };
  if (typeof f.url !== 'string' || f.url.trim() === '') return false;
  const status = f.status;
  if (!status || typeof status !== 'object') return false;
  return (typeof status.text === 'string' && status.text.trim() !== '') || typeof status.code === 'number';
}

function mapStatusToSeverity(status: { code?: number; text?: string }): { severity: Severity; ruleId: string } {
  const text = (status.text || '').toLowerCase();
  if (text.includes('timeout') || status.code === 0) {
    return { severity: 'low', ruleId: 'LYCHEE-TIMEOUT' };
  }
  return { severity: 'medium', ruleId: 'LYCHEE-BROKEN-LINK' };
}

/** More symlinks than this in a target, and no file link is checked at all (one `--exclude` each). */
export const LYCHEE_MAX_SYMLINKS = 2000;
/** The walk that looks for symlinks stops after this many directory entries; then no file link is checked. */
export const LYCHEE_SYMLINK_WALK_MAX_ENTRIES = 500_000;

/** The symlinks of a scan target, by absolute path, or why they could not all be listed. */
export interface TargetSymlinks {
  symlinks: string[];
  /** False when the list may be short: the walk hit a limit or a directory it could not list. */
  complete: boolean;
  /** Why the list is not complete, in words for the scan result. */
  reason?: string;
}

/**
 * Every symlink under `root`, wherever it points. Directories are walked without following links.
 * A root that does not exist has none. A directory that cannot be listed, or a walk past its limits,
 * makes the list incomplete, and the caller then checks no file link at all.
 */
export async function findTargetSymlinks(root: string = SCAN_TARGET): Promise<TargetSymlinks> {
  const symlinks: string[] = [];
  const stack = [root];
  let entriesSeen = 0;
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      return { symlinks, complete: false, reason: `a directory of the repository could not be listed (${code ?? 'error'})` };
    }
    for (const e of entries) {
      if (++entriesSeen > LYCHEE_SYMLINK_WALK_MAX_ENTRIES) {
        return { symlinks, complete: false, reason: `the repository has more than ${LYCHEE_SYMLINK_WALK_MAX_ENTRIES} files and directories` };
      }
      const full = path.join(dir, e.name);
      if (e.isSymbolicLink()) {
        if (symlinks.length >= LYCHEE_MAX_SYMLINKS) {
          return { symlinks, complete: false, reason: `the repository has more than ${LYCHEE_MAX_SYMLINKS} symlinks` };
        }
        symlinks.push(full);
      } else if (e.isDirectory()) {
        stack.push(full);
      }
    }
  }
  symlinks.sort();
  return { symlinks, complete: true };
}

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&');

/**
 * Matches every `file://` URL that does NOT begin with `file://<target>/`. lychee's patterns have no
 * look-ahead, so the "does not begin with" is spelled out: one alternative per position where the URL
 * can leave the prefix. (`--include` is not used for this: it takes precedence over every exclude, so
 * it would also let through the links the symlink patterns below must stop.)
 */
export function lycheeOutsideTargetPattern(target: string = SCAN_TARGET): string {
  const prefix = `${target}/`;
  const leaves = Array.from(prefix, (ch, i) => `${escapeRegex(prefix.slice(0, i))}(?:[^${escapeRegex(ch)}]|$)`);
  return `^(?i:file)://(?:${leaves.join('|')})`;
}

/**
 * Matches the `file://` URL of one symlink and of everything under it. lychee writes a link's URL in
 * one canonical form before it matches (measured: `docs/%6cink.md`, `docs//link.md`, `docs/./link.md`,
 * `docs/link.md?q=1` and `docs/link.md/` all became `file:///scan-target/docs/link.md`; a space became
 * `%20`). A run of characters that are not plain (letters, digits, `.`, `_`, `~`, `-`, `/`) is matched as
 * "anything within this path segment", which covers their encoded form and can only match more. Letter
 * case is ignored, for a target on a filesystem that ignores it (measured on such a mount: `docs/LINK.md`
 * reached the symlink `docs/link.md`).
 */
export function lycheeSymlinkPattern(absPath: string): string {
  const body = absPath.split(/([^A-Za-z0-9._~/-]+)/).map((part, i) => (i % 2 === 1 ? '[^/]*' : escapeRegex(part))).join('');
  return `^(?i:file://${body})(?:[/?#]|$)`; // begins with ^, so it is never read as an option
}

/**
 * Matches every `file://` URL whose path has a percent-escape or a doubled slash. lychee matches its
 * excludes against the URL as written and only then decodes it into a path, so an escaped slash walks
 * out of the target under a URL that still begins with it. Measured 2026-11-15, lychee 0.23.0 in the
 * scanner image, with the two kinds of pattern above in force: `file:///scan-target/..%2fetc%2fpasswd`
 * "200 OK", `..%2fetc%2fnopasswdx` "Cannot find file", `..%2Fproc%2F1%2Fenviron` "200 OK",
 * `docs/%2e%2e%2f%2e%2e%2fetc/passwd` "200 OK", and `file:///scan-target//docs/etcdir/passwd` (a
 * symlink to /etc, reached past its pattern by the doubled slash) "200 OK". With this pattern all of
 * them are in `excluded_map`. It also leaves out a link to a file of the repository whose name needs
 * an escape (a space is `%20`): such links are counted, under their own rule.
 */
export const LYCHEE_ENCODED_FILE_LINK_PATTERN = '^(?i:file):///[^?#]*(?:%|//)';
const ENCODED_FILE_LINK = /^file:\/\/\/[^?#]*(?:%|\/\/)/i;

/**
 * The arguments that keep lychee's file checks inside the repository's own files.
 *
 * lychee resolves a `file://` link (and a relative link that climbs out of the repository) against the
 * filesystem it runs on, which is the scanner's. Measured 2026-11-15, lychee 0.23.0 in the scanner
 * image, offline:
 *  - `file:///etc/passwd`, `FILE:///etc/group`, `../etc/passwd` and `file://localhost/etc/passwd` came
 *    back "200 OK" and `file:///no/such/file` "Cannot find file", so a repository could ask which paths
 *    exist in the scanner. With the first pattern they are in `excluded_map`.
 *  - A symlink of the repository is followed: `docs/link.md` -> /etc/passwd "200 OK", `docs/dir` -> /etc
 *    with a link to `docs/dir/passwd` "200 OK", a dangling one "Cannot find file". With one pattern per
 *    symlink those links, a chain of symlinks and `#fragment` forms are in `excluded_map`, while a link
 *    to a regular file of the repository is still checked ("200 OK" / "Cannot find file") and a web link
 *    is still requested.
 * Every symlink is excluded, wherever it points: a path that passes through no symlink can only be a
 * file of the repository, and a symlink that stays inside can lead to one that does not. A symlinked
 * document is not read as input by lychee either (measured).
 * When the symlinks cannot all be listed, no `file://` link is checked.
 */
export function lycheeFileLinkArgs(found: TargetSymlinks, target: string = SCAN_TARGET): string[] {
  if (!found.complete) return ['--exclude', '^(?i:file)://'];
  return [
    '--exclude', lycheeOutsideTargetPattern(target),
    '--exclude', LYCHEE_ENCODED_FILE_LINK_PATTERN,
    ...found.symlinks.flatMap((p) => ['--exclude', lycheeSymlinkPattern(p)]),
  ];
}

const NO_SYMLINKS: TargetSymlinks = Object.freeze({ symlinks: [], complete: true });

/**
 * lychee's argument vector. Each host of LYCHEE_EXCLUDE_HOSTS becomes one
 * `--exclude` whose value is an anchored pattern built from a validated
 * hostname (it always begins with `^`, so it is never read as an option).
 * `-v` makes the report list the excluded links (`excluded_map`), which is how
 * the links left out by the setting are counted apart from loopback/private.
 */
export function lycheeArgs(excludeHosts: readonly string[], symlinks: TargetSymlinks = NO_SYMLINKS): string[] {
  return [
    '--format', 'json', '--no-progress', '-v', '--exclude-loopback', '--exclude-private',
    ...lycheeFileLinkArgs(symlinks),
    ...excludeHosts.flatMap((host) => ['--exclude', lycheeExcludeHostPattern(host)]),
    SCAN_TARGET,
  ];
}

/**
 * How many of the links lychee excluded were excluded by LYCHEE_EXCLUDE_HOSTS:
 * the entries of its `excluded_map` whose host is one of those hosts or a
 * subdomain. `null` when hosts are set, lychee excluded something and did not
 * list what (the count is then unknown, and is reported as unknown).
 */
export function countHostExcluded(output: LycheeOutput, excludeHosts: readonly string[]): number | null {
  if (excludeHosts.length === 0) return 0;
  const map = output.excluded_map;
  const listed = map && typeof map === 'object' ? Object.values(map).flatMap((v) => (Array.isArray(v) ? v : [])) : [];
  if (listed.length === 0) return (output.excludes ?? 0) > 0 ? null : 0;
  return listed.filter((e) => e && typeof e.url === 'string' && urlHostIsExcluded(e.url, excludeHosts)).length;
}

/** A link's host, lower-cased, without brackets, or null when it has none (mailto:, a bad URL). */
function hostOf(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (!url.slice(parsed.protocol.length).startsWith('//')) return null;
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  } catch {
    return null;
  }
}

/** Loopback (`--exclude-loopback`) or private (`--exclude-private`): localhost, 127/8, ::1, 10/8, 172.16/12, 192.168/16, fc00::/7. */
export function isLoopbackOrPrivateHost(host: string): boolean {
  if (host === 'localhost' || host.endsWith('.localhost') || host === '::1') return true;
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return /^f[cd][0-9a-f]{0,2}:/.test(host);
}

/** A URL as an example: never its user:password part. */
const exampleUrl = (url: string) => url.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#@]*@/i, '$1').slice(0, 200);

/**
 * The links lychee excluded, by the rule that excluded them, from its `-v`
 * report (`excluded_map`). Measured (lychee 0.23.0, offline README of twelve
 * links): it excluded the loopback and private ones (the adapter's
 * `--exclude-loopback --exclude-private`; 169.254.x.x is not private to it
 * and was requested), both `mailto:` links, and https://example.invalid/h (its
 * own default exclusions). Exported for the adapter test.
 */
export function lycheeLeftOut(output: LycheeOutput, excludeHosts: readonly string[], symlinks: TargetSymlinks = NO_SYMLINKS): LeftOutByDefault[] {
  const map = output.excluded_map;
  const urls = map && typeof map === 'object'
    ? Object.values(map).flatMap((v) => (Array.isArray(v) ? v : [])).map((e) => (e && typeof e.url === 'string' ? e.url : null)).filter((u): u is string => u !== null)
    : [];
  const excludedTotal = typeof output.excludes === 'number' ? output.excludes : 0;
  const rules = {
    loopback: {
      rule: 'lychee.exclude-loopback-private',
      what: 'Links to loopback and private-network addresses (localhost, 127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are not requested.',
      why: 'The scanner must not reach services on its own host or network through links a repository chooses.',
      source: 'the adapter: lychee `--exclude-loopback --exclude-private`',
    },
    mail: {
      rule: 'lychee.exclude-mail',
      what: '`mailto:` links are not checked.',
      why: 'Checking a mail address means contacting its mail server.',
      source: 'the tool\'s own default: lychee leaves out mail addresses unless `--include-mail` is given',
    },
    file: {
      rule: 'lychee.file-links-outside-target',
      what: '`file://` links, and relative links that resolve to a path outside the repository, are not checked.',
      why: 'lychee would resolve them against the scanner\'s own filesystem, which tells a repository which paths exist there and says nothing about the repository.',
      source: 'the adapter: one lychee `--exclude` for every file link that does not point into the scan target',
    },
    encoded: {
      rule: 'lychee.file-links-escaped',
      what: 'Links to a file of the repository whose path has a percent-escape (a space is `%20`) or a doubled slash are not checked.',
      why: 'lychee decodes the escapes only after it has matched its exclusions, so an escaped `/` or `..` reaches a path outside the repository (the scanner\'s own filesystem) under a link that looks like it stays inside.',
      source: 'the adapter: lychee `--exclude` for file links with `%` or `//` in the path',
    },
    symlink: {
      rule: 'lychee.file-links-through-symlinks',
      what: symlinks.complete
        ? `Links to a symlink of the repository, or to a path under one, are not checked (${symlinks.symlinks.length} symlink(s) in the repository).`
        : `No link to a file of the repository is checked: ${symlinks.reason ?? 'its symlinks could not be listed'}.`,
      why: 'lychee follows a symlink to wherever it points, including the scanner\'s own filesystem, so such a link would answer for a path outside the repository.',
      source: symlinks.complete
        ? 'the adapter: one lychee `--exclude` per symlink found in the scan target'
        : 'the adapter: lychee `--exclude` for every file link, because the symlinks of the scan target could not all be listed',
    },
    other: {
      rule: 'lychee.tool-default-excludes',
      what: `Links lychee excluded by its own built-in rules (measured: example domains such as example.invalid), apart from the loopback/private and mail ones${excludeHosts.length > 0 ? ' and those of the operator\'s host exclusion' : ''}.`,
      why: 'lychee\'s built-in exclusions are links that cannot be meaningfully checked.',
      source: 'the tool\'s own default: lychee built-in exclusions',
    },
  };
  // lychee excluded links and did not list them: what each rule left out is unknown.
  if (urls.length === 0 && excludedTotal > 0) {
    const notListed = ' Not counted: lychee did not list the links it excluded.';
    return Object.values(rules).map((r) => leftOutUncounted({ ...r, what: r.what + notListed }, 'links'));
  }
  const byHosts = (u: string) => excludeHosts.length > 0 && urlHostIsExcluded(u, excludeHosts);
  const loopback = urls.filter((u) => !byHosts(u) && (hostOf(u) !== null && isLoopbackOrPrivateHost(hostOf(u) as string)));
  const mail = urls.filter((u) => !byHosts(u) && /^mailto:/i.test(u));
  const anyFile = urls.filter((u) => !byHosts(u) && /^file:/i.test(u));
  // Inside the target: only a symlink pattern (or the no-file-link fallback) can have excluded it.
  const inside = anyFile.filter((u) => u.startsWith(`file://${SCAN_TARGET}/`));
  const encoded = inside.filter((u) => ENCODED_FILE_LINK.test(u));
  const symlink = inside.filter((u) => !encoded.includes(u));
  const file = anyFile.filter((u) => !inside.includes(u));
  const other = urls.filter((u) => !byHosts(u) && !loopback.includes(u) && !mail.includes(u) && !anyFile.includes(u));
  return [
    leftOutCounted(rules.loopback, loopback.length, 'links', loopback.map(exampleUrl)),
    leftOutCounted(rules.mail, mail.length, 'links', mail.map(exampleUrl)),
    leftOutCounted(rules.file, file.length, 'links', file.map(exampleUrl)),
    leftOutCounted(rules.encoded, encoded.length, 'links', encoded.map(exampleUrl)),
    leftOutCounted(rules.symlink, symlink.length, 'links', symlink.map(exampleUrl)),
    leftOutCounted(rules.other, other.length, 'links', other.map(exampleUrl)),
  ];
}

/** "3 link(s) on the host(s) named by LYCHEE_EXCLUDE_HOSTS (a.example, b.example)": the sentence part shared by every result. */
function hostExclusionText(byHosts: number | null, excludeHosts: readonly string[]): string {
  const named = `LYCHEE_EXCLUDE_HOSTS (${excludeHosts.slice(0, 10).join(', ')}${excludeHosts.length > 10 ? ', ...' : ''})`;
  return byHosts === null
    ? `an unknown number of links on the host(s) named by ${named}: lychee did not list the links it excluded`
    : `${byHosts} link(s) on the host(s) named by ${named}`;
}

export async function runLychee(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there a file lychee reads? From the one file walk, at any depth
    // (the old `find -maxdepth 4` missed a project whose docs sit deeper:
    // measured, a lone a/b/c/d/README.md gave `no_matching_files` while lychee
    // on the tree reads it), with the extensions lychee reads (not .rst, which
    // the old gate counted and lychee never read) and leaving out hidden paths.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'lychee',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has documentation files is unknown. lychee was NOT run.',
      };
    }
    const listed = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, ''));
    const docs = listed.filter((p) => hasExt(p, LYCHEE_EXTENSIONS) && !isHidden(p));
    const listingCut = listing.status === 'truncated' ? ' The file listing was cut at its limit, so this is a lower bound.' : '';
    const fileRules = [
      leftOutFiles({
        rule: 'lychee.hidden-files',
        what: `Files lychee reads by extension that are hidden or under a hidden directory (.github/, .docs/, ...) are not read. Counted in the scan's file listing.${listingCut}`,
        countKind: listing.status === 'truncated' ? 'lower-bound' : undefined,
        why: 'lychee\'s default: hidden files are mostly tool configuration, not documentation.',
        source: 'the tool\'s own default: lychee leaves out hidden files unless `--hidden` is given',
      }, listed, (p) => hasExt(p, LYCHEE_EXTENSIONS) && isHidden(p)),
      leftOutFiles({
        rule: 'lychee.extensions',
        what: `Documentation files lychee does not read by default (${UNREAD_DOC_EXTENSIONS.join(', ')}): their links are not checked. Counted in the scan's file listing.${listingCut}`,
        countKind: listing.status === 'truncated' ? 'lower-bound' : undefined,
        why: 'lychee reads Markdown, HTML, CSS and text by default.',
        source: `the tool's own default: lychee \`--extensions\` (${LYCHEE_EXTENSIONS.join(',')})`,
      }, listed, (p) => hasExt(p, UNREAD_DOC_EXTENSIONS) && !isHidden(p)),
      leftOutUncounted({
        rule: 'lychee.gitignore',
        what: 'Files named by .gitignore are not read when the target has a .git (measured: read when it has none). Not counted: lychee reports the files it found links in, not the files it left out.',
        why: 'Ignored files are not part of the repository.',
        source: 'the tool\'s own default: lychee respects .gitignore',
      }, 'files'),
    ];
    // A truncated walk that shows no such file proves nothing: lychee then decides.
    if (docs.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'lychee',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No documentation files lychee reads found in project',
        skipReason: 'no_matching_files',
        skipHint: 'No Markdown, HTML, CSS or text files found outside hidden directories — Lychee checks the links in those files',
      };
    }

    // The repository's symlinks, so no link is checked through one (lycheeFileLinkArgs).
    const targetSymlinks = await findTargetSymlinks();

    // Run lychee with JSON output
    const { stdout } = await execArgvTolerant('lychee', 'lychee',
      lycheeArgs(lycheeExcludeHosts, targetSymlinks),
      { maxBuffer: 50 * 1024 * 1024, timeout: 120000 },
    );

    // lychee always prints its JSON report when it runs, so no output means it
    // did not run (the shell above discards its stderr and exit code).
    if (!stdout.trim()) {
      return {
        scanner: 'lychee',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
        error: 'lychee printed no report, so no link was checked',
      };
    }

    const output: LycheeOutput = JSON.parse(stdout);
    let count = 0;

    // lychee's own count of the links it found. Zero, or every one excluded,
    // means no link was checked: not a clean link check.
    const checked = (typeof output.total === 'number' ? output.total : 0)
      - (typeof output.excludes === 'number' ? output.excludes : 0);
    const excludedTotal = typeof output.excludes === 'number' ? output.excludes : 0;
    const byHosts = countHostExcluded(output, lycheeExcludeHosts);
    const hostsSet = lycheeExcludeHosts.length > 0;
    if (!(checked > 0)) {
      return {
        scanner: 'lychee',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint:
          `lychee found ${output.total ?? 0} link(s) in the project's Markdown/HTML/CSS/text files`
          + `${output.excludes
            ? ` and excluded ${output.excludes} (${hostsSet && byHosts !== 0
              ? `${hostExclusionText(byHosts, lycheeExcludeHosts)}; the rest loopback/private or not a web link`
              : 'loopback/private'})`
            : ''}, so no link was checked.`
          + (hostsSet && byHosts !== 0 ? ' Remove a host from LYCHEE_EXCLUDE_HOSTS to have its links checked.' : ''),
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout,
      };
    }

    const broken = Object.values(output.error_map ?? output.fail_map ?? {})
      .reduce((n, failures) => n + (Array.isArray(failures) ? failures.filter(isRealLycheeFailure).length : 0), 0);
    for (const [filePath, failures] of Object.entries(output.error_map ?? output.fail_map ?? {})) {
      for (const failure of (Array.isArray(failures) ? failures : []).filter(isRealLycheeFailure)) {
        if (count >= LYCHEE_MAX_FINDINGS) break;

        const { severity, ruleId } = mapStatusToSeverity(failure.status);
        const statusDesc = failure.status.code
          ? `HTTP ${failure.status.code}`
          : (failure.status.text || 'Unknown error');

        findings.push({
          ruleId,
          severity,
          title: `${ruleId === 'LYCHEE-TIMEOUT' ? 'Link timeout' : 'Broken link'}: ${failure.url.slice(0, 80)}`,
          description: `Link check failed for ${failure.url} — ${statusDesc}`,
          filePath: filePath.replace(`${SCAN_TARGET}/`, ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: failure.url,
          cweId: null,
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: ruleId === 'LYCHEE-TIMEOUT'
            ? 'The linked resource timed out. Verify the URL is still valid or increase timeout.'
            : 'The linked resource returned an error. Update or remove the broken link.',
          metadata: {
            url: failure.url,
            statusCode: failure.status.code ?? null,
            statusText: failure.status.text ?? null,
          },
        });
        count++;
      }
      if (count >= LYCHEE_MAX_FINDINGS) break;
    }

    logger.info({ findingsCount: findings.length }, 'Lychee scan completed');

    return {
      scanner: 'lychee',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'lychee.result-cap',
            what: `Broken links past the first ${LYCHEE_MAX_FINDINGS}: lychee reported ${broken}, the first ${LYCHEE_MAX_FINDINGS} became findings.`,
            why: 'Bounds the findings one link check adds to a scan.',
            source: `the adapter: LYCHEE_MAX_FINDINGS (${LYCHEE_MAX_FINDINGS}) in backend/src/services/scanners/lychee.ts`,
          }, broken, findings.length),
          ...lycheeLeftOut(output, lycheeExcludeHosts, targetSymlinks),
          ...fileRules,
        ),
        checksPerformed: [
          'Broken link detection',
          'Link timeout detection',
          'Loopback/private address exclusion',
          ...(hostsSet ? [`Operator host exclusion: ${hostExclusionText(byHosts, lycheeExcludeHosts)} NOT checked`] : []),
        ],
        scanScope: `Link validation across documentation and HTML files: ${checked} of ${output.total} link(s) checked, ${excludedTotal} excluded and not checked`
          + (hostsSet ? ` (${hostExclusionText(byHosts, lycheeExcludeHosts)})` : ''),
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: hostsSet
          ? `Lychee with loopback/private exclusions and LYCHEE_EXCLUDE_HOSTS=${lycheeExcludeHosts.join(',')} (each host with its subdomains)`
          : 'Default Lychee configuration with loopback/private exclusions',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Lychee scan failed');
    return {
      scanner: 'lychee',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
