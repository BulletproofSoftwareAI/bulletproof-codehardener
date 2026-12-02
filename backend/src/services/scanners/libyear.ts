import { existsSync } from 'fs';
import { lstat, mkdir, writeFile } from 'fs/promises';
import { readRegularFile } from '../../utils/read-regular-file.js';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { repoCodeAllowed, repoCodeOptedIn, repoCodeSkip, REPO_CODE_SKIP_TEXT } from './repo-code.js';
import { REPO_CODE_ISOLATION_SKIP_TEXT } from './repo-code-isolation.js';
import { classifyManifest, findDependencyManifests, nameManifests, type DependencyManifests, type ManifestFile } from './dependency-manifests.js';
import { checkPythonFreshness, nameNotChecked, type PythonFreshness } from './python-freshness.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Two legs. npm: `npm install` + `npm outdated` in a private directory, only with the operator opt-in.
// Python: the versions the project's own files pin, compared with the PyPI JSON API (python-freshness.ts);
// no pip, no install, nothing of the repository run, so it needs no opt-in and no extended image.
const logger = createLogger('scanner-libyear');

const SCAN_TARGET = '/scan-target';

interface NpmOutdatedEntry {
  current?: unknown;
  wanted?: unknown;
  latest?: unknown;
  dependent?: unknown;
  type?: unknown;
}

/** npm's network error codes: the registry could not be reached. */
const NPM_OFFLINE_CODES = new Set(['EAI_AGAIN', 'ENOTFOUND', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENETUNREACH']);

/**
 * `npm outdated --json` reports a failure as a JSON object with an `error` key
 * instead of a package map (measured offline in the scanner image:
 * `{"error":{"code":"EAI_AGAIN","summary":"request to https://registry.npmjs.org/... failed ..."}}`).
 * The adapter used to read that `error` key as a package. Exported for the
 * adapter test.
 */
export function npmOutdatedFailure(parsed: unknown): { code: string; summary: string } | null {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { code: '', summary: 'npm outdated output is not a JSON object' };
  const err = (parsed as Record<string, unknown>).error;
  if (!err || typeof err !== 'object') return null;
  const e = err as { code?: unknown; summary?: unknown };
  return { code: typeof e.code === 'string' ? e.code : '', summary: typeof e.summary === 'string' ? e.summary : 'npm outdated failed' };
}

/**
 * The npm leg. OFF BY DEFAULT: it runs only with CODEHARDENER_RUN_REPO_CODE=1
 * (repo-code.ts). Without the opt-in no npm process starts, no private copy is
 * made and only the presence of package.json is checked; the result is the
 * visible `repo_code_not_opted_in` skip, naming the leg. Three independent
 * checks in a row (VERDICT-17, -18, -19) found a dependency spec that npm read
 * as something other than the parser assumed (a `git@host:path`, a hidden
 * directory, an `npm:x@file:` alias, a repository lockfile with link entries
 * that made npm link and read /app), so the leg is no longer part of the
 * default scan.
 *
 * With the opt-in it still never reports a false clean:
 *  - each dependency spec is classified DEFAULT-DENY ({@link isRegistrySpec}):
 *    only a semver range/version/dist-tag or `npm:<name>@<range-or-tag>` is a
 *    registry spec; everything else is NOT checked, removed from the private
 *    manifest and NAMED in the result (a gap);
 *  - npm runs in a private directory holding ONE file, a package.json that the
 *    adapter writes from the registry dependencies only (no scripts, no
 *    workspaces, no other field of the repository's); the repository's
 *    package-lock.json and npm-shrinkwrap.json are NEVER copied
 *    ({@link LIBYEAR_NPM_LOCKFILES}), so npm resolves from that file alone;
 *  - two empty private config files, `--ignore-scripts`, `--git=/bin/false`, no
 *    audit, fund or update-notifier requests ({@link libyearNpmFlags});
 *  - a dependency npm outdated lists without an installed version is NOT
 *    checked and named; any exception in the leg names every dependency it had
 *    not checked (analysis_incomplete), never a crash that loses the names.
 */
export const LIBYEAR_NPM_LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json'] as const;

/**
 * The flags every npm call of the leg carries: `userrc` and `globalrc` are two
 * private, empty config files. They must be two files: npm 11 refuses one file
 * named for both ("double-loading config ... as global, previously loaded as
 * user", exit 1), and the leg then never ran.
 */
export function libyearNpmFlags(userrc: string, globalrc: string): string[] {
  if (userrc === globalrc) throw new Error('libyear: the npm user and global config must be two files (npm refuses one file for both)');
  return [
    '--userconfig', userrc, '--globalconfig', globalrc,
    '--ignore-scripts', '--git=/bin/false', '--no-audit', '--no-fund', '--update-notifier=false',
  ];
}

/** A manifest's text when it is a regular file in the target (a symlink is refused), else null. */
async function regularTargetFile(p: string): Promise<string | null> {
  try {
    // Opened once and checked through the descriptor: a symlink is refused.
    const read = await readRegularFile(p);
    return read.ok ? read.content : null;
  } catch {
    return null;
  }
}

/** A package name npm would accept (validate-npm-package-name's pattern; legacy upper case allowed), at most 214 characters. */
const NPM_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/i;
export function isNpmPackageName(name: unknown): name is string {
  return typeof name === 'string' && name.length <= 214 && NPM_NAME.test(name);
}

// A semver range as node-semver's strict grammar writes it: `||`-separated sets of
// comparators (`^1.2.3`, `>=1 <2`, `~1.2`, `1.x`, `*`) or hyphen ranges (`1.0.0 - 2.0.0`).
const SV_NR = '(?:0|[1-9]\\d*)';
const SV_XR = `(?:${SV_NR}|[xX*])`;
const SV_ID = '[0-9A-Za-z-]+';
const SV_PRE = `(?:-${SV_ID}(?:\\.${SV_ID})*)?`;
const SV_BUILD = `(?:\\+${SV_ID}(?:\\.${SV_ID})*)?`;
const SV_PARTIAL = `v?${SV_XR}(?:\\.${SV_XR}(?:\\.${SV_XR}${SV_PRE}${SV_BUILD})?)?`;
const SV_PRIM = `(?:(?:~>?|\\^|[<>]=?|=)\\s*)?${SV_PARTIAL}`;
const SV_RANGE = `(?:${SV_PARTIAL}\\s+-\\s+${SV_PARTIAL}|${SV_PRIM}(?:\\s+${SV_PRIM})*)`;
const SEMVER_RANGE_SET = new RegExp(`^\\s*(?:${SV_RANGE})?(?:\\s*\\|\\|\\s*(?:${SV_RANGE})?)*\\s*$`);
/** A dist-tag: a letter, then letters, digits, `-` or `_` (no dot, slash, colon or `@`: those name files, git or aliases). */
const DIST_TAG = /^[A-Za-z][A-Za-z0-9_-]*$/;

/** A semver range or version, or a dist-tag: what npm takes from the registry. DEFAULT-DENY: anything else is false. */
export function isRegistryRangeOrTag(v: string): boolean {
  if (v.length > 256) return false;
  if (/[/\\:@#]/.test(v) || /\.(tgz|tar|tar\.gz)\s*$/i.test(v)) return false;
  return SEMVER_RANGE_SET.test(v) || DIST_TAG.test(v);
}

/**
 * Is this dependency spec one npm takes from the registry? DEFAULT-DENY: only a
 * semver range/version/dist-tag, or `npm:<name>@<range-or-tag>`. Every other
 * spec (file:, link:, git, `git@host:path`, github:/gitlab:/bitbucket:/gist:,
 * `owner/repo`, URLs, tarballs, paths of any form, workspace:, an `npm:` alias
 * of any of these, a non-string) is not.
 */
export function isRegistrySpec(spec: unknown): boolean {
  if (typeof spec !== 'string') return false;
  const s = spec.trim();
  if (/^npm:/i.test(s)) {
    const rest = s.slice(4);
    const at = rest.lastIndexOf('@');
    if (at <= 0) return false;
    return isNpmPackageName(rest.slice(0, at)) && isRegistryRangeOrTag(rest.slice(at + 1));
  }
  return isRegistryRangeOrTag(s);
}

/** How npm resolves a dependency spec. Only `registry` specs are compared with the registry by npm outdated. */
export type NpmSpecKind = 'registry' | 'file' | 'git' | 'url' | 'alias' | 'other';

/** The kind of one dependency spec (for the report): `registry` exactly when {@link isRegistrySpec}, else what it looks like. */
export function npmSpecKind(spec: unknown): NpmSpecKind {
  if (isRegistrySpec(spec)) return 'registry';
  if (typeof spec !== 'string') return 'other';
  const s = spec.trim();
  if (/^npm:/i.test(s)) return 'alias';
  if (/^https?:/i.test(s)) return 'url';
  if (/^(git|git\+[a-z]+|github|gitlab|bitbucket|gist):/i.test(s)) return 'git';
  if (/^(file|link):/i.test(s) || /^(\.|\/|~\/|[a-z]:[\\/])/i.test(s) || /\.(tgz|tar|tar\.gz)$/i.test(s)) return 'file';
  // `user@host:path` (scp-like git) and `owner/repo[#ref]` (a GitHub shorthand).
  if (/^[^\s/:@]+@[^\s/:]+:/.test(s) || /^[^@\s/:]+\/[^\s]+$/.test(s)) return 'git';
  return 'other';
}

const NPM_DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

/** A dependency the npm leg did not compare with the registry: never a silent "0 outdated". */
export interface UncheckedNpmDep {
  name: string;
  field: string;
  /** What its spec is, or why a registry dependency was not checked after all. */
  kind: Exclude<NpmSpecKind, 'registry'> | 'invalid-name' | 'not-installed' | 'leg-failed';
  spec: string;
}

/**
 * The private package.json the npm leg installs from, written from scratch:
 * only the registry dependencies of the four dependency fields (and the
 * registry-valued `overrides`); no scripts, no workspaces, no other field of
 * the repository's. Every other dependency is removed and reported as not
 * checked. `registry` lists the names that stay (each once).
 */
export function libyearNpmManifest(text: string): { text: string; unchecked: UncheckedNpmDep[]; registry: string[] } {
  const pkg = JSON.parse(text) as unknown;
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) throw new Error('package.json is not a JSON object');
  const src = pkg as Record<string, unknown>;
  const out: Record<string, unknown> = { private: true };
  const unchecked: UncheckedNpmDep[] = [];
  const registry = new Set<string>();
  for (const field of NPM_DEP_FIELDS) {
    const deps = src[field];
    if (deps === undefined) continue;
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) {
      unchecked.push({ name: `(${field})`, field, kind: 'other', spec: JSON.stringify(deps).slice(0, 120) });
      continue;
    }
    const kept: Record<string, string> = {};
    for (const [name, spec] of Object.entries(deps as Record<string, unknown>)) {
      if (!isNpmPackageName(name)) { unchecked.push({ name: String(name).slice(0, 120), field, kind: 'invalid-name', spec: String(spec).slice(0, 120) }); continue; }
      const kind = npmSpecKind(spec);
      if (kind !== 'registry') { unchecked.push({ name, field, kind, spec: String(spec) }); continue; }
      kept[name] = spec as string;
      registry.add(name);
    }
    out[field] = kept;
  }
  if (src.workspaces !== undefined) {
    unchecked.push({ name: '(workspaces)', field: 'workspaces', kind: 'file', spec: JSON.stringify(src.workspaces).slice(0, 120) });
  }
  const scrubOverrides = (o: unknown, at: string): Record<string, unknown> => {
    const kept: Record<string, unknown> = {};
    if (!o || typeof o !== 'object' || Array.isArray(o)) return kept;
    for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
      if (typeof v === 'string') {
        // `$name` refers to a direct dependency's own spec.
        if (/^\$/.test(v) ? isNpmPackageName(v.slice(1)) : isRegistrySpec(v)) kept[k] = v;
        else unchecked.push({ name: `${at}${k}`, field: 'overrides', kind: npmSpecKind(v) === 'registry' ? 'other' : npmSpecKind(v) as UncheckedNpmDep['kind'], spec: v });
      } else if (v && typeof v === 'object' && !Array.isArray(v)) kept[k] = scrubOverrides(v, `${at}${k} > `);
      else unchecked.push({ name: `${at}${k}`, field: 'overrides', kind: 'other', spec: JSON.stringify(v).slice(0, 120) });
    }
    return kept;
  };
  if (src.overrides !== undefined) out.overrides = scrubOverrides(src.overrides, '');
  return { text: JSON.stringify(out, null, 2), unchecked, registry: [...registry] };
}

/** What the npm leg found: registry dependencies checked, findings for those majors behind, and every dependency not checked. */
interface NpmLegResult { declared: number; checked: number; outdated: number; findings: NormalizedFinding[]; failure: { offline: boolean; message: string } | null }

/** One `npm outdated --json` entry: its versions when npm reported an installed one, else null (not checked). */
function outdatedVersions(info: unknown): { current: string; latest: string; wanted: string } | null {
  if (!info || typeof info !== 'object' || Array.isArray(info)) return null;
  const e = info as NpmOutdatedEntry;
  if (typeof e.current !== 'string' || typeof e.latest !== 'string' || !e.current || !e.latest) return null;
  return { current: e.current, latest: e.latest, wanted: typeof e.wanted === 'string' ? e.wanted : '' };
}

/**
 * The version npm installed for `name` in the private directory, read from
 * node_modules/<name>/package.json; null when it is not there as a real
 * directory (a symlink is a link, not an install from the registry). `name`
 * passed isNpmPackageName, so it is one path segment, or two after a scope.
 */
async function installedVersion(work: string, name: string): Promise<string | null> {
  try {
    const dir = join(work, 'node_modules', name);
    if (!(await lstat(dir)).isDirectory()) return null;
    const read = await readRegularFile(join(dir, 'package.json'));
    if (!read.ok) return null;
    const v = (JSON.parse(read.content) as { version?: unknown }).version;
    return typeof v === 'string' && v ? v : null;
  } catch {
    return null;
  }
}

/**
 * The dependency an `npm outdated --json` key names: npm 11 keys an alias as
 * `<alias>:<target>@<range>` (measured: `g-alias:express@^4`), every other
 * dependency by its name. A package name has no `:`.
 */
function outdatedKeyName(key: string): string {
  const i = key.indexOf(':');
  return i > 0 ? key.slice(0, i) : key;
}

/**
 * The npm leg (opt-in only): `npm install` then `npm outdated --json` in a
 * private directory holding only the adapter's own package.json. A registry
 * dependency counts as checked only when npm installed it (npm outdated
 * reports its current version, or node_modules holds it and npm outdated does
 * not list it); every other one goes into `unchecked`, by name, also when the
 * leg fails or throws.
 */
async function npmLeg(unchecked: UncheckedNpmDep[]): Promise<NpmLegResult> {
  /** The registry dependencies not (yet) checked or named: named if anything goes wrong. */
  const remaining = new Set<string>();
  let declared = 0;
  const nameRemaining = (message: string) => {
    for (const name of remaining) unchecked.push({ name, field: 'dependencies', kind: 'leg-failed', spec: message.slice(0, 80) });
    remaining.clear();
  };
  try {
    return await withScanTempDir('libyear-npm', async (dir) => {
      claimRepoCodeScratch('libyear', dir);
      const pkgText = await regularTargetFile(`${SCAN_TARGET}/package.json`);
      if (pkgText === null) throw new Error('package.json is not a regular file in the repository, so npm dependencies were not checked');
      const manifest = libyearNpmManifest(pkgText);
      unchecked.push(...manifest.unchecked);
      for (const name of manifest.registry) remaining.add(name);
      declared = remaining.size;
      const result: NpmLegResult = { declared, checked: 0, outdated: 0, findings: [], failure: null };
      if (declared === 0) return result;
      const userrc = join(dir, 'npmrc-user');
      const globalrc = join(dir, 'npmrc-global');
      await writeFile(userrc, '', { flag: 'wx', mode: 0o600 });
      await writeFile(globalrc, '', { flag: 'wx', mode: 0o600 });
      const work = join(dir, 'project');
      await mkdir(work, { mode: 0o700 });
      // The ONLY file in npm's directory. No repository lockfile (LIBYEAR_NPM_LOCKFILES) is ever copied:
      // one with link entries made npm link /app and read /app/package.json (VERDICT-19).
      await writeFile(join(work, 'package.json'), manifest.text, { flag: 'wx', mode: 0o600 });
      const flags = libyearNpmFlags(userrc, globalrc);
      await execArgvTolerant('libyear', 'npm', ['install', ...flags], { cwd: work, maxBuffer: 20 * 1024 * 1024, timeout: 120000 });
      // npm outdated returns exit code 1 when there are outdated packages.
      const { stdout } = await execArgvTolerant('libyear', 'npm', ['outdated', '--json', ...flags], { cwd: work, maxBuffer: 20 * 1024 * 1024, timeout: 60000 });
      // `npm outdated --json` prints `{}` when everything is current, so empty stdout means npm did not run.
      if (!stdout.trim()) {
        result.failure = { offline: false, message: 'npm outdated printed nothing' };
        nameRemaining(result.failure.message);
        return result;
      }
      let parsed: unknown;
      try { parsed = JSON.parse(stdout.trim()); } catch { parsed = null; }
      const failure = npmOutdatedFailure(parsed);
      if (failure) {
        result.failure = { offline: NPM_OFFLINE_CODES.has(failure.code), message: `${failure.code ? `${failure.code}: ` : ''}${failure.summary}` };
        nameRemaining(result.failure.message);
        return result;
      }
      for (const [key, info] of Object.entries(parsed as Record<string, unknown>)) {
        const name = outdatedKeyName(key);
        // Only the dependencies of the private package.json are counted (npm lists no others).
        if (!remaining.has(name)) continue;
        remaining.delete(name);
        const v = outdatedVersions(info);
        if (!v) {
          // Listed with no installed version (npm's MISSING): npm could not install it, so it was not checked.
          const wanted = info && typeof info === 'object' ? (info as NpmOutdatedEntry).wanted : undefined;
          unchecked.push({ name, field: 'npm outdated', kind: 'not-installed', spec: typeof wanted === 'string' ? wanted : 'no installed version' });
          continue;
        }
        result.checked++;
        const majors = majorsBehind(v.current, v.latest);
        if (majors === 0) continue;
        result.outdated++;
        result.findings.push({
          ruleId: 'LIBYEAR-OUTDATED-NPM',
          severity: behindSeverity(majors),
          title: `Outdated: ${name} ${v.current} → ${v.latest} (${majors} major${majors > 1 ? 's' : ''} behind)`,
          description: `Package "${name}" is at version ${v.current} but ${v.latest} is available. ` +
            `${majors} major version${majors > 1 ? 's' : ''} behind. Outdated dependencies miss security patches and bug fixes.`,
          filePath: 'package.json', lineNumber: null, columnNumber: null, codeSnippet: null,
          cweId: 'CWE-1104', owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
          fixAvailable: true,
          fixDescription: `Update ${name} to ${v.latest}: npm install ${name}@${v.latest}`,
          metadata: { package: name, current: v.current, latest: v.latest, wanted: v.wanted, majorsBehind: majors },
        });
      }
      // Not listed by npm outdated: checked and current ONLY if npm installed it. A failed install leaves it out
      // of node_modules, and npm outdated then lists nothing for a package the registry does not have
      // (measured: a 404 dependency gave `{}`).
      for (const name of [...remaining]) {
        remaining.delete(name);
        const version = await installedVersion(work, name);
        if (version) result.checked++;
        else unchecked.push({ name, field: 'dependencies', kind: 'not-installed', spec: 'npm did not install it' });
      }
      return result;
    });
  } catch (e) {
    const message = e instanceof Error ? e.message : 'npm outdated check failed';
    logger.warn({ error: e }, 'libyear npm leg failed');
    // The names it had not checked are kept, never lost with the exception.
    nameRemaining(message);
    return { declared, checked: 0, outdated: 0, findings: [], failure: { offline: false, message } };
  }
}

/** "a, b, c and 2 more", for a sentence. */
function cutList(names: readonly string[], max = 5): string {
  return names.length > max ? `${names.slice(0, max).join(', ')} and ${names.length - max} more` : names.join(', ');
}

function majorsBehind(current: string, latest: string): number {
  const cMajor = parseInt(current.split('.')[0] || '0', 10);
  const lMajor = parseInt(latest.split('.')[0] || '0', 10);
  return Math.max(0, lMajor - cMajor);
}

function behindSeverity(majors: number): Severity {
  if (majors >= 3) return 'high';
  if (majors >= 2) return 'medium';
  if (majors >= 1) return 'low';
  return 'info';
}

/** Why the npm leg did not run, in the gate's own words: not opted in, or opted in with no usable repo-runner. */
const gateText = (): string => (repoCodeOptedIn() ? REPO_CODE_ISOLATION_SKIP_TEXT : REPO_CODE_SKIP_TEXT);

/** The skip when the only leg is the npm one and it is not opted in: the leg named with its reason (the repo-code skip's own words, and the opt-in variable). */
function libyearNotRun(startTime: number): ScannerResult {
  const base = repoCodeSkip('libyear', startTime);
  const part = `npm leg (the dependencies in package.json): ${gateText()}`;
  return { ...base, skipHint: `NOT checked: ${part}. ${base.skipHint}`, rawOutput: `libyear NOT RUN: ${part}` };
}

/** The Python dependency files of the target: the inventory's, plus the top-level ones the adapter always looked for (so an incomplete listing does not lose them). */
function pythonManifests(manifests: DependencyManifests): ManifestFile[] {
  const files = manifests.files.filter((f) => f.ecosystem === 'pypi');
  for (const name of ['requirements.txt', 'pyproject.toml', 'setup.py']) {
    if (files.some((f) => f.rel === name) || !existsSync(`${SCAN_TARGET}/${name}`)) continue;
    const found = classifyManifest(name);
    if (found) files.push(found);
  }
  return files;
}

/** What the Python leg could not answer, as one sentence; '' when it answered for everything it read. */
function pythonGap(py: PythonFreshness): string {
  const parts: string[] = [];
  if (py.indexUnreachable) parts.push(`the package index (pypi.org) could not be reached (${py.indexError ?? 'no answer'}), so no Python dependency was compared`);
  if (py.unpinned.length) parts.push(`${py.unpinned.length} Python dependenc${py.unpinned.length === 1 ? 'y has' : 'ies have'} no pinned version, so freshness is unknown (pin the version or commit a lockfile): ${nameNotChecked(py.unpinned)}`);
  // When the index did not answer at all, the packages are not listed one by one a second time.
  const others = py.indexUnreachable ? py.notChecked.filter((n) => !/^the index did not answer/.test(n.why)) : py.notChecked;
  if (others.length) parts.push(`${others.length} Python dependenc${others.length === 1 ? 'y was' : 'ies were'} not compared: ${nameNotChecked(others)}`);
  // setup.py / setup.cfg next to a file that was read is the usual build shim; alone, it is the project's whole declaration.
  const unread = py.filesNotRead.filter((f) => py.filesRead.length === 0 || !/^(setup\.py is a program|no reader for setup\.cfg)/.test(f.why));
  if (unread.length) parts.push(`${unread.length} Python dependency file${unread.length === 1 ? ' was' : 's were'} not read: ${unread.slice(0, 5).map((f) => `${f.file} (${f.why})`).join(', ')}${unread.length > 5 ? ` and ${unread.length - 5} more` : ''}`);
  return parts.join('; ');
}

export async function runLibyear(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  let totalPackages = 0;
  let outdatedCount = 0;
  /** A leg that ran and failed: the packages it covers were NOT checked. */
  const legFailures: Array<{ leg: 'npm'; offline: boolean; message: string }> = [];
  /** npm dependencies the leg did not compare with the registry (not registry specs, not installed, or the leg failed). */
  const uncheckedDeps: UncheckedNpmDep[] = [];

  try {
    // Dependency files anywhere in the project, not only at its top
    // (dependency-manifests.ts): `requirements-dev.txt`, `home/requirements.txt`
    // and `services/api/pyproject.toml` are a Python project's too.
    const hasNpm = existsSync(`${SCAN_TARGET}/package.json`);
    let manifests: DependencyManifests;
    try { manifests = await findDependencyManifests(SCAN_TARGET); } catch { manifests = { files: [], status: 'failed' }; }
    const pythonFiles = pythonManifests(manifests);
    const hasPython = pythonFiles.length > 0;
    /** package.json files below the top: the npm leg reads the top-level one only. */
    const nestedNpm = hasNpm ? [] : manifests.files.filter((f) => f.format === 'package.json' && f.rel !== 'package.json');

    if (!hasNpm && !hasPython) {
      if (nestedNpm.length > 0) {
        return {
          scanner: 'libyear',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint: `Dependency freshness was NOT checked: the project's package.json files are in sub-directories (${nameManifests(nestedNpm)}), and the npm check reads the top-level package.json only.`,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: `package.json only in sub-directories: ${nameManifests(nestedNpm)}`,
        };
      }
      if (manifests.status !== 'ok') {
        return {
          scanner: 'libyear',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint: 'Dependency freshness was NOT checked: the file listing of the project was incomplete, so whether it has a package.json or a Python dependency file is unknown.',
          findings: [],
          duration: Date.now() - startTime,
        };
      }
      return {
        scanner: 'libyear',
        success: true,
        skipped: true,
        skipReason: 'no_package_manifest',
        skipHint: 'No package.json and no Python dependency file (requirements*.txt, pyproject.toml, setup.py, setup.cfg, Pipfile, or a lockfile) was found anywhere in the project, so there is no dependency list whose age could be checked. '
          + 'If the project has dependencies, declare them in one of those files and commit it.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json or Python dependency file found',
      };
    }

    const optIn = repoCodeAllowed();
    // The npm leg runs only with the operator opt-in (see LIBYEAR_NPM_LOCKFILES):
    // without it, no npm process, no private copy, and a visible gap.
    const npmNotOptedIn = hasNpm && !optIn;
    const npmRuns = hasNpm && optIn;

    // Only an npm project, and its leg is not opted in: nothing can run.
    if (npmNotOptedIn && !hasPython) return libyearNotRun(startTime);

    if (npmRuns) {
      const npm = await npmLeg(uncheckedDeps);
      totalPackages += npm.checked;
      outdatedCount += npm.outdated;
      findings.push(...npm.findings);
      if (npm.failure) legFailures.push({ leg: 'npm', ...npm.failure });
      // Registry dependencies exist and none was checked: never a clean "0 packages checked".
      else if (npm.declared > 0 && npm.checked === 0) legFailures.push({ leg: 'npm', offline: false, message: `none of the ${npm.declared} registry dependencies was checked` });
    }

    // The Python leg: no opt-in needed, nothing of the repository is run (python-freshness.ts).
    let py: PythonFreshness | null = null;
    if (hasPython) {
      py = await checkPythonFreshness(SCAN_TARGET, pythonFiles);
      totalPackages += py.checked;
      outdatedCount += py.outdated;
      findings.push(...py.findings);
    }
    const pyGap = py ? pythonGap(py) : '';
    const pyNothingDeclared = !!py && py.checked === 0 && !pyGap;

    logger.info({ totalPackages, outdatedCount, findingsCount: findings.length, python: py ? { files: py.filesRead.length, checked: py.checked, libyears: py.libyears, unpinned: py.unpinned.length, notChecked: py.notChecked.length } : null }, 'Libyear scan completed');
    const failed = new Set(legFailures.map((f) => f.leg));
    const notChecked = legFailures.length
      ? ` -- NOT checked: ${legFailures.map((f) => `${f.leg} (${f.message.slice(0, 200)})`).join('; ')}`
      : '';
    const depsText = uncheckedDeps.map((d) => `${d.name} (${d.kind === 'file' ? 'file:/path' : d.kind}: ${d.spec.slice(0, 80)})`).join(', ');
    const uncheckedText = uncheckedDeps.length
      ? ` -- NOT checked: ${uncheckedDeps.length} npm dependenc${uncheckedDeps.length === 1 ? 'y' : 'ies'} not from the registry or not installed: ${depsText.slice(0, 800)}`
      : '';
    const npmGate = npmNotOptedIn ? `npm leg (the dependencies in package.json): ${gateText()}` : '';
    const pythonText = py
      ? ` -- Python: ${py.checked} pinned version${py.checked === 1 ? '' : 's'} compared with pypi.org from ${py.filesRead.length ? cutList(py.filesRead) : 'no readable file'}, ${py.libyears} libyears behind in total`
        + (pyNothingDeclared ? ' (the files declare no dependency)' : '')
        + (pyGap ? ` -- NOT checked: ${pyGap.slice(0, 1200)}` : '')
      : '';
    const npmGateText = npmGate ? ` -- NOT checked: ${npmGate}` : '';

    // A Python project whose files declare nothing, and no npm leg: there is no dependency list to check.
    if (pyNothingDeclared && !hasNpm) {
      return {
        scanner: 'libyear', success: true, skipped: true, skipReason: 'no_package_manifest', findings: [], duration: Date.now() - startTime,
        skipHint: `The project's Python dependency file${py!.filesRead.length === 1 ? '' : 's'} (${cutList(py!.filesRead)}) declare${py!.filesRead.length === 1 ? 's' : ''} no dependency, so there is no version whose age could be checked.`,
        rawOutput: `No dependency declared in ${cutList(py!.filesRead)}`,
      };
    }

    // Every gap, the one an operator can lift first. A leg that did not run or could not answer is
    // unknown, never clean; the findings of what was compared are kept.
    const gaps: Array<{ reason: 'repo_code_not_opted_in' | 'repo_code_isolation_unavailable' | 'analysis_incomplete' | 'tool_unavailable_offline'; hint: string }> = [];
    if (npmGate) {
      // Not opted in, or opted in with no usable repo-runner: the gate's own reason and words.
      const gate = repoCodeSkip('libyear', startTime);
      gaps.push({
        reason: gate.skipReason === 'repo_code_isolation_unavailable' ? 'repo_code_isolation_unavailable' : 'repo_code_not_opted_in',
        hint: `NOT checked: ${npmGate}. ${gate.skipHint}`,
      });
    }
    if (legFailures.length) {
      gaps.push({
        reason: legFailures.every((f) => f.offline) ? 'tool_unavailable_offline' : 'analysis_incomplete',
        hint: `Dependency freshness was NOT checked for ${legFailures.map((f) => f.leg).join(' and ')}: ${scrubDiagnostic(legFailures[0].message, 300)}`
          + (uncheckedDeps.length ? `; not checked: ${depsText.slice(0, 500)}` : ''),
      });
    }
    // A failed npm leg names the unchecked dependencies in its own hint (below).
    if (uncheckedDeps.length && !legFailures.length) {
      gaps.push({
        reason: 'analysis_incomplete',
        hint: `Dependency freshness was NOT checked for ${uncheckedDeps.length} npm dependenc${uncheckedDeps.length === 1 ? 'y' : 'ies'}`
          + ` (only registry versions, ranges and dist-tags are checked; file:/link:/paths/tarballs/git/URL/workspace: and aliases of these are never installed;`
          + ` a dependency npm could not install is not checked): ${depsText.slice(0, 800)}`,
      });
    }
    if (pyGap) {
      const onlyOffline = py!.indexUnreachable && py!.unpinned.length === 0 && py!.filesNotRead.length === 0 && py!.notChecked.every((n) => /^the index did not answer/.test(n.why));
      gaps.push({
        reason: onlyOffline ? 'tool_unavailable_offline' : 'analysis_incomplete',
        hint: `Python dependency freshness was NOT fully checked: ${scrubDiagnostic(pyGap, 1200)}.`
          + (py!.indexUnreachable ? ' The check asks https://pypi.org/pypi/<name>/json for release dates; allow the scanner to reach pypi.org, or accept this as a coverage gap.' : ''),
      });
    }
    if (hasPython && manifests.status !== 'ok') {
      gaps.push({ reason: 'analysis_incomplete', hint: 'The file listing of the project was incomplete, so it may have Python dependency files that were not read.' });
    }
    const gapReason = gaps.find((g) => g.reason === 'repo_code_not_opted_in' || g.reason === 'repo_code_isolation_unavailable')?.reason
      ?? (gaps.length && gaps.every((g) => g.reason === 'tool_unavailable_offline') ? 'tool_unavailable_offline' as const : gaps.length ? 'analysis_incomplete' as const : undefined);
    const gapHint = gaps.map((g) => g.hint).join(' ');

    return {
      scanner: 'libyear', success: true, findings, duration: Date.now() - startTime,
      rawOutput: `${totalPackages} packages checked, ${outdatedCount} outdated by 1+ major versions${npmGateText}${notChecked}${uncheckedText}${pythonText}`,
      ...(gapReason ? { skipped: true, skipReason: gapReason, skipHint: gapHint.slice(0, 2400) } : {}),
      evidence: {
        checksPerformed: [
          ...(npmRuns && !failed.has('npm') ? ['npm dependency freshness check'] : []),
          ...(py && py.checked > 0 ? ['Python dependency freshness check (pinned versions against the PyPI release dates; nothing installed)'] : []),
          'Major version gap analysis',
        ],
        scanScope: `${totalPackages} packages checked for version freshness${npmGateText}${uncheckedText}${pythonText}`,
        rulesEvaluated: totalPackages,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Libyear scan failed');
    return { scanner: 'libyear', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
