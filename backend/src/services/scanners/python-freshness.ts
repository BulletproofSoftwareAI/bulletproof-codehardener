/**
 * How old a Python project's pinned dependencies are, without pip and without
 * installing or running anything.
 *
 * The Python leg of libyear ran `pip3 install -r requirements.txt
 * --break-system-packages` into the scanner's own system Python and then
 * `pip3 list --outdated` with a 30 s bound. Measured 2026-11-14 in the
 * scanner-extended image: `pip3 list --outdated` takes more than 90 s there, so
 * the leg never produced a result, and the install both ran repository code
 * (a requirement can be `-e .`) and changed the scanner.
 *
 * This reads the versions the project pins, from its own files, and asks the
 * PyPI JSON API when each was released:
 *
 *   requirements*.txt   `name==1.2.3` (a range or a bare name is not a pin)
 *   pyproject.toml      PEP 621 / PEP 735 lists and the Poetry tables
 *   Pipfile             `name = "==1.2.3"`
 *   Pipfile.lock, poetry.lock, uv.lock, pdm.lock   the locked version
 *
 * Nothing of the repository is executed, so the leg needs no opt-in. What it
 * cannot answer is said, never counted as fresh: a dependency with no pinned
 * version, one installed from a URL or a path, one the index does not have, a
 * file it could not read, and everything when the index cannot be reached.
 */
import { readRegularFile } from '../../utils/read-regular-file.js';
import path from 'path';
import type { NormalizedFinding, Severity } from '../../types/index.js';
import type { ManifestFile } from './dependency-manifests.js';
import { parsePipfile, walkPyproject } from './package-validator.js';

/** The one host this leg requests. */
export const PYPI_JSON_BASE = 'https://pypi.org/pypi';
/** At most this many dependency files are read (a project has a handful). */
export const MAX_PYTHON_MANIFESTS = 200;
/** A dependency file larger than this is not read. */
export const MAX_PYTHON_MANIFEST_BYTES = 2 * 1024 * 1024;
/** At most this many distinct pinned packages are looked up; the rest are named as not checked. */
export const MAX_PYTHON_PACKAGES = 300;
/** Requests in flight at once. */
export const PYPI_CONCURRENCY = 6;
/** One request, headers and body. */
export const PYPI_REQUEST_TIMEOUT_MS = 15_000;
/** One answer. The largest measured (boto3, 2026-11-14) is 3.3 MB. */
export const PYPI_MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
/** With no answer from the index at all after this many requests, no further request is sent. */
export const PYPI_UNREACHABLE_GIVE_UP = 6;
/** The whole leg: a package whose turn comes after this is named as not checked. */
export const PYPI_TOTAL_BUDGET_MS = 120_000;

/** A name as PEP 508 allows it: letters, digits, `.`, `_`, `-`, starting and ending with a letter or digit. */
const PEP508_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
/** A PEP 503 normalised name: lower case runs of letters and digits joined by single hyphens. */
const NORMALISED_NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** A version as it may appear in a URL path or a message: PEP 440's characters only. */
const VERSION = /^[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}$/;

/** The PEP 503 normalised form of a package name, or null when it is not a valid name. Only this form reaches a URL. */
export function normalisePackageName(name: unknown): string | null {
  if (typeof name !== 'string' || !PEP508_NAME.test(name)) return null;
  const normalised = name.toLowerCase().replace(/[-_.]+/g, '-');
  return NORMALISED_NAME.test(normalised) ? normalised : null;
}

export type DependencyKind =
  /** An exact version: `==1.2.3`, a lockfile entry, or Poetry's bare `1.2.3`. */
  | 'pinned'
  /** A range, a wildcard or no constraint: which version is installed is decided at install time. */
  | 'unpinned'
  /** A URL, a path or a VCS reference: not installed from the index. */
  | 'direct'
  /** Not a valid package name or version. */
  | 'invalid';

export interface PythonDependency {
  /** PEP 503 normalised; '' when `kind` is `invalid`. */
  name: string;
  /** As written in the file, cut to 100 characters. */
  written: string;
  kind: DependencyKind;
  /** The pinned version when `kind` is `pinned`. */
  version: string | null;
  /** The constraint as written (for the report), cut to 80 characters. */
  constraint: string;
  /** The file, relative to the scan target. */
  source: string;
}

/** `>=1.0,<2`, `==1.2.3`, `~=4.2`, `==1.*`: one or more comparison clauses. */
const SPECIFIER_SET = /^(?:(?:~=|===?|!=|<=?|>=?)\s*[A-Za-z0-9][A-Za-z0-9.!+_*-]*\s*(?:,\s*|$))+$/;

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}...` : s);

function dependency(written: string, constraint: string, source: string, exactWhenBare: boolean): PythonDependency {
  const name = normalisePackageName(written);
  const c = constraint.trim();
  const base = { written: cut(written, 100), constraint: cut(c, 80), source };
  if (!name) return { ...base, name: '', kind: 'invalid', version: null };
  // A PEP 440 constraint is comparison clauses joined by commas; anything else after the name is not a requirement.
  if (!exactWhenBare && c !== '' && !SPECIFIER_SET.test(c)) return { ...base, name: '', written: cut(`${written}${c}`, 100), kind: 'invalid', version: null };
  // One exact clause: `==1.2.3` or `===1.2.3`, no wildcard, no second clause. Poetry writes an exact version bare.
  const exact = /^={2,3}\s*([^\s,;*]+)$/.exec(c) ?? (exactWhenBare ? /^([0-9][^\s,;*^~<>=!|]*)$/.exec(c) : null);
  if (exact) {
    if (!VERSION.test(exact[1])) return { ...base, name, kind: 'invalid', version: null };
    return { ...base, name, kind: 'pinned', version: exact[1] };
  }
  return { ...base, name, kind: 'unpinned', version: null };
}

/** One PEP 508 requirement string (`requests[socks]==2.31.0; python_version < "3.13"`). */
export function parseRequirement(spec: string, source: string): PythonDependency | null {
  const s = spec.trim();
  if (!s) return null;
  const direct = (written: string): PythonDependency => ({ name: normalisePackageName(written) ?? '', written: cut(written, 100), kind: 'direct', version: null, constraint: 'a URL, path or VCS reference', source });
  // A URL, a VCS reference or a path instead of a name.
  if (/^[A-Za-z][A-Za-z0-9+.-]*:/.test(s) || /^(\.{0,2}\/|~|[A-Za-z]:\\)/.test(s)) return direct(s.split(/[\s#]/)[0]);
  const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*/.exec(s);
  if (!m) return { name: '', written: cut(s, 100), kind: 'invalid', version: null, constraint: '', source };
  const rest = s.slice(m[0].length);
  // `name @ https://host/x.whl`: a direct reference.
  if (rest.startsWith('@')) return direct(m[1]);
  // The constraint ends at the environment marker; a parenthesised constraint (`name (>=1.0)`) is the same thing.
  const constraint = rest.split(';')[0].trim().replace(/^\((.*)\)$/, '$1');
  return dependency(m[1], constraint, source, false);
}

/** A pip requirements file. Options (`-r`, `-c`, `-e`, `--hash`, `--index-url`) name no index package and are left out; `-e`/a path/a URL is `direct`. */
export function parseRequirementsFile(text: string, source: string): PythonDependency[] {
  const out: PythonDependency[] = [];
  // A trailing backslash continues the line (pip-compile writes one `--hash` per line that way).
  for (const raw of text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!line) continue;
    const editable = /^(?:-e|--editable)(?:\s+|=)(.+)$/.exec(line);
    if (editable) { out.push({ name: '', written: cut(editable[1].trim(), 100), kind: 'direct', version: null, constraint: 'an editable install (-e)', source }); continue; }
    if (line.startsWith('-')) continue;
    const dep = parseRequirement(line.replace(/\s--[a-z-]+(?:=\S+|\s+\S+)?/g, ''), source);
    if (dep) out.push(dep);
  }
  return out;
}

/** pyproject.toml: PEP 621 / PEP 735 requirement lists, and the Poetry tables (a bare Poetry version is exact). `[build-system] requires` is read too. */
export function parsePyprojectFile(text: string, source: string): PythonDependency[] {
  const out: PythonDependency[] = [];
  walkPyproject(text, (spec) => {
    const dep = parseRequirement(spec, source);
    if (dep) out.push(dep);
  }, (name, version) => {
    out.push(dependency(name, version === '*' ? '' : version, source, true));
  });
  return out;
}

/** Pipfile: `name = "==1.2.3"`, `name = "*"`, `name = {version = ">=1"}`. */
export function parsePipfileFile(text: string, source: string): PythonDependency[] {
  return parsePipfile(text, source).map((p) => dependency(p.name, p.version, source, false));
}

/** Pipfile.lock: `{"default": {"name": {"version": "==1.2.3"}}, "develop": {...}}`. An entry without a version is a VCS, path or URL dependency. */
export function parsePipfileLock(text: string, source: string): PythonDependency[] {
  const parsed: unknown = JSON.parse(text);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not a JSON object');
  const out: PythonDependency[] = [];
  for (const section of ['default', 'develop']) {
    const table = (parsed as Record<string, unknown>)[section];
    if (!table || typeof table !== 'object' || Array.isArray(table)) continue;
    for (const [name, entry] of Object.entries(table as Record<string, unknown>)) {
      const version = entry && typeof entry === 'object' ? (entry as { version?: unknown }).version : undefined;
      if (typeof version === 'string') out.push(dependency(name, version, source, false));
      else out.push({ name: normalisePackageName(name) ?? '', written: cut(name, 100), kind: 'direct', version: null, constraint: 'no version (a VCS, path or URL dependency)', source });
    }
  }
  return out;
}

/**
 * poetry.lock, uv.lock and pdm.lock: `[[package]]` tables with `name` and `version`. A package whose
 * `source` is not a registry (uv: `{ virtual = "." }`, `{ editable = ... }`, `{ git = ... }`, `{ path = ... }`;
 * Poetry: `[package.source] type = "git"|"directory"|"file"|"url"`) is the project itself or a direct
 * dependency: not installed from the index.
 */
export function parseLockPackages(text: string, source: string): PythonDependency[] {
  const out: PythonDependency[] = [];
  const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
  for (const block of blocks) {
    // The package's own keys end at its first sub-table or at the next top-level table.
    const own = block.split(/^\[/m)[0];
    const name = /^name\s*=\s*"([^"]*)"/m.exec(own)?.[1];
    const version = /^version\s*=\s*"([^"]*)"/m.exec(own)?.[1];
    if (name === undefined) continue;
    const inlineSource = /^source\s*=\s*\{([^}]*)\}/m.exec(own)?.[1] ?? '';
    const tableSource = /^\[package\.source\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1] ?? '';
    const notIndex = /\b(virtual|editable|git|path|directory|url)\s*=/.test(inlineSource) || /^type\s*=\s*"(git|directory|file|url)"/m.test(tableSource);
    if (notIndex || version === undefined) {
      out.push({ name: normalisePackageName(name) ?? '', written: cut(name, 100), kind: 'direct', version: null, constraint: 'not from the index (the project itself, a path, a URL or a VCS reference)', source });
      continue;
    }
    out.push(dependency(name, `==${version}`, source, false));
  }
  return out;
}

type FileParser = (text: string, source: string) => PythonDependency[];
/** The formats this leg reads. setup.py is code and setup.cfg has no reader: a project that declares its dependencies only there is said to be unread. */
export const PYTHON_FILE_PARSERS: Partial<Record<ManifestFile['format'], FileParser>> = {
  requirements: parseRequirementsFile,
  pyproject: parsePyprojectFile,
  pipfile: parsePipfileFile,
  'pipfile-lock': parsePipfileLock,
  'poetry-lock': parseLockPackages,
  'uv-lock': parseLockPackages,
  'pdm-lock': parseLockPackages,
};

// ─── The index ──────────────────────────────────────────────────────────────

export type IndexAnswer =
  | { kind: 'found'; latest: string; released: Map<string, number> }
  | { kind: 'not_found' }
  | { kind: 'unreachable'; message: string }
  | { kind: 'error'; message: string };

/** `1.0` and `1.0.0` are one version, as are `1.0.0` and `v1.0.0`; anything else is compared as written, case-insensitively. */
function versionKey(v: string): string {
  const s = v.trim().toLowerCase().replace(/^v/, '');
  return /^\d+(\.\d+)*$/.test(s) ? s.replace(/(\.0)+$/, '') : s;
}

/** What the PyPI JSON document of a package says: its latest version and when each version was first uploaded. */
export function readIndexDocument(doc: unknown): IndexAnswer {
  if (!doc || typeof doc !== 'object') return { kind: 'error', message: 'the index answer is not a JSON object' };
  const info = (doc as { info?: unknown }).info;
  const latest = info && typeof info === 'object' ? (info as { version?: unknown }).version : undefined;
  const releases = (doc as { releases?: unknown }).releases;
  if (typeof latest !== 'string' || !releases || typeof releases !== 'object' || Array.isArray(releases)) return { kind: 'error', message: 'the index answer has no `info.version` or no `releases`' };
  const released = new Map<string, number>();
  for (const [version, files] of Object.entries(releases as Record<string, unknown>)) {
    if (!Array.isArray(files)) continue;
    let first = Infinity;
    for (const f of files) {
      const t = f && typeof f === 'object' ? Date.parse(String((f as { upload_time_iso_8601?: unknown }).upload_time_iso_8601 ?? '')) : NaN;
      if (Number.isFinite(t) && t < first) first = t;
    }
    if (Number.isFinite(first)) released.set(versionKey(version), first);
  }
  return { kind: 'found', latest, released };
}

/** Node's network failures (`fetch failed` carries the code on `cause`), and the request's own time bound. */
function unreachable(error: unknown): string | null {
  const e = error as { name?: string; code?: string; cause?: { code?: string; name?: string } } | null;
  const code = e?.cause?.code ?? e?.code ?? '';
  if (['EAI_AGAIN', 'ENOTFOUND', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'ENETUNREACH', 'EHOSTUNREACH', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_SOCKET'].includes(code)) return code;
  if (e?.name === 'TimeoutError' || e?.name === 'AbortError') return `no answer within ${PYPI_REQUEST_TIMEOUT_MS / 1000} s`;
  if (error instanceof TypeError && /fetch failed/i.test(error.message)) return 'the request failed';
  return null;
}

/** One GET of `https://pypi.org/pypi/<normalised name>/json`: bounded in time and size, no redirect followed. */
export async function askIndex(normalisedName: string): Promise<IndexAnswer> {
  // Only a normalised name is ever put in the URL (letters, digits, single hyphens).
  if (!NORMALISED_NAME.test(normalisedName)) return { kind: 'error', message: 'not a normalised package name' };
  try {
    const res = await fetch(`${PYPI_JSON_BASE}/${normalisedName}/json`, {
      method: 'GET', redirect: 'error', signal: AbortSignal.timeout(PYPI_REQUEST_TIMEOUT_MS), headers: { Accept: 'application/json' },
    });
    if (res.status === 404) { await res.body?.cancel().catch(() => {}); return { kind: 'not_found' }; }
    if (!res.ok) { await res.body?.cancel().catch(() => {}); return { kind: 'error', message: `the index answered HTTP ${res.status}` }; }
    const declared = Number(res.headers.get('content-length') ?? 0);
    if (declared > PYPI_MAX_RESPONSE_BYTES) { await res.body?.cancel().catch(() => {}); return { kind: 'error', message: `the index answer is larger than ${PYPI_MAX_RESPONSE_BYTES} bytes` }; }
    const reader = res.body?.getReader();
    if (!reader) return { kind: 'error', message: 'the index answer has no body' };
    const chunks: Uint8Array[] = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > PYPI_MAX_RESPONSE_BYTES) { await reader.cancel().catch(() => {}); return { kind: 'error', message: `the index answer is larger than ${PYPI_MAX_RESPONSE_BYTES} bytes` }; }
      chunks.push(value);
    }
    return readIndexDocument(JSON.parse(Buffer.concat(chunks).toString('utf8')));
  } catch (error) {
    const why = unreachable(error);
    if (why) return { kind: 'unreachable', message: why };
    return { kind: 'error', message: error instanceof Error ? cut(error.message, 120) : 'the request failed' };
  }
}

// ─── The leg ────────────────────────────────────────────────────────────────

export interface NotChecked { name: string; why: string; source: string }

export interface PythonFreshness {
  /** Dependency files read. */
  filesRead: string[];
  /** Dependency files not read, with the reason (a format with no reader, unreadable, too large, past the bound, invalid). */
  filesNotRead: Array<{ file: string; why: string }>;
  /** Distinct pinned package versions compared with the index. */
  checked: number;
  /** Of those, how many are at least one major version behind. */
  outdated: number;
  /** The sum, over the checked versions, of the years between its release and the latest release's. */
  libyears: number;
  findings: NormalizedFinding[];
  /** Declared with no pinned version anywhere in the project: freshness unknown. */
  unpinned: NotChecked[];
  /** Everything else that was not compared: direct references, invalid names, not on the index, not answered, past a bound. */
  notChecked: NotChecked[];
  /** True when the index was asked and never answered. */
  indexUnreachable: boolean;
  /** The first reason the index gave no answer, for the hint. */
  indexError: string | null;
}

function majorOf(version: string): number {
  const m = /^(?:\d+!)?v?(\d+)/i.exec(version.trim());
  return m ? parseInt(m[1], 10) : 0;
}

function severityOf(majors: number): Severity {
  if (majors >= 3) return 'high';
  if (majors >= 2) return 'medium';
  return 'low';
}

const YEAR_MS = 365.25 * 24 * 3600 * 1000;

export interface PythonFreshnessOptions {
  /** For tests: the index lookup. */
  ask?: (normalisedName: string) => Promise<IndexAnswer>;
  now?: () => number;
}

/**
 * Read `files` (paths relative to `root`, from the scan's file inventory) and compare every pinned
 * version with the index. Reads regular files inside `root` only; requests one host.
 */
export async function checkPythonFreshness(root: string, files: readonly ManifestFile[], options: PythonFreshnessOptions = {}): Promise<PythonFreshness> {
  const ask = options.ask ?? askIndex;
  const now = options.now ?? Date.now;
  const result: PythonFreshness = { filesRead: [], filesNotRead: [], checked: 0, outdated: 0, libyears: 0, findings: [], unpinned: [], notChecked: [], indexUnreachable: false, indexError: null };
  const deps: PythonDependency[] = [];

  const python = files.filter((f) => f.ecosystem === 'pypi');
  let read = 0;
  for (const f of python) {
    const parser = PYTHON_FILE_PARSERS[f.format];
    if (!parser) { result.filesNotRead.push({ file: f.rel, why: f.format === 'setup.py' ? 'setup.py is a program; it is not run' : `no reader for ${f.format}` }); continue; }
    if (read >= MAX_PYTHON_MANIFESTS) { result.filesNotRead.push({ file: f.rel, why: `past the ${MAX_PYTHON_MANIFESTS}-file bound` }); continue; }
    read++;
    // Confined to the target: the inventory's relative path, with no `..` segment, under `root`.
    const full = path.join(root, f.rel);
    if (f.rel.split('/').includes('..') || path.isAbsolute(f.rel) || !full.startsWith(`${root}${path.sep}`)) { result.filesNotRead.push({ file: cut(f.rel, 120), why: 'not a path inside the scan target' }); continue; }
    try {
      const read = await readRegularFile(full, { maxBytes: MAX_PYTHON_MANIFEST_BYTES });
      if (!read.ok && read.reason === 'not-regular') throw new Error('not a regular file (a symbolic link is not followed)');
      if (!read.ok) throw new Error(`larger than ${MAX_PYTHON_MANIFEST_BYTES} bytes`);
      deps.push(...parser(read.content, f.rel));
      result.filesRead.push(f.rel);
    } catch (e) {
      result.filesNotRead.push({ file: f.rel, why: e instanceof Error ? cut(e.message.replace(root, ''), 120) : 'unreadable' });
    }
  }

  // One entry per pinned (name, version); the first file that pins it is the one reported.
  const pinned = new Map<string, PythonDependency>();
  const pinnedNames = new Set<string>();
  for (const d of deps) {
    if (d.kind !== 'pinned' || d.version === null) continue;
    pinnedNames.add(d.name);
    const key = `${d.name} ${versionKey(d.version)}`;
    if (!pinned.has(key)) pinned.set(key, d);
  }
  const said = new Set<string>();
  for (const d of deps) {
    if (d.kind === 'pinned') continue;
    const label = d.name || d.written;
    if (said.has(`${d.kind} ${label}`)) continue;
    said.add(`${d.kind} ${label}`);
    if (d.kind === 'unpinned') {
      // Pinned elsewhere in the project (a lockfile, another requirements file): that version is the one checked.
      if (!pinnedNames.has(d.name)) result.unpinned.push({ name: d.name, why: d.constraint ? `no pinned version (${d.constraint})` : 'no pinned version', source: d.source });
    } else if (d.kind === 'direct') {
      if (!d.name || !pinnedNames.has(d.name)) result.notChecked.push({ name: label, why: d.constraint, source: d.source });
    } else {
      result.notChecked.push({ name: label, why: 'not a valid package name or version', source: d.source });
    }
  }

  const queue = [...pinned.values()];
  for (const d of queue.splice(MAX_PYTHON_PACKAGES)) result.notChecked.push({ name: `${d.name}==${d.version}`, why: `past the ${MAX_PYTHON_PACKAGES}-package bound`, source: d.source });

  // One request per package name, whatever the number of versions pinned for it.
  const byName = new Map<string, PythonDependency[]>();
  for (const d of queue) byName.set(d.name, [...(byName.get(d.name) ?? []), d]);
  const names = [...byName.keys()];
  const deadline = now() + PYPI_TOTAL_BUDGET_MS;
  let asked = 0;
  let answered = 0;
  let unanswered = 0;
  let next = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const name = names[next++];
      if (name === undefined) return;
      const versions = byName.get(name)!;
      const skip = (why: string) => { for (const d of versions) result.notChecked.push({ name: `${d.name}==${d.version}`, why, source: d.source }); };
      if (now() > deadline) { skip(`not asked: the ${PYPI_TOTAL_BUDGET_MS / 1000} s bound of the check was reached`); continue; }
      // The index is not there: after a round of requests with no answer at all, the rest are not sent
      // (each would wait for its own time bound).
      if (answered === 0 && unanswered >= PYPI_UNREACHABLE_GIVE_UP) { skip(`the index did not answer (not asked: the first ${unanswered} requests got no answer)`); continue; }
      asked++;
      const answer = await ask(name);
      if (answer.kind === 'unreachable') { unanswered++; result.indexError ??= answer.message; skip(`the index did not answer (${answer.message})`); continue; }
      answered++;
      if (answer.kind === 'not_found') { skip('not on the index (pypi.org)'); continue; }
      if (answer.kind === 'error') { result.indexError ??= answer.message; skip(answer.message); continue; }
      const latestAt = answer.released.get(versionKey(answer.latest));
      for (const d of versions) {
        const version = d.version!;
        const at = answer.released.get(versionKey(version));
        if (at === undefined) { result.notChecked.push({ name: `${d.name}==${version}`, why: 'the index has no release with this version', source: d.source }); continue; }
        result.checked++;
        const years = latestAt !== undefined && latestAt > at ? (latestAt - at) / YEAR_MS : 0;
        result.libyears += years;
        const majors = Math.max(0, majorOf(answer.latest) - majorOf(version));
        if (majors === 0) continue;
        result.outdated++;
        const plural = majors > 1 ? 's' : '';
        result.findings.push({
          ruleId: 'LIBYEAR-OUTDATED-PIP',
          severity: severityOf(majors),
          title: `Outdated: ${d.name} ${version} → ${answer.latest} (${majors} major${plural} behind)`,
          description: `Python package "${d.name}" is pinned at version ${version} (released ${new Date(at).toISOString().slice(0, 10)}) but ${answer.latest} is available`
            + `${latestAt !== undefined ? ` (released ${new Date(latestAt).toISOString().slice(0, 10)}, ${years.toFixed(1)} years later)` : ''}. `
            + `${majors} major version${plural} behind. Outdated dependencies miss security patches and bug fixes.`,
          filePath: d.source, lineNumber: null, columnNumber: null, codeSnippet: null,
          cweId: 'CWE-1104', owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
          fixAvailable: true,
          fixDescription: `Update ${d.name} to ${answer.latest}`,
          metadata: { package: d.name, current: version, latest: answer.latest, majorsBehind: majors, libyears: Number(years.toFixed(2)), releasedAt: new Date(at).toISOString(), ...(latestAt !== undefined ? { latestReleasedAt: new Date(latestAt).toISOString() } : {}) },
        });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(PYPI_CONCURRENCY, names.length) }, worker));
  result.indexUnreachable = asked > 0 && answered === 0;
  result.libyears = Number(result.libyears.toFixed(2));
  result.findings.sort((a, b) => a.title.localeCompare(b.title));
  return result;
}

/** "a (why), b (why) and 3 more", for a hint. */
export function nameNotChecked(list: readonly NotChecked[], max = 8): string {
  const shown = list.slice(0, max).map((n) => `${n.name} (${n.why}; ${n.source})`).join(', ');
  return list.length > max ? `${shown} and ${list.length - max} more` : shown;
}
