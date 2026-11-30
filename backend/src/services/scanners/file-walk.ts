/**
 * Find files in the scan target from Node, without a shell, `grep` or `xargs`.
 *
 * The scanner images are Alpine, where `grep` is busybox: it rejects
 * `--include` and `-Z` (exit 2, "unrecognized option"), so the shell pipelines
 * kubeconform, kube-linter and giskard used for detection never matched
 * anything, and a repo with a valid Pod manifest was reported as having no
 * Kubernetes manifests. A file name is also never re-split here (a newline in a
 * name stays one path), and symlinks are not followed, so a link cannot pull a
 * file from outside the target into the scan.
 */
import { readdirSync, openSync, readSync, closeSync, statSync, createReadStream } from 'fs';
import { stat } from 'fs/promises';
import path from 'path';
import { skipsDir, dropsFile, type TrackedFiles } from './tracked-files.js';

/**
 * Directory names that hold dependencies, VCS data and build output. A walk
 * does not descend into one, except for the files git tracks there when the
 * caller passes the tracked set (tracked-files.ts): a name excludes only what
 * the repository does not commit.
 */
export const DEFAULT_EXCLUDED_DIRS: ReadonlySet<string> = new Set([
  '.git', 'node_modules', '.venv', 'venv', '__pycache__', '.next', 'dist', 'build', '.cache', '.tox', 'vendor',
]);

export interface WalkOptions {
  /** File extensions to keep, with the dot (`.yaml`). */
  exts: readonly string[];
  /** Like `find -maxdepth`: files directly in `root` are depth 1. */
  maxDepth?: number;
  excludeDirs?: ReadonlySet<string>;
  /** Stop after this many files. */
  limit?: number;
  /**
   * The files git tracks under `root` (`loadTrackedFiles`). With it, a
   * directory named in DEFAULT_EXCLUDED_DIRS is still walked for its tracked
   * files. A name the caller excludes for another reason (`.github`) stays
   * excluded whole.
   */
  tracked?: TrackedFiles | null;
}

/** Regular files under `root` with one of `exts`, in sorted order. */
export function walkFiles(root: string, opts: WalkOptions): string[] {
  const exts = new Set(opts.exts.map((e) => e.toLowerCase()));
  const maxDepth = opts.maxDepth ?? Number.POSITIVE_INFINITY;
  const exclude = opts.excludeDirs ?? DEFAULT_EXCLUDED_DIRS;
  const limit = opts.limit ?? Number.POSITIVE_INFINITY;
  // The excluded names the tracked-file exception applies to.
  const rescuable = new Set([...exclude].filter((n) => DEFAULT_EXCLUDED_DIRS.has(n)));
  const out: string[] = [];

  // Two walks, so a limit is filled by the ordinary walk first (the walk as it
  // is without a tracked set) and the tracked files under excluded names only
  // use the room that leaves (tracked-files.ts). `tracked` is null in the
  // first walk and the kept-files-only view in the second.
  const visit = (dir: string, depth: number, tracked: TrackedFiles | null): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return; // unreadable directory: skipped, as `find 2>/dev/null` did
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (out.length >= limit) return;
      const full = path.join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      const rel = path.relative(root, full);
      if (e.isDirectory()) {
        if (depth >= maxDepth) continue;
        if (!tracked) {
          if (!exclude.has(e.name)) visit(full, depth + 1, null);
        } else if (!(exclude.has(e.name) && !rescuable.has(e.name)) && !skipsDir(e.name, rel, rescuable, tracked)) {
          // On the way to, or inside, an excluded build name with tracked files. A name
          // the caller excludes for another reason (`.github`) stays excluded whole.
          visit(full, depth + 1, tracked);
        }
      } else if (e.isFile() && depth <= maxDepth && exts.has(path.extname(e.name).toLowerCase())) {
        if (tracked && dropsFile(rel, rescuable, tracked)) continue;
        out.push(full);
      }
    }
  };
  visit(root, 1, null);
  if (opts.tracked && out.length < limit) visit(root, 1, opts.tracked.rescuedOnly());
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The first `maxBytes` of a file as UTF-8, or null if it cannot be read. */
export function readHead(file: string, maxBytes = 2 * 1024 * 1024): string | null {
  let fd: number | null = null;
  try {
    fd = openSync(file, 'r');
    const buf = Buffer.alloc(maxBytes);
    const n = readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, n).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== null) { try { closeSync(fd); } catch { /* already closed */ } }
  }
}

/**
 * A whole file as UTF-8, up to `maxBytes`. `truncated` says the file is larger
 * and only its first `maxBytes` were read. null if it cannot be read.
 */
export function readWhole(file: string, maxBytes = 32 * 1024 * 1024): { text: string; truncated: boolean } | null {
  try {
    const size = statSync(file).size;
    const text = readHead(file, Math.min(size, maxBytes));
    return text === null ? null : { text, truncated: size > maxBytes };
  } catch {
    return null;
  }
}

/** Files from `files` whose content matches every pattern. */
export function filesMatchingAll(files: readonly string[], patterns: readonly RegExp[], limit = Number.POSITIVE_INFINITY): string[] {
  const out: string[] = [];
  for (const f of files) {
    if (out.length >= limit) break;
    const text = readHead(f);
    if (text !== null && patterns.every((p) => p.test(text))) out.push(f);
  }
  return out;
}

/**
 * A YAML file that declares both `kind:` and `apiVersion:` as keys (the old
 * grep's test, anchored to a key position; `- ` allows items of a `List`).
 */
const K8S_MARKERS: readonly RegExp[] = [/(^\uFEFF?|\n)[ \t-]*kind:/, /(^\uFEFF?|\n)[ \t-]*apiVersion:/];

/**
 * Kubernetes manifests under `root`: `.yaml`/`.yml` files containing both
 * markers. `.github` is excluded too (workflow files are YAML, never manifests).
 */
export function findK8sManifests(root: string, opts: { maxDepth?: number; limit?: number; tracked?: TrackedFiles | null } = {}): { yaml: string[]; manifests: string[] } {
  const exclude = new Set([...DEFAULT_EXCLUDED_DIRS, '.github']);
  const yaml = walkFiles(root, { exts: ['.yaml', '.yml'], maxDepth: opts.maxDepth, excludeDirs: exclude, tracked: opts.tracked });
  return { yaml, manifests: filesMatchingAll(yaml, K8S_MARKERS, opts.limit) };
}

/** Kind detection reads each manifest file whole, up to this many bytes. */
export const MANIFEST_FILE_CAP = 32 * 1024 * 1024;
/** Bytes read across all manifest files in one scan; files past it are not read. */
export const MANIFEST_TOTAL_BUDGET = 128 * 1024 * 1024;
/** A YAML document up to this size is parsed; a larger one is read line by line. */
export const MANIFEST_DOC_PARSE_CAP = 1024 * 1024;
/**
 * YAML documents parsed per scan. Parsing is the cost: 128 MiB of tiny
 * documents (`k: v` / `---`) is ~16 million parses, minutes of CPU. Past the
 * cap documents are not parsed and their files are named as incomplete.
 */
export const MANIFEST_DOC_LIMIT = 50_000;
const MANIFEST_CHUNK = 1024 * 1024;
/** The scan yields to the event loop when it has run this long without doing so. */
const MANIFEST_YIELD_MS = 20;
const yieldNow = () => new Promise<void>((r) => setImmediate(r));

/** The kinds in one YAML document's text (kube-linter's `manifestKinds`). */
export type KindsOf = (doc: string) => string[];

export interface ManifestFile {
  file: string;
  kinds: string[];
  /**
   * A document too large to parse whose kinds cannot be read line by line: a
   * `kind: List` (its items' kinds are indented) or a flow-style mapping.
   */
  unparsed: boolean;
}

export interface ManifestFileScan {
  manifests: ManifestFile[];
  /** YAML files larger than the per-file cap: only the first cap bytes were read. */
  truncated: string[];
  /** YAML files not read at all, because the total read budget was used up. */
  unread: string[];
  /** YAML files with documents left unparsed because MANIFEST_DOC_LIMIT was reached. */
  docCapped: string[];
}

/** Where file sizes and text come from (the filesystem, or a test's fixtures). */
export interface ManifestSource {
  /** Size in bytes, or null if the file cannot be read. */
  size(file: string): Promise<number | null>;
  /** The first `maxBytes` of the file as UTF-8 text, in chunks. */
  chunks(file: string, maxBytes: number): AsyncIterable<string>;
}

export const fsManifestSource: ManifestSource = {
  async size(file) {
    try { return (await stat(file)).size; } catch { return null; }
  },
  chunks(file, maxBytes) {
    return createReadStream(file, { encoding: 'utf8', highWaterMark: MANIFEST_CHUNK, start: 0, end: Math.max(0, maxBytes - 1) });
  },
};

const COL0_KIND = /^kind:[ \t]*["']?([A-Za-z][A-Za-z0-9]*)/;

/**
 * Scan one manifest's text as it streams in, holding at most one document of
 * `maxDocBytes` plus one chunk. A leading UTF-8 BOM is dropped. The two
 * discovery markers (`kind:` and `apiVersion:` as keys) are tested on every
 * line of the file, so a manifest whose first megabytes are a comment header or
 * a settings document is still found. Documents are split on `---` lines as in
 * `manifestKinds`; each one up to `maxDocBytes` goes to `kindsOf`. A larger one
 * is not parsed: its kind is its column-0 `kind:` line, and when that kind is
 * `List`, or there is none and the document is flow style, it is `unparsed`.
 */
export async function scanManifestText(
  chunks: AsyncIterable<string>,
  kindsOf: KindsOf,
  maxDocBytes = MANIFEST_DOC_PARSE_CAP,
): Promise<{ markers: boolean; kinds: string[]; unparsed: boolean }> {
  let hasKind = false;
  let hasApi = false;
  let unparsed = false;
  const kinds: string[] = [];
  let doc: string[] = [];
  let docLen = 0;
  let oversized = false;
  let col0: string | null = null;
  let flow = false;
  let seenContent = false;

  const endDoc = () => {
    if (!oversized) {
      const text = doc.join('');
      if (text.trim()) kinds.push(...kindsOf(text));
    } else {
      if (col0) kinds.push(col0);
      if (col0 === 'List' || (!col0 && flow)) unparsed = true;
    }
    doc = []; docLen = 0; oversized = false; col0 = null; flow = false; seenContent = false;
  };
  const line = (l: string) => {
    if (l.startsWith('---')) { endDoc(); return; }
    if (!hasKind && /^[ \t-]*kind:/.test(l)) hasKind = true;
    if (!hasApi && /^[ \t-]*apiVersion:/.test(l)) hasApi = true;
    if (!seenContent && l.trim() && !/^[ \t]*#/.test(l)) {
      seenContent = true;
      flow = /^[ \t]*[{[]/.test(l);
    }
    if (!col0) {
      const m = COL0_KIND.exec(l);
      if (m) col0 = m[1];
    }
    if (oversized) return;
    docLen += l.length + 1;
    if (docLen > maxDocBytes) { oversized = true; doc = []; return; }
    doc.push(`${l}\n`);
  };

  let carry = '';
  let first = true;
  let skipToEol = false;
  let lastYield = Date.now();
  for await (const chunk of chunks) {
    let s = chunk;
    if (first && s.length > 0) {
      first = false;
      if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    }
    if (skipToEol) {
      const nl = s.indexOf('\n');
      if (nl < 0) continue;
      s = s.slice(nl + 1);
      skipToEol = false;
    }
    const parts = (carry + s).split('\n');
    carry = parts.pop() ?? '';
    for (let i = 0; i < parts.length; i++) {
      line(parts[i]);
      if ((i & 1023) === 1023 && Date.now() - lastYield > MANIFEST_YIELD_MS) { await yieldNow(); lastYield = Date.now(); }
    }
    // A line longer than a document can hold: test its start, skip the rest.
    if (carry.length > maxDocBytes) { line(carry); carry = ''; skipToEol = true; }
  }
  if (carry) line(carry);
  endDoc();
  return { markers: hasKind && hasApi, kinds, unparsed };
}

/**
 * Scan `files` in order for Kubernetes manifests and their kinds, reading each
 * whole up to `maxFileBytes` and at most `maxTotalBytes` across all of them. A
 * file that would take the total past the budget is not read (`unread`), and
 * the next one is tried. No file's text is kept after it is scanned.
 */
export async function scanManifestFiles(
  files: readonly string[],
  parseKinds: KindsOf,
  opts: { limit?: number; maxFileBytes?: number; maxTotalBytes?: number; maxDocBytes?: number; maxDocs?: number } = {},
  source: ManifestSource = fsManifestSource,
): Promise<ManifestFileScan> {
  const limit = opts.limit ?? Number.POSITIVE_INFINITY;
  const cap = opts.maxFileBytes ?? MANIFEST_FILE_CAP;
  const budget = opts.maxTotalBytes ?? MANIFEST_TOTAL_BUDGET;
  const docLimit = opts.maxDocs ?? MANIFEST_DOC_LIMIT;
  const out: ManifestFileScan = { manifests: [], truncated: [], unread: [], docCapped: [] };
  let used = 0;
  let docs = 0;
  let current = '';
  // Counts every document parsed; past the limit a document is not parsed
  // and its file is named in `docCapped`.
  const kindsOf: KindsOf = (doc) => {
    if (docs >= docLimit) {
      if (out.docCapped[out.docCapped.length - 1] !== current) out.docCapped.push(current);
      return [];
    }
    docs++;
    return parseKinds(doc);
  };
  for (const file of files) {
    current = file;
    if (out.manifests.length >= limit) break;
    const size = await source.size(file);
    if (size === null || size === 0) continue;
    const want = Math.min(size, cap);
    if (used + want > budget) { out.unread.push(file); continue; }
    used += want;
    let r;
    try {
      r = await scanManifestText(source.chunks(file, want), kindsOf, opts.maxDocBytes);
    } catch {
      continue; // unreadable after stat: skipped, as an unreadable file always was
    }
    if (size > cap) out.truncated.push(file);
    if (r.markers) out.manifests.push({ file, kinds: r.kinds, unparsed: r.unparsed });
  }
  return out;
}

/** `findK8sManifests`'s walk, with each file scanned whole by `scanManifestFiles`. */
export async function scanK8sManifests(
  root: string,
  kindsOf: KindsOf,
  opts: { limit?: number; maxFileBytes?: number; maxTotalBytes?: number; tracked?: TrackedFiles | null } = {},
): Promise<ManifestFileScan & { yaml: string[] }> {
  const exclude = new Set([...DEFAULT_EXCLUDED_DIRS, '.github']);
  const yaml = walkFiles(root, { exts: ['.yaml', '.yml'], excludeDirs: exclude, tracked: opts.tracked });
  return { yaml, ...(await scanManifestFiles(yaml, kindsOf, opts)) };
}
