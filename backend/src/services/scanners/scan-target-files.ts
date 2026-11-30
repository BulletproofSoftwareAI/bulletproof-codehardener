import { createLogger } from '../../utils/logger.js';
import { assertSafeDirName, findExcludeArgv, ROOT_EXCLUDED_DIRS, SCAN_TARGET } from './scan-exclusions.js';
import { execArgvTolerant } from './argv-exec.js';
import { DEFAULT_EXCLUDED_DIRS } from './file-walk.js';
import { loadTrackedFiles, keptInExcludedDirs, dropsFile, DEPENDENCY_DIRS } from './tracked-files.js';
import { leftOutCounted, leftOutUncounted } from './left-out.js';
import type { LeftOutByDefault } from '../../types/index.js';

const logger = createLogger('scan-target-files');

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * THE ONE scan-target file enumeration (INC-C).
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * This module owns the `find` walk that was previously inlined in
 * `collectFileInventory` (pipeline.ts). It exists so that everything needing "the
 * list of files in the target" reads ONE walk rather than running its own:
 *
 *   - `collectFileInventory` (pipeline.ts)  — tallies extensions/languages
 *   - REQ-SB-SEC-074 third path             — per-file coverage
 *   - the WS1 chunk ledger (INC-J, BC-5)    — per-chunk artifact reachability
 *   - REQ-SB-061 (INC-F)
 *
 * **Why one walk and not one function called N times.** Two walks of the same
 * target can disagree — files land, builds write, containers churn — and a
 * coverage denominator that disagrees with the coverage numerator is exactly the
 * class of defect this workstream exists to remove. Callers take `paths` from a
 * single `enumerateScanTargetFiles()` result and share it.
 */

/**
 * Cap on the file walk. Files beyond this are never inventoried, which is
 * precisely "a file went uncovered" — the clause of mission law item 4 that
 * `REQ-SB-SEC-071` did NOT bind. The walk deliberately requests LIMIT + 1 so
 * "hit the cap" can be distinguished from "happens to contain exactly LIMIT
 * files" without a false positive.
 */
export const FILE_INVENTORY_LIMIT = 50000;

export interface ScanTargetFileList {
  /**
   * The retained paths, sorted by UTF-16 code unit, absolute, at most
   * `FILE_INVENTORY_LIMIT` long. Empty when `status` is `failed`.
   *
   * **This is scan-target-derived data (CISO C11).** Filenames are written by
   * whoever wrote the repository, i.e. by an attacker in the threat model this
   * platform is built for. Before any element reaches a log line, a prompt, a
   * report or a SARIF document it must go through `sanitizeScanPath` and then
   * whichever escaping that sink already requires — `escapeMarkdownField`
   * (reports/markdown-generator.ts:17) for markdown, `redactSecrets`
   * (llm-agent.ts:1512) for anything model-visible. Do NOT log these at `info`.
   */
  paths: string[];
  /**
   * Whether this list is a COMPLETE view of the target (REQ-SB-SEC-074).
   *
   *  - `ok`        — the walk finished inside its limit; `paths` is the whole tree.
   *  - `truncated` — the walk hit `FILE_INVENTORY_LIMIT`; files exist that were never
   *                  enumerated, so anything reasoning about "the tree" from this is
   *                  reasoning about a prefix of it.
   *  - `failed`    — the walk threw; the empty list is an ABSENCE of measurement, not
   *                  a measurement of zero.
   */
  status: 'ok' | 'truncated' | 'failed';
}

/**
 * Total order on paths by UTF-16 code unit.
 *
 * Deliberately NOT `localeCompare` and NOT the default `Array.prototype.sort`
 * comparator-by-omission: `localeCompare` is locale-sensitive, and a sort whose
 * result depends on `LANG` is itself an `NFR-SB-D005` violation dressed up as a
 * fix for one.
 */
function byCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Enumerate every file under `root`, excluding dependency/build/VCS directories
 * except for the files git tracks in them (a name excludes only untracked files).
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * DETERMINISM — what the sort closes, and what CANNOT be closed. Read before
 * "improving" this (`NFR-SB-D005`).
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * CLOSED: **ordering** determinism. `find` emits in filesystem `readdir` order,
 * which is neither sorted nor guaranteed stable across hosts. Sorting makes
 * `paths` — and therefore every count and every per-file record derived from it —
 * identical across runs for any target under the limit, which is every target
 * under the limit, i.e. the overwhelming majority.
 *
 * NOT CLOSED — DISCLOSED RESIDUAL: **set** determinism under truncation. When the
 * tree exceeds the cap, the retained files are whichever ones `find` emitted
 * first; sorting after the cut reorders that set, it does not choose it.
 *
 * The requirement row reads, verbatim (docs/BRD-scanner-blindness.md:722):
 *
 *   "Coverage and skip data MUST be deterministic for a given scan input — no
 *    non-deterministic ordering or timing-dependent counts in persisted coverage."
 *
 * **That row grants no exception for large targets, and this comment does not
 * create one.** State it plainly: NFR-SB-D005 is MET at or under the cap and UNMET
 * above it. The breach is not confined to this in-memory list — for an over-cap
 * target `byExtension` / `byLanguage` are tallies of a set the filesystem chose,
 * and those become the PERSISTED `checksPerformed` / `targetsAnalyzed` coverage
 * fields at pipeline.ts:1281-1287, which is the exact noun the row names.
 *
 * An earlier revision of this comment claimed the property was "NOT CLOSEABLE" and
 * that bounded enumeration and a deterministic set are "mutually exclusive". That
 * was an overclaim and is withdrawn: a walk that reads directories IN PROCESS and
 * visits each directory's entries in sorted order has a deterministic total visit
 * order, so stopping at N yields a deterministic set WITHOUT enumerating the whole
 * tree. The obstacle is cost and blast radius, not impossibility — and a residual
 * dressed as a technical impossibility is the failure mode this repo's own
 * convention names (docs/security/residual-risks/README.md, rule 4).
 *
 * WHY IT IS NOT CLOSED HERE — the two ways to close it, and what each costs:
 *
 *  1. `| LC_ALL=C sort |` before the `head`. **Do not.** It looks like it closes
 *     the gap and it does, at the price of a fail-open: the pipeline's exit status
 *     is `head`'s, so a `sort` that dies (spilled to a full `/tmp`, which is how
 *     `sort` handles input larger than memory) yields exit 0 with empty stdout, and
 *     this function would report `{ paths: [], status: 'ok' }` — a confident, silent
 *     claim that the target contains no files. That is the exit-status masking
 *     hazard already recorded at pipeline.ts:1164-1167, and widening a known
 *     fail-open to buy determinism is the wrong trade. It also defeats the cap:
 *     `sort` cannot emit its first line until it has read the last one, so the
 *     whole tree is enumerated anyway. Ratified by the conductor, 2026-08-07.
 *
 *  2. Replace `find` with an in-process sorted-DFS walk that stops at the cap.
 *     This genuinely closes it. It is also a rewrite of THE single source of truth
 *     for scan coverage: it must reproduce, exactly, this command's `-not -path`
 *     exclusion globs AND `findExcludeArgs`, its `-type f` treatment of symlinks,
 *     and its silent tolerance of unreadable directories (`2>/dev/null`). Any drift
 *     changes the file count SILENTLY — and that count is the corroboration ceiling
 *     `applyFileInventoryCounts` checks every scanner's `filesAnalyzed` against, and
 *     the number `gitleaks.ts` is hand-kept in sync with. Trading a disclosed
 *     determinism gap on over-cap targets for an undisclosed coverage-denominator
 *     drift on ALL targets is the worse trade at this scope.
 *
 * COMPENSATING CONTROL: an over-cap target never presents as fully covered. The
 * `truncated` status produces `file_inventory_truncated` via `fileCoverageGapResult`
 * (pipeline.ts), which caps the quality score at 600 and emits operator remediation
 * text. The non-deterministic set therefore only ever appears alongside an explicit
 * "this scan did not see the whole tree" signal — it is never silent.
 *
 * WHAT WOULD CHANGE THIS: (a) option 2 being funded as its own scoped change with
 * an exclusion-parity test against `find`, which is the real fix; (b) any target at
 * this deployment actually exceeding FILE_INVENTORY_LIMIT — acceptance here rests on
 * over-cap scans being the rare case that is already score-capped, not the norm;
 * (c) any consumer beginning to treat truncated coverage as a stable identity
 * (diffing, caching or attesting on it), which the current shape does not support.
 *
 * NOT YET SIGNED: per docs/security/residual-risks/README.md this belongs in a
 * `docs/security/residual-risks/NFR-SB-D005.md` record with an operator signature,
 * and rule 2 says an unsigned record accepts nothing. That file is outside this
 * change's scope and is REPORTED TO THE CONDUCTOR, not written here.
 */
export async function enumerateScanTargetFiles(
  root: string = SCAN_TARGET,
  limit: number = FILE_INVENTORY_LIMIT,
): Promise<ScanTargetFileList> {
  try {
    const { stdout } = await execArgvTolerant('scan-target-files', 'find', [
      root, '-type', 'f',
      ...[...DEFAULT_EXCLUDED_DIRS].flatMap((d) => ['-not', '-path', `*/${d}/*`]),
        // Root-anchored generated-artifact exclusions (scan-exclusions.ts). This
        // LOWERS the corroboration ceiling that applyFileInventoryCounts checks
        // every scanner's filesAnalyzed against, so any repo-wide file counter
        // that does NOT apply the same exclusion will exceed the ceiling and be
        // demoted to not_measured. gitleaks.ts is the one such counter today and
        // is kept in sync deliberately; see the note there.
        ...findExcludeArgv(root),
        // LIMIT + 1: asking for one more than we will keep is what makes
        // truncation DETECTABLE. Reading exactly LIMIT lines cannot distinguish
        // "the tree is bigger than we looked" from "the tree is exactly this
        // big", and guessing wrong in the permissive direction is the fail-open
        // this requirement exists to remove.
      ], { maxBuffer: 20 * 1024 * 1024, timeout: 30000, maxLines: limit + 1 },
    );

    // Splitting on newlines is what `find -print` allows; a path containing a
    // literal newline is therefore seen here as two bogus paths. That is a
    // pre-existing property of this walk, not something the extraction added,
    // and `-print0` cannot replace it without also replacing `head` (which
    // counts lines, not NUL records) and with it the LIMIT + 1 detection above.
    // Recorded rather than silently assumed: `sanitizeScanPath` still handles
    // newline-bearing input, because consumers may be fed paths from producers
    // other than this one.
    const walked = stdout.trim().split('\n').filter(Boolean);
    // `find` dropped every directory with a build/dependency NAME. The files
    // git tracks there are the repository's own and are added back
    // (tracked-files.ts): measured 2026-11-14, `*/build/*` alone removed 32 of
    // 105 tracked files (`build/*.py`, `tests/build/test_*.py`, the only
    // go.mod) from this inventory. The root-anchored generated-artifact
    // exclusion (scan-exclusions.ts) still applies to them.
    //
    // They never take room from the walk. The walk is cut at the limit first,
    // exactly as before the tracked-file rule; the tracked files are added
    // only in the room that leaves, in path order. (`build/` and `dist/` sort
    // before `src/`: added before the cut, a large committed build tree pushed
    // the project's own source out of a full inventory.) A tracked file that
    // does not fit makes the inventory `truncated`, as a walked one does.
    const rootExcluded = ROOT_EXCLUDED_DIRS.map((d) => `${root}/${d}/`);
    let truncated = walked.length > limit;
    walked.sort(byCodeUnit);
    const paths = truncated ? walked.slice(0, limit) : walked;
    if (!truncated) {
      const kept = keptInExcludedDirs(root, await loadTrackedFiles(root), DEFAULT_EXCLUDED_DIRS);
      const add = kept.paths.filter((p) => !rootExcluded.some((prefix) => p.startsWith(prefix)));
      const room = limit - paths.length;
      truncated = kept.truncated || add.length > room;
      paths.push(...add.slice(0, room));
      paths.sort(byCodeUnit);
    }

    return { paths, status: truncated ? 'truncated' : 'ok' };
  } catch (error) {
    // No paths in this log line: an error from `find` can carry scan-target
    // filenames in its stderr, and this is a `warn`, i.e. shipped (CISO C11a).
    logger.warn({ error }, 'Scan-target file enumeration failed — continuing without it');
    return { paths: [], status: 'failed' };
  }
}

/** Rule id of one inventory exclusion: `file-inventory.skip-dir-node-modules`, `file-inventory.root-reports`. */
export function inventoryRuleId(name: string, rootOnly = false): string {
  const kebab = name.replace(/^\./, 'dot-').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase();
  return rootOnly ? `file-inventory.root-${kebab}` : `file-inventory.skip-dir-${kebab}`;
}

const INVENTORY_SOURCE = 'backend/src/services/scanners/file-walk.ts DEFAULT_EXCLUDED_DIRS, applied by '
  + 'scan-target-files.ts enumerateScanTargetFiles (find -not -path */<name>/*) with the tracked-file rule of tracked-files.ts';
const ROOT_SOURCE = 'backend/src/services/scanners/scan-exclusions.ts ROOT_EXCLUDED_DIRS, applied by '
  + 'scan-target-files.ts enumerateScanTargetFiles (find -not -path <root>/<name>/*)';
const INVENTORY_NOTE = 'Left out of the file inventory (the scan\'s file count and coverage denominator); '
  + 'a scanner may still read them, see its own entry.';

const whyInventoryDir = (name: string): string => {
  if (name === '.git') return 'git\'s own object store and metadata, not the project\'s files.';
  if (['node_modules', 'vendor', '.venv', 'venv'].includes(name)) {
    return 'Installed or vendored third-party dependencies, which can be tens of thousands of files; the '
      + 'dependency scanners (trivy, grype, syft) read them on their own.';
  }
  return 'Build output and caches, which a build writes and the repository does not commit.';
};

const whatInventoryDir = (name: string): string => DEPENDENCY_DIRS.has(name)
  ? `Every file under a directory named \`${name}\`, at any depth, tracked by git or not (a tracked file `
    + `there is third-party code and is not kept). ${INVENTORY_NOTE} Examples are the directories.`
  : `Every file git does not track under a directory named \`${name}\`, at any depth (every file there when `
    + `the target is not a git checkout); the files git tracks there are inventoried. ${INVENTORY_NOTE} `
    + 'Examples are the directories.';

const whatRootDir = (name: string): string =>
  `Every file under \`${name}/\` at the target root, tracked by git or not; a \`${name}/\` directory deeper `
  + `in the tree is inventoried. ${INVENTORY_NOTE} Examples are the directories.`;

/**
 * What the file inventory (enumerateScanTargetFiles) left out, per rule, MEASURED
 * by a second listing of the same target: one `find` of the files under every
 * excluded directory name and the root-anchored directories, then the same
 * tracked-file rule the inventory applies (`dropsFile`), so a file the inventory
 * kept is never counted here. Every rule is listed, with count 0 when it matched
 * nothing.
 *
 * The listing is cut at `limit` files like the inventory; a cut listing makes
 * every count a lower bound and each `what` says so. A listing that fails leaves
 * every rule `not counted`, with the reason in `what`.
 *
 * Measured 2026-11-15 on a fixture (scan-target-files.left-out.test.ts): a git
 * checkout with untracked `node_modules/` (3 files), `web/node_modules/` (1),
 * `build/` holding 1 tracked and 1 untracked file, a tracked `vendor/` file and
 * `reports/` (2 files) at the root plus `docs/reports/x.md`: the inventory
 * listed `build/tracked.py` and `docs/reports/x.md` and none of the others; this
 * function counted node_modules 4, build 1, vendor 1, .git (the checkout's own
 * files) and root reports 2.
 */
export async function inventoryLeftOut(
  root: string = SCAN_TARGET,
  limit: number = FILE_INVENTORY_LIMIT,
): Promise<LeftOutByDefault[]> {
  const names = [...DEFAULT_EXCLUDED_DIRS];
  const rootNames = ROOT_EXCLUDED_DIRS.map(assertSafeDirName);
  const rules = [
    ...names.map((n) => ({ key: n, rule: { rule: inventoryRuleId(n), what: whatInventoryDir(n), why: whyInventoryDir(n), source: INVENTORY_SOURCE } })),
    ...rootNames.map((n) => ({ key: `/${n}`, rule: { rule: inventoryRuleId(n, true), what: whatRootDir(n), why: 'Generated scan artifacts (an earlier scan\'s output), not project source.', source: ROOT_SOURCE } })),
  ];

  let walked: string[];
  try {
    const terms: string[] = [];
    for (const n of names) terms.push(...(terms.length ? ['-o'] : []), '-path', `*/${n}/*`);
    for (const n of rootNames) terms.push('-o', '-path', `${root}/${n}/*`);
    const { stdout } = await execArgvTolerant('scan-target-files', 'find', [root, '-type', 'f', '(', ...terms, ')'],
      { maxBuffer: 20 * 1024 * 1024, timeout: 30000, maxLines: limit + 1 });
    walked = stdout.trim().split('\n').filter(Boolean);
  } catch (error) {
    logger.warn({ error }, 'Listing of the files the inventory leaves out failed — left-out counts not measured');
    return rules.map(({ rule }) => leftOutUncounted(
      { ...rule, what: `${rule.what} Not counted in this scan: the listing of these files failed.` }, 'files'));
  }

  const cut = walked.length > limit;
  if (cut) walked = walked.slice(0, limit);
  const tracked = await loadTrackedFiles(root);
  const counts = new Map<string, number>();
  const dirs = new Map<string, Set<string>>();
  const prefix = `${root}/`;
  for (const p of walked) {
    if (!p.startsWith(prefix)) continue;
    const rel = p.slice(prefix.length);
    const parts = rel.split('/');
    let key: string | null = null;
    let dir = '';
    if (parts.length > 1 && rootNames.includes(parts[0])) {
      key = `/${parts[0]}`;
      dir = parts[0];
    } else {
      if (!dropsFile(rel, DEFAULT_EXCLUDED_DIRS, tracked)) continue; // the inventory kept it
      const at = parts.findIndex((seg, i) => i < parts.length - 1 && DEFAULT_EXCLUDED_DIRS.has(seg));
      if (at < 0) continue;
      key = parts[at];
      dir = parts.slice(0, at + 1).join('/');
    }
    counts.set(key, (counts.get(key) ?? 0) + 1);
    if (!dirs.has(key)) dirs.set(key, new Set());
    dirs.get(key)!.add(sanitizeScanPath(dir));
  }

  return rules.map(({ key, rule }) => leftOutCounted(
    cut
      ? { ...rule, what: `${rule.what} At least this many: the listing stopped at ${limit.toLocaleString('en-US')} files.`, countKind: 'lower-bound' as const }
      : rule,
    counts.get(key) ?? 0, 'files', [...(dirs.get(key) ?? [])]));
}

/**
 * Render one scan-target path safe to place in a log line, a report cell, a
 * prompt or a SARIF string (CISO C11).
 *
 * Escapes the C0 range, DEL, and the C1 range as `\xNN`, and the backslash as
 * `\\`. That covers the classes no downstream escaper handles: `escapeMarkdownField`
 * (markdown-generator.ts:17-31) neutralizes markdown structure but passes ESC
 * through untouched, so an ANSI sequence in a filename reaches a terminal
 * intact; and a newline in a path terminates a markdown table row outright.
 *
 * **INJECTIVE, on purpose.** Escaping the escape character is what makes it so:
 * a real ESC becomes the four characters `\x1b`, while a path literally
 * containing `\x1b` becomes `\\x1b`, and the two never converge. A lossy
 * sanitizer would let two distinct files collapse to one value, and any consumer
 * that dedupes or keys on the sanitized form would then drop a file from
 * coverage while reporting success — a coverage lie, which is the entire subject
 * of this requirement. Asserted by test, not assumed.
 *
 * Deliberately does NOT markdown-escape. That stays `escapeMarkdownField`'s job,
 * applied after, matching the existing raw-then-escape ordering documented at
 * markdown-generator.ts:38-41.
 */
export function sanitizeScanPath(path: string): string {
  // \u0000-\u001f = C0 (includes TAB/LF/CR), \u007f = DEL, \u0080-\u009f = C1.
  // Written as unicode escapes; never as literal control characters in source.
  return path.replace(/[\\\u0000-\u001f\u007f-\u009f]/g, (ch) =>
    ch === '\\' ? '\\\\' : `\\x${ch.charCodeAt(0).toString(16).padStart(2, '0')}`,
  );
}

/**
 * Entry cap on a persisted read log (REQ-SB-051).
 *
 * An LLM analyzer's per-agent read log is already capped at `MAX_LIST_FILES`
 * (llm-agent.ts) — but `llm-vuln-scan` UNIONS the logs of up to
 * `LLM_SCAN_MAX_FOCUS_AREAS` fan-out agents plus a recon agent plus the confidence
 * pass, so the union's worst case is that cap multiplied by ten. This is
 * attacker-authored data on its way into a JSONB column, which is the blast radius
 * `FileInventory.paths` is explicitly kept OUT of (see its note in pipeline.ts).
 *
 * 1000 sits far above any read log a real scan produces — a focus-area shard reads
 * tens of files, not hundreds — so reaching this cap is a PATHOLOGY SIGNAL rather
 * than routine operation. That is the property being bought: truncation should be
 * rare enough that its occurrence is worth looking at.
 */
export const READ_LOG_MAX_PATHS = 1000;

/**
 * Character cap on a persisted read log, applied alongside {@link READ_LOG_MAX_PATHS}.
 *
 * An entry count alone does not bound BYTES. A path may run to `PATH_MAX`, and
 * `sanitizeScanPath` can quadruple a hostile one, so 1000 entries is worth up to
 * ~16 MB in the pathological case. At a realistic ~40 characters per path this cap
 * admits ~1600 entries, i.e. the ENTRY cap binds first on every ordinary target and
 * this one binds only when path LENGTH is the abuse.
 */
export const READ_LOG_MAX_CHARS = 64_000;

/**
 * Shape a set of read paths into the bounded, sanitized list that becomes
 * `ScanEvidence.filesReadLog` (REQ-SB-051).
 *
 * Sorted with `byCodeUnit` for the same reason the walk is (NFR-SB-D005: a sort
 * whose result depends on `LANG` is itself a determinism defect), deduplicated, and
 * sanitized with `sanitizeScanPath` — REUSING this module's existing path discipline
 * rather than restating a comparator and an escaper at the call site.
 *
 * **TRUNCATION IS NOT RECORDED HERE, AND IS NOT SILENT.** This function returns only
 * the list. The caller emits the TRUE cardinality beside it as
 * `evidence.filesAnalyzed`, and
 *
 *     filesReadLog.length < filesAnalyzed   ⟺   the list was cut
 *
 * is the truncation record — see the invariant on `ScanEvidence.filesReadLog`. A
 * boolean here would restate a fact those two fields already carry, at the price of
 * another synchronized declaration that could drift out of agreement with them.
 *
 * Sanitization is applied BEFORE the character budget is measured, so the budget
 * bounds what is actually stored rather than what was read.
 */
export function toEvidenceReadLog(paths: Iterable<string>): string[] {
  const sorted = [...new Set(paths)].sort(byCodeUnit);
  const out: string[] = [];
  let chars = 0;
  for (const raw of sorted) {
    if (out.length >= READ_LOG_MAX_PATHS) break;
    const safe = sanitizeScanPath(raw);
    // Checked BEFORE admission, so one very long path cannot carry the total past
    // the cap. A path that does not fit ENDS the list; it is never stored in a
    // shortened form, because a truncated path names a file that does not exist and
    // saying which files DO exist in the read log is this list's entire job.
    if (chars + safe.length > READ_LOG_MAX_CHARS) break;
    chars += safe.length;
    out.push(safe);
  }
  return out;
}
