/**
 * Root-anchored scan exclusions.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * SCOPE — read this before adding a caller.
 * ─────────────────────────────────────────────────────────────────────────────
 * This module is a DELIBERATE NARROWING, not a global "reports/ is excluded"
 * policy. It is wired into exactly four places:
 *
 *   1. pipeline.ts  collectFileInventory()   — the coverage-corroboration ceiling
 *   2. opengrep.ts  the `semgrep scan` invocation
 *   3. opengrep.ts  the evidence `filesAnalyzed` counter
 *   4. gitleaks.ts  the evidence `filesAnalyzed` counter  (ceiling parity only —
 *                   see the note in that file; gitleaks still SCANS reports/)
 *
 * gitleaks, trivy, deepeval and scancode all still READ `/scan-target/reports/`.
 * That is intentional: opengrep is the only current producer of findings under
 * `reports/`, so it is the only scanner whose analysis scope is narrowed here.
 * Do NOT describe this module as "reports/ is excluded from scanning" — it is
 * not, and a secret committed under reports/ is still caught by gitleaks.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHY ROOT-ANCHORED — verified by execution, not by reading docs.
 * ─────────────────────────────────────────────────────────────────────────────
 * semgrep's `--exclude` matches a BARE pattern against the basename of every
 * path component, so the obvious `--exclude=reports` silently deletes coverage
 * of unrelated source directories that happen to be named `reports`. Measured in
 * the scanner image (semgrep on a two-file fixture, one file under `<root>/reports/`
 * and one under `<root>/backend/src/services/reports/`):
 *
 *   --exclude=reports          -> BOTH files excluded          (over-exclusion)
 *   --exclude=<abs>/reports    -> NEITHER excluded             (absolute paths are inert)
 *   --exclude=./reports        -> only <root>/reports excluded (correct)
 *
 * In this repository a bare `--exclude=reports` would have silently dropped 12
 * tracked source files from SAST coverage — 10 `.ts` under
 * `backend/src/services/reports/` and 2 `.tsx` under `dashboard/src/app/reports/`
 * — while the scan still reported success. Hence: every pattern produced here is
 * anchored to the scan root, and `assertSafeDirName` refuses anything that could
 * be read as a glob, a traversal, or a shell metacharacter.
 */

/** Absolute path of the scan working copy inside the scanner container. */
export const SCAN_TARGET = '/scan-target';

/**
 * Directories, relative to the scan root ONLY, whose contents are generated scan
 * artifacts rather than project source. Findings raised inside them describe the
 * output of a previous scan, not this repository's code.
 *
 * Anything added here must be a plain single-segment directory name — see
 * `assertSafeDirName`.
 */
export const ROOT_EXCLUDED_DIRS: readonly string[] = ['reports'];

/**
 * Reject any directory name that is not a plain path segment.
 *
 * Every value here is currently a compile-time constant, so this cannot fire
 * today. It exists because both consumers interpolate these names into a shell
 * command string, and the day someone makes this list configurable is the day a
 * missing guard becomes a command injection. Failing loudly at construction is
 * cheaper than discovering it in a scanner log.
 */
export function assertSafeDirName(dir: string): string {
  if (!/^[A-Za-z0-9._-]+$/.test(dir) || dir === '.' || dir === '..') {
    throw new Error(
      `Unsafe scan-exclusion directory name: ${JSON.stringify(dir)} ` +
        `(must be a single plain path segment matching /^[A-Za-z0-9._-]+$/)`,
    );
  }
  return dir;
}

/**
 * `--exclude=` arguments for semgrep/opengrep, anchored to the scan root.
 *
 * Returns `./<dir>` form. The leading `./` is what makes semgrep treat the
 * pattern as a path relative to the scan root instead of a basename match, and
 * it is independent of the worker's cwd (verified running from `/app`).
 */
export function semgrepExcludeArgs(dirs: readonly string[] = ROOT_EXCLUDED_DIRS): string[] {
  return dirs.map((dir) => `--exclude=./${assertSafeDirName(dir)}`);
}

/**
 * `find` predicate fragment excluding the same root-anchored directories.
 *
 * Emits absolute `-not -path '<root>/<dir>/...'` terms — absolute because `find`
 * matches `-path` against the path as it was generated from the starting point,
 * which callers give as an absolute path. A relative or wildcard-prefixed
 * pattern here would reproduce exactly the basename over-exclusion this module
 * exists to prevent.
 *
 * Returns a string with a trailing space when non-empty so it concatenates
 * cleanly into the existing command templates, and `''` when there is nothing to
 * exclude.
 */
/** findExcludeArgs as find arguments (no shell): `-not -path <root>/<dir>/*` per directory. */
export function findExcludeArgv(
  root: string = SCAN_TARGET,
  dirs: readonly string[] = ROOT_EXCLUDED_DIRS,
): string[] {
  return dirs.flatMap((dir) => ['-not', '-path', `${root}/${assertSafeDirName(dir)}/*`]);
}

export function findExcludeArgs(
  root: string = SCAN_TARGET,
  dirs: readonly string[] = ROOT_EXCLUDED_DIRS,
): string {
  if (dirs.length === 0) return '';
  const terms = dirs.map((dir) => `-not -path '${root}/${assertSafeDirName(dir)}/*'`);
  return `${terms.join(' ')} `;
}
