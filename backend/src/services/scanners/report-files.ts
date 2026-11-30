/**
 * Report files a scanner reads back must come from THIS run.
 *
 * Two failure shapes, both silent before this module:
 *  - a FIXED path in /tmp (`/tmp/jest-results.json`, `/tmp/cdxgen-sbom.json`, ...)
 *    is never deleted, and the worker container serves many scans, so a scan
 *    whose tool crashed before writing read the PREVIOUS scan's report;
 *  - a report INSIDE the scanned repo (`reports/mutation/mutation.json`,
 *    `coverage/coverage-summary.json`, `target/pit-reports/mutations.xml`, ...)
 *    can simply be committed, so a tool that never ran still "reported".
 *
 * `scanTempDir` gives each run its own mkdtemp directory (unpredictable name,
 * mode 0700) and `removeScanTempDir` removes it; `moveAsidePlanted` moves an
 * existing in-repo report out of the tool's way before it runs, so whatever
 * is there afterwards was written by the run; `isFreshReport` is the second
 * check: a regular file (not a symlink) modified at or after the run started.
 */
import { lstatSync, mkdtempSync, renameSync, rmSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';

/** A new, empty, private directory for one scanner run. */
export function scanTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), `${prefix}-`));
}

/** Remove a directory made by scanTempDir. Never throws. */
export function removeScanTempDir(dir: string | null | undefined): void {
  if (!dir) return;
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    // Best effort: a leftover private temp dir cannot be read as a later scan's report.
  }
}

/** Run `fn` with a fresh scanTempDir, removed afterwards whatever happens. */
export async function withScanTempDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = scanTempDir(prefix);
  try {
    return await fn(dir);
  } finally {
    removeScanTempDir(dir);
  }
}

function present(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return existsSync(path);
  }
}

/**
 * Move a pre-existing file or directory at `path` (one committed in the scanned
 * repo, typically) out of the tool's way so the tool cannot be "answered" by it.
 * It is renamed to an unpredictable sibling name: /scan-target is a mount, so a
 * rename into the container's /tmp would fail with EXDEV. If even that fails the
 * copy is deleted (it is the scan's working copy, never the user's repo). Throws
 * if the path is still there afterwards. Returns where it went, or null when
 * nothing was there.
 */
export function moveAsidePlanted(path: string): string | null {
  if (!present(path)) return null;
  const dest = `${path}.codehardener-preexisting-${randomBytes(6).toString('hex')}`;
  let moved: string | null = dest;
  try {
    renameSync(path, dest);
  } catch {
    rmSync(path, { recursive: true, force: true });
    moved = null;
  }
  if (present(path)) {
    throw new Error(`could not move the pre-existing report at ${path} out of the way; refusing to trust it`);
  }
  return moved ?? '(deleted)';
}

/** True only for a regular file (not a symlink) modified at or after `since`. */
export function isFreshReport(path: string, since: number): boolean {
  try {
    const st = lstatSync(path);
    return st.isFile() && st.mtimeMs >= since - 1000;
  } catch {
    return false;
  }
}
