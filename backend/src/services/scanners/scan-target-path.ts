/**
 * Keep a configured or detected file path inside the scan target.
 *
 * `openapiSpecPath` is project configuration (free text, max 500 chars), and a
 * detected spec can be a symlink committed in the scanned repo. Joining either
 * onto `/scan-target/` let `../../etc/passwd`, an absolute path or a symlink
 * such as `openapi.json -> /etc/passwd` reach schemathesis, spectral and RESTler,
 * which then read a file outside the repository and reported it as an API scan.
 *
 * The path is resolved against the root, then, if it exists, through
 * `realpath` (every symlink followed, the root's own included). Anything that
 * ends up outside the root is refused, never silently dropped.
 */
import { realpathSync } from 'fs';
import path from 'path';

export const SCAN_TARGET_ROOT = '/scan-target';

export type ConfinedPath =
  | { ok: true; path: string; exists: boolean }
  | { ok: false; error: string };

function inside(child: string, root: string): boolean {
  const rel = path.relative(root, child);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * The absolute path of one entry of `detectedSpecs` (detect-context.ts). The detector globs with
 * `absolute: true`, so its entries are already `/scan-target/...`; tests and older callers pass
 * them relative to the root. Both resolve to the same file here.
 *
 * Measured 2026-11-16, full scan of bulletproof-codehardener on 0.2.2: spectral, newman, RESTler
 * and pact each joined the entry onto `/scan-target/` again, so spectral was given
 * `/scan-target//scan-target/backend/openapi.yaml` ("No files found to lint", exit 2) and newman
 * `/scan-target//scan-target/tests/api/codehardener-api.postman_collection.json` ("collection
 * could not be loaded"): every auto-detected spec and collection failed its scanner.
 */
export function detectedSpecPath(entry: string, root: string = SCAN_TARGET_ROOT): string {
  return path.resolve(root, entry);
}

/**
 * Resolve `raw` (relative to `root`, or absolute) and confirm it stays inside
 * `root`. `exists: false` means the path is inside the root lexically but there
 * is no file there; callers keep their own "not found" handling for that.
 */
export function confineToScanTarget(raw: string, root: string = SCAN_TARGET_ROOT, field = 'path'): ConfinedPath {
  if (typeof raw !== 'string' || raw.trim() === '') return { ok: false, error: `${field} is empty` };
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(raw)) return { ok: false, error: `${field} contains a control character` };

  const resolved = path.resolve(root, raw);
  if (!inside(resolved, root)) {
    return { ok: false, error: `${field} "${raw}" resolves to ${resolved}, outside the scan target ${root}` };
  }

  let realRoot = root;
  try { realRoot = realpathSync(root); } catch { /* root missing: nothing below it can exist */ }

  let real: string;
  try {
    real = realpathSync(resolved);
  } catch {
    return { ok: true, path: resolved, exists: false };
  }
  if (!inside(real, realRoot)) {
    return { ok: false, error: `${field} "${raw}" is a link to ${real}, outside the scan target ${root}` };
  }
  return { ok: true, path: real, exists: true };
}
