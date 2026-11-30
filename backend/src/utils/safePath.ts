import path from 'path';

/**
 * Safe path.join that prevents directory traversal.
 * Resolves the joined path and verifies it stays within the base directory.
 *
 * ── WHY THE BOUNDARY IS `base + sep` AND NOT A BARE `startsWith(base)` ────────
 * The previous check was `resolved.startsWith(path.resolve(baseDir))`. A plain
 * string prefix does not respect path segments, so any SIBLING directory whose
 * name merely begins with the base name satisfied it and the guard returned the
 * escaping path instead of throwing. Reproduced on this implementation:
 *
 *   safePath('/app', '/app-evil/secret.md')   -> RETURNED /app-evil/secret.md
 *   safePath('/app', '../app-evil/secret.md') -> RETURNED /app-evil/secret.md
 *   safePath('/data/scan', '../scan-backup/x')-> RETURNED /data/scan-backup/x
 *
 * (`safePath('/app', '/etc/passwd')` did throw, which is why the hole survived —
 * the obvious traversal case looked correct.)
 *
 * That is not theoretical here. `services/prompt-parser/file-parser.ts:422` calls
 * `safePath(process.cwd(), filePath)` on a caller-supplied path as its ONLY
 * confinement gate, and `services/github/repository/cleanup.service.ts` resolves
 * paths it then deletes. A sibling of the working directory or of the clone root
 * was reachable through both.
 *
 * Found by the property test in `safePath.fuzz.test.ts`, not by reading the code.
 *
 * `resolved === base` stays legal (`safePath(dir)` resolving to `dir` itself),
 * and the `endsWith(sep)` guard keeps a root base such as `/` working, where
 * `base + sep` would otherwise be the non-existent prefix `//`.
 */
export function safePath(baseDir: string, ...segments: string[]): string {
  const base = path.resolve(baseDir);
  const resolved = path.resolve(base, ...segments);
  const prefix = base.endsWith(path.sep) ? base : base + path.sep;
  if (resolved !== base && !resolved.startsWith(prefix)) {
    throw new Error(`Path traversal detected: ${segments.join('/')} escapes ${baseDir}`);
  }
  return resolved;
}
