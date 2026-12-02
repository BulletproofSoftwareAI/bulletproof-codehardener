/**
 * Read a file only if it is a regular file within a size limit, checking the
 * file that was OPENED rather than the path.
 *
 * The pattern this replaces, `stat`/`lstat` the path and then `readFile` the
 * same path, checks one file and reads whatever is at that name a moment later
 * (CodeQL js/file-system-race): inside a scanned repository the name can be
 * swapped for a symlink, a FIFO or a much larger file between the two calls.
 * Here the path is opened once and every check is made with `fstat` on that
 * descriptor, so the checks and the read concern the same file.
 *
 * - `followSymlinks: false` (the `lstat` callers) opens with O_NOFOLLOW: a
 *   symlink is reported as not a regular file and is never followed.
 * - O_NONBLOCK keeps a FIFO from blocking the open; it is then refused by the
 *   fstat check like any other non-regular file. It does not affect reads of a
 *   regular file.
 *
 * Open errors other than "this is a symlink" (ENOENT, EACCES, ...) are thrown
 * unchanged, as `readFile` would have thrown them.
 */
import { constants, openSync, fstatSync, readFileSync, closeSync } from 'fs';
import { open } from 'fs/promises';

export interface ReadRegularFileOptions {
  /** Refuse a file larger than this many bytes. */
  maxBytes?: number;
  /** Follow a symlink at `file` (stat semantics). Default false (lstat semantics). */
  followSymlinks?: boolean;
}

export type RegularFileRead =
  | { ok: true; content: string; size: number }
  | { ok: false; reason: 'not-regular' | 'too-large'; size?: number };

function openFlags(followSymlinks: boolean | undefined): number {
  return constants.O_RDONLY | constants.O_NONBLOCK | (followSymlinks ? 0 : constants.O_NOFOLLOW);
}

/** O_NOFOLLOW on a symlink fails with ELOOP (EMLINK on some BSDs). */
function isSymlinkRefusal(e: unknown, followSymlinks: boolean | undefined): boolean {
  const code = (e as NodeJS.ErrnoException | null)?.code;
  return !followSymlinks && (code === 'ELOOP' || code === 'EMLINK');
}

export async function readRegularFile(file: string, options: ReadRegularFileOptions = {}): Promise<RegularFileRead> {
  let handle;
  try {
    handle = await open(file, openFlags(options.followSymlinks));
  } catch (e) {
    if (isSymlinkRefusal(e, options.followSymlinks)) return { ok: false, reason: 'not-regular' };
    throw e;
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) return { ok: false, reason: 'not-regular' };
    if (options.maxBytes !== undefined && st.size > options.maxBytes) return { ok: false, reason: 'too-large', size: st.size };
    const content = await handle.readFile({ encoding: 'utf-8' });
    return { ok: true, content, size: st.size };
  } finally {
    await handle.close();
  }
}

export function readRegularFileSync(file: string, options: ReadRegularFileOptions = {}): RegularFileRead {
  let fd: number;
  try {
    fd = openSync(file, openFlags(options.followSymlinks));
  } catch (e) {
    if (isSymlinkRefusal(e, options.followSymlinks)) return { ok: false, reason: 'not-regular' };
    throw e;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { ok: false, reason: 'not-regular' };
    if (options.maxBytes !== undefined && st.size > options.maxBytes) return { ok: false, reason: 'too-large', size: st.size };
    const content = readFileSync(fd, 'utf-8');
    return { ok: true, content, size: st.size };
  } finally {
    closeSync(fd);
  }
}
