/**
 * The repo-runner's file helper. The agent (root) never reads or writes a session's
 * files itself: it starts this program AS THE SESSION'S UID and relays frames to and
 * from it. A symbolic link or a path trick planted by repository code is then
 * followed, at worst, with repository code's own permissions.
 *
 *   sandbox-io unpack '{"roots":[...],"limits":{...},"links":true}'   archive on stdin
 *   sandbox-io pack   '{"roots":[...],"limits":{...},"links":false}'  archive on stdout
 *   sandbox-io rm     '{"paths":[...]}'
 *
 * Exit 0 on success; otherwise a one-line reason on stderr and exit 1.
 */
import * as fs from 'fs';
import { FrameReader, WireError, isCleanAbsolute, pack, unpack, type ArchiveLimits } from './wire.js';

function limitsOf(v: unknown): ArchiveLimits {
  const l = v as Partial<ArchiveLimits> | undefined;
  const n = (x: unknown): number => {
    if (typeof x !== 'number' || !Number.isInteger(x) || x < 0) throw new WireError('limits must be whole numbers');
    return x;
  };
  return { maxFiles: n(l?.maxFiles), maxBytes: n(l?.maxBytes), maxFileBytes: n(l?.maxFileBytes) };
}

function pathsOf(v: unknown): string[] {
  if (!Array.isArray(v) || !v.every(isCleanAbsolute)) throw new WireError('paths must be clean absolute paths', 'path');
  return v as string[];
}

export async function sandboxIo(mode: string, spec: Record<string, unknown>, stdin: NodeJS.ReadableStream, stdout: NodeJS.WritableStream): Promise<void> {
  if (mode === 'unpack') {
    await unpack(new FrameReader(stdin as never), pathsOf(spec.roots), limitsOf(spec.limits), { links: spec.links === true });
  } else if (mode === 'pack') {
    await pack(stdout as never, pathsOf(spec.roots), limitsOf(spec.limits), { links: spec.links === true });
  } else if (mode === 'rm') {
    for (const p of pathsOf(spec.paths)) fs.rmSync(p, { recursive: true, force: true });
  } else {
    throw new WireError(`unknown mode ${mode}`);
  }
}
