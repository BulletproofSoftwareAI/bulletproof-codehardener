/**
 * The wire between the scanner and the repo-runner (docs/security/repo-code-isolation.md).
 *
 * Frames: one type byte, a 4-byte big-endian length, the payload (at most MAX_FRAME).
 *   J  a JSON message (requests, replies, archive entry headers)
 *   A  file bytes of the archive entry before it
 *   O  standard output of the running step        E  its standard error
 *
 * The handshake proves both sides hold the channel key (HMAC over two fresh nonces)
 * before any request is read. Nothing after it is encrypted: the channel is a private
 * Docker network whose only members are the scanner, the runner and the egress proxy.
 *
 * The archive is how files cross: an entry header per directory, regular file or
 * symbolic link, then the file's bytes. Two rules make it safe in both directions:
 *  - the SENDER never follows a symbolic link (lstat, O_NOFOLLOW): a link in the
 *    scan target that points at /proc/self/environ or at a token file is sent as a
 *    link, never as that file's content;
 *  - the RECEIVER decides where entries may land (`roots`), accepts no path outside
 *    them, no `..`, no link when it did not ask for links, never writes through a
 *    link, and stops at its own limits on count and size.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import type { Readable, Writable } from 'stream';

export const WIRE_VERSION = 1;
export const MAX_FRAME = 1024 * 1024;
const CHUNK = 256 * 1024;
const FRAME_TYPES = 'JAOE';

export class WireError extends Error {
  constructor(message: string, readonly code: 'protocol' | 'auth' | 'limit' | 'path' = 'protocol') {
    super(message);
    this.name = 'WireError';
  }
}

export interface Frame { type: string; payload: Buffer }

/** Reads frames from a stream, one at a time. */
export class FrameReader {
  private buf: Buffer = Buffer.alloc(0);
  private readonly it: AsyncIterator<Buffer>;
  constructor(stream: Readable) {
    this.it = stream[Symbol.asyncIterator]() as AsyncIterator<Buffer>;
  }

  private async fill(n: number): Promise<boolean> {
    while (this.buf.length < n) {
      const r = await this.it.next();
      if (r.done) return false;
      const chunk = Buffer.isBuffer(r.value) ? r.value : Buffer.from(r.value);
      this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    }
    return true;
  }

  /** The next frame, or null at a clean end of stream. */
  async next(): Promise<Frame | null> {
    if (!(await this.fill(5))) {
      if (this.buf.length) throw new WireError('the stream ended inside a frame');
      return null;
    }
    const type = String.fromCharCode(this.buf[0]);
    const len = this.buf.readUInt32BE(1);
    if (!FRAME_TYPES.includes(type)) throw new WireError('unknown frame type');
    if (len > MAX_FRAME) throw new WireError('frame larger than the limit', 'limit');
    if (!(await this.fill(5 + len))) throw new WireError('the stream ended inside a frame');
    const payload = Buffer.from(this.buf.subarray(5, 5 + len));
    this.buf = this.buf.subarray(5 + len);
    return { type, payload };
  }
}

/** Write one frame; resolves when the stream has taken it. */
export function writeFrame(w: Writable, type: string, payload: Buffer | string = ''): Promise<void> {
  const p = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : payload;
  if (p.length > MAX_FRAME) return Promise.reject(new WireError('frame larger than the limit', 'limit'));
  const head = Buffer.alloc(5);
  head[0] = type.charCodeAt(0);
  head.writeUInt32BE(p.length, 1);
  return new Promise((resolve, reject) => {
    w.write(Buffer.concat([head, p]), (e) => (e ? reject(e) : resolve()));
  });
}

export type Json = Record<string, unknown>;

export function sendJson(w: Writable, msg: Json): Promise<void> {
  return writeFrame(w, 'J', JSON.stringify(msg));
}

/** The next frame as a JSON object; null at end of stream. Anything else is a protocol error. */
export async function readJson(r: FrameReader): Promise<Json | null> {
  const f = await r.next();
  if (f === null) return null;
  if (f.type !== 'J') throw new WireError(`expected a message, got a ${f.type} frame`);
  let v: unknown;
  try { v = JSON.parse(f.payload.toString('utf8')); } catch { throw new WireError('a message that is not JSON'); }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new WireError('a message that is not an object');
  return v as Json;
}

// ─── Handshake ───────────────────────────────────────────────────────────────

const NONCE = /^[0-9a-f]{32}$/;
const mac = (key: Buffer, who: string, a: string, b: string): string =>
  createHmac('sha256', key).update(`${who}\0${a}\0${b}`).digest('hex');
const sameHex = (a: unknown, b: string): boolean =>
  typeof a === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

/** A channel key: 64 hex characters (256 bits). */
export function parseKey(text: string): Buffer {
  const t = text.trim();
  if (!/^[0-9a-f]{64}$/.test(t)) throw new WireError('the channel key is not 64 hex characters', 'auth');
  return Buffer.from(t, 'hex');
}

/** A peer that connected and left without a word (a health check's TCP probe): not an attempt to get in. */
export const CLOSED_BEFORE_HANDSHAKE = 'the peer closed the connection before the handshake';

/** The agent's side: challenge, check the client's proof, prove itself. Throws WireError('auth') on a wrong key. */
export async function agentHandshake(r: FrameReader, w: Writable, key: Buffer): Promise<void> {
  const na = randomBytes(16).toString('hex');
  await sendJson(w, { t: 'challenge', v: WIRE_VERSION, n: na });
  const m = await readJson(r);
  if (m === null) throw new WireError(CLOSED_BEFORE_HANDSHAKE);
  if (m.t !== 'auth' || typeof m.n !== 'string' || !NONCE.test(m.n) || !sameHex(m.mac, mac(key, 'client', na, m.n))) {
    throw new WireError('the client did not prove the channel key', 'auth');
  }
  await sendJson(w, { t: 'ok', mac: mac(key, 'agent', m.n, na) });
}

/** The client's side. Throws WireError('auth') when the agent does not prove the key. */
export async function clientHandshake(r: FrameReader, w: Writable, key: Buffer): Promise<void> {
  const c = await readJson(r);
  if (!c || c.t !== 'challenge' || typeof c.n !== 'string' || !NONCE.test(c.n)) throw new WireError('no challenge from the runner');
  if (c.v !== WIRE_VERSION) throw new WireError('the runner speaks another protocol version');
  const nc = randomBytes(16).toString('hex');
  await sendJson(w, { t: 'auth', n: nc, mac: mac(key, 'client', c.n, nc) });
  const ok = await readJson(r);
  if (!ok || ok.t !== 'ok' || !sameHex(ok.mac, mac(key, 'agent', nc, c.n))) {
    throw new WireError('the runner did not prove the channel key', 'auth');
  }
}

// ─── Paths ───────────────────────────────────────────────────────────────────

/** An absolute, normalised path with no NUL: the only form a path may have on the wire. */
export function isCleanAbsolute(p: unknown): p is string {
  return typeof p === 'string' && p.length > 1 && p.length < 4096 && !p.includes('\0')
    && path.isAbsolute(p) && path.normalize(p) === p && !p.endsWith('/');
}

/** `p` is `root` or inside it (both clean absolute paths). */
export function isWithin(p: string, root: string): boolean {
  return p === root || p.startsWith(`${root}/`);
}

/**
 * The scratch roots a step names: for every `<tmp>/<name>...` in the strings (argument
 * vector, shell command text, cwd, environment values), `<tmp>/<name>`. These are the
 * step's private directories and files (its per-run home, its report directory), which
 * the adapter created before the step and reads after it.
 */
export function scratchRootsOf(strings: readonly string[], tmp: string): string[] {
  const esc = tmp.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?:^|[^A-Za-z0-9._/-])(${esc}/[A-Za-z0-9._+@%-]+)`, 'g');
  const out = new Set<string>();
  for (const s of strings) {
    for (const m of s.matchAll(re)) {
      if (isCleanAbsolute(m[1]) && path.dirname(m[1]) === tmp) out.add(m[1]);
    }
  }
  return [...out].sort();
}

// ─── Archive ─────────────────────────────────────────────────────────────────

export interface ArchiveLimits { maxFiles: number; maxBytes: number; maxFileBytes: number }
export interface ArchiveStats { files: number; bytes: number; skipped: number }

export interface PackOptions {
  /** Send symbolic links as links (their target text, never what it points at). Otherwise they are skipped. */
  links: boolean;
}

/**
 * Send `roots` (each a file or a directory tree; a root that does not exist is left
 * out) and the end marker. A symbolic link is never followed.
 */
export async function pack(w: Writable, roots: readonly string[], limits: ArchiveLimits, opts: PackOptions): Promise<ArchiveStats> {
  const stats: ArchiveStats = { files: 0, bytes: 0, skipped: 0 };
  const walk = async (p: string): Promise<void> => {
    // OPEN FIRST, then look at what was opened. The entry used to be lstat()ed and then
    // opened by name, so the size and mode sent could describe a different file from the
    // bytes that followed if the name was swapped in between (CodeQL js/file-system-race).
    // A regular file's header now comes from fstat() on the descriptor its bytes are read
    // from. O_NOFOLLOW makes a symlink fail the open (it is then lstat()ed and sent as a
    // link, never followed); O_NONBLOCK keeps a FIFO from blocking the open.
    let fd: number | undefined;
    try { fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch { fd = undefined; }
    let st: fs.Stats;
    try {
      st = fd === undefined ? fs.lstatSync(p) : fs.fstatSync(fd);
    } catch {
      if (fd !== undefined) fs.closeSync(fd);
      return;
    }
    if (fd !== undefined && !st.isFile()) { fs.closeSync(fd); fd = undefined; }
    if (st.isSymbolicLink()) {
      if (!opts.links) { stats.skipped++; return; }
      await sendJson(w, { t: 'ent', k: 'l', p, l: fs.readlinkSync(p) });
      return;
    }
    if (st.isDirectory()) {
      await sendJson(w, { t: 'ent', k: 'd', p, m: st.mode & 0o777 });
      let names: string[];
      try { names = fs.readdirSync(p).sort(); } catch { return; }
      for (const n of names) await walk(path.join(p, n));
      return;
    }
    // Not a regular file, or a regular file that could not be opened (unreadable).
    if (!st.isFile() || fd === undefined) { stats.skipped++; return; }
    try {
      if (++stats.files > limits.maxFiles) throw new WireError(`more than ${limits.maxFiles} files`, 'limit');
      if (st.size > limits.maxFileBytes) throw new WireError(`${p} is larger than ${limits.maxFileBytes} bytes`, 'limit');
      if ((stats.bytes += st.size) > limits.maxBytes) throw new WireError(`more than ${limits.maxBytes} bytes in total`, 'limit');
      await sendJson(w, { t: 'ent', k: 'f', p, m: st.mode & 0o777, s: st.size });
      const buf = Buffer.alloc(Math.min(CHUNK, Math.max(1, st.size)));
      let left = st.size;
      while (left > 0) {
        const n = fs.readSync(fd, buf, 0, Math.min(buf.length, left), null);
        // A file that shrank is padded: the header already promised its size.
        const part = n > 0 ? buf.subarray(0, n) : Buffer.alloc(Math.min(buf.length, left));
        await writeFrame(w, 'A', Buffer.from(part));
        left -= part.length;
      }
    } finally { fs.closeSync(fd); }
  };
  for (const root of roots) {
    if (!isCleanAbsolute(root)) throw new WireError(`not a clean absolute path: ${String(root)}`, 'path');
    await walk(root);
  }
  await sendJson(w, { t: 'end', ...stats });
  return stats;
}

export interface UnpackOptions {
  /** Accept symbolic links (created as links). Otherwise a link entry is a protocol error. */
  links: boolean;
  /** Mode for every file and directory, whatever the sender says (the scanner side: 0600 / 0700). */
  fileMode?: number;
  dirMode?: number;
  /** A further rule on each entry path inside the roots (the client: exactly the report paths the step named). */
  accept?: (p: string) => boolean;
}

const lstatOrNull = (p: string): fs.Stats | null => { try { return fs.lstatSync(p); } catch { return null; } };

/** Every directory from `root` down to `dir` is a real directory (created when missing), never a link. */
function ensureDirs(root: string, dir: string, mode: number): void {
  const rel = path.relative(root, dir);
  let at = root;
  for (const seg of ['', ...rel.split('/').filter(Boolean)]) {
    at = seg === '' ? at : path.join(at, seg);
    const st = lstatOrNull(at);
    if (st === null) fs.mkdirSync(at, { mode });
    else if (!st.isDirectory()) throw new WireError(`${at} is not a directory`, 'path');
  }
}

/**
 * Receive an archive into `roots`. An entry outside every root, a path that is not
 * clean, a link when links were not asked for, a write through a link, or a count or
 * size over `limits` ends it with a WireError; nothing is written for that entry.
 */
export async function unpack(r: FrameReader, roots: readonly string[], limits: ArchiveLimits, opts: UnpackOptions): Promise<ArchiveStats> {
  for (const root of roots) if (!isCleanAbsolute(root)) throw new WireError(`not a clean absolute path: ${String(root)}`, 'path');
  const stats: ArchiveStats = { files: 0, bytes: 0, skipped: 0 };
  const mode = (m: unknown, fixed: number | undefined, dflt: number): number =>
    fixed ?? (typeof m === 'number' && Number.isInteger(m) ? m & 0o777 : dflt);
  for (;;) {
    const e = await readJson(r);
    if (e === null) throw new WireError('the archive ended without its end marker');
    if (e.t === 'end') return stats;
    if (e.t !== 'ent') throw new WireError('not an archive entry');
    const p = e.p;
    if (!isCleanAbsolute(p)) throw new WireError('an entry path that is not a clean absolute path', 'path');
    const root = roots.find((x) => isWithin(p, x));
    if (root === undefined || (opts.accept && !opts.accept(p))) throw new WireError(`an entry outside the expected paths: ${p}`, 'path');
    const dirMode = opts.dirMode ?? 0o700;
    if (p !== root) ensureDirs(root, path.dirname(p), dirMode);
    else if (lstatOrNull(path.dirname(p))?.isDirectory() !== true) throw new WireError(`no directory for ${p}`, 'path');
    const here = lstatOrNull(p);
    if (e.k === 'd') {
      if (here === null) fs.mkdirSync(p, { mode: mode(e.m, opts.dirMode, 0o700) });
      else if (!here.isDirectory()) throw new WireError(`${p} exists and is not a directory`, 'path');
    } else if (e.k === 'l') {
      if (!opts.links) throw new WireError(`a symbolic link where none is accepted: ${p}`, 'path');
      if (typeof e.l !== 'string' || e.l.includes('\0') || e.l.length > 4096) throw new WireError('a link without a target');
      if (here !== null) { if (here.isDirectory()) throw new WireError(`${p} exists as a directory`, 'path'); fs.unlinkSync(p); }
      fs.symlinkSync(e.l, p);
    } else if (e.k === 'f') {
      const size = e.s;
      if (typeof size !== 'number' || !Number.isInteger(size) || size < 0) throw new WireError('a file entry without a size');
      if (++stats.files > limits.maxFiles) throw new WireError(`more than ${limits.maxFiles} files`, 'limit');
      if (size > limits.maxFileBytes) throw new WireError(`${p} is larger than ${limits.maxFileBytes} bytes`, 'limit');
      if ((stats.bytes += size) > limits.maxBytes) throw new WireError(`more than ${limits.maxBytes} bytes in total`, 'limit');
      if (here !== null && !here.isFile()) throw new WireError(`${p} exists and is not a regular file`, 'path');
      const fileMode = mode(e.m, opts.fileMode, 0o600);
      const fd = fs.openSync(p, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, fileMode);
      try {
        let left = size;
        while (left > 0) {
          const f = await r.next();
          if (f === null || f.type !== 'A' || f.payload.length === 0 || f.payload.length > left) throw new WireError('file bytes that do not match the entry');
          fs.writeSync(fd, f.payload);
          left -= f.payload.length;
        }
        fs.fchmodSync(fd, fileMode);
      } finally { fs.closeSync(fd); }
    } else {
      throw new WireError('an archive entry of an unknown kind');
    }
  }
}

/** Forward one archive, frame by frame, from `r` to `w` (through its end marker). Returns the end marker. */
export async function relayArchive(r: FrameReader, w: Writable): Promise<Json> {
  for (;;) {
    const f = await r.next();
    if (f === null) throw new WireError('the archive ended without its end marker');
    if (f.type !== 'J' && f.type !== 'A') throw new WireError('not an archive frame');
    await writeFrame(w, f.type, f.payload);
    if (f.type === 'J') {
      let m: Json;
      try { m = JSON.parse(f.payload.toString('utf8')) as Json; } catch { throw new WireError('a message that is not JSON'); }
      if (m && m.t === 'end') return m;
      if (!m || m.t !== 'ent') throw new WireError('not an archive entry');
    }
  }
}

export const DEFAULT_TARGET_LIMITS: ArchiveLimits = { maxFiles: 200_000, maxBytes: 1024 * 1024 * 1024, maxFileBytes: 512 * 1024 * 1024 };
export const DEFAULT_SCRATCH_LIMITS: ArchiveLimits = { maxFiles: 100_000, maxBytes: 512 * 1024 * 1024, maxFileBytes: 128 * 1024 * 1024 };
