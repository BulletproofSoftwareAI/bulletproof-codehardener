/**
 * The wire between the scanner and the repo-runner (wire.ts): the handshake, and the
 * two archive rules that carry the security: the sender never follows a link, the
 * receiver never writes outside the paths it named.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { PassThrough } from 'node:stream';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readFileSync, rmSync, existsSync, lstatSync, statSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import {
  FrameReader, MAX_FRAME, WireError, agentHandshake, clientHandshake, isCleanAbsolute, pack, parseKey, readJson, scratchRootsOf, sendJson, unpack, writeFrame,
  type ArchiveLimits,
} from './wire.js';

const LIMITS: ArchiveLimits = { maxFiles: 100, maxBytes: 1024 * 1024, maxFileBytes: 512 * 1024 };
const KEY = parseKey('ab'.repeat(32));
const OTHER = parseKey('cd'.repeat(32));

let dir: string;
beforeEach(() => { dir = realpathSync(mkdtempSync(path.join(tmpdir(), 'wire-test-'))); });
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

/** Everything written to a stream, as one buffer. */
async function collect(fn: (w: PassThrough) => Promise<unknown>): Promise<Buffer> {
  const w = new PassThrough();
  const chunks: Buffer[] = [];
  w.on('data', (c: Buffer) => chunks.push(c));
  await fn(w);
  w.end();
  return Buffer.concat(chunks);
}
const readerOf = (b: Buffer): FrameReader => { const s = new PassThrough(); s.end(b); return new FrameReader(s); };
const wireError = async (p: Promise<unknown>): Promise<WireError> => {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(WireError);
  return e as WireError;
};
/** A hand-written archive: what a hostile peer could send. */
const archive = (entries: Array<Record<string, unknown> & { data?: Buffer }>) => collect(async (w) => {
  for (const { data, ...e } of entries) {
    await sendJson(w, { t: 'ent', ...e });
    if (data) await writeFrame(w, 'A', data);
  }
  await sendJson(w, { t: 'end' });
});

describe('frames', () => {
  it('a message and bytes cross as written', async () => {
    const b = await collect(async (w) => { await sendJson(w, { a: 1 }); await writeFrame(w, 'O', Buffer.from('hi')); });
    const r = readerOf(b);
    expect(await readJson(r)).toEqual({ a: 1 });
    expect(await r.next()).toMatchObject({ type: 'O' });
    expect(await r.next()).toBeNull();
  });

  it('a frame over the limit, an unknown type and a cut-off frame are errors, not data', async () => {
    const big = Buffer.alloc(5); big[0] = 'A'.charCodeAt(0); big.writeUInt32BE(MAX_FRAME + 1, 1);
    expect((await wireError(readerOf(big).next())).code).toBe('limit');
    await wireError(readerOf(Buffer.from([0x58, 0, 0, 0, 0])).next());
    await wireError(readerOf(Buffer.from([0x4a, 0, 0, 0, 9, 0x7b])).next());
    await wireError(writeFrame(new PassThrough(), 'A', Buffer.alloc(MAX_FRAME + 1)));
  });
});

describe('handshake: both sides prove the channel key before any request', () => {
  async function shake(agentKey: Buffer, clientKey: Buffer) {
    const a2c = new PassThrough();
    const c2a = new PassThrough();
    const agent = agentHandshake(new FrameReader(c2a), a2c, agentKey).then(() => 'ok', (e: unknown) => e);
    const client = clientHandshake(new FrameReader(a2c), c2a, clientKey).then(() => 'ok', (e: unknown) => e);
    const first = await agent;
    a2c.end();
    c2a.end();
    return { agent: first, client: await client };
  }

  it('the same key on both sides completes', async () => {
    expect(await shake(KEY, KEY)).toEqual({ agent: 'ok', client: 'ok' });
  });

  it('a client with another key is refused by the agent (and gets no proof back)', async () => {
    const r = await shake(KEY, OTHER);
    expect(r.agent).toBeInstanceOf(WireError);
    expect((r.agent as WireError).code).toBe('auth');
    expect(r.client).not.toBe('ok');
  });

  it('a client refuses an "agent" that does not hold the key (something else listening on the port)', async () => {
    const a2c = new PassThrough();
    const c2a = new PassThrough();
    c2a.resume();
    const client = clientHandshake(new FrameReader(a2c), c2a, KEY).then(() => 'ok', (e: unknown) => e);
    await sendJson(a2c, { t: 'challenge', v: 1, n: '0'.repeat(32) });
    await sendJson(a2c, { t: 'ok', mac: 'f'.repeat(64) });
    const e = await client;
    expect(e).toBeInstanceOf(WireError);
    expect((e as WireError).code).toBe('auth');
  });

  it('a key is 64 hex characters, nothing else', () => {
    expect(() => parseKey('short')).toThrow(WireError);
    expect(parseKey(`${'ab'.repeat(32)}\n`)).toHaveLength(32);
  });
});

describe('pack: the sender never follows a symbolic link', () => {
  it('a link in the tree to a file outside it is sent as a link: the file\'s content never crosses', async () => {
    const outside = path.join(dir, 'outside-secret');
    writeFileSync(outside, 'SENTINEL-TOKEN-0123456789');
    const root = path.join(dir, 'target');
    mkdirSync(root);
    writeFileSync(path.join(root, 'a.txt'), 'plain');
    symlinkSync(outside, path.join(root, 'looks-like-a-file'));
    symlinkSync(dir, path.join(root, 'looks-like-a-dir'));

    const withLinks = await collect((w) => pack(w, [root], LIMITS, { links: true }));
    expect(withLinks.includes('SENTINEL-TOKEN')).toBe(false);
    expect(withLinks.includes('"k":"l"')).toBe(true);
    expect(withLinks.includes('plain')).toBe(true);

    const noLinks = await collect((w) => pack(w, [root], LIMITS, { links: false }));
    expect(noLinks.includes('SENTINEL-TOKEN')).toBe(false);
    expect(noLinks.includes('"k":"l"')).toBe(false);
    expect(noLinks.includes('"skipped":2')).toBe(true);
  });

  it('a root that is itself a link is not followed either', async () => {
    writeFileSync(path.join(dir, 'secret'), 'SENTINEL-TOKEN-0123456789');
    symlinkSync(path.join(dir, 'secret'), path.join(dir, 'report.json'));
    const b = await collect((w) => pack(w, [path.join(dir, 'report.json')], LIMITS, { links: false }));
    expect(b.includes('SENTINEL-TOKEN')).toBe(false);
  });

  it('a FIFO in the tree is skipped without blocking: each entry is opened first and judged by what was opened', async () => {
    // The sender now opens before it looks (fstat on the descriptor, not lstat on the
    // name), so a FIFO is opened too; O_NONBLOCK must keep that open from waiting for a writer.
    const root = path.join(dir, 'fifo');
    mkdirSync(root);
    writeFileSync(path.join(root, 'a.txt'), 'plain');
    try { execFileSync('mkfifo', [path.join(root, 'pipe')]); } catch { return; /* no mkfifo: nothing to prove here */ }
    const b = await collect((w) => pack(w, [root], LIMITS, { links: false }));
    expect(b.includes('plain')).toBe(true);
    expect(b.includes('"skipped":1')).toBe(true);
    expect(b.includes('"files":1')).toBe(true);
  });

  it('stops at its limits', async () => {
    const root = path.join(dir, 't');
    mkdirSync(root);
    for (let i = 0; i < 4; i++) writeFileSync(path.join(root, `f${i}`), 'x'.repeat(100));
    expect((await wireError(collect((w) => pack(w, [root], { ...LIMITS, maxFiles: 3 }, { links: false })))).code).toBe('limit');
    expect((await wireError(collect((w) => pack(w, [root], { ...LIMITS, maxBytes: 250 }, { links: false })))).code).toBe('limit');
    expect((await wireError(collect((w) => pack(w, [root], { ...LIMITS, maxFileBytes: 99 }, { links: false })))).code).toBe('limit');
  });

  it('round trip: what was packed is what is unpacked', async () => {
    const root = path.join(dir, 'rt');
    mkdirSync(path.join(root, 'sub'), { recursive: true });
    writeFileSync(path.join(root, 'sub', 'big'), Buffer.alloc(300 * 1024, 7));
    writeFileSync(path.join(root, 'empty'), '');
    const b = await collect((w) => pack(w, [root], LIMITS, { links: false }));
    rmSync(root, { recursive: true });
    const stats = await unpack(readerOf(b), [root], LIMITS, { links: false });
    expect(stats).toMatchObject({ files: 2, bytes: 300 * 1024 });
    expect(readFileSync(path.join(root, 'sub', 'big')).equals(Buffer.alloc(300 * 1024, 7))).toBe(true);
    expect(statSync(path.join(root, 'empty')).size).toBe(0);
  });
});

describe('unpack: the receiver decides where entries land', () => {
  const into = (b: Buffer, roots: string[], opts: Parameters<typeof unpack>[3] = { links: false }, limits = LIMITS) => unpack(readerOf(b), roots, limits, opts);

  it('an entry outside the roots is refused and nothing is written there', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    const victim = path.join(dir, 'victim.txt');
    const e = await wireError(into(await archive([{ k: 'f', p: victim, s: 1, data: Buffer.from('x') }]), [root]));
    expect(e.code).toBe('path');
    expect(existsSync(victim)).toBe(false);
  });

  it('a path with .., a relative path and a root-prefix look-alike are refused', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    for (const p of [`${root}/../victim`, 'relative/x', `${root}-other/x`, `${root}/a/../../victim`, `${root}/x\0y`]) {
      expect((await wireError(into(await archive([{ k: 'f', p, s: 0 }]), [root]))).code, p).toBe('path');
    }
    expect(isCleanAbsolute(`${root}/ok`)).toBe(true);
    expect(isCleanAbsolute(`${root}/`)).toBe(false);
  });

  it('a symbolic link entry is refused where links are not accepted (what comes back from the runner)', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    const e = await wireError(into(await archive([{ k: 'l', p: `${root}/results.json`, l: '/etc/passwd' }]), [root]));
    expect(e.code).toBe('path');
    expect(existsSync(`${root}/results.json`)).toBe(false);
  });

  it('a file is never written through an existing link, and never under a directory that is a link', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    const victim = path.join(dir, 'victim.txt');
    writeFileSync(victim, 'untouched');
    symlinkSync(victim, path.join(root, 'results.json'));
    await wireError(into(await archive([{ k: 'f', p: `${root}/results.json`, s: 4, data: Buffer.from('evil') }]), [root]));
    expect(readFileSync(victim, 'utf8')).toBe('untouched');

    const elsewhere = path.join(dir, 'elsewhere');
    mkdirSync(elsewhere);
    symlinkSync(elsewhere, path.join(root, 'sub'));
    expect((await wireError(into(await archive([{ k: 'f', p: `${root}/sub/x`, s: 1, data: Buffer.from('x') }]), [root]))).code).toBe('path');
    expect(existsSync(path.join(elsewhere, 'x'))).toBe(false);
  });

  it('counts and sizes over the limits end the transfer', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    const f = (n: string, size: number) => ({ k: 'f', p: `${root}/${n}`, s: size, data: size ? Buffer.alloc(size, 1) : undefined });
    expect((await wireError(into(await archive([f('a', 1), f('b', 1), f('c', 1)]), [root], { links: false }, { ...LIMITS, maxFiles: 2 }))).code).toBe('limit');
    expect((await wireError(into(await archive([f('d', 600)]), [root], { links: false }, { ...LIMITS, maxFileBytes: 500 }))).code).toBe('limit');
    expect((await wireError(into(await archive([f('e', 400), f('g', 400)]), [root], { links: false }, { ...LIMITS, maxBytes: 700 }))).code).toBe('limit');
    // A header that promises fewer bytes than are sent: the extra bytes are not appended.
    await wireError(into(await archive([{ k: 'f', p: `${root}/h`, s: 2, data: Buffer.from('12345') }]), [root]));
  });

  it('the scanner side writes 0600 files and 0700 directories whatever the sender says, and applies its own accept rule', async () => {
    const root = path.join(dir, 'report');
    mkdirSync(root);
    const b = await archive([{ k: 'd', p: `${root}/d`, m: 0o777 }, { k: 'f', p: `${root}/d/r.json`, m: 0o4777, s: 2, data: Buffer.from('{}') }]);
    await into(b, [root], { links: false, fileMode: 0o600, dirMode: 0o700 });
    expect(lstatSync(`${root}/d/r.json`).mode & 0o7777).toBe(0o600);
    expect(lstatSync(`${root}/d`).mode & 0o7777).toBe(0o700);
    const only = `${root}/reports/mutation.json`;
    const e = await wireError(into(await archive([{ k: 'f', p: `${root}/package.json`, s: 0 }]), [root], { links: false, accept: (p) => p === only }));
    expect(e.code).toBe('path');
    expect(existsSync(`${root}/package.json`)).toBe(false);
  });
});

describe('scratchRootsOf: the private directories a step names', () => {
  it('finds them in arguments, shell text and environment values; nothing outside the scratch directory', () => {
    const roots = scratchRootsOf([
      '/tmp/jest-report-AbC123/results.json',
      'cd /scan-target && npx jest --json --outputFile=/tmp/jest-report-AbC123/results.json 2>/dev/null || true',
      '/tmp/ch-home-x9/.cache', 'cat /tmp/newman-report-17.json', '/tmpx/no', '/var/tmp/no', '/scan-target/tmp/no', '/tmp',
    ], '/tmp');
    expect(roots).toEqual(['/tmp/ch-home-x9', '/tmp/jest-report-AbC123', '/tmp/newman-report-17.json']);
  });
});
