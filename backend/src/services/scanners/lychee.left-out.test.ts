/**
 * lychee: the docs gate looks at every depth, and what the link check leaves out is in the result.
 *
 * Measured 2026-11-15 in codehardener-scanner-extended:local (lychee 0.23.0, `--network none`):
 *  - a target whose only doc is a/b/c/d/README.md: the old gate (`find /scan-target -maxdepth 4
 *    ( -name '*.md' -o -name '*.html' -o -name '*.rst' ) ...`) printed nothing, so lychee was
 *    skipped as `no_matching_files`, while lychee on the tree lists that file's link;
 *  - on the tree, lychee read a/b/c/d/deep.md, build/b.md, node_modules/p/n.md, venv/v.md,
 *    x.htm, x.html, x.markdown, x.mdx and x.txt; it did not read x.rst, x.adoc, .hidden/h.md,
 *    .venv/v.md, nor ignoredir/i.md (named by .gitignore; read once .git was moved away);
 *  - on a README of twelve links (`--exclude-loopback --exclude-private`), `excluded_map` listed
 *    http://localhost:9/b, http://127.0.0.1:9/a, http://10.0.0.1/c, http://172.16.0.1/e,
 *    http://192.168.1.1/d, mailto:a@b.example, mailto:c@d.example and https://example.invalid/h;
 *    http://169.254.1.1/g was requested (error_map);
 *  - the parser kept the first 200 broken links and said nothing of the rest.
 * The `find` double honours `-maxdepth`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import { chmodSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';

let files: string[] = [];
let walkKilled = false;
let report = '';
const calls: Array<{ file: string; args: readonly string[] }> = [];

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    calls.push({ file, args });
    if (file === 'find') {
      if (walkKilled) { cb(Object.assign(new Error('killed'), { killed: true, signal: 'SIGTERM' }), '', ''); return; }
      const i = args.indexOf('-maxdepth');
      const max = i >= 0 ? Number(args[i + 1]) : Infinity;
      cb(null, files.filter((f) => f.split('/').length <= max).map((f) => `/scan-target/${f}\n`).join(''), '');
    } else cb(null, file === 'lychee' ? report : '', '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runLychee, LYCHEE_MAX_FINDINGS, LYCHEE_MAX_SYMLINKS, isLoopbackOrPrivateHost, LYCHEE_ENCODED_FILE_LINK_PATTERN, findTargetSymlinks, lycheeFileLinkArgs, lycheeLeftOut, lycheeOutsideTargetPattern, lycheeSymlinkPattern } = await import('./lychee.js');
const job = {} as ScanJobData;
const lycheeRuns = () => calls.filter((c) => c.file === 'lychee').length;
const ex = (url: string) => ({ url, status: { text: '' } });

/** The twelve-link README's report as lychee 0.23.0 printed it (counts and maps). */
const MEASURED = {
  total: 10, successful: 1, unknown: 0, unsupported: 0, timeouts: 0, redirects: 0, excludes: 8, errors: 1, cached: 0,
  success_map: {},
  error_map: { '/scan-target/README.md': [{ url: 'http://169.254.1.1/g', status: { text: 'Network error' } }] },
  suggestion_map: {}, redirect_map: {},
  excluded_map: {
    '/scan-target/README.md': [
      ex('http://localhost:9/b'), ex('mailto:a@b.example'), ex('https://example.invalid/h'), ex('http://172.16.0.1/e'),
      ex('http://10.0.0.1/c'), ex('http://192.168.1.1/d'), ex('http://127.0.0.1:9/a'), ex('mailto:c@d.example'),
    ],
  },
  duration_secs: 0, detailed_stats: true,
};
const brokenReport = (n: number) => JSON.stringify({
  total: n, successful: 0, timeouts: 0, excludes: 0, errors: n,
  error_map: { '/scan-target/a/b/c/d/README.md': Array.from({ length: n }, (_, i) => ({ url: `https://broken.example.org/${i}`, status: { code: 404, text: 'Not Found' } })) },
  excluded_map: {},
});

beforeEach(() => {
  calls.length = 0;
  walkKilled = false;
  files = ['a/b/c/d/README.md'];
  report = JSON.stringify(MEASURED);
});

describe('lychee: the gate looks at every depth, with the extensions lychee reads', () => {
  it('a project whose only doc is five levels down is checked, not skipped', async () => {
    const r = await runLychee(job);
    expect(r.skipped).toBeUndefined();
    expect(lycheeRuns()).toBe(1);
  });

  it('only .rst docs (which lychee does not read): skipped as no_matching_files, not run to read nothing', async () => {
    files = ['docs/index.rst'];
    const r = await runLychee(job);
    expect(r.skipReason).toBe('no_matching_files');
    expect(lycheeRuns()).toBe(0);
  });

  it('only hidden docs (which lychee does not read): skipped as no_matching_files', async () => {
    files = ['.github/CONTRIBUTING.md'];
    const r = await runLychee(job);
    expect(r.skipReason).toBe('no_matching_files');
  });

  it('a file walk that failed: failed, lychee not run, never no_matching_files', async () => {
    walkKilled = true;
    const r = await runLychee(job);
    expect(r.success).toBe(false);
    expect(r.skipReason).toBeUndefined();
    expect(lycheeRuns()).toBe(0);
  });
});

describe('lychee: what the link check leaves out is in the result', () => {
  const lo = async () => (await runLychee(job)).evidence?.leftOut ?? [];

  it('the excluded links are counted by rule, from lychee\'s own excluded_map', async () => {
    const list = await lo();
    expect(list.find((e) => e.rule === 'lychee.exclude-loopback-private')).toMatchObject({ count: 5, unit: 'links' });
    expect(list.find((e) => e.rule === 'lychee.exclude-mail')).toMatchObject({ count: 2, examples: ['mailto:a@b.example', 'mailto:c@d.example'] });
    expect(list.find((e) => e.rule === 'lychee.tool-default-excludes')).toMatchObject({ count: 1, examples: ['https://example.invalid/h'] });
  });

  // Measured 2026-11-15, lychee 0.23.0 in the scanner image, offline: with the adapter's arguments
  // `file:///etc/passwd`, `file:///etc/group` and `file:///no/such/file` are in excluded_map (before:
  // "200 OK", "200 OK", "Cannot find file"), and a link into the target is still checked.
  it('file links outside the target are counted under their own rule, not as a tool default', async () => {
    report = JSON.stringify({
      ...MEASURED, total: 13, excludes: 11,
      excluded_map: { '/scan-target/README.md': [...MEASURED.excluded_map['/scan-target/README.md'], ex('file:///etc/passwd'), ex('file:///etc/group'), ex('file:///no/such/file')] },
    });
    const list = await lo();
    expect(list.find((e) => e.rule === 'lychee.file-links-outside-target')).toMatchObject({ count: 3, unit: 'links', examples: ['file:///etc/group', 'file:///etc/passwd', 'file:///no/such/file'] });
    expect(list.find((e) => e.rule === 'lychee.tool-default-excludes')).toMatchObject({ count: 1 });
  });

  it('no file link outside the target: the rule is listed with count 0', async () => {
    expect((await lo()).find((e) => e.rule === 'lychee.file-links-outside-target')).toMatchObject({ count: 0 });
  });

  // lychee's patterns are Rust regex; `(?i:...)` is read here as a group of a case-insensitive RegExp.
  const js = (pattern: string) => new RegExp(pattern.replace(/\(\?i:/g, '(?:'), 'i');

  it('the outside-target pattern matches every file link that does not point into the scan target, and no other link', () => {
    const outside = js(lycheeOutsideTargetPattern());
    for (const u of ['file:///etc/passwd', 'FILE:///etc/group', 'file:///no/such/file', 'file:///scan-target', 'file:///scan-target-other/x',
      'file:///scan-targe', 'file://host/scan-target/x', 'file://', 'file:///', 'file:///s', 'file:///scan-target.bak/x']) {
      expect(outside.test(u), u).toBe(true);
    }
    for (const u of ['file:///scan-target/docs/a.md', 'file:///scan-target/', 'https://h/file:///etc/passwd', 'http://203.0.113.1/x', 'mailto:a@b.example']) {
      expect(outside.test(u), u).toBe(false);
    }
    expect(lycheeOutsideTargetPattern().startsWith('^')).toBe(true);
  });

  // Measured 2026-11-15, lychee 0.23.0 in the scanner image, offline, with the adapter's arguments for a
  // fixture whose docs/ holds link.md -> /etc/passwd, dir -> /etc, dangling.md -> /no/such/thing,
  // chain.md -> link.md, inlink.md -> there.md: the links to all of them (and to dir/passwd,
  // dir/no-such-entry, link.md#frag, and on a second fixture my%20dir/link.md and LINK.md) were in
  // excluded_map; docs/there.md was still "200 OK". Before: "200 OK" for link.md, dir/passwd, chain.md.
  it('the pattern of one symlink matches it, everything under it and its fragment forms, and not its neighbours', () => {
    const link = js(lycheeSymlinkPattern('/scan-target/docs/link.md'));
    for (const u of ['file:///scan-target/docs/link.md', 'file:///scan-target/docs/link.md#frag', 'file:///scan-target/docs/link.md?q=1',
      'file:///scan-target/docs/link.md/under', 'file:///scan-target/docs/LINK.md', 'FILE:///scan-target/docs/link.md']) {
      expect(link.test(u), u).toBe(true);
    }
    for (const u of ['file:///scan-target/docs/link.mdx', 'file:///scan-target/docs/there.md', 'file:///scan-target/docs/xlink.md', 'file:///scan-target/docs/linkXmd']) {
      expect(link.test(u), u).toBe(false);
    }
    // A name with a space, brackets and a non-ASCII letter: lychee writes them encoded; the pattern takes any text within the segment.
    const odd = js(lycheeSymlinkPattern('/scan-target/my dir/li(nk) é.md'));
    expect(odd.test('file:///scan-target/my%20dir/li(nk)%20%C3%A9.md')).toBe(true);
    expect(odd.test('file:///scan-target/my%20dir/other/li(nk)%20%C3%A9.md')).toBe(false);
    expect(lycheeSymlinkPattern('/scan-target/a').startsWith('^')).toBe(true);
  });

  // Measured 2026-11-15, lychee 0.23.0 in the scanner image with the outside-target and symlink patterns in
  // force: each of the first five answered "200 OK" or "Cannot find file" for a path outside /scan-target;
  // with this pattern all are in excluded_map, and docs/there.md is still checked.
  it('a file link with a percent-escape or a doubled slash matches the escaped-link pattern; a plain one does not', () => {
    const escaped = js(LYCHEE_ENCODED_FILE_LINK_PATTERN);
    for (const u of ['file:///scan-target/..%2fetc%2fpasswd', 'file:///scan-target/..%2Fproc%2F1%2Fenviron', 'file:///scan-target/docs/%2e%2e%2f%2e%2e%2fetc/passwd',
      'file:///scan-target//docs/etcdir/passwd', 'file:///scan-target/docs/etcdi%72/passwd', 'FILE:///scan-target/docs/my%20dir/ok.md']) {
      expect(escaped.test(u), u).toBe(true);
    }
    for (const u of ['file:///scan-target/docs/there.md', 'file:///scan-target/docs/a.md#100%25', 'file:///scan-target/docs/a.md?x=%2f', 'https://h.example/a%2fb', 'https://h.example//a']) {
      expect(escaped.test(u), u).toBe(false);
    }
    expect(LYCHEE_ENCODED_FILE_LINK_PATTERN.startsWith('^')).toBe(true);
  });

  it('excluded links inside the target with an escape are counted under their own rule, not as symlinks', () => {
    const output = {
      total: 6, successful: 3, failures: 0, timeouts: 0, excludes: 3, errors: 0,
      excluded_map: { '/scan-target/README.md': [ex('file:///scan-target/..%2fetc%2fpasswd'), ex('file:///scan-target/docs/my%20dir/ok.md'), ex('file:///scan-target/docs/link.md')] },
    };
    const list = lycheeLeftOut(output, [], { symlinks: ['/scan-target/docs/link.md'], complete: true });
    expect(list.find((e) => e.rule === 'lychee.file-links-escaped')).toMatchObject({ count: 2, unit: 'links' });
    expect(list.find((e) => e.rule === 'lychee.file-links-through-symlinks')).toMatchObject({ count: 1, examples: ['file:///scan-target/docs/link.md'] });
  });

  it('every symlink of a target is found, wherever it points, without walking into one', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'ch-lychee-symlinks-'));
    mkdirSync(path.join(root, 'docs', 'deep', 'er'), { recursive: true });
    mkdirSync(path.join(root, '.hidden'));
    writeFileSync(path.join(root, 'docs', 'there.md'), '# there\n');
    symlinkSync('/etc/passwd', path.join(root, 'docs', 'link.md'));
    symlinkSync('/etc', path.join(root, 'docs', 'dir'));
    symlinkSync('there.md', path.join(root, 'docs', 'inlink.md'));
    symlinkSync('/no/such/thing', path.join(root, 'docs', 'deep', 'er', 'dangling.md'));
    symlinkSync('/etc/hosts', path.join(root, '.hidden', 'h'));
    const found = await findTargetSymlinks(root);
    expect(found.complete).toBe(true);
    expect(found.symlinks.map((p) => path.relative(root, p))).toEqual(['.hidden/h', 'docs/deep/er/dangling.md', 'docs/dir', 'docs/inlink.md', 'docs/link.md']);
    const argv = lycheeFileLinkArgs(found, root);
    expect(argv).toHaveLength(4 + 2 * 5);
    expect(argv.filter((_, i) => i % 2 === 0).every((a) => a === '--exclude')).toBe(true);
    expect(argv.filter((_, i) => i % 2 === 1).every((a) => a.startsWith('^'))).toBe(true);
  });

  it('a target that does not exist has no symlinks', async () => {
    expect(await findTargetSymlinks(path.join(tmpdir(), 'ch-lychee-no-such-target'))).toEqual({ symlinks: [], complete: true });
  });

  it.skipIf(process.getuid?.() === 0)('a directory that cannot be listed: the list is not complete, and then no file link is checked at all', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'ch-lychee-locked-'));
    const locked = path.join(root, 'locked');
    mkdirSync(locked);
    chmodSync(locked, 0o311);
    try {
      const found = await findTargetSymlinks(root);
      expect(found.complete).toBe(false);
      expect(found.reason).toContain('could not be listed (EACCES)');
      expect(lycheeFileLinkArgs(found)).toEqual(['--exclude', '^(?i:file)://']);
    } finally {
      chmodSync(locked, 0o755);
    }
  });

  it(`more than ${LYCHEE_MAX_SYMLINKS} symlinks: the list is not complete, and then no file link is checked at all`, async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'ch-lychee-many-'));
    for (let i = 0; i <= LYCHEE_MAX_SYMLINKS; i++) symlinkSync('/etc/passwd', path.join(root, `l${i}`));
    const found = await findTargetSymlinks(root);
    expect(found.complete).toBe(false);
    expect(found.reason).toContain(`more than ${LYCHEE_MAX_SYMLINKS} symlinks`);
    expect(lycheeFileLinkArgs(found)).toEqual(['--exclude', '^(?i:file)://']);
  });

  it('links lychee excluded inside the target are counted under the symlink rule, with the number of symlinks', () => {
    const output = {
      total: 9, successful: 5, failures: 0, timeouts: 0, excludes: 4, errors: 0,
      excluded_map: { '/scan-target/README.md': [ex('file:///scan-target/docs/link.md'), ex('file:///scan-target/docs/dir/passwd'), ex('file:///etc/passwd'), ex('mailto:a@b.example')] },
    };
    const symlinks = { symlinks: ['/scan-target/docs/dir', '/scan-target/docs/link.md'], complete: true };
    const list = lycheeLeftOut(output, [], symlinks);
    expect(list.find((e) => e.rule === 'lychee.file-links-through-symlinks')).toMatchObject({
      count: 2, unit: 'links', examples: ['file:///scan-target/docs/dir/passwd', 'file:///scan-target/docs/link.md'],
    });
    expect(list.find((e) => e.rule === 'lychee.file-links-through-symlinks')?.what).toContain('2 symlink(s) in the repository');
    expect(list.find((e) => e.rule === 'lychee.file-links-outside-target')).toMatchObject({ count: 1, examples: ['file:///etc/passwd'] });
    expect(list.find((e) => e.rule === 'lychee.tool-default-excludes')).toMatchObject({ count: 0 });
  });

  it('symlinks that could not all be listed: the result says no link to a file of the repository was checked, and why', () => {
    const output = { total: 3, successful: 1, failures: 0, timeouts: 0, excludes: 2, errors: 0, excluded_map: { '/scan-target/README.md': [ex('file:///scan-target/docs/there.md'), ex('file:///scan-target/docs/x.md')] } };
    const entry = lycheeLeftOut(output, [], { symlinks: [], complete: false, reason: 'the repository has more than 2000 symlinks' })
      .find((e) => e.rule === 'lychee.file-links-through-symlinks');
    expect(entry).toMatchObject({ count: 2 });
    expect(entry?.what).toBe('No link to a file of the repository is checked: the repository has more than 2000 symlinks.');
  });

  it('a link-local address is not private to lychee and is not counted as excluded', () => {
    expect(isLoopbackOrPrivateHost('169.254.1.1')).toBe(false);
    expect(isLoopbackOrPrivateHost('172.32.0.1')).toBe(false);
    expect(isLoopbackOrPrivateHost('172.31.255.1')).toBe(true);
    expect(isLoopbackOrPrivateHost('::1')).toBe(true);
  });

  it('an example never carries the user:password part of a link', async () => {
    report = JSON.stringify({ ...MEASURED, excludes: 1, excluded_map: { '/scan-target/README.md': [ex('http://admin:hunter2@127.0.0.1:8080/x')] } });
    const e = (await lo()).find((x) => x.rule === 'lychee.exclude-loopback-private');
    expect(e?.examples).toEqual(['http://127.0.0.1:8080/x']);
  });

  it('excluded links lychee did not list: each rule is listed as not counted, never 0', async () => {
    report = JSON.stringify({ ...MEASURED, excluded_map: undefined });
    const list = await lo();
    expect(list.find((e) => e.rule === 'lychee.exclude-loopback-private')?.count).toBeNull();
    expect(list.find((e) => e.rule === 'lychee.exclude-mail')?.count).toBeNull();
  });

  it('hidden docs and .rst/.adoc docs in the listing are counted as not read', async () => {
    files = ['a/b/c/d/README.md', '.github/CONTRIBUTING.md', 'docs/index.rst', 'docs/guide.adoc'];
    const list = await lo();
    expect(list.find((e) => e.rule === 'lychee.hidden-files')).toMatchObject({ count: 1, examples: ['.github/CONTRIBUTING.md'] });
    expect(list.find((e) => e.rule === 'lychee.extensions')).toMatchObject({ count: 2, examples: ['docs/guide.adoc', 'docs/index.rst'] });
    expect(list.find((e) => e.rule === 'lychee.gitignore')?.count).toBeNull();
  });

  it('broken links past the cap are counted as left out', async () => {
    report = brokenReport(LYCHEE_MAX_FINDINGS + 9);
    const r = await runLychee(job);
    expect(r.findings).toHaveLength(LYCHEE_MAX_FINDINGS);
    expect(r.evidence?.leftOut?.find((e) => e.rule === 'lychee.result-cap')).toMatchObject({ count: 9, unit: 'findings' });
  });

  it('a cap that did not bite is not listed', async () => {
    expect((await lo()).find((e) => e.rule === 'lychee.result-cap')).toBeUndefined();
  });
});
