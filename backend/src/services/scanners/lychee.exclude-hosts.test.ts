/**
 * LYCHEE_EXCLUDE_HOSTS: hosts the link check must not request.
 *
 * Measured 2026-11-14 in the scanner image (lychee 0.23.0, `--network none`, a
 * README of ten links): with
 *   --exclude '^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#@:]*\.)?intranet\.corp\.?(:[0-9]+)?([/?#]|$)'
 * lychee excluded https://intranet.corp/x, https://sub.intranet.corp/y,
 * https://user:pw@intranet.corp:8443/p?x=1 and HTTPS://INTRANET.CORP/up, and
 * still requested https://intranetxcorp.org/z, https://notintranet.corp/,
 * https://intranet.corp.evil.org/ and https://evil.org/?u=https://intranet.corp/.
 * `excludes` counts those together with loopback/private links; only with `-v`
 * does the report list them (`excluded_map`, MEASURED_REPORT below), which is
 * how the links left out by this setting are counted apart.
 *
 * config/env.lychee-exclude-hosts.test.ts covers the start-up refusal.
 * No test here starts lychee or requests anything: the argument vector and the
 * handling of a recorded report are what is asserted.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import {
  parseLycheeExcludeHosts,
  lycheeExcludeHostPattern,
  urlHostIsExcluded,
} from '../../config/lychee-exclude-hosts.js';

const hosts: string[] = [];
let report = '';
const calls: Array<{ file: string; args: readonly string[] }> = [];

vi.mock('../../config/env.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../config/env.js')>()),
  lycheeExcludeHosts: hosts,
}));

vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: vi.fn((file: string, args: readonly string[], _opts: unknown, cb: Function) => {
    calls.push({ file, args });
    cb(null, file === 'find' ? '/scan-target/README.md\n' : report, '');
    return { on: vi.fn(), stdout: { on: vi.fn() }, stderr: { on: vi.fn() } };
  }),
}));

const { runLychee, lycheeArgs, lycheeOutsideTargetPattern, LYCHEE_ENCODED_FILE_LINK_PATTERN } = await import('./lychee.js');
const job = {} as ScanJobData;
const lycheeCall = () => calls.filter((c) => c.file === 'lychee')[0];

/** lychee 0.23.0's `-v` report for the ten-link README (success entries added: the measurement ran offline). */
const MEASURED_REPORT = JSON.stringify({
  total: 10, successful: 4, timeouts: 0, excludes: 6, errors: 0,
  error_map: {},
  excluded_map: {
    '/scan-target/README.md': [
      { url: 'https://sub.intranet.corp/y', status: { text: '' } },
      { url: 'http://127.0.0.1:9/q', status: { text: '' } },
      { url: 'https://intranet.corp/x', status: { text: '' } },
      { url: 'mailto:a@intranet.corp', status: { text: '' } },
      { url: 'https://user:pw@intranet.corp:8443/p?x=1', status: { text: '' } },
      { url: 'https://intranet.corp/up', status: { text: '' } },
    ],
  },
  detailed_stats: true,
});

beforeEach(() => {
  calls.length = 0;
  hosts.length = 0;
  report = MEASURED_REPORT;
});

describe('LYCHEE_EXCLUDE_HOSTS: what is accepted', () => {
  it('hostnames, comma-separated, trimmed, lower-cased, de-duplicated; empty items dropped', () => {
    expect(parseLycheeExcludeHosts(undefined)).toEqual([]);
    expect(parseLycheeExcludeHosts('')).toEqual([]);
    expect(parseLycheeExcludeHosts(' , ,, ')).toEqual([]);
    expect(parseLycheeExcludeHosts('Example.com, docs.example.org ,,example.com,10.0.0.7,xn--bcher-kva.example,')).toEqual(
      ['example.com', 'docs.example.org', '10.0.0.7', 'xn--bcher-kva.example'],
    );
  });

  it.each([
    ['a leading dash (an option)', '--dump'],
    ['a short option', '-v'],
    ['a label that starts with a dash', 'ok.example,-bad.example'],
    ['a label that ends with a dash', 'bad-.example'],
    ['a regex alternation', 'example.com|.*'],
    ['a regex wildcard', '.*'],
    ['a glob wildcard', '*.example.com'],
    ['a character class', 'exampl[e].com'],
    ['a group', '(example).com'],
    ['an anchor', '^example.com$'],
    ['a backslash', 'example\\.com'],
    ['a space inside an item', 'example.com --exclude-all-private'],
    ['a URL', 'https://example.com'],
    ['a path', 'example.com/docs'],
    ['a port', 'example.com:8443'],
    ['userinfo', 'user@example.com'],
    ['an underscore', 'my_host.example'],
    ['an empty label', 'example..com'],
    ['a leading dot', '.example.com'],
    ['a trailing dot', 'example.com.'],
    ['a newline', 'example.com\n--dump'],
    ['a NUL', 'example.com\0'],
    ['a non-ASCII letter', 'bücher.example'],
    ['a label over 63 characters', `${'a'.repeat(64)}.example`],
    ['a name over 253 characters', Array(60).fill('abcd').join('.')],
  ])('refuses %s', (_what, value) => {
    expect(() => parseLycheeExcludeHosts(value)).toThrow(/LYCHEE_EXCLUDE_HOSTS/);
  });

  it('a refused item stops the whole value: the accepted items before it are not used', () => {
    expect(() => parseLycheeExcludeHosts('good.example,--dump')).toThrow(/"--dump" is not a hostname/);
  });
});

describe('LYCHEE_EXCLUDE_HOSTS: the pattern given to lychee', () => {
  const re = (host: string) => new RegExp(lycheeExcludeHostPattern(host));

  it('escapes the dots, anchors both ends of the host, and begins with ^', () => {
    const p = lycheeExcludeHostPattern('example.com');
    expect(p.startsWith('^')).toBe(true);
    expect(p).toContain('example\\.com');
    expect(p).not.toContain('example.com');
  });

  it.each([
    'https://example.com', 'https://example.com/', 'http://example.com/a/b?c=d#e', 'https://example.com:8443/x',
    'https://docs.example.com/x', 'https://a.b.example.com?x', 'https://user:pw@example.com/x', 'https://example.com./x',
    'https://example.com#frag',
  ])('covers %s', (url) => {
    expect(re('example.com').test(url)).toBe(true);
    expect(urlHostIsExcluded(url, ['example.com'])).toBe(true);
  });

  it.each([
    'https://examplexcom.org/', 'https://examplexcom/', 'https://notexample.com/', 'https://example.com.evil.org/',
    'https://example.community/', 'https://evil.org/?u=https://example.com/', 'https://evil.org/example.com',
    'https://example.com@evil.org/', 'https://a:example.com@evil.org/', 'https://evil.org#https://example.com/',
    'https://evil.org/https://docs.example.com/',
  ])('does not cover %s', (url) => {
    expect(re('example.com').test(url)).toBe(false);
    expect(urlHostIsExcluded(url, ['example.com'])).toBe(false);
  });

  it('cannot be built from text that is not a plain hostname', () => {
    for (const bad of ['--dump', '.*', 'a b', 'example.com|x', '', 'a/b']) {
      expect(() => lycheeExcludeHostPattern(bad)).toThrow();
    }
  });
});

describe('LYCHEE_EXCLUDE_HOSTS: the argument vector', () => {
  it('with no host, lychee gets no --exclude but the one for file links outside the target', () => {
    expect(lycheeArgs([])).toEqual(['--format', 'json', '--no-progress', '-v', '--exclude-loopback', '--exclude-private', '--exclude', lycheeOutsideTargetPattern(), '--exclude', LYCHEE_ENCODED_FILE_LINK_PATTERN, '/scan-target']);
  });

  it('each host is one --exclude followed by its own pattern, before the target; nothing else changes', () => {
    expect(lycheeArgs(['intranet.corp', 'status.example.org'])).toEqual([
      '--format', 'json', '--no-progress', '-v', '--exclude-loopback', '--exclude-private',
      '--exclude', lycheeOutsideTargetPattern(), '--exclude', LYCHEE_ENCODED_FILE_LINK_PATTERN,
      '--exclude', '^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#@:]*\\.)?intranet\\.corp\\.?(:[0-9]+)?([/?#]|$)',
      '--exclude', '^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#@:]*\\.)?status\\.example\\.org\\.?(:[0-9]+)?([/?#]|$)',
      '/scan-target',
    ]);
  });

  it('every hostile value is refused before any argument exists', () => {
    for (const hostile of ['--dump', '-E', '.*', 'a.example --include .', 'a.example,,|', ' -x']) {
      let argv: string[] | undefined;
      try { argv = lycheeArgs(parseLycheeExcludeHosts(hostile)); } catch { argv = undefined; }
      expect(argv).toBeUndefined();
    }
  });

  it('every argument that follows --exclude begins with ^, so none is an option', () => {
    const argv = lycheeArgs(parseLycheeExcludeHosts('a.example,,b-c.example, 10.1.2.3 ,'));
    const values = argv.filter((_, i) => argv[i - 1] === '--exclude');
    expect(values).toHaveLength(5); // the two file-link exclusions and the three hosts
    expect(values.every((v) => v.startsWith('^'))).toBe(true);
    expect(argv).not.toContain('--include'); // it would take precedence over every exclude
    expect(argv.filter((a) => a.startsWith('-') && !a.startsWith('^'))).toEqual(
      ['--format', '--no-progress', '-v', '--exclude-loopback', '--exclude-private', '--exclude', '--exclude', '--exclude', '--exclude', '--exclude'],
    );
  });

  it('the scanner passes exactly that vector to lychee', async () => {
    hosts.push('intranet.corp');
    await runLychee(job);
    expect(lycheeCall().args).toEqual(lycheeArgs(['intranet.corp']));
  });
});

describe('LYCHEE_EXCLUDE_HOSTS: what the result says', () => {
  it('states how many links the setting excluded, apart from the others, and counts none of them as checked', async () => {
    hosts.push('intranet.corp');
    const r = await runLychee(job);
    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    // 4 on intranet.corp and its subdomain; 127.0.0.1 and the mailto: are not this setting's.
    expect(r.evidence?.scanScope).toContain('4 of 10 link(s) checked, 6 excluded and not checked');
    expect(r.evidence?.scanScope).toContain('4 link(s) on the host(s) named by LYCHEE_EXCLUDE_HOSTS (intranet.corp)');
    expect(r.evidence?.checksPerformed?.join('\n')).toMatch(/4 link\(s\) on the host\(s\) named by LYCHEE_EXCLUDE_HOSTS \(intranet\.corp\) NOT checked/);
    expect(r.evidence?.configuration).toContain('LYCHEE_EXCLUDE_HOSTS=intranet.corp');
  });

  it('when the setting excluded every link, nothing was checked: an incomplete result that names the setting', async () => {
    hosts.push('intranet.corp');
    report = JSON.stringify({
      total: 2, successful: 0, excludes: 2, errors: 0, error_map: {},
      excluded_map: { '/scan-target/README.md': [{ url: 'https://intranet.corp/a' }, { url: 'https://w.intranet.corp/b' }] },
    });
    const r = await runLychee(job);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('analysis_incomplete');
    expect(r.skipHint).toContain('2 link(s) on the host(s) named by LYCHEE_EXCLUDE_HOSTS (intranet.corp)');
    expect(r.skipHint).toContain('no link was checked');
    expect(r.skipHint).toContain('Remove a host from LYCHEE_EXCLUDE_HOSTS');
    expect(r.evidence).toBeUndefined();
  });

  it('a report that does not list its excluded links: the count is reported as unknown, not as 0', async () => {
    hosts.push('intranet.corp');
    report = JSON.stringify({ total: 5, successful: 3, excludes: 2, errors: 0, error_map: {} });
    const r = await runLychee(job);
    expect(r.evidence?.scanScope).toContain('3 of 5 link(s) checked, 2 excluded and not checked');
    expect(r.evidence?.scanScope).toContain('an unknown number of links');
  });

  it('with the setting empty the result does not mention it', async () => {
    const r = await runLychee(job);
    expect(r.evidence?.scanScope).toContain('4 of 10 link(s) checked, 6 excluded and not checked');
    expect(JSON.stringify(r.evidence)).not.toContain('LYCHEE_EXCLUDE_HOSTS');
    expect(lycheeCall().args).toEqual(lycheeArgs([]));
  });
});
