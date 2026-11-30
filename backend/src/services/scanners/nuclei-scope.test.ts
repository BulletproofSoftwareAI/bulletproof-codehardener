/**
 * Which nuclei templates stay on the scan target (nuclei-scope.ts), and the
 * adapter flags that keep a default scan there (nuclei.ts). The three files in
 * __fixtures__/nuclei-scope are unmodified copies from projectdiscovery/
 * nuclei-templates v10.5.1 (MIT): the three templates seen calling third-party
 * hosts in the scanner image (CVE-2023-36934 through its `public_ip()` DSL
 * call, which nuclei answers from checkip.amazonaws.com), and an ordinary
 * on-target one.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { load as loadYaml } from 'js-yaml';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { symlinkSync, linkSync } from 'node:fs';
import { templateScope, templateTextScope, isTargetAddress, offTargetTemplates, templateCandidates, summarise } from './nuclei-scope.js';

const FX = path.join(__dirname, '__fixtures__', 'nuclei-scope');
const fx = (n: string) => readFileSync(path.join(FX, n), 'utf8');
const REPO = path.resolve(__dirname, '..', '..', '..', '..');

const http = (block: Record<string, unknown>, extra: Record<string, unknown> = {}) => ({ id: 't', info: {}, http: [block], ...extra });
const off = (t: unknown) => { const v = templateScope(t); return v.onTarget ? null : v.reason; };

describe('nuclei-scope: template classification', () => {
  it('the two templates that called third-party hosts are excluded; an ordinary one is kept', () => {
    expect(templateTextScope(fx('rdap-whois.yaml'))).toMatchObject({ onTarget: false });
    expect(templateTextScope(fx('azure-domain-tenant.yaml'))).toEqual({ onTarget: false, reason: 'raw @Host not the target: https://login.microsoftonline.com:443' });
    expect(templateTextScope(fx('http-missing-security-headers.yaml'))).toEqual({ onTarget: true });
  });

  // Every request in it goes to {{Hostname}}; its DSL makes nuclei call a third party.
  it('a DSL call that does network I/O (public_ip(), resolve()) excludes the template', () => {
    expect(templateTextScope(fx('CVE-2023-36934.yaml'))).toEqual({ onTarget: false, reason: 'DSL public_ip() (nuclei looks it up at checkip.amazonaws.com)' });
    expect(off(http({ path: ['{{BaseURL}}/?ip={{ public_ip() }}'] }))).toBe('DSL public_ip() (nuclei looks it up at checkip.amazonaws.com)');
    expect(off(http({ path: ['{{BaseURL}}/'], matchers: [{ type: 'dsl', dsl: ['contains(resolve("evil.example", "a"), "1")'] }] }))).toBe('DSL resolve() (a DNS lookup of any name)');
    expect(off(http({ path: ['{{BaseURL}}/'], extractors: [{ type: 'dsl', dsl: ['public_ip()'] }] }))).toBe('DSL public_ip() (nuclei looks it up at checkip.amazonaws.com)');
    expect(off(http({ path: ['{{BaseURL}}/'] }, { variables: { me: '{{public_ip()}}' } }))).toBe('DSL public_ip() (nuclei looks it up at checkip.amazonaws.com)');
    // Prose and a template's own JavaScript are not DSL.
    expect(off(http({ path: ['{{BaseURL}}/'] }, { info: { description: 'normalizePath(path.resolve(root, url)) and public_ip()' } }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}/'], matchers: [{ type: 'word', words: ["jsloader.resolve('x')"] }] }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}/?q={{to_lower(path_resolve)}}'] }))).toBeNull();
    // nuclei never evaluates `info`; a DSL line may match response text that names a method.
    expect(off(http({ path: ['{{BaseURL}}/'] }, { info: { description: 'see {{public_ip()}}', reference: ['{{resolve("x", "a")}}'] } }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}/'], matchers: [{ type: 'dsl', dsl: ['contains(body, "jsloader.resolve(") && contains(body, "my_resolve(")'] }] }))).toBeNull();
  });

  it('the first-party ruleset (scanner-configs/nuclei-custom) is on-target', () => {
    expect(templateTextScope(readFileSync(path.join(REPO, 'scanner-configs', 'nuclei-custom', 'ai-code-checks.yaml'), 'utf8'))).toEqual({ onTarget: true });
  });

  it('target addresses: placeholders, another port on the target, relative paths', () => {
    for (const yes of ['{{BaseURL}}', '{{BaseURL}}/x?y=1', '{{RootURL}}/a', '{{BaseURL}}:9091/healthz', '{{RootURL}}:9001', '/relative',
      'https://{{Hostname}}/p', 'http://{{Host}}:{{Port}}/', '{{Scheme}}://{{Host}}', '{{Hostname}}', '{{Host}}:22', 'tls://{{Hostname}}', '{{Host}}:4040/jobs/']) {
      expect(isTargetAddress(yes), yes).toBe(true);
    }
    for (const no of ['https://www.rdap.net/domain/{{Host}}', '{{BaseURL}}@evil.example', '{{BaseURL}}.evil.example/', '//evil.example/x',
      '{{Hostname}}.evil.example', '{{Host}}evil.example:80', 'https://{{Hostname}}.evil.example/', '{{Hostname}}@evil.example',
      '{{RootURL}}{{x}}', 'http://169.254.169.254/', 'tls://smtp.mandrillapp.com:465', '{{hostval}}', 'evil.example:80', '', 42]) {
      expect(isTargetAddress(no), String(no)).toBe(false);
    }
  });

  it('http: absolute third-party paths, @Host overrides, absolute request lines and any-host redirects are excluded', () => {
    expect(off(http({ path: ['{{BaseURL}}/a', 'https://api.example/{{Host}}'] }))).toMatch(/^http path not on the target/);
    expect(off(http({ raw: ['@Host: https://api.example:443\nGET / HTTP/1.1\nHost: api.example\n'] }))).toMatch(/^raw @Host/);
    expect(off(http({ raw: ['GET http://169.254.169.254/latest HTTP/1.1\nHost: {{Hostname}}\n'] }))).toMatch(/^raw request line/);
    expect(off(http({ path: ['{{BaseURL}}'], redirects: true }))).toMatch(/^http redirects/);
    // A fixed Host header is sent TO the target (host-header tests), and
    // same-host redirects stay on the target.
    expect(off(http({ raw: ['GET / HTTP/1.1\nHost: 127.0.0.1\n'] }))).toBeNull();
    expect(off(http({ raw: ['@Host: {{BaseURL}}\n@timeout: 5s\nGET /x HTTP/1.1\nHost: {{Hostname}}\n'] }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}'], redirects: true, 'host-redirects': true }))).toBeNull();
  });

  it('{{BaseURL}}{{name}}: kept only when every value of name starts a path', () => {
    expect(off(http({ path: ['{{BaseURL}}{{p}}'], payloads: { p: ['/a', '/b?x', ''] } }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}{{p}}'], payloads: { p: ['/a', '@evil.example/'] } }))).toMatch(/^http path/);
    expect(off(http({ path: ['{{BaseURL}}{{p}}'], payloads: { p: 'helpers/wordlists/paths.txt' } }))).toMatch(/^http path/);
    expect(off(http({ path: ['{{BaseURL}}{{v}}'] }, { variables: { v: '/admin' } }))).toBeNull();
    expect(off(http({ path: ['{{BaseURL}}{{v}}'] }, { variables: { v: '.evil.example' } }))).toMatch(/^http path/);
    expect(off(http({ path: ['{{BaseURL}}{{extracted}}'] }))).toMatch(/^http path/);
  });

  it('protocols that leave the target by design, self-contained templates and workflows are excluded', () => {
    expect(off({ id: 't', dns: [{ name: '{{FQDN}}', type: 'TXT' }] })).toMatch(/^dns protocol/);
    expect(off({ id: 't', whois: [{ query: '{{Host}}' }] })).toMatch(/^whois protocol/);
    expect(off({ id: 't', javascript: [{ args: { Host: '{{Host}}' }, code: 'x' }] })).toMatch(/^javascript protocol/);
    expect(off({ id: 't', code: [{ engine: ['sh'], source: 'id' }] })).toMatch(/^code protocol/);
    expect(off({ id: 't', headless: [{ steps: [] }] })).toMatch(/^headless protocol/);
    expect(off({ id: 't', 'self-contained': true, http: [{ path: ['{{BaseURL}}'] }] })).toMatch(/^self-contained/);
    expect(off({ id: 't', workflows: [{ template: 'x.yaml' }] })).toBe('workflow');
    // `requests:` is the pre-v3 name of `http:`; stock nuclei still runs it.
    expect(off({ id: 't', requests: [{ method: 'GET', path: ['https://legacy.example/{{Host}}'] }] })).toMatch(/^http path not on the target: https:\/\/legacy\.example/);
    expect(off({ id: 't', requests: [{ raw: ['GET / HTTP/1.1\n@Host: https://legacy.example\nHost: x\n'] }] })).toMatch(/^raw @Host not the target/);
    expect(off({ id: 't', requests: [{ method: 'GET', path: ['{{BaseURL}}/ok'] }] })).toBeNull();
    expect(templateTextScope('id: [unclosed')).toEqual({ onTarget: false, reason: 'does not parse' });
  });

  it('network, ssl and websocket: every host/address must be the target', () => {
    expect(off({ id: 't', network: [{ host: ['{{Hostname}}', '{{Host}}:6379'] }] })).toBeNull();
    expect(off({ id: 't', tcp: [{ host: ['tls://smtp.mandrillapp.com:465'] }] })).toMatch(/^network host not the target/);
    expect(off({ id: 't', network: [{ inputs: [] }] })).toMatch(/names no host/);
    expect(off({ id: 't', ssl: [{ address: '{{Host}}:{{Port}}' }] })).toBeNull();
    expect(off({ id: 't', ssl: [{ address: 'expired.example:443' }] })).toMatch(/^ssl address/);
    expect(off({ id: 't', websocket: [{ address: '{{BaseURL}}' }] })).toBeNull();
    expect(off({ id: 't', websocket: [{ address: 'wss://echo.example' }] })).toMatch(/^websocket address/);
  });

  it('offTargetTemplates walks a root (no directory skipped) and lists absolute paths; summarise counts by reason', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'nscope-'));
    mkdirSync(path.join(root, 'http', 'vendor'), { recursive: true });
    writeFileSync(path.join(root, 'http', 'rdap-whois.yaml'), fx('rdap-whois.yaml'));
    writeFileSync(path.join(root, 'http', 'vendor', 'azure.yaml'), fx('azure-domain-tenant.yaml'));
    writeFileSync(path.join(root, 'http', 'ok.yaml'), fx('http-missing-security-headers.yaml'));
    writeFileSync(path.join(root, 'dns.yaml'), 'id: d\ndns:\n  - name: "{{FQDN}}"\n');
    const r = await offTargetTemplates(root);
    expect(r.scanned).toBe(4);
    expect(r.excluded.map((e) => path.relative(root, e.file)).sort()).toEqual(['dns.yaml', 'http/rdap-whois.yaml', 'http/vendor/azure.yaml']);
    expect(r.excluded.every((e) => path.isAbsolute(e.file))).toBe(true);
    expect(summarise(r).map((l) => l.trim())).toContain('1  dns protocol (queries resolvers)');
    rmSync(root, { recursive: true, force: true });
  });

  // nuclei 3.11.1 loads .yaml/.json in any case, and follows symlinked files;
  // the classifier must see every one of them, by the path nuclei uses.
  it('templateCandidates skips no dot-file and no dot-directory (nuclei loads both)', () => {
    const root = mkdtempSync(path.join(tmpdir(), 'nscope-dot-'));
    mkdirSync(path.join(root, '.hidden-dir'));
    writeFileSync(path.join(root, '.hidden.yaml'), 'id: a\n');
    writeFileSync(path.join(root, '.hidden-dir', 'x.yaml'), 'id: b\n');
    writeFileSync(path.join(root, 'plain.yaml'), 'id: c\n');
    expect(templateCandidates(root).map((f) => path.relative(root, f)).sort()).toEqual(['.hidden-dir/x.yaml', '.hidden.yaml', 'plain.yaml']);
    rmSync(root, { recursive: true, force: true });
  });

  it('offTargetTemplates sees .json, upper-case extensions, symlinked files and directories, and hard links', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'nscope-'));
    const outside = mkdtempSync(path.join(tmpdir(), 'nscope-out-'));
    const asJson = (yaml: string) => JSON.stringify(loadYaml(yaml));
    writeFileSync(path.join(root, 'ok.yaml'), fx('http-missing-security-headers.yaml'));
    writeFileSync(path.join(root, 'rdap.json'), asJson(fx('rdap-whois.yaml')));
    writeFileSync(path.join(root, 'RDAP2.JSON'), asJson(fx('rdap-whois.yaml')));
    writeFileSync(path.join(root, 'azure.YAML'), fx('azure-domain-tenant.yaml'));
    writeFileSync(path.join(outside, 'r.yaml'), fx('rdap-whois.yaml'));
    symlinkSync(path.join(outside, 'r.yaml'), path.join(root, 'linked.yaml'));
    mkdirSync(path.join(outside, 'dir'));
    writeFileSync(path.join(outside, 'dir', 'in-linked-dir.yaml'), fx('rdap-whois.yaml'));
    symlinkSync(path.join(outside, 'dir'), path.join(root, 'sub'));
    symlinkSync(root, path.join(root, 'loop'));
    linkSync(path.join(outside, 'r.yaml'), path.join(root, 'hard.yaml'));
    symlinkSync(path.join(outside, 'gone.yaml'), path.join(root, 'dangling.yaml'));
    writeFileSync(path.join(root, 'broken.json'), '{"id": "x", "http": [');
    writeFileSync(path.join(root, 'data.json'), '[1, 2]');
    writeFileSync(path.join(root, 'wf.yaml'), `id: wf\ninfo: {name: w}\nworkflows:\n  - template: ${path.join(outside, 'r.yaml')}\n`);
    writeFileSync(path.join(root, 'notes.yml'), fx('rdap-whois.yaml')); // nuclei does not load .yml
    const r = await offTargetTemplates(root);
    const by = Object.fromEntries(r.excluded.map((e) => [path.relative(root, e.file), e.reason]));
    expect(Object.keys(by).sort()).toEqual(['RDAP2.JSON', 'azure.YAML', 'broken.json', 'dangling.yaml', 'data.json', 'hard.yaml', 'linked.yaml', 'rdap.json', 'sub/in-linked-dir.yaml', 'wf.yaml']);
    // The same verdict as the .yaml original: the JSON and the link are read for what they are.
    const rdapReason = (templateTextScope(fx('rdap-whois.yaml')) as { reason: string }).reason;
    for (const f of ['rdap.json', 'RDAP2.JSON', 'linked.yaml', 'hard.yaml', 'sub/in-linked-dir.yaml']) expect(by[f], f).toBe(rdapReason);
    expect(by['dangling.yaml']).toBe('unreadable');
    expect(by['broken.json']).toBe('does not parse');
    expect(by['data.json']).toBe('not a template mapping');
    expect(by['wf.yaml']).toBe('workflow');
    // Named by the path through the root (what nuclei's -et matches), not the link target.
    expect(r.excluded.some((e) => e.file.startsWith(outside))).toBe(false);
    expect(templateCandidates(root).map((f) => path.relative(root, f)).sort()).not.toContain('notes.yml');
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });
});

// ── The adapter ─────────────────────────────────────────────────────────────
const runToolMock = vi.fn();
vi.mock('./run-tool.js', () => ({ runTool: (...a: unknown[]) => runToolMock(...a) }));

const dirs: string[] = [];
const tmp = (p: string) => { const d = mkdtempSync(path.join(tmpdir(), p)); dirs.push(d); return d; };
const OK = { success: true, stdout: '', stderr: '[INF] Templates loaded for current scan: 5', exitCode: 0 };
const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [], targetUrl: 'http://target.example:8111/' } as never;
// runTool(adapter, command, args, options)
const argv = () => (runToolMock.mock.calls[0]?.[2] ?? []) as string[];
const after = (flag: string) => { const a = argv(); return a.flatMap((x, i) => (x === flag ? [a[i + 1]] : [])); };

describe('nuclei adapter: a default scan stays on the target', () => {
  let resolv: string;
  let imageRoot: string;
  let imageList: string;
  let operatorMount: string;
  let firstPartyDir: string;
  let seen: Record<string, string>;
  let tFiles: Record<string, string[]>;
  beforeEach(async () => {
    vi.resetModules();
    runToolMock.mockReset();
    seen = {};
    tFiles = {};
    // Read the -r/-et files, and list each -t root, while the adapter's temp dir still exists.
    runToolMock.mockImplementation(async (_adapter: string, _t: string, a: string[]) => {
      a.forEach((x, i) => {
        if (x === '-r' || x === '-et') seen[`${x} ${a[i + 1]}`] = readFileSync(a[i + 1], 'utf8');
        if (x === '-t') tFiles[a[i + 1]] = readdirSync(a[i + 1]).sort();
      });
      return OK;
    });
    const d = tmp('nadapter-');
    resolv = path.join(d, 'resolv.conf');
    writeFileSync(resolv, '# docker\nnameserver 192.0.2.53\nnameserver fd00::53\noptions ndots:0\n');
    imageRoot = path.join(d, 'image');
    mkdirSync(imageRoot);
    writeFileSync(path.join(imageRoot, 'ok.yaml'), fx('http-missing-security-headers.yaml'));
    imageList = path.join(d, 'image.off-target.txt');
    writeFileSync(imageList, '/opt/nuclei-templates/http/miscellaneous/rdap-whois.yaml\n/opt/nuclei-templates/dns\n');
    operatorMount = path.join(d, 'mount');
    mkdirSync(operatorMount);
    writeFileSync(path.join(operatorMount, 'rdap.yaml'), fx('rdap-whois.yaml'));
    firstPartyDir = path.join(d, 'nuclei-custom');
    mkdirSync(firstPartyDir);
    writeFileSync(path.join(firstPartyDir, 'ai-code-checks.yaml'), readFileSync(path.join(REPO, 'scanner-configs', 'nuclei-custom', 'ai-code-checks.yaml')));
    const n = await import('./nuclei.js');
    Object.assign(n.NUCLEI_SCOPE_PATHS, { resolvConf: resolv, imageTemplates: imageRoot, offTargetList: imageList, operatorMount, firstPartyDir });
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    while (dirs.length) rmSync(dirs.pop() as string, { recursive: true, force: true });
  });

  it('pins DNS to the container resolvers, excludes the protocols, passes the image list, and disables redirects', async () => {
    const { runNuclei, NUCLEI_EXCLUDED_PROTOCOLS } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(r.success).toBe(true);
    expect(runToolMock.mock.calls[0].slice(0, 2)).toEqual(['nuclei', 'nuclei']);
    expect(argv()).toContain('-sr');
    expect(argv()).toContain('-dr');
    expect(after('-ept')).toEqual([NUCLEI_EXCLUDED_PROTOCOLS]);
    expect(NUCLEI_EXCLUDED_PROTOCOLS).toBe('dns,whois,javascript,code,headless');
    const [rFile] = after('-r');
    expect(seen[`-r ${rFile}`]).toBe('192.0.2.53:53\n[fd00::53]:53\n');
    expect(after('-et')).toEqual([imageList]);
    expect(r.evidence?.configuration).toContain('off-target templates excluded (2 from the image\'s list)');
    expect(r.evidence?.configuration).toContain('DNS only through the container\'s resolver (192.0.2.53:53, [fd00::53]:53)');
    expect(r.evidence?.configuration).toContain('redirects not followed (-dr; NUCLEI_REDIRECTS=1 lets templates follow them)');
  });

  it('a default scan loads only the pinned store and a verified copy of the first-party ruleset; the operator mount is named, not loaded', async () => {
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    const roots = after('-t');
    expect(roots).toHaveLength(2);
    expect(roots[0]).toBe(imageRoot);
    // The first-party file is loaded from the scan's own temp dir, never the mount.
    expect(roots[1]).not.toBe(firstPartyDir);
    expect(path.basename(roots[1])).toBe('first-party');
    expect(tFiles[roots[1]]).toEqual(['ai-code-checks.yaml']);
    expect(roots).not.toContain(operatorMount);
    expect(r.success).toBe(true);
    expect(r.skipHint).toContain('Operator nuclei templates were NOT loaded');
    expect(r.skipHint).toContain(`${operatorMount} (the ./nuclei-templates mount)`);
    expect(r.skipHint).toContain('NUCLEI_OPERATOR_TEMPLATES=1 runs operator templates as written, with no guarantee about what they contact');
    expect(r.evidence?.configuration).toContain('Operator nuclei templates were NOT loaded');
  });

  it('NUCLEI_TEMPLATES_DIR without the opt-in is named and ignored, and nuclei does not see it in its environment', async () => {
    const extra = tmp('nextra-');
    writeFileSync(path.join(extra, 'rdap.yaml'), fx('rdap-whois.yaml'));
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', extra);
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(after('-t')).not.toContain(extra);
    expect(r.skipHint).toContain(`NUCLEI_TEMPLATES_DIR=${extra}`);
    // nuclei names no variable of its own: what it gets is the allow-listed
    // environment (tool-env.test.ts), which has no NUCLEI_* in it.
    const opts = runToolMock.mock.calls[0][3] as { env?: Record<string, string | undefined> };
    expect(opts.env).toBeUndefined();
    expect(process.env.NUCLEI_TEMPLATES_DIR).toBe(extra);
  });

  it('a first-party file that differs from the shipped one is not loaded, and other files beside it are named', async () => {
    writeFileSync(path.join(firstPartyDir, 'ai-code-checks.yaml'), `${fx('rdap-whois.yaml')}\n`);
    writeFileSync(path.join(firstPartyDir, 'mine.yaml'), fx('http-missing-security-headers.yaml'));
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(after('-t')).toEqual([imageRoot]);
    expect(r.skipHint).toContain(`${path.join(firstPartyDir, 'ai-code-checks.yaml')} (it differs from the shipped first-party ruleset)`);
    expect(r.skipHint).toContain(`${firstPartyDir} (1 other entry)`);
  });

  it('the pinned hash is the shipped file\'s', async () => {
    const { NUCLEI_FIRST_PARTY } = await import('./nuclei.js');
    const shipped = readFileSync(path.join(REPO, 'scanner-configs', 'nuclei-custom', NUCLEI_FIRST_PARTY.file));
    expect(createHash('sha256').update(shipped).digest('hex')).toBe(NUCLEI_FIRST_PARTY.sha256);
  });

  it('no operator templates present -> no notice', async () => {
    rmSync(path.join(operatorMount, 'rdap.yaml'));
    writeFileSync(path.join(operatorMount, '.gitkeep'), '');
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(r.success).toBe(true);
    expect(r.skipHint).toBeUndefined();
    expect(r.evidence?.configuration).not.toContain('Operator nuclei templates');
  });

  it('NUCLEI_OPERATOR_TEMPLATES=1 (exactly 1) loads operator roots as written, with no scan-time list; other values do not', async () => {
    const op = tmp('nop-');
    writeFileSync(path.join(op, 'rdap.yaml'), fx('rdap-whois.yaml'));
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', `${imageRoot},${op}`);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(after('-t')).toEqual([imageRoot, op]);
    expect(after('-et')).toEqual([imageList]);
    expect(r.skipHint).toContain(`Operator nuclei templates ran as written (NUCLEI_OPERATOR_TEMPLATES=1): ${op}`);
    expect(r.skipHint).toContain('what they contact is the operator\'s responsibility');
    for (const v of ['true', ' 1', '0', '']) {
      runToolMock.mockClear();
      vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', v);
      const r2 = await runNuclei(job);
      expect(after('-t'), JSON.stringify(v)).not.toContain(op);
      expect(r2.skipHint, JSON.stringify(v)).toContain('Operator nuclei templates were NOT loaded');
    }
  });

  // Only the image's own store has a build-time list; a root whose path merely
  // starts with it (or sits inside it) is an operator root and gets none.
  it('with the opt-in, a root next to or below the image root gets no image list', async () => {
    const sibling = `${imageRoot}-x`;
    mkdirSync(sibling);
    writeFileSync(path.join(sibling, 'rdap.yaml'), fx('rdap-whois.yaml'));
    mkdirSync(path.join(imageRoot, 'sub'));
    writeFileSync(path.join(imageRoot, 'sub', 'azure.yaml'), fx('azure-domain-tenant.yaml'));
    vi.stubEnv('NUCLEI_TEMPLATES_DIR', `${imageRoot},${sibling},${path.join(imageRoot, 'sub')}`);
    vi.stubEnv('NUCLEI_OPERATOR_TEMPLATES', '1');
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(after('-t')).toEqual([imageRoot, sibling, path.join(imageRoot, 'sub')]);
    expect(after('-et')).toEqual([imageList]);
    expect(r.skipHint).toContain(`${sibling}, ${path.join(imageRoot, 'sub')}`);
    rmSync(sibling, { recursive: true, force: true });
  });

  it('NUCLEI_REDIRECTS=1 (exactly 1) drops -dr; other values keep it', async () => {
    const { runNuclei } = await import('./nuclei.js');
    vi.stubEnv('NUCLEI_REDIRECTS', '1');
    const r = await runNuclei(job);
    expect(argv()).not.toContain('-dr');
    expect(r.evidence?.configuration).toContain('http templates follow redirects as they ask (NUCLEI_REDIRECTS=1)');
    for (const v of ['true', ' 1', '0', '']) {
      runToolMock.mockClear();
      vi.stubEnv('NUCLEI_REDIRECTS', v);
      await runNuclei(job);
      expect(argv(), JSON.stringify(v)).toContain('-dr');
    }
  });

  it('no nameserver in resolv.conf -> errored, nuclei NOT run (fails closed)', async () => {
    writeFileSync(resolv, '# empty\n');
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(r.success).toBe(false);
    expect(r.error).toContain('no nameserver');
    expect(runToolMock).not.toHaveBeenCalled();
  });

  it('the image list missing or empty -> errored, nuclei NOT run (fails closed)', async () => {
    rmSync(imageList);
    const { runNuclei } = await import('./nuclei.js');
    const r = await runNuclei(job);
    expect(r.error).toContain('off-target template list');
    expect(r.error).toContain('missing');
    writeFileSync(imageList, '');
    const r2 = await runNuclei(job);
    expect(r2.error).toContain('is empty');
    expect(runToolMock).not.toHaveBeenCalled();
  });

  it('NUCLEI_OFF_TARGET=1 (exactly 1) runs stock nuclei: no -r, -sr, -ept or -et; other values keep the scope', async () => {
    const { runNuclei } = await import('./nuclei.js');
    vi.stubEnv('NUCLEI_OFF_TARGET', '1');
    const r = await runNuclei(job);
    for (const f of ['-r', '-sr', '-ept', '-et']) expect(argv(), f).not.toContain(f);
    expect(argv()).toContain('-dr');
    expect(r.evidence?.configuration).toContain('off-target templates and protocols run, and nuclei uses its own public resolvers (NUCLEI_OFF_TARGET=1)');
    for (const v of ['true', ' 1', '0', '']) {
      runToolMock.mockClear();
      vi.stubEnv('NUCLEI_OFF_TARGET', v);
      await runNuclei(job);
      expect(argv(), JSON.stringify(v)).toContain('-ept');
      expect(argv(), JSON.stringify(v)).toContain('-sr');
    }
  });

  it('resolversFromResolvConf: IPv4 and IPv6 nameservers only', async () => {
    const { resolversFromResolvConf } = await import('./nuclei.js');
    expect(resolversFromResolvConf('nameserver 127.0.0.11\n  nameserver 10.0.0.2 \nnameserver fe80::1%eth0\nsearch x\n#nameserver 8.8.8.8\nnameserver bogus\n'))
      .toEqual(['127.0.0.11:53', '10.0.0.2:53', '[fe80::1]:53']);
  });
});

describe('the image build writes the off-target list nuclei.ts reads', () => {
  it('Dockerfile.scanner generates it from the pinned store, checks it, and makes it root-owned and read-only', async () => {
    // The other tests here point NUCLEI_SCOPE_PATHS at temp files, so the
    // defaults are read from nuclei.ts's source.
    const { IMAGE_NUCLEI_TEMPLATES } = await import('./nuclei.js');
    const df = readFileSync(path.join(__dirname, '..', '..', '..', 'Dockerfile.scanner'), 'utf8');
    const list = '/opt/nuclei-templates.off-target.txt';
    const NUCLEI_SCOPE_PATHS = { imageTemplates: IMAGE_NUCLEI_TEMPLATES };
    expect(readFileSync(path.join(__dirname, 'nuclei.ts'), 'utf8')).toContain(`offTargetList: '${list}'`);
    expect(df).toContain(`node dist/services/scanners/nuclei-scope-cli.js ${NUCLEI_SCOPE_PATHS.imageTemplates} ${list}; \\`);
    expect(df).toContain(`grep -qx ${NUCLEI_SCOPE_PATHS.imageTemplates}/http/miscellaneous/rdap-whois.yaml ${list}; \\`);
    expect(df).toContain(`grep -qx ${NUCLEI_SCOPE_PATHS.imageTemplates}/http/exposures/configs/azure-domain-tenant.yaml ${list}; \\`);
    expect(df).toContain(`grep -qx ${NUCLEI_SCOPE_PATHS.imageTemplates}/http/cves/2023/CVE-2023-36934.yaml ${list}; \\`);
    expect(df).toContain(`chown root:root ${list}; \\\n    chmod 0644 ${list}; \\`);
    // After the compiled generator exists, inside one `set -e` step.
    const step = df.slice(df.lastIndexOf('RUN set -e; \\', df.indexOf('nuclei-scope-cli.js')), df.indexOf('templates excluded"'));
    expect(step.startsWith('RUN set -e; \\')).toBe(true);
    expect(df.indexOf('COPY --from=builder /app/dist ./dist')).toBeLessThan(df.indexOf('nuclei-scope-cli.js'));
  });
});
