/**
 * Which nuclei templates send traffic only to the scan target.
 *
 * nuclei's own flags do not keep a scan on the target: a template can name
 * any host. Measured in the scanner image with every address routed to a
 * logger: `rdap-whois` sent the target's name to www.rdap.net (an absolute
 * `path`), `azure-domain-tenant` to login.microsoftonline.com (a raw request's
 * `@Host:` override), and the `dns` templates sent ~200 lookups naming the
 * target to public resolvers. So every template is read and kept only when
 * each request it makes provably goes to the target:
 *
 *  - http: every `path` starts at the target (`{{BaseURL}}`, `{{RootURL}}`,
 *    `scheme://{{Hostname}}`/`{{Host}}`, or `/`), every raw request's `@Host:`
 *    and absolute request-line URL do too, and redirects are followed only on
 *    the same host (`redirects: true` follows the target's redirect to any
 *    host). A fixed `Host:` header is sent to the target and is fine.
 *  - network/tcp, ssl, websocket: every `host`/`address` is the target.
 *  - file: reads local files only.
 * Excluded: templates whose DSL calls `public_ip()` or `resolve()` (network
 * I/O nuclei does itself, not a request to the target),
 * `self-contained` templates (they name their own hosts), workflows,
 * and the protocols that leave the target by design or cannot be checked
 * statically: dns (resolvers), whois (WHOIS/RDAP servers), javascript (its code
 * can connect anywhere), code and headless. A template that does not parse is
 * excluded too. Anything not recognised as on-target is excluded: this is an
 * allowlist with the exclusions written out.
 */
import { readFile } from 'fs/promises';
import { readdirSync, realpathSync, statSync } from 'fs';
import path from 'path';
import { loadAll } from 'js-yaml';

export type ScopeVerdict = { onTarget: true } | { onTarget: false; reason: string };

/** Protocols excluded by default whatever their hosts say. */
export const OFF_TARGET_PROTOCOLS: Readonly<Record<string, string>> = {
  dns: 'dns protocol (queries resolvers)',
  whois: 'whois protocol (queries WHOIS/RDAP servers)',
  javascript: 'javascript protocol (its code can connect to any host)',
  code: 'code protocol (runs local code; not statically checkable)',
  headless: 'headless protocol (a browser can load any host)',
};

const PLACEHOLDER_HOST = String.raw`\{\{(?:Hostname|Host|FQDN)\}\}(?::(?:\d+|\{\{Port\}\}))?`;
const TARGET_HOST_RE = new RegExp(`^${PLACEHOLDER_HOST}(?:[/?#].*)?$`, 's');
const TARGET_URL_RE = new RegExp(`^(?:https?|wss?|tls|\\{\\{Scheme\\}\\})://${PLACEHOLDER_HOST}(?:[/?#].*)?$`, 's');
/** `{{BaseURL}}`/`{{RootURL}}`, optionally another port on the same host, then a path or nothing. */
const TARGET_BASE_RE = /^\{\{(?:BaseURL|RootURL)\}\}(?::\d+)?(?:[/?#].*)?$/s;
/** `{{BaseURL}}{{name}}...`: on-target when every value of `name` starts a path. */
const BASE_THEN_VAR_RE = /^\{\{(?:BaseURL|RootURL)\}\}\{\{([A-Za-z_][A-Za-z0-9_-]*)\}\}/;
const startsPath = (v: unknown) => (typeof v === 'string' || typeof v === 'number') && /^(?:[/?#]|$)/.test(String(v));

/** True when `value` (a path, URL or host[:port]) can only address the target. */
export function isTargetAddress(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (v.startsWith('/') && !v.startsWith('//')) return true;
  return TARGET_BASE_RE.test(v) || TARGET_URL_RE.test(v) || TARGET_HOST_RE.test(v);
}

const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);

/** `{{BaseURL}}{{name}}`: every inline payload value, or the variable's value, starts a path. */
function baseThenPathValues(p: string, payloads: unknown, variables: unknown): boolean {
  const m = BASE_THEN_VAR_RE.exec(p.trim());
  if (!m) return false;
  const pl = payloads && typeof payloads === 'object' ? (payloads as Record<string, unknown>)[m[1]] : undefined;
  if (Array.isArray(pl)) return pl.length > 0 && pl.every(startsPath);
  if (pl !== undefined) return false; // a payload file: its values are not known here
  const v = variables && typeof variables === 'object' ? (variables as Record<string, unknown>)[m[1]] : undefined;
  return v !== undefined && startsPath(v);
}

function checkHttpBlock(blk: unknown, variables: unknown): string | null {
  if (!blk || typeof blk !== 'object') return 'http request block is not a mapping';
  const b = blk as Record<string, unknown>;
  if (b.redirects === true && b['host-redirects'] !== true) return 'http redirects: true (follows a redirect to any host)';
  for (const p of asList(b.path)) {
    if (!isTargetAddress(p) && !(typeof p === 'string' && baseThenPathValues(p, b.payloads, variables))) {
      return `http path not on the target: ${String(p).slice(0, 80)}`;
    }
  }
  for (const raw of asList(b.raw)) {
    if (typeof raw !== 'string') return 'http raw request is not a string';
    let requestLine: string | null = null;
    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t) { if (requestLine !== null) break; continue; }
      const at = /^@Host:\s*(.*)$/i.exec(t);
      if (at) {
        if (!isTargetAddress(at[1])) return `raw @Host not the target: ${at[1].slice(0, 80)}`;
        continue;
      }
      if (t.startsWith('@')) continue; // other annotations (@timeout, @tls-sni)
      if (requestLine === null) {
        requestLine = t;
        const target = t.split(/\s+/)[1] ?? '';
        if (target.includes('://') && !isTargetAddress(target)) return `raw request line not the target: ${target.slice(0, 80)}`;
      }
    }
  }
  return null;
}

/**
 * nuclei DSL helpers that do network I/O wherever they appear: `public_ip()`
 * makes nuclei fetch https://checkip.amazonaws.com, and `resolve(name, type)`
 * is a DNS lookup of any name.
 */
const NETWORK_DSL: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?<![\w.])public_ip\s*\(/, 'DSL public_ip() (nuclei looks it up at checkip.amazonaws.com)'],
  [/(?<![\w.])resolve\s*\(/, 'DSL resolve() (a DNS lookup of any name)'],
];

/**
 * The first network DSL call anywhere in the template outside `info`: inside a
 * `{{...}}` expression, or anywhere in a `dsl:` matcher or extractor line.
 */
function networkDsl(node: unknown, key = ''): string | null {
  if (typeof node === 'string') {
    const exprs = key === 'dsl' ? [node] : [...node.matchAll(/\{\{([\s\S]*?)\}\}/g)].map((m) => m[1]);
    for (const e of exprs) for (const [re, why] of NETWORK_DSL) if (re.test(e)) return why;
    return null;
  }
  if (Array.isArray(node)) {
    for (const v of node) { const why = networkDsl(v, key); if (why) return why; }
    return null;
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (k === 'info') continue;
      const why = networkDsl(v, k);
      if (why) return why;
    }
  }
  return null;
}

function checkHosts(blocks: unknown, key: 'host' | 'address', proto: string): string | null {
  for (const blk of asList(blocks)) {
    if (!blk || typeof blk !== 'object') return `${proto} block is not a mapping`;
    const hosts = asList((blk as Record<string, unknown>)[key]);
    if (hosts.length === 0) return `${proto} block names no ${key}`;
    for (const h of hosts) {
      if (!isTargetAddress(h)) return `${proto} ${key} not the target: ${String(h).slice(0, 80)}`;
    }
  }
  return null;
}

/** The verdict for one parsed template document. */
export function templateScope(template: unknown): ScopeVerdict {
  if (!template || typeof template !== 'object' || Array.isArray(template)) return { onTarget: false, reason: 'not a template mapping' };
  const t = template as Record<string, unknown>;
  if (t.workflows !== undefined) return { onTarget: false, reason: 'workflow' };
  if (t['self-contained'] === true) return { onTarget: false, reason: 'self-contained (names its own hosts)' };
  for (const [proto, reason] of Object.entries(OFF_TARGET_PROTOCOLS)) {
    if (t[proto] !== undefined) return { onTarget: false, reason };
  }
  const dsl = networkDsl(t);
  if (dsl) return { onTarget: false, reason: dsl };
  for (const blk of [...asList(t.http), ...asList(t.requests)]) {
    const why = checkHttpBlock(blk, t.variables);
    if (why) return { onTarget: false, reason: why };
  }
  const why = checkHosts([...asList(t.network), ...asList(t.tcp)], 'host', 'network')
    ?? checkHosts(t.ssl, 'address', 'ssl')
    ?? checkHosts(t.websocket, 'address', 'websocket');
  return why ? { onTarget: false, reason: why } : { onTarget: true };
}

/**
 * The verdict for a template file's text. A file may hold several YAML
 * documents (the first-party ruleset does); every one must be on-target.
 */
export function templateTextScope(text: string): ScopeVerdict {
  let docs: unknown[];
  try { docs = loadAll(text).filter((d) => d !== null && d !== undefined); } catch { return { onTarget: false, reason: 'does not parse' }; }
  if (docs.length === 0) return { onTarget: false, reason: 'not a template mapping' };
  for (const doc of docs) {
    const v = templateScope(doc);
    if (!v.onTarget) return v;
  }
  return { onTarget: true };
}

export interface OffTargetList {
  scanned: number;
  excluded: Array<{ file: string; reason: string }>;
}

/**
 * The extensions nuclei loads a template from, compared case-insensitively
 * (measured, nuclei 3.11.1: `.yaml`, `.YAML`, `.json` and `.JSON` load; `.yml`
 * and files with no extension do not).
 */
export const NUCLEI_TEMPLATE_EXTS: readonly string[] = ['.yaml', '.json'];

/**
 * Every file under `root` with a template extension, named through the root
 * (not a symlink's target). Used by the image build on the pinned store.
 * Symlinked files and symlinked directories are followed (a directory reached
 * twice is walked once; nuclei 3.11.1 itself follows symlinked files but not
 * symlinked directories), and no directory or dot-file is skipped: the list
 * covers what nuclei loads, and excluding a path it does not load changes
 * nothing.
 */
export function templateCandidates(root: string): string[] {
  const exts = new Set(NUCLEI_TEMPLATE_EXTS);
  const out: string[] = [];
  const seenDirs = new Set<string>();
  const visit = (dir: string): void => {
    let real: string;
    try { real = realpathSync(dir); } catch { return; }
    if (seenDirs.has(real)) return;
    seenDirs.add(real);
    let names: string[];
    try { names = readdirSync(dir).sort(); } catch { return; }
    for (const name of names) {
      const full = path.join(dir, name);
      let st;
      try { st = statSync(full); } catch { if (exts.has(path.extname(name).toLowerCase())) out.push(full); continue; } // a dangling link: unreadable, so excluded
      if (st.isDirectory()) visit(full);
      else if (exts.has(path.extname(name).toLowerCase())) out.push(full);
    }
  };
  visit(root);
  return out;
}

/**
 * Every template under `root` that is not provably on-target (the image
 * build's list for the pinned store). Each file `templateCandidates` finds is
 * classified by its content, read through any symlink; one that cannot be read
 * or parsed is excluded. Yields to the event loop between files, and reads
 * files one at a time.
 */
export async function offTargetTemplates(root: string): Promise<OffTargetList> {
  const files = [...new Set(templateCandidates(root).map((f) => path.resolve(f)))];
  const out: OffTargetList = { scanned: 0, excluded: [] };
  for (const file of files) {
    let text: string;
    try { text = await readFile(file, 'utf8'); } catch { out.excluded.push({ file, reason: 'unreadable' }); continue; }
    out.scanned++;
    const v = templateTextScope(text);
    if (!v.onTarget) out.excluded.push({ file: path.resolve(file), reason: v.reason });
    if (out.scanned % 200 === 0) await new Promise((r) => setImmediate(r));
  }
  return out;
}

/** A one-line-per-reason summary, the longest first (reasons cut at their first `:`). */
export function summarise(list: OffTargetList): string[] {
  const counts = new Map<string, number>();
  for (const { reason } of list.excluded) {
    const k = reason.split(':')[0];
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${String(n).padStart(6)}  ${k}`);
}
