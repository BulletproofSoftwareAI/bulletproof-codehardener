/**
 * LYCHEE_EXCLUDE_HOSTS: hostnames whose links the link check (lychee) must not
 * request, as a comma-separated list. A hostname also covers its subdomains
 * (`example.com` covers `docs.example.com`, not `notexample.com`).
 *
 * The value ends up in a regular expression given to lychee as an argument, so
 * an item is accepted only when it is a plain hostname: dot-separated labels of
 * letters, digits and `-`, no label starting or ending with `-`, at most 253
 * characters. That alphabet has no regex metacharacter except `.` (escaped by
 * `lycheeExcludeHostPattern`), and no item can begin with `-`, so no value can
 * become a lychee option or widen the exclusion. Anything else (a URL, a
 * wildcard, a port, a space inside an item) is refused by name: the backend and
 * the scanner do not start with it, rather than silently check or silently skip
 * hosts the operator did not mean. Empty items (`a.com,,b.com`, a trailing
 * comma) carry nothing and are dropped.
 */
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_HOSTNAME = 253;
const MAX_HOSTS = 200;

export function isPlainHostname(value: string): boolean {
  if (value.length === 0 || value.length > MAX_HOSTNAME) return false;
  return value.split('.').every((label) => LABEL.test(label));
}

/** The hostnames named by the setting: lower-cased, de-duplicated, in order. Throws on an item that is not a plain hostname. */
export function parseLycheeExcludeHosts(raw: string | undefined): string[] {
  const hosts: string[] = [];
  for (const item of (raw ?? '').split(',')) {
    const host = item.trim().toLowerCase();
    if (host === '') continue;
    if (!isPlainHostname(host)) {
      throw new Error(
        `LYCHEE_EXCLUDE_HOSTS: ${JSON.stringify(item.trim().slice(0, 80))} is not a hostname. `
        + 'Give hostnames only, separated by commas (for example: intranet.example.com,status.example.org); '
        + 'no scheme, path, port, wildcard or space. A hostname also covers its subdomains.',
      );
    }
    if (!hosts.includes(host)) hosts.push(host);
  }
  if (hosts.length > MAX_HOSTS) {
    throw new Error(`LYCHEE_EXCLUDE_HOSTS: ${hosts.length} hostnames; at most ${MAX_HOSTS} are accepted`);
  }
  return hosts;
}

/**
 * The regular expression (Rust `regex` syntax, which lychee uses) that matches
 * a URL whose host is `host` or a subdomain of it, and nothing else: anchored
 * at the start, the host's dots escaped, and the host followed only by a port,
 * a path, a query, a fragment or the end. `example.com` therefore matches
 * neither `examplexcom.org`, `example.com.evil.org`, `notexample.com` nor
 * `https://evil.org/?u=https://example.com/`. Refuses a value that is not a
 * plain hostname, so it cannot be called with unvalidated text.
 */
export function lycheeExcludeHostPattern(host: string): string {
  if (!isPlainHostname(host)) throw new Error('lycheeExcludeHostPattern: not a plain hostname');
  // Every regex metacharacter, backslash included, is escaped, not only the
  // dots a plain hostname can contain: the result stays a literal match even
  // if the hostname check above is ever loosened (CodeQL js/incomplete-sanitization).
  const escaped = host.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&');
  return `^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#@:]*\\.)?${escaped}\\.?(:[0-9]+)?([/?#]|$)`;
}

/** Whether `url`'s host is one of `hosts` or a subdomain of one (the same rule as the pattern above, used to count). */
export function urlHostIsExcluded(url: string, hosts: readonly string[]): boolean {
  let hostname: string;
  try {
    const parsed = new URL(url);
    if (!url.slice(parsed.protocol.length).startsWith('//')) return false;
    hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return false;
  }
  return hosts.some((h) => hostname === h || hostname.endsWith(`.${h}`));
}
