/**
 * REQ-SB-SEC-002 static clause + REQ-SB-SEC-003 — the bridge secret's compose scope.
 *
 * `-002`'s acceptance says: *"Static test: the bridge secret appears in exactly one
 * compose service."* At HEAD it appeared in TWO — `backend` and `scanner` both
 * declared `CLAUDE_BRIDGE_TOKEN_FILE` and both bind-mounted the host token. So the
 * clause failed, verifiably, and this file is what makes that a test rather than an
 * observation.
 *
 * WHY THIS PARSES THE YAML instead of grepping. `docker-compose.yml` is heavily
 * commented — the bridge block alone carries ~20 lines of rationale naming the very
 * paths under test. A `grep -c` is defeated by a comment mentioning the path, and
 * would have been defeated by the comments THIS CHANGE added. Assert on structure.
 *
 * A NOTE ON WHAT `-003` ACTUALLY ACHIEVES, because the requirement's wording asks
 * for something this cannot deliver. It says services other than `scanner` "MUST NOT
 * be able to REACH the bridge". Under Docker Desktop NAT every container presents to
 * the host as the same gateway address, so there is no source identity to key a
 * network rule on: `backend`, `n8n`, `dashboard` and `postgres` retain full TCP
 * reachability and simply get a 401. That is CREDENTIAL scope, not NETWORK scope,
 * and it is recorded as a split disposition in
 * `docs/security/residual-risks/REQ-SB-SEC-003.md` rather than being quietly counted
 * as satisfied.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const COMPOSE = path.resolve(__dirname, '../../../../docker-compose.yml');

/**
 * A deliberately small YAML reader: service name -> its `environment` keys and
 * `volumes` entries. Comment lines are dropped, which is the whole point.
 */
function parseServices(): Map<string, { env: string[]; volumes: string[] }> {
  const lines = readFileSync(COMPOSE, 'utf8').split('\n');
  const services = new Map<string, { env: string[]; volumes: string[] }>();
  let service: string | null = null;
  let section: 'env' | 'volumes' | null = null;

  for (const raw of lines) {
    if (/^\s*#/.test(raw) || raw.trim() === '') continue;
    const svc = raw.match(/^ {2}([a-z0-9_-]+):\s*$/);
    if (svc) { service = svc[1]; section = null; services.set(service, { env: [], volumes: [] }); continue; }
    if (!service) continue;
    if (/^ {4}environment:\s*$/.test(raw)) { section = 'env'; continue; }
    if (/^ {4}volumes:\s*$/.test(raw)) { section = 'volumes'; continue; }
    if (/^ {4}[a-z_]+:/.test(raw)) { section = null; continue; }
    if (section === 'env') {
      const k = raw.match(/^ {6}([A-Za-z0-9_]+):/);
      if (k) services.get(service)!.env.push(k[1]);
    } else if (section === 'volumes') {
      const v = raw.match(/^ {6}-\s*(.+?)\s*$/);
      if (v) services.get(service)!.volumes.push(v[1]);
    }
  }
  return services;
}

describe('REQ-SB-SEC-002 — the bridge secret is scoped to exactly one service', () => {
  const services = parseServices();

  it('the parser sees the compose file at all', () => {
    // NON-VACUITY. Every arm below counts occurrences, and a parser returning
    // nothing makes "exactly one" and "zero elsewhere" both trivially true. This
    // suite would then pass with the secret mounted into every service.
    expect(services.size).toBeGreaterThan(4);
    expect(services.has('backend')).toBe(true);
    expect(services.has('scanner')).toBe(true);
    expect(services.get('scanner')!.env.length).toBeGreaterThan(5);
  });

  it('exactly one service declares CLAUDE_BRIDGE_TOKEN_FILE, and it is scanner', () => {
    const declaring = [...services].filter(([, v]) => v.env.includes('CLAUDE_BRIDGE_TOKEN_FILE'));
    expect(declaring.map(([n]) => n)).toEqual(['scanner']);
  });

  it('exactly one service declares CLAUDE_BRIDGE_HMAC_KEY_FILE, and it is scanner', () => {
    // The SECOND secret (operator ruling R-1) is scoped identically. Two secrets in
    // one service still satisfies "exactly one compose service" — the requirement
    // constrains WHERE the secret lives, not how many there are.
    const declaring = [...services].filter(([, v]) => v.env.includes('CLAUDE_BRIDGE_HMAC_KEY_FILE'));
    expect(declaring.map(([n]) => n)).toEqual(['scanner']);
  });

  it('exactly one CALLING service mounts the secrets, read-only, and it is scanner', () => {
    // CHANGED IN 0.2.2. Through 0.2.1 the two secrets were files under the operator's
    // home directory, bind-mounted one by one, and this arm matched those two host
    // paths. They now live in the `llm_runner_auth` volume, written by `llm-runner`
    // (the issuer, which has to hold them to check them) and read by `scanner`.
    //
    // The requirement is unchanged and is asserted more tightly than before: of the
    // services that can CALL the runner, exactly one holds the secrets, and it holds
    // them READ-ONLY. The only other mounts are the issuer and its one-shot
    // permission fixer, neither of which is a caller.
    const mounting = [...services]
      .filter(([, v]) => v.volumes.some((m) => m.split(':')[0] === 'llm_runner_auth'))
      .map(([n]) => n)
      .sort();
    expect(mounting).toEqual(['llm-runner', 'llm-runner-init', 'scanner']);
    expect(services.get('scanner')!.volumes).toContain('llm_runner_auth:/run/claude-bridge:ro');
    // Nothing is bind-mounted from the host any more: no path, no home directory.
    for (const [name, v] of services) {
      expect(
        v.volumes.filter((m) => m.includes('claude-bridge/') || m.includes('.claude')),
        `${name} bind-mounts a bridge secret from the host`,
      ).toEqual([]);
    }
  });

  it('no other service carries any bridge credential', () => {
    // Named explicitly by REQ-SB-SEC-003's acceptance criterion. `n8n` executes
    // user-authored workflows on the same network, which is why it is named there.
    // `defectdojo` added in 0.2.2 so the list is every service that is neither the
    // caller nor the issuer.
    for (const name of ['n8n', 'dashboard', 'postgres', 'backend', 'redis', 'init', 'defectdojo']) {
      const s = services.get(name);
      expect(s, `${name} is missing from the compose file — this arm would be vacuous for it`).toBeDefined();
      if (!s) continue;
      expect(s.env, `${name} declares a bridge credential`).not.toContain('CLAUDE_BRIDGE_TOKEN_FILE');
      expect(s.env, `${name} declares a bridge credential`).not.toContain('CLAUDE_BRIDGE_HMAC_KEY_FILE');
      expect(s.env, `${name} declares a bridge credential`).not.toContain('CLAUDE_BRIDGE_TOKEN');
      expect(s.env, `${name} declares a bridge credential`).not.toContain('CLAUDE_BRIDGE_HMAC_KEY');
      expect(
        s.volumes.filter((m) => m.includes('claude-bridge') || m.includes('llm_runner_auth')),
        `${name} mounts a bridge secret`,
      ).toEqual([]);
    }
  });

  it('backend KEEPS CLAUDE_BRIDGE_URL — attestation parity, not an oversight', () => {
    // CONFIGURATION PARITY ONLY. `attestations.controller.ts` and `scan.queue.ts`
    // both derive the attested field from this variable; removing it here would make
    // the two paths disagree about the same scan. This asserts the variable is still
    // declared on both services and proves NOTHING about the transport a scan used.
    expect(services.get('backend')!.env).toContain('CLAUDE_BRIDGE_URL');
    expect(services.get('scanner')!.env).toContain('CLAUDE_BRIDGE_URL');
  });
});
