/**
 * NFR-SB-S001 — no credential-bearing environment variable reaches a scan
 * container.
 *
 * The 2026-08-15 adversarial pass refuted S001 on exactly this arm:
 * `runInContainer` forwarded `config.env` into `docker run -e` verbatim with
 * zero tests referencing it. The guard is `sanitizeContainerEnv`, a pure
 * function so this suite needs no docker and no spawn mock; the wiring arm
 * below pins that `runInContainer` actually calls it, because a guard that
 * exists but is bypassed is the failure mode the refutation described.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  FORBIDDEN_CONTAINER_ENV,
  sanitizeContainerEnv,
} from './container-isolation.js';

describe('NFR-SB-S001 — sanitizeContainerEnv', () => {
  it('drops every forbidden name and reports what it dropped', () => {
    const hostile: Record<string, string> = Object.fromEntries(
      FORBIDDEN_CONTAINER_ENV.map((k) => [k, 'live-credential-value']),
    );
    const { env, dropped } = sanitizeContainerEnv({ ...hostile, SCANNER_MODE: 'deep' });
    expect(dropped.sort()).toEqual([...FORBIDDEN_CONTAINER_ENV].sort());
    expect(Object.keys(env)).toEqual(['SCANNER_MODE']);
    // The values must not survive anywhere in the returned shape.
    expect(JSON.stringify({ env, dropped })).not.toContain('live-credential-value');
  });

  it('passes benign, key-shaped scanner config through untouched', () => {
    // The list is exact names, not a pattern — these are the legitimate
    // key-shaped names a pattern would have mangled.
    const benign = {
      GITLEAKS_LICENSE_KEY_PATH: '/opt/license',
      TRIVY_CACHE_DIR: '/cache',
      REGISTRY: 'ghcr.io',
    };
    const { env, dropped } = sanitizeContainerEnv(benign);
    expect(env).toEqual(benign);
    expect(dropped).toEqual([]);
  });

  it('negative control: renaming a product credential env breaks this suite, not silently the guard', () => {
    // The five names the guard knows are the five the config layer declares.
    // If env.ts renames one, this arm goes red and the list gets updated —
    // instead of the guard quietly stripping a name nobody uses anymore.
    const envTs = readFileSync(path.join(__dirname, '../../config/env.ts'), 'utf8');
    for (const name of FORBIDDEN_CONTAINER_ENV) {
      if (name === 'ANTHROPIC_API_KEY') continue; // declared compose-side, asserted by req-sb-003 suite
      expect(envTs, `${name} vanished from env.ts — update FORBIDDEN_CONTAINER_ENV`).toContain(name);
    }
  });

  it('wiring: runInContainer routes config.env through the guard', () => {
    // Source-assertion tripwire (same idiom as R51-5): the pure function
    // being correct proves nothing if the call site stops using it.
    const src = readFileSync(path.join(__dirname, 'container-isolation.ts'), 'utf8');
    const body = src.slice(src.indexOf('export async function runInContainer'));
    expect(body).toContain('sanitizeContainerEnv(config.env)');
    // And the raw loop shape it replaced must not have crept back:
    expect(body).not.toContain('Object.entries(config.env)');
  });
});
