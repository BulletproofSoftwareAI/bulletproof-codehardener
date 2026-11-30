/**
 * REQ-SB-003 — no host credential, keychain material, credential file, or
 * credential-bearing environment variable is mounted into, copied into, or
 * injected into any container.
 *
 * The row's acceptance: "Test asserts no compose/Helm service declares a
 * credential mount or `ANTHROPIC_API_KEY` for backend/scanner."
 *
 * ── SUPERSEDED IN PART BY THE 0.2.2 OWNER DECISION, AND WHAT THIS FILE NOW ASSERTS ──
 * Through 0.2.1 the dev compose pinned the API-key variable to an empty string on
 * backend and scanner so that an operator's own key could never reach them, and this
 * suite forbade even a passthrough. That made the product's AI stages unusable for
 * anyone but its author. The owner's 0.2.2 decision is: the OPERATOR chooses the
 * transport, and their own API key is one of the two choices.
 *
 * So the one passthrough shape (the variable interpolated from the operator's own
 * environment, with an EMPTY default) is now allowed on backend and scanner.
 * Everything this row was written to stop is STILL forbidden and still tested here:
 *   - a key WRITTEN INTO a compose file (a literal, or a non-empty `:-default`);
 *   - any credential-shaped mount (the home directory, `.claude`, `.ssh`, ...);
 *   - `env_file`, which can inject a key with no declaration visible to a reviewer;
 *   - the operator's Claude SUBSCRIPTION credential reaching any service other than
 *     `llm-runner`, or being given a value in the file at all (new in 0.2.2, below).
 * The only credential-shaped mount the BRD grandfathers is the unrelated
 * `signing_keys` volume.
 *
 * The 0.2.1 reading note is kept below for the record; its "pinned empty" premise no
 * longer describes the shipped file. It read: reconciling this row with REQ-SB-073's
 * shipped design: the dev compose
 * DELIBERATELY declares `ANTHROPIC_API_KEY: ""` — pinned empty so a key in the
 * operator's host environment is SHADOWED rather than inherited
 * (`docker-compose.yml:83-89`, asserted correct by `llm-disclosure.test.ts`).
 * An empty string bears no credential; an undeclared variable is equally safe
 * (compose does not pass undeclared host env). What this suite forbids is the
 * remaining, dangerous shape: a NON-EMPTY or host-interpolated declaration
 * (`${ANTHROPIC_API_KEY}` would re-open the inheritance this row closes), and
 * any credential-shaped mount. The only credential-shaped mount the BRD
 * grandfathers is the unrelated `signing_keys` volume.
 *
 * Scope: both compose files, `Dockerfile.scanner`, and the Helm templates —
 * the exact artifact list the row names. Helm templates are Go-templated YAML,
 * so they are scanned textually rather than parsed.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';

const REPO = path.resolve(__dirname, '../../../..');

/** Path fragments that identify a host-credential source when they appear on
 *  the HOST side of a mount or in a COPY/ADD source. `signing_keys` is the
 *  BRD-grandfathered exception (a named volume for the product's own keys,
 *  not host material). */
const CREDENTIAL_PATH_FRAGMENTS = [
  '.claude', '.credentials.json', '.ssh', '.aws', '.netrc', '.npmrc',
  'keychain', 'Keychains', '.config/gcloud', '.docker/config.json',
];

type ComposeService = {
  environment?: Record<string, unknown> | string[];
  volumes?: Array<string | { type?: string; source?: string }>;
  env_file?: string | string[];
};

function loadCompose(file: string): Record<string, ComposeService> {
  const doc = loadYaml(readFileSync(path.join(REPO, file), 'utf8')) as {
    services?: Record<string, ComposeService>;
  };
  return doc.services ?? {};
}

/** The NAME of the Claude Code CLI's documented variable for a `claude setup-token` token. */
const SUBSCRIPTION_VAR = ['CLAUDE', 'CODE', 'OAUTH', 'TOKEN'].join('_');

/**
 * The two declarations of the API-key variable that carry no key of the product's:
 * empty, or exactly the operator passthrough with an EMPTY default. A non-empty
 * default is a key written into the file and is not this shape.
 */
function isOperatorPassthroughOrEmpty(value: string): boolean {
  return value === '' || value === '""' || value === '${ANTHROPIC_API_KEY:-}';
}

/** Violations for one service, so failures name the service and the shape. */
export function credentialViolations(name: string, svc: ComposeService): string[] {
  const out: string[] = [];

  const env = svc.environment;
  if (Array.isArray(env)) {
    for (const entry of env) {
      const [k, ...rest] = String(entry).split('=');
      if (k === 'ANTHROPIC_API_KEY' && !isOperatorPassthroughOrEmpty(rest.join('='))) {
        out.push(`${name}: ANTHROPIC_API_KEY declared non-empty ("${rest.join('=')}")`);
      }
      if (k === SUBSCRIPTION_VAR && (name !== 'llm-runner' || rest.length > 0)) {
        out.push(`${name}: ${SUBSCRIPTION_VAR} declared with a value, or outside llm-runner`);
      }
    }
  } else if (env && typeof env === 'object') {
    if ('ANTHROPIC_API_KEY' in env) {
      const v = env['ANTHROPIC_API_KEY'];
      if (v !== null && !isOperatorPassthroughOrEmpty(String(v))) {
        out.push(`${name}: ANTHROPIC_API_KEY declared non-empty (${JSON.stringify(v)})`);
      }
    }
    if (SUBSCRIPTION_VAR in env) {
      // The operator's Claude subscription sign-in. One service may receive it, and
      // only as a bare pass-through (a YAML null): no literal, no interpolation that
      // could carry a default, nothing a reviewer cannot see.
      if (name !== 'llm-runner') {
        out.push(`${name}: declares ${SUBSCRIPTION_VAR} — only llm-runner may receive it`);
      } else if (env[SUBSCRIPTION_VAR] !== null) {
        out.push(`${name}: ${SUBSCRIPTION_VAR} is given a value in the compose file`);
      }
    }
  }

  for (const vol of svc.volumes ?? []) {
    const hostSide = typeof vol === 'string' ? vol.split(':')[0] : (vol.source ?? '');
    if (hostSide.includes('signing_keys')) continue;
    // Q1 (docs/operator-decisions-2026-08-07.md): the token-mount prohibition
    // does NOT cover the bridge's OWN credentials — `${HOME}/.claude/bridge/*`
    // is the authenticated-boundary material REQ-SB-004 requires, accepted and
    // signed in docs/security/residual-risks/REQ-SB-SEC-003.md. The exemption
    // is the exact directory, not `.claude` generally: `.claude/settings.json`
    // or `.claude/.credentials.json` would still be flagged below.
    if (hostSide.includes('.claude/bridge/')) continue;
    for (const frag of CREDENTIAL_PATH_FRAGMENTS) {
      if (hostSide.includes(frag)) {
        out.push(`${name}: credential-shaped mount source "${hostSide}" (matches "${frag}")`);
      }
    }
    // The whole home directory (or `~`) as a mount source hands the container
    // every credential the fragments above enumerate individually. A specific
    // file UNDER $HOME is judged by the fragment list, not by its prefix.
    if (/^\s*(~|\$\{?HOME\}?)\/?\s*$/.test(hostSide)) {
      out.push(`${name}: mounts the host home directory ("${hostSide}")`);
    }
  }

  // env_file can inject a key without any declaration visible here — the exact
  // bypass the empty-pin comment in docker-compose.yml warns about.
  if (svc.env_file) out.push(`${name}: uses env_file (${JSON.stringify(svc.env_file)}) — key injection not statically checkable`);

  return out;
}

describe('REQ-SB-003 — compose surfaces', () => {
  for (const file of ['docker-compose.yml', 'docker-compose.prod.yml']) {
    it(`${file}: no service declares a credential mount or a non-empty ANTHROPIC_API_KEY`, () => {
      const services = loadCompose(file);
      // Non-vacuity: the walk must actually see the fleet.
      expect(Object.keys(services).length).toBeGreaterThanOrEqual(3);
      const violations = Object.entries(services).flatMap(([n, s]) => credentialViolations(n, s));
      expect(violations, violations.join('\n')).toEqual([]);
    });
  }

  it('backend and scanner take the API key ONLY as an operator passthrough that defaults to empty', () => {
    // REPLACES the 0.2.1 arm "the dev compose still carries the REQ-SB-073 empty
    // shadow pin". That arm asserted the pin this release removes on the owner's
    // decision (see the header). Its purpose, that a default install carries no
    // key, is kept: the default of the passthrough is the empty string, and exactly
    // the two services that run the AI stages declare the variable at all.
    const services = loadCompose('docker-compose.yml');
    const declaring = Object.entries(services).filter(([, s]) => {
      const env = s.environment;
      return env && !Array.isArray(env) && typeof env === 'object' && 'ANTHROPIC_API_KEY' in env;
    });
    expect(declaring.map(([n]) => n).sort()).toEqual(['backend', 'scanner']);
    for (const [, s] of declaring) {
      expect((s.environment as Record<string, unknown>)['ANTHROPIC_API_KEY']).toBe('${ANTHROPIC_API_KEY:-}');
    }
  });

  it('the Claude subscription sign-in variable reaches llm-runner and no other service', () => {
    const services = loadCompose('docker-compose.yml');
    const declaring = Object.entries(services).filter(([, s]) => {
      const env = s.environment;
      return env && !Array.isArray(env) && typeof env === 'object' && SUBSCRIPTION_VAR in env;
    });
    // Non-vacuity: the runner really does declare it, so "no other" is a statement
    // about a variable that exists in this file.
    expect(declaring.map(([n]) => n)).toEqual(['llm-runner']);
    expect((declaring[0][1].environment as Record<string, unknown>)[SUBSCRIPTION_VAR]).toBeNull();
    // And it is not smuggled in by interpolation under another name anywhere: the
    // name occurs exactly once outside comments, on that one declaration.
    const raw = readFileSync(path.join(REPO, 'docker-compose.yml'), 'utf8')
      .split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
    expect(raw.split(SUBSCRIPTION_VAR).length - 1).toBe(1);
  });
});

describe('REQ-SB-003 — image and Helm surfaces', () => {
  it('Dockerfile.scanner copies no credential-shaped path', () => {
    const df = readFileSync(path.join(REPO, 'backend/Dockerfile.scanner'), 'utf8');
    const copyLines = df.split('\n').filter((l) => /^\s*(COPY|ADD)\b/.test(l));
    expect(copyLines.length).toBeGreaterThan(0); // non-vacuity
    const bad = copyLines.filter((l) =>
      CREDENTIAL_PATH_FRAGMENTS.some((f) => l.includes(f)));
    expect(bad, bad.join('\n')).toEqual([]);
  });

  it('Helm templates mount no credential-shaped host path and template no non-empty ANTHROPIC_API_KEY', () => {
    const dir = path.join(REPO, 'helm/codehardener/templates');
    const files = readdirSync(dir).filter((f) => f.endsWith('.yaml') || f.endsWith('.tpl'));
    expect(files.length).toBeGreaterThanOrEqual(5); // non-vacuity
    const bad: string[] = [];
    for (const f of files) {
      const text = readFileSync(path.join(dir, f), 'utf8');
      for (const frag of ['.claude', '.credentials.json', 'hostPath: /Users', 'hostPath: /home', 'hostPath: /root']) {
        if (text.includes(frag)) bad.push(`${f}: contains "${frag}"`);
      }
      // A templated key value is the injection path; a literal empty pin is not.
      const m = /ANTHROPIC_API_KEY[^\n]*/.exec(text);
      if (m && !/ANTHROPIC_API_KEY:\s*("{2}|''|$)/.test(m[0])) {
        bad.push(`${f}: ANTHROPIC_API_KEY templated non-empty: "${m[0].trim()}"`);
      }
    }
    expect(bad, bad.join('\n')).toEqual([]);
  });
});

describe('negative controls — the detector fires on the shapes it exists to catch', () => {
  it('a non-empty key declaration is flagged', () => {
    expect(credentialViolations('svc', { environment: { ANTHROPIC_API_KEY: 'sk-ant-xxx' } }))
      .toHaveLength(1);
  });
  it('an empty key and the empty-default operator passthrough are NOT flagged', () => {
    expect(credentialViolations('svc', { environment: { ANTHROPIC_API_KEY: '' } }))
      .toEqual([]);
    expect(credentialViolations('svc', { environment: { ANTHROPIC_API_KEY: '${ANTHROPIC_API_KEY:-}' } }))
      .toEqual([]);
  });
  it('a passthrough with a NON-EMPTY default is a key written into the file, and is flagged', () => {
    expect(credentialViolations('svc', { environment: { ANTHROPIC_API_KEY: '${ANTHROPIC_API_KEY:-changeme}' } }))
      .toHaveLength(1);
    expect(credentialViolations('svc', { environment: ['ANTHROPIC_API_KEY=changeme'] }))
      .toHaveLength(1);
  });
  it('the subscription sign-in variable is flagged on any service but llm-runner, and with any value', () => {
    expect(credentialViolations('scanner', { environment: { [SUBSCRIPTION_VAR]: null } }))
      .toHaveLength(1);
    expect(credentialViolations('backend', { environment: { [SUBSCRIPTION_VAR]: '${VAR}' } }))
      .toHaveLength(1);
    expect(credentialViolations('llm-runner', { environment: { [SUBSCRIPTION_VAR]: 'changeme' } }))
      .toHaveLength(1);
    expect(credentialViolations('llm-runner', { environment: { [SUBSCRIPTION_VAR]: null } }))
      .toEqual([]);
  });
  it('a ~/.claude mount is flagged; the grandfathered signing_keys volume is not', () => {
    expect(credentialViolations('svc', { volumes: ['~/.claude:/creds:ro'] }).length)
      .toBeGreaterThanOrEqual(1);
    expect(credentialViolations('svc', { volumes: ['signing_keys:/keys'] })).toEqual([]);
  });
  it('a $HOME mount and an env_file are both flagged', () => {
    expect(credentialViolations('svc', { volumes: ['${HOME}:/host-home'] }).length).toBe(1);
    expect(credentialViolations('svc', { env_file: '.env' }).length).toBe(1);
  });
  it('the Q1 bridge-credential exemption is exactly the bridge directory, no wider', () => {
    expect(credentialViolations('svc', { volumes: ['${HOME}/.claude/bridge/token:/t:ro'] }))
      .toEqual([]);
    expect(credentialViolations('svc', { volumes: ['${HOME}/.claude/.credentials.json:/c:ro'] }).length)
      .toBeGreaterThanOrEqual(1);
  });
});
