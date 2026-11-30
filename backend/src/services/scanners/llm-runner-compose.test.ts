/**
 * 0.2.2 — the `llm-runner` service, as shipped in docker-compose.yml and
 * llm-runner/Dockerfile.
 *
 * The runner holds the one credential in this product that is not the product's own:
 * the operator's Claude sign-in. These arms pin the properties that keep it where the
 * operator put it, and keep the runner unreachable by anything that has no business
 * calling it. They are STATIC (the compose file parsed as YAML, the Dockerfile read as
 * text) because every property here is a declaration; the behaviour behind the
 * declarations was measured with the image itself (docs/AI-TRANSPORTS.md).
 *
 * Complements, and does not repeat:
 *   req-sb-003-credential-surfaces.test.ts  which service may receive which credential
 *   bridge-secret-scope.test.ts             who mounts the runner's two shared secrets
 *   bridge-static-clauses.test.ts           where the bridge process may listen
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';

const REPO = path.resolve(__dirname, '../../../..');

interface Service {
  profiles?: string[];
  ports?: unknown[];
  expose?: unknown[];
  user?: string;
  read_only?: boolean;
  privileged?: boolean;
  cap_drop?: string[];
  cap_add?: string[];
  security_opt?: string[];
  tmpfs?: string[] | string;
  network_mode?: string;
  networks?: string[] | Record<string, unknown>;
  volumes?: Array<string | { type?: string; source?: string; target?: string }>;
  environment?: Record<string, unknown> | string[];
  env_file?: unknown;
  depends_on?: Record<string, { condition?: string }> | string[];
  entrypoint?: string[] | string;
  build?: { context?: string; dockerfile?: string };
  extra_hosts?: unknown;
  pid?: string;
  ipc?: string;
  devices?: unknown;
}
interface Compose {
  services: Record<string, Service>;
  networks: Record<string, { driver?: string; internal?: boolean } | null>;
  volumes: Record<string, unknown>;
}

const compose = loadYaml(readFileSync(path.join(REPO, 'docker-compose.yml'), 'utf8')) as Compose;
const runner = compose.services['llm-runner'];
const init = compose.services['llm-runner-init'];
const networksOf = (s: Service): string[] => (Array.isArray(s.networks) ? s.networks : Object.keys(s.networks ?? {}));
const volumeSources = (s: Service): string[] =>
  (s.volumes ?? []).map((v) => (typeof v === 'string' ? v.split(':')[0] : (v.source ?? '')));

describe('llm-runner — off by default, and both transports empty by default', () => {
  it('the service exists and the parse is not vacuous', () => {
    expect(Object.keys(compose.services).length).toBeGreaterThan(6);
    expect(runner, 'llm-runner is missing from docker-compose.yml').toBeDefined();
    expect(init, 'llm-runner-init is missing from docker-compose.yml').toBeDefined();
  });

  it('starts only under its own profile, and so does its init step', () => {
    expect(runner.profiles).toEqual(['llm-runner']);
    expect(init.profiles).toEqual(['llm-runner']);
  });

  it('a default install configures NEITHER transport: every setting defaults to empty', () => {
    for (const name of ['backend', 'scanner']) {
      const env = compose.services[name].environment as Record<string, unknown>;
      expect(env.ANTHROPIC_API_KEY, `${name}: API key`).toBe('${ANTHROPIC_API_KEY:-}');
      expect(env.CLAUDE_BRIDGE_URL, `${name}: runner URL`).toBe('${CLAUDE_BRIDGE_URL:-}');
      expect(env.LLM_TRANSPORT, `${name}: transport choice`).toBe('${LLM_TRANSPORT:-}');
    }
  });

  it('nothing in the compose files points at a host bridge any more', () => {
    for (const f of ['docker-compose.yml', 'docker-compose.prod.yml', 'docker-compose.extended.yml', 'docker-compose.scanner-extended.yml']) {
      const code = readFileSync(path.join(REPO, f), 'utf8').split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');
      expect(code, `${f} still reaches for the host`).not.toMatch(/host\.docker\.internal/);
      expect(code, `${f} still mounts from the operator's home directory`).not.toMatch(/\$\{?HOME\}?|~\/\.claude/);
    }
  });
});

describe('llm-runner — hardening', () => {
  it('runs as a non-root user', () => {
    expect(runner.user).toBe('1001:1001');
    expect(runner.privileged ?? false).toBe(false);
  });

  it('has a read-only root filesystem, with /tmp the only writable scratch space', () => {
    expect(runner.read_only).toBe(true);
    expect(runner.tmpfs).toEqual(['/tmp']);
  });

  it('drops every capability, adds none, and cannot gain privileges', () => {
    expect(runner.cap_drop).toEqual(['ALL']);
    expect(runner.cap_add ?? []).toEqual([]);
    expect(runner.security_opt).toContain('no-new-privileges:true');
  });

  it('publishes NO port on the host', () => {
    expect(runner.ports ?? [], 'llm-runner publishes a host port').toEqual([]);
    expect(runner.network_mode, 'llm-runner uses host networking').toBeUndefined();
    expect(runner.extra_hosts).toBeUndefined();
    expect(runner.pid).toBeUndefined();
    expect(runner.ipc).toBeUndefined();
    expect(runner.devices).toBeUndefined();
  });

  it('mounts no source code, no scan volume and nothing from the host — two named volumes only', () => {
    // The bridge protocol carries the prompt in the request body; the runner never
    // needs a path into a scan target, so it is given none (CR-08).
    expect(volumeSources(runner).sort()).toEqual(['llm_runner_audit', 'llm_runner_auth']);
    for (const src of volumeSources(runner)) {
      expect(Object.keys(compose.volumes), `${src} is not a declared named volume`).toContain(src);
      expect(src, 'a bind mount from the host').not.toMatch(/^[./~$]/);
    }
    for (const forbidden of ['scan_targets', 'scan_results', 'signing_keys', 'postgres_data']) {
      expect(volumeSources(runner)).not.toContain(forbidden);
    }
  });

  it('is given exactly one environment variable by the compose file: the operator\'s own sign-in, as a pass-through', () => {
    const env = runner.environment as Record<string, unknown>;
    expect(Object.keys(env)).toEqual(['CLAUDE_CODE_OAUTH_TOKEN']);
    expect(env.CLAUDE_CODE_OAUTH_TOKEN, 'a value is written into the compose file').toBeNull();
    expect(runner.env_file).toBeUndefined();
    // No database, queue or product secret: the runner cannot reach or decrypt anything.
    const raw = JSON.stringify(runner);
    for (const name of ['DB_PASSWORD', 'JWT_SECRET', 'INTERNAL_API_KEY', 'N8N_API_KEY', 'REDIS_HOST', 'DB_HOST']) {
      expect(raw, `llm-runner is given ${name}`).not.toContain(name);
    }
  });
});

describe('llm-runner — who can reach it', () => {
  it('sits on a dedicated network whose only members are scanner and llm-runner', () => {
    expect(networksOf(runner)).toEqual(['llm_runner']);
    const members = Object.entries(compose.services)
      .filter(([, s]) => networksOf(s).includes('llm_runner'))
      .map(([n]) => n)
      .sort();
    expect(members).toEqual(['llm-runner', 'scanner']);
    // In particular not n8n (user-authored workflows), not the dashboard, not the API.
    for (const name of ['n8n', 'dashboard', 'backend', 'postgres', 'redis', 'init', 'defectdojo']) {
      expect(networksOf(compose.services[name]), `${name} can reach the runner`).not.toContain('llm_runner');
    }
  });

  it('is NOT on the main network, so it cannot reach the database, the queue or the API', () => {
    expect(networksOf(runner)).not.toContain('codehardener');
  });

  it('the dedicated network is declared, and is not the host network', () => {
    expect(Object.keys(compose.networks)).toContain('llm_runner');
    expect(compose.networks.llm_runner?.driver).toBe('bridge');
  });
});

describe('llm-runner-init — the one step that runs as root', () => {
  it('has no network, a read-only root filesystem, and only the two capabilities chown/chmod need', () => {
    expect(init.network_mode).toBe('none');
    expect(init.read_only).toBe(true);
    expect(init.cap_drop).toEqual(['ALL']);
    expect((init.cap_add ?? []).slice().sort()).toEqual(['CHOWN', 'FOWNER']);
    expect(init.security_opt).toContain('no-new-privileges:true');
    expect(init.privileged ?? false).toBe(false);
  });

  it('touches only the shared secrets volume, is given no credential, and does one fixed thing', () => {
    expect(volumeSources(init)).toEqual(['llm_runner_auth']);
    expect(init.environment).toBeUndefined();
    expect(init.env_file).toBeUndefined();
    expect(init.entrypoint).toEqual(['/bin/sh', '-c', 'chown 1001:1001 /run/claude-bridge && chmod 0700 /run/claude-bridge']);
  });

  it('the runner waits for it to finish successfully', () => {
    expect(runner.depends_on).toEqual({ 'llm-runner-init': { condition: 'service_completed_successfully' } });
  });
});

describe('llm-runner/Dockerfile — a pinned, unmodified CLI and no credential', () => {
  const dockerfile = readFileSync(path.join(REPO, 'llm-runner/Dockerfile'), 'utf8');
  const instructions = dockerfile.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n');

  it('is the Dockerfile both services build from', () => {
    for (const s of [runner, init]) {
      expect(s.build).toEqual({ context: '.', dockerfile: 'llm-runner/Dockerfile' });
    }
  });

  it('pins the base image by digest, like the other images', () => {
    const from = instructions.split('\n').filter((l) => /^FROM\b/.test(l));
    expect(from).toHaveLength(1);
    expect(from[0]).toMatch(/^FROM node:[\w.-]+@sha256:[0-9a-f]{64}$/);
  });

  it('installs ONE exact CLI version, the measured one, and checks its checksum', () => {
    expect(instructions).toMatch(/^ARG CLAUDE_CODE_VERSION=2\.1\.325$/m);
    expect(instructions).toContain('npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}"');
    // No floating tag, no installer script piped into a shell.
    expect(instructions).not.toMatch(/claude-code@(latest|stable)|install\.sh/);
    expect(instructions).toMatch(/^ARG CLAUDE_CODE_SHA256_AMD64=[0-9a-f]{64}$/m);
    expect(instructions).toMatch(/^ARG CLAUDE_CODE_SHA256_ARM64=[0-9a-f]{64}$/m);
    expect(instructions).toContain('sha256sum -c -');
  });

  it('never modifies the CLI after installing it', () => {
    // "Unmodified" as a checked property: nothing patches, rewrites, strips or wraps
    // the binary, and no file is copied over the npm install directory.
    expect(instructions).not.toMatch(/\b(sed|patch|strip|objcopy|upx)\b[^\n]*claude/);
    expect(instructions).not.toMatch(/COPY[^\n]*node_modules/);
    const copies = instructions.split('\n').filter((l) => /^COPY\b/.test(l));
    expect(copies).toEqual([
      'COPY --chmod=0444 scripts/claude-bridge.mjs /opt/llm-runner/claude-bridge.mjs',
      'COPY --chmod=0444 llm-runner/healthcheck.mjs /opt/llm-runner/healthcheck.mjs',
    ]);
  });

  it('blocks every update path, and arms the bridge\'s version pin', () => {
    expect(instructions).toMatch(/DISABLE_UPDATES=1/);
    expect(instructions).toMatch(/CLAUDE_BRIDGE_EXPECTED_VERSION=\$\{CLAUDE_CODE_VERSION\}/);
  });

  it('bakes in NO credential and no sign-in variable of any kind', () => {
    for (const name of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_BRIDGE_TOKEN=', 'CLAUDE_BRIDGE_HMAC_KEY=']) {
      expect(instructions, `the image sets ${name}`).not.toContain(name);
    }
    expect(instructions).not.toMatch(/\.credentials|\.claude\.json|\/root\/\.claude/);
  });

  it('runs as the same non-root uid the compose file names', () => {
    const users = instructions.split('\n').filter((l) => /^USER\b/.test(l));
    expect(users).toEqual(['USER 1001:1001']);
    // ...which is the scanner's uid, so the 0600 shared secrets are readable there.
    const scannerDockerfile = readFileSync(path.join(REPO, 'backend/Dockerfile.scanner'), 'utf8');
    expect(scannerDockerfile).toMatch(/adduser -S scanner -u 1001/);
  });

  it('the build context carries only the two files the image copies', () => {
    const ignore = readFileSync(path.join(REPO, 'llm-runner/Dockerfile.dockerignore'), 'utf8')
      .split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    expect(ignore).toEqual(['*', '!scripts/claude-bridge.mjs', '!llm-runner/healthcheck.mjs']);
  });
});
