/**
 * The repo-runner's isolation is mostly Compose settings, not code: which networks it
 * is on, what is mounted, what it may do. Nothing else fails when one of them is
 * loosened (the agent's own start-up check sees only its uid and its variable names),
 * so they are pinned here against docker-compose.yml, value by value. A change to any
 * of them must be made here too, on purpose (docs/security/repo-code-isolation.md §4).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';

interface Service {
  profiles?: string[];
  user?: string;
  read_only?: boolean;
  privileged?: boolean;
  cap_drop?: string[];
  cap_add?: string[];
  security_opt?: string[];
  tmpfs?: string[];
  environment?: Record<string, string>;
  env_file?: unknown;
  volumes?: string[];
  ports?: unknown;
  networks?: string[];
  network_mode?: string;
  pid?: string;
  ipc?: string;
  devices?: unknown;
  extra_hosts?: unknown;
  depends_on?: unknown;
  deploy?: { resources?: { limits?: { cpus?: string; memory?: string; pids?: string | number } } };
}
interface Compose {
  services: Record<string, Service>;
  networks: Record<string, { driver?: string; internal?: boolean } | null>;
  volumes: Record<string, unknown>;
}

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const doc = loadYaml(readFileSync(path.join(REPO_ROOT, 'docker-compose.yml'), 'utf8')) as Compose;
const runner = doc.services['repo-runner'];
const egress = doc.services['repo-egress'];

/** Keys that would hand a service something from the host or from another container. */
const NEVER = ['env_file', 'ports', 'network_mode', 'pid', 'ipc', 'devices', 'extra_hosts', 'privileged'] as const;

describe('docker-compose.yml: the repo-runner has nothing to take and no way out', () => {
  it('is started only with the repo-code profile', () => {
    expect(runner.profiles).toEqual(['repo-code']);
    expect(egress.profiles).toEqual(['repo-code']);
  });

  it('is on the repo_code network only, and that network is internal', () => {
    expect(runner.networks).toEqual(['repo_code']);
    expect(doc.networks.repo_code?.internal).toBe(true);
  });

  it('repo_code has exactly three members: scanner, repo-runner, repo-egress', () => {
    const members = Object.entries(doc.services).filter(([, s]) => (s.networks ?? []).includes('repo_code')).map(([n]) => n).sort();
    expect(members).toEqual(['repo-egress', 'repo-runner', 'scanner']);
  });

  it('mounts one volume, its own channel key directory, and nothing else', () => {
    expect(runner.volumes).toEqual(['repo_runner_auth:/run/repo-runner']);
  });

  it('the scanner gets that key read-only', () => {
    expect(doc.services.scanner.volumes).toContain('repo_runner_auth:/run/repo-runner:ro');
  });

  it('has no secret in its environment: exactly three variables, none of them a credential', () => {
    expect(runner.environment).toEqual({
      NODE_ENV: 'production',
      REPO_CODE_RUNNER_KEY_FILE: '/run/repo-runner/key',
      REPO_CODE_EGRESS_PROXY: 'http://repo-egress:3128',
    });
  });

  it('read-only root, all capabilities dropped but the six the agent needs, no-new-privileges', () => {
    expect(runner.read_only).toBe(true);
    expect(runner.cap_drop).toEqual(['ALL']);
    expect([...(runner.cap_add ?? [])].sort()).toEqual(['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'KILL', 'SETGID', 'SETUID']);
    expect(runner.security_opt).toEqual(['no-new-privileges:true']);
  });

  it('its only writable mounts are the two size-limited tmpfs directories', () => {
    expect(runner.tmpfs).toEqual([
      '/scan-target:exec,mode=0700,size=${REPO_CODE_WORKSPACE_SIZE:-2g}',
      '/tmp:exec,mode=1777,size=${REPO_CODE_TMP_SIZE:-2g}',
    ]);
  });

  it('has CPU, memory and pids limits', () => {
    const l = runner.deploy?.resources?.limits;
    expect(l?.cpus).toBe('${REPO_CODE_CPUS:-2}');
    expect(l?.memory).toBe('${REPO_CODE_MEMORY:-6G}');
    expect(l?.pids).toBe('${REPO_CODE_PIDS_LIMIT:-1024}');
  });

  for (const key of NEVER) {
    it(`repo-runner sets no ${key}`, () => {
      expect(Object.keys(runner)).not.toContain(key);
    });
    it(`repo-egress sets no ${key}`, () => {
      expect(Object.keys(egress)).not.toContain(key);
    });
  }
});

describe('docker-compose.yml: repo-egress is the only way out and holds nothing', () => {
  it('is on repo_code and repo_egress, and repo_egress has no other member', () => {
    expect([...(egress.networks ?? [])].sort()).toEqual(['repo_code', 'repo_egress']);
    const members = Object.entries(doc.services).filter(([, s]) => (s.networks ?? []).includes('repo_egress')).map(([n]) => n);
    expect(members).toEqual(['repo-egress']);
  });

  it('runs as the unprivileged scanner user, read-only, with no capability', () => {
    expect(egress.user).toBe('1001:1001');
    expect(egress.read_only).toBe(true);
    expect(egress.cap_drop).toEqual(['ALL']);
    expect(egress.cap_add).toBeUndefined();
    expect(egress.security_opt).toEqual(['no-new-privileges:true']);
  });

  it('mounts nothing and holds only its allow-list', () => {
    expect(egress.volumes).toBeUndefined();
    expect(egress.tmpfs).toBeUndefined();
    expect(egress.environment).toEqual({ NODE_ENV: 'production', REPO_CODE_EGRESS_ALLOW: '${REPO_CODE_EGRESS_ALLOW:-}' });
  });
});

describe('the files that do not define the runner do not run repository code', () => {
  for (const f of ['docker-compose.prod.yml']) {
    it(`${f} defines neither repo-runner nor repo-egress`, () => {
      const prod = loadYaml(readFileSync(path.join(REPO_ROOT, f), 'utf8')) as Compose;
      expect(Object.keys(prod.services)).not.toContain('repo-runner');
      expect(Object.keys(prod.services)).not.toContain('repo-egress');
    });
  }
});
