/**
 * The compose files load in Docker Compose: `docker compose config` renders
 * docker-compose.yml, docker-compose.prod.yml, and docker-compose.yml with the
 * docker-compose.scanner-extended.yml override, each with exit code 0, and the
 * rendered scanner service has `init: true` and the pid cap.
 *
 * Parsing the YAML (container-isolation.init.test.ts) cannot catch a file that
 * Compose itself rejects: a top-level `pids_limit` next to a
 * `deploy.resources.limits` block parses fine and fails `docker compose config`
 * ("can't set distinct values on 'pids_limit' and 'deploy.resources.limits.pids'").
 *
 * Only `docker compose ... config` is run: it reads the files and starts nothing.
 * The required ${VAR:?} variables get placeholder values from a private
 * --env-file (so no .env in the checkout is read) and the child gets only PATH,
 * HOME and the Docker client variables, so no host secret is interpolated. The
 * rendered output is parsed, never printed.
 *
 * Without the Docker CLI's compose plugin these tests are SKIPPED, with a banner
 * that names the reason; set COMPOSE_RENDER_REQUIRED=1 to make that a failure.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const REPO = path.resolve(__dirname, '..', '..', '..', '..');
/** The ${VAR:?} variables of the three files; placeholders only. */
const REQUIRED = ['DB_PASSWORD', 'DD_AES_KEY', 'DD_SECRET_KEY', 'EXTERNAL_N8N_HOST', 'EXTERNAL_POSTGRES_HOST', 'INTERNAL_API_KEY', 'JWT_SECRET', 'N8N_API_KEY', 'N8N_PASSWORD', 'PUBLIC_BASE_URL'];

const childEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH ?? '/usr/bin:/bin', HOME: process.env.HOME ?? tmpdir() };
  for (const k of ['DOCKER_HOST', 'DOCKER_CONFIG', 'DOCKER_CONTEXT']) if (process.env[k]) env[k] = process.env[k];
  return env;
};

const composeAvailable = (): boolean => {
  const r = spawnSync('docker', ['compose', 'version'], { env: childEnv(), encoding: 'utf8', timeout: 20000 });
  return r.status === 0;
};

const HAVE_COMPOSE = composeAvailable();
if (!HAVE_COMPOSE) {
  const msg = '[compose-render] SKIPPED: `docker compose` is not available here, so the compose files were NOT rendered';
  if (process.env.COMPOSE_RENDER_REQUIRED === '1') throw new Error(`${msg} (COMPOSE_RENDER_REQUIRED=1)`);
  console.warn(`\n${'='.repeat(msg.length)}\n${msg}\n${'='.repeat(msg.length)}\n`);
}

type Rendered = { services: Record<string, { init?: boolean; pids_limit?: unknown; build?: { target?: string }; deploy?: { resources?: { limits?: { pids?: unknown } } } }> };

describe.skipIf(!HAVE_COMPOSE)(`docker compose config renders every compose combination${HAVE_COMPOSE ? '' : ' (SKIPPED: docker compose not available)'}`, () => {
  let dir = '';
  let envFile = '';
  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), 'compose-render-'));
    envFile = path.join(dir, 'placeholder.env');
    writeFileSync(envFile, REQUIRED.map((v) => `${v}=placeholder-${v.toLowerCase()}`).join('\n') + '\n', { mode: 0o600 });
  });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  const render = (files: string[]): Rendered => {
    const args = ['compose', '--env-file', envFile, ...files.flatMap((f) => ['-f', f]), 'config', '--format', 'json'];
    let out: string;
    try {
      out = execFileSync('docker', args, { cwd: REPO, env: childEnv(), encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024 });
    } catch (e) {
      const err = e as { status?: number; stderr?: string };
      // stderr carries Compose's error message, not the rendered file.
      throw new Error(`docker compose ${files.join(' + ')} config exited ${err.status}: ${String(err.stderr ?? '').trim().slice(0, 400)}`);
    }
    return JSON.parse(out) as Rendered;
  };

  const cases: Array<[string, string[], string]> = [
    ['docker-compose.yml', ['docker-compose.yml'], 'scanner'],
    ['docker-compose.prod.yml', ['docker-compose.prod.yml'], 'scanner'],
    ['docker-compose.yml + docker-compose.scanner-extended.yml', ['docker-compose.yml', 'docker-compose.scanner-extended.yml'], 'scanner-extended'],
  ];

  it.each(cases)('%s: rc=0, scanner has init: true and the pid cap 2400 (target %s)', (_label, files, target) => {
    const s = render(files).services.scanner;
    expect(s.init).toBe(true);
    expect(Number(s.deploy?.resources?.limits?.pids)).toBe(2400);
    expect(s.pids_limit === undefined || Number(s.pids_limit) === 2400).toBe(true);
    expect(s.build?.target).toBe(target);
  });

  // The n8n login password and the DefectDojo keys have no published default:
  // docker-compose.yml does not render without each of them (the DefectDojo two
  // even though that service sits behind a profile: Compose interpolates every
  // service), and renders the supplied value where each is used.
  it.each([
    ['N8N_PASSWORD', ['n8n.N8N_BASIC_AUTH_PASSWORD', 'init.N8N_PASSWORD']],
    ['DD_SECRET_KEY', ['defectdojo.DD_SECRET_KEY']],
    ['DD_AES_KEY', ['defectdojo.DD_CREDENTIAL_AES_256_KEY']],
  ] as Array<[string, string[]]>)('docker-compose.yml requires %s and renders it at %j', (name, uses) => {
    const missing = path.join(dir, `without-${name}.env`);
    writeFileSync(missing, REQUIRED.filter((v) => v !== name).map((v) => `${v}=placeholder-${v.toLowerCase()}`).join('\n') + '\n', { mode: 0o600 });
    const r = spawnSync('docker', ['compose', '--env-file', missing, '-f', 'docker-compose.yml', 'config', '--format', 'json'],
      { cwd: REPO, env: childEnv(), encoding: 'utf8', timeout: 60000 });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain(`required variable ${name} is missing a value`);
    // The profile-gated defectdojo service is rendered only with its profile.
    const files = name.startsWith('DD_') ? ['--profile', 'defectdojo'] : [];
    const args = ['compose', '--env-file', envFile, ...files, '-f', 'docker-compose.yml', 'config', '--format', 'json'];
    const svc = (JSON.parse(execFileSync('docker', args, { cwd: REPO, env: childEnv(), encoding: 'utf8', timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024 })) as {
      services: Record<string, { environment?: Record<string, string> }>;
    }).services;
    for (const use of uses) {
      const [service, key] = use.split('.') as [string, string];
      expect(svc[service]?.environment?.[key], use).toBe(`placeholder-${name.toLowerCase()}`);
    }
  });
});
