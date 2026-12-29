/**
 * What trivy, grype and the docker CLI really get: fake binaries on PATH
 * record their argv and environment, and the real adapters run them.
 *  - trivy: `--skip-db-update` on both scans, and its DB is the read-only baked
 *    copy, linked into the run's own home where trivy looks for it;
 *  - grype: the baked DB dir, auto-update off;
 *  - the docker CLI (and the trivy/grype image scans): the worker's DOCKER_HOST
 *    and friends, and nothing else of the worker's;
 *  - none of them: a worker secret.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import path from 'path';

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('./extended-image.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./extended-image.js')>()),
  extendedImageGate: () => null,
}));

import { runTrivy } from './trivy.js';
import { runGrype } from './grype.js';
import { runOpengrep } from './opengrep.js';
vi.mock('./sast-rules.js', async (original) => ({
  ...(await original<typeof import('./sast-rules.js')>()),
  checkBakedRules: () => ({ files: 1, rules: 1, version: 'v0' }), // the set itself: opengrep.baked-rules.test.ts
}));
import { runESLintSecurity } from './eslint-security.js';
import { cleanupScanContainers, checkContainerRuntime } from './container-isolation.js';
import { BAKED, DOCKER_CLI_ENV, dockerCliVars } from './tool-env.js';
import { __testOnly } from './spawn/chokepoint.js';

const SENTINEL = 'sentinel-ch-toolenv-adapters';
let dir: string;
let log: string;
const saved: Record<string, string | undefined> = {};
const set = (k: string, v: string) => { if (!(k in saved)) saved[k] = process.env[k]; process.env[k] = v; };

// One line per call: the tool, its argv, and the variables it saw.
const RECORD = `#!/bin/sh
{
  printf 'TOOL %s\\n' "$(basename "$0")"
  printf 'ARGV %s\\n' "$*"
  printf 'HOME %s\\n' "$HOME"
  printf 'XDG_CACHE_HOME %s\\n' "$XDG_CACHE_HOME"
  printf 'DBLINK %s\\n' "$(readlink "$XDG_CACHE_HOME/trivy/db" 2>/dev/null)"
  printf 'DOCKER_HOST %s\\n' "\${DOCKER_HOST-unset}"
  printf 'DOCKER_CONFIG %s\\n' "\${DOCKER_CONFIG-unset}"
  printf 'GRYPE_DB_CACHE_DIR %s\\n' "\${GRYPE_DB_CACHE_DIR-unset}"
  printf 'GRYPE_DB_AUTO_UPDATE %s\\n' "\${GRYPE_DB_AUTO_UPDATE-unset}"
  printf 'JWT_SECRET %s\\n' "\${JWT_SECRET-unset}"
  printf 'DATABASE_URL %s\\n' "\${DATABASE_URL-unset}"
  printf 'SEMGREP_ENABLE_VERSION_CHECK %s\\n' "\${SEMGREP_ENABLE_VERSION_CHECK-unset}"
  printf 'END\\n'
} >> "$FAKE_TOOL_LOG"
`;

interface Call { tool: string; argv: string; vars: Record<string, string> }
const calls = (): Call[] => {
  if (!existsSync(log)) return [];
  const out: Call[] = [];
  let cur: Call | null = null;
  for (const line of readFileSync(log, 'utf8').split('\n')) {
    const sp = line.indexOf(' ');
    const k = sp < 0 ? line : line.slice(0, sp);
    const v = sp < 0 ? '' : line.slice(sp + 1);
    if (k === 'TOOL') cur = { tool: v, argv: '', vars: {} };
    else if (k === 'END' && cur) { out.push(cur); cur = null; }
    else if (cur && k === 'ARGV') cur.argv = v;
    else if (cur && k) cur.vars[k] = v;
  }
  return out;
};

beforeAll(() => {
  dir = mkdtempSync(path.join(tmpdir(), 'ch-toolenv-adapters-'));
  log = path.join(dir, 'calls.log');
  const bin = path.join(dir, 'bin');
  mkdirSync(bin);
  __testOnly.trustTestDir(bin); // fixture dir: exempt from the chokepoint's writable-root rule
  const tool = (name: string, tail: string) => {
    writeFileSync(path.join(bin, name), RECORD + tail);
    chmodSync(path.join(bin, name), 0o755);
  };
  tool('trivy', `echo '{"Results":[]}'\n`);
  tool('grype', `echo '{"matches":[]}'\n`);
  tool('semgrep', `echo '{"results":[],"errors":[],"paths":{"scanned":[]}}'\nprintf 'Rules:\\n- opt.codehardener-rules.rules.a\\n' >&2\n`);
  // eslint-security: the JS-file gate finds one file; `node` running the adapter's ESLint
  // runner records the runner it was given (any other node call is the real node).
  tool('find', `echo /scan-target/a.js\n`);
  tool('node', `case "$1" in *run-eslint.cjs) ;; *) exec ${JSON.stringify(process.execPath)} "$@" ;; esac
r="$1"
{ printf 'TOOL eslint-runner\\n'; printf 'ARGV %s\\n' "$*"
  printf 'EXISTS %s\\n' "$([ -f "$r" ] && echo yes || echo no)"
  printf 'DIRMODE %s\\n' "$(stat -c %a "$(dirname "$r")" 2>/dev/null || stat -f %Lp "$(dirname "$r")")"
  printf 'NOCONFIGFILE %s\\n' "$(grep -c 'overrideConfigFile: true' "$r")"
  printf 'CWD %s\\n' "$(pwd)"; printf 'END\\n'; } >> "$FAKE_TOOL_LOG"
echo '{"results":[{"filePath":"/scan-target/a.js","messages":[],"errorCount":0,"warningCount":0,"fatalErrorCount":0}]}'
`);
  // `docker ps` lists one scan container, `inspect` says it started long ago, so the reaper kills it.
  tool('docker', `case "$1" in
  ps) echo ch-scan-toolenv ;;
  inspect) echo 2020-01-01T00:00:00Z ;;
  info) echo 27.0.0 ;;
esac
`);
  set('PATH', `${bin}:${process.env.PATH}`);
  set('FAKE_TOOL_LOG', log);
  set('DOCKER_HOST', 'tcp://docker-proxy.toolenv.test:2375');
  set('DOCKER_CONFIG', '/run/toolenv-docker-config');
  set('JWT_SECRET', SENTINEL);
  set('DATABASE_URL', SENTINEL);
});

afterAll(() => {
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
  rmSync(dir, { recursive: true, force: true });
});

// The fake binaries need FAKE_TOOL_LOG; a tool gets only the allow-listed
// environment, so it is named for the test.
import { TOOL_ENV_TEST_PASS } from './tool-env.js';
beforeAll(() => { TOOL_ENV_TEST_PASS.add('FAKE_TOOL_LOG'); });
afterAll(() => { TOOL_ENV_TEST_PASS.delete('FAKE_TOOL_LOG'); });

const noSecret = (c: Call) => {
  expect(c.vars.JWT_SECRET, `${c.tool} ${c.argv}`).toBe('unset');
  expect(c.vars.DATABASE_URL, `${c.tool} ${c.argv}`).toBe('unset');
};

describe('trivy, grype and the docker CLI: argv and environment, really spawned', () => {
  it('dockerCliVars: exactly the docker CLI settings the worker has', () => {
    const v = dockerCliVars();
    expect(v).toEqual({ DOCKER_HOST: 'tcp://docker-proxy.toolenv.test:2375', DOCKER_CONFIG: '/run/toolenv-docker-config' });
    for (const k of Object.keys(v)) expect(DOCKER_CLI_ENV).toContain(k);
  });

  it('trivy: --skip-db-update on the fs and image scans, the baked DB linked into a per-run home, DOCKER_HOST on the image scan only', async () => {
    rmSync(log, { force: true });
    await runTrivy({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], containerImage: 'alpine:3.20' } as never);
    const c = calls().filter((x) => x.tool === 'trivy');
    // fs, then the filesystem secret run with the built-in allow rules off (trivy.ts), then the image.
    expect(c.map((x) => x.argv.split(' ')[0])).toEqual(['fs', 'fs', 'image']);
    expect(c[1].argv.split(' ')).toContain('--secret-config');
    for (const x of c) {
      expect(x.argv.split(' ')).toContain('--skip-db-update');
      expect(x.vars.HOME).toMatch(/\/ch-home-/);
      expect(x.vars.XDG_CACHE_HOME).toBe(`${x.vars.HOME}/.cache`);
      expect(x.vars.DBLINK).toBe(BAKED.trivyDb);
      noSecret(x);
    }
    expect(c[0].vars.HOME).not.toBe(c[2].vars.HOME);
    expect(c[0].vars.DOCKER_HOST).toBe('unset');
    expect(c[1].vars.DOCKER_HOST).toBe('unset');
    expect(c[2].vars.DOCKER_HOST).toBe('tcp://docker-proxy.toolenv.test:2375');
    expect(c[2].vars.DOCKER_CONFIG).toBe('/run/toolenv-docker-config');
  });

  it('grype: the baked DB dir and auto-update off on both scans, DOCKER_HOST on the image scan', async () => {
    rmSync(log, { force: true });
    await runGrype({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [], containerImage: 'alpine:3.20' } as never);
    const c = calls().filter((x) => x.tool === 'grype');
    expect(c).toHaveLength(2);
    for (const x of c) {
      expect(x.vars.GRYPE_DB_CACHE_DIR).toBe(BAKED.grypeDb);
      expect(x.vars.GRYPE_DB_AUTO_UPDATE).toBe('false');
      expect(x.vars.HOME).toMatch(/\/ch-home-/);
      noSecret(x);
    }
    expect(c[0].argv.startsWith('dir:/scan-target')).toBe(true);
    expect(c[1].argv.startsWith('alpine:3.20')).toBe(true);
    expect(c[1].vars.DOCKER_HOST).toBe('tcp://docker-proxy.toolenv.test:2375');
  });

  it('opengrep (semgrep scan): its version check is off, in a per-run home, no worker secret', async () => {
    rmSync(log, { force: true });
    await runOpengrep({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [] } as never);
    const c = calls().filter((x) => x.tool === 'semgrep');
    expect(c).toHaveLength(1);
    expect(c[0].argv.startsWith('scan ')).toBe(true);
    expect(c[0].vars.SEMGREP_ENABLE_VERSION_CHECK).toBe('0');
    expect(c[0].vars.HOME).toMatch(/\/ch-home-/);
    noSecret(c[0]);
  });

  it('eslint-security: its runner is in a private per-run directory (not a fixed /tmp name), loads no config file, gone afterwards', async () => {
    rmSync(log, { force: true });
    const r = await runESLintSecurity({ scanId: 's', projectId: 'p', userId: 'u', profile: 'deep', branch: 'main', scanners: [] } as never);
    expect(r.success).toBe(true);
    const c = calls().filter((x) => x.tool === 'eslint-runner');
    expect(c).toHaveLength(1);
    const [runner, tools, target] = c[0].argv.split(' ');
    expect(tools).toBe('/opt/scanner-tools/node_modules');
    expect(target).toBe('/scan-target');
    expect(path.basename(path.dirname(runner))).toMatch(/^eslint-security-/);
    expect(c[0].vars.EXISTS).toBe('yes');
    expect(c[0].vars.DIRMODE).toBe('700');
    expect(c[0].vars.NOCONFIGFILE).toBe('1');
    expect(c[0].vars.CWD.startsWith('/scan-target')).toBe(false);
    expect(existsSync(path.dirname(runner))).toBe(false);
  });

  it('the docker CLI (runtime probe and the stale-container reaper): DOCKER_HOST/DOCKER_CONFIG, a per-run home, no worker secret', async () => {
    rmSync(log, { force: true });
    await checkContainerRuntime();
    expect(await cleanupScanContainers()).toBe(1);
    const c = calls().filter((x) => x.tool === 'docker');
    const verbs = c.map((x) => x.argv.split(' ')[0]);
    expect(verbs).toContain('info');
    expect(verbs.slice(-3)).toEqual(['ps', 'inspect', 'kill']);
    for (const x of c) {
      expect(x.vars.DOCKER_HOST, x.argv).toBe('tcp://docker-proxy.toolenv.test:2375');
      expect(x.vars.DOCKER_CONFIG, x.argv).toBe('/run/toolenv-docker-config');
      expect(x.vars.HOME, x.argv).toMatch(/\/ch-home-/);
      noSecret(x);
    }
  });
});
