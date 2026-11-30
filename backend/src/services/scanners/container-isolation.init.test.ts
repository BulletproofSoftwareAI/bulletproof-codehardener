/**
 * runInContainer starts every scan container with `--init`: an init process as
 * PID 1 reaps a scanner's killed or orphaned children, which otherwise stay as
 * zombies. These are third-party images; the worker's own image has tini as its
 * ENTRYPOINT (Dockerfile.scanner). The argv is captured from the real call, not
 * read from the source.
 */
import { describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { load as loadYaml } from 'js-yaml';

/** The compose default for SCANNER_PIDS_LIMIT (see the describe block below). */
const SCANNER_PIDS_LIMIT_DEFAULT = '2400';

const calls = vi.hoisted(() => ({ spawn: [] as Array<{ file: string; args: string[] }> }));

vi.mock('child_process', async (orig) => ({
  ...(await orig<typeof import('child_process')>()),
  spawn: (file: string, args: string[]) => {
    calls.spawn.push({ file, args });
    const child = Object.assign(new EventEmitter(), {
      stdout: new EventEmitter(),
      stderr: new EventEmitter(),
      kill: () => true,
    });
    setImmediate(() => child.emit('close', 0));
    return child;
  },
}));

import { runInContainer } from './container-isolation.js';
import { SCANNER_IMAGES } from './repo-code-classes.js';

/** A reviewed scanner image: the chokepoint lets docker run only DOCKER_REVIEWED_IMAGES. */
const IMAGE = SCANNER_IMAGES.opengrep;

describe('runInContainer: --init', () => {
  it('passes --init to docker run, before the image', async () => {
    const r = await runInContainer({
      scanner: 'semgrep',
      category: 'sast',
      image: IMAGE,
      command: ['semgrep', '--version'],
      sourcePath: '/tmp/src',
    } as Parameters<typeof runInContainer>[0]);
    expect(r.exitCode).toBe(0);
    expect(calls.spawn).toHaveLength(1);
    const { file, args } = calls.spawn[0];
    expect(file).toBe('docker');
    expect(args[0]).toBe('run');
    const init = args.indexOf('--init');
    expect(init).toBeGreaterThan(0);
    expect(init).toBeLessThan(args.indexOf(IMAGE));
  });
});

describe('the scanner image reaps on every runtime', () => {
  const REPO = path.resolve(__dirname, '..', '..', '..', '..');
  const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');

  it('tini is the ENTRYPOINT of scanner-base, so both final stages run under it', () => {
    const df = read('backend/Dockerfile.scanner');
    expect(df.match(/^ENTRYPOINT .*$/gm)).toEqual(['ENTRYPOINT ["/sbin/tini", "-s", "--"]']);
    const entry = df.indexOf('ENTRYPOINT ["/sbin/tini"');
    const base = df.indexOf('AS scanner-base');
    const stages = [...df.matchAll(/^FROM (\S+) AS (scanner|scanner-extended)$/gm)];
    expect(stages.map((m) => m[1])).toEqual(['scanner-base', 'scanner-base']);
    expect(entry).toBeGreaterThan(base);
    for (const m of stages) expect(entry).toBeLessThan(m.index as number);
    expect(df).toContain('apk add --no-cache tini && /sbin/tini --version');
  });

  it('helm: the scanner Deployment sets no command, so Kubernetes keeps the image ENTRYPOINT (tini)', () => {
    // A Kubernetes `command:` replaces the image ENTRYPOINT; `args:` would only replace CMD.
    const d = read('helm/codehardener/templates/scanner-deployment.yaml');
    expect(d).toMatch(/^\s*containers:/m);
    expect(d).not.toMatch(/^\s*command:/m);
  });

  it('compose: the operator template mount is not active', () => {
    for (const f of ['docker-compose.yml', 'docker-compose.prod.yml']) {
      const c = read(f);
      expect(c, f).not.toMatch(/^\s*-\s*\.\/nuclei-templates:\/nuclei-templates/m);
      expect(c, f).toMatch(/^\s*#\s*-\s*\.\/nuclei-templates:\/nuclei-templates:ro$/m);
    }
  });
});

describe('compose: the scanner service has an init and a process cap', () => {
  // A fork storm in an uncapped container (repository code under the opt-in, or a
  // runaway tool) can exhaust the Docker host's process table and take down every
  // other container on it. The pid cap makes fork fail with EAGAIN inside the scanner
  // container instead. The default is a measured multiple of the pids.peak of 5
  // concurrent full-profile scans in the scanner image (README). The cap is
  // deploy.resources.limits.pids: the scanner service also has deploy limits (cpus,
  // memory), and Compose rejects a top-level pids_limit next to them ("can't set
  // distinct values on 'pids_limit' and 'deploy.resources.limits.pids'").
  // compose-render.test.ts renders the files with `docker compose config`.
  const REPO = path.resolve(__dirname, '..', '..', '..', '..');
  const read = (rel: string) => readFileSync(path.join(REPO, rel), 'utf8');
  type Service = Record<string, unknown> & { deploy?: { resources?: { limits?: Record<string, unknown> } } };
  const service = (f: string): Service => {
    const doc = loadYaml(read(f)) as { services: Record<string, Service> };
    return doc.services.scanner;
  };

  for (const f of ['docker-compose.yml', 'docker-compose.prod.yml']) {
    it(`${f}: init: true`, () => {
      expect(service(f).init).toBe(true);
    });

    it(`${f}: deploy.resources.limits.pids is SCANNER_PIDS_LIMIT, default ${SCANNER_PIDS_LIMIT_DEFAULT}`, () => {
      expect(service(f).deploy?.resources?.limits?.pids).toBe(`\${SCANNER_PIDS_LIMIT:-${SCANNER_PIDS_LIMIT_DEFAULT}}`);
    });

    it(`${f}: no top-level pids_limit next to deploy limits (Compose rejects the pair)`, () => {
      const s = service(f);
      expect(s.deploy?.resources?.limits, 'the scanner keeps its deploy limits').toBeDefined();
      expect(Object.keys(s)).not.toContain('pids_limit');
      expect(read(f)).not.toMatch(/^\s*pids_limit:/m);
    });
  }

  it('the scanner-extended override changes only the build target and the image', () => {
    const doc = loadYaml(read('docker-compose.scanner-extended.yml')) as { services: Record<string, Service> };
    // The repo-runner runs the repository's steps with the scanner's tools, so it must be the same image.
    expect(Object.keys(doc.services)).toEqual(['scanner', 'repo-runner']);
    expect(Object.keys(doc.services.scanner).sort()).toEqual(['build', 'image']);
    expect(doc.services['repo-runner']).toEqual(doc.services.scanner);
  });

  it('.env.example documents SCANNER_PIDS_LIMIT with the same default', () => {
    expect(readFileSync(path.join(REPO, '.env.example'), 'utf8')).toMatch(
      new RegExp(`^# SCANNER_PIDS_LIMIT=${SCANNER_PIDS_LIMIT_DEFAULT}$`, 'm'),
    );
  });

  it('helm: no invented pod-level pid field; values.yaml points at the kubelet setting', () => {
    const d = read('helm/codehardener/templates/scanner-deployment.yaml');
    expect(d).not.toMatch(/pids?Limit|pids_limit/i);
    expect(read('helm/codehardener/values.yaml')).toContain('podPidsLimit');
  });
});
