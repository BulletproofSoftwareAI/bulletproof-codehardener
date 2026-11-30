/**
 * `npm install` for jest and stryker: node-gyp uses the image's own Node headers, and a failed
 * install says so in npm's words.
 *
 * Measured 2026-11-16. bulletproof-agentic-data-plane depends on better-sqlite3 13.0.1 (a
 * `binding.gyp`, no install script, so npm runs `node-gyp rebuild`). In its 0.2.2 full scan jest and
 * stryker both failed with "Command failed: cd /scan-target && npm install --include=dev 2>/dev/null"
 * and the egress proxy logged `refused nodejs.org:443 not on the allow-list` at the same second.
 * `__fixtures__/npm-install/node-gyp-headers-unreachable.log` is `npm rebuild better-sqlite3` in the
 * scanner image with every proxy variable pointing at a closed port (exit 1); with
 * `npm_config_nodedir=/usr/local` the same command exits 0 and the module loads.
 */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, readFileSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { npmInstallCommand, npmErrorSummary, npmInstallFailedResult, runNpmInstall } from './npm-install.js';

const FX = path.join(__dirname, '__fixtures__', 'npm-install');

/** A directory laid out like the image's Node: `<prefix>/bin/node`, a stand-in `npm` that records what it was given, and (optionally) the headers. */
function fakeNode(withHeaders: boolean) {
  const work = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-npm-install-')));
  const prefix = path.join(work, 'usr-local');
  mkdirSync(path.join(prefix, 'bin'), { recursive: true });
  const proj = path.join(work, 'proj'); mkdirSync(proj);
  writeFileSync(path.join(prefix, 'bin', 'node'), '#!/bin/sh\nexit 0\n');
  writeFileSync(path.join(prefix, 'bin', 'npm'),
    `#!/bin/sh\nprintf '%s|%s|%s\\n' "$(pwd)" "$*" "\${npm_config_nodedir-UNSET}" > "${work}/npm.call"\necho "npm error code 1" >&2\nexit "\${NPM_EXIT:-0}"\n`);
  for (const b of ['node', 'npm']) chmodSync(path.join(prefix, 'bin', b), 0o755);
  if (withHeaders) { mkdirSync(path.join(prefix, 'include', 'node'), { recursive: true }); writeFileSync(path.join(prefix, 'include', 'node', 'node.h'), ''); }
  const vars: Record<string, string> = { PATH: `${path.join(prefix, 'bin')}:/usr/bin:/bin`, HOME: work };
  return { work, prefix, proj, vars };
}

describe('npm install: the step\'s shell text, run for real with stand-ins for node and npm', () => {
  it('node-gyp is pointed at the headers next to the image\'s own node, so it downloads none', async () => {
    const { spawnSync } = await import('node:child_process');
    const n = fakeNode(true);
    const r = spawnSync('/bin/sh', ['-c', npmInstallCommand(n.proj, 'npm install --include=dev')], { env: n.vars, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(readFileSync(path.join(n.work, 'npm.call'), 'utf8')).toBe(`${n.proj}|install --include=dev|${n.prefix}\n`);
  });

  it('no headers there: nodedir stays unset and npm runs as before', async () => {
    const { spawnSync } = await import('node:child_process');
    const n = fakeNode(false);
    const r = spawnSync('/bin/sh', ['-c', npmInstallCommand(n.proj, 'npm install --include=dev')], { env: n.vars, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(readFileSync(path.join(n.work, 'npm.call'), 'utf8')).toBe(`${n.proj}|install --include=dev|UNSET\n`);
  });

  it('the step exits with npm\'s status and its stdout carries npm\'s stderr (nothing goes to /dev/null)', async () => {
    const { spawnSync } = await import('node:child_process');
    const n = fakeNode(true);
    const cmd = npmInstallCommand(n.proj, 'npm install --include=dev');
    expect(cmd).not.toContain('/dev/null');
    const r = spawnSync('/bin/sh', ['-c', cmd], { env: { ...n.vars, NPM_EXIT: '1' }, encoding: 'utf8' });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain('npm error code 1');
  });
});

describe('npm install: a failure is a failed result in npm\'s words', () => {
  const measured = readFileSync(path.join(FX, 'node-gyp-headers-unreachable.log'), 'utf8');

  it('measured (better-sqlite3, the Node headers unreachable): names the package, the command, the download and the error', () => {
    expect(npmErrorSummary(measured)).toBe('code 1 | path /scan-target/node_modules/better-sqlite3 | command failed | command sh -c node-gyp rebuild | '
      + 'gyp http GET https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz | gyp ERR! configure error | '
      + 'gyp ERR! stack Error: connect ECONNREFUSED 127.0.0.1:9 | gyp ERR! not ok');
  });

  it('npm exits non-zero -> failed result, never the bare shell text', async () => {
    const failing = async () => { throw Object.assign(new Error('Command failed: cd /scan-target ...'), { code: 1, killed: false, signal: null, stdout: measured, stderr: '' }); };
    const r = await runNpmInstall('jest', failing, '/scan-target', 'npm install --include=dev', 'its tests were NOT run', Date.now());
    expect(r).toMatchObject({ scanner: 'jest', success: false, findings: [] });
    expect(r!.error).toMatch(/^npm install of the project's dependencies failed \(exit 1\), so its tests were NOT run\. npm reported: code 1 \| path \/scan-target\/node_modules\/better-sqlite3 \| /);
    expect(r!.error).toContain('https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz');
    expect(r!.error).not.toContain('Command failed');
  });

  it('stopped at the time limit -> says so', () => {
    const r = npmInstallFailedResult('stryker', 'mutation testing did NOT run', Object.assign(new Error('x'), { killed: true, signal: 'SIGTERM', code: null, stdout: '', stderr: '' }), Date.now());
    expect(r.error).toBe('npm install of the project\'s dependencies did not finish within 120 s and was stopped, so mutation testing did NOT run. npm reported: nothing (see the step output)');
  });

  it('a caller may allow a longer install: the limit is passed to the step and named in the message', async () => {
    const seen: Array<number | undefined> = [];
    const stopped = async (_c: string, o?: { timeout?: number }) => {
      seen.push(o?.timeout);
      throw Object.assign(new Error('x'), { killed: true, signal: 'SIGTERM', code: null, stdout: '', stderr: '' });
    };
    const r = await runNpmInstall('stryker', stopped, '/scan-target', 'npm install --include=dev', 'mutation testing did NOT run', Date.now(), 300_000);
    expect(seen).toEqual([300_000]);
    expect(r!.error).toMatch(/^npm install of the project's dependencies did not finish within 300 s and was stopped, so mutation testing did NOT run\./);
    // The default is unchanged for callers that pass none (jest).
    const d = await runNpmInstall('jest', stopped, '/scan-target', 'npm install --include=dev', 'its tests were NOT run', Date.now());
    expect(seen[1]).toBe(120_000);
    expect(d!.error).toContain('did not finish within 120 s');
  });

  it('success -> null; an error that is not npm\'s exit (a refused start) is thrown on', async () => {
    const calls: string[] = [];
    expect(await runNpmInstall('jest', async (c) => { calls.push(c); return {}; }, '/scan-target', 'npm install --include=dev', 'x', Date.now())).toBeNull();
    expect(calls[0]).toContain('npm install --include=dev 2>&1');
    const refused = Object.assign(new Error('tool_error: refused'), { code: 'TOOL_REFUSED' });
    await expect(runNpmInstall('jest', async () => { throw refused; }, '/scan-target', 'npm install --include=dev', 'x', Date.now())).rejects.toBe(refused);
  });
});
