/**
 * THE RUNTIME ALLOWLIST of the spawn chokepoint (spawn/chokepoint.ts), checked
 * on every call. `child_process` is replaced by a recorder here, so nothing is
 * started: an allowed call is recorded with the exact file, argv and options
 * the chokepoint handed to spawn; a refused one throws ToolRefusedError before
 * spawn is reached. The process-wide lockdown (installed when the module loads
 * outside the test runner) is checked by running __fixtures__/lockdown-probe.ts
 * in a child process without VITEST.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, chmodSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync as realSpawnSync } from 'node:child_process';

const rec = vi.hoisted(() => ({ calls: [] as Array<{ fn: string; file: string; args: string[]; opts: Record<string, unknown> }> }));
vi.mock('child_process', async (orig) => {
  const actual = await orig<typeof import('child_process')>();
  const { EventEmitter } = await import('node:events');
  const fake = () => Object.assign(new EventEmitter(), {
    pid: undefined, stdout: new EventEmitter(), stderr: new EventEmitter(), stdin: { end() {}, write() { return true; }, on() {} }, kill() { return true; },
  });
  return {
    ...actual,
    spawn: vi.fn((file: string, args: string[], opts: Record<string, unknown>) => { rec.calls.push({ fn: 'spawn', file, args, opts }); return fake(); }),
    execFileSync: vi.fn((file: string, args: string[], opts: Record<string, unknown>) => { rec.calls.push({ fn: 'execFileSync', file, args, opts }); return ''; }),
  };
});

import {
  startTool, startToolSync, startToolThread, startQueueWorker, takeRefusals, isToolRefused, ToolRefusedError, GIT_FORCED, __testOnly,
} from './chokepoint.js';
import { SCANNER_FILE_CLASSES, REVIEWED_SAFE_TOOLS, NON_SCANNER_SPAWNERS, DOCKER_REVIEWED_IMAGES, SCANNER_IMAGES } from '../repo-code-classes.js';
import { REPO_CODE_OPT_IN } from '../repo-code.js';
import { applyRefusals } from '../pipeline.js';
import { execShell } from '../argv-exec.js';
import { startAsTrivy } from '../__fixtures__/spawn-wrong-caller.js';

const ENV = { env: {} };
const refused = (f: () => unknown, why?: RegExp) => {
  let err: unknown;
  try { f(); } catch (e) { err = e; }
  expect(isToolRefused(err), `expected a refusal, got ${String(err)}`).toBe(true);
  expect(err).toBeInstanceOf(ToolRefusedError);
  if (why) expect((err as Error).message).toMatch(why);
  // Recorded, and taken here (an untaken refusal fails the test: tests/helpers/no-silent-refusals.ts).
  expect(takeRefusals().length).toBeGreaterThan(0);
  return err as ToolRefusedError;
};
const last = () => rec.calls[rec.calls.length - 1];

beforeEach(() => { rec.calls.length = 0; takeRefusals(); });
afterEach(() => { __testOnly.untrustTestDirs(); vi.unstubAllEnvs(); });

describe('program: declared, absolute or a name on the trusted PATH, never under the target or a writable directory', () => {
  it('a declared program of the adapter starts (positive control)', () => {
    startTool('trivy', 'trivy', ['--version'], ENV);
    expect(last()).toMatchObject({ fn: 'spawn', file: 'trivy', args: ['--version'] });
    expect(last().opts.shell).toBe(false);
  });

  it('an unrecognised adapter id is refused, and the refusal is recorded', () => {
    let e: unknown;
    try { startTool('no-such-adapter', 'trivy', [], ENV); } catch (x) { e = x; }
    expect(isToolRefused(e) && /unrecognised adapter id/.test((e as Error).message)).toBe(true);
    expect(takeRefusals('no-such-adapter')).toHaveLength(1);
    expect(rec.calls).toEqual([]);
  });

  it('a program the adapter does not declare is refused', () => {
    refused(() => startTool('trivy', 'grype', [], ENV), /not one of the adapter's declared programs/);
    refused(() => startTool('trivy', 'sh', ['-c', 'id'], ENV), /declared/);
  });

  it('a relative path, a path under the scan target, or under /tmp is refused', () => {
    refused(() => startTool('trivy', './trivy', [], ENV), /relative path/);
    refused(() => startTool('trivy', 'bin/trivy', [], ENV), /relative path/);
    refused(() => startTool('trivy', '/scan-target/trivy', [], ENV), /writable/);
    refused(() => startTool('trivy', '/tmp/trivy', [], ENV), /writable/);
    refused(() => startTool('trivy', 'tri vy', [], ENV), /not a program name/);
  });

  it('a symlink in a trusted directory that resolves into a writable directory is refused (realpath)', () => {
    const trusted = mkdtempSync(path.join(tmpdir(), 'ch-cp-trusted-'));
    const target = mkdtempSync(path.join(tmpdir(), 'ch-cp-untrusted-'));
    writeFileSync(path.join(target, 'trivy'), '#!/bin/sh\n'); chmodSync(path.join(target, 'trivy'), 0o755);
    symlinkSync(path.join(target, 'trivy'), path.join(trusted, 'trivy'));
    __testOnly.trustTestDir(trusted);
    vi.stubEnv('PATH', `${trusted}:${process.env.PATH}`);
    refused(() => startTool('trivy', 'trivy', [], ENV), /resolves under the scan target or a writable directory/);
    // Control: the same name with the file itself in the trusted directory starts.
    const t2 = mkdtempSync(path.join(tmpdir(), 'ch-cp-trusted2-'));
    writeFileSync(path.join(t2, 'trivy'), '#!/bin/sh\n'); chmodSync(path.join(t2, 'trivy'), 0o755);
    __testOnly.trustTestDir(t2);
    vi.stubEnv('PATH', `${t2}:${process.env.PATH}`);
    startTool('trivy', 'trivy', [], ENV);
    expect(last().file).toBe('trivy');
  });

  it('a symlinked program, or an interpreter\'s script, that resolves INTO THE TARGET after realpath is refused', () => {
    // The real /scan-target does not exist on a dev host: a directory declared to be the target stands in.
    const target = mkdtempSync(path.join(tmpdir(), 'ch-cp-target-'));
    __testOnly.treatAsTarget(target);
    writeFileSync(path.join(target, 'trivy'), '#!/bin/sh\n'); chmodSync(path.join(target, 'trivy'), 0o755);
    writeFileSync(path.join(target, 'x.js'), '');
    const link = mkdtempSync(path.join(tmpdir(), 'ch-cp-link-'));
    __testOnly.trustTestDir(link); // a trusted directory: only the realpath can tell
    symlinkSync(path.join(target, 'trivy'), path.join(link, 'trivy'));
    symlinkSync(path.join(target, 'x.js'), path.join(link, 'x.js'));
    vi.stubEnv('PATH', `${link}:${process.env.PATH}`);
    refused(() => startTool('trivy', 'trivy', [], ENV), /scan target or a writable directory/);
    refused(() => startTool('trivy', path.join(link, 'trivy'), [], ENV), /scan target or a writable directory/);
    refused(() => startTool('eslint-security', 'node', [path.join(link, 'x.js')], ENV), /script under the scan target/);
    // Control: a script in the trusted directory itself is not in the target.
    writeFileSync(path.join(link, 'own.js'), '');
    startTool('eslint-security', 'node', [path.join(link, 'own.js')], ENV);
    expect(last().args).toEqual([path.join(link, 'own.js')]);
  });

  it('a name found only in an untrusted PATH directory is not used: the tool gets the filtered PATH', () => {
    const evil = mkdtempSync(path.join(tmpdir(), 'ch-cp-evilpath-'));
    writeFileSync(path.join(evil, 'trivy'), '#!/bin/sh\n'); chmodSync(path.join(evil, 'trivy'), 0o755);
    vi.stubEnv('PATH', `${evil}:${process.env.PATH}`);
    startTool('trivy', 'trivy', [], { env: { PATH: `${evil}:/usr/bin` } });
    const p = String((last().opts.env as Record<string, string>).PATH);
    expect(p.split(':')).not.toContain(evil);
    expect(p.split(':')).not.toContain(realpathSync(evil));
  });
});

describe('options: no shell from any source, an explicit environment', () => {
  it('shell: true is refused, own or spread', () => {
    refused(() => startTool('trivy', 'trivy', [], { env: {}, shell: true } as never), /shell/);
    const extra = { shell: '/bin/bash' };
    refused(() => startTool('trivy', 'trivy', [], { env: {}, ...extra } as never), /shell/);
  });

  it('shell through the prototype chain is refused (an inherited key, and Object.prototype pollution)', () => {
    const proto = { shell: true };
    const o = Object.assign(Object.create(proto), { env: {} });
    refused(() => startTool('trivy', 'trivy', [], o), /shell|inherited/);
    const P = Object.prototype as unknown as Record<string, unknown>;
    P.shell = true;
    try { refused(() => startTool('trivy', 'trivy', [], { env: {} }), /shell|inherited/); } finally { delete P.shell; }
    P.cwd = '/scan-target';
    try { refused(() => startTool('trivy', 'trivy', [], { env: {} }), /inherited/); } finally { delete P.cwd; }
  });

  it('the options handed to spawn are a fresh null-prototype copy with shell: false', () => {
    startTool('trivy', 'trivy', [], { env: { A: '1' } });
    expect(Object.getPrototypeOf(last().opts)).toBe(null);
    expect(last().opts.shell).toBe(false);
  });

  it('no env is refused (a tool never inherits the worker environment); an unknown option is refused', () => {
    refused(() => startTool('trivy', 'trivy', [], {} as never), /no environment/);
    refused(() => startTool('trivy', 'trivy', [], { env: {}, argv0: 'x' } as never), /option argv0 is not allowed/);
    refused(() => startTool('trivy', 'trivy', [], { env: {}, uid: 0 } as never), /option uid/);
  });

  it('loader variables pointing into the target, and NODE_OPTIONS that load a module, are refused', () => {
    refused(() => startTool('trivy', 'trivy', [], { env: { LD_PRELOAD: '/scan-target/x.so' } }), /LD_PRELOAD/);
    refused(() => startTool('trivy', 'trivy', [], { env: { NODE_OPTIONS: '--require /x.js' } }), /NODE_OPTIONS/);
    refused(() => startTool('trivy', 'trivy', [], { env: { GIT_SSH_COMMAND: 'id' } }), /GIT_SSH_COMMAND/);
    refused(() => startTool('trivy', 'trivy', [], { env: { GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'core.fsmonitor', GIT_CONFIG_VALUE_0: 'id' } }), /core.fsmonitor/);
  });
});

describe('gated adapters: nothing without the opt-in', () => {
  it('/bin/sh for a gated adapter is refused without CODEHARDENER_RUN_REPO_CODE=1, and started with it', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    refused(() => startTool('jest', '/bin/sh', ['-c', 'npx jest'], ENV), /opt-in/);
    refused(() => startTool('jest', 'npx', ['jest'], ENV), /opt-in/);
    vi.stubEnv(REPO_CODE_OPT_IN, '1');
    startTool('jest', '/bin/sh', ['-c', 'npx jest'], ENV);
    expect(last().file).toBe('/bin/sh');
  });

  it('execShell (the only shell helper) goes through the same gate', async () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    await expect(execShell('jest', 'npx jest')).rejects.toSatisfy(isToolRefused);
    // A non-gated adapter never gets a shell, opt-in or not.
    vi.stubEnv(REPO_CODE_OPT_IN, '1');
    await expect(execShell('trivy', 'trivy fs .')).rejects.toSatisfy(isToolRefused);
    expect(takeRefusals().map((r) => r.adapter)).toEqual(['jest', 'trivy']);
  });

  it('libyear\'s npm leg is opt-in only: refused without the opt-in, and with it only with its neutralisation', () => {
    const priv = mkdtempSync(path.join(tmpdir(), 'ch-cp-libyear-'));
    const ok = ['outdated', '--json', '--ignore-scripts', '--git=/bin/false', '--userconfig', `${priv}/u`, '--globalconfig', `${priv}/g`];
    for (const v of ['', '0', 'true', ' 1']) {
      vi.stubEnv(REPO_CODE_OPT_IN, v);
      refused(() => startTool('libyear', 'npm', ok, { env: {}, cwd: priv }), /opt-in/);
    }
    vi.stubEnv(REPO_CODE_OPT_IN, '1');
    startTool('libyear', 'npm', ok, { env: {}, cwd: priv });
    expect(last().file).toBe('npm');
    refused(() => startTool('libyear', 'npm', ok.filter((a) => a !== '--ignore-scripts'), { env: {}, cwd: priv }), /--ignore-scripts/);
    refused(() => startTool('libyear', 'npm', [...ok.slice(0, 6), '--globalconfig', `${priv}/u`], { env: {}, cwd: priv }), /one file/);
    refused(() => startTool('libyear', 'npm', ok, { env: {}, cwd: '/scan-target' }), /private copy/);
    refused(() => startTool('libyear', 'npm', ['run', 'build'], { env: {}, cwd: priv }), /install\/outdated/);
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    // pip is no longer a program of libyear at all (its Python leg installs nothing): refused whatever the opt-in says.
    refused(() => startTool('libyear', 'pip3', ['list'], ENV), /not one of the adapter's declared programs/);
  });

  it('pa11y\'s single-URL leg: a private --config and the json reporter only', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    const priv = mkdtempSync(path.join(tmpdir(), 'ch-cp-pa11y-'));
    const ok = ['http://127.0.0.1:9/', '--reporter', 'json', '--standard', 'WCAG2AA', '--config', `${priv}/c.json`];
    startTool('pa11y', 'pa11y', ok, ENV);
    expect(last().file).toBe('pa11y');
    refused(() => startTool('pa11y', 'pa11y', ok.map((a) => (a === `${priv}/c.json` ? '/scan-target/pa11y.json' : a)), ENV), /--config/);
    refused(() => startTool('pa11y', 'pa11y', ok.filter((a) => a !== '--config' && a !== `${priv}/c.json`), ENV), /--config/);
    refused(() => startTool('pa11y', 'pa11y', ok.map((a) => (a === 'json' ? '/scan-target/rep.js' : a)), ENV), /--reporter/);
    refused(() => startTool('pa11y', 'pa11y', [...ok, '--runner', '/scan-target/r.js'], ENV), /--runner/);
    refused(() => startTool('pa11y', 'pa11y-ci', ['--config', '/scan-target/.pa11yci'], ENV), /opt-in/);
  });

  it('checkov\'s default leg: refused on a directory holding its own .checkov.yaml, or without --skip-download', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    const dir = mkdtempSync(path.join(tmpdir(), 'ch-cp-checkov-'));
    startTool('checkov', 'checkov', ['-d', dir, '--skip-download'], ENV);
    expect(last().file).toBe('checkov');
    refused(() => startTool('checkov', 'checkov', ['-d', dir], ENV), /--skip-download/);
    refused(() => startTool('checkov', 'checkov', ['-d', dir, '--skip-download', '--external-checks-dir', dir], ENV), /external-checks/);
    writeFileSync(path.join(dir, '.checkov.yml'), 'external-checks-dir: [c]\n');
    refused(() => startTool('checkov', 'checkov', ['-d', dir, '--skip-download'], ENV), /\.checkov\.yaml\/\.yml/);
  });
});

describe('per-tool argument rules', () => {
  it('tar: -I, -F, --use-compress-program, --to-command, --checkpoint-action are refused', () => {
    startTool('scorecard', 'tar', ['-xf', '/x.tar', '-C', '/y'], ENV);
    for (const bad of [['-I', 'sh'], ['-xIf', 'sh'], ['--use-compress-program=sh'], ['--to-command=sh'], ['--checkpoint-action=exec=sh'], ['-F', 'x'], ['--info-script=x']]) {
      refused(() => startTool('scorecard', 'tar', ['-x', ...bad], ENV), /tar/);
    }
    refused(() => startTool('trivy', 'tar', ['-xf', 'x'], ENV), /declared/);
  });

  it('git: a -c that runs a program or loads config is refused; the safe values are forced LAST', () => {
    for (const kv of ['core.hooksPath=/x', 'core.fsmonitor=id', 'core.sshCommand=id', 'credential.helper=!id', 'alias.st=!id', 'protocol.ext.allow=always',
      'diff.external=id', 'core.pager=id', 'filter.x.clean=id', 'include.path=/x', 'url.ext::sh.insteadOf=https://', 'remote.origin.uploadpack=id',
      'remote.origin.receivepack=id', 'pager.log=id', 'submodule.x.update=!id', 'interactive.diffFilter=id', 'core.alternateRefsCommand=id', 'uploadpack.packObjectsHook=id']) {
      refused(() => startTool('scan-target', 'git', ['-c', kv, 'status'], ENV), /git/);
      refused(() => startTool('scan-target', 'git', [`-c${kv}`, 'status'], ENV), /git/);
    }
    for (const a of ['--upload-pack=id', '--exec=id', '--template=/x', '--config=core.pager=id', '-u', 'ext::sh -c id']) {
      refused(() => startTool('scan-target', 'git', ['clone', a, 'x'], ENV), /git/);
    }
    refused(() => startTool('scan-target', 'git', ['--exec-path=/x', 'status'], ENV), /git option/);
    startTool('scan-target', 'git', ['-C', '/x', '-c', 'credential.helper=', 'log', '-1'], ENV);
    expect(last().args).toEqual(['-C', '/x', '-c', 'credential.helper=', ...GIT_FORCED, 'log', '-1']);
    // The forced values come after anything the caller passed (git applies the last -c of a key).
    expect(last().args.lastIndexOf('core.hooksPath=/dev/null')).toBeGreaterThan(last().args.indexOf('credential.helper='));
  });

  it('the git rule holds on every call path: startToolSync, and git wrapped in timeout', () => {
    expect(() => startToolSync('scan-target', 'git', ['-c', 'core.fsmonitor=id', 'status'], { env: {} })).toThrow(ToolRefusedError);
    startToolSync('scan-target', 'git', ['status'], { env: {} });
    expect(last()).toMatchObject({ fn: 'execFileSync', file: 'git', args: [...GIT_FORCED, 'status'] });
    refused(() => startTool('zap', 'timeout', ['5', 'git', 'status'], ENV), /declared/);
    refused(() => startTool('zap', 'timeout', ['5', 'sh', '-c', 'id'], ENV), /declared/);
  });

  it('find: -exec, -execdir, -ok, -delete, -fprint are refused', () => {
    startTool('gitleaks', 'find', ['/scan-target', '-type', 'f'], ENV);
    for (const a of ['-exec', '-execdir', '-ok', '-okdir', '-delete', '-fprint', '-fls']) refused(() => startTool('gitleaks', 'find', ['/scan-target', a, 'x', ';'], ENV), /find/);
  });

  it('docker: run only a reviewed image with the isolation flags; only reviewed subcommands', () => {
    const image = SCANNER_IMAGES.opengrep;
    const ok = ['run', '--rm', '--init', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pids-limit', '256', '--network', 'none', '-v', '/srv/src:/src:ro', image, 'semgrep'];
    startTool('container-isolation', 'docker', ok, ENV);
    expect(last().file).toBe('docker');
    refused(() => startTool('container-isolation', 'docker', ok.map((a) => (a === image ? 'alpine:3' : a)), ENV), /reviewed scanner image/);
    refused(() => startTool('container-isolation', 'docker', ok.filter((a) => a !== '--init'), ENV), /--init/);
    refused(() => startTool('container-isolation', 'docker', [...ok.slice(0, 1), '--privileged', ...ok.slice(1)], ENV), /--privileged/);
    refused(() => startTool('container-isolation', 'docker', ok.map((a) => (a === '/srv/src:/src:ro' ? '/var/run/docker.sock:/s:ro' : a)), ENV), /-v/);
    refused(() => startTool('container-isolation', 'docker', ok.map((a) => (a === '/srv/src:/src:ro' ? '/srv/src:/src:rw' : a)), ENV), /read-only/);
    refused(() => startTool('container-isolation', 'docker', ok.map((a) => (a === 'none' ? 'host' : a)), ENV), /--network host/);
    refused(() => startTool('container-isolation', 'docker', ['exec', 'ch-scan-1', 'sh'], ENV), /docker exec is not reviewed/);
    refused(() => startTool('container-isolation', 'docker', ['kill', 'codehardener-postgres-1'], ENV), /ch-scan-/);
    expect(DOCKER_REVIEWED_IMAGES).toContain(image);
  });

  it('an interpreter is refused outside its reviewed use: a script under the target, code with an exec primitive, python without -I', () => {
    refused(() => startTool('eslint-security', 'node', ['/scan-target/x.js'], ENV), /script under the scan target/);
    refused(() => startTool('eslint-security', 'node', ['-r', '/x.js', '/y.js'], ENV), /loads a module/);
    refused(() => startTool('eslint-security', 'node', ['-e', "require('child_process')"], ENV), /exec primitive/);
    refused(() => startTool('giskard', 'python3', ['-c', 'print(1)'], ENV), /-I/);
    refused(() => startTool('giskard', 'python3', ['-I', '-c', 'import subprocess'], ENV), /exec primitive/);
    refused(() => startTool('giskard', 'python3', ['-I', '-c', 'exec("x")'], ENV), /exec primitive/);
    startTool('giskard', 'python3', ['-I', '-c', 'import json; print(json.dumps({}))'], ENV);
    expect(last().args).toEqual(['-I', '-c', 'import json; print(json.dumps({}))']);
  });

  it('a neutralised tool is refused without its neutralisation (oxlint, vale, jscpd, spectral)', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    refused(() => startTool('oxlint', 'oxlint', ['--format', 'json', '.'], { env: {}, cwd: '/scan-target' }), /oxlint/);
    refused(() => startTool('vale', 'vale', ['--output', 'JSON', '.'], ENV), /--no-global/);
    refused(() => startTool('jscpd', 'jscpd', ['--config', '/scan-target/.jscpd.json', '/scan-target'], ENV), /--config/);
    refused(() => startTool('spectral', 'spectral', ['lint', 'x.yaml', '--ruleset', '/scan-target/.spectral.yaml'], ENV), /--ruleset/);
  });
});

describe('arguments and variables that undo a rule (VERDICT-18 c11-c16, c24a, c28b, c30c-e, c33b)', () => {
  it('git: options after the subcommand that run a program, their abbreviations, and -c after the subcommand are refused', () => {
    for (const a of [
      ['rebase', '-x', 'sh'], ['rebase', '-ix', 'sh'], ['rebase', '--exec=sh'], ['rebase', '--exe', 'sh'],
      ['grep', '-O', 'x'], ['grep', '-Oless', 'x'], ['grep', '-nO', 'x'], ['grep', '--open-files-in-pager=less', 'x'], ['grep', '--open', 'x'],
      ['difftool', '-x', 'sh'], ['difftool', '--extcmd=sh'], ['difftool', '--extc', 'sh'], ['mergetool', '-x', 'sh'],
      ['ls-remote', '--upload-pac=sh', 'u'], ['clone', '--upl=sh', 'u'], ['push', '--receive-p=sh', 'u'], ['fetch', '--conf=x'],
      ['clone', '-c', 'core.sshCommand=sh', 'u', 'd'], ['clone', '-ccore.sshCommand=sh', 'u', 'd'], ['clone', '-c', 'alias.x=!sh', 'u'],
    ]) refused(() => startTool('scan-target', 'git', a, ENV), /git/);
    // What the adapters run still starts, and -x outside rebase/difftool/mergetool keeps its meaning.
    for (const a of [['clone', '--depth', '1', '--branch', 'main', '--single-branch', '--', 'https://h/x.git', '/d'], ['log', '-1', '--format=%H'],
      ['grep', '-n', 'x'], ['archive', '--format=tar', '--output', '/x.tar', 'HEAD'], ['clean', '-f'], ['ls-files', '-x', '*.o'], ['clone', '-c', 'credential.helper=', 'u', 'd']]) {
      startTool('scan-target', 'git', a, ENV);
      expect(last().args.slice(-a.length)).toEqual(a);
    }
    // After `--` an argument is a path, not an option.
    startTool('scan-target', 'git', ['log', '--', '--exec'], ENV);
    expect(last().args.slice(-3)).toEqual(['log', '--', '--exec']);
  });

  it('a loader or config variable pointing at the target, /tmp, the temp dir, another writable dir or a relative path is refused', () => {
    const vars = ['BASH_ENV', 'ENV', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'NODE_OPTIONS', 'PYTHONPATH', 'PYTHONSTARTUP', 'GIT_CONFIG_GLOBAL',
      'GIT_CONFIG_SYSTEM', 'GIT_CONFIG', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_TEMPLATE_DIR', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_COMMON_DIR'];
    const places = ['/tmp/x', path.join(tmpdir(), 'x'), '/var/tmp/x', '/dev/shm/x', '/scan-target/x', './x', 'x/y', '~/x', '/usr/lib:/tmp/x'];
    for (const k of vars) {
      for (const v of places) {
        const value = k === 'NODE_OPTIONS' ? `--require=${v}` : v;
        refused(() => startTool('trivy', 'trivy', [], { env: { [k]: value } }), new RegExp(`env ${k} `));
      }
    }
    // Values that point at read-only places still pass.
    startTool('trivy', 'trivy', [], { env: { GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null', LD_LIBRARY_PATH: '/usr/lib', NODE_OPTIONS: '--max-old-space-size=4096' } });
    expect(last().opts.env).toMatchObject({ GIT_CONFIG_GLOBAL: '/dev/null', LD_LIBRARY_PATH: '/usr/lib' });
  });

  it('libyear npm (opt-in): a later --ignore-scripts=false, --no-ignore-scripts, a repeated flag, an extra argument or npm_config_* is refused (last-wins)', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '1');
    const priv = mkdtempSync(path.join(tmpdir(), 'ch-cp-libyear2-'));
    const ok = ['install', '--userconfig', `${priv}/u`, '--globalconfig', `${priv}/g`, '--ignore-scripts', '--git=/bin/false', '--no-audit', '--no-fund', '--update-notifier=false'];
    startTool('libyear', 'npm', ok, { env: {}, cwd: priv });
    expect(last().args).toEqual(ok);
    for (const extra of [['--ignore-scripts=false'], ['--no-ignore-scripts'], ['--ignore-scripts', 'false'], ['--ignore-scripts=true'], ['--ignore-scripts'],
      ['--git=/scan-target/g.sh'], ['--git', '/scan-target/g.sh'], ['--userconfig', '/scan-target/.npmrc'], ['--foreground-scripts'], ['lodash']]) {
      refused(() => startTool('libyear', 'npm', [...ok, ...extra], { env: {}, cwd: priv }), /libyear npm/);
    }
    refused(() => startTool('libyear', 'npm', ok, { env: { npm_config_ignore_scripts: 'false' }, cwd: priv }), /npm_config_ignore_scripts/);
    refused(() => startTool('libyear', 'npm', ok, { env: { NPM_CONFIG_IGNORE_SCRIPTS: 'false' }, cwd: priv }), /NPM_CONFIG_IGNORE_SCRIPTS/);
  });

  it('checkov: --config-file= and --directory= joined, a second -d, an abbreviation, a joined -dDIR are refused', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    const dir = mkdtempSync(path.join(tmpdir(), 'ch-cp-checkov2-'));
    const tail = ['--output', 'json', '--quiet', '--skip-download', '--framework', 'terraform', '--compact'];
    startTool('checkov', 'checkov', ['-d', dir, ...tail], ENV);
    expect(last().file).toBe('checkov');
    for (const bad of [['-d', dir, '--config-file=/scan-target/.checkov.yaml'], ['-d', dir, '-d', '/scan-target/ckdir'], ['-d', dir, '--directory=/scan-target/ckdir'],
      ['-d', dir, '--directory', '/scan-target/ckdir'], [`-d${dir}`], ['-d', dir, '--external-checks-d', dir], ['-d', dir, '--external-checks-dir=/scan-target/c'],
      ['-d', dir, '--config-file', `${dir}/a.yaml`, '--config-file', '/scan-target/.checkov.yaml'], ['-d', dir, '--skip-download']]) {
      refused(() => startTool('checkov', 'checkov', [...bad, ...tail], ENV), /checkov/);
    }
  });
});

describe('the allowlist data has no prototype: Object.prototype pollution declares nothing (VERDICT-18 c19)', () => {
  const P = Object.prototype as unknown as Record<string, unknown>;
  it('an adapter, a reviewed-safe program, a neutralised tool list or a reviewed interpreter put on Object.prototype is not used', () => {
    vi.stubEnv(REPO_CODE_OPT_IN, '');
    const keys = ['probe-evil', '/bin/sh', 'sh', 'tools', 'interpreters', 'alsoNeutralised', 'exception', 'thread'];
    P['probe-evil'] = { kind: 'gated', programs: ['/bin/sh'] };
    P['/bin/sh'] = { why: 'polluted' };
    P.sh = { why: 'polluted' };
    P.tools = ['sh', '/bin/sh'];
    P.interpreters = [{ program: 'sh' }];
    P.alsoNeutralised = { programs: ['/bin/sh'] };
    P.exception = 'zap';
    P.thread = true;
    try {
      refused(() => startTool('probe-evil', '/bin/sh', ['-c', 'id'], ENV), /unrecognised adapter id/);
      refused(() => startTool('jest', '/bin/sh', ['-c', 'id'], ENV), /opt-in/);
      refused(() => startTool('trivy', 'sh', ['-c', 'id'], ENV), /declared|reviewed-safe|shell/);
      refused(() => startToolThread('trivy', 'llm-grep-worker'), /worker thread/);
    } finally {
      for (const k of keys) delete P[k];
    }
  });
});

describe('value-checked exceptions: zap and the llm-agent worker', () => {
  const fakeZap = () => {
    const tools = mkdtempSync(path.join(tmpdir(), 'ch-cp-zap-'));
    const home = path.join(tools, 'ZAP_2.17.0');
    mkdirSync(home);
    for (const f of ['zap.sh', 'zap-baseline.py']) { writeFileSync(path.join(home, f), '#!/bin/sh\n'); chmodSync(path.join(home, f), 0o755); }
    __testOnly.trustTestDir(tools);
    vi.stubEnv('ZAP_TOOLS_DIR', tools);
    return home;
  };

  it('zap.sh starts only from a ZAP install under ZAP_TOOLS_DIR, resolved at call time', () => {
    const home = fakeZap();
    startTool('zap', path.join(home, 'zap.sh'), ['-daemon'], ENV);
    expect(last().file).toBe(path.join(home, 'zap.sh'));
    const other = mkdtempSync(path.join(tmpdir(), 'ch-cp-zap-other-'));
    writeFileSync(path.join(other, 'zap.sh'), '#!/bin/sh\n'); chmodSync(path.join(other, 'zap.sh'), 0o755);
    __testOnly.trustTestDir(other);
    refused(() => startTool('zap', path.join(other, 'zap.sh'), [], ENV), /declared/);
    // A symlink named zap.sh inside the install that points elsewhere is not the launcher.
    symlinkSync(path.join(other, 'zap.sh'), path.join(home, 'zap-link.sh'));
    refused(() => startTool('zap', path.join(home, 'zap-link.sh'), [], ENV));
  });

  it('python3 runs only ZAP\'s own packaged scan script; curl only reaches 127.0.0.1', () => {
    const home = fakeZap();
    startTool('zap', 'python3', [path.join(home, 'zap-baseline.py'), '-t', 'http://x/'], ENV);
    refused(() => startTool('zap', 'python3', ['/scan-target/zap-baseline.py'], ENV), /scan target|ZAP/);
    refused(() => startTool('zap', 'python3', [path.join(tmpdir(), 'zap-baseline.py')], ENV), /ZAP's own/);
    startTool('zap', 'curl', ['-s', 'http://127.0.0.1:8090/JSON/core/view/version/'], ENV);
    refused(() => startTool('zap', 'curl', ['-s', 'http://evil.example/'], ENV), /127\.0\.0\.1/);
    refused(() => startTool('zap', 'curl', ['-K', '/scan-target/curlrc'], ENV), /config/);
  });

  it('the llm-agent may start only the grep worker (by name; the chokepoint picks the file), with no other options', () => {
    refused(() => startToolThread('llm-agent', '/scan-target/llm-grep-worker.js'), /llm-grep worker/);
    refused(() => startToolThread('llm-agent', path.join(__dirname, '..', 'llm-grep-worker.ts')), /llm-grep worker/);
    refused(() => startToolThread('llm-agent', 'llm-agent'), /llm-grep worker/);
    refused(() => startToolThread('llm-agent', 'llm-grep-worker', { execArgv: ['--require', '/x.js'] } as never), /worker option/);
    refused(() => startToolThread('llm-agent', 'llm-grep-worker', { eval: true } as never), /worker option/);
    refused(() => startToolThread('llm-agent', 'llm-grep-worker', { env: { X: '1' } } as never), /worker option/);
    refused(() => startToolThread('trivy', 'llm-grep-worker'), /may not start a worker thread/);
  });

  it('a queue worker takes only an in-process processor, and only for the declared queues', () => {
    refused(() => startQueueWorker('scan.queue', 'scans', '/scan-target/processor.js' as never, { connection: {} as never }), /sandboxed/);
    refused(() => startQueueWorker('trivy', 'scans', async () => undefined, { connection: {} as never }), /may not start a queue worker/);
    refused(() => startQueueWorker('scan.queue', 'scans', async () => undefined, { connection: {} as never, useWorkerThreads: true } as never), /useWorkerThreads/);
  });
});

describe('the caller: an adapter id is only usable from the adapter\'s own file', () => {
  it('a non-test file starting trivy under trivy\'s id is refused', () => {
    refused(() => startAsTrivy(), /called from spawn-wrong-caller/);
  });
});

describe('frozen: the declarations cannot be widened at run time', () => {
  it('the declaration and allowlist objects are frozen, deeply', () => {
    expect(() => { (SCANNER_FILE_CLASSES['trivy.ts'].programs as string[]).push('sh'); }).toThrow(TypeError);
    expect(() => { (SCANNER_FILE_CLASSES as Record<string, unknown>)['evil.ts'] = { kind: 'helper', programs: ['sh'] }; }).toThrow(TypeError);
    expect(() => { (REVIEWED_SAFE_TOOLS as Record<string, unknown>).sh = { why: 'x' }; }).toThrow(TypeError);
    expect(() => { (NON_SCANNER_SPAWNERS.worker.programs as string[]).push('sh'); }).toThrow(TypeError);
    expect(() => { (DOCKER_REVIEWED_IMAGES as string[]).push('alpine'); }).toThrow(TypeError);
    expect(() => Object.defineProperty(SCANNER_FILE_CLASSES['trivy.ts'], 'programs', { value: ['sh'] })).toThrow(TypeError);
    expect(Object.isFrozen(GIT_FORCED)).toBe(true);
  });

  it('the chokepoint holds its own frozen copy: even a widened source object would not reach it', () => {
    // The copy is made when the module loads; prototype tricks on the copies' prototypes find nothing.
    (Object.prototype as unknown as Record<string, unknown>).programs = ['sh'];
    try { refused(() => startTool('trivy', 'sh', [], ENV), /declared/); } finally { delete (Object.prototype as unknown as Record<string, unknown>).programs; }
  });

  it('a test adapter cannot take a real adapter\'s id', () => {
    expect(() => __testOnly.registerTestAdapter('trivy', '*')).toThrow(/real adapter/);
  });
});

describe('a refusal is an explicit tool_error, never a silent pass', () => {
  it('the pipeline turns a refusal during a scanner\'s run into success: false, even if the adapter reported clean', () => {
    const clean = { scanner: 'trivy', success: true, findings: [], duration: 1 };
    try { startTool('trivy', 'sh', [], ENV); } catch { /* refused: recorded */ }
    const r = applyRefusals('trivy', clean, takeRefusals('trivy'));
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/^tool_error: the spawn chokepoint refused 1 start\(s\) of trivy/);
    expect(applyRefusals('trivy', clean, [])).toBe(clean);
  });
});

describe('the process-wide lockdown, outside the test runner', () => {
  it('every primitive reached directly is refused once the chokepoint has loaded', () => {
    const backend = path.join(__dirname, '..', '..', '..', '..');
    const env: Record<string, string> = { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', NODE_ENV: 'production' };
    const r = realSpawnSync(process.execPath, ['--import', 'tsx', path.join(__dirname, '..', '__fixtures__', 'lockdown-probe.ts')], {
      cwd: backend, env, encoding: 'utf8', timeout: 60_000,
    });
    const out = `${r.stdout}\n${r.stderr}`;
    expect(r.status, out).toBe(0);
    const lines = Object.fromEntries((r.stdout.match(/^PROBE .*$/gm) ?? []).map((l) => { const [, n, ...o] = l.split(' '); return [n, o.join(' ')]; }));
    expect(lines.testMode, out).toBe('no');
    expect(lines.lockdown, out).toBe('installed');
    for (const p of ['child_process.execFileSync', 'child_process.spawn', 'child_process.exec', 'child_process.spawnSync', 'child_process.fork',
      'require(child_process).execSync', 'getBuiltinModule(child_process).spawnSync', 'worker_threads.Worker', 'cluster.fork',
      'vm.runInNewContext', 'vm.Script', 'process.binding', 'process.dlopen', 'startTool', 'ChildProcess.prototype.spawn',
      'fakeDependency.stripe', 'fakeDependency.pinoWorker']) {
      const key = Object.keys(lines).find((k) => k === p || k.startsWith(p));
      expect(key, `${p} not probed: ${out}`).toBeDefined();
      expect(lines[key!], `${p}: ${out}`).toBe(p === 'startTool' ? 'from a foreign file refused' : 'refused');
    }
    expect(lines.redefine, out).toMatch(/^child_process\.spawn threw/);
    for (const hook of ['registerTestAdapter', 'trustTestDir', 'treatAsTarget', 'refuseAs']) {
      expect(lines[`testOnly.${hook}`], `${hook}: ${out}`).toBe(`threw:${hook}: only in the test runner`);
    }
    expect(lines.control, out).toBe('path.join ran');
    // The application's own pino transport worker is still admitted (by its real path in the app's node_modules).
    expect(lines['ownDependency.threadStreamWorker'], out).toBe('ran');
  }, 90_000);
});
