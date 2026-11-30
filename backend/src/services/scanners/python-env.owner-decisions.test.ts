/**
 * python-env.ts, owner ruling 2026-11-29 (scanner-failures RESULT.md):
 *  - decision 2: a project's own test-run extras reach pip, as checked names, in one quoted word;
 *  - decision 4: pip's "from versions: none" names the cause (no build for this Alpine/musl image);
 *  - decision 5: with no requirements.txt at the root, `<dir>/requirements.txt` one level down is
 *    installed (bulletproof-markdown-for-agents: `app/requirements.txt`), never through a symlink.
 *
 * `__fixtures__/python-env/pip-no-musl-build.log` holds pip's ERROR lines exactly as the 0.2.2 full
 * scan of bulletproof-process-knowledge-mcp recorded them (2026-11-16, scanner-failures
 * work/scanner.plain.log); pip's whole log was not kept.
 */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync, realpathSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  installedNote, MAX_SUBDIR_REQUIREMENTS_FILES, noBuildForImage, planTestInstall, pythonEnvArgs, pythonEnvCommand,
  pythonInstallFailedResult, readPythonEnvOutcome, shellQuote, subdirRequirementsCapLeftOut, subdirRequirementsListing,
} from './python-env.js';

const FX = (n: string) => readFileSync(path.join(__dirname, '__fixtures__', n), 'utf8');

function dir(files: Record<string, string>): string {
  const d = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-pyenv-owner-')));
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, f)), { recursive: true });
    writeFileSync(path.join(d, f), text);
  }
  return d;
}

describe('decision 2: the project\'s own test-run extras', () => {
  it('default: the P item, byte for byte as before (negative control)', () => {
    const d = dir({ 'pyproject.toml': '[project]\nname = "c"\n' });
    expect(planTestInstall(d)).toEqual([{ kind: 'project-with-test-extras', path: '.' }]);
    expect(pythonEnvArgs('/tmp/r', planTestInstall(d))).toEqual(['/tmp/r', 'P', '.', '--']);
    expect(planTestInstall(d, { extras: ['dev'] })).toEqual([{ kind: 'project-with-test-extras', path: '.' }]);
  });

  it('a project that names server: the X item carries the defaults and server as one word', () => {
    const d = dir({ 'pyproject.toml': '[project]\nname = "c"\n' });
    const items = planTestInstall(d, { extras: ['server'] });
    expect(items).toEqual([{ kind: 'project-with-test-extras', path: '.', extras: ['test', 'tests', 'testing', 'dev', 'server'] }]);
    expect(pythonEnvArgs('/tmp/r', items)).toEqual(['/tmp/r', 'X', '.', 'test,tests,testing,dev,server', '--']);
    expect(installedNote(items)).toBe('-e .[test,tests,testing,dev,server]');
  });

  it('an invalid name is refused before any shell text is made', () => {
    const d = dir({ 'pyproject.toml': '[project]\nname = "c"\n' });
    expect(() => planTestInstall(d, { extras: ['server]"; touch PWNED; "'] })).toThrow(/PEP 508/);
    expect(() => pythonEnvArgs('/tmp/r', [{ kind: 'project-with-test-extras', path: '.', extras: ['ok', 'x y'] }])).toThrow(/PEP 508/);
  });

  it('run for real with a stand-in python3: pip gets .[test,tests,testing,dev,server], and a failure records it', () => {
    const work = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-pyenv-x-')));
    const out = path.join(work, 'out'); mkdirSync(out);
    const home = path.join(work, 'home'); mkdirSync(home);
    const proj = path.join(work, 'proj'); mkdirSync(proj);
    const bin = path.join(work, 'bin'); mkdirSync(bin);
    const log = path.join(work, 'calls.log');
    const stub = `#!/bin/sh\nprintf '%s|' "$(pwd)" "$@" >> ${shellQuote(log)}; echo >> ${shellQuote(log)}\n`
      + 'if [ "$2" = venv ]; then mkdir -p "$4/bin"; cp "$0" "$4/bin/python3"; exit 0; fi\n'
      + 'case "$*" in *server*) exit 1;; esac\nexit 0\n';
    writeFileSync(path.join(bin, 'python3'), stub); chmodSync(path.join(bin, 'python3'), 0o755);
    const cmd = pythonEnvCommand({ systemSite: true }, out,
      [{ kind: 'project-with-test-extras', path: '.', extras: ['test', 'tests', 'testing', 'dev', 'server'] }, { kind: 'requirements', path: './after.txt' }],
      'true');
    writeFileSync(path.join(proj, 'after.txt'), 'x\n');
    const r = spawnSync('/bin/sh', ['-c', cmd], { cwd: proj, env: { PATH: `${bin}:/usr/bin:/bin`, HOME: home }, encoding: 'utf8' });
    expect(r.status).toBe(0);
    const calls = readFileSync(log, 'utf8').trim().split('\n');
    expect(calls[1]).toBe(`${proj}|-m|pip|install|-e|.[test,tests,testing,dev,server]|`);
    // The three-word X item is consumed whole: the next item still runs.
    expect(calls[2]).toBe(`${proj}|-m|pip|install|-r|after.txt|`);
    expect(readFileSync(path.join(out, 'pyenv.failed'), 'utf8')).toBe('pip install -e .[test,tests,testing,dev,server]\n');
  });
});

describe('decision 5: requirements.txt one directory down', () => {
  it('measured layout (bulletproof-markdown-for-agents): root requirements-dev.txt and app/requirements.txt are both installed, root first', () => {
    const d = dir({ 'requirements-dev.txt': 'pytest\nrespx\n', 'app/requirements.txt': 'fastapi\n', 'app/main.py': '' });
    expect(planTestInstall(d)).toEqual([
      { kind: 'requirements', path: './requirements-dev.txt' },
      { kind: 'requirements', path: './app/requirements.txt' },
    ]);
    expect(installedNote(planTestInstall(d))).toBe('-r ./requirements-dev.txt, -r ./app/requirements.txt');
  });

  it('a root requirements.txt: nothing below is read (negative control)', () => {
    const d = dir({ 'requirements.txt': 'fastapi\n', 'app/requirements.txt': 'httpx\n' });
    expect(subdirRequirementsListing(d)).toEqual({ files: [], omitted: [] });
    expect(planTestInstall(d)).toEqual([{ kind: 'requirements', path: './requirements.txt' }]);
  });

  it('exactly one level: a deeper requirements.txt, hidden directories, installed packages and requirements/ are not read', () => {
    const d = dir({
      'a/b/requirements.txt': 'x\n', '.github/requirements.txt': 'x\n', 'node_modules/requirements.txt': 'x\n',
      'venv/requirements.txt': 'x\n', 'requirements/requirements.txt': 'x\n', 'svc/requirements.txt': 'x\n', 'svc/requirements-dev.txt': 'x\n',
    });
    expect(subdirRequirementsListing(d).files).toEqual(['svc/requirements.txt']);
    // requirements/requirements.txt is installed once, as the root's own requirements/ listing.
    expect(planTestInstall(d).map((i) => i.path)).toEqual(['./requirements/requirements.txt', './svc/requirements.txt']);
  });

  it('never through a symbolic link: a linked directory or a linked requirements.txt is not used', () => {
    const outside = dir({ 'requirements.txt': 'evil\n' });
    const d = dir({ 'real/requirements.txt': 'ok\n', 'other/placeholder': '' });
    symlinkSync(outside, path.join(d, 'linked-dir'));
    symlinkSync(path.join(outside, 'requirements.txt'), path.join(d, 'other', 'requirements.txt'));
    expect(subdirRequirementsListing(d).files).toEqual(['real/requirements.txt']);
  });

  it(`deterministic order and a cap of ${MAX_SUBDIR_REQUIREMENTS_FILES}; the rest is listed as left out`, () => {
    // Distinct names even on a case-insensitive file system; code-point order puts Q before a.
    const names = ['b', 'Q', 'a', 'z', 'y', 'x', 'w', 'v', 'u', 't'];
    const d = dir(Object.fromEntries(names.map((n) => [`${n}/requirements.txt`, 'x\n'])));
    const l = subdirRequirementsListing(d);
    expect(l.files).toEqual(['Q', 'a', 'b', 't', 'u', 'v', 'w', 'x'].map((n) => `${n}/requirements.txt`));
    expect(l.omitted).toEqual(['y/requirements.txt', 'z/requirements.txt']);
    expect(subdirRequirementsCapLeftOut('pytest', d, 'e')).toMatchObject({ rule: 'pytest.subdir-requirements-cap', count: 2, unit: 'files', examples: l.omitted });
    expect(subdirRequirementsCapLeftOut('pytest', dir({ 'a/requirements.txt': 'x\n' }), 'e')).toBeNull();
  });

  it('run for real: the subdirectory file is installed from its own directory, like a root file', () => {
    const work = realpathSync(mkdtempSync(path.join(tmpdir(), 'ch-pyenv-sub-')));
    const out = path.join(work, 'out'); mkdirSync(out);
    const home = path.join(work, 'home'); mkdirSync(home);
    const proj = path.join(work, 'proj'); mkdirSync(path.join(proj, 'app'), { recursive: true });
    writeFileSync(path.join(proj, 'app', 'requirements.txt'), 'fastapi\n');
    const bin = path.join(work, 'bin'); mkdirSync(bin);
    const log = path.join(work, 'calls.log');
    writeFileSync(path.join(bin, 'python3'), `#!/bin/sh\nprintf '%s|' "$(pwd)" "$@" >> ${shellQuote(log)}; echo >> ${shellQuote(log)}\n`
      + 'if [ "$2" = venv ]; then mkdir -p "$4/bin"; cp "$0" "$4/bin/python3"; fi\nexit 0\n');
    chmodSync(path.join(bin, 'python3'), 0o755);
    const r = spawnSync('/bin/sh', ['-c', pythonEnvCommand({ systemSite: true }, out, planTestInstall(proj), 'true')],
      { cwd: proj, env: { PATH: `${bin}:/usr/bin:/bin`, HOME: home }, encoding: 'utf8' });
    expect(r.status).toBe(0);
    expect(readFileSync(log, 'utf8').trim().split('\n')[1]).toBe(`${path.join(proj, 'app')}|-m|pip|install|-r|requirements.txt|`);
  });
});

describe('decision 4: pip found no build for this image', () => {
  it('the recorded onnxruntime case: named, with the cause; still a failed scanner', async () => {
    const out = dir({ 'pyenv.failed': 'pip install -r ./requirements.txt\n', 'pyenv.log': FX('python-env/pip-no-musl-build.log') });
    const env = await readPythonEnvOutcome(out);
    expect(env.noBuild).toEqual(['onnxruntime']);
    const r = pythonInstallFailedResult('pytest', 'its tests were NOT run', env, Date.now());
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.error).toContain('so its tests were NOT run. No build of onnxruntime exists for this image (Alpine/musl): pip found no version it can install here ("from versions: none")');
    expect(r.error).toContain('pip reported: ERROR: Cannot install qdrant-client');
  });

  it('negative controls: an index pip could not reach (measured: install-fails), and a build that failed, say nothing about the image', async () => {
    expect(noBuildForImage(FX('mutmut3/install-fails/pyenv.log'))).toBeNull();
    expect(noBuildForImage(FX('python-env/pip-setup-py-fails.log'))).toBeNull();
    const out = dir({ 'pyenv.failed': 'pip install -r ./requirements.txt\n', 'pyenv.log': FX('mutmut3/install-fails/pyenv.log') });
    const r = pythonInstallFailedResult('pytest', 'its tests were NOT run', await readPythonEnvOutcome(out), Date.now());
    expect(r.error).not.toContain('Alpine/musl');
    expect(r.error).toContain('ERROR: No matching distribution found for fastapi==0.115.6');
  });

  it('several packages, each named once; the names are scrubbed like the rest of the message', () => {
    const log = 'ERROR: Could not find a version that satisfies the requirement onnxruntime>=1.14 (from fastembed) (from versions: none)\n'
      + 'ERROR: Could not find a version that satisfies the requirement onnxruntime>=1.14 (from versions: none)\n'
      + 'ERROR: Could not find a version that satisfies the requirement tensorflow-io==0.37 (from versions: none)\n';
    expect(noBuildForImage(log)).toEqual(['onnxruntime', 'tensorflow-io']);
    const r = pythonInstallFailedResult('mutmut', 'mutation testing did NOT run', { failed: ['pip install -r ./r.txt'], pipErrors: 'x', noBuild: ['onnxruntime', 'tensorflow-io'] }, Date.now());
    expect(r.error).toContain('No build of onnxruntime, tensorflow-io exists for this image (Alpine/musl)');
  });
});
