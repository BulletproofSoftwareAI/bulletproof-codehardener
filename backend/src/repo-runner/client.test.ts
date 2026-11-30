/**
 * What comes back from the repo-runner is UNTRUSTED (client.ts, runStep). The peer
 * here is a stand-in runner that holds the key and misbehaves after the step: the
 * runner's file helper runs as the same uid as repository code, so anything it sends
 * must be treated as written by that code.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, readFileSync, rmSync, existsSync, statSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { RunnerUnavailable, endpointFromEnv, parseStepSpec, runStep, RUNNER_ADDR_ENV, RUNNER_KEY_FILE_ENV, type RunnerEndpoint, type StepSpec } from './client.js';
import { FrameReader, WireError, agentHandshake, parseKey, readJson, sendJson, writeFrame, type Json } from './wire.js';

const KEY = parseKey('7c'.repeat(32));
type Entry = Json & { data?: Buffer };

let base: string;
let server: net.Server;
let ep: RunnerEndpoint;
let seen: Json[];
/** The paths of the archive entries the client sent before the step (its push roots). */
let pushed: string[];

/** A runner that accepts the step, "runs" it, then sends `entries` as the step's report files. */
async function runner(entries: Entry[], exit: Json = { t: 'exit', code: 0, signal: null }): Promise<void> {
  server = net.createServer((sock) => {
    sock.on('error', () => undefined);
    void (async () => {
      const r = new FrameReader(sock);
      await agentHandshake(r, sock, KEY);
      seen.push((await readJson(r))!);
      await sendJson(sock, { state: 'ready' });
      seen.push((await readJson(r))!);
      await sendJson(sock, { t: 'go' });
      for (;;) {
        const f = await r.next();
        if (f === null) break;
        if (f.type !== 'J') continue;
        const m = JSON.parse(f.payload.toString('utf8')) as Json;
        if (m.t === 'end') break;
        if (m.t === 'ent' && typeof m.p === 'string') pushed.push(m.p);
      }
      await writeFrame(sock, 'O', 'step output\n');
      await sendJson(sock, exit);
      for (const { data, ...e } of entries) {
        await sendJson(sock, { t: 'ent', ...e });
        if (data) await writeFrame(sock, 'A', data);
      }
      await sendJson(sock, { t: 'end' });
      await sendJson(sock, { t: 'done' });
    })().catch(() => undefined);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  ep = { host: '127.0.0.1', port: (server.address() as AddressInfo).port, key: KEY };
}

beforeEach(() => {
  base = realpathSync(mkdtempSync(path.join(tmpdir(), 'client-test-')));
  mkdirSync(path.join(base, 'target'));
  mkdirSync(path.join(base, 'tmp', 'jest-report-r1'), { recursive: true });
  mkdirSync(path.join(base, 'tmp', 'ch-home-h1'));
  seen = [];
  pushed = [];
});
afterEach(async () => {
  await new Promise<void>((r) => server.close(() => r()));
  rmSync(base, { recursive: true, force: true });
});

const report = () => path.join(base, 'tmp', 'jest-report-r1');
const target = () => path.join(base, 'target');
const spec = (over: Partial<StepSpec> = {}): StepSpec => ({
  session: 's1', argv: ['/bin/sh', '-c', `jest --outputFile=${report()}/results.json`], cwd: target(),
  env: { HOME: path.join(base, 'tmp', 'ch-home-h1') }, targetRoot: target(), tmpRoot: path.join(base, 'tmp'),
  targetOutputs: [path.join(target(), 'reports', 'mutation', 'mutation.json')],
  pushRoots: [path.join(base, 'tmp', 'ch-home-h1'), report()], pullRoots: [report()], ...over,
});
const io = () => ({ stdout: new PassThrough().resume() as PassThrough, stderr: new PassThrough().resume() as PassThrough });
const file = (p: string, text = 'x') => ({ k: 'f', p, m: 0o777, s: text.length, data: Buffer.from(text) });

describe('what the client asks for', () => {
  it('names the step\'s report directory to be brought back, its home only to be created, and the declared report paths', async () => {
    await runner([]);
    expect(await runStep(ep, spec(), io())).toEqual({ code: 0, signal: null });
    expect(seen[0]).toEqual({ op: 'open', session: 's1' });
    expect(seen[1]).toMatchObject({
      op: 'exec', session: 's1', cwd: target(),
      pushRoots: [path.join(base, 'tmp', 'ch-home-h1'), report()], pullRoots: [report()],
      targetOutputs: [path.join(target(), 'reports', 'mutation', 'mutation.json')],
    });
  });
});

describe('what the client accepts back', () => {
  it('a regular file in the step\'s report directory, and a declared report path of the target: written 0600', async () => {
    const declared = path.join(target(), 'reports', 'mutation', 'mutation.json');
    await runner([{ k: 'd', p: report(), m: 0o777 }, file(`${report()}/results.json`, '{"numFailedTests":0}'), file(declared, '{"files":{}}')], { t: 'exit', code: 1, signal: null });
    expect(await runStep(ep, spec(), io())).toEqual({ code: 1, signal: null });
    expect(readFileSync(`${report()}/results.json`, 'utf8')).toBe('{"numFailedTests":0}');
    expect(statSync(`${report()}/results.json`).mode & 0o7777).toBe(0o600);
    expect(readFileSync(declared, 'utf8')).toBe('{"files":{}}');
  });

  it('NOT a file anywhere else in the scan target: repository code cannot change what the other scanners read', async () => {
    writeFileSync(path.join(target(), 'package.json'), '{"name":"as-cloned"}');
    for (const p of [path.join(target(), 'package.json'), path.join(target(), 'src', 'planted.js'), path.join(target(), 'reports', 'mutation', 'other.json')]) {
      await runner([file(p, 'TAMPERED')]);
      const e = await runStep(ep, spec(), io()).then(() => null, (x: unknown) => x);
      expect(e, p).toBeInstanceOf(WireError);
      expect((e as WireError).code).toBe('path');
      await new Promise<void>((r) => server.close(() => r()));
    }
    await runner([]);
    expect(readFileSync(path.join(target(), 'package.json'), 'utf8')).toBe('{"name":"as-cloned"}');
    expect(existsSync(path.join(target(), 'src'))).toBe(false);
  });

  it('NOT a path outside the step\'s own directories: another scanner\'s report, the home, the scanner\'s files', async () => {
    const others = path.join(base, 'tmp', 'pytest-OTHER');
    mkdirSync(others);
    for (const p of [`${others}/results.json`, path.join(base, 'tmp', 'ch-home-h1', '.npmrc'), '/app/keys/signing.key', `${report()}/../pytest-OTHER/results.json`]) {
      await runner([file(p, 'INJECTED')]);
      const e = await runStep(ep, spec(), io()).then(() => null, (x: unknown) => x);
      expect(e, p).toBeInstanceOf(WireError);
      await new Promise<void>((r) => server.close(() => r()));
    }
    await runner([]);
    expect(existsSync(`${others}/results.json`)).toBe(false);
    expect(existsSync(path.join(base, 'tmp', 'ch-home-h1', '.npmrc'))).toBe(false);
  });

  it('NOT a symbolic link, and nothing through one the repository committed', async () => {
    await runner([{ k: 'l', p: `${report()}/results.json`, l: '/run/claude-bridge/token' }]);
    await expect(runStep(ep, spec(), io())).rejects.toBeInstanceOf(WireError);
    expect(existsSync(`${report()}/results.json`)).toBe(false);
    await new Promise<void>((r) => server.close(() => r()));

    // The repository committed `reports` as a link to a directory the scanner can write.
    const keys = path.join(base, 'app-keys');
    mkdirSync(path.join(keys, 'mutation'), { recursive: true });
    symlinkSync(keys, path.join(target(), 'reports'));
    await runner([file(path.join(target(), 'reports', 'mutation', 'mutation.json'), 'OVERWRITE')]);
    await expect(runStep(ep, spec(), io())).rejects.toBeInstanceOf(WireError);
    expect(existsSync(path.join(keys, 'mutation', 'mutation.json'))).toBe(false);
  });

  it('a runner that reports failure, or hangs up, is a failed step, never a quiet success', async () => {
    await runner([], { error: 'the session ended during the step' });
    await expect(runStep(ep, spec(), io())).rejects.toBeInstanceOf(RunnerUnavailable);
  });
});

describe('the scratch roots come from the specification, never from the step\'s text', () => {
  // The step's text can carry names the scanned repository chose (a file name, an earlier step's output).
  const victim = () => path.join(base, 'tmp', 'victim-dir');
  const named = (over: Partial<StepSpec> = {}) => spec({ argv: ['/bin/sh', '-c', `jest --outputFile=${report()}/results.json -- ${victim()}/x`], env: { HOME: path.join(base, 'tmp', 'ch-home-h1'), OUT: `${victim()}/y` }, ...over });

  it('a directory the step names but the specification does not list is not sent', async () => {
    mkdirSync(victim());
    writeFileSync(path.join(victim(), 'secret.txt'), 'SCANNER-SENTINEL');
    writeFileSync(path.join(report(), 'seed'), 'ok');
    await runner([]);
    await runStep(ep, named(), io());
    expect(seen[1]).toMatchObject({ pushRoots: [path.join(base, 'tmp', 'ch-home-h1'), report()], pullRoots: [report()] });
    expect(pushed).toContain(path.join(report(), 'seed'));
    expect(pushed.filter((p) => p.startsWith(victim()))).toEqual([]);
  });

  it('a file returned under such a directory is refused and not written', async () => {
    await runner([file(path.join(victim(), 'planted.js'), 'module.exports = 1337;')]);
    const e = await runStep(ep, named(), io()).then(() => null, (x: unknown) => x);
    expect(e).toBeInstanceOf(WireError);
    expect((e as WireError).code).toBe('path');
    expect(existsSync(victim())).toBe(false);
  });

  it('a specification without the roots is not run (runStep checks it as client-main does)', async () => {
    await runner([]);
    const bare: Record<string, unknown> = { ...spec() };
    delete bare.pushRoots;
    delete bare.pullRoots;
    await expect(runStep(ep, bare as unknown as StepSpec, io())).rejects.toBeInstanceOf(WireError);
    expect(seen).toEqual([]);
  });
});

describe('configuration', () => {
  it('no address, a bad address or no key file: unavailable, with a reason; a step specification is checked', () => {
    expect(() => endpointFromEnv({})).toThrow(/REPO_CODE_RUNNER_ADDR is not set/);
    expect(() => endpointFromEnv({ [RUNNER_ADDR_ENV]: 'http://x:1', [RUNNER_KEY_FILE_ENV]: '/x' })).toThrow(/not host:port/);
    expect(() => endpointFromEnv({ [RUNNER_ADDR_ENV]: 'repo-runner:7020', [RUNNER_KEY_FILE_ENV]: path.join(base, 'absent') })).toThrow(RunnerUnavailable);
    writeFileSync(path.join(base, 'k'), 'not a key');
    expect(() => endpointFromEnv({ [RUNNER_ADDR_ENV]: 'repo-runner:7020', [RUNNER_KEY_FILE_ENV]: path.join(base, 'k') })).toThrow(/is not a channel key/);
    server = net.createServer();
    expect(() => parseStepSpec({ ...spec(), targetOutputs: ['/etc/passwd'] })).toThrow(WireError);
    expect(() => parseStepSpec({ ...spec(), argv: [] })).toThrow(WireError);
    // A scratch root is one level under tmpRoot, and every root brought back is also one sent.
    const tmp = path.join(base, 'tmp');
    for (const roots of [{ pushRoots: ['/etc'] }, { pushRoots: [tmp] }, { pushRoots: [path.join(tmp, 'a', 'b')] }, { pushRoots: [`${tmp}/a/../../etc`] },
      { pullRoots: ['/app/keys'], pushRoots: ['/app/keys'] }, { pushRoots: [report()], pullRoots: [path.join(tmp, 'pytest-OTHER')] },
      { pushRoots: undefined }, { pullRoots: undefined }, { pushRoots: [7] }]) {
      expect(() => parseStepSpec({ ...spec(), ...roots }), JSON.stringify(roots)).toThrow(WireError);
    }
    expect(parseStepSpec(JSON.parse(JSON.stringify(spec())))).toEqual(spec());
  });
});
