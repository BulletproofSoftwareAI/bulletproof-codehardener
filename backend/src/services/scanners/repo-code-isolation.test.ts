/**
 * FAIL CLOSED (repo-code-isolation.ts, repo-code.ts): with the operator's opt-in set,
 * repository code runs only when the repo-runner holds a session for the scan. In
 * every other state the scanners skip with `repo_code_isolation_unavailable`; nothing
 * treats the opt-in alone as permission.
 *
 * The test runner is the one place where the runner is not required (adapter tests
 * drive fake tools); these tests turn the requirement on, as it is in an image.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import {
  enforceRepoCodeIsolationForTest, prepareRepoCodeIsolation, releaseRepoCodeIsolation, repoCodeIsolationReady, repoCodeIsolationRequired,
  repoCodeIsolationState, repoCodeSessionId, sessionIdOf, setRepoCodeIsolationStateForTest, REPO_CODE_ISOLATION_SKIP_TEXT,
} from './repo-code-isolation.js';
import { REPO_CODE_OPT_IN, REPO_CODE_SCANNERS, repoCodeAllowed, repoCodeGate, repoCodeOptedIn, repoCodeSkip, type RepoCodeScanner } from './repo-code.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { RUNNER_ADDR_ENV, RUNNER_KEY_FILE_ENV } from '../../repo-runner/client.js';
import { FrameReader, agentHandshake, parseKey, readJson, sendJson } from '../../repo-runner/wire.js';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { claimRepoCodeScratch, claimedRepoCodeScratch } from './repo-code-scratch.js';

const REPO = path.join(__dirname, '..', '..', '..', '..');
const KEY_HEX = '5a'.repeat(32);
const classOf = (skipReason: string | undefined) =>
  classifyScannerEntry({ scanner: 'jest', success: true, skipped: true, skipReason } as never).classification;

let saved: string | undefined;
beforeEach(() => { saved = process.env[REPO_CODE_OPT_IN]; process.env[REPO_CODE_OPT_IN] = '1'; enforceRepoCodeIsolationForTest(true); });
afterEach(() => {
  enforceRepoCodeIsolationForTest(false);
  if (saved === undefined) delete process.env[REPO_CODE_OPT_IN]; else process.env[REPO_CODE_OPT_IN] = saved;
});

/** A stand-in runner that completes the handshake and answers `open` and `close` as told. */
async function fakeRunner(answer: Record<string, unknown>): Promise<{ env: NodeJS.ProcessEnv; requests: Array<Record<string, unknown>>; stop(): Promise<void> }> {
  const dir = mkdtempSync(path.join(tmpdir(), 'iso-test-'));
  writeFileSync(path.join(dir, 'key'), `${KEY_HEX}\n`);
  const requests: Array<Record<string, unknown>> = [];
  const server = net.createServer((sock) => {
    sock.on('error', () => undefined);
    void (async () => {
      const r = new FrameReader(sock);
      await agentHandshake(r, sock, parseKey(KEY_HEX));
      for (;;) {
        const m = await readJson(r);
        if (m === null) return;
        requests.push(m);
        await sendJson(sock, m.op === 'close' ? { closed: true } : answer);
      }
    })().catch(() => undefined).finally(() => sock.destroy());
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  return {
    env: { [RUNNER_ADDR_ENV]: `127.0.0.1:${(server.address() as AddressInfo).port}`, [RUNNER_KEY_FILE_ENV]: path.join(dir, 'key') },
    requests,
    stop: async () => { await new Promise<void>((r) => server.close(() => r())); rmSync(dir, { recursive: true, force: true }); },
  };
}

describe('the opt-in alone runs nothing', () => {
  it('outside a scan (no session asked for) repository code is not allowed, and every scanner skips with the isolation reason', () => {
    expect(repoCodeIsolationRequired()).toBe(true);
    expect(repoCodeOptedIn()).toBe(true);
    expect(repoCodeIsolationState()).toEqual({ status: 'unknown' });
    expect(repoCodeIsolationReady()).toBe(false);
    expect(repoCodeAllowed()).toBe(false);
    for (const scanner of Object.keys(REPO_CODE_SCANNERS) as RepoCodeScanner[]) {
      const r = repoCodeGate(scanner, Date.now());
      expect(r, scanner).not.toBeNull();
      expect(r).toMatchObject({ scanner, success: true, skipped: true, skipReason: 'repo_code_isolation_unavailable', findings: [] });
    }
  });

  it('the skip is loud: a coverage gap, the cause, the command that starts the runner, and never "in the scanner"', () => {
    setRepoCodeIsolationStateForTest({ status: 'unavailable', scanId: 's1', reason: 'the repo-runner at repo-runner:7020 does not answer (ECONNREFUSED)' });
    const r = repoCodeSkip('jest', Date.now());
    expect(r.skipReason).toBe('repo_code_isolation_unavailable');
    expect(classOf(r.skipReason)).toBe('gap');
    expect(r.skipHint).toContain(REPO_CODE_ISOLATION_SKIP_TEXT);
    expect(r.skipHint).toContain('does not answer (ECONNREFUSED)');
    expect(r.skipHint).toContain('docker compose --profile repo-code up -d');
    expect(r.skipHint).toMatch(/never runs inside the scanner container/);
    expect(r.rawOutput).toContain('jest NOT RUN');
  });

  it('without the opt-in the reason stays the opt-in one, whatever the runner\'s state', () => {
    delete process.env[REPO_CODE_OPT_IN];
    setRepoCodeIsolationStateForTest({ status: 'ready', scanId: 's1' });
    expect(repoCodeAllowed()).toBe(false);
    expect(repoCodeGate('jest', Date.now())?.skipReason).toBe('repo_code_not_opted_in');
  });

  it('a ready session for the scan is the only state that lets a scanner through', () => {
    setRepoCodeIsolationStateForTest({ status: 'ready', scanId: 'scan/1' });
    expect(repoCodeAllowed()).toBe(true);
    expect(repoCodeGate('jest', Date.now())).toBeNull();
    expect(repoCodeSessionId()).toBe('scan/1');
    expect(sessionIdOf('scan/1 x')).toBe('scan_1_x');
  });
});

describe('asking the runner for a session', () => {
  it('no runner configured: unavailable, with the variable named', async () => {
    const s = await prepareRepoCodeIsolation('s1', {});
    expect(s).toMatchObject({ status: 'unavailable', scanId: 's1' });
    expect(s.status === 'unavailable' && s.reason).toMatch(/no repo-runner is configured \(REPO_CODE_RUNNER_ADDR is not set\)/);
    expect(repoCodeAllowed()).toBe(false);
  });

  it('configured but the key file is not there (the runner never started): unavailable', async () => {
    const s = await prepareRepoCodeIsolation('s1', { [RUNNER_ADDR_ENV]: 'repo-runner:7020', [RUNNER_KEY_FILE_ENV]: '/nonexistent/repo-runner/key' });
    expect(s.status === 'unavailable' && s.reason).toMatch(/channel key is not at .* \(the repo-runner has not started\)/);
  });

  it('nothing listens at the address: unavailable', async () => {
    const f = await fakeRunner({ state: 'ready' });
    await f.stop();
    const dir = mkdtempSync(path.join(tmpdir(), 'iso-test-'));
    writeFileSync(path.join(dir, 'key'), KEY_HEX);
    const s = await prepareRepoCodeIsolation('s1', { ...f.env, [RUNNER_KEY_FILE_ENV]: path.join(dir, 'key') });
    rmSync(dir, { recursive: true, force: true });
    expect(s.status === 'unavailable' && s.reason).toMatch(/does not answer/);
    expect(repoCodeGate('pytest', Date.now())?.skipReason).toBe('repo_code_isolation_unavailable');
  });

  it('the runner is busy with another scan, or refuses: unavailable, in its words', async () => {
    const busy = await fakeRunner({ state: 'busy' });
    expect(await prepareRepoCodeIsolation('s1', busy.env)).toMatchObject({ status: 'unavailable', reason: 'the repo-runner is busy with a step of another scan' });
    await busy.stop();
    const refuses = await fakeRunner({ error: 'the target could not be unpacked: no space left' });
    const s = await prepareRepoCodeIsolation('s1', refuses.env);
    expect(s.status === 'unavailable' && s.reason).toMatch(/refused: the target could not be unpacked/);
    await refuses.stop();
    expect(repoCodeAllowed()).toBe(false);
  });

  it('a session: ready for that scan; released at its end, after which nothing is allowed again', async () => {
    const f = await fakeRunner({ state: 'ready' });
    expect(await prepareRepoCodeIsolation('scan-7', f.env)).toEqual({ status: 'ready', scanId: 'scan-7' });
    expect(repoCodeAllowed()).toBe(true);
    await releaseRepoCodeIsolation('scan-7', f.env);
    expect(f.requests.map((m) => [m.op, m.session])).toEqual([['open', 'scan-7'], ['close', 'scan-7']]);
    expect(repoCodeIsolationState()).toEqual({ status: 'unknown' });
    expect(repoCodeAllowed()).toBe(false);
    await f.stop();
  });

  it('no scratch claim outlives a scan: the session\'s start and its end both forget them', async () => {
    const f = await fakeRunner({ state: 'ready' });
    claimRepoCodeScratch('jest', path.join(tmpdir(), 'jest-report-earlier-scan'));
    await prepareRepoCodeIsolation('scan-8', f.env);
    expect(claimedRepoCodeScratch('jest')).toEqual([]);
    claimRepoCodeScratch('jest', path.join(tmpdir(), 'jest-report-scan-8'));
    await releaseRepoCodeIsolation('scan-8', f.env);
    expect(claimedRepoCodeScratch('jest')).toEqual([]);
    await f.stop();
  });
});

describe('the new skip reason is registered wherever the old one is', () => {
  const read = (...p: string[]) => readFileSync(path.join(REPO, ...p), 'utf8');
  it('backend type, quality score (a gap), OpenAPI, dashboard type and dashboard label', () => {
    expect(read('backend', 'src', 'types', 'index.ts')).toContain("'repo_code_isolation_unavailable'");
    expect(classOf('repo_code_isolation_unavailable')).toBe('gap');
    // An unknown reason is a gap too (fail closed), so also: it is NAMED in the gap table.
    expect(read('backend', 'src', 'services', 'assurance', 'quality-score.ts')).toMatch(/^ {2}'repo_code_isolation_unavailable',/m);
    expect(read('backend', 'openapi.yaml')).toMatch(/^ {8}- repo_code_isolation_unavailable$/m);
    expect(read('dashboard', 'src', 'types', 'skip-reason.ts')).toContain("| 'repo_code_isolation_unavailable'");
    const entry = /repo_code_isolation_unavailable: \{[\s\S]*?\n {2}\},/.exec(read('dashboard', 'src', 'app', 'scans', '[id]', 'page.tsx'))?.[0] ?? '';
    expect(entry).toContain(REPO_CODE_ISOLATION_SKIP_TEXT);
    expect(entry).toMatch(/kind: 'gap'/);
    expect(entry).toContain('docker compose --profile repo-code up -d');
  });
});
