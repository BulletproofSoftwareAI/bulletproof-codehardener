/**
 * REQ-SB-SEC-020 — the uid-0 clause. The one condition of four with no test.
 *
 * ── WHERE THE CONTROL ACTUALLY LIVES ───────────────────────────────────────────────
 * Not `container-isolation.ts` (which has no uid/user logic at all — its only nearby
 * line is the `/tmp` tmpfs mount) and not the `USER scanner` directive in
 * `Dockerfile.scanner:617` (that is the CONTAINER's identity, a different control on a
 * different process). SEC-020 governs the HOST BRIDGE, which never runs in a container:
 *
 *   scripts/claude-bridge.mjs:483-485   assertSafeExecutionContext()
 *     if (typeof process.getuid === 'function' && process.getuid() === 0) {
 *       refuse('running as root (uid 0). …');
 *     }
 *
 * It is a RUNTIME startup check. `refuse()` writes
 * `claude-bridge: REFUSING TO START — <why>` to stderr and exits 1, and
 * `assertSafeExecutionContext()` is the FIRST top-level statement in the module, so
 * nothing else can fail ahead of it.
 *
 * The BRD row (docs/BRD-scanner-blindness.md:596) demands "test per condition". The
 * other three conditions are covered in `claude-bridge.security.test.ts`:
 *   :2118  under sudo
 *   :2135  LOCAL_CODE_DIR itself contains .ssh
 *   :2157  non-vacuity — a clean LOCAL_CODE_DIR starts normally
 *   :2179  $HOME inside LOCAL_CODE_DIR
 * This file adds the fourth and does not duplicate those.
 *
 * ── HOW YOU TEST A ROOT REFUSAL WITHOUT ROOT ───────────────────────────────────────
 * A loader shim, written to a temp dir by this test, sets `process.getuid` and then
 * imports the bridge. The bridge itself is byte-for-byte unmodified and its REAL guard
 * runs against the substituted value.
 *
 * This is deliberately NOT the thing `docs/analysis/inc-n-overnight-extension-2026-08-15.md:29`
 * (W7.4) rules out. That forbids "a fake-uid env override in a security guard" — i.e.
 * teaching production code to read an environment variable and believe it, which ships
 * a bypass to every operator. Here nothing under `scripts/` changes; the substitution
 * exists only inside a process this test spawns, and it cannot be reached by anything
 * an operator or an attacker runs.
 *
 * ── WHAT THIS DOES NOT PROVE (recorded limitation) ─────────────────────────────────
 * That the guard fires under a process whose ACTUAL kernel uid is 0. Proving that needs
 * root, and a suite that must be run as root to be green is a suite nobody runs. What is
 * proven is the whole guard as written — its predicate, that it fires before the socket
 * binds, and the exact operator-facing message — with only the uid value substituted.
 * The mutation record for this file (neuter :483 → both arms of the refusal go red →
 * restore) is what rules out the arm passing for an unrelated reason.
 */
import { describe, it, expect } from 'vitest';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const BRIDGE = path.resolve(__dirname, '../../../../scripts/claude-bridge.mjs');
const BEHAVIOUR_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-behaviour-stub.mjs');

/**
 * Ports nothing else owns. 7010 is the operator's real bridge.
 * `claude-bridge.security.test.ts` runs in the same vitest invocation — vitest forks
 * workers and runs FILES in parallel, so its ports are live at the same time as these.
 * It owns 7011-7014 AND the 100-wide bands 7200-7299, 7300-7399, 7400-7499, 7500-7599
 * and 7600-7699, each allocated by a `nextPort++` counter that walks upward from its
 * base. This file therefore sits on its own band well clear of all of them: 7810-7811.
 * An earlier version of this comment listed only 7011-7014, which is how these two
 * landed at 7061/7062 inside a band the security suite was already walking through.
 */
const PORT_REFUSE = 7810;
const PORT_ALLOW = 7811;

const sleep = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms); });

/**
 * The loader shim. Written at runtime rather than committed as a fixture so there is no
 * standing file in the tree that makes the bridge believe a uid it was not given.
 */
function writeUidShim(dir: string): string {
  const shim = path.join(dir, 'uid-shim.mjs');
  writeFileSync(
    shim,
    [
      "import { pathToFileURL } from 'node:url';",
      '// Substitute the uid the real guard will read, then hand control to the real',
      '// bridge. The bridge is imported, not re-implemented: every line of',
      '// assertSafeExecutionContext() that runs here is the shipped line.',
      'const fake = Number(process.env.SHIM_FAKE_UID);',
      'process.getuid = () => fake;',
      'await import(pathToFileURL(process.env.SHIM_BRIDGE_PATH).href);',
      '',
    ].join('\n'),
    { mode: 0o600 },
  );
  return shim;
}

interface Started {
  /** Exit code, or null if the process was still alive when the deadline passed. */
  code: number | null;
  /** Everything the process wrote to stderr up to that point. */
  stderr: () => string;
  /** SIGKILL. The bridge installs no signal handler (CISO F-3, out of scope here). */
  stop: () => void;
}

/**
 * Spawn the bridge through the shim and wait for it to either die or prove it is alive.
 *
 * Every guard OTHER than the uid one is disarmed in the child environment — `SUDO_*`
 * and `LOCAL_CODE_DIR` are removed — so a refusal cannot be attributed to the wrong
 * clause. The stderr assertion at the call site is the second, stronger attribution:
 * exit code 1 alone is what all four conditions produce.
 */
async function startThroughShim(fakeUid: number, port: number, waitMs: number): Promise<Started> {
  const root = mkdtempSync(path.join(tmpdir(), 'sec020-uid-'));
  const shim = writeUidShim(root);

  const env: NodeJS.ProcessEnv = {
    ...process.env,
    SHIM_BRIDGE_PATH: BRIDGE,
    SHIM_FAKE_UID: String(fakeUid),
    CLAUDE_BRIDGE_PORT: String(port),
    CLAUDE_BRIDGE_TOKEN: 'test-token-sec020-uid0',
    CLAUDE_BRIDGE_HMAC_KEY: 'test-hmac-key-sec020-uid0',
    CLAUDE_BRIDGE_TOKEN_FILE: path.join(root, 'token'),
    CLAUDE_BRIDGE_MCP_CONFIG: path.join(root, 'empty-mcp.json'),
    // Never the operator's ~/.claude-bridge: the TOFU version pin lives there, and a
    // stub's version string written into the real pin file takes the live bridge down
    // on its next restart. Measured — see claude-bridge.security.test.ts:212-224.
    CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'audit-')),
    CLAUDE_BIN: BEHAVIOUR_STUB,
  };
  delete env.SUDO_USER;
  delete env.SUDO_UID;
  delete env.LOCAL_CODE_DIR;

  const proc = spawn(process.execPath, [shim], { cwd: root, env, stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  proc.stderr?.setEncoding('utf8');
  proc.stderr?.on('data', (chunk: string) => { stderr += chunk; });

  // Deliberately does NOT kill on the way out: the non-vacuity arm has to keep probing a
  // LIVE process after this resolves. Every caller stops it in its own `finally`.
  const code: number | null = await new Promise((resolve) => {
    proc.on('exit', (c) => resolve(c));
    setTimeout(() => resolve(null), waitMs);
  });
  return { code, stderr: () => stderr, stop: () => { proc.kill('SIGKILL'); } };
}

describe('REQ-SB-SEC-020 — the runner refuses to start as uid 0', () => {
  it('the guard under test is the shipped one, at the source location this file claims', () => {
    // Cheap anchor. If the guard is MOVED rather than deleted, the behavioural arms
    // below still pass and would keep passing against a relocated control — which is
    // fine — but this keeps the file's own docstring honest about where to look.
    const src = readFileSync(BRIDGE, 'utf8');
    expect(src, 'the uid-0 predicate is gone from claude-bridge.mjs').toMatch(
      /process\.getuid\(\)\s*===\s*0/,
    );
    // And it must be reached before anything can bind a socket. `assertSafeExecutionContext()`
    // is invoked at top level, ahead of the token load, the version probe and `listen`.
    const guardCall = src.indexOf('\nassertSafeExecutionContext();');
    const listen = src.indexOf('server.listen(');
    expect(guardCall, 'assertSafeExecutionContext() is no longer called at top level').toBeGreaterThan(0);
    expect(guardCall, 'the startup guard now runs AFTER the server binds').toBeLessThan(listen);
  });

  it('uid 0: refuses to start, names root in the refusal, and never binds the port', async () => {
    const started = await startThroughShim(0, PORT_REFUSE, 15_000);
    try {
      expect(started.code, 'the bridge STARTED as uid 0 — a compromise of `claude` would own the machine').toBe(1);

      // Attribution. Exit 1 is what all four SEC-020 conditions produce, so the arm is
      // only about the uid clause if the operator-facing message is the uid one.
      const err = started.stderr();
      expect(err, 'the bridge exited 1 but not for a SEC-020 reason').toContain('REFUSING TO START');
      expect(err.toLowerCase(), `the refusal does not name root/uid 0:\n${err}`).toMatch(/uid 0|as root/);

      // The refusal is a STARTUP refusal, not a per-request one: there must be nothing
      // listening to send a request to.
      await expect(fetch(`http://127.0.0.1:${PORT_REFUSE}/health`)).rejects.toBeDefined();
    } finally { started.stop(); }
  }, 60_000);

  it('a non-root uid starts normally — the guard is not an unconditional refusal', async () => {
    // Non-vacuity, and the control for the shim itself: without this arm, the arm above
    // would pass just as well if the loader shim were what killed the process, or if the
    // bridge refused to start for any reason whatsoever.
    const started = await startThroughShim(1000, PORT_ALLOW, 6_000);
    try {
      expect(
        started.code,
        `the bridge refused to start as an ORDINARY uid — the guard is an uninstall. stderr:\n${started.stderr()}`,
      ).toBeNull();
      expect(started.stderr(), 'a non-root uid produced a SEC-020 refusal').not.toContain('REFUSING TO START');

      // Alive is not enough; it must have got all the way to serving. 401 counts — /health
      // sits behind auth and this bridge mints its own token file.
      let status = 0;
      const deadline = Date.now() + 20_000;
      while (Date.now() < deadline) {
        try {
          status = (await fetch(`http://127.0.0.1:${PORT_ALLOW}/health`)).status;
          if (status === 200 || status === 401) break;
        } catch { /* not listening yet */ }
        await sleep(200);
      }
      expect([200, 401], `bridge on ${PORT_ALLOW} never served /health as a non-root uid`).toContain(status);
    } finally { started.stop(); }
  }, 60_000);
});
