/**
 * socket: the command the adapter runs never stops at an input prompt, and output that is not an
 * issue report is a failed result, never a clean one.
 *
 * Measured 2026-12-19 in codehardener-scanner-extended:0.2.3 (socket CLI 1.14.0, `--network none`,
 * a placeholder API key, a project with one package.json, cwd /app, stdin an open pipe that is
 * never written, as execArgv leaves it):
 *  - `socket scan create --repo <dir> --format json` (the old argv): `--repo` is the repository
 *    NAME, so no TARGET was given, and the CLI printed "? No TARGET given. Do you want to use the
 *    current directory? (Use arrow keys)" on stdout and waited until `timeout 60` killed it (exit
 *    143). With stdin closed instead it ended in "Input error" (exit 2). `--format` is not an
 *    option of 1.14.0: with it the CLI printed nothing on stdout (exit 2);
 *  - `socket scan create <dir> --no-interactive --json`: exit 2 after 6 s, no prompt, stdout the
 *    JSON error `{"ok": false, "message": "Input error", ...}` (no org slug: offline, the org
 *    cannot be looked up). Absolute TARGETs outside the cwd are kept as given; the CLI's own file
 *    collection (`getPackageFilesForScan(['/tmp/p'], ..., { cwd: '/app' })`) listed the
 *    project's package.json files.
 * What a real report looks like with a working key was NOT measured (no network, no real token).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';

const state = vi.hoisted(() => ({
  calls: [] as Array<{ file: string; args: string[] }>,
  stdout: '',
  /** The exit status the double exits with (0: resolves). */
  status: 0,
  /** The run is stopped at its time limit, as execArgv rejects then. */
  timedOut: false,
  stdinEnded: 0,
}));

vi.mock('fs', async (orig) => {
  const real = await orig<typeof import('fs')>();
  return { ...real, existsSync: (p: string) => String(p) === '/scan-target/package.json' || real.existsSync(p) };
});

vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  execArgv: (_adapter: string, file: string, args: readonly string[]) => {
    state.calls.push({ file, args: [...args] });
    const run = (async () => {
      if (state.timedOut) throw Object.assign(new Error(`Command failed: ${file}`), { code: 143, killed: true, signal: 'SIGTERM', stdout: '', stderr: '' });
      if (state.status === 0) return { stdout: state.stdout, stderr: '' };
      throw Object.assign(new Error(`Command failed: ${file}`), { code: state.status, stdout: state.stdout, stderr: '' });
    })();
    return Object.assign(run, { child: { stdin: { end: () => { state.stdinEnded++; } } } });
  },
}));

import { runSocket } from './socket.js';

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'full', branch: 'main', scanners: [] } as unknown as ScanJobData;

/** What the old argv printed on stdout (CLI 1.14.0, above), escape sequences included. */
const PROMPT = '? No TARGET given. Do you want to use the current directory? (Use arrow keys)\n❯ Yes\n  No\nTarget the current directory\u001b[?25l\u001b[29G\n\u001b[?25h';
/** What the new argv printed on stdout offline (CLI 1.14.0, above). */
const INPUT_ERROR = JSON.stringify({
  ok: false,
  message: 'Input error',
  data: 'Please review the input requirements and try again\n\n  ✖ Org name by default setting, --org, or auto-discovered (missing)\n  ✔ At least one TARGET (e.g. `.` or `./package.json`)',
}, null, 2);

beforeEach(() => {
  state.calls.length = 0;
  state.stdout = '';
  state.status = 0;
  state.timedOut = false;
  state.stdinEnded = 0;
  // socket runs only with an API key set; a placeholder, the CLI is a test double.
  vi.stubEnv('SOCKET_API_KEY', 'EXAMPLE-placeholder');
});

describe('socket: the command', () => {
  it('names the scan target as the TARGET, asks no questions and asks for JSON', async () => {
    state.stdout = JSON.stringify({ issues: [] });
    await runSocket(job);
    expect(state.calls).toHaveLength(1);
    const { file, args } = state.calls[0];
    expect(file).toBe('socket');
    expect(args.slice(0, 2)).toEqual(['scan', 'create']);
    expect(args).toContain('/scan-target');
    // A positional TARGET, not the value of a flag (the old argv passed it as `--repo`'s value).
    const at = args.indexOf('/scan-target');
    expect(args[at - 1]?.startsWith('--') ?? false).toBe(false);
    expect(args).toContain('--no-interactive');
    expect(args).toContain('--json');
    expect(args).not.toContain('--format');
    expect(args).not.toContain('--repo');
  });

  it('gets no input: its stdin is closed', async () => {
    state.stdout = JSON.stringify({ issues: [] });
    await runSocket(job);
    expect(state.stdinEnded).toBe(1);
  });

  it('a run stopped at its time limit says so', async () => {
    state.timedOut = true;
    const r = await runSocket(job);
    expect(r.success).toBe(false);
    expect(r.error).toBe('The Socket CLI was stopped at its time limit of 120 s, so the dependencies were NOT analysed.');
  });
});

describe('socket: output that is not an issue report', () => {
  it.each([
    ['the interactive TARGET prompt', PROMPT],
    ['the --json input error', INPUT_ERROR],
  ])('%s (exit 2) is a failed result, not a clean scan', async (_name, stdout) => {
    state.stdout = stdout;
    state.status = 2;
    const r = await runSocket(job);
    expect(r.success).toBe(false);
    expect(r.skipped).toBeUndefined();
    expect(r.findings).toEqual([]);
    expect(r.error).toMatch(/Socket printed no issue report, so the dependencies were NOT analysed/);
  });
});
