/**
 * ─── REQ-SB-SEC-028 (Tier-C) — ONE REPRESENTATIVE SCANNER, END TO END ────────
 *
 * `utils/logger.error-serializer.test.ts` arms the chokepoint in isolation. This
 * file proves the leak is actually CLOSED AT A REAL CALL SITE — unmodified scanner
 * source, a real exec-style rejection (execArgv's, which keeps promisify(exec)'s
 * shape), the production logger options — so
 * that the unit arm cannot pass while the ~80 sites it is supposed to cover stay
 * open (e.g. because a scanner constructs its own logger, or the serializer is
 * registered under a key nothing uses).
 *
 * WHY GITLEAKS. It is the worst case in the class, and not by a small margin:
 * gitleaks' subprocess output is, definitionally, secret material. Its catch block
 * is `logger.error({ error }, 'Gitleaks scan failed')` (gitleaks.ts:143) — the exact
 * shape shared by ~80 scanners. NOTE what the failure path means here: `--redact` is
 * passed on the SUCCESS path only. When the tool fails, whatever it had already
 * written to stderr is unredacted by construction, and that is what Node attaches to
 * the rejection.
 *
 * NOT MODIFIED BY THIS REQUIREMENT: `gitleaks.ts` itself. That is the point of a
 * chokepoint — the ~80 call sites stay exactly as they are.
 *
 * Every secret below is synthetic (the canonical AWS documentation example key).
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const SECRET = 'AKIAIOSFODNN7EXAMPLE';
/** A credential embedded mid-argument, where no key-name regex can anchor on it. */
const ARGV_SECRET = 'sw0rdf1sh';

vi.mock('../../config/env.js', () => ({
  env: { LOG_LEVEL: 'trace', NODE_ENV: 'test' },
  isDev: false,
}));

const sink = vi.hoisted(() => ({ lines: [] as string[] }));

vi.mock('../../utils/logger.js', async () => {
  const pino = (await import('pino')).default;
  // The PRODUCTION options object, spread verbatim, so `serializers` is the shipped
  // registration and not a local reconstruction. Deleting that key from
  // `utils/logger.ts` turns this file red.
  const actual = await vi.importActual<typeof import('../../utils/logger.js')>(
    '../../utils/logger.js',
  );
  const real = pino(
    { ...actual.LOGGER_OPTIONS, level: 'trace', transport: undefined },
    { write: (s: string) => { sink.lines.push(s); } },
  );
  return {
    logger: real,
    createLogger: (name: string) => real.child({ name }),
    LOGGER_OPTIONS: actual.LOGGER_OPTIONS,
    errorLogSerializer: actual.errorLogSerializer,
  };
});

/**
 * A `promisify(exec)` rejection as Node builds one. `cmd`, `spawnargs`, `stdout`,
 * `stderr`, `code`, `killed` and `signal` are OWN ENUMERABLE properties — that
 * enumerability is the entire defect, because it is what `JSON.stringify` walks.
 */
const execError = vi.hoisted(() => () => {
  const cmd =
    `gitleaks detect --source /scan-target --report-path /dev/stdout ` +
    `--registry-auth https://ci:sw0rdf1sh@mirror.internal`;
  const stderr =
    `9:41AM WRN leak found: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n` +
    `9:41AM FTL fatal: could not open repository`;
  return Object.assign(new Error(`Command failed: ${cmd}\n${stderr}`), {
    code: 128,
    killed: false,
    signal: null,
    cmd,
    spawnargs: ['-c', cmd],
    stdout: '',
    stderr,
  });
});

/**
 * gitleaks runs as argv (`execArgvTolerant`, no shell), so `child_process.execFile`
 * stands in for the tool. It reports a run the runtime KILLED (as a timeout does),
 * exit code 128, with execError()'s stderr: execArgvTolerant tolerates a plain
 * non-zero exit but never a kill, so the production `execArgv` builds the
 * rejection itself ("Command failed: <argv>\n<stderr>", with cmd/stdout/stderr/
 * code/killed/signal attached) and it reaches gitleaks.ts's own catch block by
 * the production route.
 */
vi.mock('child_process', async () => (await import('./__fixtures__/spawn-from-execfile.js')).withSpawn({
  execFile: (
    _file: string,
    _args: readonly string[],
    _opts: unknown,
    cb: (e: Error | null, stdout?: string, stderr?: string) => void,
  ) => {
    const e = execError();
    cb(Object.assign(new Error('killed'), { code: e.code, killed: true, signal: null }), '', e.stderr);
  },
}));

vi.mock('fs', () => ({ existsSync: () => false }));

import { runGitleaks } from './gitleaks.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'standard', branch: 'main', scanners: ['gitleaks'],
  } as ScanJobData;
}

const logged = () => sink.lines.join('');

beforeEach(() => { sink.lines.length = 0; });

describe('REQ-SB-SEC-028 — gitleaks: an exec rejection reaches no log line intact', () => {
  it('logs the failure with stderr redacted and the argv dropped', async () => {
    const result = await runGitleaks(jobData());

    // The scanner still FAILS and still LOGS. A fix that swallowed either would
    // pass the secret assertions below and be a worse defect than the leak.
    expect(result.success).toBe(false);
    expect(logged(), 'the scanner logged nothing — this arm would be vacuous')
      .toContain('Gitleaks scan failed');

    // ── the leak, closed on all three channels ────────────────────────────────
    expect(logged(), 'gitleaks stderr reached a log line').not.toContain(SECRET);
    expect(logged(), 'the argv credential reached a log line').not.toContain(ARGV_SECRET);
    // gitleaks' real argv carries no credential, so the argv channel is pinned on
    // the argv itself: the rejection DID carry it — result.error shows the argv-drop
    // marker, which only a "Command failed: <argv>" message produces — the log did not.
    expect(result.error, 'the rejection carried no argv — this arm would be vacuous')
      .toContain('Command failed: [argv dropped');
    expect(logged(), 'the argv reached a log line').not.toContain('detect --source /scan-target');

    const err = JSON.parse(sink.lines[0]).error as Record<string, unknown>;
    expect(err).not.toHaveProperty('cmd');
    expect(err).not.toHaveProperty('spawnargs');
    expect(err).not.toHaveProperty('killed');
    expect(err).not.toHaveProperty('signal');

    // ── redacted, not dropped: the operator can still diagnose this failure ────
    expect(err.stderr).toContain('leak found: AWS_ACCESS_KEY_ID=[REDACTED]');
    expect(err.stderr).toContain('could not open repository');
    expect(err.code).toBe(128);
    expect(err.message).toContain('Command failed: [argv dropped');
  });

  it('non-vacuity: the same rejection through a serializer-less pino DOES leak', async () => {
    // Measures the pre-fix behaviour on this exact error object, so the arm above
    // cannot be green because the shape never carried anything.
    const pino = (await import('pino')).default;
    const raw: string[] = [];
    pino({ level: 'trace' }, { write: (s: string) => { raw.push(s); } })
      .error({ error: execError() }, 'Gitleaks scan failed');

    expect(raw[0]).toContain(SECRET);
    expect(raw[0]).toContain(ARGV_SECRET);
    expect(raw[0]).toContain('spawnargs');
  });

  it('the PERSISTENCE limb is closed where gitleaks.ts builds `error`', async () => {
    // gitleaks.ts's catch block returns `error.message` into `ScannerResult.error`, which
    // is persisted to the `scans` table and surfaces in the API and the UI. The
    // rejection's message ("Command failed: <command>\n<stderr>") embeds BOTH the
    // command line and the tool's stderr. That block now scrubs the message where it
    // builds `error` (scrubDiagnostic): the argv line is dropped and the stderr is
    // redacted. This arm was the tripwire that asserted the leak while it was open.
    const result = await runGitleaks(jobData());

    expect(result.error).not.toContain('detect --source /scan-target');
    expect(result.error).not.toContain(SECRET);
    expect(result.error).toContain('Command failed: [argv dropped');
    expect(result.error, 'redacted, not dropped: the diagnosis survives').toContain('could not open repository');
  });
});
