import { execArgv } from '../services/scanners/argv-exec.js';

export interface ExecResult {
  stdout: string;
  stderr: string;
  status: 'success' | 'error';
  /**
   * Exit code, or `null` when the process did not exit on its own.
   *
   * REQ-SB-078 (D5). This was `code?: number`, which cannot hold what Node
   * actually reports for a killed process: a timeout kill arrives as
   * `code: null, killed: true, signal: 'SIGTERM'`. With none of those three
   * representable, a timed-out tool was indistinguishable from a clean exit —
   * `code` was simply absent, exactly as it is for a spawn failure.
   *
   * `null` here means "ask `killed`/`signal` what happened"; it is never a
   * synonym for 0.
   */
  code?: number | null;
  /** True when the runtime killed the process — a `timeout` expiry sets this. */
  killed?: boolean;
  /** The signal that killed the process (`'SIGTERM'` on a timeout kill), else null. */
  signal?: NodeJS.Signals | null;
  error?: string;
}

/**
 * Safe command execution utility: an argv array, no shell, so no injection.
 * It runs through `execArgv`, so a timeout kills the tool's whole process
 * group, a tool that ignores SIGTERM gets SIGKILL after the grace period, and
 * a run that reached its timeout is `killed` even if the tool then exits 0.
 * `env` is the tool's own variables, added to the allow-listed environment
 * execArgv builds; the worker's environment is not passed.
 *
 * @param command - The command to execute (no shell interpolation)
 * @param args - Array of arguments (safely escaped)
 * @param options - Optional execution options
 * @returns Promise with structured output
 */
export async function execFileNoThrow(
  adapter: string,
  command: string,
  args: string[] = [],
  options: {
    cwd?: string;
    env?: NodeJS.ProcessEnv;
    timeout?: number;
    maxBuffer?: number;
    homeLinks?: Record<string, string>;
  } = {}
): Promise<ExecResult> {
  try {
    const run = execArgv(adapter, command, args, {
      cwd: options.cwd,
      env: options.env,
      homeLinks: options.homeLinks,
      timeout: options.timeout || 300000, // 5 minute default
      maxBuffer: options.maxBuffer || 10 * 1024 * 1024, // 10MB default
    });
    // Nothing is ever written to the tool's stdin here, so it gets EOF at once.
    // Left open (an idle pipe), a tool that also reads targets from stdin waits
    // on it: nuclei waited out its whole -input-read-timeout (3 min) before it
    // scanned, measured in the scanner image, which alone pushed a 90 s scan
    // to 276 s and a 225 s one past the 300 s limit.
    run.child?.stdin?.end();
    const { stdout, stderr } = await run;

    return {
      stdout,
      stderr,
      status: 'success',
      code: 0,
      killed: false,
      signal: null,
    };
  } catch (error: unknown) {
    // Node puts a NUMBER here for a process that exited non-zero, but a STRING
    // for a spawn failure (`'ENOENT'`, `'EACCES'`), and omits it entirely for a
    // signal kill. The declared type is `number | null` because that is what an
    // exit code is; a non-numeric code is carried in `error` instead, where the
    // message already reads `spawn <cmd> ENOENT`.
    const execError = error as {
      stdout?: string;
      stderr?: string;
      code?: number | string;
      killed?: boolean;
      signal?: NodeJS.Signals | null;
      message?: string;
    };

    return {
      stdout: execError.stdout || '',
      stderr: execError.stderr || '',
      status: 'error',
      code: typeof execError.code === 'number' ? execError.code : null,
      killed: execError.killed === true,
      signal: execError.signal ?? null,
      error: execError.message,
    };
  }
}

/**
 * Run npm/npx commands safely
 */
export async function runNpmCommand(
  adapter: string,
  npmCommand: 'npm' | 'npx',
  args: string[],
  cwd?: string
): Promise<ExecResult> {
  // On Windows, npm/npx needs .cmd extension
  const command = process.platform === 'win32' ? `${npmCommand}.cmd` : npmCommand;

  return execFileNoThrow(adapter, command, args, { cwd });
}
