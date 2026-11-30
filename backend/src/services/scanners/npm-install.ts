/**
 * `npm install` of the scanned project's own dependencies, for the test runners that need them
 * (jest, stryker): the shell text of the step, and a failed result that quotes npm.
 *
 * ── Why the old step failed on a native dependency (measured 2026-11-16) ──────
 * jest and stryker ran `cd /scan-target && npm install --include=dev 2>/dev/null`. For a dependency
 * with a `binding.gyp` and no install script (better-sqlite3 13.0.1 in bulletproof-agentic-data-plane)
 * npm runs `node-gyp rebuild`, and node-gyp first downloads the headers of the running Node from
 * `https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz`. In the repo-runner the
 * only way out is the egress proxy, which allows the package indexes: its log has
 * `{"event":"refused","host":"nodejs.org","port":443,"why":"not on the allow-list"}` at the second
 * each scanner failed. npm's words went to /dev/null, so the scan recorded only
 * "Command failed: cd /scan-target && npm install --include=dev 2>/dev/null".
 *
 * The scanner image already holds those headers (`/usr/local/include/node/node.h`, next to the
 * `node` it runs) and a compiler. Measured in the image with every proxy variable pointing at a
 * closed port, after `npm install --ignore-scripts`:
 *   `npm rebuild better-sqlite3`                               exit 1, "gyp http GET https://nodejs.org/download/release/v22.23.4/node-v22.23.4-headers.tar.gz"
 *   `npm_config_nodedir=/usr/local npm rebuild better-sqlite3` exit 0, and `require('better-sqlite3')` opens a database
 * so the step sets `npm_config_nodedir` to the directory of the image's own Node when its headers
 * are there (node-gyp reads it and downloads nothing), and leaves it unset otherwise.
 *
 * A failed install is a failed result that says so and quotes npm's own error lines: the tests
 * were not run, which is neither a clean pass nor a finding about the project's code.
 */
import type { ScannerResult } from '../../types/index.js';
import type { ArgvExecError, ShellExecOptions } from './argv-exec.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** One `npm install` of a project is stopped after this long, unless the adapter allows more (stryker). */
export const NPM_INSTALL_TIMEOUT_MS = 120_000;

/**
 * The step's shell text: in `dir`, `npmCommand` (the adapter's own `npm install ...` line, which it
 * names itself: repo-code-classes.ts) with node-gyp pointed at the image's own Node headers. npm's
 * stderr joins its stdout, so a failure carries npm's words; the step's exit status is npm's.
 * `dir` and `npmCommand` are the adapter's own constants, never repository text.
 */
export function npmInstallCommand(dir: string, npmCommand: string): string {
  return [
    `cd ${dir} || exit 1`,
    'ch_nd=$(dirname "$(dirname "$(command -v node)")")',
    'if [ -f "$ch_nd/include/node/node.h" ]; then npm_config_nodedir=$ch_nd; export npm_config_nodedir; fi',
    `${npmCommand} 2>&1`,
  ].join('\n');
}

/**
 * npm's own words from its output: its `npm error` / `npm ERR!` lines that say what failed (the
 * code, the command, node-gyp's request and error), without the prefix, the stack frames and the
 * pointer to the log file. The last lines of the output when it has none of these.
 */
export function npmErrorSummary(output: string, max = 600): string {
  const lines = output.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const own = lines.filter((l) => /^npm (error|ERR!)/i.test(l)).map((l) => l.replace(/^npm (error|ERR!)\s*/i, '').trim()).filter(Boolean);
  const noise = /^gyp ERR! stack\s+at |^A complete log of this run|^gyp (info|verb|WARN)\b|^\(node:\d+\)|^\(Use `node |^gyp ERR! (System|command|cwd|node -v|node-gyp -v|\$npm_package)/i;
  const telling = own.filter((l) => !noise.test(l));
  const picked = telling.length > 0 ? [...new Set(telling)].slice(0, 8) : lines.slice(-5);
  return scrubDiagnostic(picked.join(' | '), max);
}

/** `npm install` failed, so `notDone` ("its tests were NOT run"): a failed result naming npm's exit and its own errors. */
export function npmInstallFailedResult(
  scanner: string,
  notDone: string,
  error: unknown,
  startTime: number,
  timeoutMs: number = NPM_INSTALL_TIMEOUT_MS,
): ScannerResult {
  const e = error as Partial<ArgvExecError>;
  const output = `${typeof e.stdout === 'string' ? e.stdout : ''}\n${typeof e.stderr === 'string' ? e.stderr : ''}`;
  const how = e.killed === true
    ? `did not finish within ${timeoutMs / 1000} s and was stopped`
    : `failed (exit ${typeof e.code === 'number' ? e.code : 'unknown'})`;
  const said = npmErrorSummary(output);
  return {
    scanner,
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error: `npm install of the project's dependencies ${how}, so ${notDone}. npm reported: ${said || 'nothing (see the step output)'}`,
  };
}

/**
 * Run the install through the adapter's own `execShell` (so the step is the gated adapter's, in
 * the repo-runner). null when it succeeded; the failed result when npm exited non-zero or was
 * stopped at the time limit. Anything else (a start the chokepoint refused, a runner that could
 * not be reached) is not an npm failure and is thrown on unchanged. `timeoutMs` is the limit of
 * this one install; the message of a stopped install names the limit that applied.
 */
export async function runNpmInstall(
  scanner: string,
  exec: (command: string, options?: ShellExecOptions) => Promise<unknown>,
  dir: string,
  npmCommand: string,
  notDone: string,
  startTime: number,
  timeoutMs: number = NPM_INSTALL_TIMEOUT_MS,
): Promise<ScannerResult | null> {
  try {
    await exec(npmInstallCommand(dir, npmCommand), { maxBuffer: 100 * 1024 * 1024, timeout: timeoutMs });
    return null;
  } catch (error) {
    const e = error as Partial<ArgvExecError>;
    if (typeof e.code !== 'number' && e.killed !== true) throw error;
    return npmInstallFailedResult(scanner, notDone, error, startTime, timeoutMs);
  }
}
