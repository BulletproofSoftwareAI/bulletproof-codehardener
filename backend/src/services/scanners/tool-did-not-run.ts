/**
 * A tool that did not run is a failed result, never a clean one.
 *
 * `execArgvTolerant` resolves a binary that cannot be started with empty
 * output, exactly as `cmd 2>/dev/null || true` did, and an adapter that then
 * reads "no output" as "no findings" reports a successful, clean run of a tool
 * that never ran. Measured 2026-11-15 in the scanner image (chiso-scanner-
 * extended:0.2.2, node 22): a name not on PATH (cargo-audit, absent from the
 * image) fails to start with `ENOENT`, a directory in the binary's place with
 * `EACCES`, an empty executable file with `ENOEXEC`. Before this, cargo-audit,
 * bandit, PMD, ruff and syft each returned `success: true`, 0 findings for
 * such a run.
 *
 * `reported(execArgv(...))` tolerates what `execArgvTolerant` tolerates and
 * keeps the difference: `notStarted` names the start error, `status` the exit
 * status. A runtime kill (timeout, maxBuffer) and a refused start still reject,
 * as they do there.
 * `toolDidNotRun` is the result an adapter returns for such a run, and for a
 * run that printed nothing where the tool always prints a report: it says the
 * tool did not run (or what it said) and what was NOT checked.
 */
import type { ArgvExecError, ArgvExecOutput } from './argv-exec.js';
import { isToolRefused } from './spawn/chokepoint.js';
import type { ScannerResult } from '../../types/index.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

export interface ReportedRun extends ArgvExecOutput {
  /** The start error's code (`ENOENT`, `EACCES`, `ENOEXEC`, ...) when the binary could not be started; null when it ran. */
  notStarted: string | null;
  /** The exit status when it ran (0 on success); null when it did not start. */
  status: number | null;
}

/**
 * The run of `execArgv(...)` as a `ReportedRun`. The adapter calls `execArgv` itself (the chokepoint
 * names the calling file as the adapter, so the start must come from the adapter's own file) and
 * hands the promise here: `reported(execArgv('ruff', 'ruff', args, options))`.
 */
export async function reported(run: Promise<ArgvExecOutput>): Promise<ReportedRun> {
  try {
    const out = await run;
    return { ...out, notStarted: null, status: 0 };
  } catch (error) {
    const e = error as ArgvExecError;
    if (
      e.killed === true || (e.signal !== undefined && e.signal !== null)
      || e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER' || isToolRefused(e)
    ) throw e;
    const stdout = e.stdout ?? '';
    const stderr = e.stderr ?? '';
    if (typeof e.code === 'number') return { stdout, stderr, notStarted: null, status: e.code };
    return { stdout, stderr, notStarted: typeof e.code === 'string' ? e.code : 'unknown start error', status: null };
  }
}

/** The first non-empty line of what the tool wrote on stderr, bounded (only that line is kept: no rawOutput). */
function said(stderr: string): string | null {
  const line = stderr.split('\n').map((l) => l.trim()).find(Boolean);
  return line ? scrubDiagnostic(line.replace(/\s+/g, ' '), 300) : null;
}

export interface DidNotRun {
  /** The tool's name as the reader knows it (`cargo-audit`, `PMD`). */
  tool: string;
  /** What was NOT checked, as the end of "so ... NOT checked" (`the Rust dependencies in Cargo.lock were`). */
  notChecked: string;
  /**
   * For a run that printed nothing: what the tool prints when there is nothing
   * to report, as measured (`a JSON report with an empty results list`). Left
   * out where it was not measured.
   */
  printsWhenClean?: string;
}

/**
 * True when the run is not a report: the binary did not start, or it printed
 * nothing on stdout where it always prints a report.
 */
export function noReport(run: ReportedRun): boolean {
  return run.notStarted !== null || !run.stdout.trim();
}

export function toolDidNotRun(scanner: string, startTime: number, run: ReportedRun, d: DidNotRun): ScannerResult {
  const stderr = said(run.stderr);
  const error = run.notStarted !== null
    ? `${d.tool} could not be started (${run.notStarted}: not installed in this scanner image, or not executable), so ${d.notChecked} NOT checked`
    : `${d.tool} printed no report (exit status ${run.status ?? 'unknown'}${stderr ? `; it said: ${stderr}` : '; nothing on stderr'}), so ${d.notChecked} NOT checked${d.printsWhenClean ? `. It prints ${d.printsWhenClean} when there is nothing to report` : ''}`;
  return {
    scanner,
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error,
  };
}
