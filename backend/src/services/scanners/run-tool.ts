/**
 * REQ-SB-078 — `runTool()`, the exit-code classifier.
 *
 * ── The defect this exists to remove ────────────────────────────────────────
 * Measured across `backend/src/services/scanners/*.ts` (102 non-test files):
 * 71 use `2>/dev/null`, 59 use `|| true`, 58 use both. `2>/dev/null` destroys
 * the diagnostic and `|| true` destroys the exit code, so "found issues" and
 * "crashed" become the same observable event — and the scanner reports
 * `success: true` with zero findings either way. Four scanners had never
 * produced a finding in their entire existence and no report ever said so.
 *
 * `pa11y.ts:68` went one step further with `|| echo "[]"`: it substituted a
 * syntactically valid empty result set, so the parser downstream saw a clean
 * scan rather than a crash.
 *
 * ── Built ON `execFileNoThrow`, deliberately not beside it ──────────────────
 * `utils/execFileNoThrow.ts` already runs `execFile` (no shell) and already
 * returns `{ stdout, stderr, status, code }`. It was used by ZERO of the 71
 * scanners. This is a classifier layered over that helper, NOT a second exec
 * helper — a second one would be a second place for the shell to come back.
 *
 * ── The three outcomes ──────────────────────────────────────────────────────
 *   findings — exited non-zero *and* produced parseable output, or exited zero
 *              with output. Parse normally.
 *   clean    — exited ZERO with well-formed empty output. `success: true`, zero
 *              findings — and this is the only path on which zero findings is an
 *              honest answer.
 *   failure  — non-zero outside the declared codes, unparseable output, empty
 *              output where the tool always emits a frame, or a DECLARED
 *              findings-exit that produced no findings (see below). `success:
 *              false`, with **stderr carried into `error`** rather than sent to
 *              `/dev/null`.
 *
 * Callers DECLARE their tool's legitimate non-zero exits (pa11y 2, gitleaks 1)
 * so that "found issues" stops collapsing into "crashed". A tool whose
 * findings-exit is undeclared reports a real finding as a failure, which is
 * loud and wrong; a tool that declares too much reports a crash as clean, which
 * is silent and wrong. Declare only what is measured.
 *
 * ── Why a declared findings-exit can no longer reach `clean` (ADV-G1) ────────
 * A declared findings-exit is the tool ASSERTING it found something. Until the
 * gate (e) adversarial review, such an exit fell through the exit-code step and
 * was then classified on entry COUNT alone — so a tool that exited to announce a
 * finding, and whose output yielded none, was recorded `clean`/`success: true`.
 * That is this module's own defect class reproduced inside the control built to
 * remove it, and the header above previously SPECIFIED it ("clean — exited zero
 * *or a DECLARED findings-exit-code*"), with a unit test pinning it.
 *
 * The contradiction is now a `failure`. It is evaluated ONLY where the caller
 * has declared stdout to be the findings channel — `parse` supplied, or
 * `alwaysEmitsOutput` set. That scoping is not timidity, it is correctness:
 * `zap` and `axe-core` declare findings-exits but write their reports to FILES,
 * so their stdout is legitimately empty on a findings run and each performs its
 * own authoritative absent/empty/unparseable read afterwards. Failing them here
 * would invent a defect rather than fix one.
 *
 * ── Why `timed_out` is a first-class reason (D5) ────────────────────────────
 * Node reports a timeout kill as `code: null, killed: true, signal: 'SIGTERM'`.
 * Before the `ExecResult` widening none of those three was representable, so a
 * scanner killed at its wall clock arrived with no code at all and was
 * indistinguishable from a clean exit. A scanner killed at **the wall clock its
 * own call site passes** — `SCANNER_EXEC_TIMEOUT_MS` at a default site,
 * `ZAP_EXEC_TIMEOUT_MS` at zap's four heavy ones — reports `success: false`
 * with the elapsed time, never `success: true` with zero findings.
 */
import { execFileNoThrow } from '../../utils/execFileNoThrow.js';
import { dropExecMessage, scrubDiagnostic } from './scrub-diagnostic.js';

/** The three-way outcome. `success` is `outcome !== 'failure'`. */
export type ToolOutcome = 'findings' | 'clean' | 'failure';

/**
 * Why a `failure` outcome was reached. Every one of these was previously
 * reported as `success: true` with zero findings.
 */
export type ToolFailureReason =
  /** Killed at the wall clock this call site passed (D5). */
  | 'timed_out'
  /** Exited non-zero, outside the codes the caller declared as findings-exits. */
  | 'nonzero_exit'
  /** Ran and exited acceptably, but its output could not be read. */
  | 'unparseable_output'
  /** Emitted nothing, from a tool the caller declared always emits a frame. */
  | 'empty_output'
  /**
   * Exited with a DECLARED findings-exit-code — asserting it found something —
   * while the stdout the caller declared as its findings channel yielded none
   * (ADV-G1). Neither `findings` nor `clean` is an honest answer, so it is
   * neither.
   */
  | 'contradictory_exit'
  /** Could not be run at all, or the runtime killed it for a non-timeout reason. */
  | 'exec_error';

export interface RunToolOptions {
  /**
   * Wall clock for THIS invocation, in ms. Required, not defaulted: an
   * unbounded exec cannot fail attributably — the pipeline's generic killer
   * wins and the operator gets "Scanner timeout" naming no tool. See
   * `exec-timeouts.ts`.
   */
  timeout: number;
  /** Output ceiling in bytes. Required for the same reason `timeout` is. */
  maxBuffer: number;
  cwd?: string;
  /** The tool's own variables, added to the allow-listed environment (`tool-env.ts`). */
  env?: NodeJS.ProcessEnv;
  /** Read-only data linked into the run's home (`tool-env.ts` `createRunHome`). */
  homeLinks?: Record<string, string>;
  /**
   * Non-zero exit codes that mean "this tool found something", not "this tool
   * broke". Empty by default: an undeclared non-zero exit is a failure.
   */
  findingsExitCodes?: readonly number[];
  /**
   * Set when the tool ALWAYS writes a frame on a successful run, so empty
   * stdout can only mean it did not get that far. Empty output then classifies
   * as `failure`/`empty_output` instead of as a clean scan.
   */
  alwaysEmitsOutput?: boolean;
  /**
   * Read the tool's stdout and report how many entries it held. THROW to
   * declare the output unreadable — that becomes `failure`/`unparseable_output`
   * rather than a silent zero.
   *
   * Without a parser, any non-empty output classifies as `findings` and empty
   * output as `clean` (or `failure`, under `alwaysEmitsOutput`).
   */
  parse?: (stdout: string) => number;
}

export interface ToolRun {
  outcome: ToolOutcome;
  /** `outcome !== 'failure'`. Present so callers cannot re-derive it wrongly. */
  success: boolean;
  /** REAL bytes. Never a fabricated frame — see D6. */
  stdout: string;
  /** REAL bytes. This is what `2>/dev/null` used to destroy. */
  stderr: string;
  /** Exit code, or `null` for a signal kill or a spawn failure. */
  code: number | null;
  killed: boolean;
  signal: NodeJS.Signals | null;
  /** Entries reported by `parse`, when one was supplied. */
  entries?: number;
  /** Wall-clock ms this invocation actually took. */
  durationMs: number;
  failureReason?: ToolFailureReason;
  /** On `failure`: a sentence naming what happened, with the tool's stderr in it. */
  error?: string;
}

/**
 * Trim a diagnostic to something that fits in a `ScannerResult.error`, and
 * SCRUB it on the way — argv dropped, oversize input dropped whole, the rest
 * redacted and then cut with a marker (`scrub-diagnostic.ts` states the three
 * rules and why each exists).
 *
 * Every diagnostic DERIVED FROM THE TOOL that this module builds — its stderr,
 * its stdout, the exec message (`result.error`, via `dropExecMessage`), and a
 * `parse()` failure's message — routes through here, which makes it the one
 * place that covers every consumer at once. The `command` that prefixes each
 * message is the caller's binary path, not tool output, and is not scrubbed.
 * Redacting only where the value is PERSISTED (`toExecutedEntry`) left the same
 * raw bytes leaving by another door: `POST /internal/scanners/execute` returns
 * `result.error` to n8n, which stores response bodies in its own execution store.
 * That route now scrubs at its own boundary too, because scanners that build
 * `error` in their own catch blocks never pass through this function.
 *
 * SCOPE, STATED PRECISELY: this covers `ScannerResult.error`. It does NOT cover
 * `rawOutput`, which the same route returns and `defectdojo/import.ts` uploads,
 * and which for most scanners IS the raw tool stdout.
 * BRD-scanner-blindness.md:614 names stdout, stderr AND retained raw output; the
 * retained-raw-output limb is closed where the result enters the pipeline
 * (`pipeline.ts` `withScrubbedRawOutput`, via `scrubRawOutput`).
 *
 * NO PRE-SLICE. An earlier version sliced the input to `limit * 8` before
 * redacting, to bound cost, and claimed that was safe because only the first
 * `limit` characters are emitted. It was not: a rule that needs a closing
 * delimiter (a PEM END marker past the slice) stops matching, and a
 * non-matching rule emits its input verbatim (gate (e) round 9, reproduced).
 * Cost is now bounded by `SANITIZE_LIMIT`, above which the text is dropped.
 */
function briefly(text: string, limit = 2000): string {
  return scrubDiagnostic(text.trim(), limit);
}

/**
 * Run one tool and classify the result three ways.
 *
 * `command` and `args` go to `execFile` — there is no shell, so no `2>/dev/null`
 * and no `|| true` can be written into them even by accident.
 */
export async function runTool(
  adapter: string,
  command: string,
  args: string[],
  options: RunToolOptions,
): Promise<ToolRun> {
  const startTime = Date.now();
  const result = await execFileNoThrow(adapter, command, args, {
    cwd: options.cwd,
    env: options.env,
    homeLinks: options.homeLinks,
    timeout: options.timeout,
    maxBuffer: options.maxBuffer,
  });
  const durationMs = Date.now() - startTime;

  const base = {
    stdout: result.stdout,
    stderr: result.stderr,
    code: result.code ?? null,
    killed: result.killed === true,
    signal: result.signal ?? null,
    durationMs,
  };
  const fail = (failureReason: ToolFailureReason, error: string): ToolRun => ({
    ...base,
    outcome: 'failure',
    success: false,
    failureReason,
    error,
  });

  // ── 1. Killed by the runtime ──────────────────────────────────────────────
  // A `maxBuffer` overflow ALSO arrives as `killed: true`, and it is a different
  // operator action from a timeout ("raise the ceiling" vs "the tool is slow").
  // Node distinguishes them only in the message, so that is where we look.
  if (base.killed) {
    const message = result.error ?? '';
    if (/maxBuffer/i.test(message)) {
      return fail(
        'exec_error',
        `${command} exceeded its ${options.maxBuffer}-byte output ceiling after ${durationMs}ms `
        + `and was killed; its output is truncated and cannot be trusted. ${briefly(result.stderr)}`.trim(),
      );
    }
    return fail(
      'timed_out',
      `${command} was killed at its ${options.timeout}ms wall clock after ${durationMs}ms`
      + `${base.signal ? ` (${base.signal})` : ''}. `
      + `A killed scan is not a clean scan. ${briefly(result.stderr)}`.trim(),
    );
  }

  // ── 2. No exit code: killed by a signal it did not get from us, or never ran ──
  // `code: null` without `killed` is TWO cases, not one (gate (e) round 9):
  //   - a signal from OUTSIDE this call site — the OOM killer, a container stop,
  //     or GNU `timeout` re-raising its child's signal on itself (zap.ts runs
  //     `timeout 300 python3 …`). Node reports `signal: 'SIGKILL'` and builds the
  //     message as "Command failed: <full argv>", so this arm is a real argv
  //     path. The tool RAN; calling it "could not be executed" is false.
  //   - a spawn failure (`ENOENT`, `EACCES`): `signal` is null and the message
  //     reads `spawn <cmd> ENOENT`.
  // Both are `exec_error` — the union's own definition is "could not be run at
  // all, or the runtime killed it for a non-timeout reason" — but the message
  // names which. The exec message never goes out raw: `dropExecMessage` replaces
  // an argv-bearing one whole, because the DAST password in zap.ts's
  // `-config …value="…"` has no shape `redactSecrets` can recognise.
  if (base.code === null) {
    if (base.signal !== null) {
      return fail(
        'exec_error',
        `${command} was terminated by ${base.signal} after ${durationMs}ms — not by this call `
        + `site's ${options.timeout}ms wall clock (the OOM killer or a container stop are the usual `
        + `senders). A killed scan is not a clean scan. ${briefly(result.stderr)}`.trim(),
      );
    }
    return fail(
      'exec_error',
      `${command} could not be executed: ${result.error ? dropExecMessage(result.error) : 'unknown exec failure'}. ${briefly(result.stderr)}`.trim(),
    );
  }

  // ── 3. Exit code ──────────────────────────────────────────────────────────
  const declared = options.findingsExitCodes ?? [];
  if (base.code !== 0 && !declared.includes(base.code)) {
    return fail(
      'nonzero_exit',
      `${command} exited ${base.code}`
      + `${declared.length ? ` (declared findings exits: ${declared.join(', ')})` : ''}: `
      // When a tool exits non-zero with BOTH streams empty, both `briefly()`
      // calls return '' and the exec message — execFile's "Command failed:
      // <full argv>" — is what is left. It is dropped, not redacted: see arm 2.
      + `${briefly(result.stderr) || briefly(result.stdout) || (result.error ? dropExecMessage(result.error) : '') || 'no diagnostic output'}`,
    );
  }

  // ── 4. Output ─────────────────────────────────────────────────────────────
  const trimmed = result.stdout.trim();

  // Reaching here with a non-zero code means it is one the caller DECLARED, so
  // the tool has asserted it found something. Whether that assertion can be
  // checked depends on the caller having declared where findings appear: a
  // `parse` function, or `alwaysEmitsOutput`. Callers whose reports go to a file
  // (`zap -J`, `axe --save`) declare neither and are deliberately untouched.
  const assertsFindings = base.code !== 0;
  const stdoutIsFindingsChannel = options.parse !== undefined || options.alwaysEmitsOutput === true;

  if (trimmed === '') {
    if (assertsFindings && stdoutIsFindingsChannel) {
      return fail(
        'contradictory_exit',
        `${command} exited ${base.code}, which this call site declared means it FOUND something, `
        + `but it wrote nothing to the stdout the call site declared as its findings channel. `
        + `The tool's exit code and its output contradict each other, so this is neither a `
        + `finding nor a clean scan. ${briefly(result.stderr) || 'stderr was empty too.'}`,
      );
    }
    if (options.alwaysEmitsOutput) {
      return fail(
        'empty_output',
        `${command} exited ${base.code} but wrote nothing to stdout, and this tool always emits a `
        + `frame on a completed run. ${briefly(result.stderr) || 'stderr was empty too.'}`,
      );
    }
  }

  if (options.parse) {
    let entries: number;
    try {
      entries = options.parse(result.stdout);
    } catch (error) {
      return fail(
        'unparseable_output',
        `${command} exited ${base.code} but its output could not be read: `
        + `${briefly(error instanceof Error ? error.message : String(error))}. ${briefly(result.stderr)}`.trim(),
      );
    }
    if (entries === 0 && assertsFindings) {
      return fail(
        'contradictory_exit',
        `${command} exited ${base.code}, which this call site declared means it FOUND something, `
        + `but its ${result.stdout.length}-byte output parsed to zero entries. A tool that reports `
        + `findings and yields none has not been read correctly; recording this as a clean scan is `
        + `the defect this classifier exists to remove. ${briefly(result.stderr)}`.trim(),
      );
    }
    return {
      ...base,
      outcome: entries > 0 ? 'findings' : 'clean',
      success: true,
      entries,
    };
  }

  return {
    ...base,
    outcome: trimmed === '' ? 'clean' : 'findings',
    success: true,
  };
}
