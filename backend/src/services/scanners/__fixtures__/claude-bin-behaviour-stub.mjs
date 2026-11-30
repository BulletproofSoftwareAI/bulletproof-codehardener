#!/usr/bin/env node
/**
 * `CLAUDE_BIN` behaviour stub — the INC-I companion to `claude-bin-stub.mjs`.
 *
 * The original stub has ONE behaviour: record the invocation, print `STUB_OK`,
 * exit 0. That is exactly right for asserting the invocation CONTRACT, and it is
 * useless for asserting what the bridge does when a child misbehaves — which is
 * the entire subject of INC-I (SEC-024 concurrency, SEC-025 process-group kill and
 * cancellation, SEC-026 output cap, SEC-028 stderr containment, F-6 stdin errors).
 *
 * A SEPARATE fixture rather than modes bolted onto the original: 30 passing tests
 * depend on that file's exact behaviour, and the cheapest way to break a security
 * suite is to make its fixture configurable and then get the default wrong.
 *
 * Every mode is driven by an env var the TEST sets on the bridge, which the bridge
 * passes down via `...process.env`. Default behaviour with no vars set is the same
 * as the original stub, so a test that forgets to configure a mode fails visibly
 * rather than silently exercising nothing.
 */
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';

const n = (v, d) => (v === undefined ? d : Number(v));

const EMIT_BYTES = n(process.env.STUB_EMIT_BYTES, 0);
const SLEEP_MS = n(process.env.STUB_SLEEP_MS, 0);
const EXIT_CODE = n(process.env.STUB_EXIT_CODE, 0);
const STDERR_TEXT = process.env.STUB_STDERR ?? '';
const SPAWN_GRANDCHILD = process.env.STUB_GRANDCHILD === '1';
const IGNORE_STDIN = process.env.STUB_IGNORE_STDIN === '1';

/**
 * ── INC-J: stream-json modes ──────────────────────────────────────────────────
 *
 * The bridge now runs `--output-format stream-json` and, per REQ-SB-SEC-018,
 * refuses to return a result for an invocation that emitted no `system`/`init`
 * frame. So the DEFAULT here is a clean three-frame session (init, assistant,
 * result) — the same default meaning as the old bare `STUB_OK`, expressed in the
 * format the bridge now parses.
 *
 * Every knob below exists to induce ONE specific failure the requirement names,
 * and each one is off unless a test sets it, so a test that forgets to configure a
 * mode gets the clean case and fails visibly rather than silently exercising
 * nothing (this file's founding rule).
 *
 *   STUB_INIT_JSON      replace the init frame wholesale. This is how the
 *                       isolation-deviation arms inject an extra MCP server or an
 *                       advertised tool — by handing the bridge the frame a
 *                       compromised session would emit, rather than by asking the
 *                       stub to model the deviation itself.
 *   STUB_NO_INIT=1      emit no init frame at all (the "CLI stopped describing the
 *                       session" case, which must fail closed).
 *   STUB_NO_RESULT=1    emit no result frame (so no usage, and so a timeout has
 *                       only assistant frames to salvage).
 *   STUB_ASSISTANT_TEXT the text of the assistant frame. Split on the literal
 *                       two-character sequence `\n|` into SEPARATE frames when
 *                       several progress events are wanted.
 *   STUB_RESULT_TEXT    the result frame's `result`. Defaults to the assistant text.
 *   STUB_USAGE_JSON     the result frame's `usage` object, verbatim. This is what
 *                       REQ-SB-006's "exact counts from a stubbed result frame"
 *                       arm pins.
 *   STUB_PRE_RESULT_SLEEP_MS  hold between the assistant frames and the result
 *                       frame — the shape of a model still working when the
 *                       clock runs out.
 *
 * The RAW modes (STUB_STDOUT_TEXT, STUB_EMIT_BYTES) are untouched and still emit
 * plain bytes: they model a child that is NOT speaking stream-json, which is
 * exactly what the not-logged-in diagnostic and the output-cap arms need.
 */
const NO_INIT = process.env.STUB_NO_INIT === '1';
const NO_RESULT = process.env.STUB_NO_RESULT === '1';
const PRE_RESULT_SLEEP_MS = n(process.env.STUB_PRE_RESULT_SLEEP_MS, 0);
const ASSISTANT_TEXT = process.env.STUB_ASSISTANT_TEXT ?? 'STUB_OK\n';

const DEFAULT_INIT = {
  type: 'system',
  subtype: 'init',
  cwd: process.cwd(),
  session_id: 'behaviour-stub-session',
  tools: [],
  mcp_servers: [],
  model: 'stub-model',
  permissionMode: 'default',
  slash_commands: [],
  apiKeySource: 'none',
  output_style: 'default',
  agents: [],
  skills: [],
  plugins: [],
};

const DEFAULT_USAGE = {
  input_tokens: 11,
  output_tokens: 7,
  cache_creation_input_tokens: 0,
  cache_read_input_tokens: 0,
};

/**
 * STUB_NO_TRAILING_NEWLINE=1 — the LAST frame goes out without its `\n`.
 *
 * This models a child that closed stdout mid-line, and it is the ONLY way to exercise
 * the bridge's trailing-line flush on `close`. The CISO proved that flush load-bearing
 * by mutation — deleting it left all 223 tests green while the result frame, and with
 * it REQ-SB-006's entire usage report, was silently dropped. A control whose deletion
 * changes nothing observable is a control nobody will keep.
 */
const NO_TRAILING_NEWLINE = process.env.STUB_NO_TRAILING_NEWLINE === '1';

function writeFrame(o, isLast = false) {
  const suffix = isLast && NO_TRAILING_NEWLINE ? '' : '\n';
  process.stdout.write(JSON.stringify(o) + suffix);
}

/**
 * Parse an env-supplied JSON override, or DIE. A silent fall-back to the default
 * would turn a mis-typed deviation fixture into a clean session, and the arm would
 * then pass while proving the opposite of what it claims.
 */
function jsonEnv(name, fallback) {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  try {
    return JSON.parse(raw);
  } catch (e) {
    process.stderr.write(`claude-bin-behaviour-stub: ${name} is not valid JSON: ${e.message}\n`);
    process.exit(65);
  }
}

function emitStreamJson() {
  if (!NO_INIT) {
    const init = jsonEnv('STUB_INIT_JSON', DEFAULT_INIT);
    // `cwd` DEFAULTS TO THE REAL ONE even under an override, and that is not a
    // convenience. The bridge checks the session's cwd against the per-call scratch
    // dir it minted (the CR-03 vector), and a test cannot know that path in advance.
    // Without this, EVERY override arm would carry a missing cwd and drift into
    // testing the cwd limb by accident instead of the limb it names. An arm that
    // wants a MISMATCH sets `cwd` explicitly, and this leaves it alone.
    if (init && typeof init === 'object' && init.cwd === undefined) init.cwd = process.cwd();
    writeFrame(init);
  }

  // STUB_EXTRA_FRAMES — arbitrary frames after init, for the tolerance arms: an
  // unknown `type`, a line that is not JSON at all, a frame with no `type`. The
  // bridge must count-and-ignore these rather than fail, because the CLI's frame set
  // grows between releases and a parser that refuses the unfamiliar turns an upgrade
  // into an outage.
  for (const extra of jsonEnv('STUB_EXTRA_FRAMES', [])) {
    if (typeof extra === 'string') process.stdout.write(extra + '\n');
    else writeFrame(extra);
  }

  for (const chunk of ASSISTANT_TEXT.split('\\n|')) {
    if (chunk.length === 0) continue;
    writeFrame({
      type: 'assistant',
      message: { role: 'assistant', type: 'message', content: [{ type: 'text', text: chunk }] },
      session_id: 'behaviour-stub-session',
    });
  }

  if (NO_RESULT) return;
  const emitResult = () => {
    writeFrame({
      type: 'result',
      subtype: 'success',
      is_error: false,
      num_turns: 1,
      result: process.env.STUB_RESULT_TEXT ?? ASSISTANT_TEXT.split('\\n|').join(''),
      usage: jsonEnv('STUB_USAGE_JSON', DEFAULT_USAGE),
      session_id: 'behaviour-stub-session',
    }, true);   // the last frame — honours STUB_NO_TRAILING_NEWLINE
  };
  if (PRE_RESULT_SLEEP_MS > 0) setTimeout(emitResult, PRE_RESULT_SLEEP_MS).unref();
  else emitResult();
}

/**
 * SEC-025. A grandchild that outlives its parent unless the whole PROCESS GROUP is
 * signalled — which is exactly the gap `process.kill(-pid)` closes and a plain
 * `child.kill()` does not.
 *
 * NOT `detached: true`, deliberately, and this is the interesting part.
 *
 * The first version of this fixture DID detach the grandchild, and the arm failed:
 * the sleeper survived the bridge's group kill. That is not a bug in the bridge —
 * it is POSIX. `detached` makes a process a group leader in a NEW group, so no
 * signal to the parent's group can reach it, and no implementation of SEC-025 can
 * change that.
 *
 * So the control's true scope, stated rather than assumed: `process.kill(-pid)`
 * reaps every descendant that stayed in the child's process group — the normal
 * case, and the one that leaves work running after a timeout. A descendant that
 * deliberately detaches escapes ANY group kill and would need process-tree walking
 * or a cgroup to contain. That residual belongs in the CISO record, not in a
 * fixture that quietly tests the easier thing.
 *
 * `unref()` so this stub's own event loop does not wait on it; the sleeper still
 * outlives the stub, which is what makes the assertion meaningful.
 */
if (SPAWN_GRANDCHILD) {
  const gc = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 600000)'], {
    stdio: 'ignore',
  });
  gc.unref();
  // The pid goes to a FILE, not stdout. On the timeout path the bridge discards
  // stdout, so the test could not read it there — and the obvious workaround,
  // `ps | grep` for the sleeper's command line, counts every sleeper ON THE
  // MACHINE. That produced a false failure: a stray from an earlier run of this
  // same suite was attributed to the current one, and the bridge was blamed for a
  // kill it had performed correctly. Assert on THIS grandchild, by pid.
  if (process.env.STUB_GRANDCHILD_PID_FILE) {
    writeFileSync(process.env.STUB_GRANDCHILD_PID_FILE, String(gc.pid));
  }
  process.stdout.write(`GRANDCHILD_PID=${gc.pid}\n`);
}

function finish() {
  if (STDERR_TEXT) process.stderr.write(STDERR_TEXT + '\n');

  if (EMIT_BYTES > 0) {
    // Chunked so the bridge's `data` handler sees several events and its cap has to
    // hold across them, rather than being handed one oversized buffer it could
    // special-case.
    const chunk = 'x'.repeat(64 * 1024);
    let written = 0;
    while (written < EMIT_BYTES) {
      process.stdout.write(chunk);
      written += chunk.length;
    }
  } else if (process.env.STUB_STDOUT_TEXT) {
    // Reproduces the real CLI's unauthenticated path: a diagnostic on STDOUT with
    // exit code 0. Measured on `claude` 2.1.227 during the REQ-SB-SEC-021
    // evaluation — `Not logged in · Please run /login`, exit 0.
    process.stdout.write(process.env.STUB_STDOUT_TEXT);
  } else if (!SPAWN_GRANDCHILD) {
    // INC-J. Was `process.stdout.write('STUB_OK\n')`. Same meaning — "a clean,
    // successful call" — in the format the bridge now parses. The bridge refuses
    // any invocation with no init frame (REQ-SB-SEC-018), so bare text here would
    // fail-close every arm that merely wants a working call.
    emitStreamJson();
  }

  // `process.exit()` ABANDONS stdout writes still queued on a pipe, so flush first.
  // Without this the body emitted above is truncated to whatever the pipe buffer
  // already took — exactly 65536 bytes — whenever the READER is slow, and the reader
  // is slow precisely under full-suite CPU contention (never in isolation, which is
  // why this looked like a flaky test rather than a fixture defect). That silently
  // defeated the SEC-026 output-cap arm: 65536 is not MORE than the bridge's 65536
  // cap, so the oversize path never tripped, and the truncated bytes carried no init
  // frame, failing the arm on `no_init_frame` instead of the limb it names. An empty
  // write's callback runs after every preceding chunk has gone out, and fires
  // promptly when nothing is pending, so the non-emitting paths keep their timing.
  const exit = () => process.stdout.write('', () => process.exit(EXIT_CODE));
  if (SLEEP_MS > 0) setTimeout(exit, SLEEP_MS);
  else if (EXIT_CODE !== 0 || EMIT_BYTES > 0 || SPAWN_GRANDCHILD) setTimeout(exit, 0);
  // A delayed result frame must not be cut off by an immediate exit.
  else if (PRE_RESULT_SLEEP_MS > 0) setTimeout(exit, PRE_RESULT_SLEEP_MS + 50);
  // Otherwise fall through and let stdout flush naturally, matching the original stub.
}

if (IGNORE_STDIN) {
  // F-6. Exit WITHOUT draining stdin. The bridge is mid-`stdin.end(prompt)`, so the
  // write lands on a closed pipe and raises EPIPE on the stream. Unhandled, that is
  // a process-level throw in Node — one fast-failing child would take the bridge
  // down and every concurrent request with it.
  process.exit(EXIT_CODE || 3);
} else {
  process.stdin.resume();
  process.stdin.on('data', () => {});
  process.stdin.on('end', finish);
  // A child that never gets an 'end' (bridge died mid-write) must not hang forever.
  setTimeout(finish, 15000).unref();
}
