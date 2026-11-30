#!/usr/bin/env node
/**
 * `CLAUDE_BIN` stub — the zero-quota observation point for
 * `backend/src/services/scanners/claude-bridge.security.test.ts`.
 *
 * `scripts/claude-bridge.mjs` resolves its child binary as
 * `process.env.CLAUDE_BIN || 'claude'` and spawns it with no shell. Pointing
 * `CLAUDE_BIN` at this file makes the REAL bridge run, take a REAL request, and
 * perform a REAL spawn — while the thing on the other end of that spawn records the
 * invocation instead of talking to Anthropic. That turns the bridge's invocation
 * contract into something a test can assert BEHAVIOURALLY, for free, in CI.
 *
 * It records, for exactly one invocation:
 *   cwd           `process.cwd()` — the directory the bridge actually handed the child.
 *                 This is the CR-03 vector, so it is the single most important field.
 *   argv          everything after the interpreter and this script, i.e. the flags.
 *   anthropicKey  `ANTHROPIC_API_KEY` as the child sees it (PRD §2 hard constraint 1).
 *   stdin         everything the bridge piped in — the prompt must arrive HERE and
 *                 never in `argv`.
 *   cwdEntries    what is actually SITTING IN that cwd. A neutral path is only half the
 *                 CR-03 control; the other half is that nothing caller-supplied gets
 *                 staged into it. A bridge that materialised request content into its
 *                 workdir — plausible, since the bridge's own docstring says it
 *                 "receives file CONTENT in the request body" — would keep `cwd`
 *                 pristine and still hand `claude` a `.claude/settings.json` to run.
 *   envKeys       every environment variable name the child received, sorted. Catches a
 *                 caller-injected variable that no allowlisted-name check would see.
 *   settingsEnv   the values of the variables that steer where `claude` reads settings
 *                 from. `--setting-sources user` resolves against `HOME`/`XDG_*`, so a
 *                 caller who can move those has moved the CR-03 vector somewhere the
 *                 `cwd` assertions do not look. Values only for this small, non-secret
 *                 allowlist — the full env is deliberately NOT recorded, because dumping
 *                 the operator's environment to a temp file to test a security control
 *                 would be its own disclosure.
 *
 * One JSON file per invocation, in `$CLAUDE_BIN_STUB_RECORD_DIR`, so concurrent or
 * repeated calls cannot silently overwrite each other's evidence.
 *
 * WHAT THIS CANNOT DO: it is not `claude`. It proves what the bridge ASKS FOR. It
 * proves nothing about how the real CLI HONOURS those flags — that needs the real
 * binary, which is what the `RUN_CLAUDE_BRIDGE_TESTS=1` arms are for.
 */
import { writeFileSync, mkdirSync, readdirSync } from 'node:fs';
import path from 'node:path';

/** Variables that steer where `claude` reads user settings from — the CR-03 vector's other door. */
const SETTINGS_ENV_KEYS = ['HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'CLAUDE_CONFIG_DIR'];

/**
 * Variables whose VALUE is itself a containment control, recorded as `containmentEnv`.
 *
 * `envKeys` above records every variable NAME, which is deliberately not enough here.
 * The bridge spawns its child with `{ ...process.env, ... }`, so a variable present in
 * the OPERATOR'S environment appears in `envKeys` whether or not the bridge set it —
 * and `CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=0` is a name-level pass and a
 * control-level failure. Only the value can tell those apart, so the value is what is
 * recorded.
 *
 * Kept to a small, explicitly non-secret allowlist for the same reason SETTINGS_ENV_KEYS
 * is: dumping the operator's environment to a temp file to test a security control
 * would be its own disclosure.
 */
const CONTAINMENT_ENV_KEYS = ['CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS', 'ANTHROPIC_API_KEY'];

const recordDir = process.env.CLAUDE_BIN_STUB_RECORD_DIR;
if (!recordDir) {
  // Fail loudly. A silent success here would make every assertion downstream vacuous.
  process.stderr.write('claude-bin-stub: CLAUDE_BIN_STUB_RECORD_DIR is not set\n');
  process.exit(64);
}

let stdin = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { stdin += chunk; });
process.stdin.on('end', () => {
  mkdirSync(recordDir, { recursive: true });
  // Read the cwd from inside the child, not from the test: this is what `claude` would
  // actually have found there. `readdirSync` can throw if the bridge deleted the dir out
  // from under us — record the failure rather than crashing, so the assertion reports a
  // missing workdir instead of the stub dying and looking like "the bridge never spawned".
  let cwdEntries;
  try {
    cwdEntries = readdirSync(process.cwd()).sort();
  } catch (e) {
    cwdEntries = [`<unreadable: ${e.code ?? e.message}>`];
  }

  const settingsEnv = {};
  for (const k of SETTINGS_ENV_KEYS) settingsEnv[k] = process.env[k] ?? null;

  const containmentEnv = {};
  for (const k of CONTAINMENT_ENV_KEYS) containmentEnv[k] = process.env[k] ?? null;

  const record = {
    cwd: process.cwd(),
    argv: process.argv.slice(2),
    anthropicKey: process.env.ANTHROPIC_API_KEY,
    stdin,
    cwdEntries,
    envKeys: Object.keys(process.env).sort(),
    settingsEnv,
    containmentEnv,
  };
  const name = `record-${process.pid}-${process.hrtime.bigint()}.json`;
  writeFileSync(path.join(recordDir, name), JSON.stringify(record, null, 2));

  // ── INC-J: emit a CLEAN stream-json session, exactly once ───────────────────
  //
  // The bridge runs `--output-format stream-json` and, per REQ-SB-SEC-018, refuses
  // to return a result for an invocation that produced no `system`/`init` frame.
  // A stub that printed bare `STUB_OK` would therefore make every arm in the
  // contract suite fail closed — correctly, but for a reason that has nothing to
  // do with what those arms test.
  //
  // DELIBERATELY NOT CONFIGURABLE. This file's header says why: thirty passing
  // tests depend on its exact behaviour, and the cheapest way to break a security
  // suite is to make its fixture configurable and then get the default wrong. The
  // frames below are the CLEAN case and only the clean case — every deviation arm
  // uses `claude-bin-behaviour-stub.mjs`, which is the configurable one by design.
  //
  // Field names and shapes are taken from the shipped CLI (2.1.233), not invented:
  // `tools` is a list of plain string names, `mcp_servers` a list of
  // `{name,status}`, and the result frame carries `usage.input_tokens` /
  // `usage.output_tokens`. `cwd` is the process's own, which is what lets the
  // bridge's cwd-mismatch check compare against the scratch dir it created.
  const frame = (o) => { process.stdout.write(JSON.stringify(o) + '\n'); };
  frame({
    type: 'system',
    subtype: 'init',
    cwd: process.cwd(),
    session_id: 'stub-session',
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
  });
  frame({
    type: 'assistant',
    message: { role: 'assistant', type: 'message', content: [{ type: 'text', text: 'STUB_OK\n' }] },
    session_id: 'stub-session',
  });
  // Exit 0 with a result frame so the bridge reports `{ ok: true }` and the HTTP
  // layer is exercised too. No `process.exit()` — let stdout flush on its own.
  frame({
    type: 'result',
    subtype: 'success',
    is_error: false,
    num_turns: 1,
    result: 'STUB_OK\n',
    usage: {
      input_tokens: 11,
      output_tokens: 7,
      cache_creation_input_tokens: 0,
      cache_read_input_tokens: 0,
    },
    session_id: 'stub-session',
  });
});
