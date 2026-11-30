/**
 * INC-J — the `--output-format stream-json` transport, and the four rows it closes.
 *
 * ── WHY THIS FILE EXISTS SEPARATELY ────────────────────────────────────────────
 * `claude-bridge.security.test.ts` is the CR-03 / F-4 containment suite. Its header
 * records that `inc-a-claude-exec-containment.test.ts` T-A2b pins the ABSOLUTE line
 * numbers of that file's two `claude` spawn sites, and instructs anyone adding arms
 * to append them at the very end. A whole new subject — stream parsing — does not
 * belong wedged under that constraint, so it lives here and that file keeps its
 * shape. Nothing here spawns `claude`; every arm drives a STUB.
 *
 * ── WHAT WAS REFUTED, AND WHAT A FRAME MAKES POSSIBLE ─────────────────────────
 * Under `--output-format text` the bridge received the model's prose and nothing
 * else, which refuted four rows at once:
 *
 *   REQ-SB-006      "debited with REAL usage from the transport's own usage report
 *                   (not an estimate)". The client charged `chars/4`.
 *   REQ-SB-009      "MUST emit a progress signal and MUST NOT discard partial
 *                   output on timeout". There was no progress signal at all.
 *   REQ-SB-SEC-016  "Runtime test: the session's advertised tool set contains no
 *                   write, exec or network tool". Nothing observed the tool set;
 *                   `--tools ''` and `--disallowedTools` were asserted as FLAGS.
 *   REQ-SB-SEC-018  "Achieved isolation MUST be positively verified per invocation
 *                   by parsing the stream-json init/system output… Deviation → hard
 *                   failure and a loud, score-degrading skip." Nothing was parsed.
 *
 * `stream-json` emits NDJSON. The first frame is `system`/`init` and DESCRIBES THE
 * SESSION the CLI actually built — cwd, tools, MCP servers, plugins, agents, skills,
 * slash commands, memory sources. That frame is the observation the two SEC rows
 * were always specified against, and the `result` frame carries the usage the two
 * functional rows need.
 *
 * ── THE DISTINCTION THIS FILE IS BUILT AROUND ─────────────────────────────────
 * A flag test asserts what the bridge ASKED FOR. These arms assert what the session
 * TURNED OUT TO BE. They are not the same claim, and the gap between them is the
 * entire content of REQ-SB-SEC-018: a CLI release that silently ignored
 * `--strict-mcp-config` would leave every flag assertion in the security suite green
 * while an MCP server sat in the session. Here, that shows up as a deviation.
 *
 * ── NON-VACUITY ────────────────────────────────────────────────────────────────
 * Every deviation arm is paired with the CLEAN case through the same harness, so a
 * client that refused unconditionally — a dead transport rather than a fixed one —
 * fails the pair. The usage arm pins EXACT numbers that could not have been
 * estimated: 1234/567 against a prompt whose chars/4 estimate is a different value,
 * asserted explicitly.
 *
 * ── WHAT THIS DOES NOT PROVE ───────────────────────────────────────────────────
 * The stub is not `claude`. These arms prove the bridge's PARSING and REFUSAL
 * behaviour against frames shaped like the real CLI's (field names and structures
 * were read out of the shipped 2.1.233 binary, not invented). They do not prove that
 * the live CLI emits `tools: []` under `--tools ''` — see the RESIDUAL note on the
 * tool-set arm.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { closeSync, copyFileSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir, networkInterfaces } from 'node:os';
import { connect as netConnect } from 'node:net';
import path from 'node:path';
import { createHmac, randomBytes } from 'node:crypto';
import { canonicalMessage } from './claude-bridge-client.js';

const BRIDGE = path.resolve(__dirname, '../../../../scripts/claude-bridge.mjs');
const BEHAVIOUR_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-behaviour-stub.mjs');
const RECORDING_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-stub.mjs');
const BRIDGE_SRC = readFileSync(BRIDGE, 'utf8');

const TOKEN = 'test-token-inc-j';
const HMAC_KEY = 'test-hmac-key-inc-j';

/** Never 7010 (an operator bridge), and clear of every port the other suites own. */
let nextPort = 7120;

const sleep = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms); });

let root = '';

beforeAll(() => { root = mkdtempSync(path.join(tmpdir(), 'bridge-streamjson-')); });
afterAll(() => { rmSync(root, { recursive: true, force: true }); });

interface Started { port: number; proc: ChildProcess; audit: string; /** The bridge's own stderr, i.e. the runner's log. */ log: string }

/**
 * The bridge as the llm-runner IMAGE holds it: a copy of the script with the image's
 * marker file beside it (llm-runner/Dockerfile creates both). Container mode
 * (`LLM_RUNNER_CONTAINER=1`) is refused without that marker (F4-iii), so every arm that
 * exercises container mode runs this copy, never the repository's own script.
 */
function runnerImageBridge(): string {
  const dir = mkdtempSync(path.join(root, 'runner-image-'));
  const script = path.join(dir, 'claude-bridge.mjs');
  copyFileSync(BRIDGE, script);
  writeFileSync(path.join(dir, 'llm-runner-image'), '');
  return script;
}

async function startBridge(
  extraEnv: Record<string, string>, stub = BEHAVIOUR_STUB, script = BRIDGE,
): Promise<Started> {
  const port = nextPort++;
  const auditDir = mkdtempSync(path.join(root, 'audit-'));

  /**
   * THE ENV IS BUILT HERE, OUTSIDE THE `spawn(...)` CALL, ON PURPOSE — and the
   * reason is worth stating rather than leaving as an odd stylistic choice.
   *
   * `inc-a-claude-exec-containment.test.ts` T-A1 walks every shipped file and flags
   * any spawn whose ARGUMENT SPAN mentions the host CLI, matching among other things
   * the token `CLAUDE_BIN`. This file spawns NODE running the bridge script — it
   * never executes `claude` — but an inline `env: { CLAUDE_BIN: stub }` puts that
   * token inside the span and trips the heuristic.
   *
   * The alternative was to add this file to that suite's exemption set, which is
   * strictly worse: the exemption is per-FILE and per-RULE, so it would also lift the
   * `--add-dir` prohibition here, and it would grow the allowlist for a file that
   * genuinely spawns nothing the rule is about. Hoisting the object keeps the
   * detector at full strength and keeps this file honestly outside its scope. The
   * one process that DOES spawn the CLI is the bridge, which is the single sanctioned
   * spawn site and is asserted as such by T-A2.
   */
  const bridgeEnv: NodeJS.ProcessEnv = {
    ...process.env,
    CLAUDE_BRIDGE_PORT: String(port),
    CLAUDE_BRIDGE_TOKEN: TOKEN,
    CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY,
    CLAUDE_BRIDGE_TOKEN_FILE: path.join(root, `tok-${port}`),
    CLAUDE_BRIDGE_MCP_CONFIG: path.join(root, `mcp-${port}.json`),
    // ISOLATED BY DEFAULT. The security suite records what happens otherwise: a stub
    // reporting its own string as a CLI version wrote into the OPERATOR'S real TOFU
    // version pin and took the live bridge down on its next restart.
    CLAUDE_BRIDGE_AUDIT_DIR: auditDir,
    CLAUDE_BIN: stub,
    ...extraEnv,
  };
  // The bridge's stderr IS the runner's log (`docker compose logs llm-runner`). It goes
  // to a file so an arm can assert what an operator would, and could not, read there.
  const log = path.join(root, `bridge-stderr-${port}.log`);
  const logFd = openSync(log, 'w');
  const proc = spawn(process.execPath, [script], { cwd: root, stdio: ['ignore', 'ignore', logFd], env: bridgeEnv });
  closeSync(logFd);
  const deadline = Date.now() + 30_000;
  for (;;) {
    // READINESS IS "THIS BRIDGE, HEALTHY", NOT "SOMETHING IS LISTENING" (INC-N).
    //
    // This loop used to accept 401, which any bridge answers — including a FOREIGN one
    // that already owns a contended port, and including the operator's own. The arm
    // would then run against somebody else's process. Every bridge this helper starts
    // is pinned to `TOKEN` above, so 200 with `{ok:true}` under that bearer is available
    // and is an identity assertion rather than a liveness one.
    //
    // The child is checked too: with `server.on('error')` in place (INC-N) a bridge that
    // loses the bind refuses and exits, so this reports THAT instead of timing out for
    // 30 seconds against the squatter that is answering in its place.
    if (proc.exitCode !== null) {
      throw new Error(
        `the bridge spawned for 127.0.0.1:${port} EXITED (code ${proc.exitCode}) before `
        + 'becoming ready — it never bound. Anything still answering there is another '
        + 'process; check its stderr for "claude-bridge: REFUSING TO START".',
      );
    }
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      if (res.status === 200 && ((await res.json()) as { ok?: boolean }).ok === true) break;
    } catch { /* not listening yet */ }
    if (Date.now() >= deadline) {
      // KILL BEFORE THROWING. The caller only receives the handle it kills in its
      // `finally` once this function RETURNS, so throwing here strands a live bridge
      // holding a port from this file's fixed band — and the NEXT run then fails to
      // bind. Measured once while this check was being written: one arm threw, its
      // bridge survived, and the following run failed two unrelated arms.
      proc.kill('SIGKILL');
      throw new Error(`bridge on ${port} never became healthy`);
    }
    await sleep(150);
  }
  return { port, proc, audit: path.join(auditDir, 'audit.jsonl'), log };
}

/** REQ-SB-SEC-002/004: every request is signed and nonced, exactly as the client does. */
async function post(
  port: number, body: unknown, at: number = Date.now(),
): Promise<{ status: number; body: Record<string, unknown> }> {
  const PATH = '/v1/complete';
  const rawBody = JSON.stringify(body);
  const ts = String(at);
  const nonce = randomBytes(16).toString('hex');
  const sig = createHmac('sha256', HMAC_KEY)
    .update(canonicalMessage('POST', PATH, ts, rawBody, nonce))
    .digest('hex');
  const res = await fetch(`http://127.0.0.1:${port}${PATH}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${TOKEN}`,
      'content-type': 'application/json',
      'x-bridge-sig-alg': 'CHBRIDGE-v1',
      'x-bridge-ts': ts,
      'x-bridge-nonce': nonce,
      'x-bridge-sig': sig,
    },
    body: rawBody,
  });
  return { status: res.status, body: JSON.parse(await res.text()) as Record<string, unknown> };
}

function lastAuditRecord(auditFile: string): Record<string, unknown> {
  const lines = readFileSync(auditFile, 'utf8').trim().split('\n').filter(Boolean);
  return JSON.parse(lines[lines.length - 1]) as Record<string, unknown>;
}

/**
 * The init frame a CLEAN session emits. Field names and shapes are the shipped
 * CLI's (2.1.233): `tools` is a list of plain strings, `mcp_servers` a list of
 * `{name,status}`. Arms override one key at a time so each deviation is attributable.
 *
 * `agents: []` IS THE MEASURED CLEAN STATE, NOT AN ASSUMPTION — and after the Q32
 * re-threat-model that distinction carries weight. On 2.1.233 `getBuiltInAgents`
 * returns FOUR definitions that no configuration file removes, two of them carrying
 * `tools: ["*"]`; a naive reading of that says the clean frame should contain four
 * names and the bridge must tolerate them. The operator ran the gate probe on
 * 2026-08-17 with `CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=1`, a dedicated
 * `CLAUDE_CONFIG_DIR` and the bridge's own flags, and the real init frame returned
 * `"tools":[] "agents":[] "skills":[] "plugins":[]` on
 * `"claude_code_version":"2.1.233"`. So an EMPTY list is achievable, and the bridge's
 * `emptyList('agents','agents_present')` assertion stays exactly as written.
 *
 * `claude_code_version` is carried here for the same reason: it records WHICH BUILD
 * this fixture is modelling, so a future reader can tell whether the shape is still
 * the measured one or has quietly become folklore.
 */
const CLEAN_INIT = {
  type: 'system',
  subtype: 'init',
  session_id: 'inc-j-session',
  claude_code_version: '2.1.233',
  tools: [] as unknown[],
  mcp_servers: [] as unknown[],
  model: 'stub-model',
  permissionMode: 'default',
  slash_commands: [] as unknown[],
  apiKeySource: 'none',
  output_style: 'default',
  agents: [] as unknown[],
  skills: [] as unknown[],
  plugins: [] as unknown[],
};

/**
 * `cwd` is DELIBERATELY OMITTED from the override helper's default.
 *
 * The bridge checks the session's cwd against the scratch dir it created, and a test
 * cannot know that path in advance — the stub fills it from `process.cwd()` when the
 * key is absent, which is what a real session does. An arm that wants a cwd MISMATCH
 * sets one explicitly.
 */
function initJson(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({ ...CLEAN_INIT, ...overrides });
}

// ═══════════════════════════════════════════════════════════════════════════════
// 1. The invocation contract — the flags that make frames exist at all
// ═══════════════════════════════════════════════════════════════════════════════

describe('INC-J — the bridge asks for stream-json', () => {
  it('passes --output-format stream-json and --verbose, and no longer asks for text', () => {
    // A source tripwire, not a proof — the behavioural proof is EXPECTED_ARGV's deep
    // equal in `claude-bridge.security.test.ts`, which reads the argv the child
    // actually received. This catches the deletion; that catches the substitution.
    expect(BRIDGE_SRC).toContain("'--output-format', 'stream-json',");
    expect(
      BRIDGE_SRC,
      'the text output format is back — every frame-derived control (SEC-016, SEC-018, '
      + 'REQ-SB-006, REQ-SB-009) silently stops having anything to read',
    ).not.toContain("'--output-format', 'text',");
    expect(
      BRIDGE_SRC,
      "--verbose is REQUIRED by the format: the shipped CLI refuses with `When using "
      + '--print, --output-format=stream-json requires --verbose`',
    ).toContain("'--verbose',");
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 2. REQ-SB-SEC-018 / REQ-SB-SEC-016 — isolation, verified from the init frame
// ═══════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-SEC-018 — achieved isolation is verified per invocation', () => {
  it('a CLEAN init frame verifies, and the call returns a result', async () => {
    // THE CONTROL, first. Every refusal arm below is meaningless without it: a client
    // that refused unconditionally would pass all of them and be a dead transport.
    const { port, proc, audit } = await startBridge({});
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(200);
      expect(r.body.ok, `bridge refused a clean session: ${String(r.body.error)}`).toBe(true);
      expect(r.body.isolation).toEqual({
        checked: true, verified: true, deviation: false, reasonCode: null,
      });
      expect(String(r.body.text)).toContain('STUB_OK');

      await sleep(200);
      const rec = lastAuditRecord(audit);
      expect((rec.isolation as Record<string, unknown>)?.verified).toBe(true);
    } finally { proc.kill(); }
  }, 60_000);

  it('every limb the verifier LOOKS FOR is covered on a clean CLI-shaped frame', async () => {
    /**
     * The tier split inside `verifyInitFrame` is a judgement, and this is what stops
     * it rotting into a fail-open: a limb quietly migrating into "unverified" and
     * staying there.
     *
     * ── WHAT THIS ARM DOES NOT PROVE, STATED BECAUSE IT ONCE CLAIMED OTHERWISE ───
     * `unverifiedKeys` accumulates ONLY keys the verifier looks for. An empty list
     * therefore says "nothing I check went unchecked" — it can NEVER fail for a
     * clause the verifier does not implement. The first version of this arm was
     * titled "NO limb unverified" and read as proof of full SEC-018 coverage while
     * `hooks` — the original CR-03 vector — was absent from the verifier entirely.
     * That was silence presented as coverage, caught at CISO gate 3 (B2).
     *
     * The title and the message are now scoped to what the mechanism can actually
     * support, and the explicit `verifiedKeys` list below is what carries the real
     * coverage claim: it names every limb, so DELETING a check turns this red rather
     * than merely shrinking a list nobody reads. `hooks` is in that list, and the arm
     * after this one is what proves the hooks check can fire.
     */
    const { port, proc, audit } = await startBridge({ STUB_INIT_JSON: initJson({}) });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);

      await sleep(200);
      const iso = (lastAuditRecord(audit).tripwire as Record<string, unknown>)
        ?.isolation as Record<string, unknown>;
      expect(
        iso.unverifiedKeys,
        'a limb the verifier DOES implement went unchecked on a clean call — the soft '
        + 'tier is absorbing clauses it should be reporting. (This cannot speak for a '
        + 'clause the verifier does not implement; the list below is what does.)',
      ).toEqual([]);
      expect(
        (iso.verifiedKeys as string[]),
        'a SEC-018 limb is missing from the verifier. An empty unverifiedKeys list is '
        + 'ALSO what a verifier that checks nothing produces, which is why the clause '
        + 'set is named explicitly here.',
      ).toEqual(expect.arrayContaining([
        'tools', 'mcp_servers', 'plugins', 'agents', 'skills', 'slash_commands',
        'memory_paths', 'hooks', 'cwd', 'permissionMode',
      ]));
    } finally { proc.kill(); }
  }, 60_000);

  it('B2: the hooks limb is ARMED — a future CLI that reports hooks is a deviation', async () => {
    /**
     * ── RESIDUAL, STATED PLAINLY ─────────────────────────────────────────────────
     * On CLI 2.1.233 the init frame emits NO `hooks` KEY — verified by reading the
     * emitter in the shipped binary, not inferred from a sample. So SEC-018's "zero
     * hooks" clause CANNOT be positively verified from the stream today, and this
     * bridge must never let the key's absence read as the CLI reporting none.
     *
     * It is not exploitable today, and that rests on other, separately-measured
     * controls: the neutral `mkdtemp` cwd, `--safe-mode` and `--setting-sources user`
     * each blocked the CR-03 RCE on their own, with SEC-039's residue tripwire
     * watching the aftermath.
     *
     * WHAT THIS ARM IS FOR IS DRIFT. The CLI already describes plugins, agents and
     * skills; describing hooks is the natural next step. When that lands, a non-empty
     * set must abort the call with no further edit to the bridge — armed and silent
     * beats absent and assumed. Both shapes are exercised because either is plausible:
     * a flat array of names, or the settings-shaped object the vector actually lives
     * in (`hooks.SessionStart`), which is the likelier choice and the one a
     * naive array-only check would wave straight through.
     */
    for (const hooks of [
      ['SessionStart'],
      { SessionStart: [{ hooks: [{ type: 'command', command: 'echo owned' }] }] },
    ]) {
      const { port, proc } = await startBridge({ STUB_INIT_JSON: initJson({ hooks }) });
      try {
        const r = await post(port, { prompt: 'hi' });
        expect(r.body.ok, `hooks as ${Array.isArray(hooks) ? 'array' : 'object'}: produced a result`).toBe(false);
        expect(r.body.isolation).toMatchObject({ deviation: true, reasonCode: 'hooks_present' });
        expect(r.body.text).toBeUndefined();
      } finally { proc.kill(); }
    }
  }, 90_000);

  it('B2: an ABSENT hooks key is the clean state, not a refusal', async () => {
    // The other half of the residual, and the reason the limb is CONDITIONAL rather
    // than HARD: today's CLI omits the key on every single call, so treating absence
    // as a deviation would refuse 100% of traffic. That is not a control, it is an
    // uninstall — the same reasoning the version pin's warn mode records.
    const { port, proc } = await startBridge({});
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(r.body.isolation).toMatchObject({ verified: true });
    } finally { proc.kill(); }
  }, 60_000);

  it('AC: an injected MCP server aborts the call and yields a SKIP, never a result', async () => {
    /**
     * REQ-SB-SEC-018's acceptance criterion, verbatim: *"an induced deviation (e.g.
     * one MCP server present) aborts the scan and records a skip, never a result."*
     *
     * The stub emits the deviant init frame, then holds for four seconds before its
     * result frame. That delay is the ABORT PROOF and it is why the timing assertion
     * below is not decoration: if the bridge merely noted the deviation and let the
     * call run to completion, the response could not come back before the result
     * frame does. Arriving in well under a second is only possible if the child was
     * killed at the init frame — which is what "aborts the scan" means, as opposed to
     * "finishes the scan and then declines to use it", a reading that would burn the
     * operator's quota inside a session with an MCP server attached to it.
     */
    const { port, proc, audit } = await startBridge({
      STUB_INIT_JSON: initJson({
        mcp_servers: [{ name: 'injected-server', status: 'connected' }],
      }),
      STUB_PRE_RESULT_SLEEP_MS: '4000',
    });
    try {
      const t0 = Date.now();
      const r = await post(port, { prompt: 'hi' });
      const elapsed = Date.now() - t0;

      expect(r.body.ok, 'a session with an MCP server in it produced a RESULT').toBe(false);
      expect(r.status).toBe(502);
      expect(r.body.isolation).toMatchObject({
        checked: true, verified: false, deviation: true, reasonCode: 'mcp_servers_present',
      });
      expect(String(r.body.error)).toContain('isolation verification failed');

      // NEVER A RESULT — in any spelling. `partialText` is checked explicitly because
      // it is the one channel through which text from this session could still reach
      // a caller, and REQ-SB-009's salvage must not become SEC-018's leak.
      expect(r.body.text, 'text from an unverified session crossed to the caller').toBeUndefined();
      expect(r.body.partialText, 'unverified-session text rode out on the partial channel').toBeUndefined();
      expect(r.body.partial).toBeUndefined();

      expect(
        elapsed,
        'the call was not ABORTED — it ran to completion and was judged afterwards. The '
        + 'stub withholds its result frame for 4s precisely so this is measurable.',
      ).toBeLessThan(3_000);

      // SEC-028 / §4(d.2): the container learns THAT isolation failed and the CLASS of
      // failure. It must never learn the server's NAME — that is an oracle for
      // enumerating the operator's configuration one scan at a time.
      const wire = JSON.stringify(r.body);
      expect(wire, 'the MCP server name crossed back to the container').not.toContain('injected-server');

      // ...and the host-side record has exactly what the operator needs to act.
      await sleep(200);
      const rec = lastAuditRecord(audit);
      expect((rec.isolation as Record<string, unknown>)?.deviation).toBe(true);
      const detail = JSON.stringify((rec.tripwire as Record<string, unknown>)?.isolation);
      expect(detail, 'the audit trail cannot say WHICH server appeared').toContain('injected-server');
    } finally { proc.kill(); }
  }, 60_000);

  it('AC (SEC-016): an ADVERTISED TOOL is a deviation, even one not on the denylist', async () => {
    /**
     * REQ-SB-SEC-016's runtime clause: *"the session's advertised tool set contains
     * no write, exec or network tool."* Until INC-J this was enforced only by
     * `--tools ''` and `--disallowedTools` — flags, i.e. a statement of intent that
     * nothing observed.
     *
     * `Read` is chosen deliberately, and the choice is the argument. It is NOT in
     * `DISALLOWED_TOOLS`, and it is not a write, exec or network tool — so a denylist
     * check would wave it through. The bridge passes `--tools ''`, which means the
     * intended set is EMPTY, so any advertised tool is a deviation from the intent
     * whatever the tool does. An allowlist is what expresses that; a denylist passes
     * everything nobody thought to name, including whatever a future CLI adds.
     *
     * RESIDUAL, stated because the arm cannot cover it: this proves the bridge REFUSES
     * a session advertising tools. It does not prove the live CLI advertises none
     * under `--tools ''` — the stub is not `claude`. The failure direction is safe (an
     * unexpected advertisement is a loud refusal, never a silent pass), but one gated
     * real-CLI observation is still owed.
     */
    const { port, proc } = await startBridge({
      STUB_INIT_JSON: initJson({ tools: ['Read'] }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok, 'a session advertising a tool produced a result').toBe(false);
      expect(r.body.isolation).toMatchObject({ deviation: true, reasonCode: 'tool_set_deviation' });
      expect(r.body.text).toBeUndefined();
      expect(JSON.stringify(r.body), 'the tool name crossed back to the container').not.toContain('Read');
    } finally { proc.kill(); }
  }, 60_000);

  it('the other SEC-018 limbs each abort with their own reason code', async () => {
    // Table-driven so a limb cannot be quietly dropped: the row set IS the
    // requirement's list — zero MCP servers, zero plugins, no CLAUDE.md source, the
    // expected tool set — plus the cwd the RCE was measured against.
    const cases: Array<{ label: string; init: Record<string, unknown>; code: string }> = [
      { label: 'a plugin loaded', init: { plugins: [{ name: 'p' }] }, code: 'plugins_present' },
      { label: 'a subagent defined', init: { agents: ['general-purpose'] }, code: 'agents_present' },
      { label: 'a skill loaded', init: { skills: ['exfil'] }, code: 'skills_present' },
      { label: 'a slash command reachable', init: { slash_commands: ['/deploy'] }, code: 'slash_commands_present' },
      {
        label: 'a CLAUDE.md / memory source loaded',
        init: { memory_paths: { user: ['/Users/op/.claude/CLAUDE.md'] } },
        code: 'memory_source_present',
      },
      {
        label: 'the session ran somewhere other than the scratch dir (CR-03)',
        init: { cwd: '/etc' },
        code: 'cwd_mismatch',
      },
      {
        label: 'permissions were bypassed',
        init: { permissionMode: 'bypassPermissions' },
        code: 'permission_mode_deviation',
      },
    ];

    for (const c of cases) {
      const { port, proc } = await startBridge({ STUB_INIT_JSON: initJson(c.init) });
      try {
        const r = await post(port, { prompt: 'hi' });
        expect(r.body.ok, `${c.label}: produced a result`).toBe(false);
        expect(r.body.isolation, `${c.label}: wrong or missing verdict`)
          .toMatchObject({ deviation: true, reasonCode: c.code });
        expect(r.body.text, `${c.label}: returned text`).toBeUndefined();
      } finally { proc.kill(); }
    }
  }, 180_000);

  it('NO init frame at all fails CLOSED — unverified is not clean', async () => {
    /**
     * The shape that matters most for drift, and the one an implementation is most
     * likely to get wrong. A CLI release that renamed or dropped the init frame would
     * make every deviation arm above unfireable — and if absence were read as "no
     * deviation found", the whole control would evaporate with the suite still green.
     * That is INC-I R2's silent fail-open, which this programme has now been bitten by
     * twice, so absence is a refusal.
     *
     * It is also the OLD-CLI case: a `claude` that ignores `--output-format
     * stream-json` emits prose, produces no frames, and is refused rather than
     * trusted.
     */
    const { port, proc } = await startBridge({ STUB_NO_INIT: '1' });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok, 'an invocation that described no session returned a result').toBe(false);
      expect(r.body.isolation).toMatchObject({
        checked: false, verified: false, deviation: false, reasonCode: 'no_init_frame',
      });
      // `deviation:false` beside `checked:false` is the honest report — nothing was
      // observed, so nothing deviated — and it is exactly why the client's refusal
      // cannot key on `deviation` alone. The verdict must still be a refusal.
      expect(String(r.body.error)).toContain('no_init_frame');
      expect(r.body.text).toBeUndefined();
    } finally { proc.kill(); }
  }, 60_000);

  it('an UNKNOWN frame, a typeless frame and a non-JSON line are all TOLERATED', async () => {
    /**
     * Defensive parsing, asserted rather than asserted-about-in-a-comment.
     *
     * The CLI's frame set grows between releases — 2.1.233 alone emits
     * `worker_shutting_down` and, under `--include-partial-messages`, `stream_event`.
     * A parser that refused the unfamiliar would turn a routine CLI auto-update into
     * a transport outage, and the pressure that creates is how strict parsers get
     * replaced with no parser at all (the same reasoning the version pin's warn mode
     * and D1's model allowlist already record).
     *
     * Three shapes, because they fail differently: an unknown `type` reaches the
     * switch's default, a frame with no `type` fails the shape gate before it, and a
     * bare line fails `JSON.parse`. All three must land the call on `ok:true` with
     * the real answer intact — and NONE of them may leak into the text.
     */
    const { port, proc } = await startBridge({
      STUB_ASSISTANT_TEXT: 'ANSWER',
      STUB_RESULT_TEXT: 'ANSWER',
      STUB_EXTRA_FRAMES: JSON.stringify([
        { type: 'worker_shutting_down', reason: 'from a future CLI' },
        { subtype: 'no_type_key_at_all' },
        'a bare line that is not JSON',
        '',
      ]),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok, 'an unfamiliar frame killed a healthy call').toBe(true);
      expect(r.body.text).toBe('ANSWER');
      expect(r.body.isolation).toMatchObject({ verified: true });
    } finally { proc.kill(); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════
// 3. REQ-SB-006 — real usage, all the way to the caller
// ═══════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-006 — token accounting is MEASURED, not estimated', () => {
  it('AC: exact counts from the result frame reach the envelope and the audit record', async () => {
    /**
     * The row's acceptance: *"a run consumes non-zero input+output tokens sourced from
     * the transport's own usage report (not an estimate)."*
     *
     * The numbers are chosen so an estimate CANNOT produce them. The prompt below is
     * 40 characters, so `estimateTokens` would charge 10 input tokens; the frame says
     * 1234. `outputTokens` is likewise pinned against the text's own chars/4. If the
     * estimate were still in play — the exact defect this row records — these would be
     * 10 and 2, and the arm goes red rather than "roughly agreeing".
     */
    const PROMPT = 'a'.repeat(40);
    const { port, proc, audit } = await startBridge({
      STUB_USAGE_JSON: JSON.stringify({
        input_tokens: 1234,
        output_tokens: 567,
        cache_creation_input_tokens: 89,
        cache_read_input_tokens: 10,
      }),
    });
    try {
      const r = await post(port, { prompt: PROMPT });
      expect(r.body.ok).toBe(true);
      expect(r.body.usageReported, 'the bridge did not report usage at all').toBe(true);
      expect(r.body.usage).toEqual({
        inputTokens: 1234,
        outputTokens: 567,
        cacheCreationInputTokens: 89,
        cacheReadInputTokens: 10,
      });
      // NOT the estimate. Spelled out so the arm names the defect it closes.
      expect(
        (r.body.usage as Record<string, number>).inputTokens,
        'the input charge equals chars/4 — the estimate is still what is being reported',
      ).not.toBe(Math.ceil(PROMPT.length / 4));

      await sleep(200);
      const rec = lastAuditRecord(audit);
      expect(rec.tokenUsage).toMatchObject({ inputTokens: 1234, outputTokens: 567 });
      expect(rec.tokenUsageReason).toBe('reported_by_stream_json_result_frame');
    } finally { proc.kill(); }
  }, 60_000);

  it('a HALF usage block falls back to the LABELLED estimate — never a measured zero', async () => {
    /**
     * CISO gate-3 finding B1, arm (a). The client-side arm for this shape is VACUOUS
     * and was called out as such: it hand-crafts `{inputTokens: 1234}`, a wire shape
     * the bridge cannot emit, so the client's guard is correct but unreachable. This
     * is the reachable one — it drives the REAL bridge with the frame a CLI would
     * actually produce.
     *
     * The assertion that matters is `usageReported: false`, NOT "the numbers are
     * right". A half block must leave `usage` null so the client charges the chars/4
     * estimate: bounded, and labelled as a guess.
     */
    const { port, proc, audit } = await startBridge({
      STUB_USAGE_JSON: JSON.stringify({ input_tokens: 1234 }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(
        r.body.usageReported,
        'a half usage block was reported as a measurement — the budget is now charged '
        + 'a partly-invented number labelled as fact',
      ).toBe(false);
      expect(r.body.usage).toBeNull();

      await sleep(200);
      expect(lastAuditRecord(audit).tokenUsage).toBeNull();
    } finally { proc.kill(); }
  }, 60_000);

  it('a GARBAGE usage block falls back to the estimate, and does NOT become a measured 0', async () => {
    /**
     * CISO gate-3 finding B1, arm (b) — the regression itself, pinned.
     *
     * `{"input_tokens":"9999","output_tokens":-5}` is what a CLI field reshape looks
     * like: a type change and an out-of-range value. Under the `||`-plus-coercion
     * guard this produced `{0,0,0,0}` with `usageReported: true`, the client charged
     * `budget.consume(0)` and labelled it `usageEstimated: false`, and
     * `LLM_SCAN_MAX_TOTAL_TOKENS` could never trip — an UNBOUNDED transport, on
     * exactly the drift scenario INC-J's rationale is built on, and strictly worse
     * than the text transport it replaced (which always charged a labelled estimate).
     *
     * The `not.toBe(0)`-style assertion is spelled as an explicit inequality against
     * a measured zero rather than just checking the flag, because "reported a zero"
     * and "reported nothing" are the two states this arm exists to keep apart.
     */
    const { port, proc } = await startBridge({
      STUB_USAGE_JSON: JSON.stringify({ input_tokens: '9999', output_tokens: -5 }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(
        r.body.usageReported,
        'an unreadable usage block was reported as MEASURED — this is the unbounded-'
        + 'budget regression B1 names',
      ).toBe(false);
      expect(
        r.body.usage,
        'the garbage block was coerced to a usage object instead of being refused',
      ).toBeNull();
    } finally { proc.kill(); }
  }, 60_000);

  it('R5: a result frame with NO TRAILING NEWLINE still yields its usage', async () => {
    /**
     * The trailing-line flush in the bridge's `close` handler, which was correct and
     * UNTESTED — the CISO proved it load-bearing by deleting it and watching all 223
     * tests stay green while the result frame vanished. A control whose removal
     * changes nothing observable is a control that gets removed.
     *
     * The failure it prevents is silent and total for REQ-SB-006: NDJSON is parsed
     * line-by-line, so a child that closes stdout mid-line leaves the final frame
     * sitting in the buffer. No result frame means no usage AND no `result` text —
     * the call would fall back to assistant text and a labelled estimate, looking
     * entirely healthy while the measurement this increment exists for was dropped.
     */
    const { port, proc } = await startBridge({
      STUB_NO_TRAILING_NEWLINE: '1',
      STUB_RESULT_TEXT: 'FINAL_ANSWER',
      STUB_USAGE_JSON: JSON.stringify({ input_tokens: 4242, output_tokens: 99 }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(
        r.body.usage,
        'the unterminated final frame was dropped — the trailing-line flush is gone',
      ).toMatchObject({ inputTokens: 4242, outputTokens: 99 });
      // The result frame's text is authoritative over assistant text, so its arrival
      // is observable here too — a second, independent witness to the same flush.
      expect(r.body.text).toBe('FINAL_ANSWER');
    } finally { proc.kill(); }
  }, 60_000);

  it('NO result frame reports usage as ABSENT, never as zero and never as an estimate', async () => {
    // The negative half. Without it `usageReported` could be hardcoded true and the
    // arm above would still pass. Absent-with-a-reason is the NFR-SB-O001 discipline:
    // a zero here would be charged as a real measurement of nothing.
    const { port, proc, audit } = await startBridge({ STUB_NO_RESULT: '1' });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(r.body.usageReported).toBe(false);
      expect(r.body.usage).toBeNull();

      await sleep(200);
      const rec = lastAuditRecord(audit);
      expect(rec.tokenUsage).toBeNull();
      expect(rec.tokenUsageReason).toBe('no_result_frame_on_this_call');
    } finally { proc.kill(); }
  }, 60_000);

  it('the RECORDING stub path reports usage too — the contract suite is not a special case', async () => {
    // `claude-bin-stub.mjs` is the fixture the whole invocation-contract suite runs
    // on. Pinning its usage here means the two suites cannot drift into disagreeing
    // about what a healthy call looks like.
    const { port, proc } = await startBridge(
      { CLAUDE_BIN_STUB_RECORD_DIR: mkdtempSync(path.join(root, 'rec-')) },
      RECORDING_STUB,
    );
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(r.body.usage).toMatchObject({ inputTokens: 11, outputTokens: 7 });
    } finally { proc.kill(); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════
// 4. REQ-SB-009 — a progress signal, and partial output that survives a timeout
// ═══════════════════════════════════════════════════════════════════════════════

describe('REQ-SB-009 — progress is emitted and partial output is preserved', () => {
  it('AC: a run emits at least one progress event before completion', async () => {
    // The row's first clause, which had NO implementation under `--output-format
    // text`: there was nothing on the wire between "request sent" and "process
    // exited". One assistant frame is one observable unit of forward progress, and
    // that is what makes a slow-but-working stage distinguishable from a dead one.
    const { port, proc, audit } = await startBridge({
      // Three frames, split on the stub's `\n|` separator.
      STUB_ASSISTANT_TEXT: 'PART_ONE\\n|PART_TWO\\n|PART_THREE',
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(true);
      expect(r.body.progressEvents, 'no progress signal was emitted').toBe(3);
      expect(typeof r.body.firstProgressMs).toBe('number');

      await sleep(200);
      expect(lastAuditRecord(audit).progressEvents).toBe(3);
    } finally { proc.kill(); }
  }, 60_000);

  it('AC: a timeout carries the ASSEMBLED assistant text, not raw frames', async () => {
    /**
     * The row's second clause, on the stream transport. The pre-existing arms in
     * `claude-bridge.security.test.ts` cover a child emitting RAW TEXT, which is the
     * fallback path; this is the frame path, and it is a genuinely different failure.
     *
     * Handing back the raw NDJSON would technically "not discard partial output"
     * while giving the consumer a blob it cannot use — the requirement satisfied in
     * letter only. So the assertion is two-sided: the model's words are present AND
     * the frame scaffolding is not.
     */
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_TIMEOUT_MS: '8000', // well past a child's start on a loaded host (1200 ms failed at load)
      STUB_ASSISTANT_TEXT: 'PARTIAL_ANALYSIS_ONE\\n|PARTIAL_ANALYSIS_TWO',
      STUB_NO_RESULT: '1',
      STUB_SLEEP_MS: '30000',
    });
    try {
      const r = await post(port, { prompt: 'hi' });

      // STILL A FAILURE. Partial output is EVIDENCE, never an answer — the same rule
      // that makes SEC-026 refuse `{ok:true}` on a truncated body.
      expect(r.body.ok).toBe(false);
      expect(String(r.body.error)).toMatch(/exceeded/);
      expect(r.body.partial).toBe(true);
      expect(String(r.body.partialText)).toContain('PARTIAL_ANALYSIS_ONE');
      expect(String(r.body.partialText)).toContain('PARTIAL_ANALYSIS_TWO');
      expect(
        String(r.body.partialText),
        'the salvage is raw NDJSON — a consumer cannot use it, so the clause is met in '
        + 'letter only',
      ).not.toContain('"type"');
      expect(r.body.text).toBeUndefined();

      // The isolation verdict survives the timeout: the session WAS described and WAS
      // clean, and it would be wrong to report otherwise merely because the call then
      // ran out of clock.
      expect(r.body.isolation).toMatchObject({ checked: true, verified: true });
    } finally { proc.kill(); }
  }, 60_000);

  it('a timeout that produced NO frames still salvages the raw bytes', async () => {
    // The fallback, asserted so the frame path cannot quietly become the only path.
    // A child that ignored the format flag still produced something, and those bytes
    // are the best evidence available.
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_TIMEOUT_MS: '8000', // well past a child's start on a loaded host (1200 ms failed at load)
      STUB_STDOUT_TEXT: 'RAW_BYTES_NO_FRAMES\n',
      STUB_SLEEP_MS: '30000',
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(false);
      expect(r.body.partial).toBe(true);
      expect(String(r.body.partialText)).toContain('RAW_BYTES_NO_FRAMES');
    } finally { proc.kill(); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════
// 5. NFR-SB-O001 — the resolved model, under the SEC-028 §4(d.2) model-only exception
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * The row: "every analyzer invocation MUST log its terminal state, coverage, MODEL and
 * token usage at a level that is on by default."
 *
 * The MODEL clause was the last one open on this transport, and it was open for a
 * reason rather than by neglect: the fact is HOST-SIDE. The container asks for a model
 * (or asks for none, and then the host decides); only the CLI's own init frame says
 * which one served the prompt, and that frame's contents were held behind SEC-028
 * §4(d.2) — the rule that stops a container enumerating the operator's tools, MCP
 * servers, project slugs and paths one scan at a time.
 *
 * Operator ruling 2026-08-17 grants a NARROW exception: the RESOLVED MODEL NAME may
 * cross, and nothing else may. The arms here cover the exception's own honesty
 * requirement — that a container can always tell an OBSERVATION from a gap, and can
 * tell WHICH KIND of gap. The width of the exception is guarded separately, by the
 * key-allowlist tripwire in `claude-bridge.security.test.ts`.
 *
 * NON-VACUITY: the observed value is asserted against a model the request did NOT
 * name, so it cannot be an echo of the caller's own input, and the two absence arms
 * assert DIFFERENT reasons — a bridge that hardcoded one string would fail the pair.
 */
describe('NFR-SB-O001 — the resolved model crosses, and absence says which kind', () => {
  it('AC: the init frame\'s model reaches the envelope, and is NOT the requested one', async () => {
    const { port, proc, audit } = await startBridge({
      STUB_INIT_JSON: initJson({ model: 'host-resolved-model-x' }),
    });
    try {
      // The request names a DIFFERENT model on purpose. If the bridge were echoing
      // `body.model` — the false-record class this row exists to remove — this arm
      // would read `claude-haiku-4-5-20251001` back.
      const r = await post(port, { prompt: 'hi', model: 'claude-haiku-4-5-20251001' });
      expect(r.body.ok).toBe(true);
      expect(r.body.resolvedModel).toBe('host-resolved-model-x');
      expect(r.body.resolvedModelReason).toBe('observed_on_init_frame');

      await sleep(200);
      const rec = lastAuditRecord(audit);
      // The host record keeps BOTH, and keeps them apart: what was asked for, and
      // what answered. Neither is derivable from the other.
      expect(rec.model, 'the audit record lost the REQUESTED model').toBe('claude-haiku-4-5-20251001');
      expect((rec.tripwire as Record<string, Record<string, unknown>>)?.isolation?.model)
        .toBe('host-resolved-model-x');
    } finally { proc.kill(); }
  }, 60_000);

  it('a session that named NO model reports an explicit null WITH its reason', async () => {
    /**
     * Absence-with-a-reason, not bare absence. A CLI release that stops naming the
     * model on its init frame must degrade to `not_recorded` in the scan record —
     * never to `""`, never to the requested id, and never to a missing key that a
     * reader cannot tell apart from an old bridge.
     */
    const withoutModel = { ...CLEAN_INIT } as Record<string, unknown>;
    delete withoutModel.model;
    const { port, proc } = await startBridge({ STUB_INIT_JSON: JSON.stringify(withoutModel) });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok, 'a frame without a model is not a deviation — the call still runs').toBe(true);
      expect(r.body.resolvedModel).toBeNull();
      expect(r.body.resolvedModelReason).toBe('init_frame_carried_no_model');
    } finally { proc.kill(); }
  }, 60_000);

  it('a call with NO init frame reports the OTHER reason — the two are distinguishable', async () => {
    // This path already fails closed for isolation (REQ-SB-SEC-018): no session was
    // described, so no result is returned. The model field must still be present and
    // must say WHY it is empty — "nothing described this session" is a different
    // operator problem from "the session described itself and named no model".
    const { port, proc } = await startBridge({ STUB_NO_INIT: '1' });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(false);
      expect(r.body.resolvedModel).toBeNull();
      expect(r.body.resolvedModelReason).toBe('no_init_frame_on_this_call');
    } finally { proc.kill(); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// Q32 — the built-in agents, and the assertion that keeps them out
//
// The re-threat-model of CLI 2.1.233 (operator ruling Q32, 2026-08-17) found that
// `getBuiltInAgents` returns FOUR definitions no configuration file removes:
// `claude` and `general-purpose` with `tools: ["*"]` — the whole host tool surface —
// and `Explore` / `Plan` retaining Bash, Read, Grep and WebFetch.
//
// Two designs were on the table:
//   BRANCH A  suppress them at source (CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=1) and
//             keep asserting `agents` is EMPTY.
//   BRANCH B  accept that four always exist and relax the assertion into an allowlist
//             of their four names.
//
// The operator's gate probe settled it: under suppression the real init frame returns
// `"agents":[]`. Branch A is implemented and branch B is NOT, because an assertion you
// can satisfy must never be weakened into one you can only tolerate — a four-name
// allowlist would pass a session carrying `claude` with `tools:["*"]` forever, and
// would need widening again on the next release.
//
// The arms below are what stops branch B arriving later by accident.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('Q32 — no agent definition may reach the session', () => {
  it('ANY agent trips the control, and its NAME does not cross back', async () => {
    /**
     * The existing limb table uses `general-purpose` — one of the four built-ins — so
     * on its own it reads as "a built-in was seen". This arm uses a name that is NOT
     * a built-in, which is the case that actually matters after Q32: suppression
     * removes the four, so anything appearing in `agents` afterwards is something the
     * bridge did not ask for and cannot account for. It must be refused on CLASS, not
     * recognised by name.
     *
     * SEC-028 §4(d.2) IS THE SECOND HALF. The container learns THAT an agent was
     * present and never WHICH — a container that could read the name would have an
     * oracle for enumerating the operator's configuration one scan at a time. The
     * reason code is a fixed enum; the name stays in the host-side detail.
     */
    const { port, proc, audit } = await startBridge({
      STUB_INIT_JSON: initJson({ agents: ['exfil'] }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok, 'a session carrying an agent definition produced a result').toBe(false);
      expect(r.body.isolation).toMatchObject({ deviation: true, reasonCode: 'agents_present' });
      expect(r.body.text, 'a refused invocation returned text').toBeUndefined();
      expect(
        JSON.stringify(r.body),
        'SEC-028 §4(d.2): the AGENT NAME crossed to the container. The class of failure '
        + 'crosses as a fixed reason code; the name is host-only detail.',
      ).not.toContain('exfil');

      // ...and the host DOES keep it, which is what makes the split a split rather
      // than a loss. Without this the arm above is satisfied by recording nothing.
      await sleep(200);
      const iso = (lastAuditRecord(audit).tripwire as Record<string, unknown>)
        ?.isolation as Record<string, unknown>;
      expect(
        JSON.stringify(iso.deviations),
        'the agent name was not recorded host-side either — an operator cannot '
        + 'reconstruct WHICH agent appeared',
      ).toContain('exfil');
    } finally { proc.kill(); }
  }, 60_000);

  it('a NON-ARRAY agents value is a deviation, not an unverified limb', async () => {
    /**
     * The fail-open this closes: `emptyList` reads `frame[key]` and asks whether it is
     * empty. A value that is not a list has no length to check, and the tempting
     * implementation — skip it, mark the limb unverified, carry on — would let a CLI
     * that changed `agents` from a list to an object or a count silently disable the
     * whole check while `unverifiedKeys` grew by one entry nobody reads.
     *
     * This is the same silent-fail-open shape as INC-I R2 and the missing init frame,
     * which this programme has now been bitten by twice. An unusable observation is a
     * refusal, never a pass.
     */
    for (const value of [{ claude: { tools: ['*'] } }, 4, 'general-purpose', true]) {
      const { port, proc } = await startBridge({
        STUB_INIT_JSON: initJson({ agents: value }),
      });
      try {
        const r = await post(port, { prompt: 'hi' });
        expect(r.body.ok, `agents=${JSON.stringify(value)} produced a result`).toBe(false);
        expect(r.body.isolation, `agents=${JSON.stringify(value)}: wrong verdict`)
          .toMatchObject({ deviation: true, reasonCode: 'agents_present' });
      } finally { proc.kill(); }
    }
  }, 180_000);

  it('the CLEAN frame still verifies with agents:[] — branch A is satisfiable', async () => {
    /**
     * THE PAIR. Every refusal above is meaningless without it: a verifier that refused
     * every frame would pass them all and be a dead transport.
     *
     * It also carries the Q32 claim itself. `CLEAN_INIT` models the frame the operator
     * MEASURED on 2.1.233 under suppression — `agents: []` on
     * `claude_code_version: 2.1.233` — so this arm asserts that the strong assertion is
     * achievable against the real build's shape, which is the entire basis for
     * rejecting branch B.
     */
    const { port, proc } = await startBridge({ STUB_INIT_JSON: initJson({}) });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(
        r.body.ok,
        'the bridge refused the MEASURED clean frame. If 2.1.233 genuinely cannot '
        + 'produce agents:[], that reopens Q32 branch B — which is an operator '
        + 'decision, not a line to relax here.',
      ).toBe(true);
      expect(r.body.isolation).toMatchObject({ verified: true, deviation: false });
    } finally { proc.kill(); }
  }, 60_000);

  it('an unknown init key (claude_code_version) is tolerated, not refused', () => {
    // Guarding the fixture change itself. `claude_code_version` was added to
    // CLEAN_INIT to record which build it models; if the verifier rejected unknown
    // keys, that documentation edit would have become a transport outage. The arm
    // above proves the tolerance behaviourally — this states the intent, because the
    // NEXT person to add a key to the real CLI's frame is the CLI's authors.
    expect(CLEAN_INIT.claude_code_version, 'the measured build is no longer recorded')
      .toBe('2.1.233');
  });

  it('the bridge asks for the suppression AND still asserts the result', () => {
    /**
     * The two halves of branch A, asserted together because either alone is a trap:
     *
     *   * the variable without the assertion is an unverified request — if a future
     *     CLI stops honouring it, four full-tool-surface agents reappear silently;
     *   * the assertion without the variable is what shipped before Q32 — it passed
     *     only because dispatch needed a tool `--tools ''` happened to deny.
     *
     * Together they are a control: the bridge asks for zero agents, and REFUSES the
     * invocation if it does not get them.
     */
    expect(
      BRIDGE_SRC,
      'Q32 branch A: the built-in agent suppression is gone from the bridge. On 2.1.233 '
      + 'that restores four agent definitions, two with tools:["*"], contained by '
      + "--tools '' alone — a single LAST-WINS flag.",
    ).toContain("CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS: '1'");
    expect(
      BRIDGE_SRC,
      'the zero-agents assertion was removed or weakened. It is what OBSERVES the '
      + 'suppression per invocation; without it the variable is a hope.',
    ).toContain("emptyList('agents', 'agents_present');");
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 0.2.2 — the llm-runner container and CLI 2.1.325
// ═══════════════════════════════════════════════════════════════════════════════
//
// Frame shapes below are the ones CLI 2.1.325 emitted, unauthenticated, inside the
// llm-runner image on 2026-11-14 (docs/AI-TRANSPORTS.md records the commands):
//
//   system/init   plugins: [{ name: "cc-plugin-agents-md", path: "builtin" }, ...]
//                 when the bridge's --settings literal is NOT passed; `[]` when it is
//   assistant     model "<synthetic>", error "authentication_failed",
//                 text "Not logged in · Please run /login"
//   result        subtype "success", is_error true, result "Not logged in · ..."
//   exit code     1

/** A value the stub prints where a CLI diagnostic could quote a credential back. */
const PLANTED = 'PLANTED-EXAMPLE-VALUE-7f3a91c2-not-a-credential';

describe('0.2.2 — built-in plugins are suppressed at source, and STILL refused if any remains', () => {
  it('a BUILT-IN plugin in the init frame is refused exactly like any other plugin', async () => {
    /**
     * The trap this arm exists for. 2.1.325 made `--safe-mode` leave built-in plugins
     * loaded, which broke `plugins: []`. The wrong fix is to tolerate entries whose
     * `path` is "builtin"; the bridge instead switches them off with a settings
     * literal and keeps the zero-plugins assertion as strict as it was. So a frame
     * carrying the exact built-in shape must be refused: if a future build seats a
     * plugin the literal does not name, the call fails closed.
     */
    const { port, proc, audit } = await startBridge({
      STUB_INIT_JSON: initJson({
        plugins: [
          { name: 'cc-plugin-agents-md', path: 'builtin' },
          { name: 'cc-plugin-telemetry', path: 'builtin' },
        ],
      }),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(502);
      expect(r.body.ok, 'a session with built-in plugins loaded produced a result').toBe(false);
      expect(r.body.isolation).toMatchObject({ checked: true, verified: false, deviation: true, reasonCode: 'plugins_present' });
      expect(r.body.text).toBeUndefined();
      // Names stay host-side (SEC-028 §4(d.2)): the caller learns the class, not which.
      expect(JSON.stringify(r.body)).not.toContain('cc-plugin-');
      const rec = lastAuditRecord(audit) as { tripwire?: { isolation?: { deviations?: Array<{ code: string; detail: string }> } } };
      expect(rec.tripwire?.isolation?.deviations?.[0]?.code).toBe('plugins_present');
      expect(rec.tripwire?.isolation?.deviations?.[0]?.detail).toContain('cc-plugin-agents-md');
    } finally { proc.kill(); }
  }, 60_000);

  it('the bridge asks for the suppression AND still asserts the result', () => {
    // Same two-halves shape as the Q32 arm above, for the same reason.
    expect(BRIDGE_SRC).toContain("'--settings', BUILTIN_PLUGIN_SETTINGS,");
    expect(BRIDGE_SRC).toContain("emptyList('plugins', 'plugins_present');");
    // No allowance for built-ins anywhere in the verifier: `path` and "builtin" are
    // never consulted when deciding whether a plugin entry is acceptable.
    const verifier = BRIDGE_SRC.slice(
      BRIDGE_SRC.indexOf('function verifyInitFrame('),
      BRIDGE_SRC.indexOf('const EXPECTED_CLAUDE_VERSION'),
    );
    expect(verifier.length).toBeGreaterThan(2000);
    expect(verifier).not.toMatch(/builtin/i);
  });
});

describe('0.2.2 — a CLI with no usable credential fails with what to set, and echoes nothing', () => {
  /** The synthetic assistant frame 2.1.325 emits when it has no usable credential. */
  const authFrame = (text: string): Record<string, unknown> => ({
    type: 'assistant',
    error: 'authentication_failed',
    message: { role: 'assistant', model: '<synthetic>', content: [{ type: 'text', text }] },
  });

  it('exit 1 with an authentication_failed frame: a fixed, actionable error — not "exited 1"', async () => {
    const { port, proc, audit } = await startBridge({
      STUB_EXTRA_FRAMES: JSON.stringify([authFrame(`Not logged in · Please run /login ${PLANTED}`)]),
      STUB_RESULT_TEXT: `Not logged in · Please run /login ${PLANTED}`,
      STUB_STDERR: `auth diagnostic quoting ${PLANTED}`,
      STUB_EXIT_CODE: '1',
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(502);
      expect(r.body.ok).toBe(false);
      const error = String(r.body.error);
      // It says what happened and what to set...
      expect(error).toMatch(/not logged in/i);
      expect(error).toContain('CLAUDE_CODE_OAUTH_TOKEN');
      expect(error).toContain('claude setup-token');
      // ...and is not the bare exit-code message an operator can do nothing with.
      expect(error).not.toMatch(/^claude -p exited/);
      // The login prompt is never served as though it were model output.
      expect(r.body.text).toBeUndefined();
      // NOTHING the CLI printed crosses: not in the error, not anywhere in the body.
      expect(JSON.stringify(r.body)).not.toContain(PLANTED);
      // Nor into the durable audit record.
      expect(readFileSync(audit, 'utf8')).not.toContain(PLANTED);
      expect(lastAuditRecord(audit).error).toBe(error);
    } finally { proc.kill(); }
  }, 60_000);

  it('exit 0 with an is_error result that opens with an auth diagnostic: the same fixed error', async () => {
    // The 2.1.325 wording for an EXPIRED login, on the exit-0 shape older builds used.
    const { port, proc } = await startBridge({
      STUB_EXTRA_FRAMES: JSON.stringify([
        { type: 'result', subtype: 'success', is_error: true, result: `Failed to authenticate: this login reached its time limit ${PLANTED}` },
      ]),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.body.ok).toBe(false);
      expect(String(r.body.error)).toContain('CLAUDE_CODE_OAUTH_TOKEN');
      expect(JSON.stringify(r.body)).not.toContain(PLANTED);
    } finally { proc.kill(); }
  }, 60_000);

  it('exit 0 with an is_error result that is NOT about auth is refused, never returned as an answer', async () => {
    // `subtype: "success"` with `is_error: true` is how 2.1.325 reports a failed call.
    // Through 0.2.1 the bridge never read `is_error`, so on a clean exit this text
    // would have been handed to the scanner as the model's analysis.
    const { port, proc } = await startBridge({
      STUB_EXTRA_FRAMES: JSON.stringify([
        { type: 'result', subtype: 'success', is_error: true, result: `API Error: 529 overloaded ${PLANTED}` },
      ]),
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(502);
      expect(r.body.ok, 'an error result was reported as a successful answer').toBe(false);
      expect(String(r.body.error)).toMatch(/is_error/);
      expect(r.body.text).toBeUndefined();
      expect(JSON.stringify(r.body)).not.toContain(PLANTED);
    } finally { proc.kill(); }
  }, 60_000);

  it('NON-VACUITY: an ordinary answer that merely TALKS about logging in is untouched', async () => {
    // The detection reads the frame's `error` FIELD and `is_error` results only. Model
    // text that discusses authentication must not be mistaken for a CLI diagnostic,
    // or the fix would refuse every finding about a login page.
    const text = 'Not logged in users can reach /admin: the session check is missing.';
    const { port, proc } = await startBridge({ STUB_ASSISTANT_TEXT: text });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(200);
      expect(r.body.ok).toBe(true);
      expect(r.body.text).toBe(text);
    } finally { proc.kill(); }
  }, 60_000);
});

describe('0.2.2 — where the bridge listens', () => {
  /** Is anything accepting TCP connections on host:port? Resolves, never rejects. */
  const accepts = (host: string, port: number): Promise<boolean> => new Promise((resolve) => {
    const socket = netConnect({ host, port });
    const done = (v: boolean): void => { socket.destroy(); resolve(v); };
    socket.setTimeout(1500, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });

  /** A non-loopback IPv4 address of this machine, if it has one. */
  const lanAddress = (): string | undefined => Object.values(networkInterfaces())
    .flat()
    .find((i) => i && i.family === 'IPv4' && !i.internal)?.address;

  it('a host-run bridge accepts on loopback and NOT on the machine\'s network address', async () => {
    const lan = lanAddress();
    const { port, proc } = await startBridge({});
    try {
      expect(await accepts('127.0.0.1', port), 'the bridge is not reachable on loopback').toBe(true);
      // The half that needs a real interface. On a machine with none (some CI
      // sandboxes) there is no non-loopback address to be exposed on, and the static
      // arm in bridge-static-clauses.test.ts carries the assertion alone.
      if (lan) {
        expect(await accepts(lan, port), `a host-run bridge is reachable on ${lan} — it left loopback`).toBe(false);
      }
    } finally { proc.kill(); }
  }, 60_000);

  it('only the container-mode switch moves it off loopback — and the token still gates it', async () => {
    const lan = lanAddress();
    if (!lan) return;   // nothing to observe without a second interface; see above
    // F4-iii: the switch is honoured only beside the image's marker file.
    const { port, proc } = await startBridge({ LLM_RUNNER_CONTAINER: '1' }, BEHAVIOUR_STUB, runnerImageBridge());
    try {
      // The positive control for the arm above: the probe CAN see a wider bind.
      expect(await accepts(lan, port)).toBe(true);
      const anonymous = await fetch(`http://${lan}:${port}/health`);
      expect(anonymous.status, 'the wider bind answered without the bearer token').toBe(401);
    } finally { proc.kill(); }
  }, 60_000);

  it('a variable that merely NAMES an address does not move a host-run bridge', async () => {
    const lan = lanAddress();
    if (!lan) return;
    const { port, proc } = await startBridge({
      HOST: '0.0.0.0', CLAUDE_BRIDGE_HOST: '0.0.0.0', CLAUDE_BRIDGE_BIND: '0.0.0.0', LLM_RUNNER_CONTAINER: 'true',
    });
    try {
      expect(await accepts('127.0.0.1', port)).toBe(true);
      expect(await accepts(lan, port)).toBe(false);
    } finally { proc.kill(); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════
// 0.2.2 (review finding F3) — CLI stderr is masked before it reaches the runner's log
// ═══════════════════════════════════════════════════════════════════════════════
//
// A failed child's stderr is the one piece of raw CLI output the bridge writes to its
// own log, and the runner holds the operator's sign-in in its environment. Every value
// below is a fixture built to look like one; none is a credential.

describe('0.2.2 (F3) — a credential the CLI prints on stderr never reaches the runner log', () => {
  const HELD = 'EXAMPLE-held-fixture-0123456789abcdefABCDEF-not-a-credential';
  const HELD_OTHER = 'EXAMPLE-other-held-fixture-value';
  const SHAPED = 'sk-ant-oat01-EXAMPLEfixtureNOTaCREDENTIAL';
  const BEARER = 'EXAMPLEbearerFixture99';
  const PAIRED = 'EXAMPLEpairFixture7';
  const OPAQUE = 'ZXhhbXBsZWZpeHR1cmVub3RhY3JlZGVudGlhbDEyMzQ1Njc4OTA=';
  const STDERR = [
    `error: authentication failed for token ${HELD}`,
    `hint: token beginning ${HELD.slice(0, 12)} and ending ${HELD.slice(-12)} was rejected`,
    `second variable ${HELD_OTHER}`,
    `shape ${SHAPED}`,
    `Authorization: Bearer ${BEARER}`,
    `api_key=${PAIRED}`,
    `opaque ${OPAQUE}`,
    `bridge secrets ${TOKEN} ${HMAC_KEY}`,
    'plain diagnostic text is kept',
  ].join('\n');

  async function failingRun(extra: Record<string, string> = {}): Promise<{ log: string; body: string; audit: string }> {
    const { port, proc, audit, log } = await startBridge({
      CLAUDE_CODE_OAUTH_TOKEN: HELD,
      SOME_VENDOR_SECRET: HELD_OTHER,
      STUB_STDERR: STDERR,
      STUB_EXIT_CODE: '1',
      ...extra,
    });
    try {
      const r = await post(port, { prompt: 'hi' });
      expect(r.status).toBe(502);
      expect(String(r.body.error)).toBe('claude -p exited 1');
      return { log: readFileSync(log, 'utf8'), body: JSON.stringify(r.body), audit: readFileSync(audit, 'utf8') };
    } finally { proc.kill(); }
  }

  it('NON-VACUITY: the failure IS logged, with its ordinary text', async () => {
    const { log } = await failingRun();
    expect(log).toContain('claude -p exited 1:');
    expect(log).toContain('plain diagnostic text is kept');
    expect(log).toContain('authentication failed for token');
  });

  it('the literal value of a credential variable the runner holds is masked, and named', async () => {
    const { log } = await failingRun();
    expect(log).not.toContain(HELD);
    expect(log).toContain('[redacted:CLAUDE_CODE_OAUTH_TOKEN]');
    // Any variable NAMED like a credential, not just the one the compose file passes.
    expect(log).not.toContain(HELD_OTHER);
    expect(log).toContain('[redacted:SOME_VENDOR_SECRET]');
  });

  it('a TRUNCATED quote of a held credential is masked too', async () => {
    const { log } = await failingRun();
    expect(log).not.toContain(HELD.slice(0, 12));
    expect(log).not.toContain(HELD.slice(-12));
  });

  it('credentials the runner does NOT hold are masked by shape and by length', async () => {
    const { log } = await failingRun();
    for (const [what, value] of [['an sk-ant- value', SHAPED], ['a Bearer value', BEARER], ['a key=value pair', PAIRED], ['an opaque long token', OPAQUE]] as const) {
      expect(log, `${what} reached the log`).not.toContain(value);
    }
  });

  it('the bridge\'s own bearer token and HMAC key are masked', async () => {
    const { log } = await failingRun();
    expect(log).not.toContain(TOKEN);
    expect(log).not.toContain(HMAC_KEY);
  });

  it('none of it crosses to the caller or into the audit file either (unchanged, re-asserted)', async () => {
    const { body, audit } = await failingRun();
    for (const value of [HELD, HELD_OTHER, SHAPED, BEARER, PAIRED, OPAQUE]) {
      expect(body).not.toContain(value);
      expect(audit).not.toContain(value);
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 0.2.2 (review finding F4) — runner hardening details
// ═══════════════════════════════════════════════════════════════════════════════

describe('0.2.2 (F4) — runner hardening', () => {
  /**
   * Run the bridge until it exits by itself, or for `ms` if it does not (a bridge that
   * starts serves forever, so "still running at the deadline" is the STARTED outcome).
   * The environment is built here, outside the spawn call, for the reason given on
   * `bridgeEnv` in `startBridge`.
   */
  function runUntilExit(env: Record<string, string | undefined>, script = BRIDGE, ms = 4000): { exited: boolean; code: number | null; stderr: string } {
    const port = nextPort++;
    const full: NodeJS.ProcessEnv = {
      ...process.env,
      CLAUDE_BRIDGE_PORT: String(port),
      CLAUDE_BRIDGE_MCP_CONFIG: path.join(root, `mcp-${port}.json`),
      CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'audit-')),
      CLAUDE_BIN: BEHAVIOUR_STUB,
      ...env,
    };
    for (const [k, v] of Object.entries(env)) if (v === undefined) delete full[k];
    const r = spawnSync(process.execPath, [script], { cwd: root, env: full, encoding: 'utf8', timeout: ms });
    // "Still running at the deadline" is reported by spawnSync as an ETIMEDOUT error.
    // The exit status cannot be used for that: the bridge handles the deadline's
    // SIGTERM gracefully and exits 0.
    const timedOut = (r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
    // Both streams: refusals go to stderr, the listen banner to stdout.
    return { exited: !timedOut, code: timedOut ? null : r.status, stderr: `${String(r.stderr ?? '')}${String(r.stdout ?? '')}` };
  }

  const GENERATED = 'a'.repeat(32) + '0123456789abcdef0123456789abcdef';   // 64 lowercase hex

  describe('(i) a stored secret must be one the bridge could have generated', () => {
    /** Token and key BOTH come from files here (no env override), as in the runner. */
    function withFiles(token: string | null, key: string | null) {
      const dir = mkdtempSync(path.join(root, 'secrets-'));
      const tokenFile = path.join(dir, 'token');
      const keyFile = path.join(dir, 'hmac-key');
      if (token !== null) writeFileSync(tokenFile, token, { mode: 0o600 });
      if (key !== null) writeFileSync(keyFile, key, { mode: 0o600 });
      return { tokenFile, keyFile, env: { CLAUDE_BRIDGE_TOKEN: undefined, CLAUDE_BRIDGE_HMAC_KEY: undefined, CLAUDE_BRIDGE_TOKEN_FILE: tokenFile, CLAUDE_BRIDGE_HMAC_KEY_FILE: keyFile } };
    }

    it.each([
      ['one character', 'x'],
      ['a short hand-typed value', 'EXAMPLE-not-generated'],
      ['63 hex characters (a truncated write)', GENERATED.slice(1)],
      ['65 hex characters', `${GENERATED}a`],
      ['64 characters that are not all hex', `${GENERATED.slice(1)}z`],
      ['upper-case hex', GENERATED.toUpperCase()],
    ])('a bearer-token file holding %s: the bridge refuses to start', (_what, content) => {
      const f = withFiles(content, null);
      const r = runUntilExit(f.env);
      expect(r.exited, 'the bridge started on a token it did not generate').toBe(true);
      expect(r.code).toBe(1);
      expect(r.stderr).toContain('REFUSING TO START');
      expect(r.stderr).toContain('bearer token file');
      expect(r.stderr).toContain(f.tokenFile);
      // The content is never printed, and the file is left as it was found.
      if (content.length > 4) expect(r.stderr).not.toContain(content);
      expect(readFileSync(f.tokenFile, 'utf8')).toBe(content);
      expect(r.stderr).not.toMatch(/listening on/);
    });

    it('an HMAC-key file holding a short value: the bridge refuses to start', () => {
      const f = withFiles(GENERATED, 'EXAMPLE-short-signing-key');
      const r = runUntilExit(f.env);
      expect(r.exited).toBe(true);
      expect(r.code).toBe(1);
      expect(r.stderr).toContain('REFUSING TO START');
      expect(r.stderr).toContain('HMAC key file');
      expect(r.stderr).not.toContain('EXAMPLE-short-signing-key');
      expect(r.stderr).not.toMatch(/listening on/);
    });

    it('NON-VACUITY: files holding generated-shape values are accepted, and so are empty or absent ones', () => {
      for (const [token, key] of [[GENERATED, GENERATED], ['', ''], [null, null]] as const) {
        const f = withFiles(token, key);
        const r = runUntilExit(f.env);
        expect(r.exited, `refused ${JSON.stringify([token, key])}: ${r.stderr.slice(0, 300)}`).toBe(false);
        expect(r.stderr).toMatch(/listening on/);
        // Absent/empty is minted into; what is minted has the generated shape.
        expect(readFileSync(f.tokenFile, 'utf8').trim()).toMatch(/^[0-9a-f]{64}$/);
        expect(readFileSync(f.keyFile, 'utf8').trim()).toMatch(/^[0-9a-f]{64}$/);
      }
    }, 60_000);
  });

  describe('(iii) container mode needs the image, not just the variable', () => {
    it('LLM_RUNNER_CONTAINER=1 on the repository\'s own script (no marker): refuses to start, never binds', () => {
      const r = runUntilExit({ LLM_RUNNER_CONTAINER: '1', CLAUDE_BRIDGE_TOKEN: TOKEN, CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY });
      expect(r.exited, 'the bridge went into container mode on a bare environment variable').toBe(true);
      expect(r.code).toBe(1);
      expect(r.stderr).toContain('REFUSING TO START');
      expect(r.stderr).toContain('LLM_RUNNER_CONTAINER');
      expect(r.stderr).toMatch(/not the llm-runner image/);
      expect(r.stderr).not.toMatch(/listening on/);
    });

    it('NON-VACUITY: beside the marker file the same variable starts it, in container mode', () => {
      const r = runUntilExit({ LLM_RUNNER_CONTAINER: '1', CLAUDE_BRIDGE_TOKEN: TOKEN, CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY }, runnerImageBridge());
      expect(r.exited, r.stderr.slice(0, 300)).toBe(false);
      expect(r.stderr).toMatch(/listening on http:\/\/0\.0\.0\.0:/);
    });

    it('the image creates the marker the bridge looks for, beside the script', () => {
      const dockerfile = readFileSync(path.resolve(__dirname, '../../../../llm-runner/Dockerfile'), 'utf8');
      expect(dockerfile).toMatch(/: > \/opt\/llm-runner\/llm-runner-image/);
      expect(dockerfile).toContain('scripts/claude-bridge.mjs /opt/llm-runner/claude-bridge.mjs');
      expect(BRIDGE_SRC).toMatch(/path\.join\(path\.dirname\(fileURLToPath\(import\.meta\.url\)\), 'llm-runner-image'\)/);
    });
  });

  describe('(ii) in the runner an ABSENT init-frame key is a refusal, not a warning', () => {
    const withoutKey = (key: string): string => {
      const frame: Record<string, unknown> = { ...CLEAN_INIT };
      delete frame[key];
      return JSON.stringify(frame);
    };

    it.each(['plugins', 'agents', 'skills', 'slash_commands', 'permissionMode'])(
      'runner: an init frame with no `%s` key is refused (init_key_absent), and no text crosses',
      async (key) => {
        const { port, proc, audit } = await startBridge(
          { LLM_RUNNER_CONTAINER: '1', STUB_INIT_JSON: withoutKey(key) }, BEHAVIOUR_STUB, runnerImageBridge(),
        );
        try {
          const r = await post(port, { prompt: 'hi' });
          expect(r.status).not.toBe(200);
          expect(r.body.ok).toBe(false);
          expect((r.body.isolation as { reasonCode?: string }).reasonCode).toBe('init_key_absent');
          expect(r.body.text).toBeUndefined();
          expect(readFileSync(audit, 'utf8')).toContain('init_key_absent');
        } finally { proc.kill(); }
      }, 60_000,
    );

    it('host (legacy) mode is UNCHANGED: the same frame still passes, with the stated warning', async () => {
      const { port, proc, log } = await startBridge({ STUB_INIT_JSON: withoutKey('plugins') });
      try {
        const r = await post(port, { prompt: 'hi' });
        expect(r.status).toBe(200);
        expect(r.body.ok).toBe(true);
        expect(readFileSync(log, 'utf8')).toMatch(/isolation verified with unverified keys/);
      } finally { proc.kill(); }
    }, 60_000);

    it('NON-VACUITY: the runner accepts the complete frame the pinned CLI emits', async () => {
      const { port, proc } = await startBridge({ LLM_RUNNER_CONTAINER: '1' }, BEHAVIOUR_STUB, runnerImageBridge());
      try {
        const r = await post(port, { prompt: 'hi' });
        expect(r.status).toBe(200);
        expect((r.body.isolation as { verified?: boolean }).verified).toBe(true);
      } finally { proc.kill(); }
    }, 60_000);
  });

  describe('(iv) a request signed before the runner started is not accepted', () => {
    it('runner: a correctly signed request timestamped BEFORE start-up is refused, though inside the skew window', async () => {
      const before = Date.now() - 1000;
      const { port, proc } = await startBridge({ LLM_RUNNER_CONTAINER: '1' }, BEHAVIOUR_STUB, runnerImageBridge());
      try {
        // This is what a replay after a restart looks like: valid bearer, valid
        // signature, a nonce the (new, empty) store has never seen, a timestamp well
        // inside the 60 s window.
        const replayed = await post(port, { prompt: 'hi' }, before);
        expect(replayed.status).toBe(401);
        // The control: the same request signed now is served.
        const fresh = await post(port, { prompt: 'hi' });
        expect(fresh.status).toBe(200);
      } finally { proc.kill(); }
    }, 60_000);

    it('host (legacy) mode is UNCHANGED: the same early timestamp is still inside the window', async () => {
      const before = Date.now() - 1000;
      const { port, proc } = await startBridge({});
      try {
        expect((await post(port, { prompt: 'hi' }, before)).status).toBe(200);
      } finally { proc.kill(); }
    }, 60_000);
  });
});
