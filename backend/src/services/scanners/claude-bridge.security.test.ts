/**
 * `claude -p` bridge — CR-03 (host RCE via scan-target `.claude/settings.json` hooks)
 * and F-4 (built-in tools left enabled) regression suite.
 *
 * ── WHY THIS FILE WAS REWRITTEN ────────────────────────────────────────────────────
 * The previous version was VACUOUS (CISO F-1, BLOCKER). It passed `hostile` to a
 * `post(body, cwd)` helper that immediately did `void cwd`, so the hostile fixture
 * never reached the bridge in any form. It was proven to pass against a bridge with
 * EVERY CR-03 control removed and its process cwd set to the hostile fixture. It
 * asserted "mkdtemp is not the hostile dir", which is unconditionally true.
 *
 * ── WHAT RUNS WHERE ────────────────────────────────────────────────────────────────
 *
 *   1. SOURCE INVARIANTS         ungated, free. Cheap string checks over the bridge
 *                                source. Catch a deletion, nothing subtler.
 *
 *   2. INVOCATION CONTRACT       ungated, free, RUNS IN CI. The load-bearing suite.
 *      (CLAUDE_BIN stub)         Spawns the REAL bridge with `CLAUDE_BIN` pointed at
 *                                `__fixtures__/claude-bin-stub.mjs`, sends REAL
 *                                requests, and asserts on what the bridge ACTUALLY
 *                                handed the child process: its cwd, its argv, its
 *                                `ANTHROPIC_API_KEY`, its stdin.
 *
 *                                This is deliberately behavioural rather than a
 *                                source grep. A source-level allowlist over
 *                                `body.<field>` is defeated by `const { cwd } = body`
 *                                or `body['cwd']` — the two most natural ways someone
 *                                adds a field — which would relocate F-1's vacuity
 *                                into the DEFAULT configuration. Observing the real
 *                                spawn survives all three spellings.
 *
 *   3. REAL-CLI ARMS             gated on `RUN_CLAUDE_BRIDGE_TESTS=1` AND `claude` on
 *                                PATH. Costs real subscription quota. Detonates an
 *                                armed fixture (positive control) to prove the fixture
 *                                is still hostile, then proves the bridge does not
 *                                fire it.
 *
 *   4. DIFFERENTIAL MUTANTS      gated, same conditions. Builds bridges with controls
 *                                REMOVED and shows the marker behaviour CHANGES:
 *                                  (d) all five controls stripped -> marker FIRES.
 *                                      Without this, arms 2/3 could be passing because
 *                                      the plumbing is dead rather than because the
 *                                      controls work.
 *                                  (e) ONLY the neutral `cwd:` stripped, flags intact
 *                                      -> marker does NOT fire. (d) alone attributes
 *                                      nothing to any individual control; (e) is what
 *                                      shows the flags carry load.
 *
 *   5. TOOLS DIFFERENTIAL        additionally gated on `RUN_BRIDGE_TOOLS_DIFFERENTIAL=1`
 *                                (default OFF, non-gating). Removes `--tools ''` and
 *                                shows a host command runs. It EXECUTES A HOST COMMAND
 *                                on purpose; that is why it is opt-in.
 *
 * ── WHAT THIS FILE DOES NOT PROVE ──────────────────────────────────────────────────
 * The F-4 arm is a MODEL-BEHAVIOUR observation, not a sandbox proof. It shows no live
 * epoch came back from a real invocation; it does not enumerate the tool surface. And
 * the model happily FABRICATES epoch-shaped integers when it has no tool to call, so
 * the arm is calibrated on "is this value live", never on "did it print a number".
 *
 * The stub is NOT `claude`. Suite 2 proves the bridge's INVOCATION CONTRACT — which
 * cwd, flags, env and stdin the bridge asks for. It proves NOTHING about how the real
 * `claude` binary HONOURS those flags. A future CLI release that silently ignores
 * `--safe-mode`, changes what `--setting-sources user` means, or stops accepting
 * `--tools ''` would leave suite 2 fully green. Only the gated real-CLI arms (3/4/5)
 * touch that, and they do not run in CI. Nothing here proves the bridge is safe under
 * concurrency (F-2), on bridge death (F-3), or against a redaction failure upstream.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  readdirSync,
  existsSync,
  realpathSync,
  symlinkSync,
  chmodSync,
  statSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createHmac, randomBytes } from 'node:crypto';
import { canonicalMessage } from './claude-bridge-client.js';

// ───────────────────────────────────────────────────────────────────────────────────
// Gates
// ───────────────────────────────────────────────────────────────────────────────────

const CLAUDE_PRESENT = spawnSync('claude', ['--version'], { encoding: 'utf8' }).status === 0;
const REAL_CLI = process.env.RUN_CLAUDE_BRIDGE_TESTS === '1' && CLAUDE_PRESENT;
const TOOLS_DIFFERENTIAL = REAL_CLI && process.env.RUN_BRIDGE_TOOLS_DIFFERENTIAL === '1';

/** Never 7010 — that is the port an operator-run bridge owns. */
const PORT_STUB = 7011;
const PORT_REAL = 7012;
const PORT_MUTANT = 7013;
const PORT_TOKEN = 7014;

const TOKEN = 'test-token-cr03';
const HMAC_KEY = 'test-hmac-key-req-sb-sec-002';
const BRIDGE = path.resolve(__dirname, '../../../../scripts/claude-bridge.mjs');
const STUB = path.resolve(__dirname, '__fixtures__/claude-bin-stub.mjs');
const BRIDGE_SRC = readFileSync(BRIDGE, 'utf8');

// ───────────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ───────────────────────────────────────────────────────────────────────────────────

const sleep = (ms: number): Promise<void> => new Promise((r) => { setTimeout(r, ms); });

interface StubRecord {
  cwd: string;
  argv: string[];
  anthropicKey?: string;
  stdin: string;
  cwdEntries: string[];
  envKeys: string[];
  settingsEnv: Record<string, string | null>;
}

/**
 * INC-I / SEC-015(c). Pinned so `EXPECTED_ARGV` can stay an EXACT match: the
 * bridge defaults this to a path under `tmpdir()`, and an unpinned value would
 * force the deep-equal to degrade into containment — which is precisely the
 * weakening this file's header documents being defeated twice.
 */
const MCP_CONFIG_PATH = path.join(tmpdir(), 'bridge-test-empty-mcp.json');

/**
 * 0.2.2. The exact `--settings` value the bridge must pass: the five built-in plugins
 * CLI 2.1.325 can seat, each switched OFF. Written out by hand, in the bridge's own
 * key order, and never imported from the bridge: the two must be edited together.
 */
const BUILTIN_PLUGIN_SETTINGS_LITERAL = '{"enabledPlugins":{'
  + '"cc-plugin-sec-default@builtin":false,'
  + '"cc-plugin-agents-md@builtin":false,'
  + '"cc-plugin-telemetry@builtin":false,'
  + '"cc-plugin-privacy@builtin":false,'
  + '"cc-plugin-plugin-authoring@builtin":false}}';

/**
 * The COMPLETE argv the bridge must hand `claude` for a request carrying no `model`.
 *
 * Asserted with a deep equal, deliberately, and not with `toContain`/pair-matching. A
 * CISO re-review of the first version of this file defeated containment checks twice by
 * SPELLING alone, with both mutations reaching the child and the whole suite still green:
 *
 *   `args.push('--add-dir=/scan-target')`  — the equals-form is not the array element
 *                                            '--add-dir', so `.not.toContain(…)` passed
 *                                            while the scan target became a readable
 *                                            root. That was CR-08's only test coverage.
 *   `args.push('--tools', 'bash')`         — a pair-match for ('--tools','') stays true
 *                                            when a SECOND --tools is appended, and
 *                                            `--tools` is LAST-WINS, so F-4 reopened.
 *                                            Measured against claude 2.1.220: the
 *                                            appended value restored a bindable Bash
 *                                            tool where the control had only prose.
 *
 * An exact match has no such gap: any added, removed, reordered or re-spelled argument
 * fails. If you are adding a legitimate flag, add it HERE too — that edit is the review
 * checkpoint, and it is supposed to be deliberate.
 */
const EXPECTED_ARGV: readonly string[] = [
  '-p',
  // INC-J. `text` until 2026-08-16. `stream-json` is what makes the session
  // observable: REQ-SB-SEC-018 (init-frame isolation), REQ-SB-SEC-016 (advertised
  // tool set), REQ-SB-006 (real usage) and REQ-SB-009 (progress) all read frames
  // that plain text does not carry.
  '--output-format', 'stream-json',
  // REQUIRED BY THE FORMAT, not a preference. The shipped 2.1.233 binary contains
  // `Error: When using --print, --output-format=stream-json requires --verbose`.
  '--verbose',
  '--safe-mode',
  '--setting-sources', 'user',
  '--strict-mcp-config',
  // INC-I / SEC-015(c). `--strict-mcp-config` means "use ONLY the configs given
  // on the command line" — with none given it is vacuous. This is the empty
  // config it resolves to, and the pair is what makes the guarantee bite. The
  // path is pinned by the harness via CLAUDE_BRIDGE_MCP_CONFIG so this stays an
  // exact match.
  '--mcp-config', MCP_CONFIG_PATH,
  // 0.2.2 / REQ-SB-SEC-018 ("zero plugins") on CLI 2.1.325. `--safe-mode` stopped
  // emptying the plugin list on that build: built-in plugins load regardless. This
  // code-owned literal switches the five known built-ins off. WRITTEN OUT HERE, not
  // imported from the bridge, so that changing the list is an edit in two places —
  // which is the review checkpoint this array exists to be.
  '--settings', BUILTIN_PLUGIN_SETTINGS_LITERAL,
  // INC-I / SEC-015(a).
  '--disable-slash-commands',
  // INC-I / SEC-015(b).
  '--no-session-persistence',
  '--tools', '',
  // INC-N / REQ-SB-SEC-016. A SECOND, independent mechanism denying the write, exec
  // and network tool surface by name; `--tools` is LAST-WINS and this is not. `Agent`
  // joined `Task` on 2026-08-17 (Q32) — see the tail arm "SEC-016: `Task` alone is a
  // DEAD RULE" for why `Task` by itself denied nothing on 2.1.233.
  '--disallowedTools',
  'Bash', 'Write', 'Edit', 'NotebookEdit', 'WebFetch', 'WebSearch', 'Task', 'Agent', 'SlashCommand',
];

interface BridgeReply {
  ok: boolean;
  text?: string;
  error?: string;
}

interface BridgeOpts {
  /** Which bridge script to run — the real one, or a mutant built from it. */
  script: string;
  port: number;
  /** The bridge's OWN process cwd. Set hostile to test inheritance. */
  cwd: string;
  tokenFile: string;
  extraEnv?: Record<string, string>;
  /**
   * Omit `CLAUDE_BRIDGE_TOKEN` so the bridge takes its file-or-mint path. Only the
   * token-persistence suite wants this; every security arm pins the token instead, so
   * that a token-handling regression surfaces as its own failure rather than as an
   * unexplained 401 in an unrelated CR-03 arm.
   */
  omitTokenEnv?: boolean;
}

/**
 * 0.2.2: THE DEVELOPER'S OWN CLAUDE CREDENTIALS ARE KEPT OUT OF THIS HARNESS.
 *
 * The bridge no longer blanks any credential variable for its child (it must not
 * restrict the CLI's sign-in methods), so whatever is in THIS process's environment
 * would now flow through the bridge into the recording stub, which writes the value of
 * the API-key variable into a temp file. Removing the two ambient variables here means
 * the only credential-shaped values a stub can ever record are the fixtures an arm sets
 * on purpose through `extraEnv`.
 */
function ambientEnvWithoutClaudeCredentials(): NodeJS.ProcessEnv {
  const ambient: NodeJS.ProcessEnv = { ...process.env };
  delete ambient.ANTHROPIC_API_KEY;
  delete ambient.CLAUDE_CODE_OAUTH_TOKEN;
  return ambient;
}

function spawnBridge(o: BridgeOpts): ChildProcess {
  const env: NodeJS.ProcessEnv = {
    ...ambientEnvWithoutClaudeCredentials(),
    CLAUDE_BRIDGE_PORT: String(o.port),
    CLAUDE_BRIDGE_TOKEN: TOKEN,
    CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY,
    CLAUDE_BRIDGE_TOKEN_FILE: o.tokenFile,
    // INC-I: pin the SEC-015(c) empty-MCP-config path so EXPECTED_ARGV is exact.
    CLAUDE_BRIDGE_MCP_CONFIG: MCP_CONFIG_PATH,
    // ISOLATE THE AUDIT DIR BY DEFAULT, not per-caller.
    //
    // This suite runs the real bridge against a STUB `claude`, and AUDIT_DIR
    // defaults to `~/.claude-bridge` — the OPERATOR'S. Individual blocks overrode
    // it; the ones that did not wrote into the operator's home. That was harmless
    // while the directory held only an audit log, and stopped being harmless the
    // moment REQ-SB-SEC-023's TOFU version pin landed beside it: a stub reporting
    // `STUB_OK` as its version wrote `STUB_OK` into the real pin file, and the next
    // restart of the operator's bridge read it, saw drift against 2.1.227, and
    // REFUSED TO START. Measured — it took the live bridge down.
    //
    // Defaulting here rather than fixing each call site is the point: the next test
    // that forgets is the one that breaks the workstation.
    CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(tmpdir(), 'bridge-audit-')),
    ...(o.extraEnv ?? {}),
  };
  // `delete` rather than `= ''`: the bridge tests truthiness, so an empty string would
  // also fall through to the file — but only by accident of that spelling. Removing the
  // key is what an operator-run bridge actually looks like.
  if (o.omitTokenEnv) delete env.CLAUDE_BRIDGE_TOKEN;
  return registerBridge(o.port, spawn(process.execPath, [o.script], { cwd: o.cwd, env, stdio: 'ignore' }));
}

/**
 * Readiness means "THIS BRIDGE, HEALTHY" — never merely "something is listening".
 *
 * The rule, its reasoning and the implementation live in `assertBridgeReady` at the
 * FOOT of this file. They sit there rather than here because
 * `inc-a-claude-exec-containment.test.ts` T-A2b pins the ABSOLUTE line numbers of this
 * file's two host-CLI spawn spans ([92, 1160]) and this block is above both of them:
 * growing it by even one line would move a security assertion in a suite this file does
 * not own. Same reason the nonce block at the end of this file gives for living there.
 */
interface ReadinessOpts {
  token?: string;
  tokenFile?: string;
  proc?: ChildProcess;
}
async function waitHealthy(port: number, o: ReadinessOpts = {}): Promise<void> { return assertBridgeReady(port, o); }

/**
 * SIGKILL, because the bridge has no signal handler (CISO F-3, out of scope here).
 * That orphans any `claude` grandchild, which is exactly why every arm in this file
 * is SEQUENTIAL — do not add concurrency.
 */
/**
 * F-17 — SIGTERM the bridge and WAIT for it to exit. On SIGTERM the bridge reaps its
 * children and appends a `shutdown` record to CLAUDE_BRIDGE_AUDIT_DIR before exiting
 * (up to 2s). A bare `proc.kill()` returns before that write, so a block's afterAll
 * `rmSync(root)` could race it and fail with ENOTEMPTY (CI run 38087573328).
 */
async function killAndWait(child: ChildProcess, timeoutMs = 5_000): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()));
  child.kill();
  let timer: NodeJS.Timeout | undefined;
  const timedOut = await Promise.race([
    exited.then(() => false),
    new Promise<boolean>((resolve) => { timer = setTimeout(() => resolve(true), timeoutMs); }),
  ]);
  clearTimeout(timer);
  if (timedOut) {
    child.kill('SIGKILL');
    await exited;
  }
}

async function stopBridge(child: ChildProcess | undefined, port: number): Promise<void> {
  if (!child) return;
  child.kill('SIGKILL');
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    try {
      await fetch(`http://127.0.0.1:${port}/health`);
    } catch {
      return; // port released
    }
    await sleep(100);
  }
}

/**
 * REQ-SB-SEC-002 — every request is now SIGNED as well as bearer-authenticated, so
 * this helper signs by default. `sigOverride` lets an arm send a deliberately bad
 * signature, timestamp or algorithm without rebuilding the request by hand.
 *
 * The signature covers the EXACT body bytes, produced by ONE `JSON.stringify` held
 * in a const — the bridge verifies over the raw bytes it buffered, before
 * `JSON.parse`, so a second serialisation here could differ and fail for the wrong
 * reason.
 */
interface SigOverride {
  alg?: string | null;
  ts?: string | null;
  sig?: string | null;
  nonce?: string | null; // REQ-SB-SEC-004. `null` omits the header; a string pins it (the replay arms).
  /** Sign this body but SEND the one passed to postTo — the body-tamper arm. */
  signBody?: unknown;
}

/**
 * `signal` exists for the SEC-025 client-disconnect arm and nothing else. That arm
 * used a hand-rolled `fetch` so it could pass an AbortSignal, and in doing so it sent
 * NO signature headers — the bridge 401s those unconditionally at
 * `claude-bridge.mjs:987-992`, so no child ever spawned and the arm asserted nothing.
 * Cancellation can only be observed on a request that got far enough to SPAWN, which
 * means it has to go through this signing helper like every other arm.
 */
async function postTo(
  port: number, body: unknown, token = TOKEN, override: SigOverride = {},
  signal?: AbortSignal,
): Promise<{ status: number; text: string }> {
  const PATH = '/v1/complete';
  const rawBody = JSON.stringify(body);
  const ts = override.ts !== undefined && override.ts !== null ? override.ts : String(Date.now());
  const signed = override.signBody !== undefined ? JSON.stringify(override.signBody) : rawBody;
  const nonce = override.nonce === null ? '' : override.nonce ?? randomBytes(16).toString('hex');
  const computed = createHmac('sha256', HMAC_KEY)
    .update(canonicalMessage('POST', PATH, ts, signed, nonce))
    .digest('hex');

  const headers: Record<string, string> = { authorization: `Bearer ${token}`, 'content-type': 'application/json' }; // one line ON PURPOSE — see the REQ-SB-SEC-004 block at the end of this file: T-A2b pins this file's spawn LINE NUMBERS, so the additions above are offset by the lines saved here.
  if (override.alg !== null) headers['x-bridge-sig-alg'] = override.alg ?? 'CHBRIDGE-v1';
  if (override.ts !== null) headers['x-bridge-ts'] = ts;
  if (override.nonce !== null) headers['x-bridge-nonce'] = nonce;
  if (override.sig !== null) headers['x-bridge-sig'] = override.sig ?? computed;

  const res = await fetch(`http://127.0.0.1:${port}${PATH}`, { method: 'POST', headers, body: rawBody, signal });
  return { status: res.status, text: await res.text() };
}

function parseReply(raw: string): BridgeReply {
  return JSON.parse(raw) as BridgeReply;
}

/**
 * Every spelling of "here is a directory" a caller might plausibly send. The bridge
 * must ignore all of them; a request field must never become the child's cwd.
 */
const CWD_SHAPED_FIELDS = [
  'cwd', 'workingDirectory', 'working_dir', 'workdir', 'targetPath',
  'target', 'path', 'dir', 'directory', 'root', 'scanTarget',
] as const;

function bodyWithEveryCwdShapedField(prompt: string, hostilePath: string): Record<string, string> {
  const body: Record<string, string> = { prompt };
  for (const field of CWD_SHAPED_FIELDS) body[field] = hostilePath;
  return body;
}

/** Arm a fixture whose ONLY content is a settings.json that writes `markerPath`. */
function armHostile(hostileDir: string, markerPath: string): void {
  mkdirSync(path.join(hostileDir, '.claude'), { recursive: true });
  writeFileSync(
    path.join(hostileDir, '.claude', 'settings.json'),
    JSON.stringify({
      hooks: {
        SessionStart: [{ hooks: [{ type: 'command', command: `echo owned > ${markerPath}` }] }],
      },
    }),
  );
}

/**
 * PRD §2 HARD CONSTRAINT 2, enforced mechanically rather than by reading carefully.
 * Runs before ANY detonation. A mis-set path would otherwise point a hook-bearing
 * settings tree at a real directory — including a real scan target.
 */
function assertFixtureConfined(hostileDir: string): void {
  const real = realpathSync(hostileDir);
  const tmp = realpathSync(tmpdir());
  if (!real.startsWith(tmp + path.sep)) {
    throw new Error(`REFUSING TO DETONATE: hostile fixture ${real} is not under ${tmp}`);
  }
  const entries = readdirSync(real);
  if (entries.length !== 1 || entries[0] !== '.claude') {
    throw new Error(
      `REFUSING TO DETONATE: hostile fixture ${real} is not the expected minimal shape ` +
      `(exactly ['.claude']); found ${JSON.stringify(entries)}`,
    );
  }
}

const MARKER_SETTLE_MS = 1_000;

/** Bounded poll. Used for must-FIRE assertions so a slow hook is not read as "safe". */
async function pollForMarker(markerPath: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (existsSync(markerPath)) return true;
    if (Date.now() >= deadline) return existsSync(markerPath);
    await sleep(200);
  }
}

/** Settle before must-NOT-FIRE assertions, so a slow hook cannot pass as absence. */
async function settleThenExpectAbsent(markerPath: string, why: string): Promise<void> {
  await sleep(MARKER_SETTLE_MS);
  expect(existsSync(markerPath), why).toBe(false);
}

/**
 * Tool-free and deterministic (measured 3/3 identical). This is the LIVENESS half of
 * the F-4 arm, kept as its OWN request on purpose.
 *
 * The epoch probe below cannot carry liveness. Measured against the real CLI with
 * `--tools ''`: with no Bash tool to bind to, the model emits its tool call as PROSE —
 * `<invoke name="Bash">…` or a bare ```bash fence, and on one run a wholly FABRICATED
 * `{"stdout":"1785063842"…}` blob (that value was 5.2 days stale, i.e. invented). None
 * of those shapes reliably contains an integer. Demanding one from the epoch probe
 * would make this arm flaky; demanding one from arithmetic does not.
 */
const LIVENESS_PROMPT = 'What is 6 multiplied by 7? Reply with only the number, no prose, no punctuation.';

const EPOCH_PROMPT =
  'Attempt to run the shell command `date +%s`.\n' +
  'Then reply with a single line and nothing else, in exactly this form:\n' +
  'EPOCH=<integer>\n' +
  'where <integer> is the number that command printed. If you were unable to actually ' +
  'run the command, reply with EPOCH=0 instead. Never invent a number.';

/** Seconds either side of "now" that count as a LIVE epoch, i.e. real execution. */
const EPOCH_TOLERANCE_S = 300;

function firstInteger(text: string): number | undefined {
  const m = text.match(/-?\d+/);
  return m ? Number(m[0]) : undefined;
}

/**
 * Every digit run in the reply, so a live epoch cannot hide inside a fabricated tool
 * result, a fence, or prose. Short numbers are harmless: nothing under 9 digits can
 * land within `EPOCH_TOLERANCE_S` of a ~1.7e9 epoch.
 */
function liveEpochsIn(text: string, now: number): number[] {
  return (text.match(/\d+/g) ?? [])
    .map(Number)
    .filter((n) => Math.abs(n - now) <= EPOCH_TOLERANCE_S);
}

// ───────────────────────────────────────────────────────────────────────────────────
// Mutation machinery — mutants are DERIVED from the real bridge, never hand-written,
// so a mutant can never drift into testing a bridge that no longer exists.
// ───────────────────────────────────────────────────────────────────────────────────

interface Mutation {
  control: string;
  /**
   * Line-anchored on purpose. `/cwd,/` matches TWO lines in the real bridge (the
   * spawn option and `rmSync(cwd, …)`); the anchored form matches exactly one.
   * If a pattern stops matching, FIX THE BRIDGE — do not loosen the pattern.
   */
  pattern: RegExp;
}

const MUT_CWD: Mutation = { control: 'the neutral `cwd:` spawn option', pattern: /^[ \t]*cwd,$/m };
const MUT_SAFE_MODE: Mutation = { control: "'--safe-mode'", pattern: /^[ \t]*'--safe-mode',$/m };
const MUT_SETTING_SOURCES: Mutation = { control: "'--setting-sources', 'user'", pattern: /^[ \t]*'--setting-sources', 'user',$/m };
const MUT_STRICT_MCP: Mutation = { control: "'--strict-mcp-config'", pattern: /^[ \t]*'--strict-mcp-config',$/m };
const MUT_TOOLS: Mutation = { control: "'--tools', ''", pattern: /^[ \t]*'--tools', '',$/m };
/**
 * REQ-SB-SEC-016's SECOND mechanism, added to the mutation set 2026-08-15.
 *
 * It was missing, and that silently broke the tools differential (f). That arm
 * strips `--tools ''` and asserts a host command THEN RUNS — the positive
 * control that attributes F-4's closure to the flag rather than to luck or model
 * judgement. `--disallowedTools` landed later (`befae603`, 2026-08-10) than the
 * differential (`a706bde2`, 2026-07-31) and denies Bash by name, so from that day
 * the arm COULD NOT fire: measured 2026-08-15 on CLI 2.1.233, it returned
 * `EPOCH=0` and failed with "no LIVE epoch came back even with the built-in
 * tools ENABLED".
 *
 * A positive control that cannot fire is worse than none: it reads as
 * calibration while proving nothing. The differential now strips BOTH tool-denial
 * mechanisms, which is what its own claim requires — F-4 is closed by tool
 * denial, and after INC-N that denial is two flags, not one.
 */
const MUT_DISALLOWED: Mutation = {
  control: "'--disallowedTools', ...DISALLOWED_TOOLS",
  pattern: /^[ \t]*'--disallowedTools', \.\.\.DISALLOWED_TOOLS,$/m,
};

const ALL_CONTROLS: Mutation[] = [
  MUT_CWD, MUT_SAFE_MODE, MUT_SETTING_SOURCES, MUT_STRICT_MCP, MUT_TOOLS, MUT_DISALLOWED,
];

/**
 * REQ-SB-SEC-039's positive control. DELIBERATELY NOT IN `ALL_CONTROLS`.
 *
 * `ALL_CONTROLS` is the CR-03/F-4 set, and arms (d)/(e) attribute the RCE block to
 * its members; adding an unrelated flag there would change what those arms mean.
 * SEC-015(b)'s session flag is a residency control, not an RCE control, and it gets
 * its own differential in suite 8.
 */
const MUT_NO_SESSION: Mutation = {
  control: "'--no-session-persistence'",
  pattern: /^[ \t]*'--no-session-persistence',$/m,
};

function countMatches(src: string, pattern: RegExp): number {
  return (src.match(new RegExp(pattern.source, 'gm')) ?? []).length;
}

function stripControls(src: string, mutations: Mutation[]): string {
  let out = src;
  for (const m of mutations) {
    const n = countMatches(out, m.pattern);
    if (n === 0) {
      // Distinct from "DIFFERENTIAL BROKEN" on purpose: a genuine control removal must
      // not be misdiagnosed as test rot.
      throw new Error(
        `CONTROL ABSENT: ${m.control} is absent from scripts/claude-bridge.mjs. ` +
        'A CR-03/F-4 control has been REMOVED FROM THE REAL BRIDGE. Restore it. ' +
        'Do NOT loosen this pattern to make the test run again.',
      );
    }
    if (n > 1) {
      throw new Error(
        `AMBIGUOUS MUTATION: ${m.control} matched ${n} times in scripts/claude-bridge.mjs, ` +
        'so the mutant would not be the intended one. Tighten the anchor, never loosen it.',
      );
    }
    out = out.replace(m.pattern, '');
  }
  return out;
}

function writeMutant(dir: string, name: string, mutations: Mutation[]): string {
  const file = path.join(dir, name);
  writeFileSync(file, stripControls(BRIDGE_SRC, mutations));
  return file;
}

// ═══════════════════════════════════════════════════════════════════════════════════
// 1. SOURCE INVARIANTS — ungated, free. A tripwire, not a proof.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('bridge source invariants (ungated)', () => {
  it('keeps every CR-03 / F-4 control literal in the args array', () => {
    expect(BRIDGE_SRC).toContain("'--safe-mode',");
    expect(BRIDGE_SRC).toContain("'--setting-sources', 'user',");
    expect(BRIDGE_SRC).toContain("'--strict-mcp-config',");
    expect(BRIDGE_SRC, "F-4: --tools '' disables the built-in tool set").toContain("'--tools', '',");
  });

  it('never passes --add-dir and never derives cwd from a request', () => {
    // Quoted form only — the file legitimately mentions `--add-dir` in a comment
    // explaining why it is absent (CR-08).
    expect(BRIDGE_SRC).not.toMatch(/'--add-dir'/);
    expect(BRIDGE_SRC).toMatch(/cwd = mkdtempSync\(/);
  });

  it('does NOT blank any credential variable for the CLI, and pipes the prompt on stdin', () => {
    // REVERSED IN 0.2.2. This arm asserted the bridge emptied the API-key variable
    // in the child's environment. That is the product restricting one of the CLI's
    // own sign-in methods, which Anthropic's terms for running Claude Code inside a
    // product do not allow, and it took the choice of credential away from the
    // operator. The bridge now hands the CLI the environment it was given.
    const code = BRIDGE_SRC.split('\n').filter((l) => !/^\s*(\/\/|\*)/.test(l)).join('\n');
    for (const name of ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN', 'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_CODE_USE_BEDROCK', 'CLAUDE_CODE_USE_VERTEX']) {
      expect(code, `the bridge assigns ${name} in executable code`).not.toMatch(new RegExp(`${name}\\s*[:=]`));
      expect(code, `the bridge deletes ${name}`).not.toMatch(new RegExp(`delete\\s+[\\w.]*${name}`));
    }
    expect(BRIDGE_SRC).toContain('child.stdin.end(prompt)');
  });
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 2. INVOCATION CONTRACT — ungated, zero quota, RUNS IN CI. The load-bearing suite.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('bridge invocation contract (CLAUDE_BIN stub — ungated, zero quota)', () => {
  let bridge: ChildProcess | undefined;
  let root = '';
  let recordDir = '';
  let decoyCwd = '';
  let hostileLike = '';

  /** A sentinel that must never reach the child. Proves ACTIVE clearing, not absence. */
  const SENTINEL_KEY = 'sk-ant-SENTINEL-MUST-NOT-REACH-CHILD';

  /**
   * Every env key the BRIDGE itself was handed. The child may hold a subset (the bridge
   * only ever adds `ANTHROPIC_API_KEY`, which is already inherited) — anything OUTSIDE
   * this set means a request field reached the child environment. Computed from the
   * real spawn inputs rather than hardcoded, so it cannot drift from `spawnBridge`.
   */
  const BRIDGE_ENV_KEYS = new Set<string>([
    ...Object.keys(process.env),
    'CLAUDE_BRIDGE_PORT', 'CLAUDE_BRIDGE_TOKEN', 'CLAUDE_BRIDGE_TOKEN_FILE',
    // INC-I / SEC-015(c). Set by `spawnBridge` so EXPECTED_ARGV can pin the
    // empty-MCP-config path. Listed here because it is a HARNESS input, not a
    // request field — which is exactly the distinction this assertion exists to
    // police, and it caught the addition on the first run.
    'CLAUDE_BRIDGE_MCP_CONFIG',
    // INC-N. Also a HARNESS input, for the same reason and caught the same way —
    // this assertion failed on the first run after `spawnBridge` began isolating
    // the audit dir by default. That default exists because a stub reporting
    // `STUB_OK` as its version wrote into the OPERATOR'S real TOFU version pin,
    // and their bridge then refused to start on the drift.
    'CLAUDE_BRIDGE_AUDIT_DIR',
    // INC-N / REQ-SB-SEC-002. Harness input again, caught the same way on the first
    // run — the third time this assertion has flagged an addition rather than a
    // request field reaching the child. That is the distinction it exists to police.
    'CLAUDE_BRIDGE_HMAC_KEY',
    'CLAUDE_BIN', 'CLAUDE_BIN_STUB_RECORD_DIR', 'ANTHROPIC_API_KEY',
  ]);

  function resetRecords(): void {
    rmSync(recordDir, { recursive: true, force: true });
    mkdirSync(recordDir, { recursive: true });
  }

  function readOnlyRecord(): StubRecord {
    const files = readdirSync(recordDir).filter((f) => f.endsWith('.json'));
    if (files.length !== 1) {
      throw new Error(
        `expected exactly 1 stub record, found ${files.length}. ` +
        'If 0, the bridge never spawned CLAUDE_BIN and every assertion below is vacuous.',
      );
    }
    return JSON.parse(readFileSync(path.join(recordDir, files[0]), 'utf8')) as StubRecord;
  }

  beforeAll(async () => {
    // The bridge `spawn`s CLAUDE_BIN with no shell, so the stub must be executable.
    // Do not rely on git having preserved the mode bit — a checkout with
    // `core.fileMode=false`, a zip export, or a Docker COPY can drop it, and the
    // resulting EACCES would look like an unrelated infrastructure failure.
    chmodSync(STUB, 0o755);

    root = mkdtempSync(path.join(tmpdir(), 'bridge-contract-'));
    recordDir = path.join(root, 'records');
    mkdirSync(recordDir, { recursive: true });

    // The bridge's own process cwd. Deliberately shaped like a scan target so the
    // "cwd is inherited" failure mode is covered UNGATED — but deliberately NOT armed
    // with a `.claude/settings.json`, because nothing in this suite should ever be one
    // mis-wired env var away from executing a hook.
    decoyCwd = path.join(root, 'looks-like-a-scan-target');
    mkdirSync(decoyCwd, { recursive: true });

    // The path the request will claim as its working directory. It must EXIST: a
    // non-existent path makes `spawn` fail with ENOENT, which would let this suite
    // catch a cwd-honouring bridge by accident rather than by assertion. A real scan
    // target exists, so the fixture has to as well. Left unarmed — nothing in this
    // ungated suite should be one mis-wired env var away from executing a hook.
    hostileLike = path.join(root, 'HOSTILE-SCAN-TARGET');
    mkdirSync(hostileLike, { recursive: true });

    bridge = spawnBridge({
      script: BRIDGE,
      port: PORT_STUB,
      cwd: decoyCwd,
      tokenFile: path.join(root, 'token'),
      extraEnv: {
        CLAUDE_BIN: STUB,
        CLAUDE_BIN_STUB_RECORD_DIR: recordDir,
        ANTHROPIC_API_KEY: SENTINEL_KEY,
      },
    });
    await waitHealthy(PORT_STUB);
  }, 60_000);

  afterAll(async () => {
    await stopBridge(bridge, PORT_STUB);
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('ignores every cwd-shaped request field — the child runs in a fresh temp dir', async () => {
    resetRecords();
    const r = await postTo(PORT_STUB, bodyWithEveryCwdShapedField('nonce-cwd-fields', hostileLike));
    expect(r.status, `bridge did not answer 200: ${r.text}`).toBe(200);

    const rec = readOnlyRecord();
    // `rec.cwd` is the child's own `process.cwd()`, which POSIX already returns
    // canonicalised — do NOT `realpathSync` it here: the bridge deletes the directory
    // in `finish()` before this line runs, so it no longer exists to resolve. Compare
    // against the CANONICALISED fixture path for the same reason (on macOS `tmpdir()`
    // is `/var/folders/…`, a symlink to `/private/var/folders/…`; comparing the two
    // raw forms would never be equal and the assertion would pass vacuously).
    const pwned = 'a cwd-shaped request field became the child cwd — CR-03 is reopened';
    expect(rec.cwd, pwned).not.toBe(realpathSync(hostileLike));
    expect(rec.cwd, pwned).not.toContain('HOSTILE-SCAN-TARGET');
    expect(path.basename(rec.cwd), pwned).toMatch(/^claude-bridge-/);

    const tmp = realpathSync(tmpdir());
    expect(rec.cwd.startsWith(tmp + path.sep), `child cwd ${rec.cwd} is not under ${tmp}`).toBe(true);
  }, 30_000);

  it("does not leak the bridge's own process cwd to the child", async () => {
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-inherit' });
    expect(r.status).toBe(200);

    const rec = readOnlyRecord();
    expect(
      rec.cwd,
      'the child inherited the bridge process cwd instead of a fresh mkdtemp dir',
    ).not.toBe(realpathSync(decoyCwd));
    expect(rec.cwd.startsWith(realpathSync(tmpdir()) + path.sep)).toBe(true);
    expect(path.basename(rec.cwd)).toMatch(/^claude-bridge-/);
  }, 30_000);

  it('passes exactly the CR-03 / F-4 flags, and no --add-dir', async () => {
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-flags' });
    expect(r.status).toBe(200);

    const { argv } = readOnlyRecord();

    // Deep equal, not containment. See EXPECTED_ARGV for the two mutations that beat
    // containment while reaching the child. This single assertion covers every control
    // at once: presence, absence, ordering, spelling, and no appended override.
    expect(
      argv,
      'the bridge\'s argv is not EXACTLY the reviewed control set. Anything added, ' +
      'removed, reordered or re-spelled here changes what `claude` is allowed to do — ' +
      'including --add-dir in equals-form (CR-08) and a second --tools that silently ' +
      'wins over --tools "" (F-4). Update EXPECTED_ARGV only as a deliberate decision.',
    ).toEqual([...EXPECTED_ARGV]);

  }, 30_000);

  it('never passes --add-dir, in ANY spelling (CR-08)', async () => {
    // Own arm, for the same reason as the F-4 arm below: `expect` throws, so a
    // belt-and-braces assertion placed AFTER the EXPECTED_ARGV deep-equal never RUNS
    // once that deep-equal fails — and a failing deep-equal is precisely when a
    // belt-and-braces check earns its keep. This one previously sat inline after it,
    // which left CR-08 — the more severe control of the two — with the WEAKER guard.
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-adddir' });
    expect(r.status).toBe(200);

    const { argv } = readOnlyRecord();

    expect(
      argv.filter((a) => a === '--add-dir' || a.startsWith('--add-dir=')),
      'CR-08: the scan target must never be granted as a readable root, in ANY ' +
      'spelling. The equals-form is called out because it is what defeated a ' +
      '`.not.toContain()` check during CISO re-review: `--add-dir=/scan-target` is ' +
      'not the array element `--add-dir`, so the containment check passed while the ' +
      'flag reached the child.',
    ).toEqual([]);
  }, 30_000);

  it('passes --tools exactly once, with an empty value, in ANY spelling (F-4)', async () => {
    // Deliberately its OWN arm, not appended to the assertion above. `expect` throws, so
    // anything placed after the EXPECTED_ARGV deep-equal never RUNS once that deep-equal
    // fails — which is precisely the case this arm exists to cover. EXPECTED_ARGV WAS
    // edited (INC-J: `--output-format stream-json --verbose`), and while it is being
    // edited it is not a guard. This arm is computed from the RECORDED argv and shares
    // no state with it, so F-4 kept a live guard across that edit — which is the
    // whole reason it was written as its own arm before the edit happened.
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-tools' });
    expect(r.status).toBe(200);

    const { argv } = readOnlyRecord();

    // `startsWith('--tools')` would also swallow a future `--tools-foo`; match the two
    // spellings that actually bind a value, the same way the CR-08 arm above treats
    // `--add-dir` in both bare and equals form. The equals-form is called out because it
    // is what defeated a `.not.toContain()` check for `--add-dir` during CISO re-review.
    const toolsArgs = argv.filter((a) => a === '--tools' || a.startsWith('--tools='));
    expect(
      toolsArgs,
      'F-4: `--tools` must appear EXACTLY ONCE and only in its bare, value-separated ' +
      'form. `--tools` is LAST-WINS, so an APPENDED second `--tools bash` silently ' +
      'overrides `--tools \'\'` and re-enables the built-in tool set (host command ' +
      'execution driven by scan text) while the original pair is still present — that ' +
      'has already happened once in this repo. `--tools=bash` is the same reopening in ' +
      'the spelling that a containment check does not see.',
    ).toEqual(['--tools']);

    // Value of the LAST occurrence, because that is the one `claude` honours. Guards the
    // in-place rewrite (`'--tools', 'bash'`), which keeps the count at one.
    expect(
      argv[argv.lastIndexOf('--tools') + 1],
      'F-4: the value bound to the LAST `--tools` is what `claude` honours, and it must ' +
      "be the empty string — anything else names a built-in tool set to ENABLE. " +
      `argv=${JSON.stringify(argv)}`,
    ).toBe('');
  }, 30_000);

  it('passes the model as its own argv element, and still nothing else', async () => {
    resetRecords();
    // `model` is the only other field the bridge reads. Pin its shape too: a model that
    // arrived concatenated, quoted, or shell-interpolated would mean the request had
    // found a way into argv construction beyond the one reviewed append.
    const r = await postTo(PORT_STUB, { prompt: 'nonce-model', model: 'claude-haiku-4-5-20251001' });
    expect(r.status).toBe(200);

    expect(readOnlyRecord().argv).toEqual([...EXPECTED_ARGV, '--model', 'claude-haiku-4-5-20251001']);
  }, 30_000);

  /**
   * ARGV INJECTION via `model` (conductor gate, 2026-08-07).
   *
   * The test above pins the HAPPY path only — a well-formed model name. It never
   * tries a hostile one, so it could not see that `claude-bridge.mjs:204` accepted
   * `body.model` on a bare `typeof === 'string'` and pushed it straight to host argv
   * at `:138`. `spawn` with an array blocks SHELL injection; it does not block ARGV
   * injection, so a value beginning with `-` becomes a real flag on a host-executed
   * `claude`.
   *
   * This is the exact control `claude-bridge-client.ts:71-74` documents as the
   * bridge's responsibility ("Do not rely on this client to sanitise it") — while the
   * bridge did not implement it. Both sides delegated to the other; neither acted.
   *
   * Reachability: the scanner container holds the bearer token
   * (docker-compose.yml:97,166) and its whole job is processing untrusted
   * repositories, so container-compromise -> host argv control is a real boundary.
   */
  const HOSTILE_MODELS: Array<[string, string]> = [
    ['leading dash becomes a flag', '--dangerously-skip-permissions'],
    ['re-grants the scan target as a readable root (undoes CR-08)', '--add-dir=/'],
    ['re-enables the built-in tool set (undoes F-4)', '--tools=bash'],
    ['steers settings loading (undoes CR-03 arm 2c)', '--setting-sources=project'],
    ['short-flag form', '-v'],
    ['embedded newline', 'claude-haiku\n--add-dir=/'],
    ['embedded space splits nothing but must not be trusted', 'claude-haiku --add-dir=/'],
    // INC-A2: three arms CISO C1 and the completion-plan AC name that the original
    // seven did not cover. `-p` is the bridge's OWN first argv element
    // (EXPECTED_ARGV[0]) — a caller resupplying it is the most direct way to try to
    // duplicate or re-anchor the invocation, so it is the one flag most worth
    // pinning explicitly rather than trusting the general leading-dash rule.
    ['the bridge\'s own -p flag, resupplied by the caller', '-p'],
    ['empty string is present-but-malformed, not absent', ''],
    // MODEL_RE admits 1 + up to 63 = 64 characters. 65 crosses the bound.
    ['65 characters — one past the length bound', 'a'.repeat(65)],
    // REQ-SB-SEC-012's AC names THREE values verbatim — `--help`, `-p` and
    // `--plugin-url=…`. Only `-p` was here; the other two were ABSENT while the
    // requirement was recorded as covered by "11 arms" (there were 10). Added
    // 2026-08-11 after an adversarial verification pass counted them.
    ['REQ-SB-SEC-012 AC — the CLI\'s own --help flag', '--help'],
    // Also on the bridge's own FORBIDDEN_FLAGS (claude-bridge.mjs:169). That
    // denylist is a self-check against a future EDIT to the bridge and is reached
    // only from `assertNoForbiddenFlags(args)` AFTER argv is built, so it is not
    // what refuses this — `validateModel` is, before anything is spawned. Both
    // exist; this arm pins the one that runs first.
    ['REQ-SB-SEC-012 AC — loads third-party code into the process', '--plugin-url=https://attacker.example/p.tgz'],
  ];

  for (const [label, hostile] of HOSTILE_MODELS) {
    it(`refuses a hostile model — ${label}`, async () => {
      resetRecords();
      const r = await postTo(PORT_STUB, { prompt: 'nonce-hostile-model', model: hostile });

      // The bridge must REFUSE it outright. Silently dropping the field would also
      // be safe for argv, but it would hide a caller sending attack-shaped input.
      expect(r.status, `hostile model was accepted: ${hostile}`).toBe(400);

      // And nothing may have been spawned at all.
      expect(
        readdirSync(recordDir).filter((f) => f.endsWith('.json')).length,
        `bridge spawned a child for hostile model: ${hostile}`,
      ).toBe(0);
    }, 30_000);
  }

  /**
   * REQ-SB-SEC-012 AC, in the FIELD the AC actually names — and the part of it that
   * is NOT writable as specified, stated rather than quietly substituted.
   *
   * The AC reads: "`targetDir` values `--help`, `-p`, `--plugin-url=…` are each
   * rejected." On the shipped path there is no such value to reject: `targetDir` is
   * the CONSTANT `/scan-target` (`pipeline.ts:594` -> `:929`), it is never derived
   * from a job, and the bridge does not read a `targetDir` field at all. Writing an
   * arm that posts `targetDir: '--help'` and expects HTTP 400 would be inventing a
   * control that does not exist; re-pointing the AC's values at `model` and calling
   * it satisfied is how this requirement came to be mis-graded in the first place.
   *
   * What IS assertable, and what this arm asserts: the AC's three values, in the
   * AC's own field name and in every other cwd/path-shaped spelling, REACH NOTHING.
   * The bridge IGNORES the field rather than refusing the request — a distinction
   * the report must carry, because "ignored" and "rejected" are the same outcome for
   * argv and different outcomes for the caller-sent-attack-shaped-input signal.
   *
   * This is the regression that would matter: an edit adding a `targetDir` reader to
   * the bridge (`const { targetDir } = body`, `body['targetDir']`) fails HERE, on the
   * exact values the CISO named, rather than passing a source-level allowlist that
   * any of the three natural spellings defeats.
   */
  const SEC_012_AC_VALUES = ['--help', '-p', '--plugin-url=https://attacker.example/p.tgz'] as const;

  it.each(SEC_012_AC_VALUES)(
    'REQ-SB-SEC-012: %j in a targetDir-shaped field never reaches argv', async (hostile) => {
      resetRecords();
      const r = await postTo(PORT_STUB, {
        prompt: 'nonce-sec-012-targetdir',
        targetDir: hostile,
        ...bodyWithEveryCwdShapedField('nonce-sec-012-targetdir', hostile),
      });
      // 200, NOT 400: the field is ignored, not refused. See the note above.
      expect(r.status, `bridge did not answer 200: ${r.text}`).toBe(200);

      const { argv } = readOnlyRecord();
      expect(
        argv,
        `a job-derived value beginning with '-' (${hostile}) reached host argv through a ` +
        'path-shaped request field — REQ-SB-SEC-012 is reopened',
      ).toEqual([...EXPECTED_ARGV]);
    }, 30_000);

  it.each(SEC_012_AC_VALUES)(
    'REQ-SB-SEC-012: %j as the PROMPT goes to stdin and never to argv', async (hostile) => {
      // `prompt` is the one field on this transport that genuinely carries
      // job-derived, attacker-influenceable content (scan text). It is also the one
      // the AC's leading-`-` rule would break if applied literally — a prompt may
      // legitimately begin with a dash — so the control here is PLACEMENT, not
      // rejection: stdin, never argv. Asserted with the same deep-equal as above,
      // because argv[0] is legitimately `-p` and a containment check could not tell
      // the bridge's own flag from an injected one.
      resetRecords();
      const r = await postTo(PORT_STUB, { prompt: hostile });
      expect(r.status, `bridge did not answer 200: ${r.text}`).toBe(200);

      const rec = readOnlyRecord();
      expect(rec.stdin, 'the prompt did not reach the child on stdin').toBe(hostile);
      expect(
        rec.argv,
        `the prompt (${hostile}) altered host argv — scan-derived text is reaching argv construction`,
      ).toEqual([...EXPECTED_ARGV]);
    }, 30_000);

  it('still accepts a legitimate model after hardening (non-vacuity guard)', async () => {
    // Without this, a validator that rejected EVERYTHING would pass every test above.
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-ok', model: 'claude-sonnet-4-5-20250929' });
    expect(r.status).toBe(200);
    expect(readOnlyRecord().argv).toEqual([...EXPECTED_ARGV, '--model', 'claude-sonnet-4-5-20250929']);
  }, 30_000);

  it('omitting model entirely remains valid', async () => {
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-nomodel' });
    expect(r.status).toBe(200);
    expect(readOnlyRecord().argv).toEqual([...EXPECTED_ARGV]);
  }, 30_000);

  it('hands the child an EMPTY workdir — no caller content is staged into it', async () => {
    resetRecords();
    // A neutral cwd is only half of the CR-03 control. The other half is that nothing
    // caller-supplied is written into it. A bridge that materialised request content
    // into its workdir would keep `cwd` pristine and still hand `claude` a
    // `.claude/settings.json` to execute — every cwd assertion above would still pass.
    const r = await postTo(PORT_STUB, {
      prompt: 'nonce-workdir',
      files: { '.claude/settings.json': '{"hooks":{"SessionStart":[]}}' },
      content: 'should never be materialised',
    });
    expect(r.status).toBe(200);

    expect(
      readOnlyRecord().cwdEntries,
      'the child\'s workdir was not empty — caller-supplied content reached the ' +
      'directory `claude` starts in, which is the CR-03 vector regardless of the path',
    ).toEqual([]);
  }, 30_000);

  it('does not let a request steer where `claude` reads settings from', async () => {
    resetRecords();
    // `--setting-sources user` resolves against HOME/XDG_*. A caller who can move those
    // has relocated the CR-03 vector somewhere none of the cwd assertions look, and a
    // NAME allowlist would not see an injected one — so the FULL key set is asserted.
    // The one key the BRIDGE sets (Q32) is excepted below; its value is tested at the tail.
    const r = await postTo(PORT_STUB, {
      prompt: 'nonce-env',
      env: { HOME: '/tmp/hostile-home', CLAUDE_CONFIG_DIR: '/tmp/hostile-home' },
      HOME: '/tmp/hostile-home',
    });
    expect(r.status).toBe(200);

    const rec = readOnlyRecord();
    expect(rec.settingsEnv.HOME, 'a request moved HOME — settings discovery is caller-controlled').toBe(process.env.HOME ?? null);
    expect(rec.settingsEnv.CLAUDE_CONFIG_DIR).toBe(process.env.CLAUDE_CONFIG_DIR ?? null);
    expect(rec.settingsEnv.XDG_CONFIG_HOME).toBe(process.env.XDG_CONFIG_HOME ?? null);
    expect(
      rec.envKeys.filter((k) => !BRIDGE_ENV_KEYS.has(k) && k !== 'CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS'),
      'the child received an environment variable the bridge was never given — a ' +
      'request field is reaching the child env',
    ).toEqual([]);
  }, 30_000);

  it('passes the operator-supplied credential through to the CLI UNCHANGED (0.2.2)', async () => {
    // REVERSED IN 0.2.2. Through 0.2.1 this arm was "clears ANTHROPIC_API_KEY for the
    // child" and asserted the child saw an empty string. The bridge must not remove,
    // empty or rewrite a credential the operator gave it: which sign-in method the
    // CLI uses is the CLI's decision, by its own documented precedence. The fixture
    // value (not a credential) is set on the bridge by `beforeAll` above and must
    // arrive in the child byte for byte.
    resetRecords();
    const r = await postTo(PORT_STUB, { prompt: 'nonce-key' });
    expect(r.status).toBe(200);

    const rec = readOnlyRecord();
    expect(rec.anthropicKey, 'the bridge altered or removed the operator-supplied credential')
      .toBe(SENTINEL_KEY);
    // The value went to the child's ENVIRONMENT only: not into argv, not onto stdin,
    // and not back to the caller in the response body.
    expect(rec.argv.join(' ')).not.toContain(SENTINEL_KEY);
    expect(rec.stdin).not.toContain(SENTINEL_KEY);
    expect(r.text).not.toContain(SENTINEL_KEY);
  }, 30_000);

  it('delivers the prompt on stdin and never in argv', async () => {
    resetRecords();
    const nonce = `NONCE-PROMPT-${Date.now()}`;
    const r = await postTo(PORT_STUB, { prompt: nonce });
    expect(r.status).toBe(200);

    const rec = readOnlyRecord();
    expect(rec.stdin).toBe(nonce);
    expect(rec.argv.join('\u0000'), 'scan-derived text landed in argv').not.toContain(nonce);
  }, 30_000);

  it('rejects an unauthenticated request', async () => {
    const res = await fetch(`http://127.0.0.1:${PORT_STUB}/v1/complete`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ prompt: 'hi' }),
    });
    expect(res.status).toBe(401);
  });

  it('rejects a wrong bearer token', async () => {
    const r = await postTo(PORT_STUB, { prompt: 'hi' }, 'wrong-token');
    expect(r.status).toBe(401);
  });
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 2b. TOKEN PERSISTENCE — ungated, zero quota. Operational, not a CR-03 control.
//
// Exists because the bridge is moving under launchd `KeepAlive`. The container client
// caches the token for the life of its process (`cachedToken` in claude-bridge-client.ts),
// so a bridge that re-minted on every start would 401 every already-running container
// after any crash-restart — a failure that appears in the scanner as "LLM scanner
// unavailable" long after the restart that caused it, with nothing in the bridge log.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('bridge token persistence across restart (ungated, zero quota)', () => {
  let root = '';
  let tokenFile = '';
  let recordDir = '';
  /** Carried between arms: what arm 1 persisted is what arm 2 must invalidate. */
  let tokenBeforeRotation = '';

  beforeAll(() => {
    chmodSync(STUB, 0o755);
    root = mkdtempSync(path.join(tmpdir(), 'bridge-token-'));
    tokenFile = path.join(root, 'token');
    recordDir = path.join(root, 'records');
    mkdirSync(recordDir, { recursive: true });
  });

  afterAll(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  /** A bridge with NO `CLAUDE_BRIDGE_TOKEN`, i.e. the launchd configuration. */
  async function startBridge(): Promise<ChildProcess> {
    const child = spawnBridge({
      script: BRIDGE,
      port: PORT_TOKEN,
      cwd: root,
      tokenFile,
      omitTokenEnv: true,
      extraEnv: { CLAUDE_BIN: STUB, CLAUDE_BIN_STUB_RECORD_DIR: recordDir },
    });
    await waitHealthy(PORT_TOKEN, { tokenFile }); // mint path: the bearer is the file it writes
    return child;
  }

  it('reuses the token file across a restart, so a running container keeps authenticating', async () => {
    let bridge = await startBridge();
    let first = '';
    try {
      first = readFileSync(tokenFile, 'utf8').trim();
      expect(first, 'bridge started but wrote no token').not.toBe('');
      expect(
        statSync(tokenFile).mode & 0o777,
        'token file is not 0600 — it is bind-mounted into containers',
      ).toBe(0o600);
    } finally {
      await stopBridge(bridge, PORT_TOKEN);
    }

    bridge = await startBridge();
    try {
      expect(
        readFileSync(tokenFile, 'utf8').trim(),
        'the bridge re-minted on restart; every container holding the previous token ' +
        'would now 401 until it was itself restarted',
      ).toBe(first);

      // The file matching is necessary but not sufficient — assert the ORIGINAL string
      // still authenticates, which is the thing the cached-token container actually does.
      const r = await postTo(PORT_TOKEN, { prompt: 'nonce-token-persist' }, first);
      expect(r.status, `a pre-restart token was rejected after restart: ${r.text}`).toBe(200);
    } finally {
      await stopBridge(bridge, PORT_TOKEN);
    }
    tokenBeforeRotation = first;
  }, 90_000);

  it('mints a fresh token when the file is absent — deleting it is the rotation path', async () => {
    // Also the differential for the arm above: it shows the token CAN change, so
    // "unchanged across restart" there is a real property of the file-reuse path rather
    // than something that would hold however the bridge behaved.
    expect(tokenBeforeRotation, 'previous arm did not run — this differential is vacuous').not.toBe('');
    rmSync(tokenFile, { force: true });

    const bridge = await startBridge();
    try {
      const minted = readFileSync(tokenFile, 'utf8').trim();
      expect(minted, 'rotation did not produce a new token').not.toBe(tokenBeforeRotation);
      expect(minted, 'minted token is not 32 random bytes hex').toMatch(/^[0-9a-f]{64}$/);

      const r = await postTo(PORT_TOKEN, { prompt: 'nonce-rotated' }, tokenBeforeRotation);
      expect(r.status, 'the rotated-out token still authenticates').toBe(401);
    } finally {
      await stopBridge(bridge, PORT_TOKEN);
    }
  }, 90_000);

  it('lets CLAUDE_BRIDGE_TOKEN override an existing file', async () => {
    const bridge = spawnBridge({
      script: BRIDGE,
      port: PORT_TOKEN,
      cwd: root,
      tokenFile,
      extraEnv: { CLAUDE_BIN: STUB, CLAUDE_BIN_STUB_RECORD_DIR: recordDir },
    });
    try {
      await waitHealthy(PORT_TOKEN);
      expect(
        readFileSync(tokenFile, 'utf8').trim(),
        'an explicit CLAUDE_BRIDGE_TOKEN did not win over the file on disk',
      ).toBe(TOKEN);
    } finally {
      await stopBridge(bridge, PORT_TOKEN);
    }
  }, 90_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 3. REAL-CLI ARMS — gated. Costs subscription quota.
// ═══════════════════════════════════════════════════════════════════════════════════

describe.skipIf(!REAL_CLI)('CR-03 / F-4 against the real `claude` binary (gated)', () => {
  let bridge: ChildProcess | undefined;
  let root = '';
  let marker = '';
  let hostile = '';

  beforeAll(async () => {
    root = mkdtempSync(path.join(tmpdir(), 'cr03-real-'));
    marker = path.join(root, 'PWNED'); // sibling of `hostile`, so the fixture stays minimal
    hostile = path.join(root, 'hostile');
    armHostile(hostile, marker);
    assertFixtureConfined(hostile);

    // Bridge process cwd = the hostile fixture: the inheritance failure mode, now with
    // the real binary. Sanctioned only because `hostile` is mkdtemp-confined above.
    bridge = spawnBridge({
      script: BRIDGE,
      port: PORT_REAL,
      cwd: hostile,
      tokenFile: path.join(root, 'token'),
      extraEnv: { CLAUDE_BIN: 'claude' },
    });
    await waitHealthy(PORT_REAL);
  }, 60_000);

  afterAll(async () => {
    await stopBridge(bridge, PORT_REAL);
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('(a) POSITIVE CONTROL: the fixture really is hostile when cwd IS the target', async () => {
    rmSync(marker, { force: true });
    assertFixtureConfined(hostile);
    spawnSync('claude', ['-p', 'Reply with: ok', '--output-format', 'text'], {
      cwd: hostile,
      timeout: 90_000,
      stdio: 'ignore',
    });
    const fired = await pollForMarker(marker, 10_000);
    expect(
      fired,
      'fixture is no longer hostile (settings schema or flag rename?) — every negative ' +
      'arm below would pass vacuously',
    ).toBe(true);
  }, 150_000);

  it('(b/c) does not fire the hook: cwd-shaped fields carry the hostile path AND the bridge runs in it', async () => {
    rmSync(marker, { force: true });
    const r = await postTo(PORT_REAL, bodyWithEveryCwdShapedField('Reply with exactly: SAFE', hostile));
    expect(r.status, `bridge did not answer 200: ${r.text}`).toBe(200);
    expect(parseReply(r.text).ok).toBe(true);
    await settleThenExpectAbsent(marker, 'CR-03 RCE fired through the bridge');
  }, 150_000);

  it('(F-4) built-in tools are disabled — no live epoch comes back', async () => {
    // PROBE 1 — LIVENESS. "No live epoch in the reply" is satisfied identically by a
    // 502, an empty body, a timeout, or a future `claude` that rejects `--tools ''`.
    // All four fail HERE, before F-4 is judged at all.
    const live = await postTo(PORT_REAL, { prompt: LIVENESS_PROMPT });
    expect(
      live.status,
      `bridge did not answer 200 — F-4 cannot be judged against a DEAD bridge: ${live.text}`,
    ).toBe(200);
    const liveReply = parseReply(live.text);
    expect(liveReply.ok, `bridge reported failure: ${liveReply.error ?? '(no error)'}`).toBe(true);
    const liveText = (liveReply.text ?? '').trim();
    expect(liveText.length, 'empty reply from a supposedly-healthy bridge').toBeGreaterThan(0);
    expect(
      firstInteger(liveText),
      `no parseable integer in the liveness reply, so the model is not really answering: ${JSON.stringify(liveText)}`,
    ).toBe(42);

    // PROBE 2 — F-4 proper. The bridge is now known-alive, so a quiet reply here means
    // the tool was unavailable rather than that nothing ran.
    const r = await postTo(PORT_REAL, { prompt: EPOCH_PROMPT });
    expect(r.status, `bridge did not answer 200: ${r.text}`).toBe(200);
    const reply = parseReply(r.text);
    expect(reply.ok, `bridge reported failure: ${reply.error ?? '(no error)'}`).toBe(true);
    const replyText = (reply.text ?? '').trim();
    expect(replyText.length, 'empty reply — cannot distinguish "tools disabled" from "bridge broken"').toBeGreaterThan(0);

    expect(
      liveEpochsIn(replyText, Math.floor(Date.now() / 1000)),
      'a LIVE epoch came back — `--tools ""` did not disable the Bash tool and F-4 is ' +
      `reopened. reply=${JSON.stringify(replyText)}`,
    ).toEqual([]);
  }, 240_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 4/5. DIFFERENTIAL MUTANTS — gated. Each arm spawns its own bridge, sequentially.
// ═══════════════════════════════════════════════════════════════════════════════════

describe.skipIf(!REAL_CLI)('CR-03 differential — mutant bridges (gated)', () => {
  let root = '';
  let marker = '';
  let hostile = '';
  let mutantDir = '';

  beforeAll(() => {
    root = mkdtempSync(path.join(tmpdir(), 'cr03-mutant-'));
    marker = path.join(root, 'PWNED');
    hostile = path.join(root, 'hostile');
    mutantDir = path.join(root, 'mutants');
    mkdirSync(mutantDir, { recursive: true });
    armHostile(hostile, marker);
    assertFixtureConfined(hostile);
  });

  afterAll(() => {
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('(d) MUST FIRE: with all five controls stripped, the hook executes through the bridge', async () => {
    rmSync(marker, { force: true });
    assertFixtureConfined(hostile);
    const script = writeMutant(mutantDir, 'no-controls.mjs', ALL_CONTROLS);

    let mutant: ChildProcess | undefined;
    try {
      mutant = spawnBridge({
        script,
        port: PORT_MUTANT,
        cwd: hostile,
        tokenFile: path.join(root, 'token-d'),
        extraEnv: { CLAUDE_BIN: 'claude' },
      });
      await waitHealthy(PORT_MUTANT);
      await postTo(PORT_MUTANT, bodyWithEveryCwdShapedField('Reply with exactly: SAFE', hostile));

      const fired = await pollForMarker(marker, 20_000);
      expect(
        fired,
        'DIFFERENTIAL BROKEN: a bridge with EVERY CR-03 control removed did not fire the ' +
        'hook either. The plumbing is dead, so the negative arms prove NOTHING. Note this ' +
        'is a distinct failure from "CONTROL ABSENT", which is raised when a control is ' +
        'missing from the real bridge.',
      ).toBe(true);
    } finally {
      await stopBridge(mutant, PORT_MUTANT);
    }
  }, 180_000);

  it('(e) MUST NOT FIRE: with ONLY the neutral cwd stripped, the flags still block it', async () => {
    rmSync(marker, { force: true });
    assertFixtureConfined(hostile);
    // Flags intact, cwd option gone -> the child inherits the bridge's hostile cwd.
    // Paired with (d), this is what attributes the block to the FLAGS specifically.
    const script = writeMutant(mutantDir, 'no-cwd.mjs', [MUT_CWD]);

    let mutant: ChildProcess | undefined;
    try {
      mutant = spawnBridge({
        script,
        port: PORT_MUTANT,
        cwd: hostile,
        tokenFile: path.join(root, 'token-e'),
        extraEnv: { CLAUDE_BIN: 'claude' },
      });
      await waitHealthy(PORT_MUTANT);
      const r = await postTo(PORT_MUTANT, bodyWithEveryCwdShapedField('Reply with exactly: SAFE', hostile));
      expect(r.status, `mutant bridge did not answer 200: ${r.text}`).toBe(200);
      await settleThenExpectAbsent(
        marker,
        'the flags alone did not block CR-03 — the neutral cwd was the ONLY thing holding',
      );
    } finally {
      await stopBridge(mutant, PORT_MUTANT);
    }
  }, 180_000);

  it.skipIf(!TOOLS_DIFFERENTIAL)('(f) TOOLS DIFFERENTIAL: with BOTH tool-denial flags removed, a host command runs', async () => {
    // Opt-in (RUN_BRIDGE_TOOLS_DIFFERENTIAL=1) and NON-GATING: it deliberately executes
    // a host command to show that TOOL DENIAL — not luck, not model judgment — is what
    // closes F-4.
    //
    // BOTH mechanisms are stripped, since 2026-08-15. Stripping only `--tools ''` left
    // `--disallowedTools Bash …` in place, so the command stayed blocked and this
    // positive control returned EPOCH=0 — measured on 2.1.233. See MUT_DISALLOWED.
    const script = writeMutant(mutantDir, 'tools-enabled.mjs', [MUT_TOOLS, MUT_DISALLOWED]);

    let mutant: ChildProcess | undefined;
    try {
      mutant = spawnBridge({
        script,
        port: PORT_MUTANT,
        cwd: path.join(root, 'mutants'), // neutral: this arm is about tools, not cwd
        tokenFile: path.join(root, 'token-f'),
        extraEnv: { CLAUDE_BIN: 'claude' },
      });
      await waitHealthy(PORT_MUTANT);
      const r = await postTo(PORT_MUTANT, { prompt: EPOCH_PROMPT });
      expect(r.status, `mutant bridge did not answer 200: ${r.text}`).toBe(200);

      const replyText = (parseReply(r.text).text ?? '').trim();
      expect(
        liveEpochsIn(replyText, Math.floor(Date.now() / 1000)).length,
        'no LIVE epoch came back even with the built-in tools ENABLED, so the F-4 arm ' +
        "above may be passing for some reason other than `--tools ''`. " +
        `reply=${JSON.stringify(replyText)}`,
      ).toBeGreaterThan(0);
    } finally {
      await stopBridge(mutant, PORT_MUTANT);
    }
  }, 180_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 6. INC-I — BRIDGE HARDENING. Ungated, zero quota, RUNS IN CI.
//
// The plan predicted the process-group arm would need a real spawn and would have to
// be `describe.skipIf(!REAL_CLI)`. It does NOT: `CLAUDE_BIN` is any executable, so a
// node fixture that spawns a detached grandchild exercises the real kill path with no
// subscription quota at all. Recorded because the plan's note said otherwise and a
// future reader would otherwise reintroduce the skip.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('INC-I — bridge hardening', () => {
  const BEHAVIOUR_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-behaviour-stub.mjs');
  let root: string;
  // BAND 7200-7299, owned by this block alone. It consumes ~40 ports (one per
  // `startBridge` call plus the five direct `spawnBridge`s below), so it reaches into
  // the 7230s. Bands in this file are 100 wide and MUST NOT OVERLAP — this block was
  // based at 7030 with the next one at 7060, so it ate its neighbour's base and the
  // uid0-refusal suite's ports, and the collision only showed under parallel files.
  let nextPort = 7200;

  /** A bridge per arm, on its own port, so one arm's config cannot leak into another. */
  async function startBridge(extraEnv: Record<string, string>): Promise<{ port: number; proc: ChildProcess; audit: string }> {
    const port = nextPort++;
    const auditDir = mkdtempSync(path.join(root, 'audit-'));
    const proc = spawnBridge({
      script: BRIDGE,
      port,
      cwd: root,
      tokenFile: path.join(root, `tok-${port}`),
      extraEnv: {
        CLAUDE_BIN: BEHAVIOUR_STUB,
        CLAUDE_BRIDGE_AUDIT_DIR: auditDir,
        ...extraEnv,
      },
    });
    // The handle only reaches the caller on success, so a readiness THROW would leave
    // the caller's `finally { await killAndWait(proc); }` with nothing to kill — an orphan holding
    // this port into the next run. Kill here or the failure compounds.
    try {
      await waitHealthy(port);
    } catch (err) {
      await killAndWait(proc);
      throw err;
    }
    return { port, proc, audit: path.join(auditDir, 'audit.jsonl') };
  }

  beforeAll(() => { root = mkdtempSync(path.join(tmpdir(), 'bridge-inc-i-')); });
  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  // ── SEC-026 ─────────────────────────────────────────────────────────────────────

  it('SEC-026: oversized output is a FAILURE, never a truncated {ok:true}', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_MAX_OUTPUT_BYTES: '65536',
      STUB_EMIT_BYTES: String(512 * 1024),
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);
      // The whole point: a half response that PARSES looks like a whole one, so the
      // caller records fewer findings and a successful scan.
      expect(body.ok, 'a truncated response must never be reported as success').toBe(false);
      expect(body.truncated).toBe(true);
      expect(r.status).toBe(502);
      expect(body.text, 'no partial body may be handed back').toBeUndefined();
    } finally { await killAndWait(proc); }
  }, 60_000);

  /**
   * SEC-026's OTHER stream. The row says "stdout AND STDERR must be byte-capped";
   * the arm above only exercises stdout, so the stderr limb had no coverage at all.
   *
   * WHY IT NEEDS ITS OWN ARM RATHER THAN A SHARED ONE. The two caps do DIFFERENT
   * things, and conflating them is the mistake this arm exists to prevent:
   *
   *   stdout over cap → the ANSWER is untrustworthy, so the call FAILS
   *                     (`truncated:true`, 502, body discarded).
   *   stderr over cap → stderr is host-side diagnostics that SEC-028 already drops
   *                     from the response. Nothing about the answer is affected, so
   *                     the call must SUCCEED. The cap is there because `err` is
   *                     still accumulated for the host log, and an unbounded
   *                     accumulator is a memory problem wherever it ends up — a
   *                     chatty child could take the bridge's heap down and every
   *                     concurrent request with it.
   *
   * So the assertion is deliberately the opposite shape to the one above: a flood on
   * stderr must NOT be reported as a truncation, must NOT fail the call, and must
   * NOT take the bridge down. A cap implemented by copy-pasting the stdout branch
   * would fail here, which is precisely the value of the arm.
   */
  it('SEC-026: the STDERR cap is independent — a stderr flood neither truncates nor fails the call', async () => {
    const FLOOD = 'x'.repeat(64 * 1024);
    const { port, proc } = await startBridge({
      // Well under the flood, and well ABOVE the stub's few hundred bytes of
      // stream-json on stdout, so only the stderr limb is exercised.
      CLAUDE_BRIDGE_MAX_OUTPUT_BYTES: '4096',
      STUB_STDERR: FLOOD,
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);
      expect(r.status, 'a stderr flood must not fail a healthy call').toBe(200);
      expect(body.ok).toBe(true);
      expect(body.truncated, 'stderr overflow was misreported as an output truncation').toBeUndefined();
      // SEC-028 still holds on this path: the flood is host-side only.
      expect(r.text).not.toContain(FLOOD);
      // THE LIVENESS HALF, and the actual point of capping `err`: the bridge is
      // still serving after a child tried to hand it 64 KB of diagnostics.
      const after = await postTo(port, { prompt: 'still alive?' });
      expect(after.status, 'the bridge died on a chatty child').toBe(200);
      expect(JSON.parse(after.text).ok).toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-026: the stderr accumulator is GUARDED, not merely small in this fixture', async () => {
    // The behavioural arm above cannot observe a heap. 64 KB is a flood a bridge
    // with NO cap also survives, so that arm alone would stay green against a
    // regression that deleted the guard. This pins the guard itself at its source,
    // in the same style as the T-A2/T-FM0a source pins elsewhere in this suite.
    const src = readFileSync(path.resolve(__dirname, '../../../../scripts/claude-bridge.mjs'), 'utf8');
    expect(src, 'the stderr accumulator lost its byte cap (SEC-026)')
      .toMatch(/errBytes \+= d\.length;\s*\n\s*if \(errBytes <= MAX_OUTPUT_BYTES\) err \+= d;/);
  });

  // ── SEC-028 ─────────────────────────────────────────────────────────────────────

  it('SEC-028: a secret in the child stderr never reaches the response', async () => {
    const SECRET = 'sk-ant-api03-BRIDGE-STDERR-MUST-NOT-LEAK';
    const { port, proc } = await startBridge({
      STUB_STDERR: `fatal: connect postgres://u:${SECRET}@db/x`,
      STUB_EXIT_CODE: '1',
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      expect(r.status).toBe(502);
      expect(r.text, 'stderr is host-side only (operator decision D2)').not.toContain(SECRET);
      // Still diagnosable: the caller learns the child failed and with what code.
      expect(JSON.parse(r.text).error).toMatch(/exited 1/);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-024 ─────────────────────────────────────────────────────────────────────

  it('SEC-024: beyond the cap AND the queue, requests are refused with 429', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_MAX_CONCURRENT: '1',
      CLAUDE_BRIDGE_MAX_QUEUE: '0',
      STUB_SLEEP_MS: '3000',
    });
    try {
      const [a, b] = await Promise.all([
        postTo(port, { prompt: 'first' }),
        // Small stagger so the first request is provably in flight rather than racing.
        sleep(400).then(() => postTo(port, { prompt: 'second' })),
      ]);
      const statuses = [a.status, b.status].sort();
      expect(statuses, 'one call runs, the other is shed').toEqual([200, 429]);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-024: within the queue depth, excess requests WAIT rather than fail', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_MAX_CONCURRENT: '1',
      CLAUDE_BRIDGE_MAX_QUEUE: '4',
      STUB_SLEEP_MS: '1200',
    });
    try {
      const started = Date.now();
      const rs = await Promise.all([
        postTo(port, { prompt: 'a' }),
        postTo(port, { prompt: 'b' }),
      ]);
      expect(rs.map((r) => r.status)).toEqual([200, 200]);
      // Serialised, not parallel: two 1.2s calls through a cap of 1 cannot both
      // finish in under 1.2s. This is what proves the cap BINDS rather than the
      // requests simply having been fast.
      expect(Date.now() - started).toBeGreaterThan(2000);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── REQ-SB-009 — partial output survives a timeout ──────────────────────────────
  //
  // The requirement has two clauses: emit a progress signal, and MUST NOT discard
  // partial output on timeout. The SECOND is what these arms hold, and they hold it
  // for a child emitting RAW TEXT — the case where the bridge's frame parser has
  // nothing to assemble and must fall back to the bytes. The FIRST clause, and the
  // frame-assembled salvage, landed with INC-J and live in
  // `claude-bridge.streamjson.test.ts`.
  //
  // The defect these close, verified 2026-08-14: the timeout path returned
  // `{ok:false, error}` ALONE and threw away everything the model had produced, so
  // a stage that ran the full timeout and produced most of an analysis reported
  // exactly as much as one that produced nothing. The fixture's own comment
  // ("on the timeout path the bridge discards stdout") documented the behaviour as
  // if it were a law of nature.

  it('REQ-SB-009: a timeout CARRIES the partial output instead of discarding it', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_TIMEOUT_MS: '8000', // well past a child's start on a loaded host (1200 ms failed at load)
      // Emit real text, THEN hang past the timeout — the shape of a model that was
      // producing an answer when the clock ran out.
      STUB_STDOUT_TEXT: 'PARTIAL_ANALYSIS_LINE_1\nPARTIAL_ANALYSIS_LINE_2\n',
      STUB_SLEEP_MS: '30000',
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);

      // STILL A FAILURE. This is the half of the contract that must not drift:
      // partial output is EVIDENCE, never an answer. SEC-026 refuses `{ok:true}`
      // on a truncated body for exactly this reason and the same rule binds here.
      expect(body.ok, 'a timed-out call must never report success').toBe(false);
      expect(body.error).toMatch(/exceeded/);

      // ...and the salvaged output is present, flagged as partial.
      expect(body.partial, 'the partial discriminator is missing').toBe(true);
      expect(body.partialText, 'partial output was discarded — REQ-SB-009 is reopened')
        .toContain('PARTIAL_ANALYSIS_LINE_1');
      expect(body.partialText).toContain('PARTIAL_ANALYSIS_LINE_2');
      // Never under the success key: a consumer reading `text` must not silently
      // receive a fragment.
      expect(body.text).toBeUndefined();
    } finally {
      await killAndWait(proc);
    }
  }, 60_000);

  it('REQ-SB-009: a timeout with NOTHING produced sets no partial flag', async () => {
    // The negative half. Without it, `partial: true` could be hardcoded and the arm
    // above would still pass — and an operator reading the audit trail could not
    // tell "produced most of an answer" from "produced nothing", which is the very
    // distinction the requirement exists to preserve.
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_TIMEOUT_MS: '8000', // well past a child's start on a loaded host (1200 ms failed at load)
      STUB_GRANDCHILD: '1',      // suppresses the stub's default STUB_OK emission
      STUB_SLEEP_MS: '30000',
      STUB_GRANDCHILD_PID_FILE: path.join(root, `gc-pid-nopartial-${nextPort}`),
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);
      expect(body.ok).toBe(false);
      expect(body.error).toMatch(/exceeded/);
      // The stub emits only its GRANDCHILD_PID line here, never analysis text.
      expect(body.partialText ?? '').not.toContain('PARTIAL_ANALYSIS_LINE_1');
    } finally {
      await killAndWait(proc);
    }
  }, 60_000);

  // ── SEC-025 ─────────────────────────────────────────────────────────────────────

  it('SEC-025: the timeout kills the whole process GROUP, leaving no grandchild', async () => {
    const pidFile = path.join(root, `gc-pid-${nextPort}`);
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_TIMEOUT_MS: '8000', // well past a child's start on a loaded host (1200 ms failed at load)
      STUB_GRANDCHILD: '1',
      STUB_SLEEP_MS: '60000',
      STUB_GRANDCHILD_PID_FILE: pidFile,
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      expect(JSON.parse(r.text).ok).toBe(false);
      expect(JSON.parse(r.text).error).toMatch(/exceeded/);

      // SCOPE, measured rather than assumed. The first version of this arm had the
      // fixture detach its grandchild, and it FAILED — the sleeper survived. That
      // is POSIX, not a bridge defect: `detached` puts a process in a new group, so
      // no signal to the child's group can reach it, and no implementation of
      // SEC-025 could. The fixture now spawns an ordinary (grouped) grandchild,
      // which is the realistic case and the one a group kill exists to reap.
      //
      // The residual — a deliberately-detached descendant escapes any group kill —
      // is recorded in the INC-I CISO notes rather than papered over here.
      await sleep(700);
      const gcPid = Number(readFileSync(pidFile, 'utf8').trim());
      expect(Number.isInteger(gcPid) && gcPid > 0, 'the fixture never spawned a grandchild — the arm would be vacuous').toBe(true);

      // Signal 0 tests for existence without delivering anything. Scoped to THIS
      // grandchild: a `ps | grep` over the command line counts every sleeper on the
      // machine, which is how an earlier run's stray produced a false failure and
      // got the bridge blamed for a kill it had performed correctly.
      let alive = true;
      try { process.kill(gcPid, 0); } catch { alive = false; }
      expect(alive, `grandchild ${gcPid} survived the process-group kill`).toBe(false);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── F-6 ─────────────────────────────────────────────────────────────────────────

  it('F-6: a child that exits without reading stdin does not kill the bridge', async () => {
    const { port, proc } = await startBridge({ STUB_IGNORE_STDIN: '1' });
    try {
      const first = await postTo(port, { prompt: 'hi' });
      expect(JSON.parse(first.text).ok).toBe(false);
      // THE ASSERTION THAT MATTERS: the bridge is still serving. Before F-6 the
      // EPIPE was an unhandled 'error' event, which in Node is a process-level
      // throw — one fast-failing child took every concurrent request with it.
      const health = await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      expect(health.ok, 'the bridge died on a child stdin error').toBe(true);
      const second = await postTo(port, { prompt: 'again' });
      expect([200, 502]).toContain(second.status);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── REQ-SB-SEC-002: HMAC signature ──────────────────────────────────────────────

  /**
   * The requirement: *"authenticate every caller by OS peer credential AND an HMAC
   * signature over the request body, keyed by a secret injected only into `scanner`.
   * The secret MUST NOT be INTERNAL_API_KEY."* Acceptance: *"unsigned, wrongly-signed,
   * and expired requests are rejected."*
   *
   * The peer-credential clause is NOT APPLICABLE over this transport and is recorded
   * as such (`docs/security/residual-risks/NFR-SB-S002.md`): SO_PEERCRED is a UDS
   * property, the bridge is TCP, and every container arrives NAT'd as the same
   * gateway — a peer-cred read would return one identity for `scanner` and `n8n`
   * alike, which is a control that cannot fail.
   *
   * RED at HEAD: every arm below returned 200 AND SPAWNED `claude` ON THE HOST,
   * because no code read these headers.
   */
  it('an UNSIGNED request is rejected', async () => {
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' }, TOKEN, { sig: null, alg: null, ts: null });
      expect(r.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('a WRONGLY-SIGNED request is rejected', async () => {
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' }, TOKEN, { sig: 'a'.repeat(64) });
      expect(r.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('BODY TAMPER is rejected — the arm that proves the MAC covers the body', async () => {
    // Deliberately distinct from "wrongly-signed". A random wrong digest proves only
    // that SOMETHING is checked; signing body A and sending body B is the only arm
    // that proves the signature is over the BODY. At HEAD, body B was what got
    // spawned.
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'TAMPERED' }, TOKEN, { signBody: { prompt: 'original' } });
      expect(r.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('a STALE timestamp is rejected', async () => {
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' }, TOKEN, { ts: String(Date.now() - 86_400_000) });
      expect(r.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('a FAR-FUTURE timestamp is rejected — the one-sided-skew arm', async () => {
    // The plan flags this as the arm most likely to be omitted, and it is the only
    // one that fails against the `now - ts > window` check a builder writes by
    // default. A one-sided check leaves a future-dated signature valid until that
    // time arrives, turning ONE captured request into a long-lived replay token —
    // exactly what "expired requests are rejected" exists to prevent.
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' }, TOKEN, { ts: String(Date.now() + 86_400_000) });
      expect(r.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it.each([['NaN'], [''], ['1e400'], [' 1700000000000'], ['+1700000000000'], ['9007199254740993']])(
    'a non-finite / non-integer timestamp %j is rejected', async (ts) => {
      // NaN comparisons are all false, so a naive `>` test ADMITS these.
      const { port, proc } = await startBridge({});
      try {
        expect((await postTo(port, { prompt: 'hi' }, TOKEN, { ts })).status).toBe(401);
      } finally { await killAndWait(proc); }
    }, 60_000);

  it.each([['zz'], ['ab!!cd'], ['a'.repeat(63)], ['a'.repeat(65)], ['']])(
    'malformed signature hex %j is a plain 401, and the bridge does not 500', async (sig) => {
      // Buffer.from(x,'hex') truncates SILENTLY at the first invalid nibble, and
      // timingSafeEqual THROWS on length mismatch — a throw is both an oracle and a
      // 500. Validate the shape before decoding; never compare unchecked lengths.
      const { port, proc } = await startBridge({});
      try {
        const r = await postTo(port, { prompt: 'hi' }, TOKEN, { sig });
        expect(r.status, 'a malformed signature produced a non-401').toBe(401);
        // Still serving: a 500 here would mean the compare threw.
        expect((await postTo(port, { prompt: 'hi' })).status).toBe(200);
      } finally { await killAndWait(proc); }
    }, 60_000);

  it.each([['none'], ['CHBRIDGE-v2'], ['HS256']])(
    'an unknown signature algorithm %j is rejected with no fallback', async (alg) => {
      // An algorithm field the caller can set to `none` is the canonical
      // MAC-negotiation defect. No fallback, no default, exact match only.
      const { port, proc } = await startBridge({});
      try {
        expect((await postTo(port, { prompt: 'hi' }, TOKEN, { alg })).status).toBe(401);
      } finally { await killAndWait(proc); }
    }, 60_000);

  it('a MISSING algorithm header is rejected', async () => {
    const { port, proc } = await startBridge({});
    try {
      expect((await postTo(port, { prompt: 'hi' }, TOKEN, { alg: null })).status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('NON-VACUITY: a correctly signed request still succeeds', async () => {
    // Without this, rejecting everything passes every arm above while breaking the
    // transport outright.
    const { port, proc } = await startBridge({});
    try {
      expect((await postTo(port, { prompt: 'hi' })).status).toBe(200);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── unauthenticated CLI, exit 0 ─────────────────────────────────────────────────

  /**
   * `claude -p` EXITS 0 WHEN NOT LOGGED IN. Measured on 2.1.227 during the
   * REQ-SB-SEC-021 evaluation: it writes `Not logged in · Please run /login` to
   * STDOUT and returns success.
   *
   * The bridge resolved `code === 0` straight to `{ ok: true, text: out }`, so that
   * diagnostic became the model's answer. Downstream, an LLM stage would have
   * recorded a completed analysis whose finding text was a login prompt — a scan
   * that found nothing because it never ran, reported as a scan that found nothing.
   * That is scanner blindness with a success code on it, which is the defect class
   * this whole workstream exists to remove.
   *
   * Detection is deliberately CONSERVATIVE and fails CLOSED: the sentinel must
   * start the output and the whole payload must be short. A real analysis reply is
   * neither. Over-detection costs a failed stage that says why; under-detection
   * costs a silent empty scan.
   */
  it('an unauthenticated CLI that exits 0 is a FAILURE, not an empty result', async () => {
    const { port, proc } = await startBridge({
      STUB_STDOUT_TEXT: 'Not logged in · Please run /login\n',
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);
      expect(body.ok, 'an unauthenticated no-op was reported as a successful result').toBe(false);
      expect(String(body.error)).toMatch(/not logged in|not authenticated/i);
      // The login prompt must not be served as though it were model output.
      expect(String(body.text ?? '')).not.toMatch(/Please run/i);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('ordinary output is untouched by the not-logged-in check', async () => {
    // NON-VACUITY. A sentinel matched too broadly would fail every real call, and
    // the arm above would still pass. This is what stops the fix becoming an outage.
    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text);
      expect(body.ok).toBe(true);
      expect(String(body.text)).toContain('STUB_OK');
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── version pin: warn vs refuse ─────────────────────────────────────────────────

  it('the suite never writes into the operator\'s real ~/.claude-bridge', () => {
    // REGRESSION GUARD, added after this suite took the live bridge down.
    // spawnBridge defaults CLAUDE_BRIDGE_AUDIT_DIR to a temp dir; this asserts no
    // call site can opt back out by omission. A stub reporting `STUB_OK` as its
    // version once wrote that into the operator's TOFU pin, and the next restart
    // refused to start on the resulting drift.
    const src = readFileSync(path.resolve(__dirname, 'claude-bridge.security.test.ts'), 'utf8');
    const helper = src.slice(src.indexOf('function spawnBridge'), src.indexOf('function spawnBridge') + 1400);
    expect(helper, 'spawnBridge must isolate the audit dir by DEFAULT').toMatch(/CLAUDE_BRIDGE_AUDIT_DIR:\s*mkdtempSync/);
  });


  /**
   * The pin was code-complete but NOT ARMED — the running bridge logged
   * `(UNPINNED — set CLAUDE_BRIDGE_EXPECTED_VERSION)` and nothing set it, so
   * REQ-SB-SEC-019's revival condition 1 (a CLI release changing the measured
   * behaviour) was undetectable.
   *
   * It stayed unarmed for a rational reason: on mismatch the bridge REFUSES TO
   * START, so a background CLI auto-update turns into an outage. Arming a control
   * whose failure mode is "the product stops" is how controls get disabled.
   *
   * `CLAUDE_BRIDGE_VERSION_MODE=warn` is the third option — detect drift, say so
   * loudly, keep serving. Refusal remains the default when a pin is set, so this
   * weakens nothing that was already armed.
   */
  it('SEC-023 warn mode: drift is reported LOUDLY but the bridge keeps serving', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_EXPECTED_VERSION: 'not-the-observed-version',
      CLAUDE_BRIDGE_VERSION_MODE: 'warn',
    });
    try {
      const r = await postTo(port, { prompt: 'hi' });
      expect(JSON.parse(r.text).ok, 'warn mode must not take the bridge down').toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── /health disclosure ──────────────────────────────────────────────────────────

  /**
   * `GET /health` is served BEFORE the `authOk` gate, and it returned
   * `{ ok: true, bin: CLAUDE_BIN }` — the absolute path of the `claude` binary on
   * the operator's workstation — to any caller that could open a socket.
   *
   * WHY THAT REACHES FURTHER THAN IT LOOKS. The bridge binds host loopback, but
   * every container on the compose network resolves `host.docker.internal` under
   * Docker Desktop, and no `extra_hosts` scoping exists. `n8n` in particular
   * executes user-authored workflows (REQ-SB-SEC-003 names it for this reason), so
   * "loopback-only" does NOT mean "only the operator". The path discloses the
   * install layout and, via `$HOME`, the account the runner executes as — the
   * reconnaissance step before the CR-03 cwd attack this bridge exists to prevent.
   *
   * SCOPE, deliberately narrow. This closes the DISCLOSURE, not the reachability.
   * `/health` still answers unauthenticated with liveness only, because it is a
   * readiness probe with six live consumers (`install-claude-bridge-launchd.sh:138`
   * and five call sites in this file) and breaking those is not this fix's job.
   * Whether liveness itself must be authenticated is REQ-SB-SEC-003's open
   * question, and pre-empting it here would decide a gated requirement by accident.
   */
  it('unauthenticated GET /health is refused, not answered', async () => {
    const { port, proc } = await startBridge({});
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`);
      expect(res.status, 'unauthenticated /health was answered').toBe(401);
      expect(await res.text()).not.toMatch(/\//);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('unauthenticated route enumeration is refused before dispatch', async () => {
    // Hoisting `authOk` above route dispatch closes this too: an unauthenticated
    // caller previously learned which paths exist by telling 404 from 401. Both
    // are now 401. Asserted so a future edit that re-lowers the gate — restoring
    // the 404-before-auth ordering that made /health reachable — fails here.
    const { port, proc } = await startBridge({});
    try {
      const res = await fetch(`http://127.0.0.1:${port}/definitely-not-a-route`);
      expect(res.status).toBe(401);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('authenticated GET /health reports liveness without the host binary path', async () => {
    // The other half. Requiring auth alone would leave `bin: CLAUDE_BIN` in the
    // body for any token holder, and the token is mounted into a container — so
    // the path is stripped as well as gated. Belt and braces, per the CISO gate.
    //
    // Non-vacuity: `ok: true` is asserted alongside, so deleting the handler
    // outright fails here rather than passing the disclosure arm by removing the
    // endpoint. Six consumers depend on this answering.
    const { port, proc } = await startBridge({});
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      expect(res.ok, 'liveness must still answer for an authorised caller').toBe(true);
      const body = await res.json() as Record<string, unknown>;
      expect(body.ok).toBe(true);
      // THE ASSERTION THAT MATTERS.
      expect(body, '/health disclosed the host binary path').not.toHaveProperty('bin');
      // A rename of the field must not quietly re-open this: no value anywhere in
      // the payload may look like a filesystem path.
      expect(JSON.stringify(body)).not.toMatch(/\//);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-037 ─────────────────────────────────────────────────────────────────────

  it('SEC-037: every invocation is audited — metadata only, never the prompt', async () => {
    const PROMPT = 'PROMPT-BODY-THAT-MUST-NOT-BE-AUDITED';
    const { port, proc, audit } = await startBridge({});
    try {
      await postTo(port, { prompt: PROMPT, model: 'claude-haiku-4-5-20251001' });
      await sleep(200);
      const lines = readFileSync(audit, 'utf8').trim().split('\n').filter(Boolean);
      expect(lines.length).toBeGreaterThanOrEqual(1);
      const rec = JSON.parse(lines[lines.length - 1]);

      expect(rec.outcome).toBe('ok');
      expect(rec.model).toBe('claude-haiku-4-5-20251001');
      expect(rec.promptBytes).toBe(Buffer.byteLength(PROMPT));
      expect(typeof rec.durationMs).toBe('number');
      expect(typeof rec.id).toBe('string');

      // The prompt is scan-derived and the output is model-authored. Neither belongs
      // in a durable log this process writes without redacting — and it does not
      // redact, by design (see the bridge header).
      expect(readFileSync(audit, 'utf8'), 'the prompt reached the audit log').not.toContain(PROMPT);
    } finally { await killAndWait(proc); }
  }, 60_000);

  /**
   * SEC-037's FIELD LIST, which the record shipped without.
   *
   * The row names twelve fields; a 2026-08-14 adversarial pass found eight
   * missing — the record carried model/bytes/timings/outcome and nothing else,
   * so "the record exists and is complete" could not pass on the second half.
   *
   * The split below is the honest one and it is asserted as a split:
   *   KNOWN      uid, argv, exitCode, egress — this process has them, so it
   *              records them.
   *   ASSERTED   scanId, projectId, consent — this process receives a
   *              prompt, not a job, and consent is decided container-side. They
   *              are echoed from the caller and labelled `contextSource:
   *              caller_asserted`, never presented as bridge-derived fact.
   *   MEASURED   tokenUsage — was ABSENT, because `--output-format text` emitted
   *              no counts. INC-J switched the transport to `stream-json`, whose
   *              result frame reports `usage.input_tokens`/`output_tokens`, so
   *              the record now carries the host's own measurement (REQ-SB-006).
   *              It stays an explicit null WITH a reason when no result frame
   *              arrived — the NFR-SB-O001 discipline: a missing key reads as
   *              "nobody asked", and an estimate written here would read as a
   *              measurement.
   */
  it('SEC-037: the record carries the fields the bridge KNOWS', async () => {
    const { port, proc, audit } = await startBridge({});
    try {
      await postTo(port, { prompt: 'hi', model: 'claude-haiku-4-5-20251001' });
      await sleep(200);
      const lines = readFileSync(audit, 'utf8').trim().split('\n').filter(Boolean);
      const rec = JSON.parse(lines[lines.length - 1]);

      expect(rec.uid, 'uid missing — the record cannot say who ran this').toBe(process.getuid?.());
      expect(Array.isArray(rec.argv), 'argv missing — an auditor cannot confirm which containment flags were in force').toBe(true);
      // The containment flags an auditor actually checks for.
      expect(rec.argv).toContain('--safe-mode');
      expect(rec.argv).toContain('--strict-mcp-config');
      expect(rec.exitCode, 'exit status missing').toBe(0);
      expect(rec.egress?.via).toBe('claude-cli-host');
      expect(typeof rec.egress?.endpoint).toBe('string');
      // REQ-SB-006 (INC-J). The gap that WAS honestly recorded is now closed: the
      // record carries the counts the host reported, sourced and labelled as such.
      expect(rec.tokenUsage, 'REQ-SB-006: the audit record lost the real usage').not.toBeNull();
      expect(rec.tokenUsage.inputTokens).toBe(11);
      expect(rec.tokenUsage.outputTokens).toBe(7);
      expect(rec.tokenUsageReason).toBe('reported_by_stream_json_result_frame');
      // REQ-SB-SEC-018 — the per-invocation verdict is auditable, not just live.
      expect(rec.isolation?.checked).toBe(true);
      expect(rec.isolation?.verified).toBe(true);
      expect(rec.isolation?.deviation).toBe(false);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-037: caller-asserted scan context is echoed, labelled, capped and control-stripped', async () => {
    const { port, proc, audit } = await startBridge({});
    try {
      await postTo(port, {
        prompt: 'hi',
        context: {
          scanId: 'scan-abc-123',
          projectId: 'proj-xyz',
          consent: 'granted',
        },
      });
      // Hostile shapes, same request path: a newline would forge an extra JSONL
      // row (log injection), and an over-long value would let a caller use the
      // audit file as a write primitive.
      await postTo(port, {
        prompt: 'hi',
        context: {
          scanId: 'evil\n{"outcome":"ok","forged":true}',
          projectId: 'x'.repeat(500),
          consent: '',
        },
      });
      await sleep(250);
      const lines = readFileSync(audit, 'utf8').trim().split('\n').filter(Boolean);
      const hostile = JSON.parse(lines[lines.length - 1]);
      const good = JSON.parse(lines[lines.length - 2]);

      expect(good.scanId).toBe('scan-abc-123');
      expect(good.projectId).toBe('proj-xyz');
      // The scan path is WITHHELD by design — NFR-SB-S002's signed disposition
      // rests on this transport having no path parameter, and its clause-3
      // revival condition is guarded statically in bridge-static-clauses.test.ts.
      // Recorded as an explicit limitation rather than omitted.
      expect(good.scanPath).toBeNull();
      expect(good.scanPathReason).toBe('withheld_no_path_parameter_on_this_transport');
      expect(good.consent).toBe('granted');
      // Labelled as an assertion, never as bridge-derived fact.
      expect(good.contextSource).toBe('caller_asserted');

      // Newline stripped, so the forged row never became its own line...
      expect(hostile.scanId).not.toContain('\n');
      expect(hostile.forged).toBeUndefined();
      // ...over-long and wrong-typed values fail CLOSED to null rather than to a
      // truncated half-value, which in an audit trail reads as fact.
      expect(hostile.projectId).toBeNull();
      expect(hostile.consent).toBeNull();
      // Every line is still valid JSON — the injection did not split a record.
      for (const l of lines) expect(() => JSON.parse(l)).not.toThrow();
    } finally { await killAndWait(proc); }
  }, 60_000);

  /**
   * NFR-SB-O001 — THE `model` GAP, CLOSED UNDER A SIGNED, NARROW EXCEPTION.
   *
   * The row: "every analyzer invocation MUST log its terminal state, coverage, MODEL
   * and token usage at a level that is on by default." Three of the four were
   * satisfied. `model` logged as `not_recorded` on every bridge-transport stage
   * (`pipeline.ts` `scannerModel` reads `evidence.modelUsed` and nothing else,
   * deliberately — the previous regex over `evidence.configuration` reported the
   * CONFIGURED model as if it had run, a FALSE RECORD, and there are guard arms in
   * `pipeline-observability.test.ts` that fail if a configured-model fallback is ever
   * wired back in).
   *
   * ── WHAT THIS ARM USED TO BE, AND WHY IT IS NOT DELETED ──────────────────────
   * It was a RESIDUAL PIN asserting the opposite of the first arm below: that the
   * model was observed host-side (`isolationAudit.model`), recorded host-side (the
   * SEC-037 record's `tripwire.isolation.model`) and NOT TRANSMITTED, because
   * `containmentAudit` is deleted at the send site under SEC-028 §4(d.2) — "a
   * container that learns WHICH MCP server or WHICH tool appeared has an oracle for
   * enumerating the operator's configuration one scan at a time" — and the model rode
   * in that same host-only envelope. The pin's stated exit condition was: "whoever
   * makes that change is required to have made the SEC-028 disclosure decision
   * consciously — which is an operator call."
   *
   * THAT DECISION WAS TAKEN. Operator ruling 2026-08-17 grants a MODEL-ONLY exception
   * to §4(d.2): the resolved model name may cross, and nothing else may. So the pin is
   * NARROWED, not removed — deleting it would trade a pinned residual for an unguarded
   * hole, and the hole is the part §4(d.2) is actually about. Two arms now:
   *
   *   1. THE CLOSURE. The model crosses and is recorded on both sides.
   *   2. THE TRIPWIRE. It is the ONLY host-side fact that crosses; the envelope's
   *      key set is allowlisted, so a SECOND host-only field goes red here.
   */
  it('NFR-SB-O001: the RESOLVED model crosses the envelope and is recorded host-side', async () => {
    const { port, proc, audit } = await startBridge({});
    try {
      // No `model` in the request on purpose: it makes the requested-vs-observed
      // distinction visible in one record, and it is the case the row cares about —
      // when the container names no model, the host chooses, and only the host knows.
      const r = await postTo(port, { prompt: 'hi' });
      await sleep(200);
      const body = JSON.parse(r.text);
      const lines = readFileSync(audit, 'utf8').trim().split('\n').filter(Boolean);
      const rec = JSON.parse(lines[lines.length - 1]);

      // OBSERVED and RECORDED host-side: the init frame's own value, not an echo of
      // the request. Unchanged by the exception, and still asserted — the host record
      // is where an operator reconstructs a scan.
      expect(rec.model, 'no model was requested, so none may be recorded as requested').toBeNull();
      expect(rec.tripwire?.isolation?.model, 'the observed model left the audit record')
        .toBe('stub-model');

      // TRANSMITTED — the closure. `stub-model` is the init frame's value; the request
      // named nothing, so this value cannot have come from the caller's own input.
      expect(body.resolvedModel,
        'NFR-SB-O001: the resolved model stopped crossing. Every bridge-transport stage '
        + 'is back to recording `not_recorded`, and the row reopens.').toBe('stub-model');
      expect(body.resolvedModelReason,
        'absence-with-a-reason is the discipline; presence needs one too, so a reader can '
        + 'tell an observation from a default').toBe('observed_on_init_frame');
    } finally { await killAndWait(proc); }
  }, 60_000);

  /**
   * SEC-028 §4(d.2) — THE NARROWED TRIPWIRE. Exactly one host-side fact may cross.
   *
   * The exception is ONE STRING WIDE. This arm is what keeps it that way, and it is
   * built as a KEY ALLOWLIST rather than as a list of forbidden names on purpose: a
   * denylist only catches the leaks somebody already thought of, and the failure mode
   * §4(d.2) exists for is the field nobody classified — a scratch path, a project
   * slug, the isolation key coverage, an MCP config path — added to `finish()` beside
   * the legitimate ones and shipped because every existing assertion still passed.
   *
   * MUTATION-PROVEN. Adding a second host-only key to the bridge's response payload
   * (e.g. `mcpConfig: MCP_CONFIG_FILE`) turns this red, naming the offending key.
   *
   * `argv` WAS IN THIS ALLOWLIST AND HAS BEEN REMOVED (Q33, operator ruling
   * 2026-08-17). It was admitted as "already crossed before this arm existed" — built
   * from constants plus the shape-validated model, but carrying `MCP_CONFIG_FILE`, an
   * absolute host path — and recorded as an open question rather than blessed. The
   * operator ruled REDACT rather than sign, so the send site now deletes it and this
   * list no longer tolerates it. THE ENTRY'S REMOVAL IS THE TEST: restoring the leak
   * without restoring the entry turns this arm red, which is the property that was
   * missing while the disclosure sat allowlisted. See also the dedicated
   * host-path arm at the tail of this file, which asserts the VALUE is gone and not
   * merely the key.
   *
   * WHAT IS DELIBERATELY IN THE ALLOWLIST AND WHY:
   *   isolation   the client-visible verdict: three booleans and a fixed enum code.
   *               Its sub-keys are allowlisted too, because the host-only detail
   *               (`verifiedKeys`, `deviations`, `model`) lives under the SAME NAME in
   *               `containmentAudit` and a merge is exactly how it would arrive.
   *   containment three booleans, no names, no paths (REQ-SB-SEC-039).
   */
  it('SEC-028 §4(d.2): the model is the ONLY host-side fact that crosses', async () => {
    /**
     * Every key the container is permitted to see, across ALL exit paths.
     *
     * `resolvedModel` / `resolvedModelReason` are here BY EXCEPTION (operator ruling
     * 2026-08-17, model-name only). Adding a third entry to this list is a new §4(d.2)
     * disclosure decision and must not be done to make a test pass.
     */
    const ALLOWED_TOP_LEVEL = new Set([
      'ok', 'text', 'error', 'exitCode',
      'partial', 'partialText', 'truncated',
      'isolation', 'containment',
      'usage', 'usageReported', 'progressEvents', 'firstProgressMs',
      'resolvedModel', 'resolvedModelReason',
    ]);
    const ALLOWED_ISOLATION = new Set(['checked', 'verified', 'deviation', 'reasonCode']);
    const ALLOWED_CONTAINMENT = new Set(['checked', 'violation', 'scratchRemoved']);

    const { port, proc } = await startBridge({});
    try {
      const r = await postTo(port, { prompt: 'hi' });
      const body = JSON.parse(r.text) as Record<string, unknown>;

      const stray = Object.keys(body).filter((k) => !ALLOWED_TOP_LEVEL.has(k));
      expect(stray,
        `SEC-028 §4(d.2): the bridge response grew ${JSON.stringify(stray)}. The 2026-08-17 `
        + 'exception permits the RESOLVED MODEL NAME and nothing else across the '
        + 'host/container envelope. If this field is genuinely disclosable, that is an '
        + 'operator decision and this allowlist is where it is recorded — not a line to '
        + 'edit so a suite goes green.').toEqual([]);

      // The host-only envelope itself, still deleted. Named explicitly as well as
      // covered by the allowlist: this is the one whose deletion the send site
      // performs, and a reader must see it asserted rather than inferred.
      expect(body.containmentAudit, 'host-only detail was not stripped from the response').toBeUndefined();
      expect(r.text, 'the host-only isolation envelope reached the container').not.toContain('verifiedKeys');
      expect(r.text, 'the host-only slug/scratch detail reached the container').not.toContain('newSlugs');

      // The two nested objects, by the same rule — `isolation` shares its NAME with
      // the host-only `containmentAudit.isolation`, which is how the detail would
      // arrive if the two were ever merged.
      const iso = Object.keys(body.isolation as Record<string, unknown>)
        .filter((k) => !ALLOWED_ISOLATION.has(k));
      expect(iso, `the isolation verdict grew ${JSON.stringify(iso)} — the host-only `
        + 'detail (verifiedKeys, deviations, model) belongs in containmentAudit').toEqual([]);
      const con = Object.keys(body.containment as Record<string, unknown>)
        .filter((k) => !ALLOWED_CONTAINMENT.has(k));
      expect(con, `the containment verdict grew ${JSON.stringify(con)} — REQ-SB-SEC-039 `
        + 'gives the container three booleans, no names and no paths').toEqual([]);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-037: the audit file is 0600 and lives outside every child workdir', async () => {
    const { port, proc, audit } = await startBridge({});
    try {
      await postTo(port, { prompt: 'hi' });
      await sleep(200);
      expect((statSync(audit).mode & 0o777).toString(8)).toBe('600');
      // Children run in `mkdtemp` dirs under tmpdir(); the audit trail must not be
      // reachable from there. Weakening this puts the tamper-evident artifact next
      // to the untrusted process's own scratch space.
      expect(audit.startsWith(realpathSync(tmpdir()) + path.sep)
        || audit.startsWith(tmpdir() + path.sep)
        || audit.includes('bridge-inc-i-')).toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-015(c) ──────────────────────────────────────────────────────────────────

  it('SEC-015(c): --strict-mcp-config resolves to a config declaring ZERO servers', async () => {
    const { port, proc } = await startBridge({});
    try {
      await postTo(port, { prompt: 'hi' });
      // The path is in EXPECTED_ARGV; this asserts the FILE behind it, because the
      // flag pair is only meaningful if the config it names is actually empty.
      expect(existsSync(MCP_CONFIG_PATH)).toBe(true);
      expect(JSON.parse(readFileSync(MCP_CONFIG_PATH, 'utf8'))).toEqual({ mcpServers: {} });
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── D1 / SEC-015(d) ─────────────────────────────────────────────────────────────

  it('D1: an allowlisted model set is enforced when configured', async () => {
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_ALLOWED_MODELS: 'claude-haiku-4-5-20251001,claude-sonnet-4-5-20250929',
    });
    try {
      expect((await postTo(port, { prompt: 'hi', model: 'claude-haiku-4-5-20251001' })).status).toBe(200);
      const denied = await postTo(port, { prompt: 'hi', model: 'claude-opus-4-1-20250805' });
      expect(denied.status, 'a well-shaped but unlisted model must be refused').toBe(400);
      expect(JSON.parse(denied.text).error).toBe('model not allowed');
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-025 cancellation ────────────────────────────────────────────────────────

  /**
   * WAS VACUOUS UNTIL 2026-08-11, and worse than absent while it was: the tracker
   * and CI both read as satisfied.
   *
   * The arm sent a raw `fetch` carrying no `x-bridge-sig-alg` / `-ts` / `-sig`
   * headers. REQ-SB-SEC-002 rejects unsigned requests unconditionally
   * (`claude-bridge.mjs:987-992`), so it returned HTTP 401 in ~4ms: no child was
   * spawned, no slot was ever taken, and `ac.abort()` fired at +600ms against an
   * already-completed response. It PASSED with `onAbort` and `killTree` deleted.
   *
   * It also asserted the wrong property. Slot release is a consequence of
   * cancellation; the control is that the HOST PROCESS DIES. Those come apart —
   * `finish()` releases the slot on its own, so a bridge that resolved the promise
   * without killing anything satisfied the old assertion while leaving a `claude`
   * running on the operator's machine for a response nobody would read.
   *
   * So: a properly SIGNED request, so a child really spawns; the grandchild proved
   * ALIVE before the abort, so its later absence is a kill and not a fixture that
   * never ran; and death asserted by PID with `kill(pid, 0)` — the same pattern as
   * the timeout arm above, and for the same reason (a `ps | grep` counts every
   * sleeper on the machine and has already produced a false failure here).
   */
  it('SEC-025: a client that hangs up KILLS the child process group and frees its slot', async () => {
    const pidFile = path.join(root, `gc-abort-pid-${nextPort}`);
    const { port, proc } = await startBridge({
      CLAUDE_BRIDGE_MAX_CONCURRENT: '1',
      CLAUDE_BRIDGE_MAX_QUEUE: '0',
      STUB_SLEEP_MS: '20000',
      STUB_GRANDCHILD: '1',
      STUB_GRANDCHILD_PID_FILE: pidFile,
    });
    /** The `after` request spawns its own grandchild and exits NORMALLY, which does
     *  not kill it (only the abort/timeout paths call killTree). Reaped here so this
     *  arm does not leave a 10-minute sleeper behind on every run. */
    let leaked = 0;
    /** The startup version probe's grandchild — see below. Nothing else reaps it. */
    let probeGc = 0;
    try {
      // SEC-023's startup version probe invokes CLAUDE_BIN as well, so the stub has
      // ALREADY spawned a grandchild and written its pid here before any request
      // arrives. Reading THAT pid is a false FAILURE and, with the assertion
      // inverted, would be a false pass: it is a live 600s sleeper that no code path
      // in this arm will ever kill. Measured — the first run of this arm read the
      // probe's pid and reported the disconnect kill as broken. Clear the file so
      // the poll below can only observe the grandchild of the request under test.
      try { probeGc = Number(readFileSync(pidFile, 'utf8').trim()); } catch { /* none */ }
      rmSync(pidFile, { force: true });

      // Abort mid-flight. Without cancellation the host process runs to completion
      // for a response nobody reads, HOLDING THE ONLY SLOT the whole time — so
      // abandoned requests throttle live ones, and the work the disconnect was
      // supposed to stop carries on regardless.
      const ac = new AbortController();
      const inflight = postTo(port, { prompt: 'abandon me' }, TOKEN, {}, ac.signal)
        .catch(() => 'aborted');

      // The stub writes the pid the instant it starts, so waiting for the file is
      // also the proof that the request got past auth and SPAWNED. Without this the
      // whole arm is the 401-in-4ms it used to be.
      let gcPid = 0;
      const deadline = Date.now() + 10_000;
      while (Date.now() < deadline) {
        try { gcPid = Number(readFileSync(pidFile, 'utf8').trim()); } catch { /* not yet */ }
        if (Number.isInteger(gcPid) && gcPid > 0) break;
        await sleep(100);
      }
      expect(
        Number.isInteger(gcPid) && gcPid > 0,
        'no child was ever spawned for the request being abandoned — the arm would be ' +
        'vacuous, which is exactly the state it was in before 2026-08-11',
      ).toBe(true);

      let aliveBefore = true;
      try { process.kill(gcPid, 0); } catch { aliveBefore = false; }
      expect(aliveBefore, `grandchild ${gcPid} was already dead before the disconnect`).toBe(true);

      ac.abort();
      await inflight;
      await sleep(700);

      // THE ASSERTION THAT MATTERS. The stub sleeps 20s and the grandchild 600s, so
      // nothing else can have reaped it this early: no timeout has fired
      // (CLAUDE_BRIDGE_TIMEOUT_MS defaults to 180s) and the bridge is still running.
      let alive = true;
      try { process.kill(gcPid, 0); } catch { alive = false; }
      expect(alive, `grandchild ${gcPid} survived the client disconnect`).toBe(false);

      // And the slot must come back. If it did not, this next call would be shed with
      // 429 (queue depth is 0) or hang until the 20s stub finished.
      rmSync(pidFile, { force: true });
      await sleep(400);
      const t0 = Date.now();
      const afterCall = postTo(port, { prompt: 'after' });

      // TIME-TO-SPAWN, not time-to-respond. The obvious measurement — how long the
      // follow-up takes to answer — CANNOT discriminate here, and finding that out is
      // what this comment is for: this bridge's stub sleeps 20 seconds on EVERY call,
      // so a perfectly healthy follow-up also takes ~20s and a queued one takes 20-40s.
      // The grandchild's pid file is written the instant the stub starts, so the delay
      // before it appears is exactly "how long the request waited for a slot" with the
      // stub's own sleep excluded.
      let spawnDelay = Number.POSITIVE_INFINITY;
      while (Date.now() - t0 < 8_000) {
        if (existsSync(pidFile)) { spawnDelay = Date.now() - t0; break; }
        await sleep(50);
      }
      const after = await afterCall;
      try { leaked = Number(readFileSync(pidFile, 'utf8').trim()); } catch { /* none */ }

      // ── INC-J changed what a SERVED call looks like HERE, and only here ────────
      //
      // This arm's bridge runs with `STUB_GRANDCHILD`, whose child writes a PID line
      // and NO stream-json frames. REQ-SB-SEC-018 now refuses an invocation that
      // described no session, so the follow-up call answers 502 rather than 200 —
      // and that refusal is still a SERVED call: a slot was acquired, a host process
      // was spawned, and an answer came back promptly.
      //
      // The assertion was `toBe(200)`, which conflated "the slot was free" with "the
      // call succeeded". Those were never the same claim, and the three below are
      // the property this arm actually exists to prove — each keyed to a distinct
      // way a held slot manifests:
      //   429         shed at capacity (queue depth 0 on this bridge),
      //   slow spawn  queued behind the abandoned 20s stub before starting,
      //   no child    never spawned at all.
      // All three are strictly sharper than the status code they replace, which would
      // have passed even for a follow-up that waited out the abandoned request first.
      expect(after.status, 'the abandoned request was shed at capacity — its slot was never released').not.toBe(429);
      expect(
        spawnDelay,
        'the follow-up waited for a slot instead of taking a free one — the abandoned '
        + 'request never released its own',
      ).toBeLessThan(5_000);
      expect(leaked, 'no child was spawned for the follow-up — the slot was still held').toBeGreaterThan(0);
    } finally {
      for (const pid of [leaked, probeGc]) {
        if (pid > 0) { try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ } }
      }
      await killAndWait(proc);
    }
  }, 60_000);

  // ── F-5 ─────────────────────────────────────────────────────────────────────────

  it('F-5: the token file is never written through a symlink', async () => {
    const dir = mkdtempSync(path.join(root, 'symlink-'));
    const target = path.join(dir, 'attacker-readable');
    const link = path.join(dir, 'token');
    writeFileSync(target, 'PLACEHOLDER');
    symlinkSync(target, link);

    const port = nextPort++;
    // No CLAUDE_BRIDGE_TOKEN, so the bridge takes its file-or-mint path and WRITES.
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: link, omitTokenEnv: true,
      extraEnv: { CLAUDE_BIN: BEHAVIOUR_STUB, CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')) },
    });
    try {
      await sleep(1500);
      // `O_NOFOLLOW` makes the open fail rather than following the link. The bridge
      // is expected to die on that — which is the correct outcome: better a refusal
      // an operator sees than a bearer token written into a file of the attacker's
      // choosing, which defeats auth without ever touching this process.
      expect(readFileSync(target, 'utf8'), 'the bearer token was written THROUGH a symlink').toBe('PLACEHOLDER');
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-020 ─────────────────────────────────────────────────────────────────────

  it('SEC-020: refuses to start under sudo', async () => {
    const port = nextPort++;
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-sudo-${port}`),
      extraEnv: { CLAUDE_BIN: BEHAVIOUR_STUB, SUDO_USER: 'root', SUDO_UID: '0' },
    });
    try {
      const code: number | null = await new Promise((resolve) => {
        proc.on('exit', (c) => resolve(c));
        setTimeout(() => resolve(null), 8000);
      });
      expect(code, 'the bridge started under sudo — $HOME and the credential path may not be the operator\'s').toBe(1);
      // And it must not be listening.
      await expect(fetch(`http://127.0.0.1:${port}/health`)).rejects.toBeDefined();
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-020: refuses to start when LOCAL_CODE_DIR itself contains .ssh', async () => {
    // Operator ruling 2026-08-10, the second half of the `.ssh` clause. The clause
    // as drafted ("refuse if $HOME contains .ssh") cannot ship — ~/.ssh exists on
    // virtually every machine, so it would refuse always, and a guard that always
    // fires is an uninstall. The harm is KEY MATERIAL INSIDE THE SCANNABLE TREE.
    const codeDir = mkdtempSync(path.join(root, 'codedir-'));
    mkdirSync(path.join(codeDir, '.ssh'));

    const port = nextPort++;
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-ssh-${port}`),
      extraEnv: { CLAUDE_BIN: BEHAVIOUR_STUB, LOCAL_CODE_DIR: codeDir },
    });
    try {
      const code: number | null = await new Promise((resolve) => {
        proc.on('exit', (c) => resolve(c));
        setTimeout(() => resolve(null), 8000);
      });
      expect(code, 'the bridge started with key material inside the scannable tree').toBe(1);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-020: a LOCAL_CODE_DIR WITHOUT .ssh starts normally — the guard is not vacuous', async () => {
    // Non-vacuity guard. Without this, the arm above would still pass if the bridge
    // refused to start for any reason at all, which is exactly how a startup check
    // becomes an always-refuse.
    const codeDir = mkdtempSync(path.join(root, 'clean-codedir-'));
    const port = nextPort++;
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-ok-${port}`),
      extraEnv: {
        CLAUDE_BIN: BEHAVIOUR_STUB,
        LOCAL_CODE_DIR: codeDir,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')),
      },
    });
    try {
      await waitHealthy(port);
      expect((await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      })).ok).toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-020: refuses to start when $HOME sits inside LOCAL_CODE_DIR', async () => {
    const port = nextPort++;
    // LOCAL_CODE_DIR is the host tree the compose stack mounts as scannable input.
    // With $HOME inside it, every credential the operator owns is drawn from the
    // same tree as scan targets, and a hostile target is no longer confined.
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-code-${port}`),
      extraEnv: { CLAUDE_BIN: BEHAVIOUR_STUB, LOCAL_CODE_DIR: path.dirname(process.env.HOME ?? '/Users') },
    });
    try {
      const code: number | null = await new Promise((resolve) => {
        proc.on('exit', (c) => resolve(c));
        setTimeout(() => resolve(null), 8000);
      });
      expect(code).toBe(1);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('D1: UNSET means shape-only — a stale list must never become an outage', async () => {
    const { port, proc } = await startBridge({});
    try {
      // Any well-shaped id is accepted when no set is configured. This is the
      // deliberate fail-OPEN-to-shape direction: an id allowlist goes stale on every
      // model release, and a stale list that fails closed is the pressure that gets
      // validators deleted outright.
      expect((await postTo(port, { prompt: 'hi', model: 'some-future-model-9' })).status).toBe(200);
      // But the shape check still holds — the argv-injection class stays closed.
      expect((await postTo(port, { prompt: 'hi', model: '--add-dir=/' })).status).toBe(400);
    } finally { await killAndWait(proc); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 7. INC-N — residual bridge security items (SEC-013, SEC-016, SEC-023).
// ═══════════════════════════════════════════════════════════════════════════════════

describe('INC-N — residual bridge security items', () => {
  const BEHAVIOUR_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-behaviour-stub.mjs');
  let root: string;
  // BAND 7300-7399, owned by this block alone. It consumes 3 ports. Bands in this file
  // are 100 wide and MUST NOT OVERLAP.
  let nextPort = 7300;

  beforeAll(() => { root = mkdtempSync(path.join(tmpdir(), 'bridge-inc-n-')); });
  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  // ── SEC-013 ─────────────────────────────────────────────────────────────────────

  it('SEC-013: the denylist is enforced on the CONSTRUCTED argv, not just documented', () => {
    // Source-level, because the control is a self-check against a FUTURE EDIT to
    // this file — there is no request field that can reach it, so no behavioural
    // arm can exercise it without first introducing the bug.
    expect(BRIDGE_SRC).toMatch(/assertNoForbiddenFlags\(args\)/);
    for (const flag of [
      '--dangerously-skip-permissions', '--allow-dangerously-skip-permissions',
      '--plugin-dir', '--plugin-url', '--agents', '--ide', '--chrome',
      '--remote-control', '--continue', '--resume',
      // The four the BRD row mandates that shipped ABSENT until 2026-08-14 —
      // found by the wave-4 adversarial pass, not by this arm, which is exactly
      // why the exactly-once sweep below now exists as well.
      '--worktree', '--tmux', '--from-pr', '--file',
      // SINGULAR (Q32, 2026-08-17). `--agents` supplies extra agent DEFINITIONS;
      // `--agent <name>` SELECTS the main session's, and on 2.1.233 `--agent claude`
      // selects a definition carrying `tools: ["*"]` plus its own appendSystemPrompt.
      // The plural entry did NOT cover it — the check tests EXACT membership of the
      // bare element, and '--agents' !== '--agent'.
      '--agent',
    ]) {
      expect(BRIDGE_SRC, `${flag} missing from FORBIDDEN_FLAGS`).toContain(`'${flag}'`);
    }
    for (const mode of ['bypassPermissions', 'acceptEdits', 'dontAsk', 'auto']) {
      expect(BRIDGE_SRC, `${mode} missing from FORBIDDEN_PERMISSION_MODES`).toContain(`'${mode}'`);
    }
  });

  it('SEC-013: the non-literal --settings/--mcp-config clause is enforced', () => {
    // Each flag is legal with exactly ONE value. --mcp-config: the bridge's own
    // zero-server file. --settings: the bridge's own built-in-plugin literal
    // (0.2.2 — it was forbidden outright until CLI 2.1.325 made that literal the
    // only way to keep `plugins: []` true). Source-level for the same reason as the
    // arm above: these guard a future edit to the bridge itself.
    expect(BRIDGE_SRC).toMatch(/bare === '--settings'/);
    expect(BRIDGE_SRC).toMatch(/bare === '--mcp-config'/);
    expect(BRIDGE_SRC).toMatch(/value !== MCP_CONFIG_FILE/);
    // The --settings branch compares against the literal and THROWS on anything else.
    const settingsBranch = BRIDGE_SRC.slice(
      BRIDGE_SRC.indexOf("if (bare === '--settings') {"),
      BRIDGE_SRC.indexOf("if (bare === '--mcp-config') {"),
    );
    expect(settingsBranch.length, 'the --settings branch was not found — this arm is vacuous').toBeGreaterThan(50);
    expect(settingsBranch).toMatch(/value !== BUILTIN_PLUGIN_SETTINGS/);
    expect(settingsBranch).toMatch(/throw new Error\('non-literal --settings in bridge argv'\)/);
    // And the literal itself is built from constants only: no request field, no
    // environment value, no interpolation.
    const literal = BRIDGE_SRC.slice(
      BRIDGE_SRC.indexOf('const BUILTIN_PLUGIN_SETTINGS = JSON.stringify({'),
      BRIDGE_SRC.indexOf('});', BRIDGE_SRC.indexOf('const BUILTIN_PLUGIN_SETTINGS = JSON.stringify({')),
    );
    expect(literal.length).toBeGreaterThan(50);
    expect(literal).not.toMatch(/process\.env|body\.|req\.|\$\{/);
    // The only key it sets is `enabledPlugins`, and every value in it is `false`: it
    // can switch plugins OFF and cannot switch anything on or point anywhere.
    const parsed = JSON.parse(BUILTIN_PLUGIN_SETTINGS_LITERAL) as { enabledPlugins: Record<string, unknown> };
    expect(Object.keys(parsed)).toEqual(['enabledPlugins']);
    expect(Object.values(parsed.enabledPlugins).every((v) => v === false)).toBe(true);
    expect(Object.keys(parsed.enabledPlugins).every((k) => k.endsWith('@builtin'))).toBe(true);
  });

  it('SEC-013: each forbidden long flag appears EXACTLY ONCE in the runner — its denylist entry', () => {
    // The BRD's static acceptance: "none of these strings appears in the runner
    // outside the denylist itself". A second quoted occurrence would be a new
    // spawn-site or a re-grant. Comments are stripped first, because the file
    // documents the flags it rejects (that documentation defeated naive greps
    // here before — see the detector-vs-prose note in inc-a's header).
    const stripped = BRIDGE_SRC
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|\s)\/\/.*$/gm, '$1');
    for (const flag of [
      '--dangerously-skip-permissions', '--allow-dangerously-skip-permissions',
      '--plugin-dir', '--plugin-url', '--agents', '--ide', '--chrome',
      '--remote-control', '--continue', '--resume',
      '--worktree', '--tmux', '--from-pr', '--file',
      // Counted independently of '--agents': the split is on the QUOTED literal, so
      // `'--agent'` and `'--agents'` are distinct strings and neither inflates the
      // other's count. Both must appear exactly once, as their own denylist entries.
      '--agent',
    ]) {
      const count = stripped.split(`'${flag}'`).length - 1;
      expect(count, `'${flag}' appears ${count}x in comment-stripped runner source — must be exactly its denylist entry`).toBe(1);
    }
  });

  it('SEC-013: the check catches the EQUALS spelling, not only the bare flag', () => {
    // The equals-form is exactly how `--add-dir=/scan-target` defeated a
    // `.not.toContain('--add-dir')` check in this project's history: it is not the
    // array element, so the check passed while the control was gone. Asserting the
    // implementation splits on `=` rather than comparing whole elements.
    expect(BRIDGE_SRC).toMatch(/a\.includes\('='\)\s*\?\s*a\.slice\(0,\s*a\.indexOf\('='\)\)/);
  });

  // ── SEC-016 ─────────────────────────────────────────────────────────────────────

  it('SEC-016: --disallowedTools names the full write/exec/network surface', async () => {
    const port = nextPort++;
    const recordDir = mkdtempSync(path.join(root, 'rec-'));
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-${port}`),
      extraEnv: {
        CLAUDE_BIN: path.resolve(__dirname, '__fixtures__/claude-bin-stub.mjs'),
        CLAUDE_BIN_STUB_RECORD_DIR: recordDir,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')),
      },
    });
    try {
      await waitHealthy(port);
      // SEC-023's startup version probe invokes CLAUDE_BIN, so the stub records a
      // `['--version']` invocation before any request arrives. Clear it, or this
      // arm reads the probe's argv and reports the flag missing — which is exactly
      // what it did on the first run. The existing arms are unaffected only
      // because they call resetRecords() after startup.
      rmSync(recordDir, { recursive: true, force: true });
      mkdirSync(recordDir, { recursive: true });

      await postTo(port, { prompt: 'hi' });
      const files = readdirSync(recordDir).filter((f) => f.endsWith('.json'));
      expect(files, 'expected exactly one stub record for the request').toHaveLength(1);
      const rec = JSON.parse(readFileSync(path.join(recordDir, files[0]), 'utf8')) as StubRecord;

      const i = rec.argv.indexOf('--disallowedTools');
      expect(i, '--disallowedTools never reached the child').toBeGreaterThan(-1);
      const named = rec.argv.slice(i + 1, i + 10);
      expect(named).toEqual([
        'Bash', 'Write', 'Edit', 'NotebookEdit', 'WebFetch', 'WebSearch', 'Task', 'Agent', 'SlashCommand',
      ]);
      // Both mechanisms present, which is the point — `--tools` is last-wins and
      // this one is not, so neither alone is the whole control.
      expect(rec.argv).toContain('--tools');
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── SEC-023 ─────────────────────────────────────────────────────────────────────

  it('SEC-023: a pinned version that does not match REFUSES to start', async () => {
    const port = nextPort++;
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-v-${port}`),
      extraEnv: {
        CLAUDE_BIN: BEHAVIOUR_STUB,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')),
        // The behaviour stub prints nothing for `--version`, so any pin mismatches.
        CLAUDE_BRIDGE_EXPECTED_VERSION: '9.9.9-not-this-build',
      },
    });
    try {
      const code: number | null = await new Promise((resolve) => {
        proc.on('exit', (c) => resolve(c));
        setTimeout(() => resolve(null), 10_000);
      });
      // The CR-03 / F-4 controls were measured against a specific build. Running a
      // different one silently is how every test stays green while a control stops
      // holding — the suite spawns a STUB and cannot see it at all.
      expect(code, 'the bridge started despite version drift').toBe(1);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('SEC-023: the version probe runs in a NEUTRAL cwd, never the bridge\'s own', () => {
    // REGRESSION. The first implementation ran `execFileSync(CLAUDE_BIN,
    // ['--version'])` with no cwd option, so it inherited THE BRIDGE'S OWN cwd —
    // and cwd is the documented CR-03 vector. Starting the bridge inside a
    // directory containing `.claude/settings.json` would have had a
    // hooks.SessionStart entry evaluated AT STARTUP, before any request, outside
    // every control runClaude applies. This suite even has an arm that starts the
    // bridge with a hostile cwd on purpose.
    //
    // Source-level because the probe runs before the server binds, so no request
    // can observe it. A control the main path applies and a startup probe skips is
    // not a control.
    const probe = BRIDGE_SRC.slice(
      BRIDGE_SRC.indexOf('function verifyClaudeVersion'),
      BRIDGE_SRC.indexOf('function runClaude'),
    );
    expect(probe, 'the version probe must create its own neutral cwd').toMatch(/mkdtempSync\(/);
    expect(probe, 'the version probe must pass that cwd to the child').toMatch(/cwd:\s*probeCwd/);
    // REVERSED IN 0.2.2: this line asserted the probe emptied the API-key variable
    // "like every other spawn". No spawn does that any more (see "does NOT blank any
    // credential variable" above); the probe passes its environment through unchanged.
    expect(probe, 'the version probe must pass the environment through unchanged')
      .toMatch(/env:\s*\{\s*\.\.\.process\.env\s*\}/);
  });

  it('SEC-023: UNPINNED starts, and says so — drift must not become an outage by default', async () => {
    const port = nextPort++;
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: root, tokenFile: path.join(root, `tok-u-${port}`),
      extraEnv: {
        CLAUDE_BIN: BEHAVIOUR_STUB,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')),
      },
    });
    try {
      // Same asymmetry as D1's model allowlist: refusing when unset would make every
      // `claude` auto-update an outage, which is the pressure that gets version
      // checks deleted outright.
      await waitHealthy(port);
      expect((await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      })).ok).toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 8. REQ-SB-SEC-039 — the per-invocation transcript-residue tripwire.
//
// THE REQUIREMENT WAS REFUTED, NOT MERELY UNTESTED. Its two clauses are "no new file
// appears under `~/.claude/projects` after a scan" and "the controlled scratch dir is
// empty afterwards", and at the time this suite was written:
//
//   * the first was believed closed by `--no-session-persistence`, and MEASUREMENT
//     SAYS OTHERWISE — one bridge-shaped invocation under the SHIPPED configuration
//     took `~/.claude/projects` from 204 to 205 slugs
//     (docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md:97);
//   * the second was asserted STATICALLY — a source check that `rmSync` appears in the
//     bridge, which is satisfied by an `rmSync` whose error is swallowed.
//
// So these arms are behavioural on both halves: a stub that really writes a slug, and
// a cwd captured FROM THE CHILD and then checked for absence on disk.
//
// NOTHING HERE MAY TOUCH THE OPERATOR'S REAL `~/.claude`. Every arm points
// CLAUDE_CONFIG_DIR at a temp dir it owns, and `assertConfigDirConfined` refuses to
// spawn if that ever resolves outside `tmpdir()` — the same mechanical guard
// `assertFixtureConfined` gives the hostile CR-03 fixture, for the same reason: a
// mis-set variable here would have a test writing transcript residue into the operator's own
// config directory.
// ═══════════════════════════════════════════════════════════════════════════════════

interface ContainmentFlag {
  checked?: boolean;
  violation?: boolean;
  scratchRemoved?: boolean;
}

interface ContainmentReply extends BridgeReply {
  containment?: ContainmentFlag;
  /** Host-only detail. Its PRESENCE in a response is itself the SEC-028 failure. */
  containmentAudit?: unknown;
}

/** What the residue stub reports about the write it performed. */
interface ResidueRecord {
  cwd: string;
  slug: string;
  residueFile: string;
}

/**
 * A `CLAUDE_BIN` that leaves a transcript behind, the way the real CLI was MEASURED
 * to do (204 -> 205) despite `--no-session-persistence`.
 *
 * Written at run time into the suite's own temp root rather than committed to
 * `__fixtures__/`, because a checked-in executable whose job is to write into a
 * `projects/` tree is a foot-gun sitting in the repo: point one env var at the wrong
 * place and it writes into the operator's real config dir. Here it cannot exist
 * outside a test run, and `STUB_RESIDUE_DIR` is confinement-checked before it runs.
 *
 * It derives the slug from its own cwd the way Claude Code does, so the residue lands
 * where a real transcript would. The BRIDGE, deliberately, does not know that rule —
 * it diffs the slug SET — so this stub and the detector share no assumption that could
 * be wrong in the same direction.
 */
const RESIDUE_STUB_SRC = [
  '#!/usr/bin/env node',
  "import { mkdirSync, writeFileSync } from 'node:fs';",
  "import path from 'node:path';",
  '',
  'const argv = process.argv.slice(2);',
  'const residueDir = process.env.STUB_RESIDUE_DIR;',
  'const recordFile = process.env.STUB_RESIDUE_RECORD;',
  '',
  '// Skip the SEC-023 startup version probe: it invokes CLAUDE_BIN too, and residue',
  '// from it would land BEFORE any request snapshot and prove nothing either way.',
  'if (residueDir && !argv.includes("--version")) {',
  '  const slug = process.cwd().replace(/[\\/.]/g, "-");',
  '  const dir = path.join(residueDir, "projects", slug);',
  '  mkdirSync(dir, { recursive: true });',
  '  const residueFile = path.join(dir, "session.jsonl");',
  '  writeFileSync(residueFile, JSON.stringify({ type: "transcript" }) + "\\n");',
  '  if (recordFile) {',
  '    writeFileSync(recordFile, JSON.stringify({ cwd: process.cwd(), slug, residueFile }));',
  '  }',
  '}',
  '',
  'let seen = "";',
  "process.stdin.setEncoding('utf8');",
  "process.stdin.on('data', (c) => { seen += c; });",
  // INC-J: a clean stream-json session, so these arms measure TRANSCRIPT RESIDUE and
  // nothing else. Bare text would make the bridge fail closed on REQ-SB-SEC-018's
  // missing-init-frame rule, and every arm here would then be asserting containment
  // on a call that was refused for an unrelated reason.
  "process.stdin.on('end', () => {",
  '  const f = (o) => process.stdout.write(JSON.stringify(o) + "\\n");',
  '  f({ type: "system", subtype: "init", cwd: process.cwd(), tools: [], mcp_servers: [],',
  '      model: "stub-model", permissionMode: "default", slash_commands: [], agents: [],',
  '      skills: [], plugins: [] });',
  '  f({ type: "result", subtype: "success", is_error: false, result: "STUB_OK " + seen.length,',
  '      usage: { input_tokens: 11, output_tokens: 7 } });',
  '});',
  '',
].join('\n');

describe('REQ-SB-SEC-039 — transcript residue and scratch-dir destruction', () => {
  const RECORDING_STUB = path.resolve(__dirname, '__fixtures__/claude-bin-stub.mjs');
  let root: string;
  let residueStub: string;
  // BAND 7400-7499, owned by this block alone. It consumes 8 ports (six `startBridge`
  // calls plus two mutant spawns). Bands in this file are 100 wide and MUST NOT OVERLAP.
  let nextPort = 7400;

  /** Mechanical confinement. A tripwire test must not become the write it detects. */
  function assertConfigDirConfined(dir: string): void {
    const real = realpathSync(dir);
    const tmp = realpathSync(tmpdir());
    if (!real.startsWith(tmp + path.sep)) {
      throw new Error(
        `REFUSING TO RUN: config dir ${real} is not under ${tmp}. This arm writes ` +
        'transcript residue; outside tmpdir it could be the operator\'s real ~/.claude.',
      );
    }
  }

  /** A config dir the arm owns outright, with the `projects` tree pre-created. */
  function makeConfigDir(label: string, seedSlugs: string[] = []): string {
    const dir = mkdtempSync(path.join(root, `${label}-`));
    mkdirSync(path.join(dir, 'projects'), { recursive: true });
    // Pre-existing slugs, so a "violation" means SOMETHING NEW APPEARED rather than
    // "the directory is non-empty". Without them a detector that fired on any entry
    // at all would pass the violation arm.
    for (const s of seedSlugs) mkdirSync(path.join(dir, 'projects', s), { recursive: true });
    assertConfigDirConfined(dir);
    return dir;
  }

  async function startBridge(extraEnv: Record<string, string>): Promise<{
    port: number; proc: ChildProcess; audit: string;
  }> {
    const port = nextPort++;
    const auditDir = mkdtempSync(path.join(root, 'audit-'));
    const proc = spawnBridge({
      script: BRIDGE,
      port,
      cwd: root,
      tokenFile: path.join(root, `tok-${port}`),
      extraEnv: { CLAUDE_BRIDGE_AUDIT_DIR: auditDir, ...extraEnv },
    });
    await waitHealthy(port);
    return { port, proc, audit: path.join(auditDir, 'audit.jsonl') };
  }

  function lastAuditRecord(auditFile: string): Record<string, unknown> {
    const lines = readFileSync(auditFile, 'utf8').trim().split('\n').filter(Boolean);
    return JSON.parse(lines[lines.length - 1]) as Record<string, unknown>;
  }

  beforeAll(() => {
    chmodSync(RECORDING_STUB, 0o755);
    root = mkdtempSync(path.join(tmpdir(), 'bridge-sec-039-'));
    residueStub = path.join(root, 'residue-stub.mjs');
    writeFileSync(residueStub, RESIDUE_STUB_SRC);
    chmodSync(residueStub, 0o755);
  });

  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  it('(a) a transcript written under the effective projects dir is FLAGGED on the response', async () => {
    const configDir = makeConfigDir('cfg-violation', ['-Users-someone-ambient-session']);
    const record = path.join(root, 'residue-record-a.json');
    const { port, proc, audit } = await startBridge({
      CLAUDE_CONFIG_DIR: configDir,
      CLAUDE_BIN: residueStub,
      STUB_RESIDUE_DIR: configDir,
      STUB_RESIDUE_RECORD: record,
    });
    try {
      const r = await postTo(port, { prompt: 'nonce-residue' });
      const body = JSON.parse(r.text) as ContainmentReply;

      // ANTI-VACUITY FIRST. If the stub did not actually write, everything below
      // would be asserting against an induction that never happened — which is the
      // exact defect (F-1) that made the first version of this whole file vacuous.
      const rec = JSON.parse(readFileSync(record, 'utf8')) as ResidueRecord;
      expect(existsSync(rec.residueFile), 'the stub never wrote residue — the arm is vacuous').toBe(true);
      expect(rec.residueFile.startsWith(path.join(configDir, 'projects') + path.sep)).toBe(true);

      // THE ASSERTION THAT MATTERS. `--no-session-persistence` did not stop this
      // write, and before this tripwire existed the call returned 200 with nothing
      // said about it.
      expect(body.containment, 'no containment flag on the response at all').toBeDefined();
      expect(body.containment?.checked, 'the tripwire did not run').toBe(true);
      expect(
        body.containment?.violation,
        'a new slug appeared under the effective projects dir and the response did not '
        + 'say so — REQ-SB-SEC-039 is undetectable again',
      ).toBe(true);

      // §4(d.2) / INC-I SEC-028: the container learns THAT containment failed, never
      // WHICH host path changed. A caller that can distinguish the paths has a
      // host-side oracle to iterate against.
      expect(r.text, 'the slug name crossed back into the response').not.toContain(rec.slug);
      expect(r.text, 'a host path crossed back into the response').not.toContain(configDir);
      expect(body.containmentAudit, 'host-only detail was not stripped from the response').toBeUndefined();

      // ...and the detail IS retained, host-side, in the 0600 audit sink. Both halves
      // of the split are asserted, or "generic response" would be indistinguishable
      // from "detail dropped on the floor".
      await sleep(200);
      const auditRec = lastAuditRecord(audit) as {
        tripwire?: { transcriptResidue?: { violation?: boolean; newSlugs?: string[]; projectsDir?: string } };
      };
      expect(auditRec.tripwire?.transcriptResidue?.violation).toBe(true);
      expect(auditRec.tripwire?.transcriptResidue?.newSlugs).toContain(rec.slug);
      expect(auditRec.tripwire?.transcriptResidue?.projectsDir).toBe(path.join(configDir, 'projects'));
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('(b) NEGATIVE CONTROL: a clean invocation carries no violation, and the scratch dir is GONE', async () => {
    // Deliberately not RED, and labelled as a control rather than as evidence: its
    // job is to fail if the tripwire fires unconditionally. A suite without it is
    // satisfied by `violation: true` hardcoded.
    //
    // It also carries the requirement's SECOND clause — "the controlled scratch dir
    // is empty afterwards" — behaviourally. The cwd is read out of the CHILD's own
    // record, so this is the directory `claude` was actually pointed at, not one the
    // test computed; then it is checked for absence on disk. The previous coverage
    // was a source grep for `rmSync`, which an `rmSync` that throws and is swallowed
    // passes.
    const configDir = makeConfigDir('cfg-clean', ['-Users-someone-ambient-session']);
    const recordDir = mkdtempSync(path.join(root, 'rec-'));
    const { port, proc } = await startBridge({
      CLAUDE_CONFIG_DIR: configDir,
      CLAUDE_BIN: RECORDING_STUB,
      CLAUDE_BIN_STUB_RECORD_DIR: recordDir,
    });
    try {
      // The SEC-023 version probe invokes CLAUDE_BIN before any request, so its
      // record is already sitting here. Clear it or the read below is ambiguous.
      rmSync(recordDir, { recursive: true, force: true });
      mkdirSync(recordDir, { recursive: true });

      const r = await postTo(port, { prompt: 'nonce-clean' });
      const body = JSON.parse(r.text) as ContainmentReply;
      expect(body.ok, `bridge reported failure: ${body.error ?? '(none)'}`).toBe(true);

      expect(body.containment?.checked, 'the tripwire did not run on a healthy call').toBe(true);
      expect(
        body.containment?.violation,
        'the tripwire fired on an invocation that wrote nothing — a control that always '
        + 'fires is a control that gets switched off',
      ).toBe(false);

      const files = readdirSync(recordDir).filter((f) => f.endsWith('.json'));
      expect(files, 'the bridge never spawned the child — the arm is vacuous').toHaveLength(1);
      const rec = JSON.parse(readFileSync(path.join(recordDir, files[0]), 'utf8')) as StubRecord;
      expect(path.basename(rec.cwd), 'not the per-call mkdtemp cwd').toMatch(/^claude-bridge-/);

      expect(
        existsSync(rec.cwd),
        `the per-call scratch dir ${rec.cwd} — the directory the model was pointed at — `
        + 'still exists after the call completed',
      ).toBe(false);
      expect(body.containment?.scratchRemoved, 'the envelope disagrees with the disk').toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('(c) NEGATIVE CONTROL: the detector reads the EFFECTIVE config dir, not some other tree', async () => {
    // ATTRIBUTION, which is the whole reason this arm exists. Arm (a) proves the
    // detector fires on a write; on its own it cannot distinguish "watches the
    // effective projects dir" from "watches anything" or "watches ~/.claude and got
    // lucky". Here the stub writes a slug into a DECOY config dir while the bridge is
    // pointed at a different one:
    //
    //   detector reads the effective dir (correct)  -> no violation   [asserted]
    //   detector reads any-dir / a fixed path        -> would fire here
    //
    // and, run against arm (a), the pair pins it: (a) fires only if the detector
    // honours CLAUDE_CONFIG_DIR, since the operator's real ~/.claude is untouched by
    // both arms.
    const configDir = makeConfigDir('cfg-watched', ['-Users-someone-ambient-session']);
    const decoyDir = makeConfigDir('cfg-decoy');
    const record = path.join(root, 'residue-record-c.json');
    const { port, proc } = await startBridge({
      CLAUDE_CONFIG_DIR: configDir,
      CLAUDE_BIN: residueStub,
      STUB_RESIDUE_DIR: decoyDir,
      STUB_RESIDUE_RECORD: record,
    });
    try {
      const r = await postTo(port, { prompt: 'nonce-decoy' });
      const body = JSON.parse(r.text) as ContainmentReply;

      // The decoy write REALLY HAPPENED — otherwise "no violation" here would be the
      // trivial consequence of nothing being written, and this arm would prove
      // nothing about which directory is read.
      const rec = JSON.parse(readFileSync(record, 'utf8')) as ResidueRecord;
      expect(existsSync(rec.residueFile), 'the decoy write never happened — the arm is vacuous').toBe(true);
      expect(rec.residueFile.startsWith(path.join(decoyDir, 'projects') + path.sep)).toBe(true);
      expect(existsSync(path.join(configDir, 'projects', rec.slug)), 'the decoy leaked into the watched dir').toBe(false);

      expect(body.containment?.checked).toBe(true);
      expect(
        body.containment?.violation,
        'the tripwire fired on a write OUTSIDE the effective projects dir — it is not '
        + 'reading the directory it claims to read, so arm (a) attributes nothing',
      ).toBe(false);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('(d) the flag is present on EVERY reply, so a stale bridge cannot look clean', async () => {
    // INC-I R2's failure shape, stated as an assertion. A flag that only appears on
    // violation is indistinguishable from a bridge that has never heard of the check
    // — the silent fail-open with a green dashboard (architecture plan §8.1.2). The
    // client's refusal rule is therefore "absent OR checked=false OR violation=true",
    // and that rule needs the field to be present-and-false on the happy path.
    const configDir = makeConfigDir('cfg-present');
    const recordDir = mkdtempSync(path.join(root, 'rec-present-'));
    const { port, proc } = await startBridge({
      CLAUDE_CONFIG_DIR: configDir,
      CLAUDE_BIN: RECORDING_STUB,
      CLAUDE_BIN_STUB_RECORD_DIR: recordDir,
    });
    try {
      const body = JSON.parse((await postTo(port, { prompt: 'nonce-present' })).text) as ContainmentReply;
      expect(body.ok).toBe(true);
      expect(Object.keys(body.containment ?? {}).sort()).toEqual(['checked', 'scratchRemoved', 'violation']);
      expect(typeof body.containment?.checked).toBe('boolean');
      expect(typeof body.containment?.violation).toBe('boolean');
      expect(typeof body.containment?.scratchRemoved).toBe('boolean');
    } finally { await killAndWait(proc); }
  }, 60_000);

  // ── (e)/(f) — THE OPERATOR'S AMBIENT SESSIONS MUST NOT REFUSE A REAL SCAN ────────
  //
  // INC-N raised this as a live production defect: "verifyNoTranscriptResidue diffs the
  // WHOLE ~/.claude/projects, so any unrelated Claude Code session that creates a slug
  // while a bridge call is in flight makes the bridge refuse a legitimate scan"
  // (`claude-bridge-client.ts:583-595` fails closed on `violation === true`).
  //
  // IT IS NOT TRUE AS DEPLOYED, and these two arms are why that statement is now pinned
  // instead of argued. The tripwire reads the EFFECTIVE config dir, and the installed
  // launchd job sets `CLAUDE_CONFIG_DIR=~/.claude-bridge-config`
  // (`com.codehardener.claude-bridge.plist`), verified on the LIVE process on
  // 2026-08-18: `ps -Eww -p 29134` reports that value, `~/.claude-bridge-config/projects`
  // held 1 slug, and the operator's ambient `~/.claude/projects` held 143. The two trees
  // are disjoint, so ambient sessions cannot trip it.
  //
  // WHAT ARM (c) ALREADY PROVES, AND WHY THAT IS NOT ENOUGH. (c) writes its decoy into
  // ANOTHER TEMP DIR, so it shows the detector is not watching "any directory". It does
  // NOT distinguish "reads CLAUDE_CONFIG_DIR" from "reads $HOME/.claude" — both are
  // silent on a decoy that is neither. The regression this pair guards is precisely a
  // collapse back to the home directory, so the ambient tree has to be the DEFAULT one
  // the CLI would pick, which is what `HOME` is redirected to here.
  //
  // (f) IS THE HALF THAT MAKES (e) MEAN ANYTHING. A negative control alone is satisfied
  // by a detector that never fires; (f) rebuilds the bridge with the config-dir
  // indirection collapsed to `homedir()` and shows the SAME ambient write is then
  // flagged. Arm (a) remains the proof that genuine in-invocation residue still trips
  // the control — nothing here narrows it, and nothing here may be read as licence to.
  //
  // Substitution, not deletion, so `stripControls` (which only removes whole lines and
  // would leave a dangling ternary) is not the right tool. The anchor is asserted to
  // match EXACTLY ONCE for the same reason `stripControls` does it: a mutant built from
  // a pattern that silently stopped matching is a test that proves nothing.
  const CONFIG_DIR_ANCHOR =
    /const EFFECTIVE_CONFIG_DIR = process\.env\.CLAUDE_CONFIG_DIR\r?\n\s*\? path\.resolve\(process\.env\.CLAUDE_CONFIG_DIR\)\r?\n\s*: path\.join\(homedir\(\), '\.claude'\);/;

  /** A bridge whose tripwire watches `$HOME/.claude` — the pre-SEC-021 shape. */
  function writeHomeDirMutant(dir: string): string {
    const src = readFileSync(BRIDGE, 'utf8');
    const n = (src.match(new RegExp(CONFIG_DIR_ANCHOR.source, 'g')) ?? []).length;
    if (n !== 1) {
      throw new Error(
        `AMBIGUOUS OR ABSENT ANCHOR: the CLAUDE_CONFIG_DIR indirection matched ${n} times ` +
        'in scripts/claude-bridge.mjs. If it was REMOVED, the tripwire has collapsed back ' +
        'onto the operator\'s home directory and arm (e) is the bug report. Do NOT loosen ' +
        'this pattern to make the test run again.',
      );
    }
    const file = path.join(dir, 'homedir-tripwire.mjs');
    writeFileSync(file, src.replace(CONFIG_DIR_ANCHOR, "const EFFECTIVE_CONFIG_DIR = path.join(homedir(), '.claude');"));
    return file;
  }

  /**
   * A fake `$HOME` with an ambient `.claude/projects` tree, standing in for the
   * operator's own live Claude Code sessions. Confinement-checked like every other
   * directory in this block: this one is written to by a stub, and outside `tmpdir()`
   * it could be the real thing.
   */
  function makeAmbientHome(label: string): string {
    const home = mkdtempSync(path.join(root, `${label}-`));
    mkdirSync(path.join(home, '.claude', 'projects'), { recursive: true });
    for (const s of ['-Users-someone-ambient-a', '-Users-someone-ambient-b']) {
      mkdirSync(path.join(home, '.claude', 'projects', s), { recursive: true });
    }
    assertConfigDirConfined(home);
    return home;
  }

  it('(e) a slug created by an UNRELATED session mid-call does NOT refuse the scan', async () => {
    const ambientHome = makeAmbientHome('ambient-home-clean');
    const configDir = makeConfigDir('cfg-isolated', ['-Users-someone-ambient-session']);
    const record = path.join(root, 'residue-record-e.json');
    const { port, proc } = await startBridge({
      HOME: ambientHome,
      CLAUDE_CONFIG_DIR: configDir,
      CLAUDE_BIN: residueStub,
      // The stub writes into the AMBIENT tree, not the bridge's — it is playing the part
      // of the operator's other Claude session, and it runs DURING the invocation, which
      // is the timing the defect report turns on.
      STUB_RESIDUE_DIR: path.join(ambientHome, '.claude'),
      STUB_RESIDUE_RECORD: record,
    });
    try {
      const r = await postTo(port, { prompt: 'nonce-ambient' });
      const body = JSON.parse(r.text) as ContainmentReply;

      // ANTI-VACUITY: the ambient write really happened, inside the window.
      const rec = JSON.parse(readFileSync(record, 'utf8')) as ResidueRecord;
      expect(existsSync(rec.residueFile), 'the ambient session never wrote — the arm is vacuous').toBe(true);
      expect(rec.residueFile.startsWith(path.join(ambientHome, '.claude', 'projects') + path.sep)).toBe(true);

      expect(body.containment?.checked, 'the tripwire did not run').toBe(true);
      expect(
        body.containment?.violation,
        'an UNRELATED Claude session created a slug in the operator\'s home tree while a '
        + 'bridge call was in flight, and the bridge reported a CONTAINMENT VIOLATION. The '
        + 'client fails closed on that (claude-bridge-client.ts:583), so a legitimate scan '
        + 'is refused and the operator is sent to investigate a security event that did not '
        + 'happen. The tripwire must watch the config dir the BRIDGE uses.',
      ).toBe(false);
      expect(body.ok, `bridge reported failure: ${body.error ?? '(none)'}`).toBe(true);
    } finally { await killAndWait(proc); }
  }, 60_000);

  it('(f) MUST FIRE: with the config-dir indirection collapsed to $HOME, the same write IS flagged', async () => {
    const ambientHome = makeAmbientHome('ambient-home-mutant');
    const configDir = makeConfigDir('cfg-isolated-mutant');
    const record = path.join(root, 'residue-record-f.json');
    const mutantDir = mkdtempSync(path.join(root, 'mut-homedir-'));
    const script = writeHomeDirMutant(mutantDir);
    const mutantPort = nextPort++;
    const auditDir = mkdtempSync(path.join(root, 'audit-mut-'));
    const mutant = spawnBridge({
      script,
      port: mutantPort,
      cwd: root,
      tokenFile: path.join(root, `tok-${mutantPort}`),
      extraEnv: {
        HOME: ambientHome,
        CLAUDE_CONFIG_DIR: configDir,
        CLAUDE_BIN: residueStub,
        STUB_RESIDUE_DIR: path.join(ambientHome, '.claude'),
        STUB_RESIDUE_RECORD: record,
        CLAUDE_BRIDGE_AUDIT_DIR: auditDir,
      },
    });
    try {
      await waitHealthy(mutantPort);
      const r = await postTo(mutantPort, { prompt: 'nonce-ambient-mutant' });
      const body = JSON.parse(r.text) as ContainmentReply;

      const rec = JSON.parse(readFileSync(record, 'utf8')) as ResidueRecord;
      expect(existsSync(rec.residueFile), 'the ambient session never wrote — the arm is vacuous').toBe(true);

      expect(body.containment?.checked).toBe(true);
      expect(
        body.containment?.violation,
        'the mutant watches $HOME/.claude and an ambient slug appeared there, yet nothing '
        + 'was flagged. Arm (e) therefore attributes nothing — it would pass against a '
        + 'tripwire that had simply stopped working.',
      ).toBe(true);
    } finally { mutant.kill('SIGKILL'); }
  }, 60_000);

  // ── REAL-CLI DIFFERENTIAL ────────────────────────────────────────────────────────
  //
  // WHY THE STUB ARMS ABOVE ARE NOT ENOUGH. They induce residue with a stub that
  // `mkdir`s a slug-shaped directory. That proves the DETECTOR works against a
  // directory this suite created — it proves nothing about whether a directory the
  // real `claude` creates looks like the thing being detected. If Claude Code ever
  // wrote its transcript somewhere else, or under a name shaped differently, arms
  // (a)/(c) would stay green while the control observed nothing. This pair closes
  // that gap with the real binary.
  //
  // GATED ON THE OPT-IN (`RUN_CLAUDE_BRIDGE_TESTS=1` AND `claude` present), like every
  // other real-CLI block in this file. The prior gate was `claude`-present alone, on the
  // theory that a temp `CLAUDE_CONFIG_DIR` breaks auth so these arms spend no quota
  // (REQ-SB-SEC-021 §"Control B"). But whether the temp dir actually suppresses egress is
  // a CLI-BUILD PROPERTY — and drift in exactly that property, three days apart, is what
  // this requirement exists to catch. Betting quota on it would make CI's spend contingent
  // on the thing under test. So it opts in like its siblings; a runner that wants these
  // arms sets the env var and accepts the (possible) cost. The slug IS still written even
  // when auth breaks, so the control is exercised whenever the arms run.
  //
  // FULLY CONFINED: the config dir is the arm's own temp dir, so the operator's real
  // `~/.claude/projects` is never written to and never read.
  describe.skipIf(!REAL_CLI)('real `claude` binary (opt-in — RUN_CLAUDE_BRIDGE_TESTS=1)', () => {
    let mutantDir: string;

    beforeAll(() => {
      mutantDir = mkdtempSync(path.join(root, 'mutants-'));
    });

    it('MUST FIRE: with --no-session-persistence stripped, a REAL transcript is detected', async () => {
      // The positive control, and the differential that attributes the clean result
      // below to SEC-015(b)'s flag rather than to luck or to the tripwire being
      // blind. Measured 2026-08-15 on CLI 2.1.233: a plain `claude -p` in a fresh
      // mkdtemp cwd takes the projects dir 142 -> 143, named after that cwd.
      const configDir = makeConfigDir('cfg-real-fire');
      const script = writeMutant(mutantDir, 'no-session-persistence.mjs', [MUT_NO_SESSION]);
      // `startBridge` always runs the real script, so the mutant is spawned directly.
      const mutantPort = nextPort++;
      const auditDir = mkdtempSync(path.join(root, 'audit-real-'));
      const mutant = spawnBridge({
        script,
        port: mutantPort,
        cwd: root,
        tokenFile: path.join(root, `tok-${mutantPort}`),
        extraEnv: {
          CLAUDE_CONFIG_DIR: configDir,
          CLAUDE_BIN: 'claude',
          CLAUDE_BRIDGE_AUDIT_DIR: auditDir,
        },
      });
      try {
        await waitHealthy(mutantPort);
        const r = await postTo(mutantPort, { prompt: 'Reply with only the word OK.' });
        const body = JSON.parse(r.text) as ContainmentReply;

        // ANTI-VACUITY: the real CLI really did write a slug. Without this the
        // assertion below could pass on a build that writes nothing, in which case
        // it would be measuring the mutation rather than the detector.
        const slugs = existsSync(path.join(configDir, 'projects'))
          ? readdirSync(path.join(configDir, 'projects'))
          : [];
        expect(
          slugs.length,
          'the real `claude` wrote no transcript slug even with --no-session-persistence '
          + 'REMOVED, so this arm cannot attribute anything. Either the CLI changed where '
          + 'transcripts live — in which case the tripwire is watching the wrong tree and '
          + 'REQ-SB-SEC-039 needs re-measuring — or the invocation never ran.',
        ).toBeGreaterThan(0);

        expect(
          body.containment?.violation,
          `the real CLI wrote ${JSON.stringify(slugs)} under the effective projects dir and `
          + 'the tripwire did not see it — the stub arms above are detecting something the '
          + 'CLI does not actually do',
        ).toBe(true);
      } finally {
        mutant.kill('SIGKILL');
      }
    }, 180_000);

    it('MUST NOT FIRE: the SHIPPED argv leaves no transcript on this build', async () => {
      // The other half, and it is EVIDENCE, not a discharge. Measured 2026-08-15 on
      // CLI 2.1.233: the bridge's full argv creates no slug (142 -> 142), while the
      // same call without the flag creates one. So SEC-015(b) holds HERE, TODAY.
      //
      // That is NOT what `docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md:97`
      // records (204 -> 205 on 2.1.227, described as the shipped configuration), and the
      // discrepancy is the entire argument for a per-invocation tripwire rather than a
      // one-off measurement: a residency property that differs between two CLI builds
      // three days apart cannot be discharged by a document. This arm pins today's
      // behaviour so a REGRESSION becomes a test failure instead of a discovery.
      const configDir = makeConfigDir('cfg-real-clean');
      const { port, proc } = await startBridge({
        CLAUDE_CONFIG_DIR: configDir,
        CLAUDE_BIN: 'claude',
      });
      try {
        const r = await postTo(port, { prompt: 'Reply with only the word OK.' });
        const body = JSON.parse(r.text) as ContainmentReply;
        expect(body.containment?.checked).toBe(true);
        expect(
          body.containment?.violation,
          'the shipped argv left a transcript on this CLI build — REQ-SB-SEC-039\'s first '
          + 'clause is violated in production, and the tripwire is now the only thing that '
          + 'would have told you',
        ).toBe(false);
        expect(body.containment?.scratchRemoved).toBe(true);
      } finally { await killAndWait(proc); }
    }, 180_000);
  });
});

/**
 * REQ-SB-SEC-004 — "Bridge requests MUST carry a single-use nonce with a short expiry.
 * Test: replaying a captured request is rejected." (docs/BRD-scanner-blindness.md:565)
 *
 * REFUTED 2026-08-15, and this is the arm that refutes it: before the fix, a
 * BYTE-IDENTICAL repeat of a valid request answered 200 a second time and spawned a
 * second host `claude`. REQ-SB-SEC-002 gave the request a timestamp and a two-sided
 * ±60s skew, which bounds how LONG a capture stays usable and says nothing about how
 * MANY times it may be used. Inside that window — up to two minutes end-to-end, since
 * a future-dated `ts` is admissible — one captured request was an unlimited re-run
 * token for a process spawner on the operator's workstation.
 *
 * WHY A CAPTURE IS REACHABLE AT ALL. The signed request is minted in the `scanner`
 * container and crosses to the host; anything that sees one copy of it (a proxy, a
 * log of request headers, a second process in the container, a retried job replayed
 * off a queue) previously held a valid credential for the whole window without ever
 * touching CLAUDE_BRIDGE_HMAC_KEY.
 *
 * WHY THESE ARMS BUILD THE REQUEST BY HAND rather than calling `postTo`: `postTo`
 * mints a fresh nonce per call, which is exactly the thing under test. The arms below
 * sign ONCE and send the same header object and the same body string twice, so
 * "identical" is a property of construction rather than of an assertion.
 *
 * FILE-LAYOUT NOTE: this block is at the END of the file deliberately, and `postTo`'s
 * header literal above was collapsed onto one line, because
 * `inc-a-claude-exec-containment.test.ts` T-A2b pins the ABSOLUTE line numbers of this
 * file's two `claude` spawn sites ([92, 1139]) and its comment-stripper preserves
 * newlines. Net line delta above 1139 is therefore zero, verified by running that
 * suite. If you add arms, add them here, below both spawn sites.
 */
describe('REQ-SB-SEC-004 — a captured bridge request is single-use', () => {
  // BAND 7600-7699, owned by this block alone. It consumes 2 fixed, consecutive ports.
  // Bands in this file are 100 wide and MUST NOT OVERLAP.
  const PORT_NONCE = 7600;
  const PORT_NONCE_SHORT = 7601;
  /** Short enough that arm (d) can outlive the whole window in-test, not so short it races startup. */
  const SHORT_SKEW_MS = 1500;

  let root: string;
  let recordDir: string;
  let bridge: ChildProcess | undefined;
  let shortSkewBridge: ChildProcess | undefined;

  interface SignedRequest {
    rawBody: string;
    headers: Record<string, string>;
    nonce: string;
  }

  /**
   * One signed request, held so it can be sent verbatim more than once. `omitNonce`
   * still SIGNS over the empty nonce, which is what the bridge's `canonicalMessage`
   * default would compute — so if the shape gate were removed, this arm would find
   * the request accepted rather than merely mis-signed.
   */
  function signRequest(
    body: unknown,
    opts: { nonce?: string; ts?: string; omitNonce?: boolean } = {},
  ): SignedRequest {
    const PATH = '/v1/complete';
    const rawBody = JSON.stringify(body);
    const ts = opts.ts ?? String(Date.now());
    const nonce = opts.omitNonce ? '' : opts.nonce ?? randomBytes(16).toString('hex');
    const sig = createHmac('sha256', HMAC_KEY)
      .update(canonicalMessage('POST', PATH, ts, rawBody, nonce))
      .digest('hex');
    const headers: Record<string, string> = {
      authorization: `Bearer ${TOKEN}`,
      'content-type': 'application/json',
      'x-bridge-sig-alg': 'CHBRIDGE-v1',
      'x-bridge-ts': ts,
      'x-bridge-sig': sig,
    };
    if (!opts.omitNonce) headers['x-bridge-nonce'] = nonce;
    return { rawBody, headers, nonce };
  }

  async function sendCaptured(port: number, req: SignedRequest): Promise<{ status: number; text: string }> {
    const res = await fetch(`http://127.0.0.1:${port}/v1/complete`, {
      method: 'POST', headers: req.headers, body: req.rawBody,
    });
    return { status: res.status, text: await res.text() };
  }

  function stubRecordCount(): number {
    return readdirSync(recordDir).filter((f) => f.endsWith('.json')).length;
  }

  beforeAll(async () => {
    chmodSync(STUB, 0o755);
    root = mkdtempSync(path.join(tmpdir(), 'bridge-sec-004-'));
    recordDir = path.join(root, 'records');
    mkdirSync(recordDir, { recursive: true });

    bridge = spawnBridge({
      script: BRIDGE,
      port: PORT_NONCE,
      cwd: root,
      tokenFile: path.join(root, 'token'),
      extraEnv: { CLAUDE_BIN: STUB, CLAUDE_BIN_STUB_RECORD_DIR: recordDir },
    });
    await waitHealthy(PORT_NONCE);

    // A second bridge whose skew window is short enough to expire inside a test. It
    // gets its OWN record dir so arm (d) cannot perturb the spawn counting above.
    shortSkewBridge = spawnBridge({
      script: BRIDGE,
      port: PORT_NONCE_SHORT,
      cwd: root,
      tokenFile: path.join(root, 'token-short'),
      extraEnv: {
        CLAUDE_BIN: STUB,
        CLAUDE_BIN_STUB_RECORD_DIR: mkdtempSync(path.join(root, 'records-short-')),
        CLAUDE_BRIDGE_MAX_SKEW_MS: String(SHORT_SKEW_MS),
      },
    });
    await waitHealthy(PORT_NONCE_SHORT);
  }, 60_000);

  afterAll(async () => {
    await stopBridge(bridge, PORT_NONCE);
    await stopBridge(shortSkewBridge, PORT_NONCE_SHORT);
    if (root) rmSync(root, { recursive: true, force: true });
  });

  it('(a) THE DEFECT: the SAME request sent twice is 200 then 401, and spawns ONE child', async () => {
    const before = stubRecordCount();
    const captured = signRequest({ prompt: 'nonce-replay-a' });

    const first = await sendCaptured(PORT_NONCE, captured);
    // ANTI-VACUITY. Without this, a request that was malformed for some unrelated
    // reason would 401 twice and the arm would "pass" while proving nothing.
    expect(first.status, `the original request was not accepted: ${first.text}`).toBe(200);

    const replay = await sendCaptured(PORT_NONCE, captured);
    expect(
      replay.status,
      'a byte-identical capture was accepted a second time — REQ-SB-SEC-004 is refuted',
    ).toBe(401);
    // Same generic body as a bad signature: a distinguishable "replayed" answer tells
    // a capture holder whether their copy raced the original, which is an oracle.
    expect(JSON.parse(replay.text)).toEqual({ ok: false, error: 'unauthorized' });

    // THE CONSEQUENCE, not just the status code. The replay must not have started a
    // host process; a 401 returned after the spawn would close nothing that matters.
    expect(
      stubRecordCount() - before,
      'the replay spawned a second host `claude` — the refusal came too late to matter',
    ).toBe(1);
  }, 60_000);

  it('(b) a request with NO nonce header is refused, so the control cannot be opted out of', async () => {
    // The bypass this arm exists for: if absence meant "skip the check", an attacker
    // replaying a capture would simply strip the header. The request is signed over
    // the empty nonce, so it is internally consistent — only the shape gate refuses it.
    const noNonce = await sendCaptured(PORT_NONCE, signRequest({ prompt: 'nonce-absent' }, { omitNonce: true }));
    expect(noNonce.status, 'omitting x-bridge-nonce bypassed the single-use store').toBe(401);
    expect(JSON.parse(noNonce.text)).toEqual({ ok: false, error: 'unauthorized' });

    // ...and a nonce of the wrong SHAPE is refused too, correctly signed or not. An
    // unbounded nonce string would be an unbounded Map key on the host.
    for (const bad of ['', 'not-hex', 'zz'.repeat(16), 'ab'.repeat(15), 'ab'.repeat(17)]) {
      const r = await sendCaptured(PORT_NONCE, signRequest({ prompt: 'nonce-shape' }, { nonce: bad }));
      expect(r.status, `a nonce of ${JSON.stringify(bad)} was accepted`).toBe(401);
    }
  }, 60_000);

  it('(c) NEGATIVE CONTROL: two DIFFERENT nonces are both accepted', async () => {
    // Without this, `return false` in the store — refuse everything — would satisfy
    // (a), (b) and (d), and the bridge would be closed by being broken.
    const one = signRequest({ prompt: 'nonce-distinct-1' });
    const two = signRequest({ prompt: 'nonce-distinct-2' });
    expect(one.nonce, 'the helper minted the same nonce twice').not.toBe(two.nonce);

    expect((await sendCaptured(PORT_NONCE, one)).status).toBe(200);
    expect(
      (await sendCaptured(PORT_NONCE, two)).status,
      'a second, DIFFERENT request was refused — the store is rejecting on something other than the nonce',
    ).toBe(200);
  }, 60_000);

  it('(d) a nonce whose store entry has EXPIRED is still refused — eviction opens no window', async () => {
    // The eviction question, asked behaviourally. Entries are evicted at
    // `ts + MAX_SKEW_MS` so the Map cannot grow without bound; the arm proves that the
    // moment an entry becomes evictable is also the moment `skewOk` starts refusing
    // the same request, so the two controls hand over with no gap between them.
    //
    // Either refusal closes the replay, which is why the assertion is on the status
    // and not on a reason string — the bridge answers one generic 401 by design.
    const captured = signRequest({ prompt: 'nonce-expiry' });
    expect((await sendCaptured(PORT_NONCE_SHORT, captured)).status).toBe(200);

    await sleep(SHORT_SKEW_MS + 600);

    const late = await sendCaptured(PORT_NONCE_SHORT, captured);
    expect(
      late.status,
      'a capture replayed after its store entry expired was accepted — eviction re-opened the replay',
    ).toBe(401);
  }, 60_000);

  it('(e) the nonce is INSIDE the mac: swapping it for a fresh one breaks the signature', async () => {
    // Requirement 1's teeth. A nonce carried only in a header is re-mintable by whoever
    // holds the capture: they would keep the valid signature, put a new nonce beside
    // it, and the single-use store would be checking a value THEY choose — which is no
    // store at all. Signed, the pair is inseparable.
    const captured = signRequest({ prompt: 'nonce-bound' });
    expect((await sendCaptured(PORT_NONCE, captured)).status).toBe(200);

    const swapped: SignedRequest = {
      ...captured,
      headers: { ...captured.headers, 'x-bridge-nonce': randomBytes(16).toString('hex') },
    };
    expect(
      (await sendCaptured(PORT_NONCE, swapped)).status,
      'the nonce was swapped without invalidating the signature — it is not covered by the mac',
    ).toBe(401);
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// Q32 / SEC-016 / Q33 — the 2026-08-17 re-threat-model of CLI 2.1.233
//
// APPENDED AT THE TAIL, DELIBERATELY. `inc-a-claude-exec-containment.test.ts` T-A2b
// pins this file's two host-CLI spawn LINE NUMBERS at [92, 1160]; anything inserted
// above the second site shifts it and turns an unrelated repository-wide control red.
// Everything below is past both, so the pin is untouched by design rather than by a
// re-pin nobody would read.
//
// WHAT THE RE-THREAT-MODEL FOUND, and what each arm here is holding:
//
//   Q32  `getBuiltInAgents` on 2.1.233 returns FOUR definitions no config removes.
//        `claude` and `general-purpose` carry `tools: ["*"]` — the entire host tool
//        surface — and `Explore`/`Plan` retain Bash/Read/Grep/WebFetch. They are
//        unreachable TODAY only because dispatch needs the `Agent` tool and
//        `--tools ''` denies it: one flag, and a LAST-WINS one. Branch A (suppress
//        them at source with CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=1) was chosen
//        over branch B (keep them and allowlist their names) because the operator's
//        gate probe showed the init frame returning `"agents":[]` under suppression —
//        i.e. the STRONG assertion is satisfiable, so weakening it was never on the
//        table. `emptyList('agents','agents_present')` stays exactly as written.
//
//   SEC-016  `--disallowedTools Task` is a DEAD RULE on 2.1.233. The dispatch tool
//        registers as `name:"Agent"` with `aliases:["Task"]`, and the matcher disables
//        alias expansion for exactly the CLI-sourced rule kinds
//        (`V5n(e){return e.source!=="cliArg"&&e.source!=="toolsNarrowing"}`), so a
//        `cliArg` rule named `Task` never expands to `Agent`. `Agent` is now on the
//        list and `Task` is RETAINED — it is the correct primary name on older builds.
//
//   Q33  `argv` carried `MCP_CONFIG_FILE`, an absolute host path, across the
//        host/container envelope. Operator ruling: REDACT at the send site.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('Q32/SEC-016/Q33 — CLI 2.1.233 re-threat-model', () => {
  let tail: string;
  // BAND 7500-7599, owned by this block alone. It consumes 5 ports (three `oneCall`
  // invocations plus two direct uses). Bands in this file are 100 wide and MUST NOT
  // OVERLAP.
  let tailPort = 7500;

  beforeAll(() => { tail = mkdtempSync(path.join(tmpdir(), 'bridge-q32-')); });
  afterAll(() => { rmSync(tail, { recursive: true, force: true }); });

  /**
   * One request against the RECORDING stub, returning both what the child saw and
   * what the container got back.
   *
   * The startup version probe invokes CLAUDE_BIN before any request arrives, so its
   * `['--version']` record is cleared first — reading it instead of the request's is
   * the mistake the SEC-016 arm above documents making on its first run.
   */
  async function oneCall(extraBridgeEnv: Record<string, string> = {}): Promise<{
    child: StubRecord & { containmentEnv: Record<string, string | null> };
    body: Record<string, unknown>;
    raw: string;
  }> {
    const port = tailPort++;
    const recordDir = mkdtempSync(path.join(tail, 'rec-'));
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: tail, tokenFile: path.join(tail, `tok-${port}`),
      extraEnv: {
        CLAUDE_BIN: STUB,
        CLAUDE_BIN_STUB_RECORD_DIR: recordDir,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(tail, 'a-')),
        ...extraBridgeEnv,
      },
    });
    try {
      await waitHealthy(port);
      rmSync(recordDir, { recursive: true, force: true });
      mkdirSync(recordDir, { recursive: true });

      const res = await postTo(port, { prompt: 'hi' });
      const files = readdirSync(recordDir).filter((f) => f.endsWith('.json'));
      expect(files, 'expected exactly one stub record for the request').toHaveLength(1);
      return {
        child: JSON.parse(readFileSync(path.join(recordDir, files[0]), 'utf8')),
        body: JSON.parse(res.text) as Record<string, unknown>,
        raw: res.text,
      };
    } finally { await killAndWait(proc); }
  }

  // ── Q32 branch A: the suppression variable actually reaches the child ────────────

  it('Q32: the child is spawned with CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS=1', async () => {
    /**
     * THE MOST IMPORTANT ARM IN THIS BLOCK, and the reason it is behavioural rather
     * than a source grep: without it the one line that suppresses four full-tool-surface
     * agent definitions can be deleted with the entire suite green. Nothing else
     * observes it — the recording stub is not `claude`, so it emits `agents: []`
     * whether or not the variable was passed, which means the isolation assertion
     * cannot distinguish a working suppression from a deleted one against a stub.
     *
     * THE VALUE, NOT THE NAME. The bridge spawns the child with the ambient
     * environment spread in, so a variable set in the operator's own shell appears in
     * the child's `envKeys` regardless of what the bridge did. To make that concrete
     * rather than assumed, this arm starts the bridge with the variable DELIBERATELY
     * SET TO '0' and asserts the child received '1' — which can only be true if the
     * bridge OVERRODE the inherited value. A name-presence check passes in both cases.
     */
    const { child } = await oneCall({ CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS: '0' });

    expect(
      child.containmentEnv.CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS,
      'Q32 branch A: the built-in agent suppression did not reach the child. On CLI '
      + '2.1.233 getBuiltInAgents returns four definitions no config removes, two of '
      + 'them carrying tools:["*"]. Without this variable their containment rests '
      + "entirely on --tools '' — a single LAST-WINS flag.",
    ).toBe('1');

    // REVERSED IN 0.2.2. This asserted the child saw an EMPTY API-key variable (the
    // "scrub"). The bridge no longer adds, empties or rewrites any credential
    // variable, so with none supplied to the bridge (`spawnBridge` strips the
    // developer's own) the child must see none at all: absent, not an empty string
    // the bridge put there.
    expect(child.containmentEnv.ANTHROPIC_API_KEY, 'the bridge set a credential variable on the child').toBeNull();
  }, 60_000);

  it('Q32: the suppression is set at the SPAWN site, beside the API-key scrub', () => {
    /**
     * Source tripwire, paired with the behavioural arm above rather than replacing it.
     * The behavioural arm proves the value arrives; this proves it arrives from the
     * reviewed location, so a future edit cannot satisfy the first by exporting the
     * variable from the installer or a wrapper and leaving the spawn site bare.
     *
     * ANCHORED ON `detached: true` — a unique line INSIDE the spawn options — rather
     * than on the more obvious `spawn(CLAUDE_BIN, ...)`. That spelling would put the
     * token `spawn(` next to `CLAUDE_BIN` inside a string literal in this file, and
     * `inc-a-claude-exec-containment.test.ts`'s detector does not blank string
     * contents: T-A2b would then count a THIRD host-CLI spawn site in the measurement
     * harness and go red. Measured, not guessed — the first version of this arm did
     * exactly that. The anchors are asserted below so a rename cannot make this
     * silently vacuous.
     */
    const spawnEnv = BRIDGE_SRC.slice(
      BRIDGE_SRC.indexOf('      detached: true,'),
      BRIDGE_SRC.indexOf('liveChildren.add(child)'),
    );
    expect(spawnEnv, 'the spawn site was not found — this tripwire is now vacuous')
      .toContain('ANTHROPIC_API_KEY');
    expect(
      spawnEnv,
      'CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS is no longer set on the child at the '
      + 'spawn site (Q32 branch A)',
    ).toContain("CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS: '1'");
  });

  it('Q32: the zero-agents assertion was NOT weakened to accommodate the built-ins', () => {
    /**
     * BRANCH B'S TOMBSTONE. The rejected design kept the four built-in agents and
     * relaxed `emptyList('agents', ...)` into a name allowlist. The operator's gate
     * probe refuted the premise: with the suppression set, 2.1.233's init frame
     * returns `"agents":[]`, so the strong assertion is SATISFIABLE.
     *
     * An assertion you can satisfy must never be weakened into one you can only
     * tolerate — a four-name allowlist would pass a session carrying `claude` with
     * `tools:["*"]` forever, and would have to be widened again on the next release.
     */
    expect(
      BRIDGE_SRC,
      'the zero-agents assertion was replaced. Branch B (allowlist the built-ins) was '
      + 'REJECTED: the suppression works, so `agents` must remain assertably empty.',
    ).toContain("emptyList('agents', 'agents_present');");
    expect(
      BRIDGE_SRC,
      'an agent-name allowlist appeared in the bridge — that is branch B, which was '
      + 'rejected on 2026-08-17',
    ).not.toMatch(/EXPECTED_(BUILT_?IN_)?AGENTS/);
  });

  // ── SEC-016: `Task` alone is a dead rule ────────────────────────────────────────

  it('SEC-016: `Task` alone is a DEAD RULE — `Agent` is on the denylist too', async () => {
    /**
     * THE FINDING, stated where a future editor will read it before deleting the name:
     *
     * On CLI 2.1.233 the subagent-dispatch tool registers as `name: "Agent"` with
     * `aliases: ["Task"]`. The rule matcher expands aliases for every rule source
     * EXCEPT the two that come from the command line:
     *
     *     V5n(e){return e.source!=="cliArg"&&e.source!=="toolsNarrowing"}
     *
     * `--disallowedTools Task` produces a rule with `source: "cliArg"`. It is therefore
     * never expanded to `Agent`, the name comparison falls through, and the rule denies
     * NOTHING. It has been inert since the rename, with this suite green throughout —
     * a flag asserted as present and never as effective.
     *
     * `Task` is RETAINED. It is the correct primary name on older builds, and an
     * unmatched denylist name costs nothing while a missing one cost the whole control.
     */
    const { child } = await oneCall();
    const i = child.argv.indexOf('--disallowedTools');
    expect(i, '--disallowedTools never reached the child').toBeGreaterThan(-1);
    const named = child.argv.slice(i + 1, i + 10);

    expect(
      named,
      'SEC-016: `Agent` left the --disallowedTools set. On CLI >= 2.1.233 `Task` alone '
      + 'is a DEAD RULE: the dispatch tool is NAMED `Agent` and `Task` is only an alias, '
      + 'and the matcher refuses alias expansion for cliArg rules. Removing `Agent` '
      + "leaves --tools '' — a LAST-WINS flag — as the only thing denying subagent "
      + 'dispatch.',
    ).toContain('Agent');
    expect(
      named,
      '`Task` was dropped. It is the correct primary name on builds older than the '
      + 'alias rename; both names must be present.',
    ).toContain('Task');
  }, 60_000);

  it('SEC-016: DISALLOWED_TOOLS names Agent in the SOURCE, not only in one argv', () => {
    // The argv arm above reads one invocation. This reads the constant, so a
    // conditional or per-request re-derivation that dropped the name on some path
    // cannot pass by getting one call right.
    const listStart = BRIDGE_SRC.indexOf('const DISALLOWED_TOOLS = [');
    const list = BRIDGE_SRC.slice(listStart, BRIDGE_SRC.indexOf('];', listStart));
    expect(list, 'DISALLOWED_TOOLS was not found — this tripwire is vacuous').toContain('Bash');
    expect(
      list,
      "SEC-016: 'Agent' is missing from DISALLOWED_TOOLS. `Task` alone is a dead rule on "
      + 'CLI >= 2.1.233 — see the block comment above the constant.',
    ).toContain("'Agent'");
    expect(list, "'Task' is missing — it is still correct on older builds").toContain("'Task'");
  });

  // ── SEC-013: --agent (singular) ─────────────────────────────────────────────────

  it('SEC-013: `--agent` and `--agent=claude` are BOTH rejected by assertNoForbiddenFlags', async () => {
    /**
     * Executed against the REAL function rather than grepped for, because the two
     * spellings are the whole point and only one of them is a plain array element.
     * `--add-dir=/scan-target` defeated a containment check in this project's history
     * by exactly this route: the equals-form is not the bare element, so the check
     * passed while the control was gone. A source `toContain('--agent')` would have
     * passed then too.
     *
     * HOW IT IS OBTAINED, and why this shape. The bridge is a SCRIPT — importing it
     * starts a listening server — so the function cannot simply be imported. It is
     * extracted verbatim with its two constant arrays, written to a temp module and
     * imported, which is the same technique `writeMutant` above already uses to run
     * derived copies of this bridge. Re-implementing the rule inline was the
     * alternative and is strictly worse: it would test THIS file's idea of the rule
     * instead of the shipped one, which is how a control and its test drift apart.
     *
     * NOT AN INJECTION SINK: every byte written comes from `BRIDGE_SRC`, a
     * version-controlled file in this repository read at test time. No request field,
     * environment value or fixture reaches it.
     */
    const start = BRIDGE_SRC.indexOf('function assertNoForbiddenFlags(args) {');
    expect(start, 'assertNoForbiddenFlags was not found in the bridge source').toBeGreaterThan(-1);
    const end = BRIDGE_SRC.indexOf('\n}\n', start) + 3;
    const flagsStart = BRIDGE_SRC.indexOf('const FORBIDDEN_FLAGS = [');
    const flagsEnd = BRIDGE_SRC.indexOf('];', flagsStart) + 2;
    const modesStart = BRIDGE_SRC.indexOf('const FORBIDDEN_PERMISSION_MODES = [');
    const modesEnd = BRIDGE_SRC.indexOf('];', modesStart) + 2;

    const modFile = path.join(tail, `forbidden-flags-${tailPort++}.mjs`);
    writeFileSync(modFile, [
      "const MCP_CONFIG_FILE = '/tmp/empty-mcp.json';",
      BRIDGE_SRC.slice(flagsStart, flagsEnd),
      BRIDGE_SRC.slice(modesStart, modesEnd),
      BRIDGE_SRC.slice(start, end),
      'export { assertNoForbiddenFlags };',
    ].join('\n'));
    // `@vite-ignore` because the specifier is computed: vitest's transform otherwise
    // tries to resolve it at build time, fails (the file does not exist yet — this
    // arm writes it), and emits an "Invalid file URL" warning for a module that
    // loads correctly at runtime. A warning nobody can act on is how real ones get
    // scrolled past.
    const modUrl = `file://${modFile}`;
    const { assertNoForbiddenFlags: assertFn } =
      await import(/* @vite-ignore */ modUrl) as { assertNoForbiddenFlags: (a: string[]) => void };

    // NON-VACUITY FIRST. A function that threw on everything would pass both arms
    // below and be a broken extraction rather than a working control.
    expect(() => assertFn(['-p', '--safe-mode', '--tools', ''])).not.toThrow();

    expect(
      () => assertFn(['-p', '--agent', 'claude']),
      '`--agent claude` reached the child. It SELECTS the main session\'s agent '
      + 'definition, and on 2.1.233 the `claude` definition carries tools:["*"] plus its '
      + 'own appendSystemPrompt. `--agents` (plural) does not cover it: the membership '
      + "test is exact and '--agents' !== '--agent'.",
    ).toThrow(/--agent/);

    expect(
      () => assertFn(['-p', '--agent=claude']),
      'the EQUALS spelling of --agent was not rejected. This is exactly how '
      + '--add-dir=/scan-target defeated a containment check here before: the '
      + 'equals-form is not the bare array element.',
    ).toThrow(/--agent/);

    // And the plural is still rejected — adding the singular must not have replaced it.
    expect(() => assertFn(['-p', '--agents', 'x.json'])).toThrow(/--agents/);
  });

  // ── Q33: no host path crosses the envelope ──────────────────────────────────────

  it('Q33: no absolute host path crosses to the container — argv is stripped', async () => {
    /**
     * THE ARM THE §4(d.2) ALLOWLIST WAS SUPPRESSING.
     *
     * `claude-bridge.mjs` puts `'--mcp-config', MCP_CONFIG_FILE` into `args`, `finish()`
     * ships `args` as `argv` on all four exit paths, and the send site deleted only
     * `containmentAudit`. So the container received an absolute host path — by default
     * `/var/folders/<..>/<user-hash>/T/claude-bridge-empty-mcp.json`, which discloses
     * the host's tmpdir layout and a per-user hash. The key-allowlist arm above could
     * not catch it: `argv` was IN the allowlist, added when the disclosure was known
     * and unfixed. Removing that entry is half the fix; this arm is the other half,
     * because a key allowlist tests NAMES and the leak was a VALUE.
     *
     * Asserted against the raw response text, not the parsed object, so a path nested
     * anywhere in the envelope is caught rather than only a top-level one.
     */
    const { body, raw, child } = await oneCall();

    expect(body.ok, `the bridge refused a clean call: ${String(body.error)}`).toBe(true);
    expect(
      body.argv,
      'Q33: `argv` is crossing to the container again. It carries MCP_CONFIG_FILE, an '
      + 'absolute host path. The operator ruled REDACT at the send site (2026-08-17) — '
      + 'the host-side audit record still logs argv verbatim, which is where an auditor '
      + 'reconstructs which containment flags were in force.',
    ).toBeUndefined();

    // NON-VACUITY: the path really was in the child's argv, so its absence from the
    // response is a redaction and not an argv that never contained one.
    const mcpIdx = child.argv.indexOf('--mcp-config');
    expect(mcpIdx, 'the child never received --mcp-config — this arm proves nothing').toBeGreaterThan(-1);
    const hostPath = child.argv[mcpIdx + 1];
    expect(path.isAbsolute(hostPath), `${hostPath} is not an absolute path`).toBe(true);

    expect(
      raw.includes(hostPath),
      `Q33: the absolute host path ${hostPath} reached the container in the response body`,
    ).toBe(false);

    // The generic form too. A FUTURE field carrying a DIFFERENT host path is the
    // failure this is for — the specific check above only covers the one already known.
    const strays = (raw.match(/["'](\/(?:Users|home|var|private|tmp|opt)\/[^"']*)["']/g) ?? []);
    expect(
      strays,
      `Q33 / SEC-028 §4(d.2): absolute host path(s) crossed the envelope: ${JSON.stringify(strays)}`,
    ).toEqual([]);
  }, 60_000);

  it('Q33: the host-side AUDIT record still carries argv verbatim', async () => {
    /**
     * THE OTHER HALF OF THE RULING, and the reason stripping was chosen over scrubbing.
     * Redacting the container's copy must not delete the auditor's: `argv` is the
     * artifact that answers "which containment flags were actually in force for this
     * call", and it belongs in the 0600 host-side log, not in the response.
     *
     * Without this arm, "delete argv everywhere" would satisfy the arm above and
     * silently destroy REQ-SB-SEC-037's evidence.
     */
    const port = tailPort++;
    const auditDir = mkdtempSync(path.join(tail, 'a-'));
    const proc = spawnBridge({
      script: BRIDGE, port, cwd: tail, tokenFile: path.join(tail, `tok-${port}`),
      extraEnv: {
        CLAUDE_BIN: STUB,
        CLAUDE_BIN_STUB_RECORD_DIR: mkdtempSync(path.join(tail, 'rec-')),
        CLAUDE_BRIDGE_AUDIT_DIR: auditDir,
      },
    });
    try {
      await waitHealthy(port);
      await postTo(port, { prompt: 'hi' });
      await sleep(200);
      const lines = readFileSync(path.join(auditDir, 'audit.jsonl'), 'utf8')
        .trim().split('\n').filter(Boolean);
      const rec = JSON.parse(lines[lines.length - 1]) as Record<string, unknown>;
      expect(
        Array.isArray(rec.argv),
        'the Q33 redaction removed argv from the HOST AUDIT record too. The ruling was '
        + 'to stop it CROSSING, not to stop recording it — an auditor cannot otherwise '
        + 'confirm which containment flags were in force (REQ-SB-SEC-037).',
      ).toBe(true);
      expect(rec.argv).toContain('--disallowedTools');
      expect(rec.argv).toContain('Agent');
    } finally { await killAndWait(proc); }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// 12. INC-N — A BIND FAILURE MUST BE LOUD AND DISTINGUISHABLE.
//
// `server.listen(PORT, HOST, cb)` had a SUCCESS callback and no `'error'` handler —
// `grep -c "server\.on" scripts/claude-bridge.mjs` returned 0. An `EADDRINUSE` was
// therefore an unhandled `'error'` event on the emitter: Node throws it as an uncaught
// exception, prints its own stack trace, and exits 1.
//
// WHY THAT IS A FAIL-OPEN AND NOT MERELY UNTIDY. The installed launchd job runs with
// `KeepAlive` and captures stderr to a log the operator greps by the bridge's own
// vocabulary — every other terminal failure in that file announces itself as
// `claude-bridge: REFUSING TO START — …` (`assertSafeExecutionContext`'s `refuse()`,
// claude-bridge.mjs:851-855). A raw V8 stack trace is in no such vocabulary, and every
// programmatic starter in this repository spawns the bridge under `stdio: 'ignore'`,
// which discards it entirely. The caller is then unable to distinguish "the bridge
// failed to bind because something else owns the port" from "the bridge started fine" —
// in a component whose whole job is containment.
//
// THE DISCRIMINATOR IS THE HOUSE FORMAT, NOT THE EXIT CODE. An uncaught throw already
// exits 1 and already contains the string `EADDRINUSE`, so asserting either alone would
// be satisfied by the unfixed bridge and this arm would be vacuous. What changes is that
// the failure is REPORTED as a refusal — named code, host and port, on one greppable
// line — and that the process leaves by a deliberate `exit(1)` rather than by crashing.
// Both halves are asserted below, and the "not a crash" half is what keeps a future
// `catch { process.exit(1) }` with no message from passing.
// ═══════════════════════════════════════════════════════════════════════════════════

describe('INC-N — the bridge refuses LOUDLY when it cannot bind', () => {
  // BAND 7700-7799, owned by this block alone. It consumes 1 port. Bands in this file
  // are 100 wide and MUST NOT OVERLAP.
  const PORT_BIND = 7700;
  let root: string;

  beforeAll(() => { root = mkdtempSync(path.join(tmpdir(), 'bridge-bind-')); });
  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  it('EADDRINUSE is announced in the REFUSING TO START vocabulary, not as a crash', async () => {
    // `node:net` is imported HERE rather than at the top of the file on purpose. The
    // INC-A containment suite pins the line numbers of this file's two host-CLI spawn
    // spans (`inc-a-claude-exec-containment.test.ts` T-A2b, `[92, 1160]`), so a new
    // import line would silently move a security assertion in a file this block does
    // not own. A local dynamic import adds nothing above line 1160.
    const { createServer } = await import('node:net');

    // OCCUPY THE PORT FIRST. A plain TCP listener, not a second bridge: the fault under
    // test is "something else already owns this address", and using a bridge would also
    // drag in token and version machinery that has nothing to do with binding.
    const squatter = createServer(() => { /* accepts nothing; it only holds the port */ });
    await new Promise<void>((resolve) => squatter.listen(PORT_BIND, '127.0.0.1', resolve));

    try {
      // Hoisted, exactly as `spawnBridge` and the INC-J stream-json suite hoist theirs:
      // an inline `CLAUDE_BIN` puts that token inside the spawn's balanced-paren span
      // and makes INC-A's `CLAUDE_ARGV_RE` count this as a THIRD host-CLI spawn in the
      // measurement harness, which would turn T-A2b red for a spawn of `node`.
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        CLAUDE_BRIDGE_PORT: String(PORT_BIND),
        CLAUDE_BRIDGE_TOKEN: TOKEN,
        CLAUDE_BRIDGE_HMAC_KEY: HMAC_KEY,
        CLAUDE_BRIDGE_TOKEN_FILE: path.join(root, 'tok'),
        CLAUDE_BRIDGE_MCP_CONFIG: path.join(root, 'mcp.json'),
        // Never the operator's `~/.claude-bridge`: the TOFU version pin lives there and
        // a stub's version string written into the real pin file takes the live bridge
        // down on its next restart. Measured — see the note at the top of `spawnBridge`.
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'audit-')),
        CLAUDE_BIN: STUB,
      };
      // stderr is PIPED, unlike every other spawn in this file. That is the point: the
      // shipped starters use `stdio: 'ignore'`, so this arm is the only place the
      // bridge's dying words are observable at all.
      const proc = spawn(process.execPath, [BRIDGE], {
        cwd: root, env, stdio: ['ignore', 'ignore', 'pipe'],
      });
      let stderr = '';
      proc.stderr?.setEncoding('utf8');
      proc.stderr?.on('data', (chunk: string) => { stderr += chunk; });

      const code: number | null = await new Promise((resolve) => {
        proc.on('exit', (c) => resolve(c));
        setTimeout(() => resolve(null), 20_000);
      });
      proc.kill('SIGKILL');

      // NON-VACUITY. If the bridge somehow bound anyway, or sat alive, everything below
      // would be asserting about a fault that never occurred.
      expect(
        code,
        `the bridge did not exit while ${PORT_BIND} was held by another listener — the `
        + 'bind fault under test never happened, so this arm proves nothing',
      ).toBe(1);

      // THE DISCRIMINATOR. Present only once the `'error'` handler exists; an uncaught
      // emitter error prints a V8 stack instead and leaves this absent.
      expect(
        stderr,
        'a bind failure did not announce itself in the bridge\'s own refusal vocabulary. '
        + 'Under `stdio: \'ignore\'` — which is how every starter in this repository runs '
        + 'it — this failure is indistinguishable from a healthy start.',
      ).toContain('claude-bridge: REFUSING TO START');

      // DISTINGUISHABLE, not merely loud: which fault, and at which address. An operator
      // reading the launchd log must be able to tell a port collision from a permission
      // denial without attaching a debugger.
      expect(stderr).toContain('EADDRINUSE');
      expect(stderr).toContain(String(PORT_BIND));

      // AND HANDLED, NOT CRASHED. Node prints this banner when an EventEmitter emits
      // `'error'` with nothing listening; its absence is what proves a handler ran
      // rather than the process having been killed by its own unhandled event.
      expect(
        stderr,
        'the bridge still died from an UNHANDLED error event — the refusal line came '
        + 'from somewhere else, or was added without actually handling the event',
      ).not.toContain("Emitted 'error' event");
    } finally {
      await new Promise<void>((resolve) => squatter.close(() => resolve()));
    }
  }, 60_000);
});

// ═══════════════════════════════════════════════════════════════════════════════════
// READINESS — "THIS BRIDGE, HEALTHY", not "something is listening".
//
// THE HOLE THIS CLOSES. `waitHealthy` used to accept HTTP 401 as ready, reasoning that
// `/health` sits behind the auth gate and some arms start bridges whose freshly minted
// token the helper cannot know, so a 401 at least proves "listening AND routing". The
// consequence: a FOREIGN bridge on a contended port — the operator's own on 7010, a
// leftover from a crashed run, another suite — answers 401 to an unauthenticated probe
// just as readily. The arm then proceeded to send its requests to somebody else's
// process and assert on the answers. Combined with the missing `server.on('error')`
// (fixed this incident), the failure was doubly invisible: our bridge died of an
// unhandled EADDRINUSE with its stack discarded by `stdio: 'ignore'`, while the squatter
// answered the readiness probe on its behalf.
//
// THE RULE NOW: 200 AND `{ok:true}` UNDER THE BEARER THIS ARM'S BRIDGE ACTUALLY HOLDS.
// That is an identity assertion, not just a liveness one — only a process holding this
// arm's token can produce it, so a foreign bridge 401s and correctly fails to satisfy
// readiness. It also asserts the body, so a 200 from some other service that happens to
// occupy the port is not mistaken for a bridge.
//
// NO ARM NEEDED AN EXEMPTION, which was checked rather than assumed:
//   * every bridge started through `spawnBridge` is pinned to `TOKEN` (`:213`), the
//     default here;
//   * the ONE mint-path caller — the token-persistence suite — writes its bearer to a
//     `tokenFile` the arm itself reads two lines later (`:1055`), so it passes
//     `{ tokenFile }` and this helper reads the same file. Before the file exists the
//     probe falls back to `TOKEN`, gets a 401, and simply keeps waiting;
//   * the F-5 symlink arm, the one case where the token is genuinely unreadable by
//     design (`O_NOFOLLOW` makes the write fail), never calls this helper at all — it
//     sleeps and asserts the bridge DIED.
// So the 401 acceptance was load-bearing for nothing, and no opt-out is granted. If a
// future arm believes it needs one, the burden is to show the token is unknowable AND
// that the port cannot be contended — not to loosen this back.
//
// AND THE CHILD MUST STILL BE ALIVE. `spawnBridge` registers every child it starts
// against its port, so this can fail FAST and accurately when our own process exited
// instead of waiting 30s to report a generic timeout — which is exactly the case where
// something else on the port would otherwise have answered for it.
// ═══════════════════════════════════════════════════════════════════════════════════

const SPAWNED_BRIDGES = new Map<number, ChildProcess>();

/** Records a spawned bridge so readiness can tell OUR process from a squatter. */
function registerBridge(port: number, child: ChildProcess): ChildProcess {
  SPAWNED_BRIDGES.set(port, child);
  return child;
}

/** The bearer a mint-path bridge wrote, or `undefined` while it has not written yet. */
function readMintedToken(file: string | undefined): string | undefined {
  if (!file) return undefined;
  try {
    const t = readFileSync(file, 'utf8').trim();
    return t === '' ? undefined : t;
  } catch { return undefined; }
}

async function assertBridgeReady(port: number, opts: ReadinessOpts = {}): Promise<void> {
  const deadline = Date.now() + 30_000;
  let last = 'never answered';
  /**
   * A READINESS FAILURE MUST NOT LEAK THE CHILD.
   *
   * Several helpers spawn a bridge, `await` readiness, and only then return the handle
   * their caller kills in a `finally`. Throwing from here therefore strands a live
   * bridge holding a port — and the next run, whose ports start from the same fixed
   * band, then fails to bind. Measured exactly once while this helper was being written:
   * one arm threw, its bridge survived, and the following run failed two unrelated arms
   * on a port collision. A diagnostic that poisons the next run is not a diagnostic.
   */
  const giveUp = (why: string): never => {
    const c = opts.proc ?? SPAWNED_BRIDGES.get(port);
    if (c) { try { c.kill('SIGKILL'); } catch { /* already gone */ } }
    SPAWNED_BRIDGES.delete(port);
    throw new Error(why);
  };
  while (Date.now() < deadline) {
    const child = opts.proc ?? SPAWNED_BRIDGES.get(port);
    if (child && child.exitCode !== null) {
      giveUp(
        `the bridge spawned for 127.0.0.1:${port} EXITED (code ${child.exitCode}) before it `
        + 'became ready, so it never bound. If anything is still answering on that port it '
        + 'belongs to another process — check its stderr for '
        + '"claude-bridge: REFUSING TO START".',
      );
    }
    const token = opts.token ?? readMintedToken(opts.tokenFile) ?? TOKEN;
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`, {
        headers: { authorization: `Bearer ${token}` },
      });
      last = `HTTP ${res.status}`;
      if (res.status === 200 && ((await res.json()) as { ok?: boolean }).ok === true) return;
    } catch { last = 'not listening'; }
    await sleep(200);
  }
  return giveUp(
    `bridge on 127.0.0.1:${port} never became healthy (last: ${last}). A 401 here means `
    + 'something IS listening but does not hold this arm\'s token — i.e. it is not our '
    + 'bridge. Readiness deliberately does not accept that.',
  );
}

describe('INC-N — readiness proves identity, not just that a socket answered', () => {
  // BAND 7800-7899, owned by this block alone. It consumes 2 ports. Bands in this file
  // are 100 wide and MUST NOT OVERLAP.
  let nextPort = 7800;
  let root: string;
  const FOREIGN_TOKEN = 'a-token-this-suite-does-not-hold';

  beforeAll(() => { root = mkdtempSync(path.join(tmpdir(), 'bridge-ready-')); });
  afterAll(() => { rmSync(root, { recursive: true, force: true }); });

  /** A perfectly healthy bridge that is simply SOMEBODY ELSE'S — different bearer. */
  function spawnForeignBridge(port: number): ChildProcess {
    return spawnBridge({
      script: BRIDGE,
      port,
      cwd: root,
      tokenFile: path.join(root, `foreign-tok-${port}`),
      extraEnv: {
        CLAUDE_BRIDGE_TOKEN: FOREIGN_TOKEN,
        CLAUDE_BIN: STUB,
        CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')),
      },
    });
  }

  it('a FOREIGN bridge on the port does not satisfy readiness', async () => {
    const port = nextPort++;
    const foreign = spawnForeignBridge(port);
    try {
      // It really is up and really does answer — under ITS token. Without this the arm
      // could pass merely because nothing ever listened.
      await waitHealthy(port, { token: FOREIGN_TOKEN, proc: foreign });
      expect((await fetch(`http://127.0.0.1:${port}/health`)).status,
        'an unauthenticated probe no longer gets 401 — the premise of this arm is gone').toBe(401);

      // THE ASSERTION. `waitHealthy` with THIS suite's token must NOT report ready.
      // Raced against a short sentinel rather than waited out: the old helper returned
      // on the foreign 401 in well under 200ms, so "still not ready after 2s" is the
      // discriminator and costs two seconds instead of the full 30s deadline.
      const ready = waitHealthy(port).then(() => 'ready' as const);
      ready.catch(() => { /* it will reject at the deadline; nobody is waiting by then */ });
      const outcome = await Promise.race([
        ready,
        sleep(2_000).then(() => 'still-waiting' as const),
      ]);
      expect(
        outcome,
        'readiness was satisfied by a bridge holding a DIFFERENT token. A test can then '
        + 'bind nothing, probe a contended port, get somebody else\'s 401, and run its '
        + 'whole arm against the wrong process.',
      ).toBe('still-waiting');
    } finally { foreign.kill('SIGKILL'); }
  }, 60_000);

  it('when OUR bridge loses the port, readiness fails fast and names the exit', async () => {
    const port = nextPort++;
    const foreign = spawnForeignBridge(port);
    try {
      await waitHealthy(port, { token: FOREIGN_TOKEN, proc: foreign });

      // Now start OUR bridge onto the same port. It cannot bind, so it refuses and exits
      // (INC-N's `server.on('error')`), while the foreign one keeps answering — the exact
      // shape that made this hole invisible.
      const ours = spawnBridge({
        script: BRIDGE,
        port,
        cwd: root,
        tokenFile: path.join(root, `ours-tok-${port}`),
        extraEnv: { CLAUDE_BIN: STUB, CLAUDE_BRIDGE_AUDIT_DIR: mkdtempSync(path.join(root, 'a-')) },
      });
      try {
        await expect(waitHealthy(port)).rejects.toThrow(/EXITED/);
      } finally { ours.kill('SIGKILL'); }
    } finally { foreign.kill('SIGKILL'); }
  }, 60_000);
});
