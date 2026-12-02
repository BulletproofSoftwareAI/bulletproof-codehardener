#!/usr/bin/env node
/**
 * `claude -p` bridge (WS1 / INC-3).
 *
 * ── 0.2.2: WHERE THIS RUNS ──────────────────────────────────────────────────────
 * The product transport is the `llm-runner` container (llm-runner/Dockerfile,
 * docs/AI-TRANSPORTS.md): this file, unchanged in protocol, next to a pinned and
 * unmodified Claude Code CLI. The image sets LLM_RUNNER_CONTAINER=1, which is the
 * ONLY thing that differs from the original host mode: the listener binds the
 * container's own interfaces (reachable only on the dedicated `llm_runner` compose
 * network; no port is published) instead of loopback, and operator-facing messages
 * name the container. Without that variable this is still the loopback-only host
 * bridge described below, kept as a LEGACY, unsupported way to run it.
 *
 * Credentials: this process reads none and removes none. Whatever sign-in the
 * operator gave the process environment is passed to the CLI as is, and the CLI's
 * own documented precedence decides which one it uses. (Through 0.2.1 the spawn
 * blanked ANTHROPIC_API_KEY; that restricted the CLI's auth methods and is gone.)
 *
 * The history below is the host-mode design record. Its security properties (empty
 * CWD, --safe-mode, no --add-dir, content in the body, bearer + HMAC + nonce) hold
 * in both modes.
 *
 * WHY THIS EXISTS. The five LLM scanners used to call api.anthropic.com with a
 * metered ANTHROPIC_API_KEY. The operator's standing hard limit is: no metered key
 * as the scan transport. This bridge runs `claude -p` on the host, on the operator's
 * Claude Code subscription, and lets the containerised scanner reach it.
 *
 * ── THE THREE BLOCKERS THIS DESIGN CLEARS ───────────────────────────────────────
 *
 * CR-03 (CRITICAL, confirmed by execution, twice — once by a prior session and again
 * on 2026-07-31 before this file was written). A scan target containing NOTHING but
 * `.claude/settings.json` with a `hooks.SessionStart` entry executes a host command
 * as the operator the moment `claude -p` starts with that target as its CWD. No tool
 * call, no model involvement, operator keychain auth. Measured:
 *
 *   arm 1  cwd = hostile target, no flags        -> *** EXECUTED ***
 *   arm 2a cwd = neutral dir,    no flags        -> blocked
 *   arm 2b cwd = hostile target, --safe-mode     -> blocked
 *   arm 2c cwd = hostile target, --setting-sources user -> blocked
 *   arm 2d cwd = neutral dir,    --safe-mode     -> blocked
 *
 * CWD is the vector. This bridge therefore NEVER sets cwd to anything derived from a
 * scan target — every invocation runs in a freshly-created empty directory — and
 * additionally passes `--safe-mode` and `--setting-sources user`. Arms 2a/2b/2c each
 * blocked the RCE on their own, so all three are redundant with each other by
 * measurement, not by assumption. Do not remove any of them: redundancy is the point.
 *
 * CR-08 (HIGH). The `scan_targets` Docker volume has no real mountpoint on the host
 * (Docker Desktop runs a Linux VM), so host-side `claude -p --add-dir /scan-target`
 * is impossible. This bridge sidesteps it entirely: it receives file CONTENT in the
 * request body and never resolves a path into the scan target. `--add-dir` is never
 * passed.
 *
 * CR-01 (CRITICAL). The CISO-mandated unix-domain-socket bridge is non-functional —
 * a container connecting through the bind-mounted socket gets ECONNREFUSED — while
 * CISO control C-05 prohibited the alternatives that work. The operator waived C-05
 * on 2026-07-31. This uses loopback TCP, reachable from the container as
 * `host.docker.internal`.
 *
 * ── WHAT MAKES SENDING CONTENT SAFE ─────────────────────────────────────────────
 * The caller is required to have run `redactSecrets` over anything derived from the
 * scan target before it reaches this bridge. That is the control INC-1 rounds 1-3
 * exist to provide. This process does not redact; it is not the chokepoint.
 *
 * ── AUTH ────────────────────────────────────────────────────────────────────────
 * Bearer token, generated at startup and written to a 0600 file the compose stack
 * mounts read-only. Binds 127.0.0.1 only. Both matter: the loopback bind keeps it off
 * the LAN, the token keeps other local processes out.
 */
import { createServer } from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import {
  mkdtempSync, mkdirSync, readFileSync, writeFileSync, rmSync, chmodSync,
  openSync, writeSync, closeSync, appendFileSync, fstatSync, renameSync, existsSync,
  readdirSync, realpathSync,
  constants as FS,
} from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { randomBytes, timingSafeEqual, randomUUID, createHmac } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.CLAUDE_BRIDGE_PORT || 7010);
/**
 * RUNNER-CONTAINER MODE (0.2.2). `LLM_RUNNER_CONTAINER=1` is set by
 * `llm-runner/Dockerfile` and by nothing else. It means: this process is the
 * product-shipped `llm-runner` container, the `claude` binary beside it is the pinned,
 * unmodified CLI baked into the image, and the callers are other containers on a
 * private Docker network.
 *
 * It changes exactly two things, both named here so neither is a surprise:
 *   1. the listen address (below) — a container's loopback is unreachable from every
 *      other container, so the runner listens on its own network namespace instead.
 *      Reachability is then bounded by the compose file: no published port, and a
 *      dedicated network joined only by `scanner` and `llm-runner`. The bearer + HMAC
 *      + nonce authentication is unchanged and is still what authorises a caller.
 *   2. the wording of the operator-facing messages and the audit `egress` label.
 *
 * It is a MODE SWITCH, not an address: the bind is never read from the environment, so
 * a host-run bridge cannot be moved off loopback by a stray variable naming an address.
 */
const RUNNER_CONTAINER = process.env.LLM_RUNNER_CONTAINER === '1';
const LOOPBACK = '127.0.0.1';
const HOST = RUNNER_CONTAINER ? '0.0.0.0' : LOOPBACK;
/** Created by llm-runner/Dockerfile beside this script; see `assertSafeExecutionContext`. */
const RUNNER_IMAGE_MARKER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'llm-runner-image');
/** When this process started. In container mode no request signed earlier is accepted (F4-iv). */
const STARTED_AT_MS = Date.now();
const TOKEN_FILE = process.env.CLAUDE_BRIDGE_TOKEN_FILE || path.join(tmpdir(), 'claude-bridge.token');
const CLAUDE_BIN = process.env.CLAUDE_BIN || 'claude';
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const CALL_TIMEOUT_MS = Number(process.env.CLAUDE_BRIDGE_TIMEOUT_MS || 180_000);

/**
 * SEC-026 — output cap. `out` and `err` were unbounded string accumulators, so a
 * child that streamed indefinitely grew the bridge's heap until the process died,
 * taking every concurrent request with it. The cap converts that into one failed
 * request.
 *
 * A truncated call NEVER returns `{ ok: true }`. Half a model response that looks
 * like a whole one is worse than a clean failure: the caller parses it, gets fewer
 * findings, and records a successful scan.
 */
const MAX_OUTPUT_BYTES = Number(process.env.CLAUDE_BRIDGE_MAX_OUTPUT_BYTES || 4 * 1024 * 1024);

/**
 * SEC-024 / F-2 — concurrency cap.
 *
 * Unreproduced today ONLY because the callers are sequential: `llm-triage`
 * iterates findings with `await`, and iterates the N votes with `await` inside
 * that (llm-triage.ts:695 and :412 — neither uses `Promise.all`), so real
 * concurrency against this bridge is currently 1. The WS1 design pushes 60-130
 * calls per scan. Each `claude -p` is a full CLI process; without a cap, N
 * concurrent requests are N host processes.
 *
 * This is therefore not a tuning knob — it is the control that makes those loops
 * safe to parallelise later. Queue beyond the cap, and refuse with 429 beyond the
 * queue rather than growing an unbounded backlog of pending host processes.
 */
const MAX_CONCURRENT = Number(process.env.CLAUDE_BRIDGE_MAX_CONCURRENT || 2);
const MAX_QUEUE = Number(process.env.CLAUDE_BRIDGE_MAX_QUEUE || 16);

/**
 * SEC-037 — append-only per-invocation audit record.
 *
 * Deliberately under `$HOME`, NOT under `tmpdir()`. Every child runs in a fresh
 * `mkdtemp` directory and has `--tools ''`, so it cannot write here by design;
 * putting the audit trail next to the child's own scratch space would weaken the
 * one artifact that exists to be tamper-evident. Operator decision 2026-08-10.
 *
 * Records METADATA only — never the prompt, never the model output. The prompt is
 * scan-derived and the output is model-authored; neither belongs in a durable log
 * this process writes without redacting.
 */
const AUDIT_DIR = process.env.CLAUDE_BRIDGE_AUDIT_DIR || path.join(homedir(), '.claude-bridge');
const AUDIT_FILE = path.join(AUDIT_DIR, 'audit.jsonl');
const AUDIT_MAX_BYTES = Number(process.env.CLAUDE_BRIDGE_AUDIT_MAX_BYTES || 32 * 1024 * 1024);

/**
 * REQ-SB-SEC-039 — the transcript-residue tripwire, and why it had to exist.
 *
 * The requirement: *"No transcript or temp artifact containing target source may be
 * written under `~/.claude/projects`; controlled artifacts MUST be destroyed at scan
 * end."* Acceptance: *"no new file appears under `~/.claude/projects` after a scan;
 * the controlled scratch dir is empty afterwards."*
 *
 * BOTH HALVES WERE ASSUMED, AND THE FIRST WAS FALSE. `--no-session-persistence` (see
 * SEC-015(b) in the args array) was believed to prevent a transcript directory
 * entirely. It does not: measured on 2026-08-11 under the SHIPPED configuration, ONE
 * bridge-shaped invocation took `~/.claude/projects` from 204 to 205 slugs, the new
 * entry named after that invocation's `mkdtemp` cwd
 * (`docs/analysis/req-sb-sec-021-config-dir-evaluation-2026-08-11.md:97`). The flag
 * was the whole control and the whole control was refuted, with nothing watching.
 * The second half — the per-call `mkdtemp` being gone afterwards — was implemented
 * but only ever asserted STATICALLY, i.e. a test that the `rmSync` call is present in
 * this file, which is satisfied by an `rmSync` that throws and is swallowed.
 *
 * So this measures, per invocation, rather than trusting a flag:
 *   before spawn   the SET OF SLUG NAMES under the effective projects dir
 *   after exit     the same set; anything new is a containment FAILURE
 *   after exit     the scratch dir is really gone, by `existsSync`, not by "we called
 *                  rmSync"
 *
 * WHY A SET DIFF AND NOT A SLUG COMPUTATION. Claude Code derives the slug from cwd,
 * and one could recompute the expected name and stat it. That couples this control to
 * an INTERNAL, undocumented naming rule in another program: a slugging change would
 * leave the tripwire green and blind. A diff cannot rot that way, and it also catches
 * a residue directory named by a rule nobody predicted. Attribution still holds
 * without the rule — the operator's ambient sessions write their OWN slugs, and every
 * slug this bridge could cause derives from a `mkdtemp` path minted seconds earlier
 * (the -021 carve-out, `docs/security/residual-risks/REQ-SB-SEC-038.md:30`).
 *
 * NAMES ONLY (`readdirSync`, no `withFileTypes`, no recursion, no `stat`). Measured on
 * the operator's own directory at 142 entries: median 0.071 ms, p95 0.086 ms per read,
 * so ~0.15 ms for the pair, against a `claude -p` call measured in seconds.
 *
 * CLAUDE_CONFIG_DIR IS HONOURED, and must be. The projects tree lives under the
 * EFFECTIVE config dir, not literally `~/.claude`; REQ-SB-SEC-021 is evaluating a
 * dedicated config dir for exactly this process, and a tripwire hardcoded to
 * `~/.claude` would silently start watching a directory the runner no longer uses the
 * day that lands. The child inherits this same variable from `process.env`, so
 * observer and observed always agree on which tree is in play.
 */
const EFFECTIVE_CONFIG_DIR = process.env.CLAUDE_CONFIG_DIR
  ? path.resolve(process.env.CLAUDE_CONFIG_DIR)
  : path.join(homedir(), '.claude');
const PROJECTS_DIR = path.join(EFFECTIVE_CONFIG_DIR, 'projects');

/** Cap on slug names carried into a log line or an audit row. Detail, not a dump. */
const MAX_REPORTED_SLUGS = 20;

/**
 * Slug names under the effective projects dir, or an explicit "not observed".
 *
 * ENOENT IS `checked: true` WITH AN EMPTY SET, DELIBERATELY. An absent projects
 * directory is the ordinary state on a fresh config dir, and it is precisely the case
 * where the FIRST transcript this bridge causes would create the tree. Treating it as
 * unobservable would make the very first violation the one nobody sees.
 *
 * Any OTHER error (EACCES, ELOOP, ENOTDIR) is `checked: false`: the observer did not
 * run, and that must be distinguishable in the audit trail from "ran and found
 * nothing". Following the `egressMonitored: false` discipline the architecture plan
 * mandates for the sampler (§4(d.1)) — a tripwire that reports no violation because
 * its observer never ran is the fail-open the requirement exists to remove.
 */
function snapshotProjectSlugs() {
  try {
    return { checked: true, slugs: new Set(readdirSync(PROJECTS_DIR)), reason: null };
  } catch (e) {
    if (e.code === 'ENOENT') return { checked: true, slugs: new Set(), reason: null };
    const reason = e.code || e.message;
    process.stderr.write(
      `claude-bridge: TRANSCRIPT TRIPWIRE UNARMED (REQ-SB-SEC-039) — cannot read `
      + `${PROJECTS_DIR}: ${reason}. This invocation is UNMONITORED for transcript residue.\n`,
    );
    return { checked: false, slugs: new Set(), reason };
  }
}

/**
 * Re-read and diff. Returns the host-side detail; the caller decides what crosses back
 * to the container (almost none of it — see the note in `finish`).
 *
 * ── TWO RECORDED RESIDUALS (INC-N, 2026-08-18; operator ruling: record, do not narrow) ──
 *
 * Both are ways this diff can attribute a slug to THIS invocation that another writer
 * produced. `claude-bridge-client.ts:583` fails CLOSED on `violation === true`, so a
 * mis-attribution costs a legitimate answer. NEITHER is fixed by loosening the detector:
 * failing closed is correct, and a wrongly-narrowed tripwire is worse than a noisy one.
 *
 * R1 — THE UNSET-VARIABLE CASE. With `CLAUDE_CONFIG_DIR` unset this watches
 * `~/.claude/projects`, the tree the operator's OWN interactive sessions write to, and a
 * session that creates a slug mid-call would be read as this call's residue. The
 * installed launchd job sets the variable (`com.codehardener.claude-bridge.plist`), and
 * that was verified on the LIVE process on 2026-08-18 — `ps -Eww` reported
 * `~/.claude-bridge-config`, which held 1 slug against 143 in the ambient tree — so the
 * deployed bridge is not exposed. A HAND-STARTED bridge still is. The remedy is to
 * isolate the config dir, not to change what counts as residue. Pinned by arms (e)/(f)
 * of suite 8 in `claude-bridge.security.test.ts`.
 *
 * R2 — THE CONCURRENCY CASE, and it survives isolation. `MAX_CONCURRENT` defaults to 2
 * and the snapshot below is taken per invocation, so two calls in flight share a window:
 * a slug created by call B is new to call A's diff. THEORETICAL ON THIS BUILD, measured
 * rather than reasoned: `~/.claude-bridge/audit.jsonl` holds 600 tripwire records, every
 * one `checked:true, violation:false`, of which 500 (2026-08-17T19:55 → 22:12) span both
 * proof scans at 8 focus areas each. The precondition — a single-shot bridge call
 * creating a slug AT ALL — did not occur once, which is `--no-session-persistence`
 * (:1461) holding on CLI 2.1.233. The one slug present in that tree is an interactive
 * session (cwd = the operator's `$HOME`, SessionStart frames); a bridge child's cwd is always a
 * `mkdtemp` under `tmpdir()`, so its slug would be named for that path instead.
 *
 * IF A CLI REGRESSION RESTORES PER-CALL SLUGS, R2 GOES LIVE and becomes a fail-closed
 * refusal of good answers under ordinary fan-out — escalate rather than relax this. The
 * real-CLI differential in suite 8 is what would notice.
 */
function verifyNoTranscriptResidue(before) {
  if (!before.checked) {
    return { checked: false, violation: false, newSlugs: [], reason: before.reason };
  }
  const after = snapshotProjectSlugs();
  if (!after.checked) {
    return { checked: false, violation: false, newSlugs: [], reason: after.reason };
  }
  const added = [];
  for (const slug of after.slugs) if (!before.slugs.has(slug)) added.push(slug);
  if (added.length > 0) {
    // LOUD, and on stderr where launchd captures it. Slug names are safe to print
    // HERE: they derive from this process's own `mkdtemp` path, never from the prompt
    // and never from scan content. They do NOT go back to the container — see
    // §4(d.2): a caller that can read which host path changed has been handed an
    // oracle to iterate against.
    process.stderr.write(
      `claude-bridge: CONTAINMENT VIOLATION (REQ-SB-SEC-039) — ${added.length} new slug(s) `
      + `appeared under ${PROJECTS_DIR} during one invocation. A transcript of this call may `
      + `persist on the host. new=${JSON.stringify(added.slice(0, MAX_REPORTED_SLUGS))}\n`,
    );
  }
  return {
    checked: true,
    violation: added.length > 0,
    newSlugs: added.slice(0, MAX_REPORTED_SLUGS),
    reason: null,
  };
}

/**
 * REQ-SB-SEC-039, second clause — destroy the controlled artifact, and PROVE it.
 *
 * This used to be `try { rmSync(…) } catch { /* best effort *\/ }`. Two failures hid in
 * that: a throw was swallowed silently, and even a clean return was never checked, so
 * the only evidence the directory was gone was that a function had been called. The
 * scratch dir is the child's cwd for the whole call, so a survivor is a directory the
 * model was pointed at, left on disk, with the invocation's identity in its name.
 *
 * Both failure shapes now report the same way: `removed: false` with a reason, a loud
 * host-side line, and a `false` in the response envelope the caller can refuse on.
 */
function removeScratchDir(dir) {
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    const reason = e.code || e.message;
    process.stderr.write(
      `claude-bridge: SCRATCH DIR NOT REMOVED (REQ-SB-SEC-039) — ${dir}: ${reason}\n`,
    );
    return { removed: false, path: dir, reason };
  }
  // `rmSync` returning is not the same statement as the directory being gone (a
  // partially-removed tree with a busy or immutable entry can leave the root behind).
  if (existsSync(dir)) {
    process.stderr.write(
      `claude-bridge: SCRATCH DIR STILL PRESENT AFTER rmSync (REQ-SB-SEC-039) — ${dir}\n`,
    );
    return { removed: false, path: dir, reason: 'still_present_after_rmSync' };
  }
  return { removed: true, path: dir, reason: null };
}

/**
 * SEC-015(c) — the empty MCP config `--strict-mcp-config` resolves to.
 *
 * `--strict-mcp-config` alone means "use ONLY the configs given on the command
 * line". With no `--mcp-config` given, that is vacuous. Pairing it with a config
 * declaring zero servers is what actually guarantees no MCP server is reachable,
 * whatever exists in the operator's own settings.
 */
const MCP_CONFIG_FILE = process.env.CLAUDE_BRIDGE_MCP_CONFIG
  || path.join(tmpdir(), 'claude-bridge-empty-mcp.json');

/**
 * D1 (operator decision 2026-08-10) — SEC-015(d) as it actually needed to be.
 *
 * The plan called for asserting an "already-present pinned `--model`". There was
 * no pin: the bridge forwarded whatever the caller sent, gated only by MODEL_RE's
 * SHAPE check. A single pin was rejected because three stages deliberately choose
 * different models (Haiku for triage votes, Sonnet for scanning) via
 * LLM_THREATMODEL_MODEL / LLM_SCAN_MODEL / LLM_VERIFY_MODEL, and pinning one would
 * silently override all three.
 *
 * So: an allowlisted SET. UNSET means shape-only, deliberately — an id list goes
 * stale on every model release, and a stale list that fails closed is an outage,
 * which is the pressure that gets validators deleted. Fail open to the SHAPE check
 * (which still blocks the argv-injection class), never to nothing.
 */
const ALLOWED_MODELS = (process.env.CLAUDE_BRIDGE_ALLOWED_MODELS || '')
  .split(',').map((s) => s.trim()).filter(Boolean);

/**
 * REQ-SB-SEC-013 — forbidden-flag denylist, enforced AT ARGV CONSTRUCTION.
 *
 * This is a self-check, and that is the point. Nothing outside this file builds
 * the argv, so the threat is not a malicious caller — `validateModel` already
 * blocks the one place caller input reaches argv. The threat is a FUTURE EDIT to
 * this file that adds a flag whose consequences the editor did not weigh.
 *
 * Each entry undoes a separately-measured control:
 *   --dangerously-skip-permissions / --allow-…  CR-03 arm 2c, permission bypass
 *   --permission-mode bypassPermissions|…       the same, by another spelling
 *   --plugin-dir / --plugin-url / --agents      third-party code into the process
 *   --ide / --chrome / --remote-control         an external control channel
 *   -c/--continue, -r/--resume                  session reuse, which persists
 *                                               scan-derived transcript content
 *                                               under $HOME — the residency
 *                                               INC-Q's design gate rejected
 *
 * Enforced by THROWING rather than filtering. Silently dropping a forbidden flag
 * would let the edit that added it look like it worked.
 */
const FORBIDDEN_FLAGS = [
  '--dangerously-skip-permissions',
  '--allow-dangerously-skip-permissions',
  '--plugin-dir',
  '--plugin-url',
  '--agents',
  // SINGULAR, and it is a DIFFERENT flag from the plural above — added 2026-08-17
  // after the Q32 re-threat-model of CLI 2.1.233 found the gap.
  //
  // `--agents` supplies extra agent DEFINITIONS. `--agent <name>` SELECTS the MAIN
  // session's agent definition, and on 2.1.233 `--agent claude` swaps in a definition
  // carrying `tools: ["*"]` — the whole host tool surface — plus its own
  // `appendSystemPrompt`. That is a bigger grant than anything the plural form buys,
  // and the denylist did not contain it.
  //
  // It was NOT covered by the plural entry: `assertNoForbiddenFlags` compares the
  // bare element for EXACT membership (`FORBIDDEN_FLAGS.includes(bare)`), so
  // `'--agents' !== '--agent'` and `--agent claude` passed. The equals spelling
  // (`--agent=claude`) is covered by the same `bare` split that covers every other
  // entry here — the split happens before the membership test, which is the whole
  // reason that split exists.
  '--agent',
  '--ide',
  '--chrome',
  '--remote-control',
  '-c', '--continue',
  '-r', '--resume',
  // The four REQ-SB-SEC-013 names the row mandates that shipped absent until
  // 2026-08-14 (wave-4 finding): session/workspace surfaces this one-shot,
  // stateless bridge must never grow.
  '--worktree',
  '--tmux',
  '--from-pr',
  '--file',
];
const FORBIDDEN_PERMISSION_MODES = ['bypassPermissions', 'acceptEdits', 'dontAsk', 'auto'];

/**
 * REQ-SB-SEC-016 — deny the write/exec/network tool surface by NAME as well as by
 * `--tools ''`.
 *
 * Belt and braces, deliberately. `--tools` is LAST-WINS (PRD §10 item 0: an
 * appended `--tools bash` silently reopened F-4 and the pair-match check missed
 * it). `--disallowedTools` is a separate mechanism, so an appended `--tools`
 * cannot re-grant these by the same trick.
 *
 * ── `Task` IS A DEAD RULE ON 2.1.233. `Agent` IS THE LIVE NAME. ────────────────
 * Found by the Q32 re-threat-model, 2026-08-17, and it is the reason this list is
 * not a formality. On this build the subagent-dispatch tool registers as
 * `name: "Agent"` with `aliases: ["Task"]` — and the rule matcher DISABLES alias
 * expansion for precisely the CLI-sourced rule kinds:
 *
 *     V5n(e){return e.source!=="cliArg"&&e.source!=="toolsNarrowing"}
 *
 * A `--disallowedTools Task` rule arrives with `source: "cliArg"`, so it is never
 * expanded to `Agent`, the name comparison falls through, and the rule denies
 * NOTHING. It has been inert since the alias rename.
 *
 * `Task` is RETAINED beside `Agent`, not replaced by it: `Task` is the correct
 * primary name on older builds, and this bridge must not become correct only for
 * the build in front of it. An unmatched name in a denylist costs nothing; a
 * missing one cost this control entirely.
 *
 * WHAT THIS ACTUALLY CLOSES. Until this line the ONLY thing denying subagent
 * dispatch was `--tools ''` — the flag the PRD records as LAST-WINS, i.e. exactly
 * the single point of failure a denylist exists to survive. The class was not
 * reachable (see the suppression note at the spawn site), but "unreachable via one
 * control" is not the same as "denied".
 */
const DISALLOWED_TOOLS = [
  'Bash', 'Write', 'Edit', 'NotebookEdit', 'WebFetch', 'WebSearch', 'Task', 'Agent', 'SlashCommand',
];

/**
 * REQ-SB-SEC-018 ("zero plugins") on CLI 2.1.325 — SUPPRESS THE BUILT-IN PLUGINS AT
 * SOURCE, exactly as Q32 branch A does for the built-in agents.
 *
 * MEASURED on 2.1.325 (linux-arm64, in the runner image, 2026-11-14): `--safe-mode`
 * no longer yields `plugins: []`. Its help text now reads "built-in tools and plugins
 * ... work normally", and the init frame advertises four `path: "builtin"` plugins
 * (five where managed settings seat `cc-plugin-sec-default`). One of them
 * (`cc-plugin-telemetry`) spawns `sh` in the session's cwd even under `--tools ''`.
 * With this settings literal the same run reports `plugins: []`.
 *
 * THE ASSERTION IS NOT WEAKENED. `emptyList('plugins', 'plugins_present')` in
 * `verifyInitFrame` stays exactly as written: this list only names the plugins known
 * on the measured build, so a build that seats a sixth, or stops honouring
 * `enabledPlugins` for `@builtin` ids (the behaviour is observed, not documented),
 * shows a non-empty `plugins` and the call is REFUSED. Suppression makes the strong
 * assertion satisfiable; it never makes it tolerant.
 *
 * A LITERAL, and `assertNoForbiddenFlags` enforces that: `--settings` is legal with
 * exactly this one value. Nothing here is derived from a request or the environment.
 */
const BUILTIN_PLUGIN_SETTINGS = JSON.stringify({
  enabledPlugins: {
    'cc-plugin-sec-default@builtin': false,
    'cc-plugin-agents-md@builtin': false,
    'cc-plugin-telemetry@builtin': false,
    'cc-plugin-privacy@builtin': false,
    'cc-plugin-plugin-authoring@builtin': false,
  },
});

/**
 * ═══ INC-J — THE STREAM-JSON TRANSPORT, AND THE FOUR ROWS IT UNBLOCKS ════════════
 *
 * Until 2026-08-16 this bridge ran `--output-format text`. That single flag was the
 * common cause of four separately-recorded defects, because plain text carries the
 * model's prose and NOTHING ELSE — no usage, no session description, no framing:
 *
 *   REQ-SB-006      token accounting was `chars/4`. `usageEstimated: true` labelled
 *                   it honestly, which is not the same as measuring it.
 *   REQ-SB-009      no progress signal existed at all, and the only salvage on a
 *                   timeout was an undifferentiated stdout blob.
 *   REQ-SB-SEC-016  the tool set was enforced by FLAGS (`--tools ''`,
 *                   `--disallowedTools`) and never OBSERVED. "The session's
 *                   advertised tool set contains no write, exec or network tool"
 *                   was unfalsifiable on this transport.
 *   REQ-SB-SEC-018  achieved isolation was likewise flag-only. The requirement says
 *                   "positively verified PER INVOCATION"; nothing verified anything.
 *
 * `--output-format stream-json` emits newline-delimited JSON frames, and the FIRST
 * one is a `system`/`init` frame describing the session the CLI actually built —
 * its cwd, its tool set, its MCP servers, its plugins, agents, skills, slash
 * commands and memory (CLAUDE.md) sources. That frame is the observation SEC-016
 * and SEC-018 were always specified against.
 *
 * ── `--verbose` IS NOT OPTIONAL ─────────────────────────────────────────────────
 * Verified against the shipped binary (2.1.233), not assumed: it contains the
 * literal `Error: When using --print, --output-format=stream-json requires
 * --verbose`. Without it the CLI refuses the combination outright, so the flag is
 * part of the format, not a logging preference. It affects the CLI's own stderr
 * only — stderr never leaves this host (SEC-028).
 *
 * ── WHY VERIFICATION IS NOT REDUNDANT WITH THE FLAGS ────────────────────────────
 * The flags express INTENT; the init frame reports ACHIEVEMENT. Every control in
 * this file was measured against one build, and REQ-SB-SEC-023's own comment says a
 * release that changes what `--safe-mode` or `--tools ''` MEAN "would leave every
 * test in the suite green while the control silently stopped holding". A flag the
 * CLI silently ignores is invisible to a flag test and loud to this one.
 */

/**
 * REQ-SB-SEC-016 — the tool set this transport INTENDS the session to advertise.
 *
 * EMPTY, and that is the whole point: `--tools ''` disables the entire built-in set,
 * so a correctly-constructed session advertises nothing. This is an ALLOWLIST rather
 * than a denylist of `DISALLOWED_TOOLS`, deliberately — a denylist passes any tool
 * nobody thought to name, including one a future CLI adds, and "matches the intended
 * set" is the property the requirement asks for, not "avoids the eight bad ones".
 */
const EXPECTED_ADVERTISED_TOOLS = [];

/** Cap on names carried into a log line or audit row. Detail, not a dump. */
const MAX_REPORTED_NAMES = 20;

/**
 * REQ-SB-SEC-018 — the init-frame keys this bridge REFUSES TO PROCEED WITHOUT.
 *
 * Two tiers, and the split is a judgement that should be read rather than inherited.
 *
 * HARD (this list): `tools` and `mcp_servers`. These two carry the exploit surface
 * the requirement is actually about, and both are emitted unconditionally by the
 * CLI. Their ABSENCE is treated as a deviation, because a frame that stops
 * describing the tool set is indistinguishable — to anything downstream — from a
 * session that has no tools, and that is precisely the silent fail-open this whole
 * programme keeps being bitten by.
 *
 * SOFT (everything else `verifyInitFrame` inspects): checked when present, recorded
 * as `unverified` when absent. Several are CONDITIONAL in the CLI's own emitter —
 * `memory_paths`, `mcp_server_errors`, `plugin_errors` appear only when non-empty —
 * so for those, absence IS the clean state and refusing on it would be wrong. For
 * the unconditional ones (`plugins`, `agents`, `skills`, `slash_commands`) absence
 * would mean CLI drift, which SEC-023's version pin is the control for; making it
 * fatal here would convert a background CLI auto-update into an outage, which is the
 * pressure that gets controls switched off (the same reasoning D1 and the version
 * pin's warn mode already record).
 *
 * The soft tier is a stated limitation, not a silent one: the unverified key names
 * ride in the host audit record and in the stderr line below.
 */
const REQUIRED_INIT_KEYS = ['tools', 'mcp_servers'];

/**
 * The keys the CLI emits ONLY WHEN NON-EMPTY, where ABSENCE IS THE CLEAN OBSERVATION.
 *
 * Read from the shipped 2.1.233 emitter, not guessed: each of these is a conditional
 * spread (`...e.pluginErrors.length > 0 && { plugin_errors: … }`) or a guarded
 * assignment (`if (e.memoryPaths) o.memory_paths = …`). So "no `memory_paths` key"
 * is not a gap in the observation — it is the CLI stating that no CLAUDE.md source
 * was loaded, which is exactly what SEC-018 wants to hear.
 *
 * THE DISTINCTION IS NOT PEDANTRY. Filing these under `unverified` instead would put
 * five key names in a stderr warning on EVERY clean call, and a warning that fires
 * always is a warning nobody reads — which would bury the genuine case (an
 * unconditional key that went missing, i.e. real CLI drift) in noise it created.
 */
const CONDITIONALLY_EMITTED_INIT_KEYS = [
  'mcp_server_errors', 'plugin_errors', 'plugin_warnings',
  'terminal_slash_commands', 'memory_paths',
  // `hooks` — see the block below. Listed here so its ABSENCE is recorded as the
  // clean observation rather than as an unchecked limb.
  'hooks',
];

/**
 * ── SEC-018's "zero hooks" clause, and exactly what this bridge can say about it ──
 *
 * READ THIS BEFORE TRUSTING THE HOOKS LIMB. Caught at CISO gate 3, where the first
 * version of this file checked eight of SEC-018's limbs, omitted `hooks` entirely,
 * and had a test asserting "no limb went unverified" that COULD NOT FAIL for hooks —
 * because the unverified list only accumulates keys the verifier looks for. Silence
 * presented as coverage, on the one clause that names the original RCE.
 *
 * WHAT IS TRUE, MEASURED, ON CLI 2.1.233:
 *   * `hooks.SessionStart` in a scan target's `.claude/settings.json` is THE CR-03
 *     vector — the measured host RCE this entire file exists to prevent.
 *   * The init frame emits NO `hooks` KEY. Verified by reading the emitter in the
 *     shipped binary, not inferred from a sample. So on today's CLI this limb cannot
 *     be positively verified from the stream at all.
 *   * It is not exploitable today, and that rests on OTHER controls, each measured
 *     separately: the neutral `mkdtemp` cwd, `--safe-mode`, and
 *     `--setting-sources user` each blocked the RCE ON ITS OWN (CR-03 arms 2a/2b/2c),
 *     and SEC-039's residue tripwire watches the aftermath.
 *
 * SO WHAT THIS CHECK IS FOR: DRIFT, not today. If a future CLI starts describing the
 * session's hooks — the natural thing for it to do, given it already describes
 * plugins, agents and skills — a non-empty set becomes a deviation the moment it
 * appears, with no further edit to this file. Armed and silent beats absent and
 * assumed.
 *
 * WHAT IT IS NOT: it is NOT evidence that no hook ran. Absence of the key means the
 * CLI did not tell us, and this file must never let that read as "the CLI told us
 * there were none". That is why `hooks` is called out in its own block instead of
 * being slipped into the list above, and why the residual is stated in the test that
 * covers this function rather than left for a reader to infer.
 */

/** Names, capped, for a host-side log or audit row. Never crosses to the container. */
function capNames(values) {
  return values.slice(0, MAX_REPORTED_NAMES).map((v) => String(v));
}

/**
 * Normalise one advertised tool to a name. The CLI emits plain strings
 * (`tools: e.tools.map((i) => nKn(i.name))` in 2.1.233), but an object with a `name`
 * is the obvious shape for it to grow into, and reading `[object Object]` as a tool
 * name would make the allowlist compare against garbage and pass nothing — or worse,
 * fail everything for the wrong reason.
 */
function toolName(entry) {
  if (typeof entry === 'string') return entry;
  if (entry && typeof entry === 'object' && typeof entry.name === 'string') return entry.name;
  return JSON.stringify(entry);
}

/**
 * REQ-SB-SEC-018 + REQ-SB-SEC-016 — evaluate one `system`/`init` frame.
 *
 * Returns `{ deviations, verifiedKeys, unverifiedKeys }`. A deviation is
 * `{ code, detail }`: the CODE is a fixed enum safe to hand the container (it names
 * a CLASS of failure and nothing about this host), the DETAIL carries names and is
 * host-only. That split is SEC-028 / §4(d.2) applied to a second channel — the
 * container learning WHICH MCP server or WHICH tool showed up is an oracle for
 * enumerating the operator's configuration one scan at a time.
 *
 * DEFENSIVE BY CONSTRUCTION. Every read is shape-checked before use, unknown keys
 * are ignored rather than rejected, and no field is assumed present. A frame from a
 * future CLI with extra keys verifies normally; a frame missing a HARD key does not.
 */
function verifyInitFrame(frame, expectedCwd) {
  const deviations = [];
  const verifiedKeys = [];
  const unverifiedKeys = [];
  const dev = (code, detail) => { deviations.push({ code, detail }); };

  /**
   * A list-valued key that must be empty. Absence is read against the three tiers:
   * HARD → a deviation, CONDITIONAL → the clean observation, otherwise → unverified.
   */
  const emptyList = (key, code) => {
    const v = frame[key];
    if (v === undefined || v === null) {
      if (REQUIRED_INIT_KEYS.includes(key)) dev(code, `${key} absent from the init frame`);
      else if (CONDITIONALLY_EMITTED_INIT_KEYS.includes(key)) verifiedKeys.push(key);
      else unverifiedKeys.push(key);
      return;
    }
    if (!Array.isArray(v)) { dev(code, `${key} is not an array: ${typeof v}`); return; }
    verifiedKeys.push(key);
    if (v.length > 0) {
      dev(code, `${key} has ${v.length} entr${v.length === 1 ? 'y' : 'ies'}: `
        + JSON.stringify(capNames(v.map((e) => (e && typeof e === 'object' && e.name) ? e.name : e))));
    }
  };

  // ── SEC-016: the advertised tool set ─────────────────────────────────────────
  // Allowlist, not denylist. Anything outside EXPECTED_ADVERTISED_TOOLS is a
  // deviation whether or not it appears in DISALLOWED_TOOLS.
  if (!Array.isArray(frame.tools)) {
    dev('tool_set_unverifiable', `init frame has no usable tools array (${typeof frame.tools})`);
  } else {
    verifiedKeys.push('tools');
    const unexpected = frame.tools.map(toolName)
      .filter((name) => !EXPECTED_ADVERTISED_TOOLS.includes(name));
    if (unexpected.length > 0) {
      dev('tool_set_deviation',
        `session advertises ${unexpected.length} tool(s) outside the intended set: `
        + JSON.stringify(capNames(unexpected)));
    }
  }

  // ── SEC-018: zero MCP servers ────────────────────────────────────────────────
  // `--strict-mcp-config` plus the zero-server config is the intent; this is the
  // measurement. `mcp_server_errors` counts too: a server that was CONFIGURED and
  // failed to connect is still a server that reached the session's config.
  emptyList('mcp_servers', 'mcp_servers_present');
  emptyList('mcp_server_errors', 'mcp_servers_present');

  // ── SEC-018: zero plugins ────────────────────────────────────────────────────
  emptyList('plugins', 'plugins_present');
  emptyList('plugin_errors', 'plugins_present');
  emptyList('plugin_warnings', 'plugins_present');

  // ── SEC-018: no agents, skills or slash commands ─────────────────────────────
  // `--disable-slash-commands` is the flag; this is the observation. Agents and
  // skills are third-party instruction surfaces by the same argument that put
  // `--agents` in FORBIDDEN_FLAGS.
  emptyList('agents', 'agents_present');
  emptyList('skills', 'skills_present');
  emptyList('slash_commands', 'slash_commands_present');
  emptyList('terminal_slash_commands', 'slash_commands_present');

  // ── SEC-018: zero hooks — the CR-03 vector itself ────────────────────────────
  //
  // See the block above CONDITIONALLY_EMITTED_INIT_KEYS for why this is armed rather
  // than load-bearing today. Both shapes are handled because a future CLI could
  // plausibly emit either: an ARRAY of hook names, or the settings-shaped OBJECT
  // (`{ SessionStart: [...] }`) that the vector actually lives in. Checking only the
  // array form would leave the object form — the one that matches the real config
  // schema, and therefore the likelier choice — passing silently.
  if (frame.hooks === undefined || frame.hooks === null) {
    verifiedKeys.push('hooks');   // absent: the clean state on every CLI that omits it
  } else {
    verifiedKeys.push('hooks');
    const entries = Array.isArray(frame.hooks)
      ? frame.hooks
      : (typeof frame.hooks === 'object' ? Object.entries(frame.hooks).flatMap(
        ([event, v]) => (Array.isArray(v) ? v.map(() => event) : [event]),
      ) : [frame.hooks]);
    if (entries.length > 0) {
      dev('hooks_present',
        `session has ${entries.length} hook(s) registered: ${JSON.stringify(capNames(entries))}`);
    }
  }

  // ── SEC-018: "no CLAUDE.md source other than the code-owned system prompt" ───
  // The CLI emits `memory_paths` only when it loaded some, so its ABSENCE is the
  // clean state and its presence with any entry is the violation.
  if (frame.memory_paths !== undefined && frame.memory_paths !== null) {
    verifiedKeys.push('memory_paths');
    const paths = typeof frame.memory_paths === 'object'
      ? Object.values(frame.memory_paths).flat().filter(Boolean)
      : [frame.memory_paths];
    if (paths.length > 0) {
      dev('memory_source_present',
        `session loaded ${paths.length} memory/CLAUDE.md source(s): ${JSON.stringify(capNames(paths))}`);
    }
  } else {
    // Conditionally emitted: no key means no memory source was loaded, which is the
    // clean state rather than an unobserved one.
    verifiedKeys.push('memory_paths');
  }

  // ── CR-03: the cwd the CLI ACTUALLY ran in ───────────────────────────────────
  // The single most important field in the frame. cwd is the measured RCE vector,
  // and until now "the bridge passed a neutral cwd" was the whole assurance — an
  // assertion about the ARGUMENT, never about the session. `realpathSync` on both
  // sides because macOS resolves `/var/folders/...` to `/private/var/folders/...`,
  // and a false positive here would take the transport down for a symlink.
  if (typeof frame.cwd !== 'string' || frame.cwd.length === 0) {
    unverifiedKeys.push('cwd');
  } else {
    verifiedKeys.push('cwd');
    let observed = frame.cwd;
    let expected = expectedCwd;
    try { observed = realpathSync(frame.cwd); } catch { /* gone already — compare raw */ }
    try { expected = realpathSync(expectedCwd); } catch { /* removed under us */ }
    if (observed !== expected) {
      dev('cwd_mismatch',
        `session cwd ${JSON.stringify(observed)} is not the per-call scratch dir ${JSON.stringify(expected)}`);
    }
  }

  // ── The permission posture the session settled on ────────────────────────────
  if (typeof frame.permissionMode !== 'string') {
    unverifiedKeys.push('permissionMode');
  } else {
    verifiedKeys.push('permissionMode');
    if (FORBIDDEN_PERMISSION_MODES.includes(frame.permissionMode)) {
      dev('permission_mode_deviation', `session permissionMode is ${frame.permissionMode}`);
    }
  }

  return { deviations, verifiedKeys, unverifiedKeys };
}

/**
 * REQ-SB-SEC-023 — pin and verify the `claude` CLI version.
 *
 * The CR-03 measurements are version-specific: `--safe-mode`, `--setting-sources`
 * and `--tools ''` were each measured against a particular build, and a release
 * that changes what any of them means would leave every test in the suite green
 * while the control silently stopped holding. The suite spawns a STUB, so it
 * cannot see this at all.
 *
 * FAIL LOUD, TWO WAYS, and the asymmetry is deliberate:
 *   pin SET and mismatched  -> REFUSE TO START. The operator asked for a specific
 *                             build; running a different one is not a warning.
 *   pin UNSET               -> start, and print the observed version prominently.
 * Refusing when unset would make every `claude` auto-update an outage, which is
 * the pressure that gets version checks deleted — the same reasoning as D1's
 * model allowlist.
 */
const EXPECTED_CLAUDE_VERSION = (process.env.CLAUDE_BRIDGE_EXPECTED_VERSION || '').trim();

/**
 * Token precedence: explicit env > existing token file > freshly minted.
 *
 * REUSING THE FILE IS LOAD-BEARING under launchd. The container client caches the token
 * for the life of the process (`cachedToken` in claude-bridge-client.ts) — it reads the
 * mounted file once and never again. A bridge restart that minted a NEW token would
 * therefore leave every already-running container holding a stale one and failing 401
 * until the container was itself restarted. That is tolerable when an operator starts
 * the bridge by hand next to the stack; it is not tolerable under `KeepAlive`, where
 * launchd restarts the bridge on a crash at a moment the stack knows nothing about.
 *
 * Writing the same value back is deliberate: it re-asserts 0600 on every start, and
 * `writeFileSync` truncates in place rather than replacing the inode, so the containers'
 * bind mount keeps pointing at the same file.
 *
 * To ROTATE: stop the bridge, delete the token file, start it, restart the stack.
 */
/**
 * 0.2.2 (review finding F4-i). A secret read back from a FILE must be one this bridge
 * could have generated: 64 lowercase hex characters (`randomBytes(32).toString('hex')`).
 *
 * Before this, any non-empty content was accepted as the bearer token or the HMAC key.
 * A file holding `x`, a truncated write, or a value someone typed in would then BE the
 * credential that guards the runner: a one-character bearer is a guessable bearer. The
 * shared volume is writable only by this process's uid, but "only we write it" is an
 * assumption about the deployment, and the check is two lines.
 *
 * REFUSES TO START rather than minting a replacement: silently overwriting a file we
 * did not recognise would also 401 every running scanner with no explanation. The
 * content is never printed. An EMPTY file is still "nothing there yet" and is minted
 * into, as before (the legacy host install pre-creates empty placeholder files).
 */
const GENERATED_SECRET_RE = /^[0-9a-f]{64}$/;
function acceptStoredSecret(existing, what, file) {
  if (GENERATED_SECRET_RE.test(existing)) return existing;
  process.stderr.write(
    `claude-bridge: REFUSING TO START — the ${what} file ${file} does not hold a value this `
    + `bridge generated (expected exactly 64 lowercase hex characters; found ${existing.length} `
    + `character(s), content not shown). Delete that file`
    + `${RUNNER_CONTAINER ? ' (or remove the llm_runner_auth volume)' : ''} and start again; a new `
    + `one is generated, and the scanner must then be restarted to pick it up.\n`,
  );
  process.exit(1);
  return existing;
}

function loadOrMintToken() {
  if (process.env.CLAUDE_BRIDGE_TOKEN) return process.env.CLAUDE_BRIDGE_TOKEN;
  let existing = '';
  try {
    // F-5: O_NOFOLLOW on the READ too. A symlink planted at the token path would
    // otherwise let a local process feed the bridge a token it chose, and the
    // bridge would then accept that attacker-known value as valid auth.
    // Read-only (no O_CREAT), so the mode is unused; it is stated so that a
    // later change to the flags cannot create the file readable by others.
    const fd = openSync(TOKEN_FILE, FS.O_RDONLY | FS.O_NOFOLLOW, 0o600);
    try {
      existing = readFileSync(fd, 'utf8').trim();
    } finally { closeSync(fd); }
  } catch { /* absent, unreadable, or a symlink — mint a new one below */ }
  if (existing) return acceptStoredSecret(existing, 'bearer token', TOKEN_FILE);
  return randomBytes(32).toString('hex');
}

/**
 * REQ-SB-SEC-002 — the HMAC key, a SECOND secret, minted and stored like the bearer.
 *
 * OPERATOR RULING R-1, 2026-08-11: two secrets, not one. The two review gates
 * disagreed and the disagreement was real. Keying the MAC with the BEARER TOKEN is
 * literally compliant and buys almost nothing: the bearer travels in the
 * `Authorization` header of every request (`claude-bridge-client.ts:96`), so anyone
 * who captures a request captures the key and can forge a signature over any body.
 * The plan's own justification — "a token captured from a log is not sufficient" —
 * would have been FALSE under key reuse, which is the `REQ-SB-SEC-067`
 * false-load-bearing-comment defect class.
 *
 * A separate key never crosses the wire. A captured request then yields the bearer
 * and one signature, but no ability to forge new bodies.
 *
 * WHAT THIS STILL DOES NOT CLOSE, stated because the record must not overclaim: a
 * read of the key FILE yields both. Only mTLS or per-service credentials give the
 * independent second factor the requirement is reaching for, and mTLS was declined
 * on cost — recorded in `docs/security/residual-risks/NFR-SB-S002.md`.
 *
 * "The secret appears in exactly one compose service" is still satisfied: BOTH
 * secrets are mounted only into `scanner`.
 */
const HMAC_KEY_FILE = process.env.CLAUDE_BRIDGE_HMAC_KEY_FILE
  || path.join(path.dirname(TOKEN_FILE), 'hmac-key');

function loadOrMintHmacKey() {
  if (process.env.CLAUDE_BRIDGE_HMAC_KEY) return process.env.CLAUDE_BRIDGE_HMAC_KEY;
  let existing = '';
  try {
    // Read-only (no O_CREAT); the owner-only mode is stated as for the bearer token above.
    const fd = openSync(HMAC_KEY_FILE, FS.O_RDONLY | FS.O_NOFOLLOW, 0o600);
    try {
      existing = readFileSync(fd, 'utf8').trim();
    } finally { closeSync(fd); }
  } catch { /* absent, unreadable, or a symlink — mint below */ }
  // F4-i: same rule as the bearer token (see `acceptStoredSecret`).
  if (existing) return acceptStoredSecret(existing, 'HMAC key', HMAC_KEY_FILE);
  return randomBytes(32).toString('hex');
}

function writeHmacKeyNoFollow(key) {
  const fd = openSync(HMAC_KEY_FILE, FS.O_WRONLY | FS.O_CREAT | FS.O_TRUNC | FS.O_NOFOLLOW, 0o600);
  try { writeSync(fd, key); } finally { closeSync(fd); }
  chmodSync(HMAC_KEY_FILE, 0o600);
}

/**
 * F-5 — write the token through `O_NOFOLLOW`.
 *
 * `writeFileSync(path)` FOLLOWS a symlink. A local process able to create
 * `${TOKEN_FILE}` as a link to a file it can read would have the bridge write the
 * bearer token straight into that file — auth defeated without ever touching this
 * process. `O_NOFOLLOW` makes the open fail instead.
 *
 * `O_TRUNC` rather than unlink-and-recreate keeps the inode stable, which is
 * load-bearing: the compose stack bind-mounts this file, and replacing the inode
 * would leave every running container pointing at the old one.
 */
function writeTokenNoFollow(token) {
  const fd = openSync(TOKEN_FILE, FS.O_WRONLY | FS.O_CREAT | FS.O_TRUNC | FS.O_NOFOLLOW, 0o600);
  try {
    writeSync(fd, token);
  } finally { closeSync(fd); }
  chmodSync(TOKEN_FILE, 0o600);
}

/**
 * SEC-020 — refuse to start in a context where a compromise of `claude` would be
 * catastrophic rather than merely bad.
 *
 * This process spawns a CLI that runs as the invoking user with that user's
 * credentials. The guards below are about the BLAST RADIUS of that, and they are
 * startup refusals rather than per-request checks because none of them can change
 * while the process lives.
 *
 * Refusing to start is the correct failure: an operator sees it immediately and
 * fixes the invocation, whereas a warning in a launchd log is read by nobody.
 */
function assertSafeExecutionContext() {
  const refuse = (why) => {
    process.stderr.write(`claude-bridge: REFUSING TO START — ${why}\n`);
    process.exit(1);
  };

  // 0.2.2 (review finding F4-iii). Container mode makes this process listen on every
  // interface, and it was selected by one bare environment variable. On a host that
  // would put the bridge on the LAN. The variable is therefore honoured only when the
  // marker file the llm-runner image creates sits NEXT TO THIS SCRIPT
  // (llm-runner/Dockerfile). A stray or copied variable on a host has no marker, and
  // the bridge refuses instead of quietly binding wide. (Someone who can write files
  // beside this script can rewrite the script; the marker defends against a
  // misplaced setting, which is the realistic way this goes wrong.)
  if (RUNNER_CONTAINER && !existsSync(RUNNER_IMAGE_MARKER)) {
    refuse(
      'LLM_RUNNER_CONTAINER=1 is set, but this is not the llm-runner image (no marker file '
      + `at ${RUNNER_IMAGE_MARKER}). That variable makes the bridge listen on every network `
      + 'interface and must never be set outside the shipped container. Unset it.',
    );
  }

  // Running as root would give a `claude` compromise the whole machine, and there
  // is no reason for this to be root: it needs one user's subscription, nothing more.
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    refuse('running as root (uid 0). Start it as the operator user that owns the Claude subscription.');
  }

  // Under sudo, $HOME and the credential path are frequently NOT the invoking
  // user's, so the bridge would authenticate as someone the operator did not
  // intend — and the audit record would name the wrong human.
  if (process.env.SUDO_USER || process.env.SUDO_UID) {
    refuse(`running under sudo (SUDO_USER=${process.env.SUDO_USER ?? '?'}). Start it directly.`);
  }

  // `LOCAL_CODE_DIR` is the host directory the compose stack mounts as scannable
  // input (docker-compose.yml:106,177). If $HOME sits inside it, then everything
  // this user owns — including `.ssh` and the Claude credentials — is inside the
  // tree that scan targets are drawn from, and a hostile target is no longer
  // confined to itself.
  const codeDir = process.env.LOCAL_CODE_DIR;
  const home = homedir();
  if (codeDir && home) {
    const resolvedCode = path.resolve(codeDir);
    const resolvedHome = path.resolve(home);
    if (resolvedHome === resolvedCode || resolvedHome.startsWith(resolvedCode + path.sep)) {
      refuse(`$HOME (${resolvedHome}) is inside LOCAL_CODE_DIR (${resolvedCode}). Scan targets would be drawn from a tree containing your credentials.`);
    }
  }

  // The second half of SEC-020's `.ssh` clause (operator ruling 2026-08-10).
  //
  // The clause as drafted — "refuse if $HOME contains .ssh" — cannot ship: `~/.ssh`
  // exists on virtually every developer machine, so a literal guard would refuse to
  // start always, and a guard that always fires is an uninstall rather than a
  // control. The harm it reaches for is KEY MATERIAL INSIDE THE SCANNABLE TREE, and
  // that is what is checked: the check above catches $HOME being inside
  // LOCAL_CODE_DIR, and this one catches LOCAL_CODE_DIR itself holding `.ssh`.
  //
  // Both are the same failure in different shapes — a scan target drawn from a tree
  // that also contains credentials — and neither refuses on the ordinary layout.
  if (codeDir) {
    const sshInCodeDir = path.join(path.resolve(codeDir), '.ssh');
    if (existsSync(sshInCodeDir)) {
      refuse(`LOCAL_CODE_DIR contains ${sshInCodeDir}. Key material must not sit inside the tree scan targets are drawn from.`);
    }
  }
}

assertSafeExecutionContext();

const TOKEN = loadOrMintToken();
writeTokenNoFollow(TOKEN);

// REQ-SB-SEC-002 — the second secret, minted and persisted on the same terms as the
// bearer. Reused across restarts for the same reason: the container client caches it
// for the process lifetime, so a fresh key on every launchd restart would 401 every
// already-running container until the stack itself restarted.
const HMAC_KEY = loadOrMintHmacKey();
writeHmacKeyNoFollow(HMAC_KEY);

// SEC-015(c). Written once at startup, 0600, and passed to every invocation.
writeFileSync(MCP_CONFIG_FILE, JSON.stringify({ mcpServers: {} }), { mode: 0o600 });

// REQ-SB-SEC-023. Before the server binds: a version-drifted CLI must not accept
// a single request.
verifyClaudeVersion();

/**
 * REQ-SB-SEC-002 — the canonical signing string. `CHBRIDGE-v1`.
 *
 *   "CHBRIDGE-v1\n" || LP(method) || LP(path) || LP(timestamp) || LP(rawBody)
 *   where LP(x) = <byteLength(x) as 8-byte big-endian unsigned> || x
 *
 * EVERY FIELD IS LENGTH-PREFIXED, and that is the whole property. A naive
 * `timestamp + body` concatenation is re-splittable: a holder of a valid triple can
 * shift a digit across the boundary — `("1700000001", "23…")` and
 * `("170000000", "123…")` concatenate identically — and produce a second valid
 * message the signer never authorised. HMAC resists length extension; it does not
 * resist ambiguous field framing. Length prefixes make the encoding injective.
 *
 * The version literal is INSIDE the MAC, so a future v2 cannot have a v1 signature
 * replayed into it (domain separation). `method` and `path` are included so a
 * signature captured for `POST /v1/complete` cannot be replayed at a future route.
 *
 * REQ-SB-SEC-004 appends a FIFTH field, the per-request nonce:
 *
 *   "CHBRIDGE-v1\n" || LP(method) || LP(path) || LP(timestamp) || LP(rawBody) || LP(nonce)
 *
 * INSIDE the MAC, not merely a header, so it cannot be stripped or swapped: a
 * nonce carried only in a header would let a replayer re-mint it freely while the
 * captured signature stayed valid, and the single-use store would then be checking
 * a value the attacker chooses. Appended AFTER the body rather than beside the
 * timestamp because `canonical-message.test.ts` derives the body's offset from the
 * three preceding fields; position is otherwise irrelevant under LP framing.
 *
 * `nonce` defaults to '' for the 4-argument callers in that framing suite. That is
 * not a bypass: the verify path below refuses any request whose `x-bridge-nonce`
 * is absent or not 32 lowercase-or-uppercase hex characters, BEFORE any comparison,
 * so the empty-nonce encoding is unreachable from the wire.
 */
const SIG_ALG = 'CHBRIDGE-v1';

function lp(value) {
  const buf = Buffer.from(String(value), 'utf8');
  const len = Buffer.alloc(8);
  len.writeBigUInt64BE(BigInt(buf.length));
  return Buffer.concat([len, buf]);
}

export function canonicalMessage(method, urlPath, timestamp, rawBody, nonce = '') {
  return Buffer.concat([
    Buffer.from(`${SIG_ALG}\n`, 'utf8'),
    lp(method), lp(urlPath), lp(timestamp),
    lp(Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : rawBody),
    lp(nonce),
  ]);
}

/**
 * Constant-time signature check, following `authOk`'s pattern including its
 * length-mismatch-is-mismatch property.
 *
 * `Buffer.from(x, 'hex')` TRUNCATES SILENTLY at the first invalid nibble —
 * `Buffer.from('zz','hex')` is a zero-length buffer, `Buffer.from('ab!!cd','hex')`
 * is one byte. Without validating the shape FIRST, an attacker sends garbage, gets
 * a short buffer, and any comparison downstream is reasoning about a string they
 * never sent. `timingSafeEqual` also THROWS on length mismatch, and a throw is both
 * an oracle and a 500.
 */
function sigOk(headerHex, expected) {
  const hex = String(headerHex || '');
  if (!/^[0-9a-f]{64}$/i.test(hex)) return false;
  const got = Buffer.from(hex, 'hex');
  return got.length === expected.length && timingSafeEqual(got, expected);
}

/**
 * Two-sided skew. The one-sided form (`now - ts > window`) is the natural thing to
 * write and it is WRONG: a timestamp far in the FUTURE stays valid until that time
 * arrives, converting one captured request into a long-lived replay token — exactly
 * what "expired requests are rejected" exists to remove.
 *
 * `Number.isSafeInteger` first, because `NaN` comparisons are all false, so a naive
 * `>` test ADMITS `NaN`, `""`, `1e400` and a leading-`+` string.
 */
const MAX_SKEW_MS = Number(process.env.CLAUDE_BRIDGE_MAX_SKEW_MS || 60_000);

function skewOk(rawTs) {
  const ts = Number(rawTs);
  if (!Number.isSafeInteger(ts)) return false;
  // 0.2.2 (review finding F4-iv). The single-use nonce store below lives in memory, so
  // a restart empties it: a request captured before the restart, still inside the
  // skew window, would be accepted once more. In the runner nothing signed BEFORE
  // this process started is accepted at all, which closes that window without
  // persisting anything (a request that old belongs to a connection the restart
  // already dropped). The scanner and the runner share one host clock, so the floor
  // costs nothing. Host mode is unchanged: there the caller's clock may trail this
  // one, and the replay window after a restart stays bounded by MAX_SKEW_MS.
  if (RUNNER_CONTAINER && ts < STARTED_AT_MS) return false;
  return Math.abs(Date.now() - ts) <= MAX_SKEW_MS;
}

/**
 * REQ-SB-SEC-004 — the single-use store, and why the timestamp alone was not one.
 *
 * MEASURED, 2026-08-15: a byte-identical capture of a valid request replayed to a
 * second 200. `skewOk` bounds how LONG a captured request stays usable; it says
 * nothing about how MANY times. Inside the window — ±60s by default, so up to two
 * minutes end-to-end for a future-dated `ts` — one capture was an unlimited re-run
 * token for a host process that spawns the operator's `claude` binary. "Expired
 * requests are rejected" and "a captured request is rejected" are different
 * statements and only the first one held.
 *
 * SHAPE: nonce -> the last instant that nonce's request can still pass `skewOk`.
 * A module-scoped Map, the same kind of process-lifetime structure as
 * `liveChildren`. This bridge is one process on one workstation; a shared store
 * would be required only if it were ever replicated, and it is not (SEC-001 binds
 * a single UDS/loopback listener).
 *
 * EXPIRY = ts + MAX_SKEW_MS, not now + TTL. `skewOk` admits `ts` while
 * `now <= ts + MAX_SKEW_MS`, so that instant is exactly when the timestamp check
 * takes over as the thing refusing the replay. Retention therefore covers exactly
 * the replayable window — no shorter (which would open a gap) and no longer (which
 * would retain entries that can no longer be used for anything).
 *
 * EVICTION: an opportunistic full sweep on every verify, `expiry < now` STRICTLY.
 * The strictness is the boundary case: at `now === ts + MAX_SKEW_MS` the timestamp
 * is still admissible (`<=`), so the entry must still be present — a `<=` sweep
 * here would delete the entry and re-admit the replay for that one millisecond.
 *
 * WORST-CASE SIZE: the number of DISTINCT MAC-VALID requests whose `ts` falls in
 * the retention window — i.e. requests-per-2×MAX_SKEW (120s by default), at ~100
 * bytes an entry. The insert happens only AFTER the HMAC verifies, which is the
 * property that bounds it: an unauthenticated flood cannot add a single entry, so
 * the Map is not a memory-exhaustion surface for anyone who does not already hold
 * the signing key. A key holder is already able to spawn processes here.
 */
const seenNonces = new Map();

/**
 * Shape gate, applied BEFORE the MAC is computed so that a missing nonce is an
 * explicit refusal rather than the incidental consequence of a digest mismatch.
 * The distinction matters: if absence were caught only by the MAC, a future
 * signer that defaulted the nonce to '' on both sides would silently disable the
 * whole control while every existing arm stayed green.
 *
 * 32 hex = the 16 random bytes the client mints. Fixing the shape also bounds the
 * Map's key size, so a header cannot be used to inflate host memory per entry.
 */
function nonceOk(raw) {
  return /^[0-9a-f]{32}$/i.test(String(raw ?? ''));
}

/**
 * Consume a nonce. Returns false if it has already been used inside its window.
 * Call ONLY after the signature verifies.
 */
function consumeNonce(nonce, rawTs) {
  const now = Date.now();
  for (const [seen, expiry] of seenNonces) if (expiry < now) seenNonces.delete(seen);
  if (seenNonces.has(nonce)) return false;
  seenNonces.set(nonce, Number(rawTs) + MAX_SKEW_MS);
  return true;
}

/** Constant-time bearer check; length mismatch is itself a mismatch. */
function authOk(header) {
  const got = String(header || '').replace(/^Bearer\s+/i, '');
  const a = Buffer.from(got);
  const b = Buffer.from(TOKEN);
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * A model name that is safe to place in HOST ARGV.
 *
 * `spawn(CLAUDE_BIN, args)` takes an array and no shell, which blocks SHELL
 * injection — but NOT ARGV injection. `model` is appended as `--model <value>`,
 * so any value beginning with `-` is parsed by `claude` as a further FLAG.
 * Measured against the real bridge with a recording stub: `--add-dir=/`,
 * `--tools=bash`, `--setting-sources=project` and
 * `--dangerously-skip-permissions` were every one of them ACCEPTED (HTTP 200)
 * and reached the child. Each undoes one of the separately-measured defences
 * this file exists to hold — CR-08, F-4, and CR-03 arm 2c respectively.
 *
 * `claude-bridge-client.ts` documents this check as the BRIDGE's job ("Do not
 * rely on this client to sanitise it") while the bridge did not perform it.
 * Both sides delegated to the other and neither acted, and the comment read as
 * though the control existed. It now exists here, which is where that comment
 * always said it would be.
 *
 * Allowlist by SHAPE rather than by enumerating model ids: an id list goes stale
 * on every model release and a stale list fails CLOSED into an outage, which is
 * the pressure that gets validators deleted. Leading character must be
 * alphanumeric — that alone removes the flag class — and the body admits only
 * the characters real ids use. No `=`, no whitespace, no newline, no `/`.
 */
const MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/**
 * REQ-SB-SEC-037 — sanitize caller-supplied audit context.
 *
 * Deliberately NOT a schema library: four optional scalars, each capped and
 * stripped of control characters (including newlines, which would otherwise let
 * a caller forge extra rows in a JSONL audit file — the log-injection class).
 * Anything absent or malformed becomes `null`, never a partial string: a field
 * that reads "present but wrong" is worse in an audit trail than one that reads
 * "not supplied".
 */
function auditContext(raw) {
  const clean = (v, max) => {
    if (typeof v !== 'string') return null;
    // eslint-disable-next-line no-control-regex
    const s = v.replace(/[\u0000-\u001F\u007F]/g, '').trim();
    return s.length > 0 && s.length <= max ? s : null;
  };
  const o = raw && typeof raw === 'object' ? raw : {};
  return {
    scanId: clean(o.scanId, 64),
    projectId: clean(o.projectId, 64),
    // The scan target path is DELIBERATELY ABSENT. SEC-037's field list names
    // it, and NFR-SB-S002's SIGNED disposition rests on this process having no
    // path parameter at all: its clause-3 revival condition is exactly "the
    // bridge grew a path parameter", guarded statically by
    // bridge-static-clauses.test.ts. An audit-only echo would never reach cwd or
    // argv — but it would put the name in the request contract, one refactor
    // away from being wired, which is what that guard exists to prevent.
    // The scan-side audit trail carries the target; this record carries the
    // scanId that joins to it. Recorded as a named limitation, not omitted.
    // The consent decision taken container-side against
    // `projects.llm_analysis_enabled` (REQ-SB-071's shared gate).
    consent: clean(o.consent, 32),
  };
}

/**
 * Returns the model to use, or throws for a caller-supplied value that must be
 * refused. Absent is valid (the CLI picks its default); present-but-malformed is
 * refused LOUDLY rather than silently dropped, because a caller sending
 * attack-shaped input is itself the signal worth surfacing.
 */
function validateModel(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string' || !MODEL_RE.test(raw)) {
    const err = new Error('invalid model');
    err.statusCode = 400;
    throw err;
  }
  // D1. Shape first, then membership — so a hostile value is refused as
  // `invalid model` (the injection class) rather than as `model not allowed`,
  // which would tell a prober that the shape check had been passed.
  if (ALLOWED_MODELS.length > 0 && !ALLOWED_MODELS.includes(raw)) {
    const err = new Error('model not allowed');
    err.statusCode = 400;
    throw err;
  }
  return raw;
}

// ─── SEC-024: concurrency semaphore ──────────────────────────────────────────

let inFlight = 0;
/** Resolvers waiting for a slot. Bounded by MAX_QUEUE; beyond it callers get 429. */
const waiting = [];

/**
 * Acquire a slot, or reject with a 429-shaped error when the queue is also full.
 *
 * Note the slot TRANSFERS on release rather than being decremented and
 * re-incremented — `inFlight` stays constant when a waiter is promoted. Doing it
 * the other way opens a window in which a third caller can take the slot between
 * the decrement and the promotion, which is how a semaphore quietly stops bounding
 * anything under load.
 */
function acquireSlot() {
  return new Promise((resolve, reject) => {
    if (inFlight < MAX_CONCURRENT) { inFlight++; resolve(); return; }
    if (waiting.length >= MAX_QUEUE) {
      const err = new Error('bridge at capacity');
      err.statusCode = 429;
      reject(err);
      return;
    }
    waiting.push(resolve);
  });
}

function releaseSlot() {
  const next = waiting.shift();
  if (next) next();      // slot transfers; inFlight unchanged
  else inFlight--;
}

// ─── SEC-037: append-only audit ──────────────────────────────────────────────

/**
 * One JSON object per line, metadata only.
 *
 * NEVER throws into the request path: an audit write that fails must not fail the
 * call, or an operator with a full disk loses the bridge entirely. It degrades to
 * a stderr warning, which is itself visible in the launchd log.
 */
function audit(record) {
  try {
    mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });

    // Size guard. The failure to avoid is unbounded growth quietly filling $HOME.
    // TRUNCATING would destroy the history this file exists to hold, so it rolls
    // once to `.1` instead — one generation is kept, and the guarantee degrades
    // from "everything forever" to "everything since the last roll", which is
    // stated rather than silent.
    //
    // The file is opened ONCE and its size is read from that descriptor. The
    // previous stat-the-path-then-append-to-the-path sequence measured one file
    // and wrote to whatever was at the name a moment later (CodeQL
    // js/file-system-race); O_NOFOLLOW also refuses a symlink planted at the
    // name. The roll happens after the append, so the record that reaches the
    // cap is the last one of the generation it rolls into `.1`.
    const fd = openSync(AUDIT_FILE, FS.O_WRONLY | FS.O_APPEND | FS.O_CREAT | FS.O_NOFOLLOW, 0o600);
    let size;
    try {
      appendFileSync(fd, JSON.stringify(record) + '\n');
      size = fstatSync(fd).size;
    } finally { closeSync(fd); }
    if (size >= AUDIT_MAX_BYTES) {
      try { renameSync(AUDIT_FILE, AUDIT_FILE + '.1'); } catch { /* raced another writer: the next call rolls */ }
    }
  } catch (e) {
    process.stderr.write(`claude-bridge: audit write failed: ${e.message}\n`);
  }
}

/**
 * REQ-SB-SEC-013. Throws if the constructed argv contains a forbidden flag, in
 * either the bare (`--resume`) or the equals (`--permission-mode=auto`) spelling.
 *
 * BOTH SPELLINGS MATTER. In this project's own history the equals-form of the
 * add-dir flag defeated a containment check that looked for the bare array
 * element: the equals-form is not that element, so the check passed while the
 * control was gone. Matching only the bare form here would repeat that exactly.
 */
function assertNoForbiddenFlags(args) {
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    const bare = a.includes('=') ? a.slice(0, a.indexOf('=')) : a;
    if (FORBIDDEN_FLAGS.includes(bare)) {
      throw new Error(`forbidden flag in bridge argv: ${bare}`);
    }
    if (bare === '--permission-mode') {
      const value = a.includes('=') ? a.slice(a.indexOf('=') + 1) : String(args[i + 1] ?? '');
      if (FORBIDDEN_PERMISSION_MODES.includes(value)) {
        throw new Error(`forbidden --permission-mode in bridge argv: ${value}`);
      }
    }
    // REQ-SB-SEC-013's final clause: "any NON-LITERAL --settings/--mcp-config".
    // Each is legal with exactly ONE value. --settings: the code-owned literal that
    // switches the built-in plugins off (BUILTIN_PLUGIN_SETTINGS). It was forbidden
    // outright until 0.2.2, when CLI 2.1.325 made that literal the only way to keep
    // `plugins: []` true. --mcp-config: the zero-server file this process wrote
    // itself. Anything else, in either, is a config injection point.
    if (bare === '--settings') {
      const value = a.includes('=') ? a.slice(a.indexOf('=') + 1) : String(args[i + 1] ?? '');
      if (value !== BUILTIN_PLUGIN_SETTINGS) {
        throw new Error('non-literal --settings in bridge argv');
      }
    }
    if (bare === '--mcp-config') {
      const value = a.includes('=') ? a.slice(a.indexOf('=') + 1) : String(args[i + 1] ?? '');
      if (value !== MCP_CONFIG_FILE) {
        throw new Error(`non-literal --mcp-config in bridge argv: ${value}`);
      }
    }
  }
}

/**
 * REQ-SB-SEC-023. Read the CLI version once at startup and compare to the pin.
 *
 * Deliberately NOT per-request: it costs a process spawn, and the binary cannot
 * change under a running process in a way this check would catch anyway.
 */
function verifyClaudeVersion() {
  let observed = '';

  // CR-03 APPLIES TO THIS PROBE TOO. Caught during INC-N review, not by a test.
  //
  // The first version of this function ran `execFileSync(CLAUDE_BIN, ['--version'])`
  // with NO cwd option, so it inherited THE BRIDGE'S OWN cwd — and CWD is the
  // documented CR-03 vector. An operator (or launchd, or the test harness, which
  // has an arm that deliberately starts the bridge with a hostile cwd) starting
  // this process inside a directory containing `.claude/settings.json` would have
  // had a `hooks.SessionStart` entry evaluated AT STARTUP, before any request, and
  // outside every control `runClaude` applies.
  //
  // Same neutral, freshly-created directory as every real invocation, and the same
  // env scrub. A control that the main path applies and a startup probe skips is
  // not a control.
  const probeCwd = mkdtempSync(path.join(tmpdir(), 'claude-bridge-version-'));
  try {
    observed = execFileSync(CLAUDE_BIN, ['--version'], {
      encoding: 'utf8',
      timeout: 10_000,
      cwd: probeCwd,
      // F3. `execFileSync` otherwise lets the child's stderr fall straight through to
      // THIS process's stderr, which is the runner's log: raw CLI output, unmasked,
      // from a child that was handed the operator's sign-in. (Found by the F3 test,
      // whose fake CLI prints a dummy token on stderr during this very probe.) Piped,
      // it is only ever seen through `e.message` below, which is masked.
      stdio: ['ignore', 'pipe', 'pipe'],
      // The environment is passed through UNCHANGED (0.2.2). This probe used to blank
      // one credential variable; see the note at the spawn site in `runClaude` for why
      // no credential variable is removed or overridden any more.
      env: { ...process.env },
    }).trim();
  } catch (e) {
    // A stub CLAUDE_BIN (the test harness) or a missing binary. Not fatal on its
    // own — the first request will fail loudly and say why — but say so now.
    // `e.message` of a failed exec carries the child's stderr: masked like every
    // other piece of CLI output this process logs (F3).
    process.stderr.write(`claude-bridge: could not read ${CLAUDE_BIN} --version (${e.code || redactForLog(e.message).slice(0, 500)})\n`);
    return;
  } finally {
    try { rmSync(probeCwd, { recursive: true, force: true }); } catch { /* best effort */ }
  }
  // REQ-SB-SEC-023 — TRUST ON FIRST USE, so the pin arms itself.
  //
  // The pin shipped code-complete and unset: nothing wrote
  // CLAUDE_BRIDGE_EXPECTED_VERSION, so every start logged UNPINNED and CLI drift
  // was invisible. Requiring an operator to set a version by hand is why.
  //
  // The obvious alternative — have the INSTALLER *read* `claude --version` and bake
  // it into the plist — was implemented first and REJECTED by INC-A's containment
  // guard, correctly: it adds a host-CLI execution path outside the sanctioned
  // spawner. The bridge already runs this probe under CR-03 containment, so it is
  // the right place to record the answer.
  //
  // (The installer now DOES set `CLAUDE_BRIDGE_EXPECTED_VERSION`, per the §4 process
  // ruling of 2026-08-17 — but as a HAND-WRITTEN constant recording the build the
  // threat model was MEASURED against, never by executing the CLI. That distinction
  // is what keeps INC-A's guard satisfied, and it is why the operator-set value takes
  // precedence over TOFU below: TOFU records what is INSTALLED, which is a weaker
  // claim than what was MEASURED.)
  //
  // First start records the observed version. Later starts compare against it.
  // Drift is then detected with no operator action and no hardcoded constant to
  // rot. Stored beside the audit log, 0600.
  let pinned = EXPECTED_CLAUDE_VERSION;
  const pinFile = path.join(AUDIT_DIR, 'claude-version.pin');
  if (!pinned) {
    try {
      pinned = readFileSync(pinFile, 'utf8').trim();
    } catch {
      // ── FORMAT GUARD ON THE TOFU WRITE (2026-08-17) ─────────────────────────
      //
      // MEASURED FAILURE, not a hypothetical. A stub `CLAUDE_BIN` in the test suite
      // answered `--version` with the literal `STUB_OK`; TOFU wrote `STUB_OK` into
      // the operator's real pin file; and the next FOUR starts of the bridge against
      // a perfectly healthy 2.1.227 CLI refused, because `"2.1.227 (Claude Code)"`
      // does not include `"STUB_OK"`. A control that turns one unrecognisable
      // reading into a permanent, self-inflicted outage is a control that gets
      // deleted.
      //
      // So: an observation that is not version-SHAPED is not evidence of anything and
      // must not be PERSISTED. It is still not treated as drift either — nothing was
      // established to drift from — so this run serves, loudly unpinned, exactly as a
      // first run always has. The next start re-probes and can still establish a
      // real pin once the reading is sane.
      //
      // Deliberately a SHAPE check (`major.minor.patch` prefix) and not an equality
      // check against a constant: the point is to reject garbage, not to decide which
      // versions are acceptable. That decision belongs to the pin itself.
      if (!/^\d+\.\d+\.\d+/.test(observed)) {
        process.stderr.write(
          `claude-bridge: REFUSING to establish a version pin from a non-version string: `
          + `${JSON.stringify(observed.slice(0, 80))}\n`
          + `  A malformed reading once became a permanent pin and refused four healthy\n`
          + `  starts. Serving UNPINNED this run; the pin re-arms on the next start that\n`
          + `  reads a real version.\n`,
        );
        pinned = '';
      } else {
        try {
          mkdirSync(AUDIT_DIR, { recursive: true, mode: 0o700 });
          writeFileSync(pinFile, observed, { mode: 0o600 });
          process.stdout.write(`  claude version pin established (TOFU): ${observed}\n`);
        } catch (e) {
          process.stderr.write(`claude-bridge: could not write version pin: ${e.message}\n`);
        }
        pinned = observed;
      }
    }
  }

  if (pinned && !observed.includes(pinned)) {
    // WARN MODE exists because the pin sat UNARMED for a rational reason.
    //
    // Refusing to start is the correct default — the CR-03 / F-4 controls were
    // measured against a specific build, and a release that changes what
    // `--safe-mode`, `--setting-sources` or `--tools ''` mean would leave every
    // test green while the control silently stopped holding. But it makes a
    // BACKGROUND CLI AUTO-UPDATE into an outage, and the CLI does auto-update: it
    // went 2.1.220 -> 2.1.227 inside a single working session on 2026-08-10.
    //
    // So the pin was never set, and REQ-SB-SEC-019's revival condition 1 — a CLI
    // release invalidating the measurements — was undetectable. A control armed at
    // the price of availability is a control that gets left off, which is worse
    // than a noisy one that is on.
    //
    // `warn` detects the drift, says so on every startup, and keeps serving.
    // Refusal remains the DEFAULT whenever a pin is set, so nothing already armed
    // is weakened by this.
    const warnOnly = (process.env.CLAUDE_BRIDGE_VERSION_MODE || '').trim().toLowerCase() === 'warn';
    process.stderr.write(
      `claude-bridge: ${warnOnly ? 'WARNING —' : 'REFUSING TO START —'} claude version drift.\n`
      + `  expected (${EXPECTED_CLAUDE_VERSION ? 'CLAUDE_BRIDGE_EXPECTED_VERSION' : 'recorded pin'}): ${pinned}\n`
      + `  observed:                                  ${observed}\n`
      + `  The CR-03 / F-4 controls were measured against a specific build. Re-run the\n`
      + `  threat model against this one, then update the pin.\n`
      + (warnOnly
        ? `  CLAUDE_BRIDGE_VERSION_MODE=warn — SERVING ANYWAY. The controls above are of\n`
          + `  UNVERIFIED status on this build until the pin is updated.\n`
        : ''),
    );
    if (!warnOnly) process.exit(1);
  }
  process.stdout.write(
    `  claude version: ${observed}${pinned ? ' (pinned, matches)' : ' (UNPINNED)'}\n`,
  );
}

/**
 * The opening words of the CLI's own "no usable credential" diagnostics. Anchored at
 * the START of the text and only ever applied to a CLI diagnostic or an `is_error`
 * result, so a model answer that merely discusses logging in cannot match.
 * `failed to authenticate` is the 2.1.325 wording for an expired login.
 */
const AUTH_DIAGNOSTIC_RE = /^(not logged in|please run \/login|invalid api key|authentication_error|failed to authenticate)/i;

/**
 * What an operator is told when the CLI has no usable credential. FIXED TEXT: it names
 * variables, never values, and quotes nothing the CLI printed.
 *
 * The variable and command are the documented unattended mechanism
 * (https://code.claude.com/docs/en/authentication#generate-a-long-lived-token):
 * `claude setup-token` prints a one-year token that the CLI reads from
 * CLAUDE_CODE_OAUTH_TOKEN.
 */
const AUTH_FAILURE_MESSAGE = RUNNER_CONTAINER
  ? 'claude CLI is not logged in: the llm-runner container has no usable Claude credential. '
    + 'On the Docker host, run `claude setup-token` with your own Claude subscription, put the '
    + 'token it prints in CLAUDE_CODE_OAUTH_TOKEN for the llm-runner service (the stack\'s .env '
    + 'file), then run `docker compose --profile llm-runner up -d`. See docs/AI-TRANSPORTS.md.'
  : 'claude CLI is not logged in: the bridge process has no usable Claude credential. '
    + 'Sign in with `claude auth login`, or run `claude setup-token` and set '
    + 'CLAUDE_CODE_OAUTH_TOKEN in the environment the bridge starts with.';

/**
 * Make CLI stderr safe to write to THIS process's log (0.2.2, review finding F3).
 *
 * The runner holds the operator's Claude sign-in in its environment, and an auth
 * diagnostic is exactly the kind of text that quotes part of a rejected credential
 * back. The stderr of a failed child is the one place raw CLI output is written
 * here, so it goes through three independent passes before it is:
 *
 *   1. LITERAL: the value of every credential-named variable this process holds, and
 *      the bridge's own bearer token and HMAC key, are replaced wherever they occur
 *      (also the first/last 12 characters of a long value, because a diagnostic often
 *      quotes a credential truncated).
 *   2. SHAPE: anything shaped like an Anthropic credential (`sk-ant-...`), an
 *      `Authorization`/`Bearer` value, or a `name=value` / `name: value` pair whose
 *      name says credential.
 *   3. LENGTH: any unbroken run of 24 or more token characters. This is the pass that
 *      does not depend on knowing the credential or its format; it costs the log some
 *      long identifiers, which is the right way round for a log.
 *
 * This is NOT `redactSecrets` (backend/src/services/scanners/redact-secrets.ts): that
 * module is TypeScript inside the scanner, and this file is copied alone into the
 * runner image. The passes here are narrower in vocabulary and broader in effect
 * (pass 3), and they guard a log line, not scan content.
 */
function redactForLog(text) {
  // Names of environment variables whose VALUE is treated as a credential.
  // Deliberately broad: a variable merely named like a credential costs nothing to
  // mask. (Declared inside the function: this is also called during start-up, before
  // a module-level constant placed beside it would be initialised.)
  const CREDENTIAL_VAR_RE = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE|SESSION)/i;
  let out = String(text);
  const literals = new Map();
  const add = (name, value) => {
    if (typeof value !== 'string') return;
    const v = value.trim();
    if (v.length < 8) return;
    literals.set(v, name);
    if (v.length >= 32) {
      literals.set(v.slice(0, 12), name);
      literals.set(v.slice(-12), name);
    }
  };
  for (const [name, value] of Object.entries(process.env)) {
    if (CREDENTIAL_VAR_RE.test(name)) add(name, value);
  }
  add('bridge-token', TOKEN);
  add('bridge-hmac-key', HMAC_KEY);
  // Longest first, so a whole value is replaced before its own prefix or suffix.
  for (const [value, name] of [...literals].sort((a, b) => b[0].length - a[0].length)) {
    out = out.split(value).join(`[redacted:${name}]`);
  }
  out = out
    .replace(/sk-ant-[A-Za-z0-9_-]+/g, '[redacted:anthropic-credential]')
    .replace(/\b(authorization|bearer)\b\s*[:=]?\s*(?:bearer\s+)?[^\s"',;]+/gi, '$1 [redacted]')
    .replace(/\b([A-Za-z0-9_.-]*(?:key|token|secret|password|passwd|credential)[A-Za-z0-9_.-]*)(\s*[:=]\s*)("?)[^\s"',;]+\3/gi, '$1$2[redacted]')
    .replace(/[A-Za-z0-9_+=-]{24,}/g, '[redacted:long-token]');
  return out;
}

/**
 * Run one `claude -p` in an EMPTY, freshly-created directory.
 * The prompt goes in on stdin so no scan-derived text can ever land in argv.
 */
function runClaude(prompt, model, signal) {
  return new Promise((resolve) => {
    // A fresh empty dir per call. Not the scan target, not the repo, not $HOME.
    const cwd = mkdtempSync(path.join(tmpdir(), 'claude-bridge-'));
    const args = [
      '-p',
      // ── INC-J ────────────────────────────────────────────────────────────────
      // Was `text`. See the INC-J block above: plain text carries the prose and
      // nothing else, which is the common cause of REQ-SB-006 (no usage),
      // REQ-SB-009 (no progress), REQ-SB-SEC-016 (tool set unobservable) and
      // REQ-SB-SEC-018 (isolation unverifiable).
      '--output-format', 'stream-json',
      // NOT a logging preference — a REQUIREMENT of the format. Verified in the
      // shipped 2.1.233 binary: `Error: When using --print,
      // --output-format=stream-json requires --verbose`. It widens the CLI's own
      // stderr, which never leaves this host (SEC-028).
      '--verbose',
      // ── CR-03 / F-4 controls ─────────────────────────────────────────────────
      // Measured, not assumed. See docs/analysis/ws1-bridge-ciso-review.md.
      //
      // INDEPENDENTLY SUFFICIENT against the CR-03 RCE — each of these blocked it
      // on its own, with the other two absent:
      //   * the neutral `mkdtemp` cwd passed below (never the scan target),
      //   * `--safe-mode`,
      //   * `--setting-sources user`.
      '--safe-mode',
      '--setting-sources', 'user',
      // NOT AN INDEPENDENT BLOCKER. Re-measured: `--strict-mcp-config` alone left the
      // RCE **EXECUTING**. It is defence-in-depth scoped to MCP config only. Do not
      // delete `--safe-mode` or `--setting-sources user` believing this covers them.
      '--strict-mcp-config',
      // SEC-015(c). `--strict-mcp-config` says "use ONLY configs given on the
      // command line"; with no config given that is vacuous. This file declares
      // zero servers, which is what actually makes the guarantee bite.
      '--mcp-config', MCP_CONFIG_FILE,
      // REQ-SB-SEC-018, zero plugins. `--safe-mode` leaves the BUILT-IN plugins loaded
      // on 2.1.325; this code-owned literal switches them off. See
      // BUILTIN_PLUGIN_SETTINGS. Observed per call: the init frame's `plugins` must
      // still be empty or the call is refused.
      '--settings', BUILTIN_PLUGIN_SETTINGS,
      // SEC-015(a). Slash commands are read from settings and from the project
      // tree. `--setting-sources user` already narrows where settings come from;
      // this removes the command surface itself, so a command defined in the
      // operator's own user settings cannot be invoked by prompt text either.
      '--disable-slash-commands',
      // SEC-015(b). These calls are one-shot and stateless by design. Session
      // persistence writes transcript state to disk and lets one invocation's
      // content influence another's context — a cross-contamination channel
      // between scans of DIFFERENT projects, which is a consent problem as much
      // as a correctness one.
      '--no-session-persistence',
      // F-4: `--safe-mode` does NOT disable built-in tools — its own help text says
      // "built-in tools, and permissions work normally". `uname -sr`, `id` and `whoami`
      // all ran on the host as the operator, driven purely by prompt text. These
      // scanners are text-in/text-out, so `""` (disable the entire built-in tool set)
      // costs nothing and removes the class.
      '--tools', '',
      // REQ-SB-SEC-016. A second, independent mechanism denying the write, exec
      // and network tool surface by name — `--tools` is last-wins, this is not.
      '--disallowedTools', ...DISALLOWED_TOOLS,
      // Never grant the scan target as a readable root.
      // (No --add-dir, deliberately. See CR-08.)
    ];
    if (model) args.push('--model', model);

    // REQ-SB-SEC-013. Checked on the FINAL array, after every push, so a flag
    // added anywhere above — or by a future `args.push` — is caught. Throwing
    // rather than filtering: silently dropping it would let the edit that added
    // it look like it worked.
    assertNoForbiddenFlags(args);

    // REQ-SB-SEC-039. Taken HERE — after validation, immediately before the spawn —
    // so the window the diff covers is the child's lifetime and nothing else. A
    // snapshot taken at startup, or at request arrival, would attribute an ambient
    // operator session's slug to this invocation and produce the false positive that
    // gets tripwires switched off.
    const projectsBefore = snapshotProjectSlugs();

    const spawnedAt = Date.now();
    const child = spawn(CLAUDE_BIN, args, {
      cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      // SEC-025. `detached` makes the child a PROCESS-GROUP LEADER so the whole
      // group can be signalled as `-pid`. Without it, `child.kill()` signals only
      // `claude` itself and any process IT spawned survives — reparented to init,
      // still holding the CPU and memory the timeout fired to reclaim. A timeout
      // that leaves the work running is not a timeout.
      detached: true,
      env: {
        // ── NO CREDENTIAL VARIABLE IS REMOVED OR OVERRIDDEN (0.2.2) ─────────────
        //
        // Through 0.2.1 this spread was followed by an emptied ANTHROPIC_API_KEY, so
        // the CLI could only ever use a subscription login. That is the product
        // RESTRICTING one of the CLI's own authentication methods, which Anthropic's
        // terms for running Claude Code inside a product do not allow ("customers may
        // not remove, disable, or restrict any authentication method built into it",
        // https://code.claude.com/docs/en/legal-and-compliance). It also made the
        // choice of credential the product's instead of the operator's.
        //
        // So the child now receives exactly the environment this process was given.
        // Whatever credential the operator supplied to the runner (a
        // `claude setup-token` token, an API key, a cloud-provider credential) is the
        // one the unmodified CLI picks, by ITS documented precedence
        // (https://code.claude.com/docs/en/authentication#authentication-precedence).
        // This process never reads, logs, stores or relays any of them.
        ...process.env,
        // ── Q32 branch A — SUPPRESS THE BUILT-IN AGENTS AT SOURCE ──────────────
        //
        // On CLI 2.1.233 `getBuiltInAgents` returns FOUR definitions that no config
        // file, flag or setting-source narrowing removes. Two of them — `claude` and
        // `general-purpose` — carry `tools: ["*"]`, i.e. the entire host tool
        // surface, and `Explore`/`Plan` retain Bash, Read, Grep and WebFetch. None of
        // that is narrowed by `--tools ''`, which governs the MAIN session's tools,
        // not an agent definition's.
        //
        // THEY ARE UNREACHABLE TODAY, and the honest statement of why is the whole
        // argument for this line: dispatching one needs the `Agent` tool, and
        // `--tools ''` denies it. So this is not closing an open hole — it is
        // refusing to let the containment of a full-tool-surface agent rest on a
        // SINGLE last-wins flag. `--disallowedTools Agent` above is the second
        // control; this is the third, and it works by the definitions never
        // existing rather than by a dispatch being refused.
        //
        // WHY SUPPRESSION AND NOT AN ALLOWLIST. The measured alternative was to keep
        // the four and assert their names — a fallback allowlist. That was REJECTED
        // after the operator ran the gate probe: with this variable set (alongside
        // `CLAUDE_CONFIG_DIR` and the flags below) the init frame returns
        // `"agents":[]`, so the strong assertion is SATISFIABLE. An assertion you can
        // satisfy must never be weakened into one you can only tolerate:
        // `emptyList('agents', 'agents_present')` in `verifyInitFrame` stays exactly
        // as written.
        //
        // AND THAT ASSERTION IS THIS LINE'S TEST. The effect is observed per
        // invocation from the init frame, so if a future CLI stops honouring the
        // variable the four agents reappear in `agents` and the call is REFUSED
        // rather than quietly served with them present.
        CLAUDE_AGENT_SDK_DISABLE_BUILTIN_AGENTS: '1',
      },
    });

    liveChildren.add(child);

    let out = '';
    let err = '';
    let outBytes = 0;
    let errBytes = 0;
    let truncated = false;
    let settled = false;

    // ── INC-J: stream-json parse state ────────────────────────────────────────
    /** Bytes not yet terminated by a newline. NDJSON arrives split across chunks. */
    let streamBuf = '';
    /** Lines that were NOT valid JSON frames. The auth-diagnostic path reads this. */
    let rawText = '';
    /** Concatenated `text` blocks from every `assistant` frame — the live answer. */
    let assistantText = '';
    /** The `result` frame's final text, when one arrived. Authoritative over the above. */
    let resultText = null;
    /** REQ-SB-006 — REAL counts, from the CLI's own report. `null` until one arrives. */
    let usage = null;
    /** REQ-SB-009 — one per assistant frame, i.e. observable forward progress. */
    let progressEvents = 0;
    let firstProgressMs = null;
    let frameCount = 0;
    let unknownFrames = 0;
    /**
     * The CLI said, in its own frames, that it had no usable credential. Set from the
     * frame FIELDS (`error: "authentication_failed"` on an assistant frame, or an
     * `is_error` result whose text opens with an auth diagnostic), never from the
     * exit code: 2.1.227 exited 0 on this path and 2.1.325 exits 1.
     */
    let authFailed = false;
    /** The result frame carried `is_error: true`. Its text is an error, not an answer. */
    let resultIsError = false;
    /**
     * REQ-SB-SEC-018 — the client-visible verdict. Booleans plus a name-free code.
     *
     * PRESENT ON EVERY EXIT PATH, like SEC-039's `containment`, and for the same
     * reason spelled out there: an absent-unless-violated flag cannot be told apart
     * from an OLD BRIDGE that never heard of the check. Present-and-false is what
     * lets the client fail CLOSED on absence.
     */
    const isolation = { checked: false, verified: false, deviation: false, reasonCode: null };
    /** Host-only detail: the offending names, the key coverage, the model. */
    let isolationAudit = { observed: false, deviations: [], verifiedKeys: [], unverifiedKeys: [], model: null };

    /** SEC-025. Kill the GROUP, falling back to the child if the group is gone. */
    const killTree = () => {
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch { try { child.kill('SIGKILL'); } catch { /* already dead */ } }
    };

    const finish = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      liveChildren.delete(child);
      if (signal) signal.removeEventListener('abort', onAbort);

      // ── REQ-SB-SEC-039: measure containment BEFORE resolving ──────────────────
      //
      // Inside `finish` rather than on the success path, because every exit shape
      // needs the same answer: a timeout, a client disconnect and a spawn failure
      // can each leave residue and each leave the scratch dir behind, and those are
      // the paths least likely to be exercised by hand.
      //
      // Residue first, removal second: the diff is over the projects tree and does
      // not depend on the scratch dir, but reading it first keeps the host log in
      // the order the operator reasons about — what escaped, then what was cleaned.
      const residue = verifyNoTranscriptResidue(projectsBefore);
      const scratch = removeScratchDir(cwd);

      resolve({
        ...payload,
        /**
         * ── INC-J / REQ-SB-SEC-018 + REQ-SB-SEC-016 — THE ISOLATION VERDICT ─────
         *
         * ALWAYS PRESENT, on success and on every failure, on exactly the SEC-039
         * `containment` terms: a caller must be able to distinguish "verified
         * clean" from "this bridge cannot verify" from "no answer at all", and an
         * optional key collapses the first two.
         *
         *   checked    an init frame was observed and evaluated. `false` means the
         *              session was never described — NEVER read that as clean.
         *   verified   observed AND zero deviations.
         *   deviation  observed AND at least one deviation. Distinct from
         *              `!verified`, which is also true when nothing was observed.
         *   reasonCode a fixed enum naming the CLASS of failure and nothing about
         *              this host. Names (which tool, which MCP server, which path)
         *              are host-only — see `isolationAudit` below and SEC-028.
         */
        isolation: { ...isolation },
        /**
         * ── NFR-SB-O001 — THE RESOLVED MODEL, THE ONE HOST-SIDE FACT THAT CROSSES ─
         *
         * SEC-028 §4(d.2) SIGNED EXCEPTION, operator ruling 2026-08-17. The rule this
         * field is an exception TO is unchanged and still enforced two hundred lines
         * below: `containmentAudit` — slug names, the projects dir, the scratch path,
         * the isolation key coverage AND ITS OWN COPY OF THIS MODEL — is deleted at
         * the send site, because a container that learns which MCP server or which
         * tool a session advertised has an oracle for enumerating the operator's
         * configuration one scan at a time.
         *
         * WHAT THE EXCEPTION PERMITS, EXACTLY: the resolved model NAME, and nothing
         * else. Scope is one string. It is not a widening of §4(d.2) to "host-side
         * observations are fine now" — the narrowed tripwire in
         * `claude-bridge.security.test.ts` allowlists the client-visible key set, so
         * a SECOND host-only field added here goes red on the next run.
         *
         * WHY IT WAS GRANTED. NFR-SB-O001 requires every analyzer invocation to log
         * "terminal state, coverage, MODEL and token usage". On this transport the
         * container asked for a model (or asked for none) and the HOST CLI decided
         * which one served the prompt; with the observation host-only, every
         * bridge-transport stage recorded `not_recorded` — honest, and permanently
         * short of the row. The disclosure this creates is bounded: the model id is
         * an Anthropic-published product name, not operator configuration in the
         * §4(d.2) sense (which is about the operator's MACHINE — their paths, their
         * tools, their MCP servers, their project slugs).
         *
         * ALWAYS PRESENT, on success and on every failure, on the same terms as
         * `containment` and `isolation` above and for the same reason: an
         * absent-unless-known field cannot be told apart from an OLD BRIDGE that
         * never observed a model at all. The reason string is what carries the
         * difference between "no session was ever described" and "the session was
         * described and named no model" — the NFR-SB-O001 `not_recorded` discipline,
         * where a missing key reads as "nobody asked".
         *
         * NEVER the REQUESTED model. `body.model` is the container's own input and
         * echoing it here would be the false-record class this row exists to remove:
         * the container would then "observe" the value it sent. The only source is
         * `frame.model` off the CLI's init frame.
         */
        resolvedModel: isolationAudit.model,
        resolvedModelReason: isolationAudit.model
          ? 'observed_on_init_frame'
          : (isolationAudit.observed
            ? 'init_frame_carried_no_model'
            : 'no_init_frame_on_this_call'),
        /**
         * REQ-SB-006 — real usage, or an explicit null. NEVER an estimate: the
         * container charges the estimate itself and labels it, and a bridge that
         * restated that estimate as a measurement would be the
         * REQ-SB-SEC-067 false-load-bearing-value defect in a new place.
         */
        usage,
        usageReported: usage !== null,
        /** REQ-SB-009 — "the transport MUST emit a progress signal". */
        progressEvents,
        firstProgressMs,
        /**
         * THE CLIENT-VISIBLE HALF: three booleans, no names, no paths, no count.
         *
         * ALWAYS PRESENT, on success and on failure alike, and that is load-bearing.
         * An absent-unless-violated flag cannot be told apart from an OLD BRIDGE that
         * has never heard of the check — which is INC-I R2's silent fail-open with a
         * green dashboard (§8.1.2), the exact shape this programme has now been bitten
         * by twice. Present-and-false lets a caller fail CLOSED on absence.
         *
         *   checked         the observer actually ran. `false` means UNMONITORED —
         *                   never read it as "clean".
         *   violation       a new slug appeared under the effective projects dir
         *                   during this invocation.
         *   scratchRemoved  the per-call `mkdtemp` cwd is provably gone.
         *
         * Booleans only, per §4(d.2) / INC-I SEC-028: the container must not learn
         * WHICH host path changed. That detail exists, host-side, in `audit()` and the
         * stderr log — see `containmentAudit` below, which is deleted before the
         * response is written.
         */
        containment: {
          checked: residue.checked,
          violation: residue.violation,
          scratchRemoved: scratch.removed,
        },
        /**
         * THE HOST-ONLY HALF. Slug names and the scratch path, for `audit()`.
         * STRIPPED from the HTTP response at the send site — landing it in the body
         * would reopen SEC-028 through a new route one increment after it was closed.
         */
        containmentAudit: {
          /**
           * INC-J. The isolation detail, host-side only, by the same rule as the
           * slug names beside it: a container that learns WHICH MCP server or
           * WHICH tool appeared has an oracle for enumerating the operator's
           * configuration one scan at a time.
           */
          isolation: {
            ...isolationAudit,
            frames: frameCount,
            unknownFrames,
            progressEvents,
          },
          transcriptResidue: {
            checked: residue.checked,
            violation: residue.violation,
            newSlugs: residue.newSlugs,
            projectsDir: PROJECTS_DIR,
            reason: residue.reason,
          },
          scratchDir: scratch,
        },
      });
    };

    /**
     * INC-J — the init frame arrived. Verify it, and ABORT if it deviates.
     *
     * ABORT, not "record and continue". The init frame is emitted BEFORE the model
     * does any work, so a deviation is detectable at the start of the call — and a
     * session that is not the session this bridge asked for must not be allowed to
     * produce an answer at all. REQ-SB-SEC-018's acceptance is explicit: "an induced
     * deviation aborts the scan and RECORDS A SKIP, NEVER A RESULT". Letting the run
     * finish and refusing the text afterwards would satisfy the letter and burn the
     * operator's quota inside a session with, say, an MCP server attached to it.
     *
     * No `partialText` on this path either, for the same reason SEC-026 refuses
     * `{ok:true}` on a truncated body: text produced inside an unverified session is
     * not evidence a caller may use, it is the thing being refused.
     */
    const handleInitFrame = (frame) => {
      if (isolation.checked) {
        // A SECOND init frame means the CLI restarted or forked the session mid-call.
        // Whatever it means, it is not the one-shot, one-session invocation this
        // bridge is specified to make, and the verdict already recorded no longer
        // describes the session that produced the text.
        isolation.deviation = true;
        isolation.verified = false;
        isolation.reasonCode = 'duplicate_init_frame';
        isolationAudit.deviations.push({ code: 'duplicate_init_frame', detail: 'more than one init frame in one invocation' });
      } else {
        const v = verifyInitFrame(frame, cwd);
        // 0.2.2 (review finding F4-ii). In host mode a key that is simply ABSENT from
        // the init frame (`plugins`, `agents`, `skills`, `slash_commands`, `cwd`,
        // `permissionMode`) passes with a warning, because the host CLI updates itself
        // and a fatal check would turn an update into an outage. The runner has no such
        // excuse: its CLI is pinned and cannot update, and on the pinned 2.1.325 every
        // one of those keys was measured present in the frame. So in the runner an
        // absent key is not "unverified", it is a session that cannot be shown to be
        // the one asked for, and the call is refused.
        if (RUNNER_CONTAINER && v.unverifiedKeys.length > 0) {
          v.deviations.push({
            code: 'init_key_absent',
            detail: `${JSON.stringify(v.unverifiedKeys)} absent from the init frame of the pinned CLI`,
          });
        }
        isolation.checked = true;
        isolationAudit = {
          observed: true,
          deviations: v.deviations,
          verifiedKeys: v.verifiedKeys,
          unverifiedKeys: v.unverifiedKeys,
          model: typeof frame.model === 'string' ? frame.model : null,
        };
        if (v.deviations.length === 0) {
          isolation.verified = true;
          if (v.unverifiedKeys.length > 0) {
            // Stated, not silent. The soft tier is a known limitation of this
            // observation and an operator must be able to see which limbs of
            // SEC-018 went unchecked on a call that PASSED.
            process.stderr.write(
              `claude-bridge: isolation verified with unverified keys (REQ-SB-SEC-018) — `
              + `${JSON.stringify(v.unverifiedKeys)} absent from the init frame.\n`,
            );
          }
          return;
        }
        isolation.deviation = true;
        isolation.reasonCode = v.deviations[0].code;
      }

      // LOUD, on stderr where launchd captures it, with the names — host-side only.
      process.stderr.write(
        `claude-bridge: ISOLATION DEVIATION (REQ-SB-SEC-018/016) — the session the CLI `
        + `built is not the session this bridge asked for. ABORTING the invocation; no `
        + `result will be returned.\n`
        + isolationAudit.deviations.map((d) => `  [${d.code}] ${d.detail}\n`).join(''),
      );
      killTree();
      finish({
        ok: false,
        error: `isolation verification failed: ${isolation.reasonCode}`,
        argv: args,
        exitCode: 'killed_isolation_deviation',
      });
    };

    /**
     * One newline-terminated line of the child's stdout.
     *
     * DEFENSIVE BY DESIGN, and the shape of the defence is deliberate:
     *
     *   * A line that is not JSON, or is JSON without a string `type`, is NOT an
     *     error — it is retained in `rawText`. The CLI writes at least one such
     *     line in the wild: the exit-0 `Not logged in · Please run /login`
     *     diagnostic, whose detection below is the control that stops a login
     *     prompt being recorded as a completed analysis.
     *   * An UNKNOWN frame type is counted and ignored, never fatal. The frame set
     *     grows between releases (`stream_event`, `worker_shutting_down`, and
     *     whatever comes next); a parser that refuses unknown types would turn a
     *     CLI upgrade into a transport outage, and the pressure that creates is how
     *     strict parsers get replaced with no parser at all.
     *   * Every field read is shape-checked at the point of use. A frame is
     *     attacker-adjacent input in the weak sense that the MODEL influences the
     *     assistant frames' contents.
     */
    const handleStreamLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let frame;
      try {
        frame = JSON.parse(trimmed);
      } catch {
        rawText += line + '\n';
        return;
      }
      if (!frame || typeof frame !== 'object' || typeof frame.type !== 'string') {
        rawText += line + '\n';
        return;
      }
      frameCount++;

      if (frame.type === 'system') {
        if (frame.subtype === 'init') handleInitFrame(frame);
        return;
      }

      if (frame.type === 'assistant') {
        // REQ-SB-009, clause 1 — "the transport MUST emit a progress signal". One
        // assistant frame is one observable unit of forward progress, which is what
        // makes a slow-but-working stage distinguishable from a dead one.
        progressEvents++;
        if (firstProgressMs === null) firstProgressMs = Date.now() - spawnedAt;
        // 2.1.325 reports a missing or rejected credential as a SYNTHETIC assistant
        // frame carrying `error: "authentication_failed"` (measured, unauthenticated,
        // in the runner image). Its text is a login prompt, not model output.
        if (frame.error === 'authentication_failed') authFailed = true;
        const content = frame.message && Array.isArray(frame.message.content)
          ? frame.message.content : [];
        for (const part of content) {
          if (part && part.type === 'text' && typeof part.text === 'string') assistantText += part.text;
        }
        return;
      }

      if (frame.type === 'result') {
        if (typeof frame.result === 'string') resultText = frame.result;
        // `is_error: true` is the CLI's own statement that `result` is an error
        // message. Measured on 2.1.325: the unauthenticated run ends with
        // `subtype: "success", is_error: true, result: "Not logged in ..."`, so
        // `subtype` alone would read as a completed answer.
        if (frame.is_error === true) {
          resultIsError = true;
          if (typeof frame.result === 'string' && AUTH_DIAGNOSTIC_RE.test(frame.result.trimStart())) {
            authFailed = true;
          }
        }
        // ── REQ-SB-006 — the measurement this whole transport change exists for ──
        //
        // BOTH FIELDS MUST BE PRESENT AND WELL-FORMED, or there is no measurement.
        //
        // This guard was `||` with a coercing `n()` that mapped anything
        // non-conforming to 0, and that was a FAILURE-DIRECTION REGRESSION, caught at
        // CISO gate 3. Worked end to end: `{"input_tokens":"9999","output_tokens":-5}`
        // — a string and a negative, i.e. exactly what a CLI field reshape looks like
        // — produced `{0,0,0,0}` with `usageReported: true`. The client then charged
        // `budget.consume(0)` and labelled it `usageEstimated: false`, i.e. A
        // MEASUREMENT OF ZERO. `LLM_SCAN_MAX_TOTAL_TOKENS` (2M) can never trip against
        // a stream of zeroes, so the transport became UNBOUNDED — reopening INC-Q
        // constraint 4, whose whole statement is that "wiring agentic stages onto a
        // transport that reports no token consumption converts a bounded system into
        // an unbounded one".
        //
        // The bitter part: the TEXT transport it replaced was bounded, because it
        // always charged the labelled estimate. So the fix for REQ-SB-006 made
        // accounting strictly worse on precisely the drift scenario INC-J's own
        // rationale is built on — a CLI release changing what a field means.
        //
        // FALLING BACK IS SAFE; COERCING IS NOT. `usage = null` sends the client to
        // the chars/4 estimate, which is bounded, labelled `usageEstimated: true`, and
        // honest. A zero is unbounded, silent, and labelled as fact. Between "roughly
        // right and says so" and "precisely wrong and says it measured", there is no
        // contest — and it is the same argument that put the estimate here originally.
        //
        // The cache fields stay tolerant (default 0) DELIBERATELY: they are additive
        // detail, they do not drive the budget, and refusing the whole block because a
        // cache counter was renamed would throw away the two numbers that do.
        const u = frame.usage;
        const reading = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : undefined);
        if (u && typeof u === 'object') {
          const inTok = reading(u.input_tokens);
          const outTok = reading(u.output_tokens);
          if (inTok !== undefined && outTok !== undefined) {
            usage = {
              inputTokens: inTok,
              outputTokens: outTok,
              cacheCreationInputTokens: reading(u.cache_creation_input_tokens) ?? 0,
              cacheReadInputTokens: reading(u.cache_read_input_tokens) ?? 0,
            };
          } else {
            // LOUD. A usage block that arrived and could not be read is CLI drift, and
            // it is the signal that this control needs re-measuring against a new
            // build. Silently falling back would be safe for the budget and invisible
            // to the operator, which is how the next reshape goes unnoticed.
            process.stderr.write(
              `claude-bridge: USAGE BLOCK UNREADABLE (REQ-SB-006) — the result frame carried `
              + `a usage object whose input_tokens/output_tokens are not both finite `
              + `non-negative numbers (input=${JSON.stringify(u.input_tokens)}, `
              + `output=${JSON.stringify(u.output_tokens)}). Charging the LABELLED ESTIMATE `
              + `for this call. If this repeats, the CLI's usage schema has changed.\n`,
            );
          }
        }
        return;
      }

      unknownFrames++;
    };

    /** Drain whole lines out of the buffer; a trailing partial line waits for more. */
    const consumeStream = (chunk) => {
      streamBuf += chunk;
      for (;;) {
        const nl = streamBuf.indexOf('\n');
        if (nl === -1) break;
        const line = streamBuf.slice(0, nl);
        streamBuf = streamBuf.slice(nl + 1);
        handleStreamLine(line);
        if (settled) { streamBuf = ''; return; }  // an isolation abort ended the call
      }
    };

    /**
     * REQ-SB-009 — what a caller gets to keep when the call did not complete.
     *
     * The ASSEMBLED assistant text, not the raw NDJSON. Handing back frames would
     * technically "not discard partial output" while giving a consumer a blob it
     * cannot use, which is the requirement satisfied in letter only. The raw
     * fallback covers a child that produced no frames at all (a CLI that ignored
     * the format flag, or a diagnostic on stdout) — there, the bytes are the best
     * evidence available.
     */
    const salvagedText = () => (frameCount > 0 ? assistantText : out);

    const timer = setTimeout(() => {
      killTree();
      // REQ-SB-009 — "MUST NOT discard partial output on timeout".
      //
      // This path used to return the error ALONE, throwing away everything the
      // model had already produced. That is the anti-pattern the requirement
      // names: a stage that ran for the full timeout and produced most of an
      // analysis reported exactly as much as one that produced nothing, so a
      // slow-but-working analyzer is indistinguishable from a dead one.
      //
      // `partialText` is carried, `ok` STAYS FALSE. Those two must not be
      // confused: SEC-026's truncation lesson is that a half response which
      // parses looks like a complete one, so partial output is EVIDENCE for the
      // operator and the logs, never a result the caller may treat as an answer.
      // `partial: true` is the discriminator a consumer keys on, and it is only
      // ever set beside `ok: false`.
      //
      // Not redacted here, deliberately: this process is not the redaction
      // chokepoint (see the header) — the caller redacts what it derives from
      // scan content, and that rule applies to `partialText` exactly as it does
      // to `text`.
      //
      // INC-J: the salvage is now the ASSEMBLED assistant text rather than raw
      // stdout, which on this transport is NDJSON. `salvagedText()` falls back to
      // the raw bytes when no frame was ever parsed, so a child that ignored the
      // format flag still yields its evidence rather than an empty string.
      const salvaged = salvagedText();
      finish({
        ok: false,
        error: `claude -p exceeded ${CALL_TIMEOUT_MS}ms`,
        argv: args,
        exitCode: 'killed_timeout',
        ...(salvaged.length > 0 ? { partialText: salvaged, partial: true } : {}),
      });
    }, CALL_TIMEOUT_MS);

    // SEC-025. The caller hung up. Without this the host process keeps running to
    // completion for a response nobody will read — and under the concurrency cap
    // it holds a slot the whole time, so abandoned requests throttle live ones.
    const onAbort = () => {
      killTree();
      finish({ ok: false, error: 'client disconnected' });
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    // SEC-026. Cap BOTH streams. `err` is capped even though it is no longer
    // returned (SEC-028) because it is still accumulated for the host-side log,
    // and an unbounded accumulator is a memory problem wherever it ends up.
    child.stdout.on('data', (d) => {
      outBytes += d.length;
      if (outBytes > MAX_OUTPUT_BYTES) {
        if (!truncated) {
          truncated = true;
          killTree();
          // NEVER `{ ok: true }` with a truncated body. A half response that
          // parses looks like a complete one: the caller records fewer findings
          // and a successful scan. A clean failure is strictly better.
          finish({
            ok: false,
            error: `output exceeded ${MAX_OUTPUT_BYTES} bytes and was discarded`,
            truncated: true,
          });
        }
        return;
      }
      out += d;
      // INC-J. Parsed INCREMENTALLY, not at exit, and that is load-bearing: the
      // init frame's whole value is that it arrives before the model does any work,
      // so a deviation can abort the call rather than be discovered afterwards.
      consumeStream(String(d));
    });
    child.stderr.on('data', (d) => {
      errBytes += d.length;
      if (errBytes <= MAX_OUTPUT_BYTES) err += d;
    });

    // F-6. An EPIPE on stdin — the child exiting before the prompt is written —
    // was an unhandled 'error' event, which in Node is a process-level throw. One
    // fast-failing child took the whole bridge down, and every concurrent request
    // with it.
    child.stdin.on('error', (e) => {
      finish({ ok: false, error: `failed to send prompt: ${e.code || e.message}` });
    });

    child.on('error', (e) => finish({ ok: false, error: `spawn failed: ${e.message}` }));
    child.on('close', (code) => {
      // A final line with no trailing newline is still a frame. Without this the
      // result frame — hence REQ-SB-006's usage — is silently dropped whenever the
      // CLI does not terminate its last line, and the loss would be invisible.
      if (streamBuf.length > 0) {
        const tail = streamBuf;
        streamBuf = '';
        handleStreamLine(tail);
      }
      if (settled) return;   // an isolation abort already settled this call

      // ── NO CREDENTIAL: SAY WHAT TO SET, ON EVERY EXIT CODE ───────────────────
      //
      // Checked before the exit-code split because the CLI has reported this
      // condition with exit 0 (2.1.227) and with exit 1 (2.1.325). On the non-zero
      // path the caller used to get only `claude -p exited 1`, which tells an
      // operator nothing about the one thing they need to do.
      //
      // The message is a FIXED string. Nothing the CLI printed is interpolated into
      // the response or into this log line: an auth diagnostic is exactly the kind of
      // text that can quote back part of a rejected credential, and SEC-028 already
      // rules that host-process output does not cross to the caller.
      if (authFailed) {
        process.stderr.write(`claude-bridge: ${AUTH_FAILURE_MESSAGE}\n`);
        finish({ ok: false, error: AUTH_FAILURE_MESSAGE, argv: args, exitCode: code });
        return;
      }

      if (code === 0) {
        // `claude -p` EXITS 0 WHEN NOT LOGGED IN, writing its diagnostic to STDOUT.
        // Measured on 2.1.227 during the REQ-SB-SEC-021 evaluation:
        //   `Not logged in · Please run /login`, exit code 0.
        //
        // Resolving that straight to `{ok:true}` hands the login prompt to the
        // caller AS THE MODEL'S ANSWER. An LLM stage would then record a completed
        // analysis whose content is a login prompt — a scan that never ran,
        // reported as a scan that found nothing. That is scanner blindness with a
        // success code on it.
        //
        // CONSERVATIVE AND FAIL-CLOSED: the sentinel must START the output and the
        // whole payload must be short. A real analysis reply is neither, so this
        // cannot swallow legitimate output — the `ordinary output is untouched` arm
        // exists to keep that true. Over-detection costs a failed stage that says
        // why; under-detection costs a silent empty scan.
        //
        // INC-J: read `rawText` — the lines that were NOT frames — rather than raw
        // stdout, because on this transport a legitimate reply is NDJSON and would
        // never match anyway, while the diagnostic still arrives as bare prose. The
        // `|| out` fallback keeps the check alive for a child that emitted nothing
        // parseable at all, which is exactly the unauthenticated shape.
        const diagnostic = rawText || out;
        const head = diagnostic.trimStart();
        if (diagnostic.length < 400 && AUTH_DIAGNOSTIC_RE.test(head)) {
          process.stderr.write(`claude-bridge: ${AUTH_FAILURE_MESSAGE}\n`);
          finish({ ok: false, error: AUTH_FAILURE_MESSAGE, argv: args, exitCode: code });
          return;
        }

        // An `is_error` result on a clean exit. The CLI is saying its final text is an
        // error message (an upstream API error, a refused request); returning it as
        // `{ ok: true, text }` would record that message as the model's analysis.
        // The text itself stays on this side, for the same SEC-028 reason as stderr.
        if (resultIsError) {
          process.stderr.write(
            `claude-bridge: the CLI exited 0 with an is_error result frame; refusing to `
            + `return its text as an answer.\n`,
          );
          finish({
            ok: false,
            error: 'claude -p reported an error result (is_error)',
            argv: args,
            exitCode: code,
          });
          return;
        }

        // ── REQ-SB-SEC-018: NO VERIFICATION, NO RESULT ──────────────────────────
        //
        // The requirement is "positively verified PER INVOCATION". A clean exit
        // that described no session is not a verified invocation, it is an
        // UNVERIFIED one — and the SEC-039 discipline this file already follows
        // says unmonitored is never the same as clean. The concrete failure this
        // refuses: a CLI release that drops or renames the init frame would
        // otherwise leave every isolation assertion green by vacuity, which is
        // precisely the silent fail-open the row exists to remove.
        //
        // It also means an OLD `claude` that ignores `--output-format stream-json`
        // fails closed here rather than returning text through a transport whose
        // isolation nothing measured. That is the correct direction and it is
        // stated: an unverifiable host is a skipped analyzer, not a passing one.
        if (!isolation.checked || !isolation.verified) {
          if (isolation.reasonCode === null) isolation.reasonCode = 'no_init_frame';
          process.stderr.write(
            `claude-bridge: ISOLATION UNVERIFIED (REQ-SB-SEC-018) — the child exited 0 `
            + `without a usable system/init frame (${isolation.reasonCode}; frames=${frameCount}). `
            + `Refusing to return a result: this invocation cannot be shown to have run `
            + `in the session the bridge asked for.\n`,
          );
          finish({
            ok: false,
            error: `isolation verification failed: ${isolation.reasonCode}`,
            argv: args,
            exitCode: code,
          });
          return;
        }

        // The result frame's `result` is authoritative — it is the CLI's own
        // statement of the final answer. Assistant text is the fallback for a run
        // that streamed content and exited without one.
        const text = resultText !== null ? resultText : (frameCount > 0 ? assistantText : out);
        finish({ ok: true, text, argv: args, exitCode: code });
        return;
      }
      // SEC-028 (operator decision D2, 2026-08-10). The child's stderr USED TO be
      // interpolated into this response. It is output from a HOST process the
      // caller never saw — host paths, environment fragments, CLI diagnostics —
      // and the "the caller redacts its own inputs" argument at the top of this
      // file does not cover it.
      //
      // Rather than make the bridge a redaction chokepoint it explicitly declines
      // to be, the stderr simply does not leave the host: the container gets the
      // exit code, the operator gets the detail in the log below. The invariant
      // at the top of this file therefore stays TRUE as written.
      //
      // 0.2.2 (F3): "in the log" is not "safe". The runner's log is read with
      // `docker compose logs` and shipped wherever the operator ships logs, and this
      // process holds the operator's sign-in. So the text is masked before it is
      // written (`redactForLog`): held credential values, credential shapes, and any
      // long token run. Redact FIRST, then truncate, so a cut cannot split a secret
      // into a piece too short to recognise.
      if (err) {
        process.stderr.write(`claude-bridge: claude -p exited ${code}: ${redactForLog(err).slice(0, 2000)}\n`);
      }
      finish({ ok: false, error: `claude -p exited ${code}` });
    });

    child.stdin.end(prompt);
  });
}

/**
 * Every live child, so SIGINT/SIGTERM can reap the whole set (F-3).
 *
 * `detached: true` means a child is NOT killed when this process exits — which is
 * exactly what makes the process-group kill possible, and exactly why an explicit
 * shutdown reaper is now required. Without it, `launchctl unload` or Ctrl-C leaves
 * orphaned `claude` processes holding the operator's CPU indefinitely.
 */
const liveChildren = new Set();

const server = createServer((req, res) => {
  const requestId = randomUUID();
  const send = (status, obj) => {
    const body = JSON.stringify(obj);
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
  };

  // ── AUTH BEFORE ROUTE DISPATCH ──────────────────────────────────────────────
  //
  // This gate used to sit BELOW both route checks, which made `GET /health` an
  // unauthenticated endpoint returning `{ ok: true, bin: CLAUDE_BIN }` — the
  // absolute path of the `claude` binary on this workstation.
  //
  // WHY THAT REACHED FURTHER THAN "LOOPBACK-ONLY" SUGGESTS. The bind is
  // 127.0.0.1, but every container in the compose stack resolves
  // `host.docker.internal` under Docker Desktop and no `extra_hosts` scoping
  // exists. `n8n` runs USER-AUTHORED workflows — REQ-SB-SEC-003 names it for
  // exactly this reason — so "only the host can connect" was never the same
  // statement as "only the operator can connect". The path discloses the install
  // layout and, through `$HOME`, the account this runs as: the reconnaissance
  // step before the CR-03 cwd attack this file exists to prevent.
  //
  // ORDERING IS THE FIX, not moving the handler. Dropping `/health` below the
  // 404 guard would leave it permanently unreachable — the guard returns 404 for
  // every path that is not `POST /v1/complete`, so health would answer 404
  // forever and `install-claude-bridge-launchd.sh`'s 30s startup probe would
  // fail. Hoisting the gate instead also closes unauthenticated route
  // enumeration: an anonymous caller can no longer tell 404 from 401 and so
  // cannot learn which paths exist.
  //
  // `bin` is stripped as well as gated. Requiring auth alone would still hand the
  // path to any token holder, and the token is mounted into a container. The
  // installer already prints CLAUDE_BIN itself, host-side, so no legitimate
  // consumer loses anything.
  if (!authOk(req.headers.authorization)) return send(401, { ok: false, error: 'unauthorized' });
  if (req.method === 'GET' && req.url === '/health') return send(200, { ok: true });
  if (req.method !== 'POST' || req.url !== '/v1/complete') return send(404, { ok: false, error: 'not found' });

  let size = 0;
  const chunks = [];
  req.on('data', (c) => {
    size += c.length;
    if (size > MAX_BODY_BYTES) { req.destroy(); return; }
    chunks.push(c);
  });
  req.on('end', async () => {
    const rawBody = Buffer.concat(chunks);

    // ── REQ-SB-SEC-002: verify the signature over the RAW BYTES ────────────────
    //
    // Before `JSON.parse`, deliberately. Signing the re-serialisation is the classic
    // mismatch bug: key reordering, unicode escaping and whitespace normalisation
    // would all occur between what was verified and what is used.
    //
    // ONE GENERIC 401 for every failure — missing, unknown alg, bad timestamp,
    // malformed hex, wrong digest. Distinguishable failures are themselves an
    // oracle.
    //
    // The alg header is REQUIRED and must match exactly. No fallback, no default:
    // an algorithm field an attacker can set to `none` is the canonical
    // MAC-negotiation defect.
    //
    // REQ-SB-SEC-004 — the nonce is REQUIRED. A control that can be disabled by
    // omitting a header is not a control, so there is no "unsigned legacy caller"
    // path: `claude-bridge-client.ts` is the only signer in this repository
    // (verified by grepping the `x-bridge-*` header set across `backend/src`), and
    // it always sends one.
    //
    // `nonceOk` IS LOAD-BEARING AND NOT REDUNDANT WITH THE MAC. Measured by deleting
    // it: a request carrying NO `x-bridge-nonce` is then ACCEPTED (200). An absent
    // header reads as `undefined`, `undefined` triggers `canonicalMessage`'s `nonce = ''`
    // default, and the bridge reconstructs exactly the empty-nonce message an omitting
    // client signed — the digests agree. The MAC cannot refuse a field that both sides
    // agree to leave out; only an explicit shape gate can.
    const alg = req.headers['x-bridge-sig-alg'];
    const ts = req.headers['x-bridge-ts'];
    const sig = req.headers['x-bridge-sig'];
    const nonce = req.headers['x-bridge-nonce'];
    if (alg !== SIG_ALG || !skewOk(ts) || !nonceOk(nonce)
        || !sigOk(sig, createHmac('sha256', HMAC_KEY)
          .update(canonicalMessage(req.method, req.url, ts, rawBody, nonce)).digest())) {
      audit({ ts: new Date().toISOString(), requestId, event: 'signature_rejected' });
      return send(401, { ok: false, error: 'unauthorized' });
    }

    // Single-use, checked AFTER the MAC: only a key holder may add an entry, which
    // is what bounds the store. THE SAME GENERIC 401 as every other signature
    // failure — a distinguishable "replayed" answer is an oracle telling a capture
    // holder whether their timing beat the original request.
    if (!consumeNonce(String(nonce), ts)) {
      audit({ ts: new Date().toISOString(), requestId, event: 'signature_rejected', reason: 'nonce_replayed' });
      return send(401, { ok: false, error: 'unauthorized' });
    }

    let body;
    try { body = JSON.parse(rawBody.toString('utf8')); }
    catch { return send(400, { ok: false, error: 'invalid JSON' }); }
    const prompt = typeof body.prompt === 'string' ? body.prompt : '';
    if (!prompt) return send(400, { ok: false, error: 'prompt required' });
    /**
     * REQ-SB-SEC-037 — scan context, ECHOED into the audit record.
     *
     * The requirement names scanId, projectId, the canonical scan path and consent
     * state. This process cannot DERIVE any of them: it receives a prompt, not a
     * job, and the consent decision is taken container-side against
     * `projects.llm_analysis_enabled`. So they are accepted as caller-supplied
     * context and recorded AS SUCH — an audit record that says "the caller
     * asserted scan X" is honest and useful; one that silently omits the field
     * because the field was hard is neither.
     *
     * Recorded, never trusted: nothing here reaches argv, the child, or any
     * control decision. It is log metadata, shape-validated and length-capped so
     * a hostile caller cannot use the audit file as a write primitive (the same
     * reason `model` goes through MODEL_RE).
     *
     * C6-safe: optional fields on an existing request add no consumer and no
     * call volume.
     */
    const ctx = auditContext(body.context);
    // Validate BEFORE spawning. A refused model must not start a host process.
    let model;
    try {
      model = validateModel(body.model);
    } catch (e) {
      return send(e.statusCode ?? 400, { ok: false, error: e.message });
    }

    // SEC-024. Acquire BEFORE spawning, and after validation — a request that was
    // going to be refused must not occupy a slot while it waits for one.
    try {
      await acquireSlot();
    } catch (e) {
      audit({
        ts: new Date().toISOString(), id: requestId, outcome: 'rejected',
        reason: 'at_capacity', model: model ?? null, promptBytes: Buffer.byteLength(prompt),
        inFlight, queued: waiting.length,
      });
      return send(e.statusCode ?? 429, { ok: false, error: e.message });
    }

    // SEC-025. Cancellation keys off the RESPONSE socket, not the request.
    //
    // `req.on('close')` and `req.destroyed` are the obvious choice and are WRONG:
    // the request stream closes normally once its body has been consumed, and
    // `req.destroyed` becomes true at that point for a perfectly healthy request.
    // Using either meant every successful call looked like a client that had hung
    // up — the response was suppressed and callers blocked until their own
    // timeout. Measured: it turned the whole bridge suite into 30s timeouts.
    //
    // `res.writableFinished` is the discriminator. On `res.on('close')` it is
    // TRUE when we finished replying and FALSE when the peer vanished first.
    const ac = new AbortController();
    const onResClose = () => { if (!res.writableFinished) ac.abort(); };
    res.on('close', onResClose);

    const startedAt = Date.now();
    let result;
    try {
      result = await runClaude(prompt, model, ac.signal);
    } finally {
      res.off('close', onResClose);
      releaseSlot();
    }

    // SEC-037. Metadata only — never the prompt, never the model output.
    audit({
      ts: new Date().toISOString(),
      id: requestId,
      outcome: result.ok ? 'ok' : 'error',
      error: result.ok ? null : result.error,
      truncated: result.truncated === true,
      // REQ-SB-009: a timeout that salvaged partial output is a materially
      // different event from one that salvaged nothing, and the audit trail is
      // where an operator reconstructs which happened.
      partial: result.partial === true,
      model: model ?? null,
      promptBytes: Buffer.byteLength(prompt),
      responseBytes: result.ok
        ? Buffer.byteLength(result.text ?? '')
        : Buffer.byteLength(result.partialText ?? ''),
      // ── REQ-SB-SEC-037, the fields this record shipped without ──────────────
      //
      // The row names twelve. Eight were missing until 2026-08-15, found by the
      // wave-4 adversarial pass. What this process KNOWS it now records; what it
      // provably cannot know it records as an explicit null WITH a reason,
      // never by omission — the NFR-SB-O001 `not_recorded` discipline, because a
      // missing key reads as "nobody asked".
      uid: typeof process.getuid === 'function' ? process.getuid() : null,
      // The exact argv handed to the host binary. Safe to log verbatim: it is
      // constructed here from constants plus the SHAPE-VALIDATED model, carries
      // no prompt and no scan content, and is the artifact an auditor needs to
      // confirm which containment flags were actually in force for this call.
      argv: result.argv ?? null,
      exitCode: result.exitCode ?? null,
      // Where the egress actually went. Constant by construction on this
      // transport: the host CLI, under the operator's own subscription
      // credentials, which reaches Anthropic. Recorded so the log answers
      // "where did this leave" without the reader inferring it from the design.
      egress: RUNNER_CONTAINER
        ? { via: 'claude-cli-runner-container', bin: CLAUDE_BIN, endpoint: 'anthropic (credential the operator gave the llm-runner container)' }
        : { via: 'claude-cli-host', bin: CLAUDE_BIN, endpoint: 'anthropic (host subscription auth)' },
      // ── REQ-SB-006 (INC-J) — REAL usage, from the CLI's own result frame ────
      //
      // This field was `null` with the reason `not_available_text_output_format`
      // for the life of the text transport. It is now the counts the host
      // actually reported. Still an explicit null WITH a reason when no result
      // frame arrived (a timeout, a kill, an isolation abort): the NFR-SB-O001
      // discipline holds — a missing key reads as "nobody asked", and an
      // ESTIMATE written here would read as a measurement, which is worse than
      // either.
      tokenUsage: result.usage ?? null,
      tokenUsageReason: result.usage
        ? 'reported_by_stream_json_result_frame'
        : 'no_result_frame_on_this_call',
      // REQ-SB-009 — progress is auditable, not just live: an operator
      // reconstructing a slow scan needs to see that frames were arriving.
      progressEvents: result.progressEvents ?? 0,
      firstProgressMs: result.firstProgressMs ?? null,
      // REQ-SB-SEC-018 — the verdict, beside the detail in `tripwire.isolation`.
      isolation: result.isolation ?? null,
      // Caller-asserted context (see auditContext). Null when not supplied.
      scanId: ctx.scanId,
      projectId: ctx.projectId,
      // See auditContext: withheld to keep NFR-SB-S002's signed premise true.
      scanPath: null,
      scanPathReason: 'withheld_no_path_parameter_on_this_transport',
      consent: ctx.consent,
      contextSource: 'caller_asserted',
      // REQ-SB-SEC-039 — the FULL tripwire detail, host-side only.
      //
      // Named `tripwire` because REQ-SB-SEC-038's remaining arms (the global
      // CLAUDE.md/MEMORY.md hash arm, the sampled egress arm) belong under this same
      // key rather than under three sibling ones. Additive: any consumer of
      // `audit.jsonl` must tolerate it, and nothing is renamed or removed
      // (architecture plan §11 item 5).
      //
      // Metadata only, like every other field here: slug NAMES and the scratch PATH,
      // never a file's contents and never the prompt.
      tripwire: result.containmentAudit ?? null,
      durationMs: Date.now() - startedAt,
      inFlight,
      queued: waiting.length,
    });

    // A client that has already hung up has nothing to receive; writing to a
    // destroyed socket throws. Guard on the RESPONSE only — see the note above
    // for why the request's state is not a usable signal here.
    if (!res.writableEnded && !res.destroyed) {
      // REQ-SB-SEC-039 / SEC-028. The container gets the three containment BOOLEANS
      // (`result.containment`) and never the detail: no slug name, no projects path,
      // no scratch path. Deleted explicitly rather than by building an allowlisted
      // copy, because this response object has grown fields five times and an
      // allowlist would have silently dropped one of them; a delete of the one
      // host-only key fails loudly in review instead.
      //
      // NFR-SB-O001 / SEC-028 §4(d.2) SIGNED EXCEPTION (operator, 2026-08-17). The
      // ONE host-side observation that now crosses is the RESOLVED MODEL NAME, and it
      // crosses as its own top-level `resolvedModel` field set in `finish()` — NOT by
      // relaxing this delete. `containmentAudit.isolation.model` is the same value and
      // is still deleted with the rest of that envelope, deliberately: the exception is
      // one string, not "the isolation audit is disclosable now". Adding a second
      // host-only field to the response — a path, a slug, the key coverage — is a new
      // §4(d.2) decision and turns the narrowed tripwire in
      // `claude-bridge.security.test.ts` red.
      //
      // ── Q33 (operator ruling, 2026-08-17): `argv` NO LONGER CROSSES ──────────
      //
      // `args` carries `'--mcp-config', MCP_CONFIG_FILE`, and MCP_CONFIG_FILE is an
      // ABSOLUTE HOST PATH — by default `/var/folders/<..>/<user-hash>/T/
      // claude-bridge-empty-mcp.json`, which discloses the host's tmpdir layout and,
      // on macOS, a per-user hash. It has been crossing since the flag was added. The
      // §4(d.2) tripwire ALLOWLISTED it at the time, explicitly as "disclosed but
      // unfixed" — the operator has now ruled REDACT rather than sign, so the
      // allowlist entry is gone and this delete is what the arm now measures.
      //
      // STRIPPED ENTIRELY rather than scrubbed to placeholders. Three reasons, in
      // order of weight:
      //   1. Nothing consumes it. `claude-bridge-client.ts` never reads `argv`; it
      //      was never a container-side diagnostic, only an incidental one.
      //   2. A scrubber is a DENYLIST over VALUES — it catches the path shapes
      //      somebody thought of. The failure §4(d.2) exists for is the argument
      //      nobody classified, and every future `args.push` would silently inherit
      //      the scrubber's blind spots. Deleting the key is a denial over NAMES,
      //      which is the same discipline the tripwire itself is built on, and it
      //      needs no re-review when argv grows.
      //   3. Nothing is lost. The audit record above still writes `argv` VERBATIM,
      //      host-side, 0600 — which is where an auditor reconstructs which
      //      containment flags were in force, and where it always belonged.
      const clientResult = { ...result };
      delete clientResult.containmentAudit;
      delete clientResult.argv;
      send(result.ok ? 200 : 502, clientResult);
    }
  });
});

/**
 * F-3 — reap the process groups on shutdown.
 *
 * Idempotent: `launchctl` sends SIGTERM and then SIGKILL, and Ctrl-C can be
 * pressed twice. Reaping runs once; a second signal exits immediately rather than
 * re-walking a set that is already being torn down.
 */
let shuttingDown = false;
function shutdown(sig) {
  if (shuttingDown) process.exit(1);
  shuttingDown = true;
  process.stderr.write(`claude-bridge: ${sig} — killing ${liveChildren.size} in-flight child process group(s)\n`);
  for (const child of liveChildren) {
    try { process.kill(-child.pid, 'SIGKILL'); }
    catch { try { child.kill('SIGKILL'); } catch { /* already gone */ } }
  }
  liveChildren.clear();
  audit({ ts: new Date().toISOString(), outcome: 'shutdown', signal: sig });
  server.close(() => process.exit(0));
  // Do not wait indefinitely on keep-alive sockets for a shutdown that was asked
  // for explicitly.
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

/**
 * INC-N — a bind failure must be a REFUSAL, not a crash.
 *
 * `listen` had a success callback and no `'error'` handler, so an `EADDRINUSE` was an
 * unhandled `'error'` event: Node rethrows it, prints a V8 stack, and exits 1. Every
 * programmatic starter in this repository spawns this file under `stdio: 'ignore'`, so
 * that stack goes nowhere and the caller cannot tell "failed to bind" from "started
 * fine". In a component whose entire job is containment, a startup failure that reads
 * as a healthy start is a fail-open.
 *
 * THE LIFECYCLE IS DELIBERATELY UNCHANGED. An unhandled emitter error already ended the
 * process with status 1; this handler ends it the same way, on the same events. The
 * only thing that changes is the VOCABULARY — the same
 * `claude-bridge: REFUSING TO START — …` line that `assertSafeExecutionContext`'s
 * `refuse()` writes for every other startup refusal, which is what the operator greps
 * for in the launchd `StandardErrorPath` log, and which names the code and the address
 * so a port collision is distinguishable from a permission denial.
 *
 * Registered BEFORE `listen` so the very first `'error'` — which arrives on the next
 * tick after a failed bind — already has a listener.
 */
server.on('error', (e) => {
  const code = e?.code || e?.message || 'unknown error';
  const hint = code === 'EADDRINUSE'
    ? ' Another process already owns that address — stop it, or set CLAUDE_BRIDGE_PORT to a free port.'
    : code === 'EACCES'
      ? ' The user this runs as is not permitted to bind that address.'
      : '';
  process.stderr.write(
    `claude-bridge: REFUSING TO START — cannot bind ${HOST}:${PORT}: ${code}.${hint}\n`,
  );
  process.exit(1);
});

server.listen(PORT, HOST, () => {
  process.stdout.write(
    `claude-bridge listening on http://${HOST}:${PORT}  token-file=${TOKEN_FILE}\n` +
    (RUNNER_CONTAINER
      ? `  runner-container mode: reachable only on the compose network(s) this container joins; no host port is published\n`
      : `  host mode (legacy, unsupported as a product transport): containers reach this as http://host.docker.internal:${PORT}\n`) +
    `  concurrency=${MAX_CONCURRENT} queue=${MAX_QUEUE} outputCap=${MAX_OUTPUT_BYTES}B\n` +
    `  audit=${AUDIT_FILE}  mcp-config=${MCP_CONFIG_FILE}\n` +
    `  models=${ALLOWED_MODELS.length ? ALLOWED_MODELS.join(',') : 'shape-allowlist only'}\n`,
  );
});
