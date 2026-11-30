/**
 * NFR-SB-R001 + REQ-SB-SEC-043 — THE FAULT-INJECTION MATRIX.
 *
 * ── What this closes ─────────────────────────────────────────────────────────
 * Both rows were REFUTED on 2026-08-15 for the same reason: the matrix they each
 * name did not exist.
 *
 *   NFR-SB-R001 (`docs/BRD-scanner-blindness.md:758`)
 *     "Fault-injection matrix: runner absent, bridge unreachable, auth expired,
 *      process killed, timeout, malformed output — each asserted to degrade the
 *      score and surface a skip."   Six modes.
 *
 *   REQ-SB-SEC-043 (`docs/BRD-scanner-blindness.md:639`)
 *     "…extended with bridge-specific modes: unauthenticated caller, bind-address
 *      misconfiguration, allowlist violation, forbidden flag present,
 *      isolation-verification failure, concurrency cap exceeded, output cap
 *      exceeded, TOCTOU detection, anchor-validation failure. Each MUST degrade
 *      the score and surface a skip; none may fall back to the metered transport.
 *      … Matrix test, one case per mode. Static test: no metered-transport
 *      fallback path exists."   Nine modes plus a static clause.
 *
 * Before this file, ONE of the fifteen was asserted end-to-end: bridge-unreachable,
 * at `llm-verifier.test.ts:446` ("a BRIDGE outage is attributed to the bridge").
 *
 * ── The two assertions every arm makes, and why BOTH ─────────────────────────
 * Both rows say "degrade the score AND surface a skip", and the conjunction is the
 * whole point. A skip that never reaches `scanners_executed` is a log line; a score
 * drop with no named reason is an unexplained number. The 976 incident (BRD fact
 * (c)) was a scan with skipped analyzers and a near-perfect score — so each arm
 * asserts:
 *
 *   (a) the mode's `skipReason` survives into a `scanners_executed` entry, and
 *   (b) `calculateQualityScore` over that entry returns < 1000.
 *
 * ── WHAT IS REAL HERE, AND WHAT IS STUBBED ───────────────────────────────────
 * Only `fetch`, `db`, `env` and `logger` are replaced. Everything the assertions
 * are ABOUT is the shipped code:
 *
 *   - the real `claude-bridge-client.ts` builds the error (`claude bridge error
 *     ${status}: ${body.error}`) and decides partial-vs-total,
 *   - the real `llm-verifier.ts` selects the transport, catches, and computes
 *     `allBridge` — the `llm_bridge_unavailable` / `llm_stage_error` discriminator,
 *   - the real `quality-score.ts` applies the coverage ceiling.
 *
 * A fault is therefore injected AT THE WIRE, in the shape the host bridge actually
 * puts on it, and everything downstream of the socket is production code.
 *
 * ── NON-VACUITY, four independent mechanisms ─────────────────────────────────
 *   1. SOURCE-PINNED FAULTS. Every injected `error` string is checked against the
 *      literal in `scripts/claude-bridge.mjs` (T-FM0a). An invented fault — one the
 *      bridge cannot emit — fails the suite instead of passing it.
 *   2. A CLEAN CONTROL (T-FM0c). The same harness, with a healthy wire, produces
 *      `score === 1000` and no skip. Without it every `< 1000` below could be an
 *      artifact of the harness rather than of the fault.
 *   3. PER-ARM PROOF OF INJECTION. Each arm asserts the bridge socket was hit
 *      exactly once and that the recorded `coverage.error` contains the fault's own
 *      distinguishing token — not merely that "something failed".
 *   4. AN ARMED METERED TRANSPORT. `ANTHROPIC_API_KEY` is set, and the stub answers
 *      `api.anthropic.com` with a SUCCESSFUL verdict. A fallback would therefore
 *      make an arm pass on the wrong transport; instead every arm asserts the
 *      metered endpoint was never contacted. That is REQ-SB-SEC-043's "none may
 *      fall back to the metered transport", asserted behaviourally per mode.
 *
 * ── WHAT THIS FILE DOES NOT DO ───────────────────────────────────────────────
 * It does not duplicate the single-mode arms it builds on. Each is cited at its
 * own location and its fixtures stay there:
 *
 *   | mode              | the arm that owns the fixture                            |
 *   |-------------------|----------------------------------------------------------|
 *   | bridge unreachable| `llm-verifier.test.ts:446` (attribution, skipHint text)  |
 *   | auth (401/signing)| `claude-bridge.security.test.ts:1580,1588` (real bridge) |
 *   | auth (CLI exit 0) | `claude-bridge.security.test.ts:1607` (real bridge)      |
 *   | timeout / abort   | `claude-bridge-client.test.ts:172,188` (signal wiring)   |
 *   | process kill      | `scripts/claude-bridge.mjs` killTree / SEC-025           |
 *   | TOCTOU window     | `sec-042-injection-channels.test.ts:943` (reproduction)  |
 *
 * Those prove the MECHANISM. This file proves the CONSEQUENCE: that each mechanism,
 * when it fires, lands a skip in the scan record and moves the score.
 *
 * It also does not touch the transport clause of SEC-043 in its absolute form. The
 * second Anthropic transport in `llm-verifier.ts` is HELD by a signed operator
 * decision (`docs/security/residual-risks/REQ-SB-015.md`, scope addendum naming
 * this very row). T-FM3 below is written as the SEC-014 conditional so it stays
 * honest under that hold — see its own header.
 *
 * ── TWO MODES ARE RESIDUALS, AND THEY ARE FLAGGED ────────────────────────────
 * See the FLAGS block at the foot of this file. TOCTOU detection and
 * anchor-validation failure do NOT degrade the score today. Their arms assert
 * TODAY'S behaviour, inverted, so the gap is visible and so the arm goes red the
 * moment someone closes it.
 *
 * There were THREE. Isolation-verification failure (FM-13) was the third until
 * 2026-08-15, when `claude-bridge-client.ts` began reading `body.containment` and
 * refusing a response it cannot show to have run contained (REQ-SB-SEC-039). Its
 * residual said, in its own words, "add FM-13 to MODES" when that landed — so the
 * mode is now a table row like any other, with the shapes a row cannot express
 * (absent envelope, `checked:false`, the `scratchRemoved` warn-not-refuse
 * asymmetry) held by T-FM4 below.
 *
 * No network. No running stack. No spawn.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

// ─── environment ──────────────────────────────────────────────────────────────
//
// The bridge is CONFIGURED (url + bearer + hmac key) so `bridgeConfigured()` is
// true and the bridge branch is the one taken. `ANTHROPIC_API_KEY` is deliberately
// NON-EMPTY: the metered fallback is ARMED, so any arm that reaches it would find a
// working transport and go green. Mechanism 4 in the header.
const mockEnv = {
  ANTHROPIC_API_KEY: 'metered-key-that-must-never-be-used',
  CLAUDE_BRIDGE_URL: 'http://host.docker.internal:8787',
  // 0.2.2: with BOTH transports configured the operator must say which one to use
  // (llm-transport.ts), so the runner is named here. That keeps this matrix's premise
  // exactly as it was, and makes it stricter: the runner is the chosen transport, the
  // metered transport above is still armed, and no failure mode may fall back to it.
  LLM_TRANSPORT: 'runner',
  CLAUDE_BRIDGE_TOKEN: 'bridge-bearer-for-tests',
  CLAUDE_BRIDGE_TOKEN_FILE: undefined as string | undefined,
  CLAUDE_BRIDGE_HMAC_KEY: 'bridge-hmac-for-tests',
  CLAUDE_BRIDGE_HMAC_KEY_FILE: undefined as string | undefined,
  LLM_VERIFY_MODEL: 'claude-haiku-test',
  LLM_VERIFY_MAX_FINDINGS: 10,
  LLM_SCAN_MAX_TOTAL_TOKENS: 2_000_000,
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return true; },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

// NOTHING ELSE IS MOCKED — deliberately. `llm-verifier.test.ts` narrows
// `./llm-agent.js` to two exports to keep its import graph small; this file needs the
// REAL module graph, because `sanitizeFindingPath` (imported from `llm-vuln-scan.ts`
// for the anchor-validation residual) reaches it, and because the point of this suite
// is that a fault traverses shipped code end to end.

// ─── the wire ─────────────────────────────────────────────────────────────────

/** What the socket does on the next call. */
type Wire =
  | { kind: 'http'; status: number; body: Record<string, unknown> }
  | { kind: 'reject'; error: Error };

/** A verdict in the shape `parseVerification` accepts. */
const CLEAN_VERDICT = JSON.stringify({
  verified: false,
  reasoning: 'not reachable from any entry point',
  confidence: 0.9,
});

/**
 * REQ-SB-SEC-039 — the containment verdict a HEALTHY bridge returns.
 *
 * Required on every `ok:true` body in this file since the client began refusing
 * responses it cannot show to have run contained (`claude-bridge-client.ts`,
 * BridgeContainmentError). Omitting it no longer means "not under test" — it means
 * "an old bridge", which is itself a refusal. Spelled out rather than defaulted so
 * each arm states which world it is in.
 */
const CLEAN_CONTAINMENT = { checked: true, violation: false, scratchRemoved: true };

/**
 * REQ-SB-SEC-018 (INC-J) — the ISOLATION verdict a healthy bridge returns.
 *
 * The exact counterpart of `CLEAN_CONTAINMENT` above, added when the client began
 * refusing any `ok:true` response that cannot be shown to have run in the session
 * the bridge asked for (`claude-bridge-client.ts`, BridgeIsolationError). Same rule
 * as its neighbour: omitting it is not "not under test", it is "a bridge older than
 * INC-J", which is itself a refusal.
 */
const CLEAN_ISOLATION = { checked: true, verified: true, deviation: false, reasonCode: null };

let wire: Wire = {
  kind: 'http',
  status: 200,
  body: { ok: true, text: CLEAN_VERDICT, containment: CLEAN_CONTAINMENT, isolation: CLEAN_ISOLATION },
};
/** Every URL the bridge socket saw. */
const bridgeHits: string[] = [];
/** Every URL the METERED transport saw. Must stay empty on every arm. */
const meteredHits: string[] = [];

vi.stubGlobal('fetch', async (url: unknown, _init?: unknown) => {
  const u = String(url);

  if (u.includes('api.anthropic.com')) {
    meteredHits.push(u);
    // Answers SUCCESSFULLY on purpose. A metered fallback must not be detectable
    // only by its failure — if the fallback existed and worked, the score assertion
    // would pass and only the `meteredHits` assertion would catch it. Both are
    // asserted, so neither shape of regression is invisible.
    return {
      ok: true,
      status: 200,
      json: async () => ({
        content: [{ type: 'text', text: CLEAN_VERDICT }],
        model: 'claude-haiku-test',
        usage: { input_tokens: 10, output_tokens: 5 },
      }),
      text: async () => '',
    } as unknown as Response;
  }

  bridgeHits.push(u);
  if (wire.kind === 'reject') throw wire.error;
  return {
    ok: wire.status >= 200 && wire.status < 300,
    status: wire.status,
    json: async () => wire.kind === 'http' ? wire.body : {},
    text: async () => '',
  } as unknown as Response;
});

import { verifyTopFindingsForScan } from './llm-verifier.js';
import { sanitizeFindingPath } from './llm-vuln-scan.js';
import { calculateQualityScore } from '../assurance/quality-score.js';
import { skipReasonUnionMembers } from '../../../tests/helpers/skip-reason-union.js';
import type { ScannerResult } from '../../types/index.js';

/** From `backend/src/services/scanners/`, four levels up is the repo root.
 *  Same derivation as `inc-a-claude-exec-containment.test.ts:52`. */
const REPO_ROOT = path.resolve(__dirname, '../../../..');
const BRIDGE_SRC = readFileSync(path.join(REPO_ROOT, 'scripts/claude-bridge.mjs'), 'utf8');
const CLIENT_SRC = readFileSync(path.join(__dirname, 'claude-bridge-client.ts'), 'utf8');
const QUEUE_SRC = readFileSync(
  path.join(__dirname, '..', 'queue', 'scan.queue.ts'), 'utf8',
);

// ─── the database, routed the same way `llm-verifier.test.ts` routes it ───────
//
// Reused rather than re-derived: the routing rules (both `FROM findings` shapes,
// the consent probe, the UPDATE sink) were established there with a measured
// rationale for each branch. Only the parts this suite exercises are kept.

function sqlText(q: { strings: readonly string[] }): string {
  return q.strings.join(' ').replace(/\s+/g, ' ').trim();
}

const CANDIDATE_FINDING = {
  title: 'SQL injection',
  severity: 'high',
  scanner: 'opengrep',
  rule_id: 'R1',
  cwe_id: 'CWE-89',
  file_path: 'src/db.ts',
  line_number: 42,
  description: 'Unparameterized query',
  code_snippet: 'const q = "SELECT 1";',
  metadata: {},
  exploitability: 'confirmed',
};

function routeDb(): void {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const t = sqlText(q);
    // ORDER IS LOAD-BEARING. The single-finding read ALSO selects
    // `p.llm_analysis_enabled` (it JOINs to projects for the opt-in), so a consent
    // branch matched on that column alone swallows it and returns a row with no
    // `exploitability` — the stage then bails before the transport and every arm
    // fails for a reason unrelated to the fault. Measured. The consent probe is
    // matched on its own FROM clause instead.
    if (t.includes('FROM scans s JOIN projects p')) {
      return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
    }
    if (t.includes('SELECT id FROM findings')) {
      return Promise.resolve({ rows: [{ id: 'f1' }] });
    }
    if (t.includes('FROM findings f') || t.includes('FROM findings WHERE id')) {
      return Promise.resolve({ rows: [{ ...CANDIDATE_FINDING, llm_analysis_enabled: true }] });
    }
    return Promise.resolve({ rows: [] });
  });
}

// ─── scanners_executed ────────────────────────────────────────────────────────

/**
 * `scan.queue.ts:1012`'s mapper, mirrored.
 *
 * It is a closure inside `createScanWorker` and cannot be imported. A mirror is a
 * liability exactly once — when it drifts from the original — so T-FM0b reads the
 * real block and asserts the three fields this suite depends on are the ones the
 * queue actually copies. The mirror is not evidence about itself.
 */
function toExecutedEntry(r: ScannerResult) {
  return {
    scanner: r.scanner,
    success: r.success,
    skipped: r.skipped || false,
    skipReason: r.skipReason || null,
    skipHint: r.skipHint || null,
    findings: r.findings.length,
    duration: r.duration,
    error: r.error || null,
    evidence: r.evidence || null,
  };
}

const NO_FINDINGS = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

/** Score the scan exactly as `scan.queue.ts:1052` does: over `scanners_executed`. */
function scoreOver(entries: ReturnType<typeof toExecutedEntry>[]) {
  return calculateQualityScore(NO_FINDINGS, undefined, entries);
}

// ─── the matrix ───────────────────────────────────────────────────────────────

interface Mode {
  /** Matrix id, stable across renames. */
  id: string;
  /** The BRD's own words for the mode. */
  mode: string;
  /** Which row(s) require this arm. A mode named by both is ONE arm, cited twice. */
  rows: string[];
  /** How the fault arrives at the container's socket. */
  wire: Wire;
  /**
   * The literal in `scripts/claude-bridge.mjs` this fault is a rendering of, or
   * `null` when the fault never reaches the bridge's response writer (a refused
   * connection, an aborted request). Pinned by T-FM0a.
   */
  bridgeLiteral: string | null;
  /** A token from the fault that MUST appear in the recorded coverage error. */
  errorToken: string;
  /** The reason the shipped classifier produces. */
  expectSkipReason: string;
  /** Notes carried into the final report. */
  note?: string;
}

/**
 * The union of NFR-SB-R001's six and REQ-SB-SEC-043's nine, deduplicated.
 *
 * Thirteen behavioural arms here; the remaining two SEC-043 modes are residuals and
 * have their own inverted arms below (a residual cannot sit in a table whose every
 * row asserts `< 1000`, because its whole content is that the score does NOT move).
 * FM-13 was a residual and is now row thirteen — see the file header.
 */
const MODES: Mode[] = [
  {
    id: 'FM-01',
    mode: 'runner absent — the host `claude` binary is not there to spawn',
    rows: ['NFR-SB-R001'],
    // `child.on('error', …)` → `finish({ok:false})` → `send(502, …)`.
    wire: { kind: 'http', status: 502, body: { ok: false, error: 'spawn failed: spawn ENOENT' } },
    bridgeLiteral: 'spawn failed: ${e.message}',
    errorToken: 'spawn failed',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'A-001 assumes the CLI is present. This is the arm for when it is not: the bridge '
      + 'answers 502 and the stage skips loudly rather than returning an empty analysis.',
  },
  {
    id: 'FM-02',
    mode: 'bridge unreachable — nothing is listening',
    rows: ['NFR-SB-R001'],
    // `fetch` REJECTS. No status, no body — the client's catch is the only handler.
    wire: { kind: 'reject', error: new TypeError('fetch failed') },
    bridgeLiteral: null,
    errorToken: 'fetch failed',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'The one mode that already had an end-to-end arm (llm-verifier.test.ts:446). Kept '
      + 'here as the matrix row, WITHOUT re-asserting that arm’s skipHint wording.',
  },
  {
    id: 'FM-03',
    mode: 'auth expired — the host CLI session is no longer logged in',
    rows: ['NFR-SB-R001'],
    wire: {
      kind: 'http',
      status: 502,
      body: { ok: false, error: 'claude CLI is not logged in: the llm-runner container has no usable Claude credential. ' },
    },
    // 0.2.2: the bridge's auth-failure text changed (it now says what to set, and is
    // returned on a non-zero exit as well as on exit 0). Still pinned to the bridge's
    // own source literal, which is the point of this field.
    bridgeLiteral: 'claude CLI is not logged in: the llm-runner container has no usable Claude credential. ',
    errorToken: 'not logged in',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'The exit-0 case is the dangerous one and the bridge already converts it to a '
      + 'failure (claude-bridge.security.test.ts:1607). This arm proves the conversion '
      + 'is not wasted: the failure becomes a scored skip rather than an empty result.',
  },
  {
    id: 'FM-04',
    mode: 'process killed — the host process died on a signal',
    rows: ['NFR-SB-R001'],
    // `close` with a null code (signalled, not exited) renders as the string "null".
    wire: { kind: 'http', status: 502, body: { ok: false, error: 'claude -p exited null' } },
    bridgeLiteral: 'claude -p exited ${code}',
    errorToken: 'exited null',
    expectSkipReason: 'llm_bridge_unavailable',
  },
  {
    id: 'FM-05',
    mode: 'timeout — the host call exceeded the bridge wall clock',
    rows: ['NFR-SB-R001'],
    // REQ-SB-009: a timeout MAY carry salvaged output. It is still `ok:false`, and
    // `partial:true` is the discriminator. The partial must NOT rescue the arm.
    wire: {
      kind: 'http',
      status: 502,
      body: {
        ok: false,
        error: 'claude -p exceeded 600000ms',
        partial: true,
        partialText: '{"verified": false, "reasoning": "half an ans',
      },
    },
    bridgeLiteral: 'claude -p exceeded ${CALL_TIMEOUT_MS}ms',
    errorToken: 'exceeded',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'Salvaged partial output rides along on the error (REQ-SB-009) and is EVIDENCE, '
      + 'never an answer — this arm is what proves the distinction survives into the '
      + 'score. The client-side abort half is owned by claude-bridge-client.test.ts:172.',
  },
  {
    id: 'FM-06',
    mode: 'malformed output — a 200 whose body is not a verdict',
    rows: ['NFR-SB-R001'],
    wire: {
      kind: 'http',
      status: 200,
      // Containment is CLEAN here on purpose: this mode is about the MODEL's output
      // being junk, not about the host. Without the flag the SEC-039 refusal would
      // fire first and the arm would pass for the wrong reason.
      body: {
        ok: true,
        text: 'I was unable to complete the review at this time.',
        containment: CLEAN_CONTAINMENT,
        isolation: CLEAN_ISOLATION,
      },
    },
    bridgeLiteral: null,
    errorToken: 'No JSON found',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'FLAGGED — MISATTRIBUTION. The transport succeeded; the MODEL produced junk. '
      + '`parseVerification` throws after `transportOut.transport` is already `bridge`, '
      + 'so `allBridge` is true and the operator is sent to restart a healthy bridge. '
      + 'R001 is satisfied (loud, scored skip); Q12’s attribution rule is not.',
  },
  {
    id: 'FM-07',
    mode: 'unauthenticated caller — the bearer/signature is rejected',
    rows: ['REQ-SB-SEC-043'],
    wire: { kind: 'http', status: 401, body: { ok: false, error: 'unauthorized' } },
    bridgeLiteral: "send(401, { ok: false, error: 'unauthorized' })",
    errorToken: '401',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'The bridge-side half (unsigned, wrongly-signed, body-tampered) is measured '
      + 'against the real bridge at claude-bridge.security.test.ts:1580-1600.',
  },
  {
    id: 'FM-08',
    mode: 'bind-address misconfiguration — the bridge is not on a reachable interface',
    rows: ['REQ-SB-SEC-043'],
    wire: {
      kind: 'reject',
      error: new Error('connect ECONNREFUSED 127.0.0.1:8787'),
    },
    bridgeLiteral: null,
    errorToken: 'ECONNREFUSED',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'FLAGGED — INDISTINGUISHABLE FROM FM-02. The bridge binds `127.0.0.1` only '
      + '(claude-bridge.mjs:65, listen at :1465); a container that cannot resolve the '
      + 'host alias gets a refused connection, byte-identical to "the bridge is down". '
      + 'Fail-safe holds (both score < 1000), but the skipHint sends the operator to '
      + '"check the bridge is running" when the bridge is running fine.',
  },
  {
    id: 'FM-09',
    mode: 'allowlist violation — a model outside ALLOWED_MODELS',
    rows: ['REQ-SB-SEC-043'],
    wire: { kind: 'http', status: 400, body: { ok: false, error: 'model not allowed' } },
    bridgeLiteral: 'model not allowed',
    errorToken: 'model not allowed',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'The model allowlist is the ONLY allowlist this transport has: the bridge takes '
      + 'no path parameter (NFR-SB-S002 "there is no targetDir to reject", '
      + 'bridge-static-clauses.test.ts:128), so there is no root allowlist to violate. '
      + 'Refused BEFORE any spawn — validation precedes acquireSlot (claude-bridge.mjs:1313).',
  },
  {
    id: 'FM-10',
    mode: 'forbidden flag present — a prohibited flag reached the final argv',
    rows: ['REQ-SB-SEC-043'],
    // See T-FM2 for why this is the observable: the throw is never converted to a
    // response, so the container sees its own abort and nothing else.
    wire: {
      kind: 'reject',
      error: Object.assign(new Error('The operation was aborted due to timeout'), {
        name: 'TimeoutError',
      }),
    },
    bridgeLiteral: null,
    errorToken: 'aborted',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'FLAGGED — NO DIAGNOSTIC REACHES THE CONTAINER. `assertNoForbiddenFlags` THROWS '
      + '(claude-bridge.mjs:788) and `await runClaude(...)` sits in a `try/finally` with '
      + 'NO `catch` (:1349-1355), so the rejection escapes the request handler: the '
      + 'caller is answered by its own AbortSignal, not by a 500. Fail-safe direction '
      + 'holds — this arm proves the score still degrades — but the mode is '
      + 'indistinguishable from a timeout. Structural half pinned by T-FM2.',
  },
  {
    id: 'FM-11',
    mode: 'concurrency cap exceeded — the semaphore queue is full',
    rows: ['REQ-SB-SEC-043'],
    wire: { kind: 'http', status: 429, body: { ok: false, error: 'bridge at capacity' } },
    bridgeLiteral: 'bridge at capacity',
    errorToken: 'at capacity',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'SEC-024. A 429 is the mode most likely to be read as "retry later, no harm done"; '
      + 'this arm pins that a shed request is a COVERAGE GAP, not a free pass.',
  },
  {
    id: 'FM-12',
    mode: 'output cap exceeded — the response was truncated and discarded',
    rows: ['REQ-SB-SEC-043'],
    wire: {
      kind: 'http',
      status: 502,
      body: {
        ok: false,
        error: 'output exceeded 5242880 bytes and was discarded',
        truncated: true,
      },
    },
    bridgeLiteral: 'output exceeded ${MAX_OUTPUT_BYTES} bytes and was discarded',
    errorToken: 'output exceeded',
    /**
     * CHANGED 2026-08-16, and declared rather than quietly edited: this row asserted
     * `llm_bridge_unavailable` from the day it was written.
     *
     * That expectation was CORRECT about the shipped behaviour and WRONG about the
     * requirement. REQ-SB-SEC-026 does not stop at "never a clean result" — the
     * bridge half had that covered — it requires the truncation to be "recorded as a
     * partial-result state" with "the truncation flagged in the report". The client
     * read `ok:false`, dropped `truncated`, and the scan record got the generic
     * transport-outage code, whose own remediation prose is "check the bridge is
     * running and reachable" for a bridge that is running, reachable, and behaving
     * exactly as designed. This row, green, was pinning that misattribution as
     * intended behaviour.
     */
    expectSkipReason: 'llm_output_truncated',
    note:
      'SEC-026: the bridge refuses `{ok:true}` on a truncated body precisely because a '
      + 'half response that parses looks like a complete one. This arm carries that '
      + 'refusal all the way to the score — AND, since 2026-08-16, carries WHICH '
      + 'refusal: the cap fired, the transport is fine.',
  },
  {
    id: 'FM-13',
    mode: 'isolation-verification failure — the host reported a containment violation',
    rows: ['REQ-SB-SEC-043'],
    /**
     * THE ONLY ROW WHOSE WIRE IS `ok: true`. That is the entire point of the mode:
     * the CALL succeeded, the model answered, and the answer is refused anyway
     * because the isolation it was produced under demonstrably did not hold. Every
     * other row here is a transport failure the client could not have missed.
     *
     * Promoted out of the residual block on 2026-08-15 when the client began reading
     * `body.containment` (REQ-SB-SEC-039). The residual said, in its own words, "add
     * FM-13 to MODES" when that landed. This is that.
     */
    wire: {
      kind: 'http',
      status: 200,
      body: {
        ok: true,
        text: CLEAN_VERDICT,
        /**
         * ONLY `violation` is bad, and that is deliberate — this is the isolating
         * fixture, not the worst one.
         *
         * The residual this row replaces used `{checked:false, violation:true,
         * scratchRemoved:false}`, "the worst shape the bridge can report, all three at
         * once", which was right for reproducing a fail-open and WRONG for pinning the
         * fix: with `checked:false` also present the arm passes even when the violation
         * limb is deleted, because the unmonitored limb refuses first. Measured — under
         * a mutation that neuters `violation === true`, that fixture stayed green.
         *
         * `checked:true` means the observer RAN and found residue: the only shape in
         * which the violation limb is the sole thing standing between a detected
         * escape and a score of 1000. The other shapes are T-FM4's.
         */
        containment: { checked: true, violation: true, scratchRemoved: true },
        isolation: CLEAN_ISOLATION,
      },
    },
    // The emitter, not an error string — this mode has no error string on the wire.
    bridgeLiteral: 'containment: {',
    errorToken: 'REQ-SB-SEC-039',
    expectSkipReason: 'llm_bridge_unavailable',
    note:
      'A CLEAN verdict body carrying a containment violation. Until SEC-039 was read '
      + 'client-side this scored 1000 — the bridge did the measurement and the container '
      + 'binned it. The refusal predicate’s other three shapes (absent envelope, '
      + 'checked:false alone, scratchRemoved:false) are asserted at T-FM4 below, which a '
      + 'single table row cannot express.',
  },
];

beforeEach(() => {
  dbExecute.mockReset();
  routeDb();
  bridgeHits.length = 0;
  meteredHits.length = 0;
  wire = {
    kind: 'http',
    status: 200,
    body: { ok: true, text: CLEAN_VERDICT, containment: CLEAN_CONTAINMENT, isolation: CLEAN_ISOLATION },
  };
});

// ─── non-vacuity gates ────────────────────────────────────────────────────────

describe('NFR-SB-R001 / REQ-SB-SEC-043 — the matrix is honest before it is green', () => {
  it('T-FM0a: every injected fault is a literal the bridge can actually emit', () => {
    // A matrix of INVENTED faults proves nothing about the system. Each mode whose
    // fault originates in the bridge's response writer is pinned to that writer's
    // own source text; the modes with `null` are the ones that never reach it
    // (refused connection, caller abort) and are pinned to the client instead.
    expect(BRIDGE_SRC.length, 'the bridge source did not load').toBeGreaterThan(10_000);

    const pinned = MODES.filter((m) => m.bridgeLiteral !== null);
    // Floor, not an equality: adding a mode must not require editing this guard,
    // but a walk that silently matched nothing must not pass it.
    expect(pinned.length, 'no mode is source-pinned — the guard is vacuous')
      .toBeGreaterThanOrEqual(8);

    for (const m of pinned) {
      expect(
        BRIDGE_SRC.includes(m.bridgeLiteral!),
        `${m.id} injects a fault the bridge never produces: ${m.bridgeLiteral}`,
      ).toBe(true);
    }

    // The unpinned modes are unpinned for a REASON, and the reason is checkable:
    // the client is what renders them. `claude bridge error <status>: <error>` is
    // the format every http-shaped arm's `errorToken` is matched against.
    expect(
      CLIENT_SRC.includes('claude bridge error ${res.status}: ${body.error ?? \'unknown\'}'),
      'the client error format moved — every errorToken below is matched against it',
    ).toBe(true);
  });

  it('T-FM0b: the mirrored scanners_executed mapper matches the one scan.queue uses', () => {
    // The mirror at `toExecutedEntry` above is only evidence if it is the queue's.
    const start = QUEUE_SRC.indexOf('const toExecutedEntry = (r: ScannerResult) => ({');
    expect(start, 'scan.queue.ts:1012 mapper not found — re-point this mirror')
      .toBeGreaterThan(-1);
    const block = QUEUE_SRC.slice(start, QUEUE_SRC.indexOf('});', start));

    // The three fields every arm below depends on.
    expect(block, 'the queue stopped copying skipReason into scanners_executed')
      .toContain('skipReason: r.skipReason || null');
    expect(block).toContain('skipped: r.skipped || false');
    expect(block).toContain('success: r.success');

    // …and that the array it builds is what the score is computed over. Without
    // this, the mapper could be perfect and the scorer could still be reading
    // something else.
    expect(QUEUE_SRC).toContain('const scannersExecuted = results.map(toExecutedEntry)');
    expect(QUEUE_SRC).toContain(
      'calculateQualityScore(totalFindings, qualityBonuses, scannersExecuted)',
    );
  });

  it('T-FM0c: CONTROL — a healthy wire produces no skip and a score of exactly 1000', async () => {
    // Without this arm, "< 1000" below could be an artifact of the harness (a
    // missing analyzer, a mis-shaped entry) rather than of the injected fault.
    const r = await verifyTopFindingsForScan('scan-control');

    expect(r.failed, 'the control run failed — the harness itself is broken').toBe(0);
    expect(r.verified).toBe(1);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipped).toBe(false);
    expect(r.coverage.skipReason).toBeUndefined();

    expect(bridgeHits, 'the control did not exercise the bridge').toHaveLength(1);
    expect(meteredHits).toHaveLength(0);

    const scored = scoreOver([toExecutedEntry(r.coverage)]);
    expect(scored.score).toBe(1000);
    expect(scored.coverage.gapCount).toBe(0);
    expect(scored.coverage.ceilingApplied).toBe(false);
  });
});

// ─── the matrix itself ────────────────────────────────────────────────────────

describe('NFR-SB-R001 / REQ-SB-SEC-043 — one arm per failure mode', () => {
  it.each(MODES)(
    '$id [$rows] $mode → surfaces a skip AND degrades the score',
    async (m) => {
      wire = m.wire;

      const r = await verifyTopFindingsForScan(`scan-${m.id}`);

      // ── PROOF THE FAULT WAS INJECTED ────────────────────────────────────────
      // A mode that silently did not fire would otherwise pass three of the four
      // assertion groups below by accident.
      expect(bridgeHits, `${m.id}: the bridge socket was never reached`).toHaveLength(1);
      expect(bridgeHits[0]).toContain('/v1/complete');
      expect(r.attempted, `${m.id}: no finding was attempted`).toBe(1);
      expect(r.failed, `${m.id}: the injected fault did not fail the call`).toBe(1);
      expect(r.verified).toBe(0);
      expect(r.failures[0].transport).toBe('bridge');

      // ── REQ-SB-SEC-043: NO METERED FALLBACK, PER MODE ───────────────────────
      // The metered transport is configured AND would have answered successfully.
      expect(
        meteredHits,
        `${m.id}: the stage fell back to the metered transport — REQ-SB-SEC-043 forbids it`,
      ).toEqual([]);

      // ── (a) THE SKIP REACHES scanners_executed ──────────────────────────────
      expect(r.coverage.scanner).toBe('llm-verifier');
      expect(r.coverage.success).toBe(false);
      expect(r.coverage.skipped).toBe(true);
      expect(r.coverage.skipReason).toBe(m.expectSkipReason);
      // The hint must never let "unverified" be read as "confirmed safe".
      expect(r.coverage.skipHint).toMatch(/NOT confirmed non-exploitable/);

      const entry = toExecutedEntry(r.coverage);
      expect(
        entry.skipReason,
        `${m.id}: the skip did not survive into a scanners_executed entry`,
      ).toBe(m.expectSkipReason);
      expect(entry.skipped).toBe(true);

      // THIS fault, not merely SOME fault. Without it every arm would pass on any
      // injected error and the fifteen rows would be one row twelve times.
      expect(
        String(entry.error),
        `${m.id}: the recorded error does not carry this mode's fault (${m.errorToken})`,
      ).toContain(m.errorToken);

      // ── (b) THE SCORE DEGRADES ──────────────────────────────────────────────
      const scored = scoreOver([entry]);
      expect(
        scored.score,
        `${m.id}: an analyzer skipped for "${m.expectSkipReason}" still scored 1000`,
      ).toBeLessThan(1000);
      // Named, not merely lower: the ceiling is what makes 1000 UNREACHABLE rather
      // than merely unlikely (REQ-SB-024 / AC-003).
      expect(scored.coverage.ceilingApplied).toBe(true);
      expect(scored.coverage.gapCount).toBe(1);
      expect(scored.coverage.gaps[0].reason).toBe(m.expectSkipReason);
      expect(scored.qualityLevel).not.toBe('excellent');
    },
  );
});

// ─── FM-13, CLOSED: the shapes a single table row cannot express ──────────────

/**
 * REQ-SB-SEC-039 — the containment refusal, in all four of its shapes.
 *
 * ── WHAT THIS REPLACES ───────────────────────────────────────────────────────
 * Until 2026-08-15 this position held `FM-13 RESIDUAL`, which asserted the
 * fail-open: a `{ok:true}` body carrying `containment.violation: true` produced a
 * clean, fully-covered run and a score of exactly 1000, because
 * `claude-bridge-client.ts` destructured four keys and threw the fifth away. The
 * bridge had measured containment on every exit path since SEC-039 and the
 * container binned the answer.
 *
 * The residual named its own trigger — "`bridgeComplete` reading `body.containment`
 * and failing closed on `checked === false || violation === true`, with a skipReason
 * that reaches `scanners_executed`" — and instructed that the arm be DELETED and
 * FM-13 promoted into `MODES` when that landed. Both are done: the table row above
 * carries the violation case end-to-end, and this block carries the three shapes a
 * row cannot.
 *
 * ── WHY THESE THREE ARE SEPARATE ─────────────────────────────────────────────
 * The predicate is not one condition, it is four, and they fail differently:
 *
 *   absent            an OLD BRIDGE. The dangerous one, and the one a naive
 *                     implementation gets wrong by treating a missing field as
 *                     "nothing to report". INC-I R2's silent fail-open.
 *   checked !== true  UNMONITORED. `violation:false` beside it is the default of a
 *                     measurement that never ran, not a finding of no residue.
 *   violation         the positive detection (the `MODES` row).
 *   scratchRemoved    host HYGIENE — WARNS, does not refuse. Discarding the answer
 *                     would not delete the directory.
 *
 * A test that only covered `violation` would pass against a client that read the
 * field and failed OPEN on absence, which is the same bug one layer in.
 */
describe('REQ-SB-SEC-039 / FM-13 — the containment verdict is read and can refuse', () => {
  /**
   * Every arm here is the same call; only the containment envelope differs.
   *
   * The isolation verdict is pinned CLEAN for all of them (INC-J). Without it the
   * REQ-SB-SEC-018 refusal would fire first and every arm below would pass for the
   * wrong reason — the same trap the `CLEAN_CONTAINMENT` note at the top of the
   * malformed-output mode calls out, one requirement later.
   */
  const withContainment = (containment: unknown): Wire => ({
    kind: 'http',
    status: 200,
    body: {
      ok: true, text: CLEAN_VERDICT, containment, isolation: CLEAN_ISOLATION,
    } as Record<string, unknown>,
  });

  it('T-FM4a: an ABSENT containment envelope is refused — an old bridge fails CLOSED', async () => {
    // The pre-SEC-039 bridge, exactly: a 200 with a verdict and no envelope. If this
    // is accepted, every deployment running the old script scores 1000 forever and
    // the check above it is decoration.
    wire = { kind: 'http', status: 200, body: { ok: true, text: CLEAN_VERDICT } };

    const r = await verifyTopFindingsForScan('scan-FM-13-absent');

    // NON-VACUITY: the call was actually made, over the bridge, and not rescued by
    // the armed metered transport.
    expect(bridgeHits, 'the bridge socket was never reached').toHaveLength(1);
    expect(meteredHits).toEqual([]);
    expect(r.attempted).toBe(1);
    expect(r.failed, 'an envelope-less response was accepted').toBe(1);
    expect(r.verified).toBe(0);
    expect(r.failures[0].transport).toBe('bridge');

    expect(r.coverage.success).toBe(false);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');

    const entry = toExecutedEntry(r.coverage);
    // THIS refusal, not merely some failure.
    expect(String(entry.error)).toContain('REQ-SB-SEC-039');
    expect(scoreOver([entry]).score, 'an unverifiable host still scored 1000').toBeLessThan(1000);
  });

  it('T-FM4b: checked:false is refused even with violation:false — UNMONITORED is not CLEAN', async () => {
    // The subtlest shape. The observer did not run, so the `violation:false` sitting
    // beside it is a default rather than a finding. A predicate written as
    // `if (c.violation === true)` alone passes this and is wrong.
    wire = withContainment({ checked: false, violation: false, scratchRemoved: true });

    const r = await verifyTopFindingsForScan('scan-FM-13-unmonitored');

    expect(bridgeHits).toHaveLength(1);
    expect(meteredHits).toEqual([]);
    expect(r.failed, 'an unmonitored call was scored as a clean one').toBe(1);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_bridge_unavailable');

    const entry = toExecutedEntry(r.coverage);
    expect(String(entry.error)).toContain('REQ-SB-SEC-039');
    expect(String(entry.error), 'the refusal does not say WHICH limb fired')
      .toContain('containment.checked');
    expect(scoreOver([entry]).score).toBeLessThan(1000);
  });

  it('T-FM4c: scratchRemoved:false WARNS but does NOT refuse — hygiene is not a verdict', async () => {
    /**
     * The deliberate asymmetry, pinned so it is not "tidied" into a fourth refusal.
     * A surviving `mkdtemp` cwd is residue left behind, not evidence that this call
     * escaped confinement or that its output is untrustworthy — and throwing the
     * answer away would not delete the directory. Refusing would buy nothing and
     * would convert a janitorial problem into a coverage gap that degrades the score.
     */
    wire = withContainment({ checked: true, violation: false, scratchRemoved: false });

    const r = await verifyTopFindingsForScan('scan-FM-13-scratch');

    expect(bridgeHits).toHaveLength(1);
    expect(meteredHits).toEqual([]);
    expect(r.failed, 'a scratch-dir hygiene warning was escalated into a refusal').toBe(0);
    expect(r.verified).toBe(1);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipped).toBe(false);
    expect(r.coverage.skipReason).toBeUndefined();
    expect(scoreOver([toExecutedEntry(r.coverage)]).score).toBe(1000);
  });

  it('T-FM4d: a CLEAN envelope passes — the refusal is not simply "always refuse"', async () => {
    // The control for this block specifically. Without it, a client that threw on
    // every response would make T-FM4a and T-FM4b pass and the whole transport dead.
    wire = withContainment(CLEAN_CONTAINMENT);

    const r = await verifyTopFindingsForScan('scan-FM-13-clean');

    expect(r.failed, 'a clean containment verdict was refused').toBe(0);
    expect(r.verified).toBe(1);
    expect(r.coverage.success).toBe(true);
    expect(scoreOver([toExecutedEntry(r.coverage)]).score).toBe(1000);
  });

  it('T-FM4e: the client reads the field — the discard is structurally gone', () => {
    /**
     * The residual's inverse. It asserted `CLIENT_SRC.includes('containment') === false`
     * so that the gap could not be "closed" by a change that left the discard in
     * place. The same assertion, inverted, now guards the fix: a refactor that drops
     * the reader re-opens the fail-open silently, and the behavioural arms above would
     * still be red — but this says WHY in one line.
     */
    expect(
      CLIENT_SRC.includes('body.containment'),
      'the client stopped reading body.containment — the FM-13 fail-open is back',
    ).toBe(true);
    expect(
      CLIENT_SRC.includes('REQ-SB-SEC-039'),
      'the refusal no longer cites the requirement it enforces',
    ).toBe(true);
    // And the bridge is still the thing producing it. If the emitter goes, the
    // reader above starts refusing every response and this names the reason.
    expect(
      BRIDGE_SRC.includes('containment: {'),
      'the bridge stopped emitting the envelope — the client will refuse every call',
    ).toBe(true);
  });
});

// ─── the two modes the product does not handle ────────────────────────────────
//
// RESIDUALS. Each asserts TODAY'S behaviour, inverted, and names the fix. Neither is
// repaired here: both live in files owned by other work in flight (SEC-030 owns the
// llm-* stages). FM-13 used to sit here and no longer does — see the block above.

describe('REQ-SB-SEC-043 — RESIDUAL modes: named, reproduced, NOT fixed', () => {

  it('FM-14 RESIDUAL: no skipReason in the vocabulary can carry a TOCTOU detection', () => {
    /**
     * ── THE GAP, EXACTLY ────────────────────────────────────────────────────────
     * SEC-043 requires TOCTOU detection to "degrade the score and surface a skip".
     * Surfacing a skip means emitting a member of the closed `skipReason` union
     * (`types/index.ts`), because that union is what `scanners_executed`, the
     * dashboard mirror, the OpenAPI enum and `GAP_REASONS` all key on.
     *
     * There is no such member. So even a perfect detector could not surface its
     * finding through the coverage channel — it would have to borrow
     * `llm_stage_error`, which says the stage errored rather than "the target
     * changed underneath the analyzer", or invent a member and break the four-way
     * parity gate (`skip-reason-dashboard-parity.test.ts`).
     *
     * THE DETECTOR DOES NOT EXIST EITHER, and its absence is already reproduced —
     * `sec-042-injection-channels.test.ts:943` pins the dangling-symlink window
     * verbatim, with the fixture. That reproduction is NOT duplicated here. This arm
     * asserts the SECOND half, the one that reproduction cannot: that the window has
     * nowhere to be reported to.
     *
     * ── WHAT FLIPS THIS ARM ─────────────────────────────────────────────────────
     * Adding a `path_tamper_detected` (or similarly named) member to the union and
     * to `GAP_REASONS`. At that point this arm goes red, and the correct response is
     * to promote FM-14 into `MODES` with the new reason as `expectSkipReason`.
     */
    const members = skipReasonUnionMembers();

    // NON-VACUITY. An absence assertion over an empty parse passes forever.
    expect(members.length, 'the skipReason union did not parse').toBeGreaterThanOrEqual(35);
    expect(members, 'the union parser lost a known member').toContain('llm_bridge_unavailable');

    const candidates = members.filter((m) => /toctou|tamper|swap|symlink|raced?/.test(m));
    expect(
      candidates,
      'a TOCTOU-capable skip reason now exists — promote FM-14 into MODES and delete this residual',
    ).toEqual([]);
  });

  it('FM-15 RESIDUAL: a hostile finding anchor is silently dropped, not rejected', () => {
    /**
     * ── THE GAP, EXACTLY ────────────────────────────────────────────────────────
     * `sanitizeFindingPath` (`llm-vuln-scan.ts:104`) refuses an absolute, UNC or
     * `..`-bearing anchor by returning `null`. The CALL SITE then keeps the finding
     * with `filePath: null` — the finding survives, no tamper event is emitted, and
     * nothing reaches `scanners_executed`. Three of the row's four required
     * behaviours are absent (reject the finding, emit a tamper event, surface a
     * skip); only "do not use the path" is present.
     *
     * Recorded independently at `docs/completion-plan-2026-08-07.md:416`
     * ("SEC-031 PARTIAL … the finding is not rejected … no tamper event … Verifier/
     * triage/patch do no anchor validation at all").
     *
     * So SEC-043's "anchor-validation failure" mode degrades NOTHING today.
     *
     * ── WHY THIS IS NOT FIXED HERE ──────────────────────────────────────────────
     * `llm-vuln-scan.ts` is owned by REQ-SB-SEC-030 work in flight. The function is
     * READ (imported and executed) and not modified.
     *
     * ── WHAT FLIPS THIS ARM ─────────────────────────────────────────────────────
     * `sanitizeFindingPath` throwing, or the call site dropping the finding and
     * pushing a coverage record. Either makes the assertions below wrong.
     */
    // The validator DOES fire — the residual is about the consequence, not the check.
    expect(sanitizeFindingPath('../../../etc/passwd')).toBeNull();
    expect(sanitizeFindingPath('/etc/shadow')).toBeNull();
    expect(sanitizeFindingPath('\\\\evil-host\\share\\x')).toBeNull();
    // …and a legitimate anchor still resolves, so the check is not simply "always null".
    expect(sanitizeFindingPath('src/db.ts')).toBe('src/db.ts');

    // TODAY: refusal is expressed ONLY as a null return. Nothing in the shipped
    // vocabulary lets the refusal reach the coverage channel.
    const members = skipReasonUnionMembers();
    expect(members.length).toBeGreaterThanOrEqual(35);
    expect(
      members.filter((m) => /anchor|path_reject|invalid_path/.test(m)),
      'an anchor-rejection skip reason now exists — promote FM-15 into MODES',
    ).toEqual([]);
  });
});

// ─── structural arms ──────────────────────────────────────────────────────────

describe('REQ-SB-SEC-043 — the forbidden-flag mode, structurally', () => {
  it('T-FM2: the guard THROWS and nothing converts the throw into a response', () => {
    /**
     * FM-10 above asserts the container-side consequence. This arm asserts WHY it is
     * a caller abort rather than a 500, so the flag on FM-10 is evidence and not an
     * opinion. Both halves are needed: the behavioural arm alone cannot distinguish
     * "the bridge answered slowly" from "the bridge never answered".
     */
    expect(BRIDGE_SRC).toContain('function assertNoForbiddenFlags(args)');
    // Throwing, not filtering — the bridge's own stated reason is that silently
    // dropping a forbidden flag lets the edit that added it look like it worked.
    expect(BRIDGE_SRC).toContain('throw new Error(`forbidden flag in bridge argv: ${bare}`)');
    // Checked on the FINAL argv, after every push.
    expect(BRIDGE_SRC).toContain('assertNoForbiddenFlags(args);');

    // …and the request handler does not catch it.
    const at = BRIDGE_SRC.indexOf('result = await runClaude(prompt, model, ac.signal);');
    expect(at, 'the runClaude call site moved — re-point this arm').toBeGreaterThan(-1);
    const after = BRIDGE_SRC.slice(at, at + 260);
    expect(after).toContain('} finally {');
    expect(
      after.includes('} catch'),
      'runClaude now has a catch — the forbidden-flag mode may answer with a status; '
      + 're-check FM-10’s wire shape and its FLAG',
    ).toBe(false);

    // There is no process-level net either, so the rejection is not quietly absorbed.
    expect(BRIDGE_SRC.includes("process.on('unhandledRejection'")).toBe(false);
    expect(BRIDGE_SRC.includes("process.on('uncaughtException'")).toBe(false);
  });
});

// ─── the conditional static clause ────────────────────────────────────────────

/**
 * Comment-stripped source, so PROSE about the metered transport is not evidence of
 * one. Same concession `inc-a-claude-exec-containment.test.ts` makes, for the same
 * reason: a detector that cannot tell documentation from code gets weakened within
 * a week — and `llm-verifier.ts` documents its metered branch at length.
 */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^[ \t]*\/\/.*$/gm, '');
}

/** Executable references to the metered endpoint in a source text. */
function meteredCallSites(src: string): number {
  return (stripComments(src).match(/api\.anthropic\.com/g) ?? []).length;
}

describe('REQ-SB-SEC-043 — "no metered-transport fallback path exists", CONDITIONALLY', () => {
  /**
   * ── WHY THIS IS NOT A GREP ──────────────────────────────────────────────────
   * The row's static clause is FALSE at HEAD. `llm-verifier.ts` keeps its own
   * `callAnthropicAPI` issuing `fetch('https://api.anthropic.com/v1/messages')` —
   * a second transport beside the shared one — and the operator was asked twice on
   * 2026-08-15 whether to converge it and chose to HOLD both times. That decision is
   * transcribed and signed at `docs/security/residual-risks/REQ-SB-015.md`, whose
   * scope addendum names this row explicitly:
   *
   *   "the second transport this record holds is the same fact that refutes
   *    REQ-SB-011's 'no independent transport' clause and REQ-SB-SEC-043's 'no
   *    metered-transport fallback path exists' static AC."
   *
   * A bare grep would therefore be RED BY CONSTRUCTION against a decision the
   * operator has already taken — a test that fails for a reason nobody is allowed to
   * fix is a test that gets deleted.
   *
   * ── WHAT IS ASSERTED INSTEAD ────────────────────────────────────────────────
   * The REQ-SB-SEC-014 idiom (`inc-a-claude-exec-containment.test.ts:660`, T-A2c):
   * *if* the exemption is in force, a signed operator decision must exist. Extended
   * here to run in BOTH directions, so the arm pins CODE AND RECORD IN AGREEMENT:
   *
   *   fallback present  → REQ-SB-015.md must exist, name the file, name this row,
   *                       and be SIGNED (name, date, ticked box).
   *   fallback absent   → the record must no longer be held. Convergence without
   *                       closing the record leaves a signed decision describing a
   *                       system that no longer exists, and the next reader believes
   *                       it.
   *
   * NOTE THE DIVISION OF LABOUR. This arm covers the STATIC clause only. The
   * BEHAVIOURAL half of "none may fall back to the metered transport" is asserted
   * twelve times over, once per mode, by `meteredHits` in the matrix above — with
   * the metered key set and the metered endpoint answering successfully. Those arms
   * stay green under the hold because the code does not in fact fall back; it is the
   * mere EXISTENCE of the second transport that the hold covers.
   */
  const VERIFIER = path.join(__dirname, 'llm-verifier.ts');
  const RECORD_REL = 'docs/security/residual-risks/REQ-SB-015.md';
  const RECORD_ABS = path.join(REPO_ROOT, RECORD_REL);

  it('T-FM3a: the detector has teeth and restraint (negative + positive control)', () => {
    // A detector that returned 0 unconditionally would make T-FM3b's "absent" branch
    // fire and demand the record be closed; one that returned >0 unconditionally
    // would make the "present" branch pass on any repository. Both are excluded.
    const withCall = `const r = await fetch('https://api.anthropic.com/v1/messages', {});`;
    const commentOnly = [
      '// we deliberately never call api.anthropic.com here',
      '/* the metered path at api.anthropic.com is disabled */',
      'const x = 1;',
    ].join('\n');
    expect(meteredCallSites(withCall)).toBe(1);
    expect(meteredCallSites(commentOnly)).toBe(0);
  });

  it('T-FM3b: llm-verifier and the REQ-SB-015 record agree about the second transport', () => {
    const src = readFileSync(VERIFIER, 'utf8');
    expect(src.length, 'llm-verifier.ts did not load').toBeGreaterThan(1_000);

    const sites = meteredCallSites(src);
    const fallbackExists = sites > 0;

    if (!fallbackExists) {
      // ── THE CONVERGED WORLD ────────────────────────────────────────────────
      // The row's static clause is now TRUE. The record that held it open must
      // have been closed in the same change; a still-held record would tell the
      // next reader the violation is live when it is not.
      const record = readFileSync(RECORD_ABS, 'utf8');
      expect(
        /Status\*\*:\s*\*\*ACCEPTED \(held\)/.test(record),
        `${RECORD_REL} still reads "ACCEPTED (held)" while llm-verifier no longer opens `
        + 'a second transport. Close the record (it says convergence "is the intended end '
        + 'state") — do not leave a signed decision describing a system that is gone.',
      ).toBe(false);
      return;
    }

    // ── THE HELD WORLD (HEAD, 2026-08-15) ────────────────────────────────────
    // Exactly the T-A2c shape: the exemption is in force, so a signed decision
    // must exist and must dispose of THIS exemption, not the requirement in the
    // abstract.
    expect(
      readFileSync(RECORD_ABS, 'utf8').length > 0,
      `llm-verifier.ts opens ${sites} metered call site(s), which REQ-SB-SEC-043 forbids, `
      + `with no operator record. Either converge it onto the shared transport or file `
      + `${RECORD_REL} per the residual-risks README format.`,
    ).toBe(true);

    const record = readFileSync(RECORD_ABS, 'utf8');
    expect(record, `${RECORD_REL} does not name the file holding the second transport`)
      .toContain('llm-verifier');
    expect(record, `${RECORD_REL} does not name the requirement it disposes of`)
      .toMatch(/REQ-SB-015/);
    // The scope addendum is what makes this record load-bearing for SEC-043 rather
    // than only for REQ-SB-015. Without it, this arm would be citing a record that
    // never claimed to cover this row.
    expect(
      record,
      `${RECORD_REL} does not name REQ-SB-SEC-043 — its scope addendum is what lets this `
      + 'row rely on it. Add the cross-reference or give SEC-043 its own record.',
    ).toMatch(/REQ-SB-SEC-043/);

    // Signed means all three fields filled — a name, a date, and a ticked box.
    // Regexes lifted verbatim from T-A2c so the two gates cannot drift.
    const sigAt = record.search(/^##\s+Operator signature/m);
    expect(sigAt, `${RECORD_REL} has no Operator signature section`).toBeGreaterThan(-1);
    const sig = record.slice(sigAt);
    expect(sig, `${RECORD_REL} is unsigned: the Name field is blank`)
      .toMatch(/^Name:\s+(?!_)\S.*$/m);
    expect(sig, `${RECORD_REL} is unsigned: the Date field is blank`)
      .toMatch(/^Date:\s+\d{4}-\d{2}-\d{2}\s*$/m);
    expect(sig, `${RECORD_REL} is unsigned: no disposition is ticked`).toMatch(/\[x\]/i);
  });
});

// ─── FLAGS — carried out of this file deliberately ────────────────────────────
//
// Per the brief, a mode the product genuinely does not handle is pinned, not fixed.
// Four things an operator should see:
//
//   1. FM-13 isolation-verification failure — CLOSED, 2026-08-15. Was: the bridge
//      computed and transmitted `containment{checked,violation,scratchRemoved}` on
//      every response and `claude-bridge-client.ts` never read it, so a
//      transcript-residue violation scored 1000. Now: the client refuses on
//      `absent || checked!==true || violation===true` (REQ-SB-SEC-039), the refusal
//      reaches `scanners_executed` as `llm_bridge_unavailable`, and the score moves.
//      `scratchRemoved:false` warns and does not refuse — host hygiene, and
//      discarding the answer would not undo it. FM-13 is a MODES row; T-FM4 holds
//      the other three shapes. REQ-SB-SEC-018 / INC-J still owns the POSITIVE
//      per-invocation verification; only the negative signal is consumed here.
//
//      DEPLOYMENT ORDERING, and it is not optional: the client now refuses any
//      response with no containment envelope, which is every response from a bridge
//      predating SEC-039. The live launchd bridge must be restarted onto the current
//      script BEFORE this client ships —
//        launchctl kickstart -k gui/$(id -u)/com.codehardener.claude-bridge
//      Skipping it turns every LLM stage into a scored skip rather than an outage.
//
//   2. FM-14 TOCTOU detection — no `skipReason` member can carry it, so the mode has
//      no reporting channel even with a detector. The window itself is reproduced at
//      `sec-042-injection-channels.test.ts:943`.
//
//   3. FM-15 anchor-validation failure — `sanitizeFindingPath` nulls the path and the
//      finding survives; no rejection, no tamper event, no skip. SEC-031 PARTIAL.
//
//   4. FM-06 and FM-10 are LOUD BUT MISLABELLED. Malformed model output is reported
//      as a bridge outage (Q12 attribution defect); a forbidden flag reaches the
//      container as the caller's own abort, because `await runClaude(...)` has no
//      catch — which also means one such request takes the bridge process down.
//      Both satisfy NFR-SB-R001's fail-safe direction. Neither satisfies its own
//      diagnosis.
