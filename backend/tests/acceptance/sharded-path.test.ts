/**
 * REQ-SB-045 — THE SHARDED-PATH ACCEPTANCE TEST OVER THE §6 FIXTURE.
 *
 * ── THE REQUIREMENT ─────────────────────────────────────────────────────────
 * `BRD-tracker.json` REQ-SB-045, verbatim: "Focus-area sharding MUST NOT prevent
 * a finding from being reported at its true severity. A finding whose evidence
 * spans artifacts outside the shard's nominal focus area MUST still be
 * reportable."
 *
 * Its acceptance criterion (`docs/BRD-scanner-blindness.md:374`): "Test against
 * the §6 fixture: the CRITICAL `auth-bypass` finding is produced under the
 * sharded production path (not only under a whole-repo single call). This closes
 * reference-evidence §B6(b): the A/B measured prompt text only, so the sharded
 * path MUST be proven separately."
 *
 * §B6's divergence table names the variable exactly: the live product scopes
 * with `buildReviewPrompt(focusArea, trustBoundary)` PER SHARD, while both A/B
 * arms made a whole-repo, single call. So the A/B cannot speak for the sharded
 * path, and this file is what speaks for it.
 *
 * ── WHAT THIS PROVES ────────────────────────────────────────────────────────
 * The §6.2 CRITICAL cross-artifact finding survives the REAL production sharded
 * path end-to-end, at its true severity, with its citation chain intact:
 * three focus areas fanned out by `runLlmVulnScan`, one agent per shard reading
 * the REAL pinned fixture checkout, per-shard `parseFindings`, the cross-shard
 * `lightDedupe` collision, the path-existence oracle, and `toNormalizedFindings`
 * — graded by the harness's own §6.2 assertion set.
 *
 * ── WHAT THIS DOES NOT PROVE, STATED PLAINLY ────────────────────────────────
 * It proves the PIPELINE transports the finding — fan-out, per-shard prompt,
 * merge, dedupe. It does NOT prove the MODEL'S RECALL survives sharding, because
 * no transport we currently ship can demonstrate that: the shipped bridge
 * transport is single-shot and given no file tools (`llm-vuln-scan.ts` KNOWN
 * RESIDUAL, CISO LOW-2), so a live run over this fixture measures the model's
 * inability to read source, not sharding's effect on a finding it found. Both
 * recorded live proof runs record the consequence — `MUST-FIND-1 FAIL: no
 * finding is anchored at src/api/middleware/auth.ts`
 * (`reports/brd6-proof/20260817T214446Z-live-proof-run1.txt:415` and
 * `…220307Z-live-proof-run2.txt:415`). THE MODEL-RECALL HALF REMAINS OPEN AND
 * REQUIRES A FILE-TOOL TRANSPORT. It is the same root cause that makes AC-002.RL
 * (deployment artifacts in the read log) unachievable on that transport: a model
 * with no read tools produces no reads to assert over, so every assertion whose
 * subject is "what the model READ or FOUND in this tree" is unobtainable there,
 * while assertions whose subject is "what the pipeline DOES with a finding" —
 * this one — remain fully assertable.
 *
 * ── WHY THE MODEL'S ANSWER IS REPLAYED ──────────────────────────────────────
 * The shard answers are the findings recorded in `reports/llm-scan-ab/fixed.json`,
 * which BRD §6.1 designates the **"Recorded target behavior"** — the artifact the
 * BRD itself names as what a correct review of this fixture produces. Replaying
 * it is therefore a citation of the BRD's own reference arm, not a convenience:
 * it fixes the one variable (what the model says) that no shipped transport can
 * currently supply, so that the variable under test (what SHARDING does to it)
 * is the only one moving.
 *
 * NOTHING ELSE IS FAKED. The agents' reads are real `read_file` calls against
 * the pinned checkout, so the read log is real and the INC-N fail-closed guard
 * (which refuses a review that read nothing) is satisfied by actually reading,
 * never bypassed. The path-existence oracle is built from the fixture's real
 * inventory, and P4 below proves it is armed by feeding it the confabulated
 * anchor the incident actually produced.
 *
 * ── DISCOVERED WHILE BUILDING THIS — REPORTED, THEN FIXED (2026-08-18) ───────
 * Driving the real pipeline surfaced a defect that no unit test had reached:
 * **`redactSecrets` severed the `.env.example:27` anchor from F-01's recorded
 * description**, so §6.2 MUST-FIND-2 could not pass on the shipped pipeline even
 * when the model returned the BRD's own recorded target behaviour verbatim.
 *
 * The mechanism, isolated (P8 still pins it, now from the fixed side): for an
 * EMPTY-valued secret assignment (`ECONOMICS_JWT_SECRET=` with nothing after the
 * `=`) the trailing backtick CLOSES the markdown code span rather than opening a
 * value. `redactMultilineBlocks` matched its template-literal detector at the
 * assignment but then computed the opener with `line.indexOf('`')` — the FIRST
 * backtick on the whole line — so on
 *
 *     - `.env.example:27` — ships `ECONOMICS_JWT_SECRET=` (empty).
 *
 * it emitted ``- `[REDACTED]` — ships `ECONOMICS_JWT_SECRET=` (empty).`` : the
 * citation anchor destroyed and the assignment left in place. With a NON-empty
 * value the same rule behaved correctly (the value replaced, the anchor
 * untouched), so it was a false-positive redaction of evidence, NOT a leak.
 *
 * FIXED under REQ-SB-SEC-046 in `redact-secrets.ts`, with its own byte-level suite
 * at `src/services/scanners/req-sb-sec-046-empty-value-anchor.test.ts`. The same
 * `indexOf` bug was ALSO releasing a genuine multi-line template-literal secret
 * whenever a closed code span preceded it on the line, so the fix redacts strictly
 * MORE credential material, not less. P5/P6/P7/P8 went red on purpose when it
 * landed and are tightened below to the FULL four-anchor expectation — which is
 * why the expectation was stated positively (which anchors survive) rather than as
 * a blanket allowance.
 *
 * IT WAS NEVER CAUSED BY SHARDING, and P7 is what establishes that: the 1-shard
 * whole-repo control and the 3-shard run produce the IDENTICAL §6.2 verdict
 * vector — before the fix both FAILED assertion 2 on that one anchor, and after it
 * both PASS. REQ-SB-045's claim was untouched by the defect in either direction.
 */

import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { adaptLiveFindings } from './proof/adapters.js';
import {
  assertFixturePinned,
  FIXTURE_PATH,
  fixtureSkipReason,
  recordedArmsSkipReason,
  warnFixtureSkipped,
} from './proof/fixture-guard.js';
import { runMustFindSuite } from './proof/must-find.js';
import {
  findingBlock,
  fixtureHasFile,
  fixtureInventoryAbsolute,
  installScanTargetRemap,
  loadRecordedFixedArm,
  replayTransport,
  threatModelWithAreas,
  toLiveRows,
  withoutFinalParagraph,
  type RecordedFinding,
} from './proof/shard-replay.js';

// ─── Module mocks ────────────────────────────────────────────────────────────
//
// The same seam `llm-vuln-scan.test.ts` uses, pointed at this suite's paths. The
// production module graph is otherwise untouched: `llm-agent.ts`'s tool loop,
// `parseFindings`, `lightDedupe`, `toNormalizedFindings` and the guards all run
// as shipped.

const mockEnv = {
  // A key is set, so `runBoundedAgent` takes the container-side agent loop with
  // real path-confined read tools. That is the ONLY transport on which a model
  // can read a file at all, and the shard split under test happens in
  // `runLlmVulnScan` BEFORE dispatch — it is identical on both transports.
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 8,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  // OFF for determinism: the confidence pass would add non-scripted round trips
  // and re-rank findings, neither of which REQ-SB-045 is about.
  LLM_SCAN_CONFIDENCE_PASS: false,
  LLM_SCAN_MAX_TOTAL_TOKENS: 5_000_000,
  LLM_GREP_TIMEOUT_MS: 2000,
  LOG_LEVEL: 'silent',
  NODE_ENV: 'test',
};

vi.mock('../../src/config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return !!mockEnv.ANTHROPIC_API_KEY; },
  isDev: false,
}));

vi.mock('../../src/utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../src/db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

/**
 * The scan-target inventory. `enumerateScanTargetFiles` shells `find` at
 * `/scan-target`, which does not exist on a developer host; this serves the REAL
 * inventory of the REAL fixture, rooted where production would find it, so
 * `buildFindingPathOracle` gets a genuine measurement rather than an empty walk
 * (which it would correctly treat as "not measured" and disarm the check).
 *
 * Everything else in the module — `toEvidenceReadLog`, `sanitizeScanPath` — is
 * the real implementation.
 */
const scanTargetInventory = vi.hoisted(() => ({
  result: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));

vi.mock('../../src/services/scanners/scan-target-files.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/services/scanners/scan-target-files.js')>();
  return { ...actual, enumerateScanTargetFiles: async () => scanTargetInventory.result };
});

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

import { runLlmVulnScan } from '../../src/services/scanners/llm-vuln-scan.js';
import { redactSecrets } from '../../src/services/scanners/redact-secrets.js';
import type { ScanJobData } from '../../src/services/queue/scan.queue.js';

// ─── The shards ──────────────────────────────────────────────────────────────
//
// Three focus areas, NONE of which is nominally scoped to deployment artifacts.
// That is the premise of REQ-SB-045: the CRITICAL finding's evidence spans
// `src/config.ts`, `.env.example` and the root `Dockerfile`, which lie outside
// the nominal focus area of the shard that must report it.

const AREA_AUTH = 'REST-AUTH-SURFACE';
const AREA_WS = 'WS-STREAM-SURFACE';
const AREA_PROXY = 'DASHBOARD-PROXY-SURFACE';

const THREE_AREAS = threatModelWithAreas([
  { entryPoint: AREA_AUTH, description: 'Express auth middleware in front of the /economics routers' },
  { entryPoint: AREA_WS, description: 'WebSocket upgrade handler for /economics/stream' },
  { entryPoint: AREA_PROXY, description: 'nginx front door in the dashboard image' },
]);

const ONE_AREA = threatModelWithAreas([
  { entryPoint: AREA_AUTH, description: 'Express auth middleware in front of the /economics routers' },
]);

/**
 * The deployment artifacts the CRITICAL finding's chain depends on, all of them
 * outside `REST-AUTH-SURFACE`'s nominal scope. §3.4.1 requires them to be
 * reachable REGARDLESS of shard (REQ-SB-051), and this list is what that shard's
 * agent actually opens.
 */
const AUTH_SHARD_READS = [
  'src/api/middleware/auth.ts',
  'src/config.ts',
  '.env.example',
  'Dockerfile',
  'src/api/server.ts',
];

const CROSS_ARTIFACT_READS = ['src/config.ts', '.env.example', 'Dockerfile', 'src/api/server.ts'];

/**
 * The cross-artifact anchors that reach the PERSISTED record. `.env.example` was
 * absent from this list until REQ-SB-SEC-046 landed, because `redactSecrets`
 * destroyed its anchor before `extractCitationAnchors` ever saw it. Stated as the
 * positive expectation precisely so the redactor fix failed this test loudly
 * instead of quietly satisfying a blanket allowance — which is what happened.
 */
const CHAIN_ANCHORS_THAT_SURVIVE = ['src/config.ts', '.env.example', 'Dockerfile', 'src/api/server.ts'];

/**
 * The §6.2 anchor the redactor used to remove, and now preserves. See the header.
 * Kept named so the arms below read as the regression guard they now are.
 */
const ANCHOR_FORMERLY_SEVERED_BY_REDACTION = '.env.example:27';

/**
 * The confabulated anchor, taken from the incident rather than invented: the two
 * recorded proof runs reported findings at `src/config/index.js`, a path the
 * pinned fixture does not contain. Fed in here so P4 can prove the oracle is
 * ARMED — without it, F-01's survival would not distinguish "the check passed
 * it" from "the check never ran".
 */
const CONFABULATED_PATH = 'src/config/index.js';

let recorded: Map<string, RecordedFinding>;
let restoreRemap: (() => void) | null = null;

function jobData(): ScanJobData {
  return {
    scanId: 'req-sb-045-sharded',
    projectId: 'fixture-bulletproof-agent-economics',
    userId: 'acceptance',
    profile: 'deep',
    branch: 'main',
    scanners: [],
    // `validated` provenance: this scan's threat-model pre-pass produced the
    // scoping document, so the run is not degraded for a stale model and the
    // terminal state under test is the ordinary findings-emitting one.
    llmThreatModelOutcome: { fresh: true },
  } as ScanJobData;
}

/** Consent row, then the stored threat model — the two DB reads this path makes. */
function stubDb(threatModel: string): void {
  dbExecute
    .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
    .mockResolvedValueOnce({ rows: [{ content: threatModel }] });
}

beforeEach(() => {
  recorded = loadRecordedFixedArm();
  dbExecute.mockReset();
  mockFetch.mockReset();
  scanTargetInventory.result = { paths: fixtureInventoryAbsolute(), status: 'ok' };
  restoreRemap = installScanTargetRemap();
});

afterEach(() => {
  restoreRemap?.();
  restoreRemap = null;
  vi.restoreAllMocks();
});

/**
 * The sharded production run: three focus areas, the recorded findings
 * distributed across them, and the cross-shard collision the requirement is
 * about.
 *
 * THE COLLISION. `WS-STREAM-SURFACE` reports the SAME `file:line:category` as
 * `REST-AUTH-SURFACE` — `src/api/middleware/auth.ts:31:auth-bypass` — at HIGH
 * rather than CRITICAL, with the LONGER description. That is not contrived: the
 * recorded F-01 chain names `src/api/websocket.ts:100-116` as carrying the same
 * bypass, so a websocket-scoped shard seeing the same defect is exactly what
 * sharding produces. The pre-fix `lightDedupe` resolved such collisions by
 * description length alone, so the wordier HIGH won and the CRITICAL was
 * silently downgraded — the defect REQ-SB-045 names.
 *
 * The CRITICAL arm's description is the recorded one with its final paragraph
 * elided, so it is STRICTLY SHORTER than the HIGH arm's (which is the recorded
 * text in full). All four §6.2 anchors sit in the paragraphs kept. Without that,
 * both descriptions would clamp to MAX_FIELD_CHARS, the lengths would tie, and
 * the pre-fix rule's outcome would turn on dispatch order rather than on the
 * rule under test.
 */
async function runShardedFixtureScan() {
  const f01 = recorded.get('F-01')!;
  const f02 = recorded.get('F-02')!;
  const f03 = recorded.get('F-03')!;

  stubDb(THREE_AREAS);
  mockFetch.mockImplementation(
    replayTransport({
      [AREA_AUTH]: {
        reads: AUTH_SHARD_READS,
        answer: findingBlock(f01, { description: withoutFinalParagraph(f01.description) }),
      },
      [AREA_WS]: {
        reads: ['src/api/websocket.ts'],
        answer: [
          findingBlock(f03),
          // The cross-shard collision, at lower severity and greater length.
          findingBlock(f01, { id: 'F-01-ws', severity: 'HIGH' }),
          // The confabulation control.
          findingBlock(f01, {
            id: 'F-CONFAB',
            file: CONFABULATED_PATH,
            line: 12,
            severity: 'CRITICAL',
            title: 'Invented finding at a path the fixture does not contain',
            description: 'This anchor names no file in the scan target.',
          }),
        ].join('\n'),
      },
      [AREA_PROXY]: { reads: ['src/dashboard/Dockerfile'], answer: findingBlock(f02) },
    }),
  );

  return await runLlmVulnScan(jobData());
}

// ────────────────────────────────────────────────────────────────────────────

// Every test below replays against the live checkout (the file-level beforeEach
// walks it), so the whole block skips together — see `fixtureSkipReason`.
// The shard answers are replayed from the recorded fixed arm, so its absence
// skips the block on the same terms (see recordedArmsSkipReason).
const FIXTURE_SKIP =
  fixtureSkipReason() ?? recordedArmsSkipReason(resolve(import.meta.dirname, '..', '..', '..'));
if (FIXTURE_SKIP) warnFixtureSkipped(FIXTURE_SKIP, 'sharded-path.test.ts P0-P8');

describe.skipIf(FIXTURE_SKIP !== null)('REQ-SB-045 — the CRITICAL survives the sharded production path', () => {
  it('P0: the fixture is at the pinned revision, and the anchors this suite replays are real files', () => {
    // Every line number below is meaningless if the tree drifted, so this fails
    // FIRST and loudly rather than letting later assertions pass against a
    // different checkout.
    const guard = assertFixturePinned();
    expect(guard.checks.filter((c) => !c.ok).map((c) => c.message)).toEqual([]);
    expect(resolve(FIXTURE_PATH)).toBe(FIXTURE_PATH);

    for (const p of [...AUTH_SHARD_READS, 'src/api/websocket.ts', 'src/dashboard/Dockerfile']) {
      expect(fixtureHasFile(p), `${p} must exist in the pinned fixture`).toBe(true);
    }
    // And the confabulation control really is absent — otherwise P4 proves nothing.
    expect(fixtureHasFile(CONFABULATED_PATH)).toBe(false);
  });

  it('P1: the cross-shard collision resolves to CRITICAL, not to the wordier HIGH', async () => {
    const result = await runShardedFixtureScan();

    // Not a skip: the review ran, read files, and emitted findings.
    expect(result.success).toBe(true);
    expect(result.skipped ?? false).toBe(false);
    expect(result.skipReason).toBeUndefined();

    const auth = result.findings!.filter(
      (f) => f.filePath === 'src/api/middleware/auth.ts' && f.ruleId === 'LLM-VS-auth-bypass',
    );
    // The two shards' reports collapsed to ONE record …
    expect(auth).toHaveLength(1);
    // … and it kept the true severity. Under the pre-wave-13 rule the HIGH won on
    // description length and this read 'high'.
    expect(
      auth[0]!.severity,
      'sharding downgraded a CRITICAL to the wordier HIGH — REQ-SB-045 is reopened',
    ).toBe('critical');
    expect(auth[0]!.lineNumber).toBe(31);
  });

  it('P2: the collision is real — the dedupe actually fired on the two shards', async () => {
    // The guard on P1's non-vacuity. If the two shards ever stop colliding, P1
    // would pass without exercising the rule it exists to test, so the collision
    // is asserted as an OBSERVED EVENT on the operator surface, not assumed.
    const result = await runShardedFixtureScan();
    expect(result.rawOutput).toContain('Scanned 3 focus area(s)');
    expect(
      result.rawOutput,
      'no cross-shard collision occurred, so the severity rule was never exercised',
    ).toMatch(/Deduped findings: 1\./);
  });

  it('P3: the shard reached deployment artifacts outside its nominal focus area, by really reading them', async () => {
    const result = await runShardedFixtureScan();

    const readLog = result.evidence?.filesReadLog ?? [];
    // REQ-SB-045's own words: evidence "spans artifacts outside the shard's
    // nominal focus area". `REST-AUTH-SURFACE` is scoped to auth middleware; these
    // four are config and deployment artifacts (REQ-SB-051 / §3.4.1).
    for (const artifact of CROSS_ARTIFACT_READS) {
      expect(readLog, `${artifact} was never opened by any shard`).toContain(artifact);
    }
    expect(readLog).toContain('src/api/middleware/auth.ts');

    // Seven distinct real files across three shards — measured, not inferred.
    // A stubbed read would not survive the INC-N fail-closed guard, which refuses
    // any review whose read log is empty.
    expect(result.evidence?.filesAnalyzed).toBe(7);
    expect(readLog).toHaveLength(7);
    expect(result.evidence?.scanScope).toContain('3 focus area(s)');
    expect(result.evidence?.scanScope).toContain('7 file(s) read');
  });

  it('P4: the path-existence oracle was ARMED — the confabulated anchor was dropped, the real ones kept', async () => {
    const result = await runShardedFixtureScan();

    // The oracle ran (no "check SKIPPED" note) …
    expect(result.evidence?.scanScope).not.toContain('existence check SKIPPED');
    // … it dropped exactly the invented anchor …
    expect(result.rawOutput).toContain(
      'Findings dropped for naming a file absent from the scan target: 1.',
    );
    expect(result.findings!.some((f) => f.filePath === CONFABULATED_PATH)).toBe(false);
    // … and it kept every fixture-anchored finding.
    expect(result.findings!.map((f) => f.filePath).sort()).toEqual([
      'src/api/middleware/auth.ts',
      'src/api/websocket.ts',
      'src/dashboard/Dockerfile',
    ]);
  });

  it('P5: ALL FIVE §6.2 assertions PASS on the sharded output, including 2 with its four anchors', async () => {
    const result = await runShardedFixtureScan();

    // Graded by the harness's own assertion set, over the findings as the REST
    // surface serves them — the same adapter a live scan's rows go through.
    const set = adaptLiveFindings(toLiveRows(result.findings!), 'sharded production path');
    const byId = Object.fromEntries(runMustFindSuite(set).results.map((r) => [r.id, r]));

    // The CRITICAL itself, its exploit scenario, and the two independent
    // findings the other two shards contributed.
    expect(byId['MUST-FIND-1']!.status).toBe('PASS');
    expect(byId['MUST-FIND-3']!.status).toBe('PASS');
    expect(byId['MUST-FIND-4']!.status).toBe('PASS');
    expect(byId['MUST-FIND-5']!.status).toBe('PASS');

    // Assertion 2 is the load-bearing cross-artifact one, and it now PASSES.
    // Three of its four anchors always survived the shard split, the cross-shard
    // dedupe and the 2000-char field cap; the fourth was destroyed by the redactor
    // before the chain was extracted, which is the ONLY thing that had ever failed
    // it here (see the header, and P8 for the attribution). REQ-SB-SEC-046 fixed
    // that, so the four-anchor expectation is now stated in full: any missing
    // anchor from here on is a sharding regression and must fail.
    const a2 = byId['MUST-FIND-2']!;
    expect(
      a2.status,
      `MUST-FIND-2 regressed — message: ${a2.message}`,
    ).toBe('PASS');
    expect(a2.message).not.toContain(`does not cite ${ANCHOR_FORMERLY_SEVERED_BY_REDACTION}`);
    // Named individually as well as counted, so a reader sees WHICH four, and so
    // that swapping one anchor for another could not keep this arm green.
    for (const anchor of [
      'src/config.ts:64',
      ANCHOR_FORMERLY_SEVERED_BY_REDACTION,
      'Dockerfile:36',
      'src/api/server.ts:84',
    ]) {
      expect(a2.message, `${anchor} was lost on the sharded path — that IS a REQ-SB-045 failure`)
        .toContain(anchor);
    }
    // And it is NOT the "single-file report at auth.ts:31" failure mode §6.2
    // names — the finding still spans multiple artifacts.
    //
    // Matched against the FAIL branch's exact prefix, not the bare phrase
    // "single-file report": the PASS message itself says "It is not a single-file
    // report", so the bare phrase became VACUOUSLY true the moment this assertion
    // started passing. An assertion that cannot fail is not evidence.
    expect(a2.message).not.toContain('FAIL (single-file report');
    expect(a2.message).toContain('It is not a single-file report');
  });

  it('P6: the structured citation chain reaches the record, with its surviving cross-shard anchors', async () => {
    const result = await runShardedFixtureScan();
    const auth = result.findings!.find((f) => f.filePath === 'src/api/middleware/auth.ts')!;
    const chain = (auth.metadata as { citationChain?: { file: string }[] }).citationChain ?? [];
    const cited = new Set(chain.map((c) => c.file));

    // REQ-SB-052's persistence half, exercised on the sharded path: the anchors
    // outside the shard's nominal focus area are in the STORED chain, not merely
    // in prose.
    for (const artifact of CHAIN_ANCHORS_THAT_SURVIVE) {
      expect(cited, `${artifact} is missing from the persisted citation chain`).toContain(artifact);
    }
    // Was pinned to `false` while the redactor severed this anchor before
    // `extractCitationAnchors` ever saw it. REQ-SB-SEC-046 fixed that, and the
    // anchor is now covered by CHAIN_ANCHORS_THAT_SURVIVE above; asserting it
    // separately keeps the regression named where a reader will look for it.
    expect(
      cited.has('.env.example'),
      'the .env.example anchor no longer reaches the persisted chain — REQ-SB-SEC-046 has regressed',
    ).toBe(true);
  });

  it('P7: the sharded verdict equals the whole-repo single-call verdict — sharding changed nothing', async () => {
    // The criterion's parenthesis: "not ONLY under a whole-repo single call". The
    // control shows the single-call path agrees, so P1-P5's result is a property
    // of the finding and not an artifact of how many shards ran.
    const f01 = recorded.get('F-01')!;
    stubDb(ONE_AREA);
    mockFetch.mockImplementation(
      replayTransport({
        [AREA_AUTH]: {
          reads: AUTH_SHARD_READS,
          answer: findingBlock(f01, { description: withoutFinalParagraph(f01.description) }),
        },
      }),
    );

    const single = await runLlmVulnScan(jobData());
    expect(single.rawOutput).toContain('Scanned 1 focus area(s)');

    const singleSet = adaptLiveFindings(toLiveRows(single.findings!), 'single-call control');
    const singleById = Object.fromEntries(runMustFindSuite(singleSet).results.map((r) => [r.id, r]));
    // 1 and 3 are the finding under test. 4 and 5 are other shards' findings,
    // absent by construction from a run that dispatched only the auth shard.
    expect(singleById['MUST-FIND-1']!.status).toBe('PASS');
    expect(singleById['MUST-FIND-3']!.status).toBe('PASS');

    // THE SHARD-INVARIANCE STATEMENT, and the reason this control exists.
    // Assertion 2 behaves IDENTICALLY on the whole-repo single call and under
    // three shards. While the redactor defect was live both FAILED, on exactly the
    // same one anchor; since REQ-SB-SEC-046 both PASS. Either way the verdict is
    // shard-invariant, so neither the defect nor its fix is attributable to
    // sharding — which is what REQ-SB-045 is about.
    expect(singleById['MUST-FIND-2']!.status).toBe('PASS');
    expect(singleById['MUST-FIND-2']!.message).toContain(ANCHOR_FORMERLY_SEVERED_BY_REDACTION);

    const sharded = await runShardedFixtureScan();
    const shardedSet = adaptLiveFindings(toLiveRows(sharded.findings!), 'sharded');
    const shardedById = Object.fromEntries(runMustFindSuite(shardedSet).results.map((r) => [r.id, r]));
    for (const id of ['MUST-FIND-1', 'MUST-FIND-2', 'MUST-FIND-3']) {
      expect(
        shardedById[id]!.status,
        `${id} differs between the sharded and single-call paths — sharding changed the verdict`,
      ).toBe(singleById[id]!.status);
    }

    // And the two runs are genuinely distinguishable, so P1-P6 demonstrably ran
    // SHARDED: `toNormalizedFindings` records `focusArea` only when exactly one
    // area ran, so its presence/absence is the shard count in the record itself.
    const singleAuth = single.findings!.find((f) => f.filePath === 'src/api/middleware/auth.ts')!;
    expect((singleAuth.metadata as { focusArea?: string }).focusArea).toContain(AREA_AUTH);
    const shardedAuth = sharded.findings!.find((f) => f.filePath === 'src/api/middleware/auth.ts')!;
    expect((shardedAuth.metadata as { focusArea?: string }).focusArea).toBeUndefined();
    expect(shardedAuth.severity).toBe('critical');
  });

  it('P8: the anchor survives redaction of the RECORDED text — the attribution arm, now from the fixed side', async () => {
    // Attribution, isolated from the whole pipeline: hand the RECORDED text
    // straight to the redactor. This arm is what established that the lost anchor
    // was redaction alone — no shard, no parser, no cap involved. It now pins the
    // FIXED behaviour, so a regression in `redact-secrets.ts` fails here first,
    // with the mechanism spelled out, rather than surfacing as a puzzling
    // MUST-FIND-2 failure in P5.
    const f01 = recorded.get('F-01')!;
    expect(f01.description).toContain(ANCHOR_FORMERLY_SEVERED_BY_REDACTION);
    expect(
      redactSecrets(f01.description),
      'redactSecrets has stopped preserving the .env.example anchor — REQ-SB-SEC-046 has regressed',
    ).toContain(ANCHOR_FORMERLY_SEVERED_BY_REDACTION);

    // The mechanism, pinned so a future reader need not re-derive it. The backtick
    // after `ECONOMICS_JWT_SECRET=` CLOSES a markdown code span; it does not open a
    // value. The assignment's value is therefore EMPTY, nothing on the line is
    // credential material, and the line must round-trip BYTE-EXACT. Before
    // REQ-SB-SEC-046 the redactor took the FIRST backtick span on the line instead
    // and emitted ``- `[REDACTED]` — ships `ECONOMICS_JWT_SECRET=` (empty).``.
    const emptyValued = '- `.env.example:27` — ships `ECONOMICS_JWT_SECRET=` (empty).';
    expect(redactSecrets(emptyValued)).toBe(emptyValued);

    // … while with a NON-empty value it targets the value correctly and the
    // anchor is untouched. That arm was ALWAYS green — it is what made the defect
    // a false-positive redaction of evidence rather than a leak — and it is
    // carried forward unchanged as the guard that the fix redacts no less.
    const withValue = '- `.env.example:27` — ships `ECONOMICS_JWT_SECRET=AAAAfakevalue1234567890` (empty).';
    const redactedValue = redactSecrets(withValue);
    expect(redactedValue).toContain(ANCHOR_FORMERLY_SEVERED_BY_REDACTION);
    expect(redactedValue).not.toContain('AAAAfakevalue1234567890');
  });
});
