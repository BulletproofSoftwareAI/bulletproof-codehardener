import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it; a key that is
  // merely present is not. This fixture models an operator who chose route A
  // whenever the key is configured, so every arm below keeps its meaning.
  get LLM_TRANSPORT(): string | undefined { return this.ANTHROPIC_API_KEY ? 'api-key' : undefined; },
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 8,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: true,
  LLM_SCAN_MAX_TOTAL_TOKENS: 500000,
  LOG_LEVEL: 'silent',
  NODE_ENV: 'test',
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return !!mockEnv.ANTHROPIC_API_KEY; },
  isDev: false,
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

/**
 * INC-N (CISO MEDIUM-5/MEDIUM-6) — THE SCAN-TARGET WALK, STUBBED.
 *
 * Before this mock, `enumerateScanTargetFiles` REALLY SHELLED OUT in every case
 * below. `/scan-target` does not exist on a developer host, so `find` failed,
 * `head` masked its exit status (the hazard `scan-target-files.ts:117-128`
 * records), and the walk returned `{paths: [], status: 'ok'}` — which
 * `buildFindingPathOracle` correctly treats as an absence of measurement. The
 * consequence: `knownPaths` was `null` in EVERY test that went through
 * `runLlmVulnScan`, the path-existence oracle never reached
 * `toNormalizedFindings` on any tested path, and deleting the argument that
 * carries it left the whole suite green. That is this incident's own moral one
 * file over — a control believed to be covered, covered nowhere.
 *
 * It also removed a hidden dependency on `/scan-target` NOT existing: the backend
 * container mounts it (docker-compose.yml:197), so running this suite anywhere
 * that path is populated used to apply a REAL inventory to fixture findings and
 * fail en masse.
 *
 * The default is `{paths: [], status: 'ok'}` — byte-identical to what the real
 * walk produces on a host without the mount — so every pre-existing case behaves
 * exactly as it did. Cases that need an oracle set `scanTargetInventory.result`.
 *
 * NOT a `vi.fn()`: `afterEach` calls `vi.restoreAllMocks()`, which would strip a
 * `vi.fn()`'s implementation and leave the next case reading `undefined`.
 */
const scanTargetInventory = vi.hoisted(() => ({
  result: { paths: [] as string[], status: 'ok' as 'ok' | 'truncated' | 'failed' },
}));

vi.mock('./scan-target-files.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./scan-target-files.js')>();
  return {
    ...actual,
    enumerateScanTargetFiles: async () => scanTargetInventory.result,
  };
});

import {
  runLlmVulnScan,
  extractFocusAreas,
  parseFindings,
  sanitizeFindingPath,
  extractCitationAnchors,
  buildFindingPathOracle,
  toNormalizedFindings,
  newFindingLossTally,
  readLogScanScope,
  CONFIDENCE_SYSTEM_PROMPT,
} from './llm-vuln-scan.js';
import type { RawFinding } from './llm-vuln-scan.js';
import { cweToOwasp } from './cwe-owasp-map.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import { ScanTokenBudget } from './llm-agent.js';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * REQ-SB-032. The recorded pre-fix `llm-vuln-scan` rows from the live DB, verbatim
 * (the same fixture pipeline.test.ts and scans.controller.test.ts replay). Read
 * SYNCHRONOUSLY at module scope, before any `fs.promises` spy is installed.
 */
interface HistoricalRow {
  scanner: string;
  sid: string;
  success: boolean;
  skipped: boolean;
  skipReason: string | null;
  evidence: { filesAnalyzed: number };
}
const HISTORICAL: HistoricalRow[] = JSON.parse(
  readFileSync(path.join(__dirname, '__fixtures__', 'inc1-pre-fix-llm-rows.json'), 'utf8'),
);

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'deep', branch: 'main', scanners: [],
  };
}

function apiText(text: string) {
  return {
    ok: true, status: 200,
    json: async () => ({ content: [{ type: 'text', text }], stop_reason: 'end_turn', usage: { input_tokens: 10, output_tokens: 5 } }),
  };
}

let fsSpies: Array<{ mockRestore: () => void }> = [];
function stubScanTargetFs() {
  fsSpies.push(vi.spyOn(fs, 'realpath').mockResolvedValue('/scan-target' as never));
  fsSpies.push(vi.spyOn(fs, 'readdir').mockResolvedValue([] as never));
}

const TM_WITH_SECTION3 = `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| upload handler | parses files | untrusted file → memory | data |
| login route | auth | unauth network → session | creds |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | RCE via parse | remote_unauth | upload handler | data | critical | likely | unmitigated | none | |

## 5. Deprioritized
`;

const FINDING_BLOCK = `<finding>
<id>F-01</id>
<file>src/db.py</file>
<line>42</line>
<category>sql-injection</category>
<severity>HIGH</severity>
<confidence>0.8</confidence>
<title>SQL injection in query builder</title>
<description>User input flows unsanitized into a raw SQL string at line 42.</description>
<exploit_scenario>Attacker sends crafted id param.</exploit_scenario>
<recommendation>Use parameterized queries.</recommendation>
</finding>`;

beforeEach(() => {
  mockEnv.ANTHROPIC_API_KEY = 'test-key';
  mockEnv.LLM_SCAN_CONFIDENCE_PASS = true;
  dbExecute.mockReset();
  mockFetch.mockReset();
  fsSpies = [];
  // The pre-mock default, restored per case: an EMPTY ok walk, which
  // `buildFindingPathOracle` reads as an absence of measurement and which
  // therefore disables the existence check exactly as the un-stubbed walk did.
  scanTargetInventory.result = { paths: [], status: 'ok' };
});

afterEach(() => {
  for (const s of fsSpies) s.mockRestore();
  vi.restoreAllMocks();
});

describe('extractFocusAreas', () => {
  it('extracts focus areas from threat-model sections 3 and 4', () => {
    const areas = extractFocusAreas(TM_WITH_SECTION3, 8);
    expect(areas.length).toBeGreaterThanOrEqual(2);
    expect(areas.some((a) => a.includes('upload handler'))).toBe(true);
    expect(areas.some((a) => a.includes('login route'))).toBe(true);
  });

  it('respects the cap', () => {
    expect(extractFocusAreas(TM_WITH_SECTION3, 1)).toHaveLength(1);
  });
});

describe('parseFindings (tolerant, §8)', () => {
  it('parses a valid <finding> block', () => {
    const f = parseFindings(FINDING_BLOCK);
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ category: 'sql-injection', severity: 'HIGH', line: 42, confidence: 0.8 });
  });

  it('drops category=none placeholders', () => {
    const none = '<finding><category>none</category><file>x</file><title>covered y</title></finding>';
    expect(parseFindings(none)).toHaveLength(0);
  });

  // REQ-SB-012 — ASSERTION CHANGED (2026-08-15), and the change is an ADDITION,
  // not an inversion. This case was titled "skips unparseable blocks WITHOUT
  // THROWING" and asserted only `toHaveLength(1)`. That length is still correct
  // and still asserted: the requirement is that a malformed block be OBSERVABLE,
  // not that it be kept, and "do not change what is kept" is explicit.
  //
  // What contradicted the requirement was the word SILENTLY: the old case pinned
  // "a malformed block leaves no trace" as the intended behaviour, which is
  // precisely the defect REQ-SB-012 was refuted on. A parser that discards a
  // block into the void makes "the model emitted garbage" and "the model found
  // nothing" the same zero, and the caller cannot then tell an unreadable review
  // from a clean one.
  it('records unparseable blocks in the loss tally instead of dropping them silently', () => {
    const broken = '<finding>not xml at all</finding>' + FINDING_BLOCK;
    const loss = newFindingLossTally();
    const f = parseFindings(broken, loss);
    expect(f).toHaveLength(1); // UNCHANGED: the broken block is still not kept
    expect(loss.unparsedBlocks).toBe(1); // NEW: and it is no longer invisible
    // A malformed block is not a clean verdict, and one good finding means this
    // output was not a total loss.
    expect(loss.cleanSentinels).toBe(0);
    expect(loss.unparsedOutputs).toBe(0);
  });

  it('still never throws on a malformed block, with or without a tally', () => {
    // The property the old title named, kept as its own case so the rename above
    // cannot be read as having dropped it.
    const broken = '<finding>not xml at all</finding>';
    expect(() => parseFindings(broken)).not.toThrow();
    expect(parseFindings(broken)).toEqual([]);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-012 — THE PARSE OUTCOME IS OBSERVABLE, NOT JUST THE PARSE RESULT.
//
// Every counter below stands for a path that used to lose findings, or
// finding-shaped blocks, with nothing downstream able to know it had happened.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-012 — parseFindings loss tally', () => {
  it('counts a category=none block as an explicit CLEAN SENTINEL, never as a loss', () => {
    const loss = newFindingLossTally();
    const none = '<finding><category>none</category><file>x</file><title>covered y</title></finding>';
    expect(parseFindings(none, loss)).toHaveLength(0);
    expect(loss.cleanSentinels).toBe(1);
    expect(loss.unparsedBlocks).toBe(0);
    // THE LOAD-BEARING ONE: a sentinel means this output HAD a verdict, so the
    // output is not unreadable. This is the single distinction between terminal
    // state (a), clean, and the unreadable state.
    expect(loss.unparsedOutputs).toBe(0);
  });

  it('counts an output with no <finding> block at all as unreadable (REQ-SB-046)', () => {
    const loss = newFindingLossTally();
    expect(parseFindings('I reviewed the upload handler and it all looks fine.', loss)).toEqual([]);
    expect(loss.unparsedOutputs).toBe(1);
    expect(loss.unparsedBlocks).toBe(0); // no block was present to be malformed
    expect(loss.cleanSentinels).toBe(0);
  });

  it('counts an output whose every block is malformed as unreadable', () => {
    const loss = newFindingLossTally();
    expect(parseFindings('<finding>not xml at all</finding><finding><file>a.ts</file></finding>', loss)).toEqual([]);
    expect(loss.unparsedBlocks).toBe(2);
    expect(loss.unparsedOutputs).toBe(1);
  });

  it('counts an empty output as unreadable', () => {
    const loss = newFindingLossTally();
    expect(parseFindings('', loss)).toEqual([]);
    expect(loss.unparsedOutputs).toBe(1);
  });

  it('counts blocks discarded at the MAX_FINDINGS_PER_AGENT ceiling, and keeps exactly 50', () => {
    // The ceiling was a bare `break` with no log and no counter: 400 findings and
    // 50 findings produced the identical result.
    const loss = newFindingLossTally();
    const many = Array.from({ length: 57 }, (_, i) => findingBlock({ category: 'sql-injection' })
      .replace('<line>84</line>', `<line>${i + 1}</line>`)).join('\n');
    const out = parseFindings(many, loss);
    expect(out).toHaveLength(50);          // UNCHANGED behaviour
    expect(loss.truncatedBlocks).toBe(7);  // and now visible
  });

  it('counts findings collapsed by the file:line:category dedupe', async () => {
    // lightDedupe is module-private; exercised through the scanner, where the two
    // focus-area agents each report the same sink and one description is dropped.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewText: FINDING_BLOCK,
    });
    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
    // Two agents, one identical finding each → one survives, one is dropped, and
    // the drop is now stated on the operator-facing rawOutput surface.
    expect(r.findings).toHaveLength(1);
    expect(r.rawOutput).toMatch(/Deduped findings: 1\./);
  });

  /**
   * REQ-SB-045 — "a finding whose evidence spans focus-area shards MUST NOT be
   * reported at less than its true severity."
   *
   * Refuted 2026-08-15: lightDedupe resolved a same-key collision by
   * `description.length` ALONE, so the WORDIER report won and a CRITICAL lost to
   * a chattier HIGH. Sharding is precisely what manufactures these collisions, so
   * the dedupe meant to tidy duplicates was quietly downgrading the findings the
   * shard split created — a severity suppression with no log and no counter.
   */
  it('REQ-SB-045: the dedupe keeps the HIGHER severity, not the longer description', async () => {
    stubScanTargetTree({ 'src/db.py': 'x' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });

    // Same file:line:category from two shards. The CRITICAL one is deliberately
    // TERSE and the HIGH one deliberately VERBOSE — under the old rule the HIGH
    // won on length, which is the defect.
    const CRITICAL_TERSE = FINDING_BLOCK
      .replace('<severity>HIGH</severity>', '<severity>CRITICAL</severity>')
      .replace(
        '<description>User input flows unsanitized into a raw SQL string at line 42.</description>',
        '<description>Raw SQL sink.</description>',
      );
    const HIGH_VERBOSE = FINDING_BLOCK.replace(
      '<description>User input flows unsanitized into a raw SQL string at line 42.</description>',
      `<description>${'User input flows unsanitized into a raw SQL string at line 42. '.repeat(6)}</description>`,
    );
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/db.py'], AREA_TWO: ['src/db.py'] },
      reviewTextByArea: { AREA_ONE: HIGH_VERBOSE, AREA_TWO: CRITICAL_TERSE },
    });

    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
    expect(r.findings).toHaveLength(1);
    expect(
      r.findings[0].severity,
      'the dedupe kept the longer description and downgraded the finding — REQ-SB-045 is reopened',
    ).toBe('critical');
  });
});

describe('sanitizeFindingPath (F9 path-injection defense)', () => {
  it('rejects a ../ traversal path (not persisted as-is)', () => {
    expect(sanitizeFindingPath('../../etc/passwd')).toBeNull();
    expect(sanitizeFindingPath('src/../../secret')).toBeNull();
  });

  it('rejects absolute POSIX and Windows paths', () => {
    expect(sanitizeFindingPath('/etc/passwd')).toBeNull();
    expect(sanitizeFindingPath('C:\\\\Windows\\\\system32')).toBeNull();
    expect(sanitizeFindingPath('\\\\unc\\\\share')).toBeNull();
  });

  it('strips a leading scan-target/ prefix and keeps a clean relative path', () => {
    expect(sanitizeFindingPath('scan-target/src/app.ts')).toBe('src/app.ts');
    expect(sanitizeFindingPath('/scan-target/src/app.ts')).toBe('src/app.ts');
    expect(sanitizeFindingPath('src/db.py')).toBe('src/db.py');
  });

  it('returns null for empty input', () => {
    expect(sanitizeFindingPath('')).toBeNull();
    expect(sanitizeFindingPath(null)).toBeNull();
    expect(sanitizeFindingPath(undefined)).toBeNull();
  });
});

describe('extractFocusAreas — terminal section (F11)', () => {
  it('yields focus areas when section 4 is the last section in the document', () => {
    const tmSection4Last = `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| api gateway | routes requests | unauth network → app | data |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | RCE via parse | remote_unauth | upload handler | data | critical | likely | unmitigated | none | |`;
    const areas = extractFocusAreas(tmSection4Last, 8);
    // Section 4 (now last, no trailing `## ` heading) still contributes a surface.
    expect(areas.some((a) => a.includes('upload handler'))).toBe(true);
  });
});

describe('runLlmVulnScan — gating', () => {
  it('skips without an API key', async () => {
    mockEnv.ANTHROPIC_API_KEY = undefined;
    const r = await runLlmVulnScan(jobData());
    expect(r.skipReason).toBe('no_llm_api_key');
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it('skips when the project has not opted in', async () => {
    dbExecute.mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: false }] });
    const r = await runLlmVulnScan(jobData());
    expect(r.skipReason).toBe('llm_not_opted_in');
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('runLlmVulnScan — shared budget exhausted by a prior stage (§11 R2)', () => {
  it('returns skipped llm_budget_exhausted and makes zero API calls', async () => {
    stubScanTargetFs();
    // Project opted in, but the scan-scoped budget was already drained upstream.
    dbExecute.mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] });
    const budget = new ScanTokenBudget(100);
    budget.consume(100); // exhaust it before the stage starts
    expect(budget.exhausted).toBe(true);

    const job = jobData();
    job.llmBudget = budget;
    const r = await runLlmVulnScan(job);

    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_budget_exhausted');
    expect(r.findings).toHaveLength(0);
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe('runLlmVulnScan — focus areas from threat model + mapping', () => {
  it('uses stored threat-model focus areas and maps findings with CWE/OWASP', async () => {
    // INC-N: the leading read is REQUIRED, not decoration. A review whose agents
    // open no file emits nothing at all now (the fail-closed guard), so without it
    // this case would assert its mapping claims against an empty list and pass
    // vacuously — a dead control, which is the CISO B1 failure mode.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false; // isolate the mapping path
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })   // opt-in
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_SECTION3 }] });   // threat model
    // The first agent to reach the transport reads; every response after that is
    // the finding. One review response per focus area; both are the same finding
    // (deduped).
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValue(apiText(FINDING_BLOCK));

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    const f = r.findings[0];
    expect(f.ruleId).toBe('LLM-VS-sql-injection');
    expect(f.cweId).toBe('CWE-89');
    expect(f.owaspCategory).toContain('Injection');
    expect(f.severity).toBe('high');
    // Recon NOT invoked because the threat model provided focus areas.
  });
});

describe('runLlmVulnScan — recon fallback', () => {
  it('runs recon when no threat model exists', async () => {
    // INC-N: recon reads before it proposes, so the run has a non-empty read log
    // and the fail-closed guard leaves it alone. Without the read this case would
    // assert against an empty finding list and pass vacuously.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })   // opt-in
      .mockResolvedValueOnce({ rows: [] });                               // no threat model
    // First fetch = recon reading a file; second = recon proposing one focus area;
    // third = review.
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText('auth subsystem (login.py) — credential check'))
      .mockResolvedValueOnce(apiText(FINDING_BLOCK));

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);
    expect(mockFetch.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(r.findings.map((f) => f.ruleId)).toContain('LLM-VS-sql-injection');
  });
});

describe('runLlmVulnScan — B2 inert storage of malicious output', () => {
  it('length-caps fields and drops off-allowlist categories', async () => {
    // INC-N: a read is required for anything to be emitted at all. Note the
    // explicit length assertion added below with it — `every()` over an empty
    // array is vacuously true, so without one this case would have silently
    // become a dead control the moment the guard landed.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    const huge = 'A'.repeat(5000);
    const malicious = `<finding>
<id>F-9</id>
<file>x.py</file>
<line>1</line>
<category>totally-made-up-category</category>
<severity>HIGH</severity>
<confidence>0.9</confidence>
<title>| ' OR 1=1 -- ${'#'.repeat(10)}</title>
<description>${huge}</description>
<exploit_scenario>x</exploit_scenario>
<recommendation>x</recommendation>
</finding>
` + FINDING_BLOCK;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_SECTION3 }] });
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValue(apiText(malicious));

    const r = await runLlmVulnScan(jobData());
    // NON-VACUITY GUARD: `every()` and the loop below are both trivially satisfied
    // by an empty list, so the surviving finding must be asserted to exist first.
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    // off-allowlist category dropped; only the sql-injection finding survives.
    expect(r.findings.every((f) => f.ruleId === 'LLM-VS-sql-injection')).toBe(true);
    // description length-capped (well under 5000).
    for (const f of r.findings) {
      expect(f.description.length).toBeLessThanOrEqual(2000);
    }
  });
});

describe('runLlmVulnScan — confidence pass', () => {
  it('normalizes CONFIDENCE: 7 → 0.7 and is skipped when the flag is false', async () => {
    // INC-N: the leading read keeps the run out of the fail-closed guard.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_SECTION3 }] });
    // One agent reads, then two focus areas → two review answers (same finding,
    // deduped to one), then one confidence call for the surviving finding.
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText(FINDING_BLOCK))
      .mockResolvedValueOnce(apiText(FINDING_BLOCK))
      .mockResolvedValue(apiText('CONFIDENCE: 7\nREASON: credible pattern'));

    const r = await runLlmVulnScan(jobData());
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].metadata.confidence).toBeCloseTo(0.7, 5);
    expect(r.findings[0].metadata.confidenceReason).toContain('credible');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC1-03 — REQ-SB-044 (D3) CRITICAL severity, REQ-SB-043 the three reopened
// categories. T20-T25 / T31-T32 per TODO/INC1-03-severity-critical-and-categories.md
// §10.1 and §10.4.
//
// The load-bearing one is T21: before this increment `SEVERITY_MAP` had no
// CRITICAL key, so `SEVERITY_MAP[f.severity] ?? 'low'` persisted a model-emitted
// CRITICAL as `low` — silently, with no log line — and `critical` is the only
// severity that trips the 600 ceiling in quality-score.ts:83.
// ─────────────────────────────────────────────────────────────────────────────

function rawFinding(over: Partial<RawFinding> = {}): RawFinding {
  return {
    id: 'F-01',
    file: 'src/api/server.ts',
    line: 84,
    category: 'auth-bypass',
    severity: 'HIGH',
    confidence: 0.8,
    title: 'Auth bypass on the published listener',
    description: 'Default config fails open; unauthenticated caller gains admin authority.',
    exploitScenario: 'Attacker calls /admin with no credentials.',
    recommendation: 'Fail closed when the secret is unset.',
    ...over,
  };
}

function findingBlock(over: { category?: string; severity?: string } = {}): string {
  const f = rawFinding(over as Partial<RawFinding>);
  return `<finding>
<id>${f.id}</id>
<file>${f.file}</file>
<line>${f.line}</line>
<category>${f.category}</category>
<severity>${f.severity}</severity>
<confidence>${f.confidence}</confidence>
<title>${f.title}</title>
<description>${f.description}</description>
<exploit_scenario>${f.exploitScenario}</exploit_scenario>
<recommendation>${f.recommendation}</recommendation>
</finding>`;
}

describe('INC1-03 / REQ-SB-044 — CRITICAL severity survives end to end', () => {
  it('T20: parseFindings passes <severity>CRITICAL</severity> through, uppercased', () => {
    const parsed = parseFindings(findingBlock({ severity: 'CRITICAL' }));
    expect(parsed).toHaveLength(1);
    expect(parsed[0].severity).toBe('CRITICAL');
  });

  it('T21: toNormalizedFindings maps CRITICAL to `critical`, NOT to `low` (regression: silent downgrade)', () => {
    const [n] = toNormalizedFindings([rawFinding({ severity: 'CRITICAL' })], ['auth']);
    expect(n.severity).toBe('critical');
    // The defect this asserts against: SEVERITY_MAP had no CRITICAL key, so the
    // `?? 'low'` fallback at the persisted-severity site silently produced 'low'.
    expect(n.severity).not.toBe('low');
  });

  it('T25: at equal confidence a CRITICAL sorts ahead of a HIGH (SEVERITY_RANK)', () => {
    const out = toNormalizedFindings(
      [
        rawFinding({ severity: 'HIGH', file: 'src/a.ts', confidence: 0.7 }),
        rawFinding({ severity: 'CRITICAL', file: 'src/b.ts', confidence: 0.7 }),
      ],
      ['auth'],
    );
    expect(out.map((f) => f.severity)).toEqual(['critical', 'high']);
  });

  it('T32: every severity the prompt offers maps to a distinct Severity, and CRITICAL is one of them', () => {
    const mapped = Object.fromEntries(
      (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => [
        s,
        toNormalizedFindings([rawFinding({ severity: s })], ['auth'])[0].severity,
      ]),
    );
    expect(mapped).toEqual({
      CRITICAL: 'critical',
      HIGH: 'high',
      MEDIUM: 'medium',
      LOW: 'low',
    });
    // An unrecognised string still falls back to 'low' — INC1-03 §4 forbids
    // widening that fallback to a throw.
    expect(toNormalizedFindings([rawFinding({ severity: 'BOGUS' })], ['auth'])[0].severity).toBe('low');
  });
});

describe('INC1-03 / REQ-SB-043 — the three reopened categories survive the allowlist', () => {
  const EXPECTED_CWE: Record<string, string> = {
    'insecure-default': 'CWE-1188',
    'missing-resource-limit': 'CWE-770',
    'plaintext-transport': 'CWE-319',
  };
  const EXPECTED_OWASP: Record<string, string> = {
    'insecure-default': 'A05:2021-Security Misconfiguration',
    'missing-resource-limit': 'A04:2021-Insecure Design',
    'plaintext-transport': 'A02:2021-Cryptographic Failures',
  };

  for (const category of Object.keys(EXPECTED_CWE)) {
    it(`T22: \`${category}\` is not dropped and carries ${EXPECTED_CWE[category]}`, () => {
      const out = toNormalizedFindings([rawFinding({ category })], ['auth']);
      expect(out).toHaveLength(1);
      expect(out[0].cweId).toBe(EXPECTED_CWE[category]);
      expect(out[0].ruleId).toBe(`LLM-VS-${category}`);
    });

    it(`T23: \`${category}\` carries a non-null owaspCategory`, () => {
      const [n] = toNormalizedFindings([rawFinding({ category })], ['auth']);
      expect(n.owaspCategory).not.toBeNull();
      expect(n.owaspCategory).toBe(EXPECTED_OWASP[category]);
    });
  }

  it('T24: an off-allowlist category is still dropped — the allowlist was widened, not disabled', () => {
    expect(toNormalizedFindings([rawFinding({ category: 'made-up-category' })], ['auth'])).toHaveLength(0);
  });

  it('T28-parse: the three categories parse out of a <finding> block unchanged', () => {
    for (const category of Object.keys(EXPECTED_CWE)) {
      expect(parseFindings(findingBlock({ category }))[0].category).toBe(category);
    }
  });
});

describe('INC1-03 §10.4 / T31 — CWE→OWASP mapping invariant for the three new entries', () => {
  // SCOPED DELIBERATELY to the three entries this increment adds, per INC1-03
  // §10.4's explicit instruction: "if a pre-existing category is unmapped, report
  // it and do not fix it (envelope: surgical scope) — scope T31 to the three new
  // entries and record the pre-existing gap in the PR description instead."
  //
  // Measured 2026-07-29 on the full 33-entry CATEGORY_CWE: exactly one
  // PRE-EXISTING entry is unmapped — `toctou` -> CWE-367, absent from
  // cwe-owasp-map.ts. It is NOT touched by INC-1 and is reported instead. Widen
  // this test to the whole map only in the increment that maps CWE-367.
  const NEW_CWES = ['CWE-1188', 'CWE-770', 'CWE-319'] as const;

  for (const cwe of NEW_CWES) {
    it(`T31: cweToOwasp('${cwe}') is non-null`, () => {
      expect(cweToOwasp(cwe)).not.toBeNull();
    });
  }

  it('T31b: the source really declares the three categories against those CWEs', async () => {
    // Guards against the behavioural assertions above passing off a coincidence:
    // proves CATEGORY_CWE itself carries the mapping, without widening the
    // module's public surface just to make it readable.
    const src = await fs.readFile(new URL('./llm-vuln-scan.ts', import.meta.url), 'utf8');
    expect(src).toContain("'insecure-default': 'CWE-1188'");
    expect(src).toContain("'missing-resource-limit': 'CWE-770'");
    expect(src).toContain("'plaintext-transport': 'CWE-319'");
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC1-05 / REQ-SB-060 — llm-vuln-scan reports MEASURED coverage. T47-T52.
//
// `evidence.filesAnalyzed` must be the UNION cardinality of the read logs of every
// agent that ran in the scanner (recon fallback + focus-area fan-out + confidence
// pass), and must be ABSENT — not 0 — when nothing was read.
//
// Before INC-1 this field was `inventory.totalFiles` for every llm-* row, so all six
// rows that have ever existed claimed 630-634 files while finding nothing.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Stub the scan-target filesystem so the agent's real tools operate on a virtual
 * tree. `realpath` is IDENTITY (not a constant) so resolveConfined's containment
 * arithmetic against SCAN_TARGET works and `path.relative` yields a real relative
 * path — which is what recordRead stores.
 */
function stubScanTargetTree(files: Record<string, string>) {
  const SCAN_TARGET = '/scan-target';
  fsSpies.push(
    vi.spyOn(fs, 'realpath').mockImplementation((async (p: string) => String(p)) as never),
  );
  fsSpies.push(
    vi.spyOn(fs, 'readFile').mockImplementation((async (p: string) => {
      const rel = String(p).startsWith(SCAN_TARGET + '/')
        ? String(p).slice(SCAN_TARGET.length + 1)
        : String(p);
      if (!(rel in files)) throw new Error(`ENOENT: ${rel}`);
      return Buffer.from(files[rel], 'utf8');
    }) as never),
  );
  fsSpies.push(vi.spyOn(fs, 'readdir').mockResolvedValue([] as never));
}

/** A threat model yielding exactly two focus areas, for the union tests. */
const TM_TWO_AREAS = `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| AREA_ONE | first surface | unauth network → app | data |
| AREA_TWO | second surface | unauth network → app | data |

## 5. Deprioritized
`;

/**
 * Dispatch the stubbed Anthropic API by STAGE (from `system`) and, for review
 * agents, by focus area (from the first user message), so the two concurrent
 * fan-out agents are deterministic regardless of interleaving.
 */
function dispatchAgents(script: {
  reviewReads: Record<string, string[]>;
  confidenceReads?: string[];
  reviewText?: string;
  /**
   * REQ-SB-012: per-area override, so one area can return an unreadable output
   * while another returns something the parser accepts. Needed to prove the
   * precedence between the two zero-finding degradations, which cannot arise from
   * a single uniform reply.
   */
  reviewTextByArea?: Record<string, string>;
  reviewError?: string[];
}) {
  const roundTrips = new Map<string, number>();
  mockFetch.mockImplementation(async (_url: string, init: { body: string }) => {
    const body = JSON.parse(init.body);
    const system: string = body.system;
    const firstUser: string = body.messages[0].content;

    if (system === CONFIDENCE_SYSTEM_PROMPT) {
      const key = 'confidence:' + firstUser.slice(0, 40);
      const n = roundTrips.get(key) ?? 0;
      roundTrips.set(key, n + 1);
      const reads = script.confidenceReads ?? [];
      if (n < reads.length) return apiToolUse('read_file', { path: reads[n] });
      return apiText('CONFIDENCE: 8\nREASON: credible');
    }

    // A review agent. Identify its focus area by the marker in the user prompt.
    const area = Object.keys(script.reviewReads).find((a) => firstUser.includes(a));
    const key = 'review:' + (area ?? 'unknown');
    const n = roundTrips.get(key) ?? 0;
    roundTrips.set(key, n + 1);
    const reads = area ? script.reviewReads[area] : [];
    if (n < reads.length) return apiToolUse('read_file', { path: reads[n] });
    if (area && script.reviewError?.includes(area)) {
      return { ok: false, status: 500, text: async () => 'upstream exploded' };
    }
    if (area && script.reviewTextByArea?.[area] !== undefined) {
      return apiText(script.reviewTextByArea[area]);
    }
    return apiText(script.reviewText ?? FINDING_BLOCK);
  });
}

function apiToolUse(name: string, input: Record<string, unknown>) {
  return {
    ok: true,
    status: 200,
    json: async () => ({
      content: [{ type: 'tool_use', id: 'tu_1', name, input }],
      stop_reason: 'tool_use',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

describe('INC1-05 / REQ-SB-060 — measured coverage for llm-vuln-scan', () => {
  it('T47: filesAnalyzed equals the number of distinct files read, NOT an inventory figure', async () => {
    // The virtual tree holds 500 files; the agents read 2. A count of 500 (or any
    // inventory-derived number) would be the pre-INC-1 fabrication.
    const tree: Record<string, string> = { 'src/a.ts': 'a', 'src/b.ts': 'b' };
    for (let i = 0; i < 500; i++) tree[`src/filler${i}.ts`] = 'x';
    stubScanTargetTree(tree);
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/b.ts'] } });

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);
    expect(r.evidence?.filesAnalyzed).toBe(2);
    expect(r.evidence?.filesAnalyzed).not.toBe(Object.keys(tree).length);
    expect(r.evidence?.scanScope).toContain('2 file(s) read');
  });

  it('T48: reads are UNIONED, not summed — a shared file counts once', async () => {
    stubScanTargetTree({ 'src/shared.ts': 's', 'src/a.ts': 'a', 'src/b.ts': 'b' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: {
        AREA_ONE: ['src/shared.ts', 'src/a.ts'],
        AREA_TWO: ['src/shared.ts', 'src/b.ts'],
      },
    });

    const r = await runLlmVulnScan(jobData());
    // 4 reads across 2 agents, 3 DISTINCT files. Summing would give 4.
    expect(r.evidence?.filesAnalyzed).toBe(3);
  });

  it('T49: a focus-area agent that ERRORED after reading still contributes its reads', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a', 'src/b.ts': 'b' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/b.ts'] },
      reviewError: ['AREA_TWO'], // reads src/b.ts, then the API fails
    });

    const r = await runLlmVulnScan(jobData());
    // An agent that read 40 files and then errored genuinely read 40 files.
    expect(r.evidence?.filesAnalyzed).toBe(2);
  });

  it('T50: a scan whose agents read NOTHING reviewed nothing, and reports NO count at all', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: [], AREA_TWO: [] } });

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);
    expect(r.evidence).toBeDefined();

    // ── INVERTED BY INC-N (2026-08-18). A DELIBERATE BEHAVIOUR CHANGE. ─────────
    //
    // This case has now been inverted twice, so state the history rather than
    // leave the next reader to reconstruct it:
    //
    //   originally  — asserted `filesAnalyzed` ABSENT ("reporting 0 would be a
    //                 claim of measurement this increment cannot back").
    //   REQ-SB-061  — inverted to assert a MEASURED 0, so the scorer's 0-of-N hard
    //                 fail could fire on the one analyzer whose live rows
    //                 motivated it.
    //   INC-N       — inverted back, and for a reason neither of the first two
    //                 had available. A run that read zero files does not REACH
    //                 this return any more: it fails closed at the guard, because
    //                 the recorded proof scans showed that such a run emits
    //                 CONFABULATED findings. `filesAnalyzed: 0` was therefore
    //                 never a measurement of coverage — it was the measurement
    //                 sitting beside 34 invented findings.
    //
    // The count is not hidden; it is reported where it cannot be mistaken for
    // measured review coverage, exactly as the two sibling skip returns report
    // theirs — in `scanScope` prose, which nothing aggregates. This is T51's rule
    // ("no skip return sets filesAnalyzed") now applying to a third skip return.
    //
    // OPERATOR RULING 2026-08-18: the REQ-SB-061 regression this re-inversion
    // causes — `zeroCoverage` can no longer hard-fail on llm-vuln-scan, because
    // the row is `not_measured` rather than a measured zero — is ACCEPTED. The
    // gap ceiling from `llm_no_files_read`'s GAP_REASONS membership at the deep
    // tier is the agreed substitute. Recorded so this is not read as an oversight.
    expect(r.skipReason).toBe('llm_no_files_read');
    expect('filesAnalyzed' in (r.evidence as object)).toBe(false);
    expect(r.evidence?.scanScope).toContain('0 file(s) read');
  });

  it('T51: no skip return sets filesAnalyzed', async () => {
    // INC-D widened this from "none of the three skip returns" to "no skip return".
    // The RULE is unchanged and is the point of the test: `filesAnalyzed` feeds the
    // coverage DENOMINATOR, so a stage that did not review code must never claim
    // measured coverage — even when its agents genuinely read files before failing.
    // The two INC-D skip returns (llm_no_focus_areas, and the all-areas-errored
    // return) are the interesting cases precisely BECAUSE `filesRead` can be
    // non-empty on both; the read count is reported as prose in `scanScope` instead.

    // no_llm_api_key
    mockEnv.ANTHROPIC_API_KEY = undefined;
    let r = await runLlmVulnScan(jobData());
    expect(r.skipReason).toBe('no_llm_api_key');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();

    // llm_not_opted_in
    mockEnv.ANTHROPIC_API_KEY = 'test-key';
    dbExecute.mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: false }] });
    r = await runLlmVulnScan(jobData());
    expect(r.skipReason).toBe('llm_not_opted_in');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();

    // INC-D: llm_no_focus_areas — recon RAN AND READ A FILE, then determined no
    // area. This is the case that makes the rule bite: `filesRead` is non-empty and
    // REQ-SB-060 would license reporting it, but nothing was reviewed.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] }); // no stored threat model
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText('   ')); // recon proposes nothing
    r = await runLlmVulnScan(jobData());
    expect(r.skipReason).toBe('llm_no_focus_areas');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
    // The read is not DISCARDED — it is reported where it cannot be mistaken for
    // measured review coverage.
    expect(r.evidence?.scanScope).toContain('1 file(s)');

    // INC-D: all focus areas errored — the agents read a file, then died.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewError: ['AREA_ONE', 'AREA_TWO'],
    });
    r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(false);
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
  });

  it('T52: the confidence pass reads are included in the union', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a', 'src/conf.ts': 'c' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = true;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      confidenceReads: ['src/conf.ts'],
    });

    const r = await runLlmVulnScan(jobData());
    // src/a.ts from the review agents + src/conf.ts from the confidence pass.
    expect(r.evidence?.filesAnalyzed).toBe(2);
  });
});

// ─── REQ-SB-SEC-046 / control C-35 — CISO finding I-02: output-side redaction ──
//
// Before this remediation `grep -rn "redactSecrets(" backend/src` returned exactly two
// lines — the definition and ONE input-side call — so nothing redacted on the output
// path. `cap()` truncates, it does not redact. A model that read the target's `.env`
// (which INC-1's CROSS_ARTIFACT_DIRECTIVE tells it to do) could quote a secret back
// into a finding, and `toNormalizedFindings` persisted it verbatim into the `findings`
// table, whence markdown, PDF, SARIF, REST and MCP.
//
// The secret below is the SYNTHETIC value from CISO's §A.1 probe. No real credential.
describe('REQ-SB-SEC-046 / I-02 — model-authored finding text is redacted before persistence', () => {
  const SECRET = 'SuperSecret123!';
  const ECHOED = `The config at .env line 3 sets DB_PASSWORD=${SECRET} and it is committed.`;

  it('redacts every model-authored field: title, description, fixDescription, and metadata', () => {
    const [n] = toNormalizedFindings(
      [{
        ...rawFinding({
          title: `Hardcoded credential DB_PASSWORD=${SECRET}`,
          description: ECHOED,
          exploitScenario: `Attacker reads .env and authenticates with DB_PASSWORD=${SECRET}.`,
          recommendation: `Rotate DB_PASSWORD=${SECRET} and move it to a secret manager.`,
        }),
        confidenceReason: `Confirmed: DB_PASSWORD=${SECRET} is present in the committed .env.`,
      }],
      ['auth'],
    );

    const persisted = JSON.stringify(n);
    expect(persisted, 'the secret VALUE reached the persisted finding').not.toContain(SECRET);

    // Each named field individually — a single JSON assertion could pass while one
    // field was quietly dropped instead of redacted.
    expect(n.title).not.toContain(SECRET);
    expect(n.description).not.toContain(SECRET);
    expect(n.fixDescription).not.toContain(SECRET);
    const meta = n.metadata as Record<string, unknown>;
    expect(String(meta.exploitScenario)).not.toContain(SECRET);
    expect(String(meta.recommendation)).not.toContain(SECRET);
    expect(String(meta.confidenceReason)).not.toContain(SECRET);

    // Redacted, not deleted: the finding must remain reviewable.
    expect(n.description).toContain('DB_PASSWORD');
    expect(n.description).toContain('[REDACTED]');
    expect(n.description).toContain('.env line 3');
    expect(n.fixDescription).toContain('secret manager');
  });

  it('redacts URI credentials and provider key shapes the model quotes back', () => {
    const [n] = toNormalizedFindings(
      [rawFinding({
        description: 'Connection string is postgres://user:p4ssw0rd@db:5432/app in docker-compose.yml.',
        recommendation: 'Also rotate the leaked key sk-ant-api03-EXAMPLEEXAMPLEEXAMPLE.',
      })],
      ['auth'],
    );
    expect(n.description).not.toContain('p4ssw0rd');
    expect(n.description).toContain('postgres://user:');
    expect(n.fixDescription).not.toContain('sk-ant-api03-EXAMPLEEXAMPLEEXAMPLE');
  });

  it('leaves ordinary finding prose byte-identical — redaction must not garble reports', () => {
    const clean = rawFinding();
    const [n] = toNormalizedFindings([clean], ['auth']);
    expect(n.description).toBe(clean.description);
    expect(n.title).toBe(clean.title);
    expect(n.fixDescription).toBe(clean.recommendation);
  });
});

// ─── REQ-SB-SEC-060 (R2-H4 at the VULN-SCAN read boundary) ────────────────────
//
// TODO/INC1-07-round2-remediation.md §12.7.6 (R2-T48, R2-T75, R2-T49). The stored
// `threat_models.content` may hold unredacted pre-fix secrets; `extractFocusAreas`
// derives focus-area strings from its section-3/4 cells and every one of them is
// interpolated into the `userPrompt` of a fan-out agent and sent to
// api.anthropic.com. That is the highest-severity of the four reads.
//
// SCOPED TO `focusAreas` per §12.7.3a: `trustBoundary` is empirically `''` for every
// normally-formatted stored model (the `:757` regex captures from the markdown
// SEPARATOR row and `\s` matches `\n`, so `cap()` trims it away), so asserting on it
// here would be unsatisfiable without a deliberately malformed fixture. Its redaction
// is covered directly by R2-T75 instead.
//
// SYNTHETIC secret (§12.7.6 probe value). No real credential.
describe('REQ-SB-SEC-060 / R2-H4 — stored threat-model content is redacted before it reaches a prompt', () => {
  const SECRET = 's3cr3tp4ssw0rd';

  /** Every request body handed to `fetch`, as raw JSON text. */
  function fetchBodies(): string[] {
    return mockFetch.mock.calls.map((c) => String((c[1] as { body: string }).body));
  }

  /** The focus area carried by each fan-out agent's `userPrompt`, in call order. */
  function promptFocusAreas(): string[] {
    const areas: string[] = [];
    for (const call of mockFetch.mock.calls) {
      const body = JSON.parse(String((call[1] as { body: string }).body));
      const firstUser = String(body.messages[0].content);
      const m = firstUser.match(/^ {2}Your focus area: (.*)$/m);
      if (m) areas.push(m[1]);
    }
    return areas;
  }

  /** Reconstruct the SQL text of a mocked `db.execute(sql`…`)` call. */
  function drizzleSqlText(call: unknown[]): string {
    const arg = call[0] as { strings?: readonly string[] } | string;
    return typeof arg === 'string' ? arg : (arg?.strings ?? []).join(' ? ');
  }

  const TM_SECRET_IN_SECTION3 = `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| config loader | reads DB_PASSWORD=${SECRET} out of .env at boot | untrusted file → memory | credentials |

## 5. Deprioritized
`;

  it('R2-T48: no userPrompt sent to a fan-out agent carries a secret from a section-3 data row', async () => {
    stubScanTargetFs();
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })          // opt-in
      .mockResolvedValueOnce({ rows: [{ content: TM_SECRET_IN_SECTION3 }] });     // stored threat model
    mockFetch.mockResolvedValue(apiText(FINDING_BLOCK));

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);

    // Asserted on the CAPTURED PROMPT, not on source text: the whole request body,
    // so a leak through the system prompt or any later turn would also fail.
    const bodies = fetchBodies();
    expect(bodies.length).toBeGreaterThanOrEqual(1);
    for (const body of bodies) {
      expect(body, 'the stored secret reached api.anthropic.com').not.toContain(SECRET);
    }

    // Redacted, not dropped: the focus area still names the surface it scopes.
    const areas = promptFocusAreas();
    expect(areas).toEqual(['config loader — reads DB_PASSWORD=[REDACTED] out of .env at boot']);
  });

  it('R2-T75: capRedacted redacts BEFORE it length-caps (the helper the trustBoundary site calls)', () => {
    // `capRedacted` is not exported, so this drives it through the smallest real
    // exported surface that reaches it — `toNormalizedFindings`, whose `title` field
    // is the one call made with the SAME `MAX_TITLE_CHARS` (300) cap as the
    // `trustBoundary` assignment at llm-vuln-scan.ts:781. Same helper, same cap, so
    // the ordering proven here is the ordering that site gets.
    const EARLY = 'p4ssw0rdAAAABBBBCCC0';
    // Positioned so a cap-FIRST implementation would slice this value after exactly
    // five characters — below MIN_VALUE_CHARS, so the later redaction pass would not
    // touch the surviving `zK9mQ` prefix and it would reach the persisted finding.
    const STRADDLING = 'zK9mQ2tR7wLx4';
    const title = `DB_PASSWORD=${EARLY} ${'A'.repeat(251)} API_TOKEN=${STRADDLING}`;

    const [n] = toNormalizedFindings([rawFinding({ title })], ['auth']);

    expect(n.title).toContain('[REDACTED]');
    expect(n.title).not.toContain(EARLY);
    expect(n.title).not.toContain(STRADDLING);
    // THE ORDERING ASSERTION: cap-then-redact leaves `API_TOKEN=zK9mQ` visible.
    expect(n.title, 'cap ran before redaction — a truncated secret prefix survived').not.toContain('zK9mQ');
    // The cap is still applied, after redaction.
    expect(n.title.length).toBeLessThanOrEqual(300);
  });

  // The fixture below is LOAD-BEARING (§12.7.6): a vacuous one makes this test
  // decorative. It is a credible THREAT_MODEL.md — real `## 3.`/`## 4.` sections,
  // real `|` tables, the `trust_boundary` row — whose cells carry genuine security
  // vocabulary in PROSE positions: the live SECRET_KEY_TOKENS `session`, `cookie`,
  // `salt`, `signing_key`, `client_secret`, `dsn`, `connection_string`, the newly
  // added bare whole-word `key` and `pass`, `<subsystem> — <surface>` cells of the
  // shape `extractFocusAreas` actually emits, and `controls: …` cells. It also
  // carries an INDENTED nested list under a `signing_key: |` prose line — the one
  // residual path by which the §6 multi-line rules could disturb section content.
  // It contains NO actual secret; that is R2-T48's job.
  const TM_REALISTIC = `# Threat Model: Billing API

## 1. System context

A billing service behind an edge gateway.

## 2. Assets

| asset | description | sensitivity |
|---|---|---|
| session store | redis-backed session and cookie material | high |

## 3. Entry points & trust boundaries

Operational note — the rotation runbook for the cookie signing_key is recorded as:

signing_key: |
    - rotate the signing_key in the KMS and dual-publish for one session lifetime
    - retire the previous key; the cookie salt follows the same cadence
    - re-issue every cookie whose signing epoch is stale

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| session store (redis) | cookie signing_key rotation and salt handling | unauth network → session | session |
| oauth callback | client_secret exchange, no key material logged | partner network → auth | credentials |
| telemetry sink | dsn and connection_string held in the vault, never in env | app → observability | connection_string |
| password reset | pass reset tokens, one key per request | unauth network → auth | credentials |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | cookie forgery if the signing_key is not rotated | remote_unauth | session store (redis) | session | high | likely | mitigated | controls: rotate signing_key quarterly | audit-2026-05 |
| T2 | client_secret replay at the oauth callback | remote_unauth | oauth callback | credentials | high | possible | unmitigated | controls: bind client_secret to a nonce | |
| T3 | dsn disclosure in a stack trace | remote_auth | telemetry sink | connection_string | medium | possible | mitigated | controls: scrub the dsn from error pages | |

## 5. Deprioritized

| threat | reason |
|---|---|
`;

  it('R2-T49 (MEASUREMENT, disclosed trade-off: a mis-redacted focus area mis-targets a fan-out agent that still reports success): focusAreas are byte-identical on a realistic secret-free threat model', async () => {
    stubScanTargetFs();
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_REALISTIC }] });
    mockFetch.mockResolvedValue(apiText(FINDING_BLOCK));

    // The PRE-CHANGE value: before REQ-SB-SEC-060, `loadThreatModelContent` returned
    // the stored content raw and this is exactly what `extractFocusAreas` saw.
    const preChange = extractFocusAreas(TM_REALISTIC, mockEnv.LLM_SCAN_MAX_FOCUS_AREAS);
    expect(preChange.length).toBeGreaterThanOrEqual(7); // fixture really produces areas

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);

    // BYTE-IDENTICAL, measured on the focus areas actually carried into the prompts.
    // If this goes red, over-redaction is reaching real threat-model text: REPORT it,
    // do not relax the fixture or the expectation (§12.7.3).
    expect(promptFocusAreas()).toEqual(preChange);

    // The security vocabulary that makes the fixture non-vacuous survives verbatim.
    const joined = promptFocusAreas().join('\n');
    for (const token of [
      'session', 'cookie', 'salt', 'signing_key', 'client_secret', 'dsn',
      'connection_string', 'one key per request', 'pass reset tokens',
    ]) {
      expect(joined, `over-redaction ate the token \`${token}\``).toContain(token);
    }
    expect(joined).not.toContain('[REDACTED]');

    // §12.7.5: this module is a READER of threat_models.
    expect(dbExecute.mock.calls.map(drizzleSqlText).some((t) => /UPDATE\s+threat_models/i.test(t))).toBe(false);
  });
});

// ─── INC-D — loud-skip completion for llm-vuln-scan ───────────────────────────
//
// Three states that previously reported "we looked and found nothing" when they
// meant "we did not look". Each case below is demonstrated RED against 1db8591c;
// see docs/analysis/inc-d-red-baseline-2026-08-07.md for the recorded replay.
//
// REACHABILITY, STATED HONESTLY (this is the point the F-B capture settled). With
// ANTHROPIC_API_KEY pinned empty — the shipped compose default — NEITHER of the
// first two branches is reachable in production: `runBoundedAgent` throws
// NoApiKeyError BEFORE the try that converts failures into stopReason 'error', so
// `Promise.all` in `runAgentsBounded` rejects, and control lands in the outer catch
// as success:false with "ANTHROPIC_API_KEY not configured". That is exactly what the
// F-B deep scan measured. These are UNIT tests over an injected transport; the
// branches become production-reachable when INC-Q wires the bridge.
describe('INC-D — llm-vuln-scan reports "did not look" as a loud skip', () => {
  it('D2: zero focus areas is a GAP skip, not a clean success', async () => {
    stubScanTargetFs();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] }) // opt-in
      .mockResolvedValueOnce({ rows: [] });                              // no threat model
    mockFetch.mockResolvedValueOnce(apiText('')); // recon proposes nothing

    const r = await runLlmVulnScan(jobData());

    // PRE-FIX: success:true, skipped undefined, skipReason undefined — so
    // classifyCoverage counted a scan that reviewed ZERO lines of code as COVERED.
    expect(r.success).toBe(true);   // nothing threw; this is an input gap, not a crash
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_no_focus_areas');
    expect(r.findings).toEqual([]);
    // The hint must tell the operator the review did not happen, not that it was clean.
    expect(r.skipHint).toMatch(/no code region was reviewed/i);
  });

  it('D3: ALL focus areas errored is success:false, with the reason in the result', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: [], AREA_TWO: [] },
      reviewError: ['AREA_ONE', 'AREA_TWO'],
    });

    const r = await runLlmVulnScan(jobData());

    // PRE-FIX: success:true with `Failed areas: 2.` appended to rawOutput — two dead
    // agents and a clean deep analyzer produced the same scanners_executed row.
    expect(r.success).toBe(false);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_stage_error');
    expect(r.findings).toEqual([]);
    // "per-area failures in the result, not a count in rawOutput".
    expect(r.error).toBeTruthy();
    expect(r.skipHint).toMatch(/All 2 focus area\(s\) failed/);
    expect(r.skipHint).toMatch(/not because the code is clean/i);
  });

  it('D3: a PARTIAL focus-area failure is a loud skip that KEEPS its findings', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: [] },
      reviewError: ['AREA_TWO'],
    });

    const r = await runLlmVulnScan(jobData());

    // D6: the partial case REUSES llm_stage_error and is distinguished from the
    // total failure above by `success`. success:true because code WAS reviewed.
    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_stage_error');
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.skipHint).toMatch(/1 of 2 focus area\(s\) failed/);
    // A partial run DID review code, so its measured reads still count.
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });

  it('D4: a threat model NOT produced by this scan is reported as stale', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      // A stored row EXISTS — left behind by an earlier scan. llm-threatmodel
      // ROLLBACKs on failure, so a failed pre-pass leaves the old row in place.
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] } });

    const r = await runLlmVulnScan({
      ...jobData(),
      llmThreatModelOutcome: { fresh: false, skipReason: 'llm_threatmodel_incomplete' },
    });

    // PRE-FIX: the field did not exist, the stored row was read unconditionally, and
    // this returned a clean success scoped to a threat model of unknown vintage.
    expect(r.success).toBe(true);           // it did review code
    expect(r.skipped).toBe(true);           // but the scoping is not trustworthy
    expect(r.skipReason).toBe('llm_threatmodel_incomplete');
    expect(r.skipHint).toMatch(/unknown vintage/i);
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
  });

  it('D4: a FRESH threat model produces no skip at all', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] } });

    const r = await runLlmVulnScan({
      ...jobData(),
      llmThreatModelOutcome: { fresh: true },
    });

    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.skipReason).toBeUndefined();
  });

  // ── R2 (adversarial finding, 2026-08-10) ────────────────────────────────────
  // The original version of this control asserted that an ABSENT outcome + a
  // STORED threat model is NOT degraded. That was WRONG, and the assumption behind
  // it ("llm-vuln-scan only runs in deep/full, always after llm-threatmodel") is
  // false. `pipeline.ts:1005-1007` honours a caller-supplied scanner list and
  // bypasses PROFILE_SCANNERS entirely, and `scans.controller.ts:265` accepts
  // `scanners: z.array(z.string()).optional()`. So
  // `POST /scans {scanners:['llm-vuln-scan']}` skips the pre-pass, leaves the
  // outcome undefined, and the stage scoped itself to a stored model of unknown
  // vintage while reporting CLEAN SUCCESS — mission law item 2 exactly.
  //
  // The trigger is therefore NOT "outcome was undefined". It is "a stored model was
  // used for scoping without THIS scan having validated it".
  it('R2: an ABSENT outcome + a STORED model is UNVERIFIED vintage, not clean', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] } });

    const r = await runLlmVulnScan(jobData()); // no llmThreatModelOutcome

    expect(r.success).toBe(true);            // it did review code
    expect(r.skipped).toBe(true);            // but the scoping provenance is unknown
    expect(r.skipReason).toBe('llm_threatmodel_incomplete');
    expect(r.skipHint).toMatch(/did not run in this scan/i);
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
  });

  it('R2 control: an ABSENT outcome with NO stored model stays clean', async () => {
    // Genuine standalone runnability is preserved. If no stored model was consulted
    // there is nothing to be stale about, so recon-scoped runs must NOT be degraded.
    // This is the half of the original control that was correct.
    // INC-N: recon reads before proposing. A recon-scoped run that opened no file
    // is now a fail-closed skip, so without the read this control would assert
    // "stays clean" against a run the guard had already stopped.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] });   // NO stored threat model
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText('auth subsystem (login.py) — credential check'))
      .mockResolvedValueOnce(apiText(FINDING_BLOCK));

    const r = await runLlmVulnScan(jobData()); // no llmThreatModelOutcome

    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.skipReason).toBeUndefined();
  });

  // ── R1 (adversarial finding, 2026-08-10) ────────────────────────────────────
  // INC-D's own defect class, reappearing inside INC-D's fix. The first draft used
  // `if (failedAreas) … else if (threatModelStale) …`, so when BOTH held the
  // operator was told about the failed areas and NEVER told the scoping document
  // was also stale. Precedence for `skipReason` is sound; ERASURE is not.
  it('R1: when areas fail AND the model is stale, BOTH facts survive', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: [] },
      reviewError: ['AREA_TWO'],
    });

    const r = await runLlmVulnScan({
      ...jobData(),
      llmThreatModelOutcome: { fresh: false, skipReason: 'llm_threatmodel_incomplete' },
    });

    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    // Precedence stands: an un-reviewed area outranks a stale scoping document.
    expect(r.skipReason).toBe('llm_stage_error');
    // BOTH conditions must be legible to the operator.
    expect(r.skipHint).toMatch(/1 of 2 focus area\(s\) failed/);
    expect(r.skipHint).toMatch(/stale|unknown vintage|did not complete/i);
  });
});

describe('INC-H Q4 — an outer-catch death is a visible gap, not a silent one', () => {
  it('reports llm_stage_error instead of a bare success:false', async () => {
    // PRE-FIX: `success:false` with NO `skipReason` and NO `skipped` flag — the
    // one shape `classifyCoverage` cannot see. A stage that DIED and a stage
    // that ran and found nothing produced indistinguishable coverage records,
    // which is the class of silent omission INC-D exists to delete.
    // llm-patch and llm-triage already emitted `llm_stage_error`; this stage
    // and llm-threatmodel were the two outliers.
    //
    // Consent must SUCCEED first — a failing consent lookup is handled by the
    // gate and never reaches the outer catch. The threat-model read is what
    // throws here.
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error('relation "threat_models" does not exist'));

    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(false);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_stage_error');
    expect(r.findings).toEqual([]);
    expect(r.error).toBeTruthy();
    expect(r.skipHint).toMatch(/absent rather than empty/i);
  });

  it('redacts a secret in the failure message before it reaches the record', async () => {
    const SECRET = 'sk-ant-api03-NEVERINACOVERAGERECORD';
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error(`connect postgres://u:${SECRET}@db/x`));

    const r = await runLlmVulnScan(jobData());

    expect(r.skipReason).toBe('llm_stage_error');
    expect(JSON.stringify(r)).not.toContain(SECRET);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-SEC-032 — FOUR DISTINGUISHABLE TERMINAL STATES.
//
// REQ-SB-012 gave this stage three terminal states. The fourth — SUPPRESSED TO
// NOTHING: well-formed output produced, every block filtered away — did not
// exist. `toNormalizedFindings` dropped off-allowlist categories with only a
// `logger.info`, so N discarded findings and a genuinely clean review both left
// the stage as `success:true, findings:[]` with no `skipped` and no `skipReason`.
// Nothing downstream reads a log line, so "we looked and found nothing" and "we
// found things and threw every one away" were the SAME ROW in scanners_executed.
//
// The four are asserted TOGETHER, in one place, and on the WIRE — the tuple that
// actually crosses into `classifyCoverage`, the dashboard and SARIF — because
// four states that differ only in prose are not four states.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-SEC-032 — four distinguishable terminal states', () => {
  /** The bytes a consumer actually sees. Prose differences do not count. */
  const wire = (r: Awaited<ReturnType<typeof runLlmVulnScan>>) => ({
    success: r.success,
    skipped: r.skipped ?? null,
    skipReason: r.skipReason ?? null,
    findings: r.findings.length,
  });

  /** (a) The model's EXPLICIT clean verdict: a `category=none` placeholder. */
  async function terminalClean() {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewText:
        '<finding><id>F-01</id><file>src/a.ts</file><line>1</line><category>none</category>'
        + '<severity>LOW</severity><title>covered the auth surface, nothing reportable</title>'
        + '</finding>',
    });
    return runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
  }

  /** (b) SUPPRESSED TO NOTHING: well-formed findings, all filtered away. */
  async function terminalSuppressed() {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      // Well-formed in EVERY respect the parser checks — file, line, severity,
      // confidence, title, description — and off the CATEGORY_ALLOWLIST, which is
      // the only filter in toNormalizedFindings that discards a whole finding.
      reviewText: findingBlock({ category: 'novel-category-the-allowlist-lacks' }),
    });
    return runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
  }

  /** (c) The determinable-input gap: no focus area, so no code was reviewed. */
  async function terminalNoFocusAreas() {
    stubScanTargetFs();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] });
    mockFetch.mockResolvedValueOnce(apiText(''));
    return runLlmVulnScan(jobData());
  }

  /** (d) The stage died. */
  async function terminalStageError() {
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error('relation "threat_models" does not exist'));
    return runLlmVulnScan(jobData());
  }

  it('(a) an EXPLICIT clean verdict is an unskipped success', async () => {
    const r = await terminalClean();
    expect(wire(r)).toEqual({ success: true, skipped: null, skipReason: null, findings: 0 });
  });

  it('(b) SUPPRESSED-TO-NOTHING is a loud skip, NOT a clean success', async () => {
    const r = await terminalSuppressed();

    // PRE-FIX: this was byte-identical to (a) — `{success:true, skipped:null,
    // skipReason:null, findings:0}` — and the ONLY record that anything had been
    // discarded was a logger.info no consumer reads.
    expect(r.success).toBe(true);   // nothing threw; the review completed
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_all_findings_filtered');
    expect(r.findings).toEqual([]);
    // The hint must say the output was PRODUCED AND DISCARDED. A hint that reads
    // as an absence rebuilds the conflation in prose.
    expect(r.skipHint).toMatch(/well-formed finding\(s\)/i);
    expect(r.skipHint).toMatch(/DISCARDED, NOT CLEAN/);
    expect(r.skipHint).not.toMatch(/no code region was reviewed/i);
  });

  it('(c) zero focus areas is its own reason, distinct from (b)', async () => {
    const r = await terminalNoFocusAreas();
    expect(wire(r)).toEqual({
      success: true, skipped: true, skipReason: 'llm_no_focus_areas', findings: 0,
    });
  });

  it('(d) a stage error is its own reason, distinct from (b) and (c)', async () => {
    const r = await terminalStageError();
    expect(wire(r)).toEqual({
      success: false, skipped: true, skipReason: 'llm_stage_error', findings: 0,
    });
  });

  it('THE ACCEPTANCE CLAUSE: all four are pairwise distinct ON THE WIRE', async () => {
    // Run all four through the same fingerprint. Four states that collapse to
    // three fingerprints is the defect; a count is what proves it did not happen,
    // and it fails the moment any future change makes two of them converge.
    const states: Record<string, unknown> = {};

    states.clean = wire(await terminalClean());
    dbExecute.mockReset(); mockFetch.mockReset();
    states.suppressed = wire(await terminalSuppressed());
    dbExecute.mockReset(); mockFetch.mockReset();
    states.noFocusAreas = wire(await terminalNoFocusAreas());
    dbExecute.mockReset(); mockFetch.mockReset();
    states.stageError = wire(await terminalStageError());

    const fingerprints = Object.values(states).map((s) => JSON.stringify(s));
    expect(
      new Set(fingerprints).size,
      'Two or more terminal states serialize identically, so a consumer cannot tell '
      + `them apart: ${JSON.stringify(states, null, 2)}`,
    ).toBe(4);

    // And specifically the pair REQ-SB-SEC-032 exists for. Named rather than left
    // to the count, because this is the collision that actually shipped.
    expect(states.suppressed).not.toEqual(states.clean);
  });

  it('CONTROL: a PARTIAL filtering is NOT this state — surviving findings ship clean', async () => {
    // The predicate is `findings.length === 0 && filtered.count > 0`, not
    // `filtered.count > 0`. Widening it would degrade every scan in which the
    // model emitted one unrecognised category alongside real findings — and the
    // result list is non-empty there, so it can never be read as a clean verdict.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewText:
        findingBlock({ category: 'novel-category-the-allowlist-lacks' })
        + '\n' + FINDING_BLOCK,
    });

    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });

    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.skipReason).toBeUndefined();
    expect(r.skipped).toBeUndefined();
  });

  it('the drop tally is OBSERVABLE to the caller, not just to the logger', async () => {
    // The out-param is the mechanism the terminal state is built on. Asserted
    // directly so a refactor that drops the argument at the production call site
    // fails here with a clear cause, rather than only as a mysteriously absent
    // skipReason in the arms above.
    // REQ-SB-012 extended the tally with the parse-side counters; the factory
    // keeps this call site honest without touching the assertion below.
    const filtered = newFindingLossTally();
    const out = toNormalizedFindings(
      [
        rawFinding({ category: 'made-up-one' }),
        rawFinding({ category: 'made-up-two', line: 99 }),
        rawFinding({ category: 'sql-injection', line: 7 }),
      ],
      ['auth'],
      filtered,
    );
    expect(out).toHaveLength(1);
    expect(filtered.count).toBe(2);
  });

  it('the tally counts ONLY well-formed findings — a category=none placeholder never reaches it', () => {
    // What keeps state (a) distinct from state (b) at the source. `none` is the
    // model's explicit "I looked and found nothing", and parseFindings drops it
    // BEFORE normalization, so it cannot inflate the tally and cannot flip a clean
    // verdict into a suppressed-to-nothing one.
    const none =
      '<finding><id>F-01</id><file>src/a.ts</file><category>none</category>'
      + '<title>covered</title></finding>';
    expect(parseFindings(none)).toHaveLength(0);

    const filtered = newFindingLossTally();
    expect(toNormalizedFindings(parseFindings(none), ['auth'], filtered)).toHaveLength(0);
    expect(filtered.count).toBe(0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-012 — AN UNREADABLE VERDICT IS NOT A CLEAN ONE.
//
// "A transport or analysis failure MUST NEVER degrade to an empty finding set
// presented as a result. A parse yielding zero findings MUST be distinguishable
// from an explicit clean verdict."
//
// REFUTED 2026-08-15. `parseFindings` dropped the `category=none` clean sentinel
// and every malformed block down the SAME `continue`, so "the model said this area
// is clean", "the model emitted garbage" and "the model replied in prose" all left
// the stage as `success:true, findings:[]` with no skip — the same row in
// scanners_executed as a review that read the code and found nothing.
//
// Asserted ON THE WIRE, alongside REQ-SB-SEC-032's four states, because states
// that differ only in prose are not states. The one thing that makes a
// zero-finding result CLEAN is the model's explicit sentinel; everything else with
// zero findings must be loud.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-012 — an unparseable output is a loud skip, never a clean verdict', () => {
  /** The bytes a consumer actually sees. Prose differences do not count. */
  const wire = (r: Awaited<ReturnType<typeof runLlmVulnScan>>) => ({
    success: r.success,
    skipped: r.skipped ?? null,
    skipReason: r.skipReason ?? null,
    findings: r.findings.length,
  });

  /** Two focus areas, both replying with `text`, confidence pass off. */
  async function scanReplying(text: string) {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewText: text,
    });
    return runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
  }

  /** (a) EXPLICIT CLEAN: the model emitted the `category=none` sentinel. */
  const terminalClean = () => scanReplying(
    '<finding><id>F-01</id><file>src/a.ts</file><line>1</line><category>none</category>'
    + '<severity>LOW</severity><title>covered the auth surface, nothing reportable</title>'
    + '</finding>',
  );

  /** (e1) MALFORMED: `<finding>` blocks present, none of them readable. */
  const terminalMalformed = () => scanReplying(
    '<finding>not xml at all</finding><finding><file>src/a.ts</file></finding>',
  );

  /** (e2) ZERO BLOCKS: REQ-SB-046's helpful prose reply, no block at all. */
  const terminalNoBlocks = () => scanReplying(
    'I read through the upload handler and the login route carefully and I am happy '
    + 'to report that everything looks fine to me.',
  );

  /** (b) REQ-SB-SEC-032's SUPPRESSED-TO-NOTHING: well-formed, all filtered. */
  const terminalSuppressed = () => scanReplying(
    findingBlock({ category: 'novel-category-the-allowlist-lacks' }),
  );

  /** (c) The determinable-input gap: no focus area, so no code was reviewed. */
  async function terminalNoFocusAreas() {
    stubScanTargetFs();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] });
    mockFetch.mockResolvedValueOnce(apiText(''));
    return runLlmVulnScan(jobData());
  }

  /** (d) The stage died. */
  async function terminalStageError() {
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockRejectedValueOnce(new Error('relation "threat_models" does not exist'));
    return runLlmVulnScan(jobData());
  }

  it('(a) an EXPLICIT clean verdict is still an unskipped success', async () => {
    const r = await terminalClean();
    expect(wire(r)).toEqual({ success: true, skipped: null, skipReason: null, findings: 0 });
  });

  it('(e1) MALFORMED blocks are a loud skip, NOT a clean success', async () => {
    const r = await terminalMalformed();
    // PRE-FIX: byte-identical to (a).
    expect(r.success).toBe(true);   // nothing threw; the transport and agent worked
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_output_unparseable');
    expect(r.findings).toEqual([]);
    // The hint must say the output was UNREADABLE, and must name the sub-cause.
    expect(r.skipHint).toMatch(/COULD NOT BE PARSED/);
    expect(r.skipHint).toMatch(/UNREADABLE, NOT CLEAN/);
    expect(r.skipHint).toMatch(/block\(s\) were present but malformed/);
    // rawOutput is an operator surface too: "0 finding(s)" alone reads as clean.
    expect(r.rawOutput).toMatch(/Unparseable outputs: 2\./);
  });

  it('(e2) a prose reply with ZERO blocks is a loud skip (REQ-SB-046)', async () => {
    const r = await terminalNoBlocks();
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_output_unparseable');
    expect(r.findings).toEqual([]);
    expect(r.skipHint).toMatch(/UNREADABLE, NOT CLEAN/);
    // The sub-cause differs from (e1) and the hint says so.
    expect(r.skipHint).toMatch(/no <finding> block was emitted at all/);
    expect(r.skipHint).not.toMatch(/present but malformed/);
  });

  it('THE ACCEPTANCE CLAUSE: clean, unparseable, filtered, no-focus and error are distinct ON THE WIRE', async () => {
    const states: Record<string, unknown> = {};
    const hints: Record<string, string | undefined> = {};

    const record = async (k: string, run: () => Promise<Awaited<ReturnType<typeof runLlmVulnScan>>>) => {
      const r = await run();
      states[k] = wire(r);
      hints[k] = r.skipHint;
      dbExecute.mockReset(); mockFetch.mockReset();
    };

    await record('clean', terminalClean);
    await record('malformed', terminalMalformed);
    await record('noBlocks', terminalNoBlocks);
    await record('suppressed', terminalSuppressed);
    await record('noFocusAreas', terminalNoFocusAreas);
    await record('stageError', terminalStageError);

    // FIVE, NOT SIX, AND DELIBERATELY SO. `malformed` and `noBlocks` are ONE
    // terminal state with two causes: in both the model answered and the answer
    // could not be read, and the operator action is identical — the output
    // contract, i.e. the prompt or the parser. A second union member for the same
    // action would be vocabulary that names a distinction nobody can act on, and
    // every consumer of `skipReason` would have to learn both to mean one thing.
    // The CAUSE is carried in `skipHint`, asserted below.
    const fingerprints = Object.values(states).map((s) => JSON.stringify(s));
    expect(
      new Set(fingerprints).size,
      'Terminal states that serialize identically cannot be told apart by a '
      + `consumer: ${JSON.stringify(states, null, 2)}`,
    ).toBe(5);

    // THE PAIR REQ-SB-012 EXISTS FOR. Named rather than left to the count, because
    // this is the collision that actually shipped.
    expect(states.malformed).not.toEqual(states.clean);
    expect(states.noBlocks).not.toEqual(states.clean);
    // And distinct from the neighbouring zero-finding states, which have different
    // causes and different operator actions.
    expect(states.malformed).not.toEqual(states.suppressed);
    expect(states.malformed).not.toEqual(states.noFocusAreas);
    expect(states.malformed).not.toEqual(states.stageError);
    // One state, two causes — the causes must still be legible.
    expect(states.malformed).toEqual(states.noBlocks);
    expect(hints.malformed).not.toEqual(hints.noBlocks);
    // The clean verdict carries no skip hint at all.
    expect(hints.clean).toBeUndefined();
  });

  it('a sentinel from ONE area does not launder an unreadable output from another', async () => {
    // 1 of 2 areas returns the explicit clean sentinel; the other returns prose.
    // The majority verdict is NOT the answer: nothing was established about the
    // second region, and reporting clean here is "silently under-scan and report
    // clean" with extra steps.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewTextByArea: {
        AREA_ONE: '<finding><file>src/a.ts</file><category>none</category>'
          + '<title>covered, nothing reportable</title></finding>',
        AREA_TWO: 'Everything in the login route looks fine to me.',
      },
    });

    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
    expect(r.skipReason).toBe('llm_output_unparseable');
    expect(r.skipHint).toMatch(/1 focus-area output\(s\) COULD NOT BE PARSED/);
  });

  it('PRECEDENCE + ACCUMULATION: unparseable outranks filtered, and neither erases the other', async () => {
    // One area's finding is well-formed and filtered away (REQ-SB-SEC-032's
    // state); the other's output is unreadable (this state). Zero findings ship,
    // so BOTH degradations hold. `skipReason` takes the worse — an INDETERMINATE
    // verdict outranks a KNOWN loss of a KNOWN quantity — and `skipHint` carries
    // both, per the R1 rule: precedence licenses ORDERING, never ERASURE.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewTextByArea: {
        AREA_ONE: findingBlock({ category: 'novel-category-the-allowlist-lacks' }),
        AREA_TWO: 'No problems jumped out at me in the login route.',
      },
    });

    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
    expect(r.findings).toEqual([]);
    expect(r.skipReason).toBe('llm_output_unparseable');
    expect(r.skipHint).toMatch(/UNREADABLE, NOT CLEAN/);          // this state
    expect(r.skipHint).toMatch(/DISCARDED, NOT CLEAN/);           // and SEC-032's
    expect(r.rawOutput).toMatch(/Unparseable outputs: 1\./);
    expect(r.rawOutput).toMatch(/Filtered findings: 1\./);
  });

  it('CONTROL: an unreadable output alongside SURVIVING findings is not this state', async () => {
    // The predicate is `findings.length === 0 && loss.unparsedOutputs > 0`, mirroring
    // REQ-SB-SEC-032's. With findings on the wire the result list is non-empty and
    // cannot be misread as a clean verdict, so widening this to `unparsedOutputs > 0`
    // would degrade ordinary scans in which one of eight agents rambled.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] },
      reviewTextByArea: {
        AREA_ONE: FINDING_BLOCK,
        AREA_TWO: 'Nothing to report from me.',
      },
    });

    const r = await runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.skipReason).toBeUndefined();
    expect(r.skipped).toBeUndefined();
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-032 — "The threat-model validity gate's skip MUST propagate to the
// dependent analyzer. `llm-vuln-scan` MUST NOT report an executed state when its
// threat-model prerequisite skipped or failed in the same scan."
//
// Found PARTIAL on 2026-08-15. Two of the three provenance failures were closed
// (STALE and UNVERIFIED, pinned by the D4 and R2 cases above); the third was not.
// `tmProvenance` tested `!usedStoredThreatModel` FIRST, so it short-circuited to
// `not_used` — the state meaning "recon scoped this, nothing to worry about" —
// before `tmOutcome` was read at all. A scan whose threat-model stage had failed,
// and which found no usable stored row to fall back on, therefore terminated
// `success:true, skipped:undefined, findings:[]`: an executed clean review.
//
// ON THE WORD "REPLAY". What is replayed here is the recorded CONDITION of each
// named scan, not its traffic. The OUTPUT side is genuine recorded state — the
// four `skipped:false` rows live in `__fixtures__/inc1-pre-fix-llm-rows.json`,
// read above, and are asserted against rather than described. The INPUT side —
// what llm-threatmodel did in that same scan — is NOT in that fixture (it holds
// llm-vuln-scan rows only), so it is transcribed here from BRD §2.1.2's table and
// cited per row. The transport is the suite's stub throughout. This is therefore
// a condition replay against recorded output, which is what the requirement's
// named test can honestly be in a unit harness; a scan-for-scan traffic replay
// would need the archived agent exchanges, which were never captured.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-032 — a failed threat-model prerequisite propagates to llm-vuln-scan', () => {
  /**
   * The three scans REQ-SB-032 names, with each one's threat-model row transcribed
   * from BRD §2.1.2 and its `fresh` value computed the way pipeline.ts:1221 does
   * (`fresh = success && !skipped`).
   */
  const NAMED_SCANS = [
    {
      sid: '76806a1f',
      // BRD §2.1.2: llm-threatmodel | success **false** | skipped false | — |
      // The stage ERRORED, so it neither persisted a model nor reported a skip
      // reason. fresh = false && !false = false.
      outcome: { fresh: false } as { fresh: boolean; skipReason?: string },
      brd: 'success:false, skipped:false',
    },
    {
      sid: 'a32dc086',
      // BRD §2.1.2: llm-threatmodel | success true | skipped **true** |
      // `llm_budget_exhausted`. fresh = true && !true = false.
      outcome: { fresh: false, skipReason: 'llm_budget_exhausted' },
      brd: 'success:true, skipped:true, llm_budget_exhausted',
    },
    {
      sid: '1bf8b13e',
      // BRD §2.1.2: identical shape to a32dc086.
      outcome: { fresh: false, skipReason: 'llm_budget_exhausted' },
      brd: 'success:true, skipped:true, llm_budget_exhausted',
    },
  ] as const;

  /**
   * One llm-vuln-scan run under a chosen prerequisite condition. `storedModel`
   * selects the two sub-cases a failed pre-pass can leave behind: NONE (the
   * project's first such scan — llm-threatmodel ROLLBACKs, so there is no row at
   * all) and PRESENT (an earlier scan's row survives). The requirement must hold
   * in both, and the live rows do not record which of the two held, so both are
   * asserted rather than one being guessed.
   */
  async function runWith(o: {
    storedModel: boolean;
    outcome?: { fresh: boolean; skipReason?: string };
    budget?: ScanTokenBudget;
  }) {
    dbExecute.mockReset();
    mockFetch.mockReset();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce(o.storedModel ? { rows: [{ content: TM_TWO_AREAS }] } : { rows: [] });
    if (o.storedModel) {
      dispatchAgents({ reviewReads: { AREA_ONE: ['src/a.ts'], AREA_TWO: ['src/a.ts'] } });
    } else {
      // No stored model → the recon fallback scopes the run: recon READS (INC-N —
      // a run with an empty read log now fails closed before any of these
      // assertions could be reached), then one Haiku round trip naming an area,
      // then one review agent over it.
      mockFetch
        .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
        .mockResolvedValueOnce(apiText('auth subsystem (login.py) — credential check'))
        .mockResolvedValueOnce(apiText(FINDING_BLOCK));
    }
    return runLlmVulnScan({
      ...jobData(),
      ...(o.outcome ? { llmThreatModelOutcome: o.outcome } : {}),
      ...(o.budget ? { llmBudget: o.budget } : {}),
    });
  }

  it('the fixture really holds the three pre-fix rows this requirement names', () => {
    for (const s of NAMED_SCANS) {
      const row = HISTORICAL.find((r) => r.sid === s.sid);
      expect(row, `${s.sid} missing from the live-row fixture`).toBeDefined();
      // The shape the requirement exists to make unproducible: an executed,
      // non-skipped, zero-finding deep-tier analyzer.
      expect(row).toMatchObject({
        scanner: 'llm-vuln-scan', success: true, skipped: false, skipReason: null,
      });
    }
  });

  for (const s of NAMED_SCANS) {
    for (const storedModel of [false, true]) {
      it(
        `replays ${s.sid} (threat-model ${s.brd}), stored model `
        + `${storedModel ? 'PRESENT' : 'ABSENT'}: reports a dependency-derived skip`,
        async () => {
          stubScanTargetTree({ 'src/a.ts': 'a' });
          mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;

          const r = await runWith({ storedModel, outcome: { ...s.outcome } });

          // The live row, quoted from the fixture rather than described.
          const preFix = HISTORICAL.find((h) => h.sid === s.sid)!;
          expect(preFix.skipped).toBe(false);
          expect(preFix.skipReason).toBeNull();

          // …and what the same condition produces now.
          expect(r.success).toBe(true);          // code WAS reviewed; nothing threw
          expect(r.skipped).toBe(true);          // but the prerequisite did not deliver
          expect(r.skipReason).toBe('llm_threatmodel_incomplete');
          expect(r.findings.length).toBeGreaterThanOrEqual(1);

          // The pre-fix row is not merely different, it is UNPRODUCIBLE from here.
          expect({ success: r.success, skipped: r.skipped ?? false, skipReason: r.skipReason ?? null })
            .not.toEqual({ success: true, skipped: false, skipReason: null });

          // ONE machine-readable slot, but the two sub-cases stay legible in prose:
          // there is no "unknown vintage" to report when there is no map at all.
          if (storedModel) {
            expect(r.skipHint).toMatch(/unknown vintage/i);
          } else {
            expect(r.skipHint).toMatch(/produced nothing usable/i);
            expect(r.skipHint).toMatch(/blind recon fallback/i);
            expect(r.skipHint).not.toMatch(/unknown vintage/i);
          }
          // The pre-pass's own reason rides along when it had one.
          if (s.outcome.skipReason) expect(r.skipHint).toContain(s.outcome.skipReason);
        },
      );
    }
  }

  it('the three prerequisite states are distinguishable on the wire in one pass', async () => {
    // FRESH / STALE / FAILED-THIS-SCAN, run back to back against the same stubbed
    // target so the difference can only come from the prerequisite. This is the
    // "three scans, distinguishable" assertion the BRD row asks for, stated
    // directly over the three states rather than over three scan ids.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;

    const fresh = await runWith({ storedModel: true, outcome: { fresh: true } });
    const stale = await runWith({
      storedModel: true,
      outcome: { fresh: false, skipReason: 'llm_threatmodel_incomplete' },
    });
    const failed = await runWith({
      storedModel: false,
      outcome: { fresh: false, skipReason: 'llm_threatmodel_incomplete' },
    });

    // (1) Only the fresh run presents as executed.
    expect([fresh.skipped, stale.skipped, failed.skipped]).toEqual([undefined, true, true]);
    expect([fresh.skipReason, stale.skipReason, failed.skipReason]).toEqual([
      undefined, 'llm_threatmodel_incomplete', 'llm_threatmodel_incomplete',
    ]);

    // (2) All three reviewed code, so none of them is distinguishable by findings
    // alone — which is precisely why the skip fields have to carry it.
    for (const r of [fresh, stale, failed]) {
      expect(r.success).toBe(true);
      expect(r.findings.length).toBeGreaterThanOrEqual(1);
    }

    // (3) The two degraded runs are told apart by the operator-facing hint.
    expect(stale.skipHint).not.toEqual(failed.skipHint);
    expect(stale.skipHint).toMatch(/PREVIOUSLY STORED threat model/i);
    expect(failed.skipHint).toMatch(/NOTHING DERIVED FROM THREAT MODELLING/i);
  });

  it('control: a SUCCESSFUL pre-pass that yielded no stored areas stays clean', async () => {
    // The exact boundary of the new predicate, and the case that would break if it
    // were widened to "no stored model was used". The pre-pass RAN AND SUCCEEDED;
    // there was simply nothing stored for this scanner to scope from, so recon
    // scoped it legitimately and no dependency failed. Degrading here would punish
    // every recon-scoped run and make the propagation vacuously always-on.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;

    const r = await runWith({ storedModel: false, outcome: { fresh: true } });

    expect(r.success).toBe(true);
    expect(r.skipped).toBeUndefined();
    expect(r.skipReason).toBeUndefined();
    // (The sibling control — NO pre-pass at all + no stored model — is the R2
    // control case above, and is deliberately not duplicated here.)
  });

  it('control: a32dc086/1bf8b13e also skip through the shared-budget gate', async () => {
    // Both of those scans recorded the threat-model stage skipping on
    // `llm_budget_exhausted`. Under §11 R2 the budget is now SHARED across the LLM
    // stages, so that same condition trips llm-vuln-scan's own budget gate before
    // the prerequisite logic is reached. Asserted so the replays above cannot be
    // read as claiming the propagation is the only thing standing between those two
    // scans and the pre-fix row: on the recorded budget state it is the budget gate,
    // on a replenished budget it is the propagation, and NEITHER route leaves the
    // clean shape.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    const spent = new ScanTokenBudget(100);
    spent.consume(200);
    expect(spent.exhausted).toBe(true);

    const r = await runWith({
      storedModel: false,
      outcome: { fresh: false, skipReason: 'llm_budget_exhausted' },
      budget: spent,
    });

    expect(r.success).toBe(true);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_budget_exhausted');
    expect(r.findings).toEqual([]);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-051 — per-artifact reachability is ASSERTABLE. T53-T56.
//
// The row (docs/BRD-scanner-blindness.md:415): "Every deployment artifact the
// directive names MUST be reachable by the analyzer regardless of focus-area shard:
// Dockerfile(s), `docker-compose*.yml`, `.env`/`.env.example`, config sources,
// entrypoint scripts, `package.json` scripts, k8s manifests." Its acceptance
// criterion: "for each named artifact class present in the fixture, the analyzer's
// file-read log records a read. A shard that cannot reach a deployment artifact is a
// test failure."
//
// THE DEFECT THESE ARMS CLOSE (INC-N B2): only `filesAnalyzed: filesRead.size`
// escaped this scanner, so the criterion above could not be evaluated by any test at
// any layer — "7 files read" is consistent with reading seven copies of README.md.
// The read log now escapes as `evidence.filesReadLog`.
//
// The shaping rules (order, dedup, sanitization, bounds) are pinned on
// `toEvidenceReadLog` in scan-target-files.test.ts; these arms pin SURVIVAL — that
// the log makes it out of the scanner, per artifact class, across shards.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * One representative of each artifact class the cross-artifact directive names,
 * SPLIT ACROSS THE TWO SHARDS. The split is the point: the row says "regardless of
 * focus-area shard", so the property is that the UNION reaches every class even
 * though neither shard reads more than four of them.
 */
const DEPLOY_ARTIFACTS = {
  AREA_ONE: ['Dockerfile', 'docker-compose.yml', '.env.example', 'entrypoint.sh'],
  AREA_TWO: ['package.json', 'config/settings.yaml', 'k8s/deployment.yaml'],
};
const ALL_DEPLOY_ARTIFACTS = [...DEPLOY_ARTIFACTS.AREA_ONE, ...DEPLOY_ARTIFACTS.AREA_TWO];

describe('REQ-SB-051 -- the read log escapes, so per-artifact reachability is assertable', () => {
  it('T53: every deployment artifact class the directive names appears in evidence.filesReadLog', async () => {
    const tree: Record<string, string> = {};
    for (const f of ALL_DEPLOY_ARTIFACTS) tree[f] = 'content';
    // Non-artifact files the agents do NOT read, so a log that simply echoed the
    // tree (the pre-INC-1 inventory fabrication, in list form) would be caught.
    for (let i = 0; i < 20; i++) tree[`src/unread${i}.ts`] = 'x';
    stubScanTargetTree(tree);
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: DEPLOY_ARTIFACTS });

    const r = await runLlmVulnScan(jobData());
    expect(r.success).toBe(true);

    const log = r.evidence?.filesReadLog;
    expect(log, 'the read log did not escape the scanner at all').toBeDefined();

    // THE ACCEPTANCE CRITERION, one assertion per named artifact class.
    for (const artifact of ALL_DEPLOY_ARTIFACTS) {
      expect(log, `REQ-SB-051: no read recorded for ${artifact}`).toContain(artifact);
    }

    // Neither shard alone reached all seven -- so this is the UNION being asserted,
    // which is what "regardless of focus-area shard" means.
    expect(DEPLOY_ARTIFACTS.AREA_ONE.length).toBeLessThan(ALL_DEPLOY_ARTIFACTS.length);
    expect(DEPLOY_ARTIFACTS.AREA_TWO.length).toBeLessThan(ALL_DEPLOY_ARTIFACTS.length);

    // Nothing the agents did not read is in the log: the list is a MEASUREMENT of
    // reads, not a restatement of the tree.
    expect(log).toHaveLength(ALL_DEPLOY_ARTIFACTS.length);
    expect(log!.some((p) => p.startsWith('src/unread'))).toBe(false);
  });

  it('T54: the log and the count describe the same reads, and scanScope reports no truncation', async () => {
    const tree: Record<string, string> = {};
    for (const f of ALL_DEPLOY_ARTIFACTS) tree[f] = 'content';
    stubScanTargetTree(tree);
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: DEPLOY_ARTIFACTS });

    const r = await runLlmVulnScan(jobData());
    // The truncation invariant, in its NOT-truncated direction. If these two ever
    // disagree on an under-cap scan, every consumer reads a real log as a prefix.
    expect(r.evidence?.filesReadLog).toHaveLength(r.evidence!.filesAnalyzed!);
    expect(r.evidence?.filesAnalyzed).toBe(ALL_DEPLOY_ARTIFACTS.length);
    expect(r.evidence?.scanScope).not.toContain('read log lists the first');
    // Sorted by code unit, exactly as toEvidenceReadLog promises.
    expect(r.evidence?.filesReadLog).toEqual([...r.evidence!.filesReadLog!].sort());
  });

  it('T55: a scan that read nothing does not reach the read-log return at all', async () => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: [], AREA_TWO: [] } });

    const r = await runLlmVulnScan(jobData());

    // ── INVERTED BY INC-N (2026-08-18). A DELIBERATE BEHAVIOUR CHANGE. ─────────
    // The log half of T50's inversion, and it moves for the same reason. This case
    // used to pin `filesReadLog: []` alongside `filesAnalyzed: 0` on the reasoning
    // that "I read no files" is a MEASUREMENT that must not be hidden. INC-N
    // agrees it is a measurement — and rules that a run which produced it did not
    // review anything, so it fails closed before this return is reached. Both
    // fields are consequently absent, which is what the two sibling skip returns
    // already do, and the fact itself is stated in `scanScope` prose.
    expect(r.skipReason).toBe('llm_no_files_read');
    expect(r.evidence?.filesReadLog).toBeUndefined();
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
    expect(r.evidence?.scanScope).toContain('0 file(s) read');
  });

  it('T56: readLogScanScope names a truncated log in words, on both branches', async () => {
    // The truncating branch needs >READ_LOG_MAX_PATHS distinct reads and the agent
    // loop caps at 25 iterations per agent, so it is unreachable through
    // runLlmVulnScan. Asserted on the extracted helper the scanner actually calls
    // -- not on a copy of its logic.
    expect(readLogScanScope(2, 7, 7)).toBe('Static LLM review across 2 focus area(s); 7 file(s) read');
    expect(readLogScanScope(2, 1500, 1000)).toBe(
      'Static LLM review across 2 focus area(s); 1500 file(s) read; read log lists the first 1000 of 1500 path(s)',
    );
    // Both numbers are present in the truncated form, so an operator can see how
    // much of the log they are NOT looking at.
    expect(readLogScanScope(1, 1500, 1000)).toContain('1500');
    expect(readLogScanScope(1, 1500, 1000)).toContain('1000');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC-N — THE FAIL-CLOSED GUARD, AND THE PATH-EXISTENCE CHECK BEHIND IT.
//
// Operator ruling 2026-08-17: FAIL CLOSED ON AN EMPTY READ LOG.
//
// The defect these cases pin is not hypothetical and was not found by a test. On
// the SHIPPED default configuration (the API key pinned empty, so the stages
// route to the host bridge, which gives the model NO TOOLS) two recorded proof
// scans produced `readLogLength: 0` with `findingCount: 34` and `36`. The
// analyzer was told "read the source in your focus area", given nothing to read
// it with, and complied by INVENTING a source tree: it cited BOTH
// `src/config/index.js` AND `src/config/index.ts` — which no reader can see —
// and found nothing at the one real file the acceptance suite targets. Ten
// fabricated CRITICALs were persisted.
//
// A blind scan scoring 1000 is a false clean. This is worse: a false POSITIVE
// carrying invented evidence, presented as `success: true`.
// ─────────────────────────────────────────────────────────────────────────────

describe('INC-N — llm-vuln-scan refuses to emit findings it did not read', () => {
  it('N1: agents that emit findings having READ NOTHING produce a loud skip, not findings', async () => {
    // The confabulation shape, reproduced through the production entry point: two
    // focus areas, both agents answer with a WELL-FORMED finding block, neither
    // ever calls read_file. Pre-fix this returned success:true, no `skipped`, and
    // a persisted finding — which `classifyCoverage` counts as COVERED.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: [], AREA_TWO: [] }, reviewText: FINDING_BLOCK });

    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(true);      // nothing threw; the transport worked
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_no_files_read');
    expect(r.findings, 'unsourced findings survived the guard').toEqual([]);

    // The hint must name the CAUSE (a transport with no file tools), the REMEDY
    // (configure an API key) and the fact that candidate findings were DISCARDED.
    // A skip that says only "no files read" invites the reader to assume the code
    // was clean, which is the conflation this whole workstream deletes.
    expect(r.skipHint).toMatch(/read (?:no|zero) files/i);
    expect(r.skipHint).toMatch(/API key/i);
    expect(r.skipHint).toMatch(/discard/i);
    expect(r.skipHint, 'the discarded candidate count is not stated').toMatch(/\b2\b/);

    // `filesAnalyzed` is OMITTED, exactly as the two sibling skip returns omit it
    // (T51's rule): a stage that reviewed nothing must never enter the coverage
    // DENOMINATOR. `filesReadLog` likewise — both siblings carry `scanScope` alone.
    expect(r.evidence).toBeDefined();
    expect('filesAnalyzed' in (r.evidence as object)).toBe(false);
    expect('filesReadLog' in (r.evidence as object)).toBe(false);
    expect(r.evidence?.scanScope).toBeTruthy();
  });

  it('N2: the guard fires at ZERO findings too — the clean-looking fall-through', async () => {
    // The subtle half. With no findings to discard it is tempting to let this fall
    // through, but falling through reaches the clean return with `success:true`,
    // no `skipped`, and `classifyCoverage` counting `success && !skipped` as
    // COVERED — verbatim the shape INC-D exists to delete. A review that read
    // nothing did not review anything, whatever it then said.
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({
      reviewReads: { AREA_ONE: [], AREA_TWO: [] },
      // The model's EXPLICIT clean sentinel — the one thing that normally makes a
      // zero-finding result a CLEAN verdict rather than an unreadable one.
      reviewText: '<finding><category>none</category><file>x</file><title>looks fine</title></finding>',
    });

    const r = await runLlmVulnScan(jobData());

    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_no_files_read');
    expect(r.findings).toEqual([]);
  });

  it('N3: CONTROL — a run whose agents DID read is untouched by the guard', async () => {
    // The tripwire for widening the predicate. `filesRead.size === 0` and nothing
    // looser: one genuine read is enough to leave this path alone.
    stubScanTargetTree({ 'src/db.py': 'x' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: ['src/db.py'], AREA_TWO: ['src/db.py'] } });

    const r = await runLlmVulnScan(jobData());

    expect(r.skipReason).not.toBe('llm_no_files_read');
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.evidence?.filesAnalyzed).toBe(1);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC-N §3 — sanitizeFindingPath validates EXISTENCE, not just traversal.
//
// The cheap adjacent control: `sanitizeFindingPath` checked for `..` and for
// absolute paths and never asked whether the file was real, so 34 fabrications
// were persisted at paths the fixture does not contain. An inventory check turns
// a silent fabrication into a tallied, loud drop.
// ─────────────────────────────────────────────────────────────────────────────

describe('INC-N §3 — a finding anchored at a path that does not exist is dropped and tallied', () => {
  it('N4: sanitizeFindingPath rejects an off-inventory path, and is UNCHANGED without the set', () => {
    const known = new Set(['src/db.py', 'src/api/middleware/auth.ts']);

    // In the inventory → kept, and the returned form is still the relative one.
    expect(sanitizeFindingPath('src/db.py', known)).toBe('src/db.py');
    expect(sanitizeFindingPath('scan-target/src/db.py', known)).toBe('src/db.py');

    // Not in the inventory → rejected. `src/config/index.js` is one of the paths
    // the live confabulation invented.
    expect(sanitizeFindingPath('src/config/index.js', known)).toBeNull();

    // OMITTED SET = TODAY'S BEHAVIOUR EXACTLY. This is what keeps the F9 traversal
    // suite above, and every other caller, untouched by this change.
    expect(sanitizeFindingPath('src/config/index.js')).toBe('src/config/index.js');

    // The traversal rules still bind when a set IS supplied — the existence check
    // is added to them, never substituted for them.
    expect(sanitizeFindingPath('../../etc/passwd', known)).toBeNull();
    expect(sanitizeFindingPath('/etc/passwd', known)).toBeNull();
  });

  it('N5: toNormalizedFindings DROPS a fabricated anchor and counts it in the loss tally', () => {
    const known = new Set(['src/db.py']);
    const loss = newFindingLossTally();

    const out = toNormalizedFindings(
      [
        { ...rawFinding({ file: 'src/db.py', category: 'sql-injection' }), confidence: 0.9 },
        { ...rawFinding({ file: 'src/config/index.js', category: 'sql-injection' }), confidence: 0.8 },
      ],
      ['auth'],
      loss,
      known,
    );

    // Pre-fix BOTH survived: the fabricated one was pushed with `filePath: null`
    // and nothing was tallied, so a finding at an invented path reached the
    // findings table indistinguishable from a real one.
    expect(out).toHaveLength(1);
    expect(out[0].filePath).toBe('src/db.py');
    expect(loss.fabricatedPaths).toBe(1);

    // NOT counted as an allowlist drop: `count` is REQ-SB-SEC-032's category
    // counter and reusing it would misreport the cause to the operator.
    expect(loss.count).toBe(0);
  });

  it('N5b: with NO inventory the behaviour is exactly as before — nothing is dropped', () => {
    const loss = newFindingLossTally();
    const out = toNormalizedFindings(
      [rawFinding({ file: 'src/config/index.js', category: 'sql-injection' })],
      ['auth'],
      loss,
    );
    expect(out).toHaveLength(1);
    expect(loss.fabricatedPaths).toBe(0);
  });

  it('N6: a fabricated RELATED location is dropped from the citation chain too', () => {
    // Otherwise hallucinated chain links survive into `metadata.citationChain`
    // while the primary anchor is dropped — the same lie, one field over.
    const known = new Set(['src/db.py', 'src/api/server.ts']);
    const text = 'Input reaches src/db.py:42 and is also read at src/config/index.js:7 before use.';

    const withOracle = extractCitationAnchors(text, null, null, known);
    expect(withOracle.map((a) => a.file)).toEqual(['src/db.py']);

    // Unchanged when no inventory is supplied.
    const without = extractCitationAnchors(text, null, null);
    expect(without.map((a) => a.file)).toEqual(['src/db.py', 'src/config/index.js']);
  });

  it('N7: the STATUS GATE — an inventory that is not a complete measurement disables the check', () => {
    // THE 100%-DROP TRAP, in all four of its shapes. `enumerateScanTargetFiles`
    // returns ABSOLUTE paths and `sanitizeFindingPath` returns paths RELATIVE to
    // the scan target, so a set built without stripping the prefix matches nothing
    // and wipes every finding. And an inventory that is not a complete measurement
    // must disable the check rather than wipe: the module states plainly that an
    // empty list is "an ABSENCE of measurement, not a measurement of zero".

    // (a) ok → the check applies, and the set is RELATIVE.
    const ok = buildFindingPathOracle({
      paths: ['/scan-target/src/db.py', '/scan-target/Dockerfile'],
      status: 'ok',
    });
    expect(ok.knownPaths).not.toBeNull();
    expect(ok.knownPaths!.has('src/db.py')).toBe(true);
    expect(ok.knownPaths!.has('Dockerfile')).toBe(true);
    expect(ok.knownPaths!.has('/scan-target/src/db.py'), 'absolute form leaked into the oracle').toBe(false);
    expect(ok.note).toBe('');

    // (b) failed → the walk threw. Applying the check would let a `find` failure
    // delete every finding — a new silent-loss defect of exactly the class this
    // work removes.
    const failed = buildFindingPathOracle({ paths: [], status: 'failed' });
    expect(failed.knownPaths).toBeNull();
    expect(failed.note).toMatch(/skipped/i);

    // (c) truncated → the list is a PREFIX of the tree, so absence from it does
    // not mean absence from the target.
    const truncated = buildFindingPathOracle({ paths: ['/scan-target/src/db.py'], status: 'truncated' });
    expect(truncated.knownPaths).toBeNull();
    expect(truncated.note).toMatch(/skipped/i);

    // (d) ok BUT EMPTY. Not a documented status, and reachable: the walk ends
    // `find … 2>/dev/null | head -N`, so the pipeline's exit status is `head`'s and
    // a `find` that failed outright yields exit 0 with empty stdout — the
    // exit-status masking hazard scan-target-files.ts records at :117-128. Treated
    // as an absence of measurement for the same reason (b) is.
    const empty = buildFindingPathOracle({ paths: [], status: 'ok' });
    expect(empty.knownPaths).toBeNull();
    expect(empty.note).toMatch(/skipped/i);
  });

  it('N8: the new counter is in the zero tally, so no call site can forget it', () => {
    expect(newFindingLossTally().fabricatedPaths).toBe(0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC-N REVIEW ROUND 2 — the CISO findings on the first fix.
//
// HIGH-1   the drop had no TERMINAL STATE, so a run whose every finding was
//          dropped as fabricated returned `success:true`, no `skipped`, zero
//          findings — COVERED to `classifyScannerEntry`. N findings produced and
//          discarded, reported as a clean verdict: the pre-INC-D defect exactly,
//          and worse than before the fix, because the fabrications used to at
//          least be visible.
// MEDIUM-3 the oracle key lookup was STRICTER than the shape validator, so
//          `./src/a.ts`, `src//a.ts` and `src\a.ts` — LEGITIMATE anchors — were
//          destroyed and accused of fabrication, which via HIGH-1 then reported
//          a benign run as clean.
// MEDIUM-5 nothing tested that the oracle reached `toNormalizedFindings` at all:
//          the walk really shelled out, `/scan-target` was absent, and the
//          argument could be deleted with the suite green.
// ─────────────────────────────────────────────────────────────────────────────

/** A well-formed `<finding>` block anchored wherever the caller says. */
function findingAtPath(file: string, line = 42, category = 'sql-injection'): string {
  return `<finding>
<id>F-01</id>
<file>${file}</file>
<line>${line}</line>
<category>${category}</category>
<severity>HIGH</severity>
<confidence>0.8</confidence>
<title>Injection at ${file}</title>
<description>User input flows unsanitized into a raw query.</description>
<exploit_scenario>Attacker sends a crafted id param.</exploit_scenario>
<recommendation>Use parameterized queries.</recommendation>
</finding>`;
}

/**
 * The two-area, one-real-read setup every case below shares: the agents DO read a
 * file, so the `filesRead.size === 0` fail-closed guard passes and execution
 * reaches the path-existence oracle. That is the residual the first fix recorded
 * — recon reads one file, the review agents then confabulate — and it is the
 * state on which the existence check is the only remaining control.
 */
function armScan(inventory: string[], textByArea: Record<string, string>) {
  scanTargetInventory.result = { paths: inventory, status: 'ok' };
  stubScanTargetTree({ 'src/db.py': 'x' });
  mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
  dbExecute
    .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
    .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
  dispatchAgents({
    reviewReads: { AREA_ONE: ['src/db.py'], AREA_TWO: ['src/db.py'] },
    reviewTextByArea: textByArea,
  });
}

/**
 * `llmThreatModelOutcome: { fresh: true }` is LOAD-BEARING, not decoration.
 *
 * Without it `tmProvenance` is `unverified` and the run already carries a
 * threat-model degradation — so `skipped` is true for an unrelated reason and the
 * defect under test is MASKED. The first cut of these cases read
 * `skipReason === 'llm_threatmodel_incomplete'` on the pre-fix code, which would
 * have hidden the fact that an all-fabricated run returned NO skip at all.
 */
const runScanFreshTm = () => runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });

describe('INC-N round 2 — the oracle is WIRED, and an all-fabricated run is not clean', () => {
  it('N9: the oracle reaches toNormalizedFindings THROUGH runLlmVulnScan (MEDIUM-5)', async () => {
    // The wiring test the first fix did not have. N4-N7 call the helpers directly,
    // so `toNormalizedFindings(scored, focusAreas, loss, pathOracle.knownPaths)`
    // could lose its fourth argument without a single red test. This case fails if
    // it does: the fabricated anchor survives and the finding count becomes 2.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('src/db.py'),
      AREA_TWO: findingAtPath('src/config/index.js', 7),
    });

    const r = await runScanFreshTm();

    expect(r.findings, 'the oracle did not reach the normalizer').toHaveLength(1);
    expect(r.findings[0].filePath).toBe('src/db.py');
    // The drop is LOUD on the operator surface, not merely absent from the list.
    expect(r.rawOutput).toMatch(/absent from the scan target: 1/);
    // A surviving finding means this is NOT the all-fabricated terminal state.
    expect(r.skipReason).toBeUndefined();
    // The check RAN, so scanScope carries no "skipped" note.
    expect(r.evidence?.scanScope).not.toMatch(/existence check SKIPPED/i);
  });

  it('N10: HIGH-1 — every anchor fabricated is a LOUD terminal state, never a clean verdict', async () => {
    // THE BLOCKING FINDING. Two well-formed findings, both anchored at files the
    // inventory does not contain. Pre-fix: `findings.length === 0` with
    // `loss.count === 0` and `loss.unparsedOutputs === 0`, so neither
    // `allFindingsFiltered` nor `parseYieldedNothing` fired, `degradeParts` stayed
    // empty, and the run fell through to the findings-emitting return with
    // `success:true`, NO `skipped` and NO `skipReason` — which
    // `classifyScannerEntry` reads as COVERED. No gap, no 600 ceiling, a clean row.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('src/config/index.js', 7),
      AREA_TWO: findingAtPath('src/config/index.ts', 9),
    });

    const r = await runScanFreshTm();

    expect(r.success).toBe(true);            // nothing threw; the transport worked
    expect(r.skipped, 'an all-fabricated run reported itself as COVERED').toBe(true);
    expect(r.skipReason).toBe('llm_all_paths_fabricated');
    expect(r.findings).toEqual([]);

    // The hint must say what was destroyed, how much, and WHY — a skip that says
    // only "no findings" invites the reader to assume the code is clean, which is
    // the conflation this whole workstream deletes.
    expect(r.skipHint).toMatch(/fabricat|does not contain|absent/i);
    expect(r.skipHint).toMatch(/discard|dropped/i);
    expect(r.skipHint, 'the destroyed count is not stated').toMatch(/\b2\b/);
    expect(r.rawOutput).toMatch(/absent from the scan target: 2/);
  });

  it('N10b: a PARTIAL fabrication is NOT the terminal state — the tripwire for widening it', async () => {
    // Mirrors REQ-SB-SEC-032's own control case. One survivor means the finding
    // list is non-empty and cannot be misread as a clean verdict, so widening the
    // predicate to `fabricatedPaths > 0` would degrade a perfectly useful result.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('src/db.py'),
      AREA_TWO: findingAtPath('src/config/index.js', 7),
    });

    const r = await runScanFreshTm();

    expect(r.findings).toHaveLength(1);
    expect(r.skipReason).not.toBe('llm_all_paths_fabricated');
  });
});

describe('INC-N round 2 — the oracle key and the shape validator agree (MEDIUM-3)', () => {
  it('N11: benign spellings of a REAL path are kept, not accused of fabrication', () => {
    // The oracle lookup used to be STRICTER than the traversal rules it was bolted
    // onto: `sanitizeFindingPath` returned `rel` unnormalized, so every spelling
    // below cleared the shape rules and then missed `knownPaths.has(rel)`. Those
    // are legitimate findings destroyed AND accused of inventing a file.
    const oracle = buildFindingPathOracle({ paths: ['/scan-target/src/db.py'], status: 'ok' });
    const known = oracle.knownPaths!;
    expect(known).not.toBeNull();

    for (const spelling of [
      'src/db.py',
      './src/db.py',
      'src//db.py',
      'src\\db.py',
      'scan-target/./src/db.py',
      '/scan-target/src//db.py',
      './src/./db.py',
    ]) {
      expect(sanitizeFindingPath(spelling, known), `${spelling} was dropped as fabricated`)
        .toBe('src/db.py');
    }

    // CASE IS DELIBERATELY NOT FOLDED. The scan target is a case-sensitive Linux
    // volume where `src/DB.py` and `src/db.py` are two different files, and a
    // ReadonlySet cannot hand back the real spelling to persist — so a folded
    // match would store an anchor a reader may not be able to open, which is this
    // control's own defect. Recorded as a residual at the helper.
    expect(sanitizeFindingPath('src/DB.py', known)).toBeNull();

    // The traversal rules still bind, and normalization must not smuggle a
    // traversal past them.
    expect(sanitizeFindingPath('src/../../etc/passwd', known)).toBeNull();
    expect(sanitizeFindingPath('.\\..\\etc\\passwd', known)).toBeNull();
    expect(sanitizeFindingPath('/etc/passwd', known)).toBeNull();
  });

  it('N11b: the INVENTORY side is normalized through the same helper', () => {
    // Both sides, one helper. A normalizer applied only to the finding path would
    // leave `//` and `./` in the oracle KEYS instead, and the mismatch would just
    // change direction.
    const oracle = buildFindingPathOracle({
      paths: ['/scan-target/./src//db.py', '/scan-target/Dockerfile'],
      status: 'ok',
    });
    expect(oracle.knownPaths!.has('src/db.py')).toBe(true);
    expect(oracle.knownPaths!.has('Dockerfile')).toBe(true);
    expect(oracle.note).toBe('');
  });

  it('N11c: a normalized legitimate anchor survives END TO END, and is not tallied', async () => {
    // The MEDIUM-3 half that HIGH-1 makes dangerous: with the mismatch in place
    // this run had every finding dropped, and would then have reported the new
    // all-fabricated skip ON BENIGN INPUT.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('./src/db.py'),
      AREA_TWO: findingAtPath('src//db.py', 43),
    });

    const r = await runScanFreshTm();

    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(r.findings.every((f) => f.filePath === 'src/db.py')).toBe(true);
    expect(r.skipReason).not.toBe('llm_all_paths_fabricated');
    expect(r.rawOutput).not.toMatch(/absent from the scan target/);
  });

  it('N12: an inventory not rooted at the scan target is a BROKEN oracle, skipped loudly', () => {
    // The other 100%-drop trap. If the SCAN_TARGET prefix strip matches NOTHING,
    // every retained key stays absolute, no relative finding path can ever match
    // one, and the check silently drops 100% of findings — which HIGH-1's new
    // terminal state would then report as an all-fabricated run. An oracle that
    // cannot be about this target must not be used as one.
    const broken = buildFindingPathOracle({
      paths: ['/elsewhere/src/db.py', '/elsewhere/Dockerfile'],
      status: 'ok',
    });
    expect(broken.knownPaths).toBeNull();
    expect(broken.note).toMatch(/skipped/i);
    // The note must say WHICH absence of measurement this is — a `failed` walk, an
    // empty one and an unrooted one are three different operator problems, and a
    // shared "check skipped" line would send the reader looking for the wrong one.
    expect(broken.note).toMatch(/no path under/i);

    // CONTROL: one entry under the root is enough for the oracle to be about this
    // target, so the check still applies.
    const mixed = buildFindingPathOracle({
      paths: ['/scan-target/src/db.py', '/elsewhere/other.ts'],
      status: 'ok',
    });
    expect(mixed.knownPaths).not.toBeNull();
    expect(mixed.knownPaths!.has('src/db.py')).toBe(true);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC-N ROUND 2 — CISO MEDIUM-2: THE EXISTENCE CHECK WAS EVADABLE BY ONE CHARACTER.
//
// The first cut ran two calls and acted on only one of the two rejections:
//
//     const shapeSafe   = sanitizeFindingPath(f.file);
//     const primaryFile = knownPaths ? sanitizeFindingPath(f.file, knownPaths) : shapeSafe;
//     if (shapeSafe !== null && primaryFile === null) { …drop + tally… }
//
// So when `shapeSafe === null` — an ABSOLUTE anchor (`/app/src/config/index.js`) or
// one carrying a `..` segment — the finding was KEPT with `filePath: null`, tallied
// NOWHERE, and therefore could not reach `llm_all_paths_fabricated` either, because
// that terminal state keys off the tally. A confabulating model that prefixed one
// `/` put its invention straight into the findings table with no anchor and no
// counter, and the run reported itself COVERED. The control was bypassed whole.
//
// The fix treats a SHAPE-INVALID anchor as an UNSOURCED anchor: dropped, tallied,
// and carried into the same terminal state — but into its OWN counter.
//
// ── WHY `unsafePaths` IS A NEW COUNTER AND NOT A REUSE OF `fabricatedPaths` ──
//  1. Different operator signal, different diagnosis. "The model named a file the
//     inventory does not list" needs an inventory to know. "The model named
//     something that is not a path inside the target at all" is a pure syntactic
//     judgement — and per `sanitizeFindingPath`'s own doc it is "either a
//     hallucination OR AN INJECTION ATTEMPT", a second reading the fabricated
//     branch has no analogue for.
//  2. DECISIVE: `fabricatedPaths` carries a documented invariant — it "can only
//     fire when the oracle actually applied". The shape check applies ALWAYS, with
//     or without an inventory. Folding the two would let `fabricatedPaths > 0`
//     appear on a run whose walk `failed`, and the operator copy attached to it
//     ("anchored at a file THIS SCAN TARGET DOES NOT CONTAIN") would then assert a
//     measurement that was never taken — the exact conflation the oracle's own
//     status gate exists to prevent.
//  3. Precedent: `fabricatedPaths` was itself minted rather than folded into
//     `count`, on this same reasoning.
//
// ── WHY THE TERMINAL STATE IS *SHARED* RATHER THAN A NINTH MEMBER ────────────
// Both are "the review produced N well-formed findings and every one was discarded
// for an anchor we cannot source", and the REMEDY is identical: the transport is
// not giving the model file-reading tools. The file's own REQ-SB-032 precedent
// rules that "a machine-readable slot that does not change the remedy is not
// earning its five synchronized declarations". `skipHint` and `rawOutput` keep the
// two counts apart in prose — ordering and naming, never erasure.
//
// NOT A CLAIM THAT REQ-SB-SEC-031 HAS LANDED. That requirement also calls for a
// TAMPER EVENT to be recorded, and there is still no sink for one. What lands here
// is the rejection half plus this codebase's form of loudness (a counter, a warn
// log, `rawOutput`, and a terminal state) — which is precisely what the residual
// note in sec-042-injection-channels.test.ts said was missing when it warned that
// dropping without the sink "would trade a wrong anchor for a silent deletion".
// This drop is not silent.
// ─────────────────────────────────────────────────────────────────────────────

describe('INC-N round 2 — MEDIUM-2: a structurally illegal anchor is an UNSOURCED anchor', () => {
  it('N13: an absolute or traversing anchor is DROPPED and counted apart from fabrication', () => {
    // NO `knownPaths` ARGUMENT, DELIBERATELY. The shape rejection is not
    // conditional on an inventory, and this is what proves it: pre-fix both
    // illegal anchors survived here with `filePath: null` and nothing was tallied.
    const loss = newFindingLossTally();

    const out = toNormalizedFindings(
      [
        { ...rawFinding({ file: 'src/db.py', category: 'sql-injection' }), confidence: 0.9 },
        // The one-character evasion, verbatim: the live confabulation's own
        // invented path with a `/` in front of it.
        { ...rawFinding({ file: '/app/src/config/index.js', category: 'sql-injection' }), confidence: 0.8 },
        { ...rawFinding({ file: '../../etc/shadow', category: 'hardcoded-secret' }), confidence: 0.7 },
      ],
      ['auth'],
      loss,
    );

    expect(out).toHaveLength(1);
    expect(out[0].filePath).toBe('src/db.py');
    // The defect's signature: an anchorless finding in the persisted set.
    expect(out.some((f) => f.filePath === null), 'an anchorless finding still reached the table').toBe(false);

    expect(loss.unsafePaths).toBe(2);
    // NOT folded into the fabrication counter — see the block comment above.
    expect(loss.fabricatedPaths).toBe(0);
    // NOT the category-allowlist counter either.
    expect(loss.count).toBe(0);
  });

  it('N13b: the new counter is in the zero tally, so no call site can forget it', () => {
    expect(newFindingLossTally().unsafePaths).toBe(0);
  });

  it('N14: MEDIUM-2 end to end — one leading `/` no longer walks past the control', async () => {
    // THE FINDING. Two well-formed findings whose anchors are absolute. Pre-fix:
    // both KEPT with `filePath: null`, `fabricatedPaths === 0`, so
    // `allPathsFabricated` could not fire, `degradeParts` stayed empty, and the
    // run returned `success:true` with NO `skipped` and two anchorless
    // fabrications in the findings table — which `classifyScannerEntry` reads as
    // COVERED. The evasion cost the model exactly one character.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('/app/src/config/index.js', 7),
      AREA_TWO: findingAtPath('/app/src/config/index.ts', 9),
    });

    const r = await runScanFreshTm();

    expect(r.success).toBe(true);            // nothing threw; the transport worked
    expect(r.findings, 'the anchorless fabrications were persisted').toEqual([]);
    expect(r.skipped, 'an all-unsourced run reported itself as COVERED').toBe(true);
    expect(r.skipReason).toBe('llm_all_paths_fabricated');

    // The hint must state HOW MANY were destroyed and WHY this kind was destroyed —
    // "no findings" alone invites the reader to assume the code is clean.
    expect(r.skipHint, 'the destroyed count is not stated').toMatch(/\b2\b/);
    expect(r.skipHint, 'the hint does not say why these anchors were rejected')
      .toMatch(/absolute/i);
    expect(r.rawOutput).toMatch(/outside the scan target \(absolute or traversing\): 2/);
  });

  it('N14b: a PARTIAL illegal-anchor drop is LOUD but NOT terminal', async () => {
    // Mirrors N10b and the REQ-SB-SEC-032 control case it descends from: with one
    // survivor the finding list is non-empty and cannot be misread as a clean
    // verdict, so degrading it would punish a useful result. The drop is still
    // visible on the operator surface.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('src/db.py'),
      AREA_TWO: findingAtPath('/app/src/config/index.js', 7),
    });

    const r = await runScanFreshTm();

    expect(r.findings).toHaveLength(1);
    expect(r.findings[0].filePath).toBe('src/db.py');
    expect(r.skipReason).not.toBe('llm_all_paths_fabricated');
    expect(r.rawOutput).toMatch(/outside the scan target \(absolute or traversing\): 1/);
  });

  it('N15: the two unsourced kinds are counted APART and BOTH reach the terminal state', async () => {
    // The union predicate, pinned. One anchor is well-shaped but absent from the
    // inventory (fabricated); the other is structurally illegal (unsafe). Neither
    // counter alone reaches 2, so a predicate reading only one of them would let
    // this run — zero survivors — return a clean row.
    armScan(['/scan-target/src/db.py'], {
      AREA_ONE: findingAtPath('src/config/index.js', 7),
      AREA_TWO: findingAtPath('/app/src/config/index.ts', 9),
    });

    const r = await runScanFreshTm();

    expect(r.findings).toEqual([]);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_all_paths_fabricated');

    // Both causes are named, with their own counts. A single merged number would
    // send the operator to one diagnosis for two different problems.
    expect(r.rawOutput).toMatch(/absent from the scan target: 1/);
    expect(r.rawOutput).toMatch(/outside the scan target \(absolute or traversing\): 1/);
    expect(r.skipHint, 'the TOTAL destroyed count is not stated').toMatch(/\b2\b/);
    expect(r.skipHint).toMatch(/DOES NOT CONTAIN/);
    expect(r.skipHint).toMatch(/absolute/i);
  });

  it('N16: a structurally illegal RELATED location never reaches the citation chain', () => {
    // THE SECOND CALL SITE, PINNED RATHER THAN CHANGED — and the pin is the point.
    // `extractCitationAnchors` passes its candidate through the SAME
    // `sanitizeFindingPath` and drops on null, so unlike the primary anchor it
    // never had the MEDIUM-2 hole: a shape-invalid related location was already
    // discarded, with or without an oracle. Nothing to fix; everything to hold
    // still, because the primary site's fix now makes the two agree by
    // construction and a future edit could quietly break that.
    //
    // A `..` citation rather than an absolute one because CITATION_RE cannot
    // match a leading `/` at all (its path alternation starts on `[\w.@~+-]`), so
    // an absolute related location is never even a candidate — an assertion built
    // on one would pass for the wrong reason.
    const known = new Set(['src/db.py']);
    const text = 'Input reaches src/db.py:42 and is also read at src/../../etc/passwd.txt:7 before use.';

    expect(extractCitationAnchors(text, null, null, known).map((a) => a.file)).toEqual(['src/db.py']);
    // …and with NO oracle either. The shape rejection is not conditional on one.
    expect(extractCitationAnchors(text, null, null).map((a) => a.file)).toEqual(['src/db.py']);
  });

  it('N16b: the citation-chain drop must NOT touch either loss counter', () => {
    // A chain link is not a finding. `fabricatedPaths`/`unsafePaths` are read by
    // `rawOutput` as "findings dropped", and by the terminal-state predicate as
    // "results destroyed" — incrementing them for a discarded PROSE citation would
    // make both statements false on a run that lost no finding at all. The
    // extractor's contract is the opposite one: it fails toward EMPTY.
    const loss = newFindingLossTally();
    const out = toNormalizedFindings(
      [{
        ...rawFinding({ file: 'src/db.py', category: 'sql-injection' }),
        confidence: 0.9,
        description: 'Input reaches src/db.py:42 and also src/../../etc/passwd.txt:7 en route.',
      }],
      ['auth'],
      loss,
      new Set(['src/db.py']),
    );

    expect(out).toHaveLength(1);
    const chain = (out[0].metadata as { citationChain?: Array<{ file: string }> }).citationChain;
    expect(chain ?? [], 'the illegal related location survived into the chain')
      .not.toContainEqual(expect.objectContaining({ file: expect.stringContaining('passwd') }));
    expect(loss.unsafePaths).toBe(0);
    expect(loss.fabricatedPaths).toBe(0);
  });
});

describe('runLlmVulnScan — what the review set aside is in evidence.leftOut', () => {
  // The defect: the result carried no `evidence.leftOut` at all. Off-allowlist categories, blocks
  // past MAX_FINDINGS_PER_AGENT and dedupe collapses were counted in the loss tally and shown only
  // in the `rawOutput` sentence, and not at all when 0. The model output below is made up, in the
  // `<finding>` form the adapter parses.
  const offList = (i: number) => `<finding>
<id>F-${i}</id>
<file>src/a.ts</file>
<line>${i}</line>
<category>totally-made-up-category</category>
<severity>HIGH</severity>
<confidence>0.9</confidence>
<title>t${i}</title>
<description>d</description>
<exploit_scenario>x</exploit_scenario>
<recommendation>x</recommendation>
</finding>
`;
  const setup = (text: string) => {
    stubScanTargetTree({ 'src/a.ts': 'a' });
    mockEnv.LLM_SCAN_CONFIDENCE_PASS = false;
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_SECTION3 }] });
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValue(apiText(text));
  };
  const entry = (r: { evidence?: { leftOut?: Array<{ rule: string; count: number | null; unit: string }> } }, rule: string) =>
    r.evidence?.leftOut?.find((e) => e.rule === rule);
  const said = (raw: string | undefined, label: string) => Number((raw ?? '').match(new RegExp(`${label}: (\\d+)\\.`))?.[1] ?? 0);

  it('off-allowlist categories and dedupe collapses are counted, with the loss tally\'s numbers', async () => {
    setup(offList(1) + FINDING_BLOCK);
    const r = await runLlmVulnScan(jobData());
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    const allow = entry(r, 'llm-vuln-scan.category-allowlist');
    const dedupe = entry(r, 'llm-vuln-scan.dedupe');
    expect(allow?.count).toBeGreaterThanOrEqual(1);
    expect(allow).toMatchObject({ unit: 'findings', count: said(r.rawOutput, 'Filtered findings') });
    expect(dedupe).toMatchObject({ unit: 'findings', count: said(r.rawOutput, 'Deduped findings') });
    expect(entry(r, 'llm-vuln-scan.findings-per-agent-cap')).toBeUndefined();
  });

  it('blocks past the per-agent cap of 50 are counted', async () => {
    setup(Array.from({ length: 57 }, (_, i) => offList(i + 1)).join('') + FINDING_BLOCK);
    const r = await runLlmVulnScan(jobData());
    const capped = entry(r, 'llm-vuln-scan.findings-per-agent-cap');
    expect(capped?.count).toBeGreaterThanOrEqual(8);
    expect(capped).toMatchObject({ unit: 'findings', count: said(r.rawOutput, 'Truncated blocks') });
  });

  it('a clean review lists the allowlist and dedupe rules with 0 (a measurement)', async () => {
    setup(FINDING_BLOCK);
    const r = await runLlmVulnScan(jobData());
    expect(r.findings.length).toBeGreaterThanOrEqual(1);
    expect(entry(r, 'llm-vuln-scan.category-allowlist')?.count).toBe(0);
  });
});

describe('NFR-SB-O001: the models that answered', () => {
  /** Every response names the model it was served by, derived from the one asked for. */
  const scan = async (reads: string[], named = true) => {
    stubScanTargetTree({ 'src/db.py': 'x' });
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_TWO_AREAS }] });
    dispatchAgents({ reviewReads: { AREA_ONE: reads, AREA_TWO: reads }, reviewText: FINDING_BLOCK });
    const answer = mockFetch.getMockImplementation() as (url: string, init: { body: string }) => Promise<{ json: () => Promise<object> }>;
    mockFetch.mockImplementation(async (url: string, init: { body: string }) => {
      const response = await answer(url, init);
      const model = `served-${JSON.parse(init.body).model}`;
      return { ...response, json: async () => ({ ...(await response.json()), ...(named ? { model } : {}) }) };
    });
    return runLlmVulnScan({ ...jobData(), llmThreatModelOutcome: { fresh: true } });
  };
  const served = (model: string) => `served-${model}`;

  it('the review and the confidence pass are both named', async () => {
    const r = await scan(['src/db.py']);
    expect(r.findings).toHaveLength(1);
    expect(r.evidence?.modelUsed).toBe([mockEnv.LLM_SCAN_MODEL, mockEnv.LLM_THREATMODEL_MODEL].map(served).sort().join(', '));
  });

  it('is named too when the stage ends as a skip', async () => {
    const r = await scan([]);
    expect(r.skipReason).toBe('llm_no_files_read');
    expect(r.evidence?.modelUsed).toBe(served(mockEnv.LLM_SCAN_MODEL));
  });

  it('none is named when the transport named none', async () => {
    expect((await scan(['src/db.py'], false)).evidence).not.toHaveProperty('modelUsed');
  });
});
