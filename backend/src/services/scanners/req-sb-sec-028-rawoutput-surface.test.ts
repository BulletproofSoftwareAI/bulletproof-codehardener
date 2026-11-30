/**
 * ─── REQ-SB-SEC-028 / control C-35 — THE RETAINED-RAW-OUTPUT ARM
 *
 * `docs/BRD-scanner-blindness.md:614`: "`redactSecrets` MUST be applied to stdout,
 * stderr and **retained raw output** before persistence, reporting or logging."
 *
 * ── WHAT "PERSISTED RAW OUTPUT" ACTUALLY IS IN THIS CODEBASE ─────────────────
 * Established by tracing every writer before writing these arms, because the
 * obvious reading ("assert on the `raw_output` column") describes something that
 * does not exist:
 *
 *   1. `ScannerResult.rawOutput` is NEVER written to the database on the scan path.
 *      `toExecutedEntry` (scan.queue.ts:736) — the sole mapper from `ScannerResult`
 *      into `scans.scanners_executed` — projects nine keys and `rawOutput` is not
 *      among them, and no `raw_output` column exists in `postgres/init.sql` or in
 *      any migration. It is RETAINED IN MEMORY for the life of the job and returned
 *      by the internal executor route (n8n-hooks.routes.ts:90).
 *   2. The retained model output that IS persisted by an LLM stage is the threat
 *      model: `threat_models.content` / `.threats_json`, written by
 *      `llm-threatmodel.ts` and redacted at llm-threatmodel.ts:633 — one chokepoint,
 *      before validation, parsing, persistence and every downstream consumer.
 *
 * So this file holds both limbs: the retained-in-memory `ScannerResult` (arms 1-2)
 * and the persisted document (arm 3). Both drive the real stage entry points; the
 * planted secret is placed in MODEL OUTPUT and in TRANSPORT ERROR TEXT, which are
 * the two ways it can enter.
 *
 * SEAM, STATED: `db.execute` / `pool.connect` are mocked, so "persisted" means the
 * exact parameter values handed to the driver. Every producer between the planted
 * secret and that parameter is real.
 *
 * SYNTHETIC secret: the canonical AWS documentation example key. No real credential.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';

const SECRET = 'AKIAIOSFODNN7EXAMPLE';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it; a key that is
  // merely present is not. This fixture models an operator who chose route A
  // whenever the key is configured, so every arm below keeps its meaning.
  get LLM_TRANSPORT(): string | undefined { return this.ANTHROPIC_API_KEY ? 'api-key' : undefined; },
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 2,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: false,
  LLM_SCAN_MAX_TOTAL_TOKENS: 2000000,
  LLM_THREATMODEL_MAX_TOKENS: 150000,
  LLM_THREATMODEL_MAX_ITERATIONS: 14,
  LLM_THREATMODEL_REQUEST_TIMEOUT_MS: 30000,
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
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));

const dbExecute = vi.fn();
const poolQuery = vi.fn().mockResolvedValue({ rows: [] });
const poolClient = { query: (...a: unknown[]) => poolQuery(...a), release: vi.fn() };
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a) },
  pool: { connect: async () => poolClient },
}));
vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));
vi.mock('./code-analysis.js', () => ({ runCodeAnalysis: vi.fn().mockResolvedValue(null) }));

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

import { runLlmVulnScan } from './llm-vuln-scan.js';
import { runLlmThreatmodel } from './llm-threatmodel.js';
import type { ScanJobData } from '../queue/scan.queue.js';

function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1',
    profile: 'deep', branch: 'main', scanners: [],
  } as ScanJobData;
}

function apiText(text: string) {
  return {
    ok: true, status: 200,
    json: async () => ({
      content: [{ type: 'text', text }],
      stop_reason: 'end_turn',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

function apiToolUse(name: string, input: Record<string, unknown>) {
  return {
    ok: true, status: 200,
    json: async () => ({
      content: [{ type: 'tool_use', id: 'tu_1', name, input }],
      stop_reason: 'tool_use',
      usage: { input_tokens: 10, output_tokens: 5 },
    }),
  };
}

let fsSpies: Array<{ mockRestore: () => void }> = [];
function stubScanTargetFs() {
  fsSpies.push(vi.spyOn(fs, 'realpath').mockResolvedValue('/scan-target' as never));
  fsSpies.push(vi.spyOn(fs, 'readdir').mockResolvedValue([] as never));
}

/**
 * INC-N: a scan-target tree the agent's REAL read_file tool can operate on, so a
 * run can have a non-empty read log. `realpath` is IDENTITY (not a constant) so
 * `resolveConfined`'s containment arithmetic works and `path.relative` yields the
 * relative path `recordRead` stores. Mirrors the helper of the same name in
 * llm-vuln-scan.test.ts.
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

/** A stored threat model with section 3, which is what yields focus areas. */
const TM_WITH_AREAS = `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| AREA_ONE | parses files | untrusted file → memory | data |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | RCE via parse | remote_unauth | AREA_ONE | data | critical | likely | unmitigated | none | |

## 5. Deprioritized
`;

/** Model output for the vuln-scan agents, with the secret in every free-text field. */
const LEAKY_FINDING = `<finding>
<id>F-01</id>
<file>src/config/aws.ts</file>
<line>12</line>
<category>hardcoded-secret</category>
<severity>CRITICAL</severity>
<confidence>0.9</confidence>
<title>Hardcoded AWS key ${SECRET}</title>
<description>The key ${SECRET} is committed at src/config/aws.ts line 12.</description>
<exploit_scenario>Anyone with repo access authenticates using ${SECRET}.</exploit_scenario>
<recommendation>Revoke ${SECRET} immediately.</recommendation>
</finding>`;

beforeEach(() => {
  dbExecute.mockReset();
  poolQuery.mockReset().mockResolvedValue({ rows: [] });
  mockFetch.mockReset();
  fsSpies = [];
});

afterEach(() => {
  for (const s of fsSpies) s.mockRestore();
  vi.restoreAllMocks();
});

describe('REQ-SB-SEC-028 — a planted secret never reaches retained or persisted raw output', () => {
  it('llm-vuln-scan: NOTHING in the retained ScannerResult carries the secret', async () => {
    // Consent granted, stored threat model supplies the focus areas, and every
    // review agent answers with model output saturated with the secret.
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_AREAS }] });
    // INC-N: the review agent READS before it answers. Without a read the stage
    // now fails closed and emits no finding at all, and this arm's own vacuity
    // guard below would (correctly) trip — the secret would never get the chance
    // to reach a retained field, so the redaction claim would be untested.
    stubScanTargetTree({ 'src/config/aws.ts': 'x' });
    let firstCall = true;
    mockFetch.mockImplementation(async () => {
      if (firstCall) {
        firstCall = false;
        return apiToolUse('read_file', { path: 'src/config/aws.ts' });
      }
      return apiText(LEAKY_FINDING);
    });

    const result = await runLlmVulnScan(jobData());

    expect(result.success, 'the stage did not complete — the arm would be vacuous').toBe(true);
    expect(result.findings.length, 'no finding was produced — the arm would be vacuous')
      .toBeGreaterThan(0);

    // The WHOLE retained result, not just `rawOutput`: this object is what the
    // pipeline holds for the life of the job, what `toExecutedEntry` projects into
    // `scans.scanners_executed`, and what the internal executor route returns
    // verbatim as `rawOutput` (n8n-hooks.routes.ts:90). A per-field assertion
    // could pass while a sibling field carried the value.
    expect(JSON.stringify(result), 'the secret survived in the retained scanner result')
      .not.toContain(SECRET);
    expect(result.rawOutput, 'the secret reached retained raw output').not.toContain(SECRET);

    // Redacted, not dropped — and `rawOutput` is a synthesized summary rather than
    // a copy of model output, which is the structural half of the guarantee.
    expect(JSON.stringify(result)).toContain('[REDACTED]');
    expect(result.rawOutput).toMatch(/Scanned \d+ focus area\(s\); \d+ finding\(s\)\./);
  });

  it('llm-vuln-scan: a TRANSPORT error carrying a secret does not reach the retained skipHint', async () => {
    // The degraded-coverage path interpolates the first focus-area error into
    // `skipHint` (llm-vuln-scan.ts:1028). `skipHint` is persisted into
    // `scanners_executed`, rendered into the SARIF invocation
    // (sarif-generator.ts:157) and into the Markdown report — so an unredacted
    // transport error here would defeat three conjuncts at once. Transport error
    // text is the `stderr` limb of the requirement: the bridge carries host CLI
    // stderr into exactly this string (claude-bridge-client.ts:198).
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [{ content: TM_WITH_AREAS }] });
    mockFetch.mockImplementation(async () => ({
      ok: false,
      status: 500,
      text: async () => `upstream exploded: AWS_ACCESS_KEY_ID=${SECRET}`,
    }));
    stubScanTargetFs();

    const result = await runLlmVulnScan(jobData());

    expect(result.skipReason, 'the stage did not degrade — the arm would be vacuous')
      .toBe('llm_stage_error');
    expect(result.skipHint, 'no hint was produced — the arm would be vacuous').toBeTruthy();
    expect(JSON.stringify(result), 'the secret survived in the retained scanner result')
      .not.toContain(SECRET);
    expect(result.skipHint).toContain('[REDACTED]');
  });

  it('llm-threatmodel: the retained model document is redacted BEFORE it is persisted', async () => {
    // The threat model is the one piece of retained raw model output the scan path
    // writes to the database. `content` is the model's whole THREAT_MODEL.md, and
    // the stage is prompted to inventory assets and trust boundaries — which is
    // exactly when a model quotes configuration back.
    const leakyModel = `# Threat Model: Demo

## 1. System context
A demo service. Config at .env sets AWS_ACCESS_KEY_ID=${SECRET} and it is committed.

## 2. Assets

| asset | description | sensitivity |
|---|---|---|
| creds | AWS key ${SECRET} | high |

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
| config loader | reads .env | disk → memory | creds |

## 4. Threats

| id | threat | actor | surface | asset | impact | likelihood | status | controls | evidence |
|---|---|---|---|---|---|---|---|---|---|
| T1 | key ${SECRET} leaks | remote_unauth | config loader | creds | critical | likely | unmitigated | none | committed .env |

## 5. Deprioritized
None.

## 6. Assumptions
None.

## 7. Residual risk
The committed key ${SECRET} remains valid until rotated.

## 8. Review notes
Generated for the planted-secret arm of REQ-SB-SEC-028.
`;
    // Consent granted, then no stored model (so the stage regenerates).
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValue({ rows: [] });
    mockFetch.mockImplementation(async () => apiText(leakyModel));
    stubScanTargetFs();

    const result = await runLlmThreatmodel(jobData());

    expect(result.success, 'the stage did not complete — the arm would be vacuous').toBe(true);

    // Every value handed to the driver on the locked connection: the INSERT's
    // parameter array carries `content` and `threats_json`.
    const persisted = JSON.stringify(poolQuery.mock.calls);
    expect(poolQuery.mock.calls.some((c) => String(c[0]).includes('INSERT INTO threat_models')),
      'nothing was persisted — the arm would be vacuous').toBe(true);
    expect(persisted, 'the secret was persisted into threat_models').not.toContain(SECRET);
    expect(persisted).toContain('[REDACTED]');

    // And the retained result the pipeline holds is clean too.
    expect(JSON.stringify(result), 'the secret survived in the retained scanner result')
      .not.toContain(SECRET);

    // Redaction preserved the document: the row still parsed into a threat, so the
    // arm cannot pass by the whole write having been abandoned.
    expect(result.findings.length).toBeGreaterThan(0);
    expect(persisted).toContain('config loader');
  });

  it('non-vacuity: the same model output DOES carry the secret before the producer runs', async () => {
    // Pins that the fixtures actually contain the planted value, so a green above
    // means redaction ran and not that the secret was never present.
    expect(LEAKY_FINDING).toContain(SECRET);
    expect(TM_WITH_AREAS).not.toContain(SECRET);
  });
});
