/**
 * llm-vuln-scan: focus areas past LLM_SCAN_MAX_FOCUS_AREAS are in the scan result.
 *
 * The defect: the scanner reviewed the first LLM_SCAN_MAX_FOCUS_AREAS focus areas and said nothing
 * of the rest. The cap was applied while the areas were read (`extractFocusAreas` stopped parsing
 * the threat model at the cap, the recon fallback kept the first lines up to it), so the number
 * dropped was never known, and `evidence.leftOut` listed the category allowlist, the per-agent
 * findings cap and dedupe, but not the focus areas whose code was never reviewed.
 *
 * What is measured here: the scanner is run through `runLlmVulnScan` with the model transport
 * stubbed (the same harness as llm-vuln-scan.test.ts). A stored threat model with five entry points
 * (section 3) yields five focus areas; the recon fallback's reply lists five. The cap is set to 3,
 * so 2 are past it. The threat-model text and the model replies are made up, in the shapes the
 * adapter parses. The review agents that ran are counted from the prompts the transport received.
 *
 * A cap of 0 (refused at boot by env.ts, guarded at run time too): every determined area is past
 * it, so no code is reviewed, and the result must be the `llm_no_focus_areas` skip, not a run that
 * dispatched nothing and reported on it.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { promises as fs } from 'node:fs';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  get LLM_TRANSPORT(): string | undefined { return this.ANTHROPIC_API_KEY ? 'api-key' : undefined; },
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 3,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: false,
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

// The scan-target walk, stubbed to what the real walk returns on a host without /scan-target
// (see llm-vuln-scan.test.ts, INC-N): an empty `ok` inventory, so the path-existence check is off.
vi.mock('./scan-target-files.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./scan-target-files.js')>();
  return { ...actual, enumerateScanTargetFiles: async () => ({ paths: [] as string[], status: 'ok' as const }) };
});

import { runLlmVulnScan, REVIEW_SYSTEM_PROMPT } from './llm-vuln-scan.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const RULE = 'llm-vuln-scan.focus-area-cap';

/**
 * A scan whose threat-model stage ran and validated the stored model, so a threat-model-scoped run
 * is not degraded (a skipped row's `leftOut` is not read by reports/left-out-rows.ts).
 */
function jobData(): ScanJobData {
  return {
    scanId: 'scan-1', projectId: 'proj-1', userId: 'user-1', profile: 'deep', branch: 'main', scanners: [],
    llmThreatModelOutcome: { fresh: true },
  };
}

function apiText(text: string) {
  return {
    ok: true, status: 200,
    json: async () => ({ content: [{ type: 'text', text }], stop_reason: 'end_turn', usage: { input_tokens: 10, output_tokens: 5 } }),
  };
}

function apiToolUse(name: string, input: Record<string, unknown>) {
  return {
    ok: true, status: 200,
    json: async () => ({ content: [{ type: 'tool_use', id: 'tu_1', name, input }], stop_reason: 'tool_use', usage: { input_tokens: 10, output_tokens: 5 } }),
  };
}

const FINDING_BLOCK = `<finding>
<id>F-01</id>
<file>src/a.ts</file>
<line>42</line>
<category>sql-injection</category>
<severity>HIGH</severity>
<confidence>0.8</confidence>
<title>SQL injection in query builder</title>
<description>User input flows unsanitized into a raw SQL string at line 42.</description>
<exploit_scenario>Attacker sends crafted id param.</exploit_scenario>
<recommendation>Use parameterized queries.</recommendation>
</finding>`;

/** A threat model whose section 3 lists `n` entry points, AREA_1 .. AREA_n. */
const threatModel = (n: number) => `# Threat Model: Demo

## 3. Entry points & trust boundaries

| entry_point | description | trust_boundary | reachable_assets |
|---|---|---|---|
${Array.from({ length: n }, (_, i) => `| AREA_${i + 1} | surface ${i + 1} | unauth network → app | data |`).join('\n')}

## 5. Deprioritized
`;

let fsSpies: Array<{ mockRestore: () => void }> = [];
/** The scan target as a virtual tree holding src/a.ts, so the agents' read_file works. */
function stubScanTarget() {
  fsSpies.push(vi.spyOn(fs, 'realpath').mockImplementation((async (p: string) => String(p)) as never));
  fsSpies.push(vi.spyOn(fs, 'readFile').mockImplementation((async (p: string) => {
    if (String(p) !== '/scan-target/src/a.ts') throw new Error(`ENOENT: ${String(p)}`);
    return Buffer.from('a', 'utf8');
  }) as never));
  fsSpies.push(vi.spyOn(fs, 'readdir').mockResolvedValue([] as never));
}

/** The focus areas a review agent was dispatched for, from the prompts the transport received. */
function reviewedAreas(): string[] {
  const areas = new Set<string>();
  for (const [, init] of mockFetch.mock.calls as Array<[string, { body: string }]>) {
    const body = JSON.parse(init.body) as { system: string; messages: Array<{ content: unknown }> };
    if (body.system !== REVIEW_SYSTEM_PROMPT) continue;
    const m = String(body.messages[0].content).match(/AREA_\d+/);
    if (m) areas.add(m[0]);
  }
  return [...areas].sort();
}

/** A run scoped by a stored threat model of `n` focus areas; the first reply reads a file. */
function fromThreatModel(n: number) {
  stubScanTarget();
  dbExecute
    .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
    .mockResolvedValueOnce({ rows: [{ content: threatModel(n) }] });
  mockFetch
    .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
    .mockResolvedValue(apiText(FINDING_BLOCK));
}

const entry = (r: ScannerResult) => r.evidence?.leftOut?.find((e) => e.rule === RULE);

beforeEach(() => {
  mockEnv.ANTHROPIC_API_KEY = 'test-key';
  mockEnv.LLM_SCAN_MAX_FOCUS_AREAS = 3;
  dbExecute.mockReset();
  mockFetch.mockReset();
  fsSpies = [];
});

afterEach(() => {
  for (const s of fsSpies) s.mockRestore();
  vi.restoreAllMocks();
});

describe('llm-vuln-scan — focus areas past LLM_SCAN_MAX_FOCUS_AREAS are in evidence.leftOut', () => {
  it('a threat model with 5 focus areas and a cap of 3: 3 reviewed, 2 counted as left out', async () => {
    fromThreatModel(5);
    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(true);
    expect(r.skipped).toBeFalsy();
    expect(reviewedAreas()).toEqual(['AREA_1', 'AREA_2', 'AREA_3']);
    expect(entry(r)).toMatchObject({ rule: RULE, count: 2, unit: 'focus areas' });
    expect(entry(r)?.what).toContain('first 3');
    expect(entry(r)?.source).toContain('LLM_SCAN_MAX_FOCUS_AREAS');
    // The sentences an operator reads say how many were determined and how many reviewed.
    expect(r.evidence?.scanScope).toContain('3 of 5 focus area(s)');
    expect(r.rawOutput).toMatch(/^Scanned 3 focus area\(s\); \d+ finding\(s\)\./);
    expect(r.rawOutput).toContain('Focus areas past LLM_SCAN_MAX_FOCUS_AREAS (3), not reviewed: 2.');
  });

  it('the recon fallback proposing 5 focus areas with a cap of 3: 2 counted as left out', async () => {
    stubScanTarget();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] }); // no stored threat model: recon scopes the run
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText(Array.from({ length: 5 }, (_, i) => `AREA_${i + 1} (a.ts) — op ${i + 1}`).join('\n')))
      .mockResolvedValue(apiText(FINDING_BLOCK));
    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(true);
    expect(reviewedAreas()).toEqual(['AREA_1', 'AREA_2', 'AREA_3']);
    expect(entry(r)).toMatchObject({ rule: RULE, count: 2, unit: 'focus areas' });
  });

  it('exactly at the cap (3 focus areas, cap 3): all reviewed, no entry (a cap that did not bite left nothing out)', async () => {
    fromThreatModel(3);
    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(true);
    expect(reviewedAreas()).toEqual(['AREA_1', 'AREA_2', 'AREA_3']);
    expect(entry(r)).toBeUndefined();
    expect(r.evidence?.scanScope).toMatch(/^Static LLM review across 3 focus area\(s\); /);
    expect(r.rawOutput).not.toContain('LLM_SCAN_MAX_FOCUS_AREAS');
  });

  it('below the cap (2 focus areas, cap 3): no entry', async () => {
    fromThreatModel(2);
    const r = await runLlmVulnScan(jobData());

    expect(r.success).toBe(true);
    expect(reviewedAreas()).toEqual(['AREA_1', 'AREA_2']);
    expect(entry(r)).toBeUndefined();
  });

  it('a cap of 0 with 5 focus areas from the threat model: the llm_no_focus_areas skip, no review agent', async () => {
    mockEnv.LLM_SCAN_MAX_FOCUS_AREAS = 0;
    fromThreatModel(5);
    const r = await runLlmVulnScan(jobData());

    expect(reviewedAreas()).toEqual([]);
    expect(r).toMatchObject({ success: true, skipped: true, skipReason: 'llm_no_focus_areas' });
    expect(r.skipHint).toContain('LLM_SCAN_MAX_FOCUS_AREAS');
    expect(r.skipHint).toContain('5 focus area(s)');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
    expect(r.evidence?.scanScope).toMatch(/^5 focus area\(s\) determined; 0 reviewed/);
  });

  it('a cap of 0 with 5 focus areas from recon: the llm_no_focus_areas skip, no review agent', async () => {
    mockEnv.LLM_SCAN_MAX_FOCUS_AREAS = 0;
    stubScanTarget();
    dbExecute
      .mockResolvedValueOnce({ rows: [{ llm_analysis_enabled: true }] })
      .mockResolvedValueOnce({ rows: [] }); // no stored threat model: recon scopes the run
    mockFetch
      .mockResolvedValueOnce(apiToolUse('read_file', { path: 'src/a.ts' }))
      .mockResolvedValueOnce(apiText(Array.from({ length: 5 }, (_, i) => `AREA_${i + 1} (a.ts) — op ${i + 1}`).join('\n')))
      .mockResolvedValue(apiText(FINDING_BLOCK));
    const r = await runLlmVulnScan(jobData());

    expect(reviewedAreas()).toEqual([]);
    expect(r).toMatchObject({ success: true, skipped: true, skipReason: 'llm_no_focus_areas' });
    expect(r.skipHint).toContain('5 focus area(s)');
    expect(r.evidence?.filesAnalyzed).toBeUndefined();
  });
});
