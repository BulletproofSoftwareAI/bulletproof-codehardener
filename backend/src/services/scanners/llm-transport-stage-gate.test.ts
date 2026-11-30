/**
 * 0.2.2 — every AI stage reports the transport state BEFORE doing anything else.
 *
 * `llm-transport.test.ts` proves the rule and that the low-level caller obeys it. This
 * file proves the part an operator actually sees: each of the four stage entry points
 * that do not live in `llm-verifier.test.ts` turns
 *
 *   - "nothing configured" (the shipped default) into a `no_llm_api_key` skip, and
 *   - "configured, but contradictory" into an `llm_transport_misconfigured` skip,
 *
 * both structured (`skipReason` + a human-readable `skipHint`), both without reading
 * a project, a file, or the database, and both without sending a byte anywhere.
 *
 * The agent module is mocked to a spy on purpose: the claim under test is that the
 * stage returns BEFORE it would ever build an agent call.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult } from '../../types/index.js';

const mockEnv: Record<string, unknown> = {
  ANTHROPIC_API_KEY: undefined,
  CLAUDE_BRIDGE_URL: undefined,
  LLM_TRANSPORT: undefined,
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_VERIFY_MODEL: 'claude-haiku-test',
  LLM_SCAN_MAX_FOCUS_AREAS: 8,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
  LLM_SCAN_CONFIDENCE_PASS: true,
  LLM_SCAN_MAX_TOTAL_TOKENS: 2_000_000,
  LLM_THREATMODEL_MAX_TOKENS: 150_000,
  LLM_TRIAGE_MAX_FINDINGS: 20,
  LLM_TRIAGE_VOTES: 3,
  LLM_PATCH_MAX_FINDINGS: 5,
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  // The REAL definition (config/env.ts): a transport is chosen AND configured.
  get llmVerifyEnabled() {
    return (mockEnv.LLM_TRANSPORT === 'api-key' && Boolean(mockEnv.ANTHROPIC_API_KEY))
      || (mockEnv.LLM_TRANSPORT === 'runner' && Boolean(mockEnv.CLAUDE_BRIDGE_URL));
  },
  isDev: false,
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(), trace: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => dbExecute(...a) },
  pool: { query: (...a: unknown[]) => dbExecute(...a) },
}));

const agentCalls = vi.fn();
vi.mock('./llm-agent.js', async () => {
  const actual = await vi.importActual<typeof import('./llm-agent.js')>('./llm-agent.js');
  return {
    ...actual,
    runBoundedAgent: (...a: unknown[]) => { agentCalls(...a); throw new Error('the stage reached the agent'); },
  };
});

const bridgeCalls = vi.fn();
vi.mock('./claude-bridge-client.js', async () => {
  const actual = await vi.importActual<typeof import('./claude-bridge-client.js')>('./claude-bridge-client.js');
  return {
    ...actual,
    bridgeConfigured: async () => true,
    bridgeComplete: async (...a: unknown[]) => { bridgeCalls(...a); throw new Error('the stage reached the runner'); },
    bridgeCompleteAsOutcome: async (...a: unknown[]) => { bridgeCalls(...a); throw new Error('the stage reached the runner'); },
  };
});

const fetchMock = vi.fn(async () => { throw new Error('the stage reached the network'); });
vi.stubGlobal('fetch', fetchMock);

import { runLlmThreatmodel } from './llm-threatmodel.js';
import { runLlmVulnScan } from './llm-vuln-scan.js';
import { runTriageStage } from './llm-triage.js';
import { generateCandidatePatches } from './llm-patch.js';

const jobData = (): ScanJobData => ({
  scanId: 'scan-1', projectId: 'project-1', userId: 'user-1',
  profile: 'deep', branch: 'main', scanners: [],
} as unknown as ScanJobData);

/** Each stage, reduced to the one record the Scanner Coverage UI renders. */
const STAGES: Array<[string, () => Promise<ScannerResult>]> = [
  ['llm-threatmodel', () => runLlmThreatmodel(jobData())],
  ['llm-vuln-scan', () => runLlmVulnScan(jobData())],
  ['llm-triage', async () => (await runTriageStage('scan-1')).coverage],
  ['llm-patch', async () => (await generateCandidatePatches('scan-1')).coverage],
];

const FIXTURE_KEY = 'changeme-fixture-not-a-key';

function configure(c: { key?: boolean; runner?: boolean; setting?: string }): void {
  mockEnv.ANTHROPIC_API_KEY = c.key ? FIXTURE_KEY : undefined;
  mockEnv.CLAUDE_BRIDGE_URL = c.runner ? 'http://llm-runner:7010' : undefined;
  mockEnv.LLM_TRANSPORT = c.setting;
}

function expectNothingHappened(stage: string): void {
  expect(agentCalls, `${stage} built an agent call`).not.toHaveBeenCalled();
  expect(bridgeCalls, `${stage} called the runner`).not.toHaveBeenCalled();
  expect(fetchMock, `${stage} made a network request`).not.toHaveBeenCalled();
  expect(dbExecute, `${stage} queried the database before reporting the transport state`).not.toHaveBeenCalled();
}

beforeEach(() => {
  configure({});
  agentCalls.mockClear();
  bridgeCalls.mockClear();
  fetchMock.mockClear();
  dbExecute.mockReset();
});

describe.each(STAGES)('%s — the transport pre-flight', (stage, run) => {
  it('NO transport configured (the shipped default): a structured `no_llm_api_key` skip, nothing sent', async () => {
    configure({});

    const r = await run();

    expect(r.scanner).toBe(stage);
    expect(r.skipped).toBe(true);
    expect(r.success).toBe(true);
    expect(r.skipReason).toBe('no_llm_api_key');
    // Human-readable, and it names BOTH ways out, not just the API key.
    expect(r.skipHint).toContain('No AI transport is configured');
    expect(r.skipHint).toContain('ANTHROPIC_API_KEY');
    expect(r.skipHint).toContain('llm-runner');
    expect(r.skipHint).toContain('docs/AI-TRANSPORTS.md');
    expect(r.findings).toEqual([]);
    expectNothingHappened(stage);
  });

  it('BOTH configured and no LLM_TRANSPORT: `llm_transport_misconfigured`, and neither transport is used', async () => {
    configure({ key: true, runner: true });

    const r = await run();

    expect(r.scanner).toBe(stage);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_transport_misconfigured');
    expect(r.skipHint).toContain('LLM_TRANSPORT');
    expect(r.skipHint).toMatch(/configured but none is chosen/);
    expect(r.skipHint).not.toContain(FIXTURE_KEY);
    expect(r.findings).toEqual([]);
    expectNothingHappened(stage);
  });

  it.each([
    ['a key', { key: true }, 'Set LLM_TRANSPORT to `api-key`'],
    ['a runner URL', { runner: true }, 'Set LLM_TRANSPORT to `runner`'],
  ] as const)('F1 — only %s PRESENT and no LLM_TRANSPORT: skipped, told what to set, nothing used', async (_w, c, fix) => {
    // A credential that reached the container (for a key: straight from the operator's
    // shell, through Compose) is not a choice. The stage says so instead of using it,
    // and instead of the misleading "no transport is configured".
    configure(c);

    const r = await run();

    expect(r.scanner).toBe(stage);
    expect(r.skipped).toBe(true);
    expect(r.skipReason).toBe('llm_transport_misconfigured');
    expect(r.skipHint).toMatch(/configured but none is chosen/);
    expect(r.skipHint).toContain(fix);
    expect(r.skipHint).not.toContain(FIXTURE_KEY);
    expect(r.findings).toEqual([]);
    expectNothingHappened(stage);
  });

  it.each([
    ['runner', { key: true, setting: 'runner' }],
    ['api-key', { runner: true, setting: 'api-key' }],
  ] as const)('LLM_TRANSPORT=%s naming an UNCONFIGURED transport: misconfigured, no fallback to the other', async (_s, c) => {
    configure(c);

    const r = await run();

    expect(r.skipReason).toBe('llm_transport_misconfigured');
    expect(r.skipHint).toMatch(/not used as a fallback/);
    expectNothingHappened(stage);
  });

  it('NON-VACUITY: with one transport configured AND chosen the stage does NOT stop at the pre-flight', async () => {
    // Every arm above asserts a skip. This is the control that the pre-flight is a
    // decision and not a stage that skips unconditionally: with a coherent
    // configuration the stage must get PAST it (it then meets the consent gate, whose
    // database read is the first thing it does — which is the observation used here).
    configure({ key: true, setting: 'api-key' });
    dbExecute.mockResolvedValue({ rows: [] });

    let r: ScannerResult | undefined;
    try { r = await run(); } catch { /* past the pre-flight is all this arm needs */ }

    expect(r?.skipReason).not.toBe('no_llm_api_key');
    expect(r?.skipReason).not.toBe('llm_transport_misconfigured');
    expect(dbExecute, `${stage} never got past the transport pre-flight`).toHaveBeenCalled();
  });
});
