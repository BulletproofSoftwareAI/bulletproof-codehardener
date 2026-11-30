/**
 * The ONE transport decision (0.2.2) — `llm-transport.ts`.
 *
 * Three layers, each tested where it lives:
 *
 *   1. `decideLlmTransport` — the pure rule, as a complete truth table over its
 *      inputs, so no combination is left to inference.
 *   2. `llmTransportSkip` / `llmNoTransportHint` — what an operator is told.
 *   3. `resolveLlmTransport` — the call-time answer, including the case the pure rule
 *      cannot see: the runner is chosen but its two shared secrets are not readable.
 *
 * And then the property the rule exists for, asserted against a real caller rather
 * than against the rule: `llm-agent.ts` reaches NO model, on EITHER transport, when the
 * configuration does not say which to use. The same arms for `llm-verifier.ts` live in
 * `llm-verifier.test.ts` ("0.2.2"), which already owns that file's database harness.
 *
 * The values standing in for credentials below are fixtures, not credentials.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';

const mockEnv: {
  ANTHROPIC_API_KEY: string | undefined;
  CLAUDE_BRIDGE_URL: string | undefined;
  LLM_TRANSPORT: string | undefined;
  LLM_VERIFY_MODEL: string;
} = {
  ANTHROPIC_API_KEY: undefined,
  CLAUDE_BRIDGE_URL: undefined,
  LLM_TRANSPORT: undefined,
  LLM_VERIFY_MODEL: 'claude-haiku-test',
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  // The REAL definition (config/env.ts): a transport is chosen AND configured.
  get llmVerifyEnabled() {
    return (mockEnv.LLM_TRANSPORT === 'api-key' && Boolean(mockEnv.ANTHROPIC_API_KEY))
      || (mockEnv.LLM_TRANSPORT === 'runner' && Boolean(mockEnv.CLAUDE_BRIDGE_URL));
  },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** Is the runner's token + HMAC key pair readable? Toggled per arm. */
let runnerSecretsReadable = false;
/** Every call that would have gone to the runner. */
const runnerCalls: string[] = [];

vi.mock('./claude-bridge-client.js', async () => {
  const actual = await vi.importActual<typeof import('./claude-bridge-client.js')>('./claude-bridge-client.js');
  return {
    ...actual,
    bridgeConfigured: async () => runnerSecretsReadable,
    bridgeCompleteAsOutcome: async (prompt: string) => {
      runnerCalls.push(prompt);
      return {
        ok: true as const,
        finalText: '{"exploitable":false,"confidence":0.1,"reasoning":"fixture","exploitSteps":[]}',
        usage: { inputTokens: 1, outputTokens: 1 },
        usageEstimated: false,
        resolvedModel: 'stub-model',
        resolvedModelReason: 'observed_on_init_frame',
      };
    },
  };
});

/** Every call that would have gone to api.anthropic.com. */
const apiCalls: string[] = [];
const fetchMock = vi.fn(async (url: unknown) => {
  apiCalls.push(String(url));
  return new Response(JSON.stringify({
    content: [{ type: 'text', text: 'fixture answer' }],
    stop_reason: 'end_turn',
    usage: { input_tokens: 1, output_tokens: 1 },
    model: 'claude-haiku-test',
  }), { status: 200, headers: { 'content-type': 'application/json' } });
});
vi.stubGlobal('fetch', fetchMock);

import {
  decideLlmTransport, llmTransportSkip, llmNoTransportHint, resolveLlmTransport,
  LlmTransportConfigError, LLM_TRANSPORTS,
  type LlmTransportDecision, type LlmTransportFacts,
} from './llm-transport.js';

const FIXTURE_KEY = 'changeme-fixture-not-a-key';
const RUNNER_URL = 'http://llm-runner:7010';

function configure(c: { key?: boolean; runner?: boolean; setting?: string; secrets?: boolean }): void {
  mockEnv.ANTHROPIC_API_KEY = c.key ? FIXTURE_KEY : undefined;
  mockEnv.CLAUDE_BRIDGE_URL = c.runner ? RUNNER_URL : undefined;
  mockEnv.LLM_TRANSPORT = c.setting;
  runnerSecretsReadable = c.secrets ?? false;
}

beforeEach(() => {
  configure({});
  runnerCalls.length = 0;
  apiCalls.length = 0;
  fetchMock.mockClear();
});

// ═══════════════════════════════════════════════════════════════════════════════
// 1. The pure rule
// ═══════════════════════════════════════════════════════════════════════════════

describe('decideLlmTransport — the complete truth table', () => {
  const T = true;
  const F = false;
  type Row = [setting: string | undefined, key: boolean, runner: boolean, expected: string];

  /**
   * EVERY combination of (setting ∈ {unset, api-key, runner}) × key × runner: 12 rows.
   * `expected` is `selected:<transport>`, `none`, or `misconfigured:<problem>`.
   *
   * F1 (review of the first 0.2.2 draft): the three "unset" rows with something
   * configured used to read `selected:api-key`, `selected:runner` and
   * `misconfigured:ambiguous`. A key exported in the operator's shell reaches the
   * container through Compose's default-empty substitution, so "the one configured
   * transport" switched route A on with nobody having chosen it. All three are now
   * `not_chosen`: NO row with the setting unset selects anything.
   */
  const TABLE: Row[] = [
    // LLM_TRANSPORT unset
    [undefined, F, F, 'none'],
    [undefined, T, F, 'misconfigured:not_chosen'],
    [undefined, F, T, 'misconfigured:not_chosen'],
    [undefined, T, T, 'misconfigured:not_chosen'],
    // LLM_TRANSPORT=api-key
    ['api-key', F, F, 'misconfigured:selected_not_configured'],
    ['api-key', T, F, 'selected:api-key'],
    ['api-key', F, T, 'misconfigured:selected_not_configured'],
    ['api-key', T, T, 'selected:api-key'],
    // LLM_TRANSPORT=runner
    ['runner', F, F, 'misconfigured:selected_not_configured'],
    ['runner', T, F, 'misconfigured:selected_not_configured'],
    ['runner', F, T, 'selected:runner'],
    ['runner', T, T, 'selected:runner'],
  ];

  const render = (d: LlmTransportDecision): string => {
    if (d.status === 'selected') return `selected:${d.transport}`;
    if (d.status === 'none') return 'none';
    return `misconfigured:${d.problem}`;
  };

  it('the table covers every combination exactly once', () => {
    // NON-VACUITY for the table itself: 3 settings × 2 × 2, no duplicates.
    expect(TABLE).toHaveLength(12);
    expect(new Set(TABLE.map(([s, k, r]) => `${s}|${k}|${r}`)).size).toBe(12);
  });

  it.each(TABLE)('LLM_TRANSPORT=%s key=%s runner=%s → %s', (setting, key, runner, expected) => {
    const facts: LlmTransportFacts = { setting, apiKeyConfigured: key, runnerConfigured: runner };
    expect(render(decideLlmTransport(facts))).toBe(expected);
  });

  it('F1 — a key exported in the operator\'s SHELL, with no AI setting chosen, selects NOTHING', () => {
    // Exactly the reviewed case, at the decision level. `docker compose config` with an
    // env file holding no AI setting and the key exported in the shell renders the key
    // into backend and scanner, with CLAUDE_BRIDGE_URL and LLM_TRANSPORT empty. Those
    // are these facts. The owner's requirement is that the default is NEITHER until the
    // operator chooses; a key that is merely present is not a choice.
    const d = decideLlmTransport({ setting: '', apiKeyConfigured: true, runnerConfigured: false });

    expect(d.status).toBe('misconfigured');
    expect(d).not.toHaveProperty('transport');
    if (d.status !== 'misconfigured') return;
    expect(d.problem).toBe('not_chosen');
    // ...and the operator is told what happened and what to set, not left guessing.
    expect(d.message).toMatch(/configured but none is chosen/);
    expect(d.message).toContain('ANTHROPIC_API_KEY is set');
    expect(d.message).toContain('Set LLM_TRANSPORT to `api-key`');
    expect(d.message).toMatch(/never used on its own/);
  });

  it('the same for a runner URL that is merely present', () => {
    const d = decideLlmTransport({ setting: undefined, apiKeyConfigured: false, runnerConfigured: true });
    expect(d).toMatchObject({ status: 'misconfigured', problem: 'not_chosen' });
    if (d.status === 'misconfigured') {
      expect(d.message).toContain('CLAUDE_BRIDGE_URL is set');
      expect(d.message).toContain('Set LLM_TRANSPORT to `runner`');
    }
  });

  it('NO combination with LLM_TRANSPORT unset ever selects a transport', () => {
    for (const setting of [undefined, '', '  ']) {
      for (const key of [true, false]) {
        for (const runner of [true, false]) {
          const d = decideLlmTransport({ setting, apiKeyConfigured: key, runnerConfigured: runner });
          expect(d.status, `unset + key=${key} runner=${runner} selected a transport`).not.toBe('selected');
        }
      }
    }
  });

  it('both configured and nothing chosen is NEVER resolved to a transport', () => {
    // The row this whole file exists for, stated on its own so it cannot be lost in
    // a table edit: neither `api-key` (the 0.2.1 agent's preference) nor `runner` (the
    // 0.2.1 verifier's).
    const d = decideLlmTransport({ setting: undefined, apiKeyConfigured: true, runnerConfigured: true });
    expect(d.status).toBe('misconfigured');
    expect(d).not.toHaveProperty('transport');
    if (d.status === 'misconfigured') {
      expect(d.message).toContain('LLM_TRANSPORT');
      expect(d.message).toMatch(/api-key/);
      expect(d.message).toMatch(/runner/);
    }
  });

  it('an explicit choice never falls back to the OTHER transport when its own is missing', () => {
    // `LLM_TRANSPORT=runner` with only a key configured must not quietly bill the key,
    // and the reverse.
    for (const [setting, key, runner] of [['runner', true, false], ['api-key', false, true]] as const) {
      const d = decideLlmTransport({ setting, apiKeyConfigured: key, runnerConfigured: runner });
      expect(d.status, `${setting} fell back to the other transport`).toBe('misconfigured');
      if (d.status === 'misconfigured') expect(d.message).toMatch(/not used as a fallback/);
    }
  });

  it.each([['', 'empty'], ['   ', 'spaces'], ['\t\n', 'whitespace']])(
    'an %s-looking setting (%s) is the same as unset — compose renders an unset variable as ""',
    (setting) => {
      expect(decideLlmTransport({ setting, apiKeyConfigured: true, runnerConfigured: false }))
        .toMatchObject({ status: 'misconfigured', problem: 'not_chosen' });
      expect(decideLlmTransport({ setting, apiKeyConfigured: false, runnerConfigured: false }))
        .toEqual({ status: 'none' });
    },
  );

  it.each(['bridge', 'API-KEY', 'Runner', 'apikey', 'api_key', 'both', 'auto', 'true', '1'])(
    'an unrecognised setting (%s) selects NOTHING, whatever is configured',
    (setting) => {
      for (const key of [true, false]) {
        for (const runner of [true, false]) {
          const d = decideLlmTransport({ setting, apiKeyConfigured: key, runnerConfigured: runner });
          expect(d.status).toBe('misconfigured');
          if (d.status === 'misconfigured') expect(d.problem).toBe('unknown_setting');
        }
      }
    },
  );

  it('an unrecognised setting is not echoed back — it may be a credential pasted into the wrong variable', () => {
    const pasted = 'changeme-pasted-into-the-wrong-variable';
    const d = decideLlmTransport({ setting: pasted, apiKeyConfigured: false, runnerConfigured: false });
    expect(d.status).toBe('misconfigured');
    expect(JSON.stringify(d)).not.toContain(pasted);
  });

  it('the two transport names are the whole vocabulary', () => {
    expect([...LLM_TRANSPORTS]).toEqual(['api-key', 'runner']);
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 2. What the operator is told
// ═══════════════════════════════════════════════════════════════════════════════

describe('llmTransportSkip — the stage pre-flight', () => {
  it('nothing configured (the shipped default): a `no_llm_api_key` skip naming BOTH routes', () => {
    configure({});
    const skip = llmTransportSkip('LLM triage');
    expect(skip?.skipReason).toBe('no_llm_api_key');
    expect(skip?.skipHint).toContain('ANTHROPIC_API_KEY');
    expect(skip?.skipHint).toContain('llm-runner');
    expect(skip?.skipHint).toContain('CLAUDE_BRIDGE_URL');
    expect(skip?.skipHint).toContain('LLM triage');
    expect(skip?.skipHint).toContain('docs/AI-TRANSPORTS.md');
  });

  it('exactly one configured but NOT chosen: a skip that names the setting (F1)', () => {
    // Through the first 0.2.2 draft these two returned null (the transport was used).
    configure({ key: true });
    expect(llmTransportSkip('x')).toMatchObject({ skipReason: 'llm_transport_misconfigured' });
    expect(llmTransportSkip('x')?.skipHint).toMatch(/configured but none is chosen/);
    expect(llmTransportSkip('x')?.skipHint).toContain('Set LLM_TRANSPORT to `api-key`');
    configure({ runner: true });
    expect(llmTransportSkip('x')).toMatchObject({ skipReason: 'llm_transport_misconfigured' });
    expect(llmTransportSkip('x')?.skipHint).toContain('Set LLM_TRANSPORT to `runner`');
  });

  it('exactly one configured AND chosen: no skip', () => {
    configure({ key: true, setting: 'api-key' });
    expect(llmTransportSkip('x')).toBeNull();
    configure({ runner: true, setting: 'runner' });
    expect(llmTransportSkip('x')).toBeNull();
  });

  it('both configured, nothing chosen: `llm_transport_misconfigured`, and it says what to set', () => {
    configure({ key: true, runner: true });
    const skip = llmTransportSkip('LLM triage');
    expect(skip?.skipReason).toBe('llm_transport_misconfigured');
    expect(skip?.skipHint).toContain('LLM_TRANSPORT');
    expect(skip?.skipHint).toMatch(/`api-key` or `runner`/);
  });

  it('both configured WITH a choice: no skip, either way', () => {
    configure({ key: true, runner: true, setting: 'api-key' });
    expect(llmTransportSkip('x')).toBeNull();
    configure({ key: true, runner: true, setting: 'runner' });
    expect(llmTransportSkip('x')).toBeNull();
  });

  it('a choice that names an unconfigured transport: `llm_transport_misconfigured`', () => {
    configure({ key: true, setting: 'runner' });
    expect(llmTransportSkip('x')?.skipReason).toBe('llm_transport_misconfigured');
    configure({ runner: true, setting: 'api-key' });
    expect(llmTransportSkip('x')?.skipReason).toBe('llm_transport_misconfigured');
  });

  it('no hint ever contains the configured key', () => {
    for (const c of [{ key: true }, { key: true, runner: true }, { key: true, setting: 'runner' }, { key: true, setting: 'nonsense' }]) {
      configure(c);
      expect(JSON.stringify(llmTransportSkip('x') ?? {})).not.toContain(FIXTURE_KEY);
      expect(llmNoTransportHint('x')).not.toContain(FIXTURE_KEY);
    }
  });

  it('the runner-configured-but-not-readable hint says to START the runner, not to set a key', () => {
    configure({ runner: true, setting: 'runner' });
    const hint = llmNoTransportHint('LLM triage');
    expect(hint).toContain('CLAUDE_BRIDGE_URL is set');
    expect(hint).toContain('docker compose --profile llm-runner up -d');
    expect(hint).not.toMatch(/Set ANTHROPIC_API_KEY/);
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 3. The call-time answer
// ═══════════════════════════════════════════════════════════════════════════════

describe('resolveLlmTransport — the call-time answer', () => {
  it('nothing configured → null', async () => {
    configure({});
    expect(await resolveLlmTransport()).toBeNull();
  });

  it('a key CHOSEN → api-key; a usable runner CHOSEN → runner', async () => {
    configure({ key: true, setting: 'api-key' });
    expect(await resolveLlmTransport()).toBe('api-key');
    configure({ runner: true, setting: 'runner', secrets: true });
    expect(await resolveLlmTransport()).toBe('runner');
  });

  it('F1 — only a key present, nothing chosen → THROWS not_chosen; it is never returned as the transport', async () => {
    configure({ key: true });
    await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen', name: 'LlmTransportConfigError' });
  });

  it('F1 — only a runner present (URL set, or secrets readable), nothing chosen → THROWS not_chosen', async () => {
    configure({ runner: true, secrets: true });
    await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen' });
    configure({ runner: true, secrets: false });
    await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen' });
    configure({ runner: false, secrets: true });
    await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen' });
  });

  it('both configured, nothing chosen → THROWS, with the runner up or down', async () => {
    for (const secrets of [true, false]) {
      configure({ key: true, runner: true, secrets });
      await expect(resolveLlmTransport()).rejects.toBeInstanceOf(LlmTransportConfigError);
      await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen', name: 'LlmTransportConfigError' });
    }
  });

  it('runner chosen but its secrets are not readable → null, and NOT the configured key', async () => {
    // The fail-closed case the pure rule cannot see. An operator who chose the runner
    // and has a key lying in the environment must get a skip when the runner is down,
    // never a silent switch to the key.
    configure({ key: true, runner: true, setting: 'runner', secrets: false });
    expect(await resolveLlmTransport()).toBeNull();
    configure({ runner: true, setting: 'runner', secrets: false });
    expect(await resolveLlmTransport()).toBeNull();
  });

  it('api-key chosen with a usable runner also present → api-key', async () => {
    configure({ key: true, runner: true, setting: 'api-key', secrets: true });
    expect(await resolveLlmTransport()).toBe('api-key');
  });

  it('a usable runner whose URL variable is unset still counts as configured, and still needs choosing', async () => {
    configure({ key: true, runner: false, secrets: true });
    await expect(resolveLlmTransport()).rejects.toMatchObject({ problem: 'not_chosen' });
  });
});

// ═══════════════════════════════════════════════════════════════════════════════
// 4. The two real callers obey it — and agree
// ═══════════════════════════════════════════════════════════════════════════════

describe('llm-agent obeys the rule (llm-verifier: see "0.2.2" in llm-verifier.test.ts)', () => {
  async function callAgent(): Promise<{ threw?: Error; stopReason?: string }> {
    const { runBoundedAgent } = await import('./llm-agent.js');
    try {
      const r = await runBoundedAgent({
        systemPrompt: 's', userPrompt: 'u', targetDir: tmpdir(), model: 'claude-haiku-test',
        maxIterations: 1,
      });
      return { stopReason: r.stopReason };
    } catch (e) {
      return { threw: e as Error };
    }
  }

  it('both configured, nothing chosen: the agent reaches NO model on EITHER transport', async () => {
    configure({ key: true, runner: true, secrets: true });

    const agent = await callAgent();

    expect(agent.threw?.name).toBe('LlmTransportConfigError');
    expect(apiCalls, 'the agent used the API transport without being told to').toEqual([]);
    expect(runnerCalls, 'the agent used the runner without being told to').toEqual([]);
  });

  it('LLM_TRANSPORT=runner with both configured: the runner is used, the API is not touched', async () => {
    configure({ key: true, runner: true, setting: 'runner', secrets: true });

    const agent = await callAgent();

    expect(agent.threw).toBeUndefined();
    expect(runnerCalls).toHaveLength(1);
    expect(apiCalls).toEqual([]);
  });

  it('LLM_TRANSPORT=api-key with both configured: the API is used, the runner is not touched', async () => {
    configure({ key: true, runner: true, setting: 'api-key', secrets: true });

    const agent = await callAgent();

    expect(agent.threw).toBeUndefined();
    expect(apiCalls.length).toBeGreaterThanOrEqual(1);
    expect(apiCalls.every((u) => u.startsWith('https://api.anthropic.com/'))).toBe(true);
    expect(runnerCalls).toEqual([]);
  });

  it('runner chosen but down, API transport also configured: NO fallback to it', async () => {
    configure({ key: true, runner: true, setting: 'runner', secrets: false });

    const agent = await callAgent();

    expect(agent.threw?.name).toBe('NoApiKeyError');
    expect(apiCalls, 'the agent fell back to the API transport while the runner was the chosen one').toEqual([]);
    expect(runnerCalls).toEqual([]);
  });

  it('F1 — a key present and nothing chosen: the agent reaches NO model', async () => {
    // The shell-export case against the real caller. In the first 0.2.2 draft this
    // configuration sent the request to api.anthropic.com.
    configure({ key: true });

    const agent = await callAgent();

    expect(agent.threw?.name).toBe('LlmTransportConfigError');
    expect(apiCalls, 'the agent used a key nobody chose').toEqual([]);
    expect(runnerCalls).toEqual([]);
  });

  it('nothing configured: nothing is transmitted', async () => {
    configure({});
    expect((await callAgent()).threw?.name).toBe('NoApiKeyError');
    expect(apiCalls).toEqual([]);
    expect(runnerCalls).toEqual([]);
  });

  it('no production file chooses a transport by itself any more', () => {
    // The static half. A third caller that re-implements "key first" or "bridge first"
    // would bring the disagreement back; the only file allowed to consult
    // `bridgeConfigured()` to CHOOSE a transport is llm-transport.ts.
    const dir = __dirname;
    for (const file of ['llm-agent.ts', 'llm-verifier.ts', 'llm-triage.ts', 'llm-patch.ts', 'llm-vuln-scan.ts', 'llm-threatmodel.ts']) {
      const code = readFileSync(path.join(dir, file), 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .split('\n').filter((l) => !/^\s*\/\//.test(l)).join('\n');
      expect(code, `${file} calls bridgeConfigured() itself`).not.toMatch(/bridgeConfigured\s*\(/);
    }
    for (const file of ['llm-agent.ts', 'llm-verifier.ts']) {
      expect(readFileSync(path.join(dir, file), 'utf8'), `${file} does not use the shared rule`)
        .toMatch(/await resolveLlmTransport\(\)/);
    }
  });
});
