/**
 * 0.2.2 — `LLM_TRANSPORT` and `CLAUDE_BRIDGE_URL` as the compose file delivers them.
 *
 * docker-compose.yml passes all three transport settings with a default-empty
 * substitution (`${LLM_TRANSPORT:-}`), so on an install that configured nothing the
 * process receives each of them as the EMPTY STRING, not as an unset variable. Two
 * consequences are pinned here against the real env.ts:
 *
 *   1. empty means "not set". A default install must boot, and must read as having
 *      no transport at all (not as a malformed URL or an unknown transport name);
 *   2. a value that is neither `api-key` nor `runner` refuses to boot. A typo in the
 *      one setting that decides where source code is sent must not be read as "unset"
 *      and silently hand the choice back to auto-detection.
 *
 * The real env.ts is booted per case, as in env.empty-secret.test.ts.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const KEYS = ['NODE_ENV', 'LLM_TRANSPORT', 'CLAUDE_BRIDGE_URL', 'ANTHROPIC_API_KEY'] as const;
type Key = (typeof KEYS)[number];
let saved: Partial<Record<Key, string | undefined>>;

class ProcessExitCalled extends Error {
  constructor(public code: number | undefined) { super(`process.exit(${String(code)})`); }
}

beforeEach(() => {
  saved = {};
  for (const k of KEYS) { saved[k] = process.env[k]; delete process.env[k]; }
  vi.resetModules();
});

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  vi.restoreAllMocks();
  vi.resetModules();
});

async function boot(values: Partial<Record<Key, string>>) {
  process.env.NODE_ENV = 'test';
  for (const [k, v] of Object.entries(values)) process.env[k] = v;
  const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => { throw new ProcessExitCalled(code); }) as never);
  const errors: string[] = [];
  const errSpy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errors.push(a.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); });
  try {
    const mod = await import('./env.js');
    return { ok: true as const, env: mod.env, llmVerifyEnabled: mod.llmVerifyEnabled };
  } catch (e) {
    if (e instanceof ProcessExitCalled) return { ok: false as const, code: e.code, message: errors.join('\n') };
    throw e;
  } finally {
    exitSpy.mockRestore();
    errSpy.mockRestore();
  }
}

describe('env — the transport settings exactly as a default install delivers them', () => {
  it('all three EMPTY (the shipped compose default): boots, and reads as no transport at all', async () => {
    const r = await boot({ LLM_TRANSPORT: '', CLAUDE_BRIDGE_URL: '', ANTHROPIC_API_KEY: '' });

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.LLM_TRANSPORT).toBeUndefined();
    expect(r.env.CLAUDE_BRIDGE_URL).toBeUndefined();
    expect(Boolean(r.env.ANTHROPIC_API_KEY)).toBe(false);
    expect(r.llmVerifyEnabled).toBe(false);
  });

  it('all three UNSET: the same', async () => {
    const r = await boot({});

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.LLM_TRANSPORT).toBeUndefined();
    expect(r.env.CLAUDE_BRIDGE_URL).toBeUndefined();
    expect(r.llmVerifyEnabled).toBe(false);
  });

  it('there is NO built-in runner address: an unset URL does not default to a host bridge', async () => {
    // Through 0.2.1 the default was http://host.docker.internal:7010, so every install
    // counted as "bridge configured" whether or not anything was listening.
    const r = await boot({});

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(JSON.stringify(r.env)).not.toContain('host.docker.internal');
  });

  it.each(['api-key', 'runner'] as const)('LLM_TRANSPORT=%s is accepted verbatim', async (value) => {
    const r = await boot({ LLM_TRANSPORT: value });

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.LLM_TRANSPORT).toBe(value);
  });

  it('a runner URL is accepted', async () => {
    const r = await boot({ CLAUDE_BRIDGE_URL: 'http://llm-runner:7010' });

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.env.CLAUDE_BRIDGE_URL).toBe('http://llm-runner:7010');
  });
});

describe('env — "enabled" means CHOSEN and configured, never merely present (F1)', () => {
  const FIXTURE = 'changeme-fixture-not-a-key';
  const URL = 'http://llm-runner:7010';

  it('a key alone (the shell-export case) does NOT enable the AI stages', async () => {
    const r = await boot({ ANTHROPIC_API_KEY: FIXTURE, LLM_TRANSPORT: '', CLAUDE_BRIDGE_URL: '' });
    expect(r.ok && r.llmVerifyEnabled).toBe(false);
  });

  it('a runner URL alone does NOT enable them either', async () => {
    const r = await boot({ CLAUDE_BRIDGE_URL: URL });
    expect(r.ok && r.llmVerifyEnabled).toBe(false);
  });

  it('both present and nothing chosen: still not enabled', async () => {
    const r = await boot({ ANTHROPIC_API_KEY: FIXTURE, CLAUDE_BRIDGE_URL: URL });
    expect(r.ok && r.llmVerifyEnabled).toBe(false);
  });

  it('a choice with its transport configured enables them (the non-vacuity control)', async () => {
    const a = await boot({ ANTHROPIC_API_KEY: FIXTURE, LLM_TRANSPORT: 'api-key' });
    expect(a.ok && a.llmVerifyEnabled).toBe(true);
    for (const k of KEYS) delete process.env[k];
    vi.resetModules();
    const b = await boot({ CLAUDE_BRIDGE_URL: URL, LLM_TRANSPORT: 'runner' });
    expect(b.ok && b.llmVerifyEnabled).toBe(true);
  });

  it('a choice whose transport is NOT configured does not enable them, and the other is not borrowed', async () => {
    const a = await boot({ ANTHROPIC_API_KEY: FIXTURE, LLM_TRANSPORT: 'runner' });
    expect(a.ok && a.llmVerifyEnabled).toBe(false);
    for (const k of KEYS) delete process.env[k];
    vi.resetModules();
    const b = await boot({ CLAUDE_BRIDGE_URL: URL, LLM_TRANSPORT: 'api-key' });
    expect(b.ok && b.llmVerifyEnabled).toBe(false);
  });
});

describe('env — a transport setting that cannot be understood refuses to boot', () => {
  it.each(['bridge', 'apikey', 'api_key', 'Runner', 'API-KEY', 'auto', 'both', ' runner'])(
    'LLM_TRANSPORT=%j is NOT read as unset: the process exits 1',
    async (value) => {
      const r = await boot({ LLM_TRANSPORT: value, CLAUDE_BRIDGE_URL: 'http://llm-runner:7010' });

      expect(r.ok, `LLM_TRANSPORT=${JSON.stringify(value)} was accepted`).toBe(false);
      if (r.ok) return;
      expect(r.code).toBe(1);
      expect(r.message).toContain('LLM_TRANSPORT');
    },
  );

  it('a runner URL that is not a URL refuses to boot (empty is the only "not set")', async () => {
    const r = await boot({ CLAUDE_BRIDGE_URL: 'llm-runner:7010/not a url' });

    expect(r.ok).toBe(false);
    if (r.ok) return;
    expect(r.code).toBe(1);
    expect(r.message).toContain('CLAUDE_BRIDGE_URL');
  });
});
