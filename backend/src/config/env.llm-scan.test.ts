/**
 * Boot-time parsing of LLM_SCAN_MAX_FOCUS_AREAS.
 *
 * The setting caps how many focus areas llm-vuln-scan reviews. Below 1 it reviews none: every
 * focus area is left out and the stage does no work. It was `z.coerce.number().default(8)`, so `0`
 * and `-1` were accepted. Like SAML_CLOCK_SKEW_MS (env.saml.test.ts), an out-of-range value is
 * refused at boot rather than clamped. Measured by importing the REAL env.ts with `process.env`
 * set and `process.exit` stubbed to throw, as env.saml.test.ts does.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const KEY = 'LLM_SCAN_MAX_FOCUS_AREAS';

class ProcessExitCalled extends Error {
  constructor(public code: number | undefined) {
    super(`process.exit(${String(code)})`);
  }
}

let saved: string | undefined;

beforeEach(() => {
  saved = process.env[KEY];
  delete process.env[KEY];
  // Keep the production placeholder-secret guard out of play.
  process.env.NODE_ENV = 'test';
  vi.resetModules();
});

afterEach(() => {
  if (saved === undefined) delete process.env[KEY];
  else process.env[KEY] = saved;
  vi.restoreAllMocks();
  vi.resetModules();
});

/** Import the real env module: the module, or the exit code if the schema aborted startup. */
async function loadEnv(): Promise<
  { ok: true; mod: typeof import('./env.js') } | { ok: false; code: number | undefined }
> {
  const exitSpy = vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    throw new ProcessExitCalled(code);
  }) as never);
  // env.ts prints the formatted zod error before exiting; keep it off the report.
  const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
  try {
    const mod = await import('./env.js');
    return { ok: true, mod };
  } catch (error) {
    if (error instanceof ProcessExitCalled) return { ok: false, code: error.code };
    throw error;
  } finally {
    exitSpy.mockRestore();
    errSpy.mockRestore();
  }
}

describe('LLM_SCAN_MAX_FOCUS_AREAS', () => {
  it('defaults to 8', async () => {
    const result = await loadEnv();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.mod.env.LLM_SCAN_MAX_FOCUS_AREAS).toBe(8);
  });

  it('accepts 1', async () => {
    process.env[KEY] = '1';
    const result = await loadEnv();
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.mod.env.LLM_SCAN_MAX_FOCUS_AREAS).toBe(1);
  });

  it('REJECTS 0 at boot: a cap of 0 reviews no code', async () => {
    process.env[KEY] = '0';
    const result = await loadEnv();
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.code).toBe(1);
  });

  it('rejects a negative value', async () => {
    process.env[KEY] = '-1';
    const result = await loadEnv();
    expect(result.ok).toBe(false);
  });
});
