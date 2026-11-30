import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * REQ-SB-SEC-028 — Playwright's `skipHint` quotes the browser's own launch and
 * runner text, and that text names the target URL and, through execFile's
 * rejection, the command line. It was cut and interpolated raw
 * (playwright.ts `playwrightRunGap` and `runSmokeTests`), so a credential in either
 * reached every sink of `skipHint`. It is now scrubbed where the hint is built.
 *
 * SYNTHETIC values, marked as such.
 */

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const exec = vi.hoisted(() => ({ reject: null as null | Record<string, unknown>, stdout: '' }));
vi.mock('./argv-exec.js', async (orig) => ({
  ...(await orig<typeof import('./argv-exec.js')>()),
  execArgv: vi.fn(async () => {
    if (exec.reject) throw Object.assign(new Error(String(exec.reject.message)), exec.reject);
    return { stdout: exec.stdout, stderr: '' };
  }),
}));

const ORDINARY_PASSWORD = 'plainEXAMPLEpass9';
const USERINFO_URL = 'https://user:secret@host';
const ZAP_ARGV_LINE = 'Command failed: /zap/zap.sh -cmd -quickurl https://host/ '
  + `-config formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`;

function expectNoCredential(text: string | undefined): void {
  expect(text, 'no hint was built — the arm would be vacuous').toBeTruthy();
  expect(text).not.toContain(ORDINARY_PASSWORD);
  expect(text).not.toContain('user:secret@');
}

beforeEach(() => { exec.reject = null; exec.stdout = ''; });

describe('playwrightRunGap — the runner text it quotes is scrubbed', () => {
  it('a browser launch failure naming a credentialed URL', async () => {
    const { playwrightRunGap } = await import('./playwright.js');
    const gap = playwrightRunGap(`browserType.launch: Failed to launch the browser process for ${USERINFO_URL}/login\n`);
    expect(gap?.skipReason).toBe('tool_not_installed');
    expectNoCredential(gap?.skipHint);
    expect(gap?.skipHint).toContain('https://[REDACTED]@host/login');
  });

  it('a top-level report error carrying an exec argv', async () => {
    const { playwrightRunGap } = await import('./playwright.js');
    const report = JSON.stringify({ errors: [{ message: `${ZAP_ARGV_LINE}\nat global-setup.ts:3` }], stats: { expected: 0 } });
    const gap = playwrightRunGap(report);
    expect(gap?.skipReason).toBe('analysis_incomplete');
    expectNoCredential(gap?.skipHint);
    expect(gap?.skipHint).toContain('[argv dropped');
  });

  it('runner output with no JSON report, quoted from its tail', async () => {
    const { playwrightRunGap } = await import('./playwright.js');
    const gap = playwrightRunGap(`Error: global setup could not log in to ${USERINFO_URL}/\n`);
    expect(gap?.skipReason).toBe('analysis_incomplete');
    expectNoCredential(gap?.skipHint);
  });

  it('an unreachable registry, quoted from the output tail', async () => {
    const { playwrightRunGap } = await import('./playwright.js');
    const gap = playwrightRunGap(`npm error code ECONNREFUSED\nnpm error request to ${USERINFO_URL}/playwright failed\n`);
    expect(gap?.skipReason).toBe('tool_unavailable_offline');
    expectNoCredential(gap?.skipHint);
  });
});

describe('runSmokeTests — the launch text it quotes is scrubbed', () => {
  it('a launchError naming a credentialed URL', async () => {
    const { runSmokeTests } = await import('./playwright.js');
    exec.stdout = JSON.stringify({ launchError: `browserType.launch: Executable doesn't exist (proxy ${USERINFO_URL}:3128)` });
    const r = await runSmokeTests('https://host/', Date.now());
    expect(r.skipReason).toBe('tool_not_installed');
    expectNoCredential(r.skipHint);
  });

  it('an exec rejection whose message is the command line', async () => {
    const { runSmokeTests } = await import('./playwright.js');
    exec.reject = { message: `${ZAP_ARGV_LINE}\nbrowserType.launch: Executable doesn't exist`, stdout: '', stderr: '' };
    const r = await runSmokeTests('https://host/', Date.now());
    expect(r.skipReason).toBe('tool_not_installed');
    expectNoCredential(r.skipHint);
    expect(r.skipHint).toContain('[argv dropped');
  });

  it('no result at all: the quoted output tail', async () => {
    const { runSmokeTests } = await import('./playwright.js');
    exec.reject = { message: 'node exited 1', stdout: '', stderr: `TypeError: fetch failed for ${USERINFO_URL}/` };
    const r = await runSmokeTests('https://host/', Date.now());
    expect(r.skipReason).toBe('analysis_incomplete');
    expectNoCredential(r.skipHint);
  });
});
