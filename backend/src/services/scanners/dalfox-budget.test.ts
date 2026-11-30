/**
 * dalfox's budget with REAL processes: a fake `dalfox` on PATH that hangs. The
 * whole run must end inside the budget, errored, never covered. A short budget
 * stands in for the real 180 s one (DALFOX_BUDGET_MS).
 *
 * dalfox 3 makes one run per scan (dalfox 2's `--skip-headless` retry is gone
 * with its headless engine), so the budget is that run's timeout. Upper bounds
 * carry `slack()` (tests/helpers/timing.ts); the failure they catch is the fake
 * binary's `sleep 60` running on, far above it.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { readFileSync, writeFileSync, mkdtempSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import type { ScanJobData } from '../queue/scan.queue.js';
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { TOOL_ENV_TEST_PASS } from './tool-env.js';
import { slack, testTimeout } from '../../../tests/helpers/timing.js';
import { __testOnly } from './spawn/chokepoint.js';

const FAKE_VARS = ['FAKE_DALFOX_LOG', 'FAKE_DALFOX_TRAP_TERM'];

const job = { scanId: 's', projectId: 'p', userId: 'u', profile: 'standard', branch: 'main', scanners: [], targetUrl: 'http://127.0.0.1:8099/?q=1' } as unknown as ScanJobData;

let saved: { path?: string; log?: string; trap?: string };
let dir: string;
beforeAll(() => {
  // The fake dalfox reads these; a tool gets only the allow-listed environment.
  for (const k of FAKE_VARS) TOOL_ENV_TEST_PASS.add(k);
  saved = { path: process.env.PATH, log: process.env.FAKE_DALFOX_LOG, trap: process.env.FAKE_DALFOX_TRAP_TERM };
  dir = mkdtempSync(path.join(tmpdir(), 'dalfox-budget-'));
  // Logs the call, then hangs without writing a report.
  writeFileSync(path.join(dir, 'dalfox'), [
    '#!/bin/sh',
    '[ "$1" = warm ] && exit 0',
    'echo "call $1" >> "$FAKE_DALFOX_LOG"',
    // FAKE_DALFOX_TRAP_TERM: ignore SIGTERM (inherited across exec).
    '[ -n "$FAKE_DALFOX_TRAP_TERM" ] && trap "" TERM',
    'exec sleep 60',
    '',
  ].join('\n'));
  chmodSync(path.join(dir, 'dalfox'), 0o755);
  // One warm-up run: the first exec of a freshly written script can take a second or more
  // (measured 0.75-1.6 s on macOS, which checks a new executable), and that came out of the
  // short budget.
  execFileSync(path.join(dir, 'dalfox'), ['warm'], { stdio: 'ignore', timeout: 30000, env: { PATH: '/usr/bin:/bin' } });
  process.env.PATH = `${dir}:${saved.path}`;
  __testOnly.trustTestDir(dir); // fixture dir: exempt from the chokepoint's writable-root rule
});
afterAll(() => {
  for (const k of FAKE_VARS) TOOL_ENV_TEST_PASS.delete(k);
  for (const [k, v] of [['PATH', saved.path], ['FAKE_DALFOX_LOG', saved.log], ['FAKE_DALFOX_TRAP_TERM', saved.trap]] as const) {
    if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
});

const classify = (r: Awaited<ReturnType<typeof import('./dalfox.js')['runDalfox']>>) => {
  const g = applyNonVacuityGate(r);
  return classifyScannerEntry({ scanner: g.scanner, success: g.success, skipped: g.skipped, skipReason: g.skipReason, error: g.error } as never).classification;
};

describe('dalfox budget (real fake binary that hangs)', () => {
  it('a hanging run is stopped at the budget: one call, errored, inside the budget', async () => {
    process.env.FAKE_DALFOX_LOG = path.join(dir, 'calls-1.log');
    const { runDalfoxWithBudget } = await import('./dalfox.js');
    const t0 = Date.now();
    const r = await runDalfoxWithBudget(job, { budgetMs: 3000 });
    const took = Date.now() - t0;
    expect(readFileSync(process.env.FAKE_DALFOX_LOG, 'utf8')).toBe('call scan\n');
    expect(took).toBeLessThan(3000 + slack(1500));
    expect(r.success).toBe(false);
    expect(r.error).toContain('3000ms budget');
    expect(classify(r)).toBe('errored');
  }, testTimeout(20000));

  it('a run that ignores SIGTERM gets SIGKILL after the grace period: errored inside budget + grace', async () => {
    process.env.FAKE_DALFOX_LOG = path.join(dir, 'calls-2.log');
    process.env.FAKE_DALFOX_TRAP_TERM = '1';
    try {
      const { runDalfoxWithBudget } = await import('./dalfox.js');
      const { DEFAULT_KILL_GRACE_MS } = await import('./argv-exec.js');
      const t0 = Date.now();
      const r = await runDalfoxWithBudget(job, { budgetMs: 3000 });
      const took = Date.now() - t0;
      expect(readFileSync(process.env.FAKE_DALFOX_LOG, 'utf8')).toBe('call scan\n');
      expect(took).toBeGreaterThanOrEqual(3000 + DEFAULT_KILL_GRACE_MS - 200);
      expect(took).toBeLessThan(3000 + DEFAULT_KILL_GRACE_MS + slack(1500));
      expect(r.success).toBe(false);
      expect(r.error).toContain('SIGKILL');
      expect(classify(r)).toBe('errored');
    } finally {
      delete process.env.FAKE_DALFOX_TRAP_TERM;
    }
  }, testTimeout(25000));
});
