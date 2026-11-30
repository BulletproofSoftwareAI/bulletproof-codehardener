import { describe, it, expect, beforeAll } from 'vitest';
import { runTool } from './run-tool.js';

/**
 * REQ-SB-078 — `runTool()`'s three-way classifier, exercised against REAL
 * subprocesses.
 *
 * Deliberately not mocked. The defect being fixed is that a crashed tool and a
 * clean tool were the same observable event, and the thing that made them the
 * same was the SHELL — `2>/dev/null` and `|| true`. A test whose subprocess is a
 * stub cannot show that the shell is gone; it can only show that a mock returned
 * what it was told to. `node -e` is used as the tool because it is already a
 * hard dependency of this suite and its exit codes and streams are controllable
 * to the byte.
 */

const NODE = process.execPath;
const BOUNDS = { maxBuffer: 1024 * 1024, timeout: 15_000 };

describe('runTool — outcome: findings', () => {
  it('exit 0 with output is `findings`', async () => {
    const run = await runTool('test-any', NODE, ['-e', 'process.stdout.write("[{\\"id\\":1}]")'], BOUNDS);

    expect(run.outcome).toBe('findings');
    expect(run.success).toBe(true);
    expect(run.code).toBe(0);
    expect(run.stdout).toBe('[{"id":1}]');
  });

  it('a DECLARED non-zero exit with parseable output is `findings`, not a crash', async () => {
    // This is the whole point of declaring exit codes: pa11y exits 2 when it
    // FINDS issues and gitleaks exits 1 when it finds secrets. Without the
    // declaration both read as failures; with `|| true` both read as clean.
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.stdout.write("[1,2]"); process.exit(2)'],
      { ...BOUNDS, findingsExitCodes: [2], parse: (out) => (JSON.parse(out) as unknown[]).length },
    );

    expect(run.outcome).toBe('findings');
    expect(run.success).toBe(true);
    expect(run.code).toBe(2);
    expect(run.entries).toBe(2);
  });
});

describe('runTool — outcome: clean', () => {
  it('exit 0 with no output is `clean`', async () => {
    const run = await runTool('test-any', NODE, ['-e', ''], BOUNDS);

    expect(run.outcome).toBe('clean');
    expect(run.success).toBe(true);
    expect(run.code).toBe(0);
  });

  it('exit 0 with a well-formed EMPTY result set is `clean`, not `findings`', async () => {
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.stdout.write("[]")'],
      { ...BOUNDS, parse: (out) => (JSON.parse(out) as unknown[]).length },
    );

    expect(run.outcome).toBe('clean');
    expect(run.entries).toBe(0);
  });

  it('a declared findings-exit whose findings go to a FILE stays `clean`', async () => {
    // The `zap -J` / `axe --save` shape: a declared findings-exit with nothing on
    // stdout, because the report was written to disk and the caller reads it back
    // itself with its own absent/empty/unparseable outcomes. Neither `parse` nor
    // `alwaysEmitsOutput` is set, so the caller has NOT declared stdout to be the
    // findings channel and the ADV-G1 contradiction check must not apply. Failing
    // this shape would invent a defect rather than fix one.
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.exit(1)'],
      { ...BOUNDS, findingsExitCodes: [1] },
    );

    expect(run.outcome).toBe('clean');
    expect(run.success).toBe(true);
  });
});

describe('runTool — outcome: failure', () => {
  it('an UNDECLARED non-zero exit is a failure and carries stderr into `error`', async () => {
    // `2>/dev/null` used to destroy this string and `|| true` used to destroy
    // the 3. Both are now in the result.
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.stderr.write("could not load ruleset"); process.exit(3)'],
      BOUNDS,
    );

    expect(run.outcome).toBe('failure');
    expect(run.success).toBe(false);
    expect(run.failureReason).toBe('nonzero_exit');
    expect(run.code).toBe(3);
    expect(run.error).toContain('could not load ruleset');
  });

  it('a declared code does not launder an UNdeclared one', async () => {
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.exit(3)'],
      { ...BOUNDS, findingsExitCodes: [1, 2] },
    );

    expect(run.outcome).toBe('failure');
    expect(run.failureReason).toBe('nonzero_exit');
  });

  it('unparseable output is a failure, never a silent zero', async () => {
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.stdout.write("Traceback (most recent call last):")'],
      { ...BOUNDS, parse: (out) => (JSON.parse(out) as unknown[]).length },
    );

    expect(run.outcome).toBe('failure');
    expect(run.failureReason).toBe('unparseable_output');
    expect(run.success).toBe(false);
  });

  it('empty output from a tool that ALWAYS emits a frame is a failure', async () => {
    const run = await runTool('test-any', NODE, ['-e', ''], { ...BOUNDS, alwaysEmitsOutput: true });

    expect(run.outcome).toBe('failure');
    expect(run.failureReason).toBe('empty_output');
  });

  /**
   * ADV-G1 — the gate (e) adversarial finding.
   *
   * These two replace a test that asserted the OPPOSITE ("a declared
   * findings-exit-code with zero entries is still `clean`"). The old assertion
   * was not an oversight: the module header specified it and this suite pinned
   * it, so the defect was documented, implemented and green all at once. That is
   * why it survived the original review — nothing disagreed with it.
   */
  it('ADV-G1: a declared findings-exit that parses to ZERO entries is a failure, not clean', async () => {
    // The tool exits 1 to announce a finding and hands back an empty result set.
    // "Clean" is the one thing this cannot honestly mean.
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.stdout.write("[]"); process.exit(1)'],
      { ...BOUNDS, findingsExitCodes: [1], parse: (out) => (JSON.parse(out) as unknown[]).length },
    );

    expect(run.outcome).toBe('failure');
    expect(run.success).toBe(false);
    expect(run.failureReason).toBe('contradictory_exit');
    expect(run.error).toContain('FOUND something');
  });

  it('ADV-G1: a declared findings-exit with EMPTY stdout is a failure when stdout is the findings channel', async () => {
    const run = await runTool('test-any',
      NODE,
      ['-e', 'process.exit(2)'],
      { ...BOUNDS, findingsExitCodes: [2], alwaysEmitsOutput: true },
    );

    expect(run.outcome).toBe('failure');
    expect(run.success).toBe(false);
    expect(run.failureReason).toBe('contradictory_exit');
  });

  it('a tool that cannot be executed at all is a failure, not a clean scan', async () => {
    const run = await runTool('test-any',
      'codehardener-no-such-binary-8f2a',
      ['--version'],
      BOUNDS,
    );

    expect(run.outcome).toBe('failure');
    expect(run.failureReason).toBe('exec_error');
    expect(run.code).toBeNull();
    expect(run.error).toMatch(/ENOENT|could not be executed/);
  });
});

describe('runTool — D5: a timeout is not a clean exit', () => {
  // ONE hanging subprocess, asserted three ways. `claude-bridge.security.test.ts`
  // runs alongside this file, spawns real bridge servers, and carries wall-clock
  // deadline assertions — so a test file that leaves several processes hanging
  // for their SIGTERM is buying a flake in someone else's suite. The parser is
  // supplied here so the "never consulted" assertion is made against a run that
  // actually had one.
  let timedOut: Awaited<ReturnType<typeof runTool>>;

  beforeAll(async () => {
    timedOut = await runTool('test-any',
      NODE,
      ['-e', 'setTimeout(() => {}, 30000)'],
      { maxBuffer: 1024 * 1024, timeout: 250, parse: () => 0 },
    );
  });

  it('a tool killed at the wall clock its call site passed reports `timed_out`', () => {
    // Node reports this kill as `code: null, killed: true, signal: 'SIGTERM'`.
    // Before the `ExecResult` widening none of the three was representable, so
    // a timed-out scanner arrived with no code at all — indistinguishable from a
    // clean exit, and reported as `success: true` with zero findings.
    expect(timedOut.outcome).toBe('failure');
    expect(timedOut.success).toBe(false);
    expect(timedOut.failureReason).toBe('timed_out');
    expect(timedOut.killed).toBe(true);
    expect(timedOut.code).toBeNull();
  });

  it('the timeout failure reports the ELAPSED time, so the overrun is attributable', () => {
    expect(timedOut.durationMs).toBeGreaterThan(0);
    expect(timedOut.durationMs).toBeLessThan(30_000);
    expect(timedOut.error).toContain('250ms wall clock');
    expect(timedOut.error).toContain('A killed scan is not a clean scan');
  });

  it('a timed-out run never reports zero findings as a success', () => {
    // The parser is never consulted: there is nothing to parse and reaching it
    // would produce exactly the `clean`/zero-findings verdict D5 forbids.
    expect(timedOut.entries).toBeUndefined();
    expect(timedOut.success).toBe(false);
  });
});
