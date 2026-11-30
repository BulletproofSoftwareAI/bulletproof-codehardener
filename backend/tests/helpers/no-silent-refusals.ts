/**
 * vitest setup file: a start the spawn chokepoint REFUSED during a test fails
 * that test, unless the test took the refusal itself (`takeRefusals()`).
 *
 * In production a refusal becomes the scanner's tool_error (pipeline.ts
 * applyRefusals), even when the adapter catches the error and carries on. In
 * a test that calls the adapter directly nothing would notice such a caught
 * refusal, so a change that makes an adapter attempt a refused start (a git
 * hook path, a tar compress program, an interpreter on a repository file)
 * would pass. This hook makes it fail.
 *
 * It reads the chokepoint's refusal record through its process-wide key, and
 * deliberately does NOT import the chokepoint: a setup file's imports load
 * before a test file's `vi.mock('child_process')`, and the chokepoint must see
 * the mock.
 */
import { afterEach } from 'vitest';

const KEY = Symbol.for('codehardener.chokepoint.refusals');

afterEach(() => {
  const record = (globalThis as Record<symbol, unknown>)[KEY] as Array<{ adapter: string; program: string; reason: string }> | undefined;
  if (!record || record.length === 0) return;
  const left = record.splice(0, record.length);
  throw new Error(
    `the spawn chokepoint refused ${left.length} start(s) the test did not take (takeRefusals): `
    + left.slice(0, 3).map((r) => `${r.adapter}: ${r.program}: ${r.reason}`).join(' | '),
  );
});
