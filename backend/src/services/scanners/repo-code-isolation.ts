/**
 * Whether repository code CAN run for the scan in progress: only in the repo-runner
 * (docs/security/repo-code-isolation.md), never in this process's container.
 *
 * The operator's opt-in (repo-code.ts) says repository code MAY run. This module says
 * whether there is somewhere safe to run it. The pipeline asks the runner for a
 * session before the scanners start (`prepareRepoCodeIsolation`) and ends it after
 * them (`releaseRepoCodeIsolation`). In between the state is `ready`, or
 * `unavailable` with the reason; outside a scan it is `unknown`.
 *
 * FAIL CLOSED. Unless the state is `ready`, repoCodeAllowed() is false: every
 * repository-code scanner skips (`repo_code_isolation_unavailable`, a coverage gap),
 * the tools that would load a repository's config run neutralised as they do without
 * the opt-in, and the chokepoint refuses a gated program. There is no branch that
 * runs the step in the scanner instead.
 *
 * The one exception is the test runner (vitest sets VITEST=true and NODE_ENV=test;
 * the images set NODE_ENV=production): adapter tests drive the gated adapters past
 * the gate with fake tools on the developer's machine. It is decided once, when this
 * module loads, as the chokepoint decides its own test mode.
 */
import type { ScannerResult } from '../../types/index.js';
import { RunnerUnavailable, RUNNER_ADDR_ENV, closeSession, endpointFromEnv, openSession } from '../../repo-runner/client.js';
import { SCAN_TARGET_ROOT } from './scan-target-path.js';
import { clearRepoCodeScratch } from './repo-code-scratch.js';

const TEST_RUNNER = process.env.VITEST === 'true' && process.env.NODE_ENV === 'test';

export type IsolationState =
  | { status: 'unknown' }
  | { status: 'ready'; scanId: string }
  | { status: 'unavailable'; scanId: string; reason: string };

const STATE: { current: IsolationState; enforcedInTests: boolean } = { current: { status: 'unknown' }, enforcedInTests: false };

/** True everywhere but the test runner (where a test can turn it on with `enforceRepoCodeIsolationForTest`). */
export function repoCodeIsolationRequired(): boolean {
  return !TEST_RUNNER || STATE.enforcedInTests;
}

/** Test runner only: make the runner required, as it is in an image. It can only tighten. */
export function enforceRepoCodeIsolationForTest(on: boolean): void {
  if (!TEST_RUNNER) throw new Error('enforceRepoCodeIsolationForTest: only in the test runner');
  STATE.enforcedInTests = on;
  STATE.current = { status: 'unknown' };
}

/** Test runner only: put the state where a test needs it (a ready session, an unavailable runner). */
export function setRepoCodeIsolationStateForTest(state: IsolationState): void {
  if (!TEST_RUNNER) throw new Error('setRepoCodeIsolationStateForTest: only in the test runner');
  STATE.current = state;
}

export function repoCodeIsolationState(): IsolationState {
  return STATE.current;
}

/** Repository code has somewhere to run: the runner holds a session for the scan in progress. */
export function repoCodeIsolationReady(): boolean {
  return !repoCodeIsolationRequired() || STATE.current.status === 'ready';
}

/** The scan id of the ready session (what the chokepoint sends the step to), or null. */
export function repoCodeSessionId(): string | null {
  return STATE.current.status === 'ready' ? STATE.current.scanId : null;
}

/** A scan id as the runner accepts a session id. */
export const sessionIdOf = (scanId: string): string => scanId.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 100);

/**
 * Ask the runner for this scan's session and send it the target. Never throws: on any
 * failure the state is `unavailable` with a sentence for the operator.
 */
export async function prepareRepoCodeIsolation(scanId: string, env: NodeJS.ProcessEnv = process.env): Promise<IsolationState> {
  // A scan starts with no scratch claims: an earlier scan's directories are never sent or accepted for this one.
  clearRepoCodeScratch();
  if (!repoCodeIsolationRequired()) return STATE.current;
  try {
    await openSession(endpointFromEnv(env), sessionIdOf(scanId), SCAN_TARGET_ROOT);
    STATE.current = { status: 'ready', scanId };
  } catch (e) {
    const reason = e instanceof RunnerUnavailable ? e.reason : `the repo-runner could not be used (${e instanceof Error ? e.message : String(e)})`;
    STATE.current = { status: 'unavailable', scanId, reason };
  }
  return STATE.current;
}

/** End the scan's session (the runner kills its processes and empties its workspace). Never throws. */
export async function releaseRepoCodeIsolation(scanId: string, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const was = STATE.current;
  STATE.current = { status: 'unknown' };
  clearRepoCodeScratch();
  if (was.status !== 'ready' || was.scanId !== scanId) return;
  try { await closeSession(endpointFromEnv(env), sessionIdOf(scanId)); } catch { /* the runner's idle limit ends it */ }
}

export const REPO_CODE_ISOLATION_SKIP_TEXT = 'skipped: repository code runs only in the repo-runner, which is not available';

/** The loud skip of a repository-code scanner when the opt-in is set but the runner cannot be used. */
export function repoCodeIsolationSkip(scanner: string, what: string, startTime: number): ScannerResult {
  const s = STATE.current;
  const reason = s.status === 'unavailable' ? s.reason : 'no repo-runner session was opened for this scan';
  return {
    scanner,
    success: true,
    skipped: true,
    skipReason: 'repo_code_isolation_unavailable',
    skipHint:
      `${REPO_CODE_ISOLATION_SKIP_TEXT}: ${reason}. This scanner runs ${what}; that never runs inside the scanner container. `
      + `Start the runner with \`docker compose --profile repo-code up -d\` (docker-compose.yml; ${RUNNER_ADDR_ENV} must name it) and scan again. `
      + 'docker-compose.prod.yml and the Helm chart have no runner in this release (docs/security/repo-code-isolation.md).',
    findings: [],
    duration: Date.now() - startTime,
    rawOutput: `${scanner} NOT RUN: ${REPO_CODE_ISOLATION_SKIP_TEXT}: ${reason}`,
  };
}
