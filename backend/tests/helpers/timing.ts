/**
 * Wall-clock bounds in tests that also hold on a busy host.
 *
 * A test that measures how long a real process or a real computation took
 * reads the work PLUS whatever else the machine was doing. Bounds set a few
 * hundred milliseconds above an idle measurement failed in independent checks
 * at load averages of 9 to 57 (`expected 3091 to be less than 1500`,
 * `expected 3745 to be less than 2000`) with nothing wrong in the code.
 *
 * Two modes:
 *  - default: each upper bound gets `LOAD_SLACK_MS` of scheduling slack. Every
 *    bound that uses it states the failure it exists to catch, and that
 *    failure costs far more than the slack (a process left holding a pipe for
 *    its full `sleep 30` / `sleep 60`, a grace period of 5 s or more waited
 *    out), so the bound still fails on the regression it is for.
 *  - `CODEHARDENER_PERF_STRICT=1` (`npm run test:perf`): the tight, idle-host
 *    bounds, for a quiet machine. This is the opt-in performance run.
 */
export const PERF_STRICT = process.env.CODEHARDENER_PERF_STRICT === '1';

/** Scheduling slack for an upper wall-clock bound in the default mode. */
export const LOAD_SLACK_MS = 6000;

/**
 * The slack to add to an upper bound: `tight` (the idle-host margin) in the
 * strict run, at least LOAD_SLACK_MS otherwise. A caller passes a `failure`
 * the bound must still catch: the slack is capped below it, so the bound
 * can never grow past the regression it exists for.
 */
export function slack(tight: number, failureAboveMs = Infinity): number {
  if (PERF_STRICT) return tight;
  return Math.max(tight, Math.min(LOAD_SLACK_MS, failureAboveMs - 1));
}

/** A vitest timeout for a test whose bound uses `slack`: room for the slack itself. */
export function testTimeout(base: number): number {
  return PERF_STRICT ? base : base + 2 * LOAD_SLACK_MS;
}

/**
 * The CPU time `fn` took in this process (user + system, ms), for a
 * synchronous computation. Unlike the wall clock it does not count the time
 * the process waited for a CPU, so a busy host does not read as a slower
 * computation: measured on the redaction input in llm-agent.test.ts, the wall
 * clock read 20 ms idle and 29-154 ms at load averages of 30-180, the CPU time
 * 20 ms idle and 29-31 ms at a load average of 60 (a loaded host runs it on
 * slower cores). It counts every thread of the process, so it is meant for a
 * test file that runs alone in its process, as vitest's default `forks` pool
 * runs each one.
 */
export function cpuMs(fn: () => unknown): number {
  const start = process.cpuUsage();
  fn();
  const d = process.cpuUsage(start);
  return (d.user + d.system) / 1000;
}
