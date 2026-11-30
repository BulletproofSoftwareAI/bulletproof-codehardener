/**
 * The CLI's copy of the CI verdict contract.
 *
 * ─── WHY THE CLI NEEDED ONE AT ALL ───────────────────────────────────────────
 *
 * `TODO/08d-docs-cli.md:129` has documented a `--fail-on` flag since the CLI was
 * specified — "Exit code 1 if severity found: critical, high, medium" — and no
 * such flag existed. Every command exited 0 on any completed scan; the only
 * non-zero exits came from a transport error or `status === 'failed'`. `riskLevel`
 * was read, but only as an argument to `console.log`.
 *
 * So the three CI snippets that same document publishes (GitHub Actions at :225,
 * GitLab at :244, Jenkins at :263) all pass `--fail-on`, all had it silently
 * ignored by `commander`, and all therefore documented a green build as proof of
 * a clean scan when it was proof of nothing but a reachable API. That is a
 * masquerade with a published recipe attached.
 *
 * ─── SEMANTICS ARE THE ACTION'S, DELIBERATELY ────────────────────────────────
 *
 * Copied from `integrations/github-action/action.yml`'s Check Threshold step
 * rather than reinvented, including the ordering that matters most:
 *
 *   1. The REQ-SB-061 / operator-ruling-Q22 `unknown` gate fires FIRST and is NOT
 *      suppressible by `--fail-on never`. `unknown` is the TERMINAL not-assessed
 *      verdict: the scan ran and no analyzer produced a usable reading, so the
 *      finding count is zero BY CONSTRUCTION. `--fail-on` chooses which RESULTS
 *      block; this is the absence of a result, not a result you may tolerate.
 *   2. An unrecognised `--fail-on` is a hard error, never a silent pass — a typo
 *      in a gate's configuration is a broken gate, and nothing here can tell
 *      "the user meant high" from "the user meant no gate".
 *   3. Each severity arm fails on its own severity AND everything above it.
 *
 * KEEP IN STEP WITH `action.yml`. If a value or an arm is added there, add it
 * here; the entire point of this module is that the CLI stopped being the surface
 * where the gate does not exist.
 */

/**
 * `never` is the Action's opt-out. `none` is accepted as an exact synonym
 * because that is the value `TODO/08d-docs-cli.md:129` publishes as the default,
 * and a user following the shipped documentation must not hit "unsupported".
 */
export const VALID_FAIL_ON = ['never', 'none', 'critical', 'high', 'medium', 'low'] as const;

/** The severity MAP served as `findingsCount` (openapi.yaml:741-749). */
export interface SeverityCounts {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  info?: number;
}

export interface GateResult {
  /** Process exit code the caller should use. */
  exitCode: 0 | 1;
  /** Lines to print. Non-empty only when something needs saying. */
  messages: string[];
}

const NOT_ASSESSED_MESSAGE = [
  "FAILED: Code Hardener could not assess this code: verdict 'unknown' — no analyzer produced a usable reading (REQ-SB-061 / operator ruling Q22).",
  'Either no analyzer was dispatched at all, or every dispatched analyzer failed, skipped, or read zero files.',
  'This is a hard FAIL, not a clean result — the score is capped and the finding count is zero because nothing was assessed, not because nothing is wrong.',
  "Check the scan's coverage report for the per-analyzer reason.",
];

/**
 * Evaluate a completed scan's verdict and counts against `--fail-on`.
 *
 * `riskLevel` is narrowed to `'unknown'` when absent or null, which is the right
 * default at a gate: an API build that does not serve the field has not told us
 * the scan was assessed, and a gate must not read silence as a pass.
 */
export function evaluateGate(
  riskLevel: string | null | undefined,
  counts: SeverityCounts | null | undefined,
  failOn: string,
): GateResult {
  const verdict = riskLevel ?? 'unknown';

  if (verdict === 'unknown') {
    return { exitCode: 1, messages: [...NOT_ASSESSED_MESSAGE] };
  }

  if (!(VALID_FAIL_ON as readonly string[]).includes(failOn)) {
    return {
      exitCode: 1,
      messages: [
        `FAILED: unsupported --fail-on value '${failOn}'. Valid values: ${VALID_FAIL_ON.join(', ')}. Refusing to run an ungated check.`,
      ],
    };
  }

  if (failOn === 'never' || failOn === 'none') {
    return { exitCode: 0, messages: [] };
  }

  const critical = counts?.critical ?? 0;
  const high = counts?.high ?? 0;
  const medium = counts?.medium ?? 0;
  const low = counts?.low ?? 0;

  const blocking =
    failOn === 'critical' ? critical
      : failOn === 'high' ? critical + high
        : failOn === 'medium' ? critical + high + medium
          : critical + high + medium + low;

  if (blocking > 0) {
    return {
      exitCode: 1,
      messages: [
        `FAILED: ${blocking} finding(s) at or above '${failOn}' — ${critical} critical, ${high} high, ${medium} medium, ${low} low.`,
      ],
    };
  }

  return { exitCode: 0, messages: [] };
}

/**
 * Sum the severity MAP into a single number for display.
 *
 * `findingsCount` is an OBJECT (openapi.yaml:741-749). Interpolating it directly
 * — which `scan` and `status` both did — renders `[object Object]` where a count
 * belongs, and `scan`'s `if (scan.findingsCount > 0)` compared an object with a
 * number, which is always false, so the "View findings" hint never appeared for
 * any scan. Same defect family as the Action's `TOTAL`, in JavaScript's dialect.
 */
export function totalFindings(counts: SeverityCounts | null | undefined): number {
  if (!counts) return 0;
  return (counts.critical ?? 0) + (counts.high ?? 0) + (counts.medium ?? 0)
    + (counts.low ?? 0) + (counts.info ?? 0);
}

/** Apply a gate result: print its messages, then exit non-zero if it failed. */
export function applyGate(gate: GateResult): void {
  for (const line of gate.messages) console.error(line);
  if (gate.exitCode !== 0) process.exit(gate.exitCode);
}
