/**
 * Shared scan-verdict evaluation for the platform integrations.
 *
 * ─── WHY THIS MODULE EXISTS ──────────────────────────────────────────────────
 *
 * Until now the REQ-SB-061 / operator-ruling-Q22 coverage gate lived in exactly
 * ONE surface — `github-action/action.yml`. Every other integration either read
 * the verdict for display and never compared it (the GitLab template, Netlify) or
 * never obtained one at all (Vercel, Replit: both POST a scan and return the id,
 * with nothing that ever concludes). A control implemented once per surface is a
 * control that will be implemented once, and that is precisely what happened.
 *
 * The `unknown` verdict is TERMINAL: the scan ran and no analyzer produced a
 * usable reading, so the finding count is zero BY CONSTRUCTION — nothing was
 * read, so nothing was found. A gate that judges counts alone therefore passes a
 * scan that assessed nothing, which is the single most expensive way for this
 * product to be wrong.
 *
 * ─── WHAT IS DELIBERATELY NOT NEGOTIABLE HERE ────────────────────────────────
 *
 * `failOn` selects which finding SEVERITY blocks — a policy choice about
 * results. The two gates below are not results, they are the ABSENCE of one, so
 * they are evaluated FIRST and `failOn: 'never'` does not suppress them. This
 * mirrors `action.yml` exactly; see the long comment on its Check Threshold step.
 */

/** The severities `failOn` may name, plus the opt-out. Order is not significant. */
export const VALID_FAIL_ON = ['never', 'critical', 'high', 'medium', 'low'] as const;
export type FailOn = (typeof VALID_FAIL_ON)[number];

export function isValidFailOn(value: string): value is FailOn {
  return (VALID_FAIL_ON as readonly string[]).includes(value);
}

/** The severity MAP served as `findingsCount` (openapi.yaml:741-749). */
export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface ScanOutcome {
  /**
   * The scan's `riskLevel` / `qualityLevel`, or `null` when no verdict was ever
   * produced (poll exhaustion, transport failure, terminal `failed` status).
   */
  riskLevel: string | null;
  counts: SeverityCounts;
  score: number | null;
  /**
   * Set when no verdict was produced, naming the cause. Non-null means the
   * numbers in `counts` are placeholders that were never assigned — NOT zeros
   * that were measured.
   */
  noVerdictReason: string | null;
}

export interface Verdict {
  conclusion: 'passed' | 'failed';
  /** Human-readable, safe to surface in a check summary or a build log. */
  reason: string;
  /**
   * Which control decided. `not-assessed` and `no-verdict` are the two that
   * `failOn` cannot suppress.
   */
  decidedBy: 'no-verdict' | 'not-assessed' | 'invalid-config' | 'severity-threshold' | 'clean';
}

const ZERO_COUNTS: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

/**
 * Poll a scan to a terminal state and report what was actually established.
 *
 * NEVER returns a clean-looking outcome for a scan it did not see complete. Poll
 * exhaustion, a `failed` status and a thrown request error all set
 * `noVerdictReason`, because for a gate they are one fact: no verdict exists.
 */
export async function pollScanOutcome(
  apiUrl: string,
  apiKey: string,
  scanId: string,
  opts: { attempts?: number; intervalMs?: number; fetchImpl?: typeof fetch } = {},
): Promise<ScanOutcome> {
  const attempts = opts.attempts ?? 100;
  const intervalMs = opts.intervalMs ?? 3000;
  const doFetch = opts.fetchImpl ?? fetch;

  const empty = (reason: string): ScanOutcome => ({
    riskLevel: null,
    counts: { ...ZERO_COUNTS },
    score: null,
    noVerdictReason: reason,
  });

  if (!scanId) {
    return empty('the scan was never created (the API returned no scan id)');
  }

  try {
    for (let i = 0; i < attempts; i++) {
      await new Promise(r => setTimeout(r, intervalMs));

      const response = await doFetch(`${apiUrl}/api/v1/scans/${scanId}`, {
        headers: { Authorization: `ApiKey ${apiKey}` },
      });
      if (!response.ok) {
        return empty(`the scan could not be read (HTTP ${response.status})`);
      }

      const body = await response.json() as Record<string, any>;
      const data = body?.data;
      const status = data?.status;

      if (status === 'failed') {
        return empty('the scan terminated with status "failed"');
      }
      if (status !== 'completed') continue;

      const counts = data?.findingsCount;
      return {
        // `?? 'unknown'` and not `|| 'unknown'`: the right default for an absent
        // verdict, at a gate, is the terminal one rather than a pass.
        riskLevel: data?.riskLevel ?? 'unknown',
        counts: {
          critical: counts?.critical ?? 0,
          high: counts?.high ?? 0,
          medium: counts?.medium ?? 0,
          low: counts?.low ?? 0,
          info: counts?.info ?? 0,
        },
        score: data?.score ?? null,
        noVerdictReason: null,
      };
    }
  } catch (error) {
    return empty(`the scan request failed: ${error instanceof Error ? error.message : String(error)}`);
  }

  return empty('the scan did not complete within the poll window');
}

/**
 * Decide pass/fail from an outcome, in the order `action.yml` decides.
 *
 * The two not-assessed arms come FIRST and ignore `failOn`; only then is the
 * configured severity threshold consulted.
 */
export function evaluateVerdict(outcome: ScanOutcome, failOn: string): Verdict {
  if (outcome.noVerdictReason !== null) {
    return {
      conclusion: 'failed',
      decidedBy: 'no-verdict',
      reason:
        `Code Hardener produced no verdict — ${outcome.noVerdictReason}. ` +
        'The zero finding counts are placeholders that were never assigned, not a clean result.',
    };
  }

  if (outcome.riskLevel === 'unknown') {
    return {
      conclusion: 'failed',
      decidedBy: 'not-assessed',
      reason:
        "Code Hardener could not assess this code: verdict 'unknown' — no analyzer produced a usable reading " +
        '(REQ-SB-061 / operator ruling Q22). Either no analyzer was dispatched at all, or every dispatched ' +
        'analyzer failed, skipped, or read zero files. This is a hard FAIL, not a clean result — the score is ' +
        'capped and the finding count is zero because nothing was assessed, not because nothing is wrong. ' +
        "Check the scan's coverage report for the per-analyzer reason.",
    };
  }

  // Validated AFTER the not-assessed arms and BEFORE the thresholds: a typo in
  // `failOn` is a broken gate, and nothing here can tell "the user meant high"
  // from "the user meant no gate", so it refuses to guess rather than pass.
  if (!isValidFailOn(failOn)) {
    return {
      conclusion: 'failed',
      decidedBy: 'invalid-config',
      reason:
        `Unsupported failOn value '${failOn}'. Valid values: ${VALID_FAIL_ON.join(', ')}. ` +
        'Refusing to run an ungated check.',
    };
  }

  const { critical, high, medium, low } = outcome.counts;

  // Each arm fails on its own severity AND everything above it.
  const blocking =
    failOn === 'never' ? 0
      : failOn === 'critical' ? critical
        : failOn === 'high' ? critical + high
          : failOn === 'medium' ? critical + high + medium
            : critical + high + medium + low;

  if (failOn !== 'never' && blocking > 0) {
    return {
      conclusion: 'failed',
      decidedBy: 'severity-threshold',
      reason:
        `Code Hardener: ${blocking} finding(s) at or above '${failOn}' ` +
        `(${critical} critical, ${high} high, ${medium} medium, ${low} low).`,
    };
  }

  return {
    conclusion: 'passed',
    decidedBy: 'clean',
    reason:
      `Code Hardener: verdict '${outcome.riskLevel}', no findings at or above '${failOn}' ` +
      `(${critical} critical, ${high} high, ${medium} medium, ${low} low).`,
  };
}
