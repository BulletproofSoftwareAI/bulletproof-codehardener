/**
 * NFR-SB-P001 / AC-012 — latency arm.
 *
 * AC-012: "Latency: post-fix `deep`-scan wall clock recorded against the pre-fix
 *          baseline; regression documented, not hidden."
 *
 * ── WHAT "PRE-FIX" MEANS HERE ───────────────────────────────────────────────
 * Operator ruling 2026-08-17: "pre-fix" is the GIT REF `358c7258`. That ref is
 * also the negative-control ref named by Appendix Z.2 clause 5, so the two arms
 * share one definition of "before" — which is the point of naming a ref rather
 * than a date.
 *
 * ── WHAT IS FREE AND WHAT IS NOT ────────────────────────────────────────────
 * POST-FIX timing is nearly free and is read, never re-measured:
 *   • `scans.duration` — written once at completion (`scan.queue.ts:1135`), ms.
 *   • per-scanner `duration` — already timed per invocation by the pipeline.
 *   • `startedAt`/`completedAt` — an independent wall clock to cross-check the
 *     recorded duration against, so a wrong `duration` cannot pass unnoticed.
 *
 * PRE-FIX timing is NOT free. There is no recorded pre-fix `deep`-scan wall
 * clock anywhere in the repository — `reports/llm-scan-ab/*.log` record finding
 * counts and nothing else, and no scan row predates the change on this fixture.
 * Producing one means building `358c7258` and running a real `deep` scan on it,
 * which spends Anthropic quota.
 *
 * So this module does exactly one honest thing: it records the post-fix figures
 * in full, and where the pre-fix baseline is missing it says MISSING and names
 * what would have to be run to obtain it. It never substitutes an estimate, and
 * it never reports a delta against a number nobody measured. An unmeasured
 * baseline reported as a number is the same defect class as `filesAnalyzed`
 * reporting 633 for a scan that read nothing.
 */

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import type { ProofScanRecord } from './types.js';

/** Operator ruling 2026-08-17; also Appendix Z.2 clause 5's negative-control ref. */
export const PRE_FIX_REF = '358c7258';

export interface TimingObservation {
  scanId: string;
  /** `scans.duration`, ms, as the product recorded it. */
  recordedDurationMs: number | null;
  /** completedAt - startedAt, ms — an independent check on the above. */
  wallClockMs: number | null;
  /** Absolute ms difference between the two, when both exist. */
  durationDisagreementMs: number | null;
  /** Per-scanner ms, descending, so the dominant cost is visible. */
  perScannerMs: { scanner: string; ms: number }[];
  /** The LLM stages specifically — the ones the change touches. */
  llmStageMs: { scanner: string; ms: number }[];
  llmStageTotalMs: number;
}

export function observeTiming(scan: ProofScanRecord): TimingObservation {
  const started = scan.startedAt ? Date.parse(scan.startedAt) : NaN;
  const completed = scan.completedAt ? Date.parse(scan.completedAt) : NaN;
  const wallClockMs =
    Number.isFinite(started) && Number.isFinite(completed) ? completed - started : null;

  const perScannerMs = scan.scannersExecuted
    .map((r) => ({ scanner: r.scanner, ms: typeof r.duration === 'number' ? r.duration : 0 }))
    .sort((a, b) => b.ms - a.ms);

  const llmStageMs = perScannerMs.filter((r) => r.scanner.startsWith('llm-'));

  return {
    scanId: scan.scanId,
    recordedDurationMs: scan.duration,
    wallClockMs,
    durationDisagreementMs:
      scan.duration !== null && wallClockMs !== null ? Math.abs(scan.duration - wallClockMs) : null,
    perScannerMs,
    llmStageMs,
    llmStageTotalMs: llmStageMs.reduce((a, r) => a + r.ms, 0),
  };
}

export interface PreFixBaseline {
  ref: string;
  resolvedSha: string;
  /** ms. */
  deepScanDurationMs: number;
  measuredAt: string;
  notes?: string;
}

export interface TimingReport {
  postFix: TimingObservation[];
  preFix: PreFixBaseline | null;
  preFixRefResolves: boolean;
  preFixResolvedSha: string | null;
  /** null when there is no baseline to compare against. NEVER estimated. */
  deltaMs: number | null;
  deltaPct: number | null;
  status: 'COMPARED' | 'BASELINE_MISSING' | 'PRE_FIX_REF_UNRESOLVED';
  message: string;
}

/**
 * Resolve the pre-fix ref in `repoRoot`. Read-only: `rev-parse` only, never a
 * checkout — three agents are live in this working tree.
 */
export function resolvePreFixRef(repoRoot: string, ref: string = PRE_FIX_REF): string | null {
  try {
    const type = execFileSync('git', ['cat-file', '-t', ref], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    if (type !== 'commit') return null;
    return execFileSync('git', ['rev-parse', `${ref}^{commit}`], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
  } catch {
    return null;
  }
}

/**
 * Build the AC-012 timing report.
 *
 * `baselinePath` — a JSON file holding a `PreFixBaseline`, produced by actually
 * running a `deep` scan against a build of `358c7258`. Absent by design today;
 * see the module header.
 */
export function buildTimingReport(
  repoRoot: string,
  postFix: TimingObservation[],
  baselinePath: string
): TimingReport {
  const resolved = resolvePreFixRef(repoRoot);
  if (resolved === null) {
    return {
      postFix,
      preFix: null,
      preFixRefResolves: false,
      preFixResolvedSha: null,
      deltaMs: null,
      deltaPct: null,
      status: 'PRE_FIX_REF_UNRESOLVED',
      message:
        `AC-012 CANNOT BE EVALUATED: the pre-fix ref '${PRE_FIX_REF}' does not resolve to a commit in ` +
        `this repository. The operator ruling of 2026-08-17 defines "pre-fix" as exactly that ref, so ` +
        `with it unresolvable there is no defined baseline and none may be guessed at. STOP and ` +
        `re-establish the ref before reporting any latency figure.`,
    };
  }

  let baseline: PreFixBaseline | null = null;
  if (existsSync(baselinePath)) {
    try {
      baseline = JSON.parse(readFileSync(baselinePath, 'utf8')) as PreFixBaseline;
    } catch {
      baseline = null;
    }
  }

  if (baseline === null) {
    const post = postFix
      .map((o) => `${o.scanId}: recorded=${o.recordedDurationMs ?? 'null'}ms wall=${o.wallClockMs ?? 'null'}ms`)
      .join('; ');
    return {
      postFix,
      preFix: null,
      preFixRefResolves: true,
      preFixResolvedSha: resolved,
      deltaMs: null,
      deltaPct: null,
      status: 'BASELINE_MISSING',
      message:
        `AC-012 PARTIAL — post-fix RECORDED, pre-fix baseline MISSING (not estimated). ` +
        `Pre-fix ref '${PRE_FIX_REF}' resolves to ${resolved}. Post-fix wall clock: ${post || '(no runs)'}. ` +
        `No recorded pre-fix deep-scan duration exists anywhere in the repository — ` +
        `reports/llm-scan-ab/*.log record finding counts only, and no scan row on this fixture ` +
        `predates the change. Obtaining one requires building ${PRE_FIX_REF} and running a real ` +
        `deep scan on it, which SPENDS ANTHROPIC QUOTA and is therefore the operator's call. ` +
        `AC-012 says "regression documented, not hidden" — this is the documentation of what is ` +
        `not yet measured. Write the result to ${baselinePath} to complete the comparison.`,
    };
  }

  const postMedian = median(postFix.map((o) => o.recordedDurationMs).filter((n): n is number => n !== null));
  if (postMedian === null) {
    return {
      postFix,
      preFix: baseline,
      preFixRefResolves: true,
      preFixResolvedSha: resolved,
      deltaMs: null,
      deltaPct: null,
      status: 'BASELINE_MISSING',
      message:
        'AC-012 CANNOT BE EVALUATED: a pre-fix baseline exists but no post-fix run recorded a ' +
        'duration, so there is nothing to compare it against.',
    };
  }

  const deltaMs = postMedian - baseline.deepScanDurationMs;
  const deltaPct = (deltaMs / baseline.deepScanDurationMs) * 100;
  return {
    postFix,
    preFix: baseline,
    preFixRefResolves: true,
    preFixResolvedSha: resolved,
    deltaMs,
    deltaPct,
    status: 'COMPARED',
    message:
      `AC-012: post-fix median deep-scan wall clock ${postMedian}ms (n=${postFix.length}) against ` +
      `pre-fix baseline ${baseline.deepScanDurationMs}ms at ${baseline.ref} (${baseline.resolvedSha}). ` +
      `Delta ${deltaMs >= 0 ? '+' : ''}${deltaMs}ms (${deltaPct >= 0 ? '+' : ''}${deltaPct.toFixed(1)}%). ` +
      `${deltaMs > 0 ? 'This is a REGRESSION and is recorded as one.' : 'No regression.'}`,
  };
}

function median(xs: number[]): number | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[mid]! : Math.round((s[mid - 1]! + s[mid]!) / 2);
}
