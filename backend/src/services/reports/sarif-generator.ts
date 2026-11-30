import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { getScanDispositions, type FindingDisposition, type DismissedFinding } from './disposition-data.js';
import { leftOutRowsOf, leftOutOfRow, formatLeftOutCount } from './left-out-rows.js';
import { isDedupReason } from '../scanners/cross-scanner-dedup.js';
// INC-G (INT-007). Same two classifiers every other coverage surface uses —
// `classifyScannerEntry` for the gap/not-applicable verdict, `classifyCoverage`
// for the file count and its provenance. See the note in markdown-generator.ts:
// a report-local copy of either would be free to disagree with the number that
// was scored and the predicate that was signed.
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { classifyCoverage } from './coverage-state.js';
// Operator ruling Q34. The SAME narrowing every other read path uses for the
// durably persisted `scans.coverage_assessment` (migration 026) — `zeroCoverage`
// is REQ-SB-061's hard-FAIL verdict and is read from the persisted row, never
// re-derived here. A report-local re-derivation would be free to disagree with
// the verdict the scan was STORED under and the one `GET /scans/:id` serves as
// `riskLevel`, which is the field the CI gates act on.
import { toPersistedCoverageAssessment } from '../assurance/scan-coverage.js';
// REQ-SB-052. The ONE reader of a stored finding's model anchors. See the header
// of that module for why a report-local copy is not an option: the row's
// acceptance is that the SAME anchors reach markdown, SARIF and the dashboard.
import {
  readModelAnchors,
  formatAnchorLocation,
  GENERIC_CWE_PROSE_LABEL,
} from './finding-anchors.js';
import type { FindingModelAnchors } from '../../types/index.js';
import { CODEHARDENER_VERSION } from '../../version.js';

interface SarifLog {
  $schema: string;
  version: string;
  runs: SarifRun[];
  /**
   * SARIF 2.1.0 §3.13.4 property bag. `pipelineLeftOut`: what the pipeline's own
   * stages (`_file_inventory`, `_finding_intake`) left out by default. Those
   * rows get no run (they are not analyzers), so their entries travel here.
   */
  properties?: Record<string, unknown>;
}

interface SarifRun {
  tool: { driver: { name: string; version: string; rules: SarifRule[] } };
  invocations?: SarifInvocation[];
  results: SarifResult[];
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  helpUri?: string;
  /**
   * SARIF 2.1.0 §3.8 property bag. `tags` is the spec's own reserved member
   * (§3.19.3); the index signature is what lets a rule also carry GitHub's
   * `security-severity`, which is the string GitHub code scanning ranks an alert
   * by. Q34's not-assessed rule sets it so a severity threshold cannot filter the
   * verdict out of the Security tab.
   */
  properties?: { tags?: string[]; [key: string]: unknown };
}

interface SarifSuppression {
  /**
   * SARIF 2.1.0 §3.35.3.
   * "inSource" = annotation in code (e.g. `# noqa`); we use it for auto-suppression rules.
   * "external" = the suppression lives outside source (manual UI dismissal).
   */
  kind: 'inSource' | 'external';
  /** Why this finding is suppressed — surfaced to auditors */
  justification?: string;
  /** Operator-supplied free-text comment */
  status?: 'accepted' | 'underReview' | 'rejected';
  properties?: Record<string, unknown>;
}

/** SARIF 2.1.0 §3.28 `location`. `id` (§3.28.2) and `message` (§3.28.5) are optional. */
interface SarifLocation {
  /**
   * SARIF 2.1.0 §3.28.2. Non-negative, and unique among ALL `location` objects
   * belonging to this result — a scope that spans `relatedLocations`, `codeFlows`
   * and `stacks` together, so allocation must be per-result, not per-array. Its
   * only purpose here is to be the target of an embedded link (§3.11.6) from
   * `result.message`.
   */
  id?: number;
  physicalLocation: {
    artifactLocation: { uri: string };
    region?: { startLine: number; startColumn?: number };
  };
  /** SARIF 2.1.0 §3.28.5 — "a message object relevant to the location". */
  message?: { text: string };
}

interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note' | 'none';
  message: { text: string };
  /**
   * SARIF 2.1.0 §3.27.12 — "each of which specifies a location where the result
   * occurred", constrained by: "The `locations` array SHALL NOT contain more than
   * one element unless the condition indicated by the result, if any, can only be
   * corrected by making a change at every location specified in the array."
   *
   * REQ-SB-052's citation chain does NOT meet that test — a chain link such as
   * "docker-compose.yml:14 publishes the listener" is context for the finding,
   * not a site that must also be edited to close it. So the chain does NOT go
   * here; it goes in `relatedLocations`. Putting it here would be a spec
   * violation AND would tell a CI gate there are N defects to fix.
   */
  locations?: SarifLocation[];
  /**
   * SARIF 2.1.0 §3.27.22 — "an array of zero or more unique `location` objects
   * each of which represents a location relevant to understanding the result."
   *
   * This is REQ-SB-052's construct. The spec's own worked example for a taint
   * finding (§3.11.6 EXAMPLE 2) is exactly this shape: the sink in `locations`,
   * the source in `relatedLocations` with an `id`, linked from the message text
   * as `[here](3)` — a data-flow rendered WITHOUT `codeFlows`. We follow it.
   *
   * WHY NOT `codeFlows` (§3.27.18). That property is "intended for use by
   * analysis tools that provide execution path details", and decomposes into
   * ordered `threadFlow` steps. Our chain is what the model cited as relevant,
   * with each link's stated contribution; asserting it is an ordered execution
   * trace would claim more than the analyzer established.
   */
  relatedLocations?: SarifLocation[];
  fixes?: Array<{ description: { text: string } }>;
  suppressions?: SarifSuppression[];
  /**
   * SARIF 2.1.0 §3.27.10. baselineState = "absent" denotes a finding that has
   * been remediated (we use it for status='fixed').
   */
  baselineState?: 'new' | 'updated' | 'unchanged' | 'absent';
  /**
   * SARIF 2.1.0 §3.8 property bag. REQ-SB-052 carries the model anchors here in
   * MACHINE-READABLE form as well as in the prose message, so a consumer that
   * wants the chain does not have to parse English out of `message.text`. Same
   * mechanism this file already uses for coverage and suppression facts.
   */
  properties?: Record<string, unknown>;
}

interface SarifInvocation {
  /** Per SARIF 2.1.0 §3.20.2. Required field. */
  executionSuccessful: boolean;
  toolExecutionNotifications?: Array<{
    descriptor: { id: string };
    level: 'note' | 'warning' | 'error';
    message: { text: string };
    properties?: Record<string, unknown>;
  }>;
  /**
   * SARIF 2.1.0 §3.8 property bag. INC-G carries the coverage facts here:
   * `coverageState`, `filesScanned` (present ONLY when measured), and
   * `coverageKind` for a skip.
   *
   * A property bag rather than a bespoke schema extension because it is the
   * mechanism the spec provides for exactly this, and because this file already
   * uses it for `skipReason`/`skipHint` — one pattern, not two.
   */
  properties?: Record<string, unknown>;
}

/** One row of `scans.scanners_executed`, as persisted by the pipeline. */
interface ScannerExecutedRow {
  scanner: string;
  success?: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  skipHint?: string | null;
  error?: string | null;
  evidence?: { filesAnalyzed?: number | null; coverageSource?: string; leftOut?: unknown } | null;
}

/**
 * Build the invocation record for ONE analyzer.
 *
 * THE DEFECT THIS CLOSES. Before INC-G, `invocations` was populated only when a
 * scanner appeared in `skippedScanners`. An analyzer that RAN produced a run
 * with a tool driver, results, and nothing else — so a SARIF consumer could not
 * distinguish "semgrep scanned 412 files and found nothing" from "semgrep
 * crashed before it started". Both serialized as a run with zero results and no
 * `executionSuccessful` assertion at all. An ERRORED analyzer was the sharper
 * case: not skipped, so also no invocation, and therefore read as fine.
 *
 * Note the `properties` values are plain JS values handed to `JSON.stringify` by
 * the caller. They are NOT markdown-escaped and must not be: SARIF is JSON, and
 * `JSON.stringify` is what makes a quote, a backslash or a `</script>` inert.
 * Escaping here would corrupt the operator-facing hint in every consumer that
 * renders it while defending nothing.
 */
function buildInvocation(row: ScannerExecutedRow): SarifInvocation {
  const entry = {
    scanner: row.scanner,
    success: row.success === true,
    skipped: row.skipped === true,
    skipReason: row.skipReason ?? null,
    error: row.error ?? null,
  };
  const { classification } = classifyScannerEntry(entry);
  const { coverageState, filesScanned } = classifyCoverage({
    success: entry.success,
    skipped: entry.skipped,
    evidence: row.evidence ?? null,
  });

  const properties: Record<string, unknown> = { coverageState };
  // Present ONLY when measured. Absence is structural — `JSON.stringify` drops
  // the key entirely, so a consumer sees it missing rather than seeing a zero it
  // would read as "scanned nothing".
  if (coverageState === 'measured') properties.filesScanned = filesScanned;

  // Errored wins over skipped when a row reports both, matching the coverage
  // rule in `toAttestedAnalyzers`.
  if (entry.success === false) {
    return {
      executionSuccessful: false,
      toolExecutionNotifications: [{
        descriptor: { id: 'scanner.failed' },
        level: 'error',
        message: { text: `Scanner failed: ${row.error || 'no error text recorded'}` },
        properties: { error: row.error ?? null },
      }],
      properties,
    };
  }

  // "Nothing hidden": what the analyzer left out by default, as one note per rule
  // and machine-readable in the property bag, on every run that produced a
  // result: a completed one, and a partial one (skipped as
  // `analysis_incomplete`, its findings kept). The one reader decides
  // (left-out-rows.ts rule 1); a failed row returned above has none.
  const leftOut = leftOutOfRow(row);
  const leftOutNotes = leftOut.map((e) => ({
    descriptor: { id: 'scanner.left-out-by-default' },
    level: 'note' as const,
    message: { text: `Left out by default (${e.rule}): ${e.what} Count: ${formatLeftOutCount(e)}. Why: ${e.why} Source: ${e.source}` },
    properties: { ...e },
  }));

  if (entry.skipped) {
    return {
      executionSuccessful: false,
      toolExecutionNotifications: [{
        descriptor: { id: 'scanner.skipped' },
        level: 'note',
        message: { text: `Scanner skipped: ${row.skipReason || 'unknown reason'}${row.skipHint ? ` — ${row.skipHint}` : ''}` },
        properties: {
          skipReason: row.skipReason ?? null,
          skipHint: row.skipHint ?? null,
        },
      }, ...leftOutNotes],
      properties: {
        ...properties,
        // The classification a CI gate acts on, so a consumer does not have to
        // re-derive gap-vs-not-applicable from a reason string. `ambiguous`
        // (an unrecognised reason) is reported as the gap the scorer treated it
        // as — fail-closed, same as everywhere else.
        coverageKind: classification === 'not_applicable' ? 'not_applicable' : 'gap',
        ...(leftOut.length ? { leftOut } : {}),
      },
    };
  }

  if (leftOut.length === 0) return { executionSuccessful: true, properties };
  return {
    executionSuccessful: true,
    toolExecutionNotifications: leftOutNotes,
    properties: { ...properties, leftOut },
  };
}

/**
 * Escape the LINK TEXT of an embedded link, per SARIF 2.1.0 §3.11.6:
 *
 *   escaped link character = "\" | "[" | "]";
 *   "Literal square brackets ('[' and ']') in the link text of a plain text
 *    message SHALL be escaped with a backslash ('\')."
 *
 * Applied ONLY to text this file places inside `[...](n)`, never to the
 * analyzer's own narrative. Escaping the narrative would turn the `[REDACTED]`
 * marker that the REQ-SB-SEC-046 arms depend on into `\[REDACTED\]`, breaking the
 * one signal that proves a planted secret was neutralized rather than dropped.
 */
function escapeSarifLinkText(s: string): string {
  return s.replace(/[\\[\]]/g, (c) => `\\${c}`);
}

/**
 * REQ-SB-052 — build `result.message.text` with THE MODEL'S OWN TEXT FIRST.
 *
 * THE INVERSION THIS FIXES. The previous expression was
 * `f.description_simple || f.description || f.title`, and `description_simple` is
 * the canned per-CWE paragraph (`translator/plain-language.ts:148-150`). For
 * every finding with a mapped CWE — which is every `llm-vuln-scan` finding,
 * because `CATEGORY_CWE` maps them all — the FIRST and ONLY thing a SARIF
 * consumer saw was boilerplate that would be byte-identical for any other
 * finding of that CWE anywhere. The analyzer's actual reasoning was in the row
 * the whole time and never reached the export.
 *
 * The canned paragraph is KEPT, because it is genuinely useful to a reader who
 * does not know the CWE — but it goes LAST and it is LABELLED, so nobody mistakes
 * a generic paragraph for a statement about their code.
 */
function buildResultMessage(
  anchors: FindingModelAnchors,
  fallbackTitle: string,
  relatedLocationIds: number[],
): string {
  const parts: string[] = [];

  // A1 — the analyzer's own words lead.
  parts.push(anchors.narrative ?? anchors.genericCweProse ?? fallbackTitle);

  // A2/A3 — the chain, as embedded links into `relatedLocations` (§3.11.6). The
  // ids are allocated by the caller so this function cannot desynchronise from
  // the array it is linking into.
  if (anchors.citationChain.length > 0) {
    const links = anchors.citationChain.map((anchor, i) => {
      const label = escapeSarifLinkText(formatAnchorLocation(anchor));
      return `[${label}](${relatedLocationIds[i]})`;
    });
    parts.push(`Citation chain: ${links.join(' -> ')}`);
  }
  if (anchors.dataflowSteps.length > 0) {
    parts.push(`Dataflow: ${anchors.dataflowSteps.join(' -> ')}`);
  }

  // A4.
  for (const item of anchors.evidence) parts.push(item);

  // Canned prose last, and named as canned.
  if (anchors.genericCweProse && anchors.narrative) {
    parts.push(`${GENERIC_CWE_PROSE_LABEL}: ${anchors.genericCweProse}`);
  }

  return parts.join('\n\n');
}

/**
 * The rule and notification ids for the not-assessed marker. Exported so a test
 * — and an operator writing a policy — names the same string the generator
 * emits, rather than a literal that can drift away from it.
 */
export const NOT_ASSESSED_RULE_ID = 'codehardener/scan-not-assessed';
export const NOT_ASSESSED_NOTIFICATION_ID = 'scan.notAssessed';

/**
 * SARIF 2.1.0 §3.4.3 `artifactLocation.uri`. The not-assessed marker is a
 * statement about the WHOLE scan, not about a line of code, so it has no natural
 * file. `.` is the repository root as a relative URI reference.
 *
 * It is present rather than omitted DELIBERATELY. `result.locations` is optional
 * in the spec (§3.27.12), but GitHub code scanning uses it to place an alert, and
 * a result it cannot place is a result it may not show — which would put us back
 * where we started, holding a marker no consumer renders.
 */
const NOT_ASSESSED_LOCATION_URI = '.';

/**
 * Operator ruling Q34, DEFECT 1 — a scan that assessed NOTHING must not export as
 * a clean pass.
 *
 * ── THE DEFECT ──────────────────────────────────────────────────────────────
 * Before this, the SARIF document carried per-finding `level` and NO scan-level
 * verdict at all. A not-assessed scan has zero findings BY CONSTRUCTION — nothing
 * was read, so nothing was found — so it serialized as a document with zero
 * `result` objects. GitHub's Security tab and GitLab's SAST widget both render
 * zero results as CLEAN. That is not a missing failure signal; it is a POSITIVE
 * ASSERTION OF SAFETY made on behalf of a scan that looked at nothing, which is
 * the masquerade class SEC-026, Q21/C1 and Q22 have each been closing elsewhere.
 *
 * ── WHY THE INVOCATION ALONE IS NOT THE FIX ─────────────────────────────────
 * This file has emitted `invocations[].executionSuccessful: false` per analyzer
 * since INC-G, for every skipped and every errored scanner. That is exactly the
 * population a zero-coverage scan consists of — and the document STILL rendered
 * clean. So the invocation mechanism is not a hypothesis about consumer
 * behaviour here, it is a MEASURED INSUFFICIENCY: consumers count `results`.
 *
 * ── WHAT IS EMITTED, AND WHY EACH PART ──────────────────────────────────────
 * Both mechanisms, in one dedicated run, so that a consumer which ignores either
 * one still surfaces the other:
 *
 *  1. A SYNTHETIC `result` at `level: "error"` (§3.27.10) with a rule of its own.
 *     This is the part that is impossible to read as clean: the run no longer has
 *     zero results, and an error-level result is an alert in GitHub's Security
 *     tab and a vulnerability in GitLab's SAST widget. It is NOT a finding about
 *     the code and does not claim to be — its rule id, title and message all say
 *     the scan produced no reading.
 *  2. `invocation.executionSuccessful: false` plus a `toolExecutionNotification`
 *     at `level: "error"` (§3.20.2, §3.58). This is the spec-correct machine
 *     assertion "this tool run did not succeed", for a consumer that reads run
 *     metadata rather than counting alerts, and it carries the verdict fields in
 *     its property bag so a policy engine can act on them without parsing prose.
 *
 * The run is emitted IN ADDITION TO, never instead of, the per-analyzer runs: the
 * per-analyzer coverage evidence is the explanation of WHY nothing was assessed
 * and dropping it would leave the marker unsubstantiated.
 */
function buildNotAssessedRun(verdict: {
  qualityLevel: string | null;
  zeroCoverage: boolean;
  explanation: string | null;
}): SarifRun {
  const text =
    'Code Hardener could not assess this code: the scan\'s verdict is "unknown" — not assessed. '
    + 'No analyzer produced a usable reading: either no analyzer was dispatched at all, or every '
    + 'dispatched analyzer failed, skipped, or read zero files (REQ-SB-061 / operator ruling Q22). '
    + 'THIS DOCUMENT IS NOT A CLEAN RESULT. The absence of other results is an artefact of nothing '
    + 'having been read, not evidence that nothing is wrong. Consult the scan\'s coverage report for '
    + 'the per-analyzer reason.'
    + (verdict.explanation ? ` Coverage assessment: ${verdict.explanation}` : '');

  // The verdict facts, machine-readable, on both the result and the invocation —
  // the two places a consumer might look. `null` is carried as `null` and never
  // as a default: "no verdict was persisted" is a different fact from "the
  // verdict was unknown", and BRD Z.2 clause 3 requires the two stay apart.
  const verdictProperties: Record<string, unknown> = {
    scanAssessed: false,
    qualityLevel: verdict.qualityLevel,
    zeroCoverage: verdict.zeroCoverage,
    coverageExplanation: verdict.explanation,
  };

  return {
    tool: {
      driver: {
        name: 'codehardener',
        version: CODEHARDENER_VERSION,
        rules: [{
          id: NOT_ASSESSED_RULE_ID,
          name: 'ScanNotAssessed',
          shortDescription: {
            text: 'The scan produced no usable reading — its results are not evidence of a clean codebase.',
          },
          properties: {
            tags: ['coverage', 'not-assessed', 'code-hardener'],
            // GitHub code scanning reads `security-severity` off the RULE to
            // rank an alert. Set to the top of the band so the marker cannot be
            // filtered out by a severity threshold, which would restore exactly
            // the silence this run exists to break.
            'security-severity': '10.0',
          },
        }],
      },
    },
    invocations: [{
      executionSuccessful: false,
      toolExecutionNotifications: [{
        descriptor: { id: NOT_ASSESSED_NOTIFICATION_ID },
        level: 'error',
        message: { text },
        properties: verdictProperties,
      }],
      properties: verdictProperties,
    }],
    results: [{
      ruleId: NOT_ASSESSED_RULE_ID,
      level: 'error',
      message: { text },
      locations: [{
        physicalLocation: { artifactLocation: { uri: NOT_ASSESSED_LOCATION_URI } },
      }],
      properties: verdictProperties,
    }],
  };
}

export async function generateSarifReport(scanId: string, userId: string): Promise<SarifLog> {
  // Fetch ALL findings (open + dismissed) — SARIF spec requires us to keep
  // suppressed results in the run with a suppressions[] block, not drop them.
  const [findingsResult, dispositions, coverageResult] = await Promise.all([
    db.execute(sql`
      SELECT f.*, p.name as project_name
      FROM findings f
      JOIN scans s ON s.id = f.scan_id
      JOIN projects p ON p.id = s.project_id
      WHERE f.scan_id = ${scanId}
      AND p.user_id = ${userId}
      ORDER BY f.scanner, f.severity
    `),
    getScanDispositions(scanId),
    // INC-G. `getScanDispositions` returns only the SKIPPED scanners and drops
    // `evidence`, so the executed analyzers and their file counts are invisible
    // to it. Read the raw column rather than widening this function's exported
    // signature — it has external callers, and a signature change is a larger
    // blast radius than one indexed read.
    //
    // Operator ruling Q34 widened this SELECT from `scanners_executed` alone.
    // The per-analyzer rows explain WHY a scan was not assessed; they are not
    // the verdict. The verdict is `quality_level` — the value the pipeline
    // persisted, the value `GET /scans/:id` serves as `riskLevel`, and the value
    // `action.yml`'s REQ-SB-061 gate exits 1 on. Reading the same column here is
    // what makes the SARIF document and the CI gate agree by construction
    // instead of by coincidence.
    db.execute(sql`SELECT scanners_executed, quality_level, coverage_assessment FROM scans WHERE id = ${scanId}`),
  ]);

  const findings = findingsResult.rows as any[];

  // Per-analyzer coverage rows, keyed by scanner name. The `_`-prefixed
  // pseudo-scanner audit rows the pipeline injects are excluded: they are not
  // analyzers, and emitting invocations for them would inflate the tool count a
  // consumer sees. Same exclusion as `toCoverageEntries`/`toAttestedAnalyzers`.
  const scanRow = coverageResult.rows[0] as Record<string, unknown> | undefined;
  const coverageRaw = scanRow?.scanners_executed;
  const coverageByScanner = new Map<string, ScannerExecutedRow>();
  if (Array.isArray(coverageRaw)) {
    for (const item of coverageRaw as ScannerExecutedRow[]) {
      if (!item || typeof item !== 'object') continue;
      if (typeof item.scanner !== 'string' || item.scanner.length === 0) continue;
      if (item.scanner.startsWith('_')) continue;
      coverageByScanner.set(item.scanner, item);
    }
  }

  // Build a quick lookup: finding.id -> dismissal info for suppressions[]
  const dismissedById = new Map(dispositions.dismissedFindings.map(d => [d.id, d]));

  // Group findings by scanner
  const byScanner = new Map<string, any[]>();
  for (const f of findings) {
    const scanner = f.scanner || f.tool_name || 'unknown';
    if (!byScanner.has(scanner)) byScanner.set(scanner, []);
    byScanner.get(scanner)!.push(f);
  }

  // Build SARIF runs: one per scanner that produced findings, plus one per
  // recorded analyzer that produced none (executed, errored or skipped) so the
  // report enumerates every tool that was considered. INC-G: the skipped-only
  // lookup this replaced is gone — `coverageByScanner` above is the wider index.
  const runs: SarifRun[] = [];
  const seenScanners = new Set<string>();

  // Operator ruling Q34, DEFECT 1. TWO reads of PERSISTED state, no third
  // opinion of our own:
  //
  //   `quality_level === 'unknown'` — the terminal not-assessed verdict.
  //     `terminalVerdictForUnassessedScan` (scan.queue.ts, Q22) and REQ-SB-061's
  //     zero-coverage rule both write it, so this one comparison covers every
  //     population either of them names. That function is NOT imported: its
  //     module builds a BullMQ `Queue` at import time, so pulling it into the
  //     report path would open a Redis connection to answer a question the row
  //     already answers.
  //
  //   `coverage_assessment.zeroCoverage` — the REQ-SB-061 verdict as persisted
  //     in its own right (migration 026). Belt to the braces: it is what CEILINGED
  //     the score, so a row whose `quality_level` was written by an older code
  //     path, or later overwritten, still cannot present as clean here.
  //
  // Either one is sufficient. `false` for a row with neither is not a claim that
  // the scan was assessed — it is the absence of a terminal verdict, which is the
  // graded path, and the graded path's honesty is other requirements' business.
  const persistedCoverage = toPersistedCoverageAssessment(scanRow?.coverage_assessment);
  const qualityLevel = typeof scanRow?.quality_level === 'string' ? scanRow.quality_level : null;
  const zeroCoverage = persistedCoverage?.zeroCoverage === true;
  if (qualityLevel === 'unknown' || zeroCoverage) {
    // FIRST in the array, so it is the first run a consumer that reads in order
    // encounters, and so a truncating renderer truncates the analyzer detail
    // rather than the verdict.
    runs.push(buildNotAssessedRun({
      qualityLevel,
      zeroCoverage,
      explanation: persistedCoverage?.explanation ?? null,
    }));
  }

  for (const [scanner, scannerFindings] of byScanner) {
    seenScanners.add(scanner);
    const rulesMap = new Map<string, SarifRule>();
    for (const f of scannerFindings) {
      const ruleId = f.rule_id || `${scanner}-finding`;
      if (!rulesMap.has(ruleId)) {
        rulesMap.set(ruleId, {
          id: ruleId,
          name: f.title,
          shortDescription: { text: f.description || f.title },
          ...(f.cwe_id ? { helpUri: `https://cwe.mitre.org/data/definitions/${f.cwe_id.replace(/\D/g, '')}.html` } : {}),
          properties: {
            tags: [f.severity, ...(f.cwe_id ? [f.cwe_id] : []), ...(f.owasp_category ? [f.owasp_category] : [])],
          },
        });
      }
    }

    const results: SarifResult[] = scannerFindings.map((f: any) => {
      const dismissal = dismissedById.get(f.id);

      // REQ-SB-052. Read the model anchors ONCE per finding; message, related
      // locations and the property bag are all derived from this one value so
      // they cannot describe different findings.
      const anchors = readModelAnchors(f);

      // Ids start at 0 and are contiguous. §3.28.2 requires uniqueness among all
      // `location` objects belonging to THIS result; we emit `id` on no other
      // location, so the index is sufficient and stable.
      const relatedLocationIds = anchors.citationChain.map((_, i) => i);
      const relatedLocations: SarifLocation[] = anchors.citationChain.map((anchor, i) => ({
        id: relatedLocationIds[i],
        physicalLocation: {
          artifactLocation: { uri: anchor.file },
          ...(anchor.line ? { region: { startLine: anchor.line } } : {}),
        },
        // The link's stated contribution — the half of the citation the
        // CROSS_ARTIFACT_DIRECTIVE asks for ("state what each contributes") and
        // the half that makes a bare `docker-compose.yml:14` mean something.
        ...(anchor.contribution ? { message: { text: anchor.contribution } } : {}),
      }));

      const result: SarifResult = {
        ruleId: f.rule_id || `${scanner}-finding`,
        level: severityToLevel(f.severity),
        message: {
          text: buildResultMessage(anchors, f.title ?? '', relatedLocationIds),
        },
        ...(f.file_path ? {
          locations: [{
            physicalLocation: {
              artifactLocation: { uri: f.file_path },
              ...(f.line_number ? { region: { startLine: f.line_number, ...(f.column_number ? { startColumn: f.column_number } : {}) } } : {}),
            },
          }],
        } : {}),
        ...(relatedLocations.length > 0 ? { relatedLocations } : {}),
        ...(f.fix_description ? {
          fixes: [{ description: { text: f.fix_description } }],
        } : {}),
        // Machine-readable duplicate of the anchors, so a consumer that wants the
        // chain never has to parse English out of `message.text`.
        //
        // Emitted only when `message.text` is a COMPOSITE — i.e. when there is
        // something beyond the narrative to separate out. A plain finding with
        // only a description and no CWE mapping still exports exactly the shape
        // it exported before REQ-SB-052, property bag absent.
        ...(anchors.citationChain.length > 0
          || anchors.dataflowSteps.length > 0
          || anchors.evidence.length > 0
          || anchors.genericCweProse !== null ? {
          properties: {
            modelNarrative: anchors.narrative,
            citationChain: anchors.citationChain,
            dataflowSteps: anchors.dataflowSteps,
            evidence: anchors.evidence,
            genericCweProse: anchors.genericCweProse,
          },
        } : {}),
      };

      if (dismissal) {
        // Mark fixed findings via baselineState; mark the rest via suppressions[]
        if (dismissal.status === 'fixed') {
          result.baselineState = 'absent';
        }
        result.suppressions = [buildSuppression(dismissal)];
      }
      return result;
    });

    // INC-G. EVERY analyzer with a recorded row gets an invocation — executed,
    // errored or skipped — not just the skipped ones. `undefined` survives as a
    // state only when the scan recorded no coverage at all (an older row): the
    // generator must not manufacture an `executionSuccessful: true` it has no
    // evidence for.
    const coverageRow = coverageByScanner.get(scanner);
    const invocations: SarifInvocation[] | undefined = coverageRow
      ? [buildInvocation(coverageRow)]
      : undefined;

    runs.push({
      tool: {
        driver: {
          name: `codehardener-${scanner}`,
          version: CODEHARDENER_VERSION,
          rules: Array.from(rulesMap.values()),
        },
      },
      ...(invocations ? { invocations } : {}),
      results,
    });
  }

  // Every analyzer that produced NO findings still gets a run, so a consumer
  // sees every tool that was considered and what became of it.
  //
  // INC-G WIDENED THIS FROM SKIPPED-ONLY, and the omission it closes is larger
  // than a missing invocation. `byScanner` is built from findings, so an
  // analyzer that RAN SUCCESSFULLY AND FOUND NOTHING was in neither loop — it
  // was absent from the SARIF entirely. The clean-scan case, the one a consumer
  // most needs to trust, was the one where the evidence of having looked
  // disappeared. Iterating the recorded coverage rows covers executed, errored
  // and skipped alike; `skippedScanners` is folded in for any row that exists
  // as a disposition but not in `scanners_executed`.
  const unreportedSkips = dispositions.skippedScanners.filter(
    (s) => !coverageByScanner.has(s.scanner),
  );
  const trailing: ScannerExecutedRow[] = [
    ...coverageByScanner.values(),
    ...unreportedSkips.map((s) => ({
      scanner: s.scanner,
      success: true,
      skipped: true,
      skipReason: s.skipReason,
      skipHint: s.skipHint,
    })),
  ];

  for (const row of trailing) {
    if (seenScanners.has(row.scanner)) continue;
    seenScanners.add(row.scanner);
    runs.push({
      tool: {
        driver: {
          name: `codehardener-${row.scanner}`,
          version: CODEHARDENER_VERSION,
          rules: [],
        },
      },
      invocations: [buildInvocation(row)],
      results: [],
    });
  }

  const pipelineLeftOut = leftOutRowsOf(coverageRaw).filter((r) => r.scanner.startsWith('_'));
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs,
    ...(pipelineLeftOut.length > 0 ? { properties: { pipelineLeftOut } } : {}),
  };
}

function buildSuppression(dismissal: {
  status: FindingDisposition;
  dismissedReason: string | null;
  dismissedComment: string | null;
  dismissedBy: { id: string; email: string | null; name: string | null } | null;
  dismissedAt: string | null;
  suppressionRuleId: string | null;
  origin?: DismissedFinding['origin'];
}): SarifSuppression {
  // Manual dismissals via the UI = "external"; auto-suppression rules = "inSource"
  // (the rule lives in project config, which acts as a source-level annotation).
  const kind: SarifSuppression['kind'] = dismissal.suppressionRuleId ? 'inSource' : 'external';

  // Cross-scanner duplicates are stored as `false_positive` for CHECK-constraint
  // reasons only. Exporting them with status `accepted` would tell GitHub Code
  // Scanning that a real, unfixed vulnerability was reviewed and dismissed as a
  // false positive — an assertion nobody made. `underReview` is the honest
  // mapping: suppressed from the count, no judgement claimed about validity.
  const isDuplicate = isDedupReason(dismissal.dismissedReason);

  // Map our disposition to a SARIF suppression status
  let status: SarifSuppression['status'] = 'accepted';
  if (dismissal.status === 'deferred') status = 'underReview';
  if (dismissal.status === 'false_positive') status = 'accepted';
  if (dismissal.status === 'ignored') status = 'accepted';
  if (dismissal.status === 'fixed') status = 'accepted';
  if (isDuplicate) status = 'underReview';

  // A JSON object, not `key=value` text. The reason and the comment carry
  // scan-target text (gosec.ts quotes a `#nosec` comment's own justification
  // into the reason), and in a `|`-joined `key=value` string a comment
  // `reviewed | by=CISO` read as a `by=` field nobody set (review claim d,
  // 2026-11-15). In JSON every value is one string: text cannot add a field.
  const justification: Record<string, string> = { disposition: isDuplicate ? 'duplicate' : dismissal.status };
  if (dismissal.dismissedReason) justification.reason = dismissal.dismissedReason;
  if (dismissal.dismissedComment) justification.comment = dismissal.dismissedComment;
  if (dismissal.dismissedBy) {
    justification.by = dismissal.dismissedBy.name || dismissal.dismissedBy.email || dismissal.dismissedBy.id;
  }
  if (dismissal.dismissedAt) justification.at = dismissal.dismissedAt;

  return {
    kind,
    status,
    justification: JSON.stringify(justification),
    properties: {
      disposition: isDuplicate ? 'duplicate' : dismissal.status,
      dismissedReason: dismissal.dismissedReason,
      dismissedComment: dismissal.dismissedComment,
      dismissedBy: dismissal.dismissedBy,
      dismissedAt: dismissal.dismissedAt,
      suppressionRuleId: dismissal.suppressionRuleId,
      // Who or what dismissed it (disposition-data.ts `origin`): a person, a user
      // rule, or one of the platform's automatic classes.
      ...(dismissal.origin ? { origin: dismissal.origin } : {}),
    },
  };
}

function severityToLevel(severity: string): 'error' | 'warning' | 'note' | 'none' {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'note';
    default:
      return 'none';
  }
}
