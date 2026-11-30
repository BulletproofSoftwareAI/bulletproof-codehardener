/**
 * GitLab SAST report generator.
 *
 * ── THE DEFECT THIS CLOSES ───────────────────────────────────────────────────
 * `artifacts:reports:sast` is defined against GitLab's OWN SAST report schema,
 * not SARIF. That schema REQUIRES the top-level members `scan`, `version` and
 * `vulnerabilities`; a SARIF 2.1.0 log has none of them. GitLab's integration
 * guide states the consequence plainly:
 *
 *     "Reports that don't pass validation are not ingested by GitLab, and an
 *      error message displays on the corresponding pipeline."
 *     -- https://docs.gitlab.com/development/integrations/secure/
 *
 * So while `integrations/platform-stubs/gitlab-ci.yml` declared `reports:sast`
 * and filled it with SARIF, the GitLab SAST widget rendered ZERO Code Hardener
 * findings, on every project, on every GitLab version — the payload never
 * arrived. The CI template already removed the false declaration (see its header);
 * this module is the other half: something conformant to put back in it.
 *
 * ── THE SCHEMA, AND WHERE IT CAME FROM ───────────────────────────────────────
 * Every field name, enum member and pattern below is taken from the vendored copy
 * of GitLab's published schema that sits next to this file — NOT from memory:
 *
 *   file:   ./gitlab-sast-schema-v15.2.4.json
 *   source: https://gitlab.com/gitlab-org/security-products/security-report-schemas
 *           /-/raw/v15.2.4/dist/sast-report-format.json
 *   tag:    v15.2.4 (commit 55d673fa6484, 2026-03-09) — the latest release, and
 *           byte-identical to `master` for this file
 *   sha256: ee8528a0ccd8ebdfb056b99cbc3001059dfadaffe9b5912aacef3c6199132c91
 *
 * `gitlab-sast-generator.test.ts` validates real generator output against that
 * FILE with ajv, and separately checks the file's sha256 against the constant
 * below — so neither the schema nor the conformance check can be quietly
 * weakened to make a failing report pass.
 *
 * On version selection: GitLab "ingests but warns" on a deprecated schema
 * version, "rejects" a removed one, and validates an unmatched PATCH against the
 * latest vendored PATCH (same doc as above). We therefore declare exactly the
 * version the vendored schema declares of ITSELF, so the version we announce and
 * the schema we were checked against can never drift apart.
 */

import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { getScanDispositions } from './disposition-data.js';
import { leftOutRowsOf, formatLeftOutCount } from './left-out-rows.js';
// The SAME two classifiers every other coverage surface uses. A report-local
// re-derivation of "did this analyzer cover anything, and if not, why not?" would
// be free to disagree with the classification that ceilinged the score and that
// SARIF exported — see the header of `sarif-generator.ts` for the full argument.
// Routing through `classifyScannerEntry` is also why the skipReason members added
// on 2026-08-17 (`llm_no_files_read`, `llm_all_paths_fabricated`) need no
// special-casing here: they are GAP_REASONS, so they arrive already classified.
import { classifyScannerEntry } from '../assurance/quality-score.js';
import { classifyCoverage } from './coverage-state.js';
// The persisted REQ-SB-061 verdict, read — never re-derived. Same narrowing every
// other read path uses.
import { toPersistedCoverageAssessment } from '../assurance/scan-coverage.js';
// The policy ids the SARIF surface already publishes. Imported rather than
// retyped so an operator writing a rule against "the not-assessed marker" names
// ONE string across both export formats.
import { NOT_ASSESSED_RULE_ID } from './sarif-generator.js';
// The same release version `sarif-generator.ts` reports (backend/package.json).
import { CODEHARDENER_VERSION } from '../../version.js';

/** The schema version this generator conforms to. Asserted against the vendored file. */
export const GITLAB_SAST_SCHEMA_VERSION = '15.2.4';

/** The exact schema document this generator was validated against. */
export const GITLAB_SAST_SCHEMA_URL =
  'https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.2.4/dist/sast-report-format.json';

/** sha256 of the vendored schema file. The test asserts the file still hashes to this. */
export const GITLAB_SAST_SCHEMA_SHA256 =
  'ee8528a0ccd8ebdfb056b99cbc3001059dfadaffe9b5912aacef3c6199132c91';


/**
 * Stable ids for the two synthetic vulnerabilities. Stable ON PURPOSE: GitLab
 * tracks vulnerabilities across pipelines, so a constant id collapses the marker
 * to ONE tracked item rather than creating a new one on every scan.
 */
export const NOT_ASSESSED_VULNERABILITY_ID = 'codehardener-scan-not-assessed';
export const COVERAGE_GAP_VULNERABILITY_ID = 'codehardener-coverage-gap';

export const COVERAGE_GAP_RULE_ID = 'codehardener/coverage-gap';

/**
 * The synthetic markers are statements about the WHOLE scan, not about a line of
 * code. `.` is the repository root — the same choice `sarif-generator.ts` makes
 * for its not-assessed result, and for the same reason: a result a consumer
 * cannot place is a result it may not show.
 */
const SCAN_LEVEL_LOCATION_FILE = '.';

/** GitLab's identifier `type` for our own rule ids. Analyzer-specific, per the schema's own note. */
const CODEHARDENER_IDENTIFIER_TYPE = 'codehardener_rule_id';

// ─── Schema-shaped types ──────────────────────────────────────────────────────

/** A `detail_type` value. See `#/definitions/detail_type` in the vendored schema. */
type GitLabDetail =
  | { name: string; description?: string; type: 'text'; value: string }
  | { name: string; description?: string; type: 'named-list'; items: Record<string, GitLabDetail> };

export interface GitLabIdentifier {
  type: string;
  name: string;
  value: string;
  url?: string;
}

export interface GitLabScanMessage {
  /** `#/properties/scan/properties/messages` — info | warn | fatal. */
  level: 'info' | 'warn' | 'fatal';
  value: string;
}

export interface GitLabVulnerability {
  /** Required, minLength 1. */
  id: string;
  /** maxLength 255. */
  name?: string;
  /** maxLength 1048576. */
  description?: string;
  severity?: 'Info' | 'Unknown' | 'Low' | 'Medium' | 'High' | 'Critical';
  /** maxLength 7000. */
  solution?: string;
  /** Required, minItems 1. The FIRST element is GitLab's Primary Identifier. */
  identifiers: GitLabIdentifier[];
  links?: Array<{ name?: string; url: string }>;
  /** Required. Its own members are all optional, so `{}` is legal and honest. */
  location: { file?: string; start_line?: number; end_line?: number };
  details?: Record<string, GitLabDetail>;
}

export interface GitLabScan {
  analyzer: { id: string; name: string; version: string; vendor: { name: string } };
  scanner: { id: string; name: string; version: string; vendor: { name: string } };
  type: 'sast';
  status: 'success' | 'failure';
  /** Pattern ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$ — NO milliseconds, NO zone suffix. */
  start_time: string;
  end_time: string;
  messages?: GitLabScanMessage[];
}

export interface GitLabSastReport {
  schema?: string;
  version: string;
  scan: GitLabScan;
  vulnerabilities: GitLabVulnerability[];
}

/** One row of `scans.scanners_executed`, as persisted by the pipeline. */
interface ScannerExecutedRow {
  scanner: string;
  success?: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  skipHint?: string | null;
  error?: string | null;
  evidence?: { filesAnalyzed?: number | null; coverageSource?: string } | null;
}

// ─── Field mapping ────────────────────────────────────────────────────────────

/**
 * Stored severity -> GitLab's enum (`Info | Unknown | Low | Medium | High | Critical`).
 *
 * An unrecognised value maps to `Unknown` and NOT to a low band. Guessing `Low`
 * for a severity we failed to understand would under-report a finding that might
 * be critical, and `Unknown` is the enum member the schema provides for exactly
 * this. A value outside the enum invalidates the WHOLE report, so the default arm
 * is load-bearing, not decorative.
 */
export function severityToGitLab(severity: unknown): GitLabVulnerability['severity'] {
  switch (typeof severity === 'string' ? severity.toLowerCase() : '') {
    case 'critical': return 'Critical';
    case 'high': return 'High';
    case 'medium': return 'Medium';
    case 'low': return 'Low';
    case 'info': case 'informational': return 'Info';
    default: return 'Unknown';
  }
}

/**
 * Format a timestamp to the schema's pattern: `yyyy-mm-ddThh:mm:ss`, UTC, with no
 * fractional seconds and no `Z`.
 *
 * THE TRAP THIS AVOIDS. `new Date().toISOString()` yields
 * `2026-08-17T10:15:30.123Z`, which fails the pattern. The report is then rejected
 * whole, the widget stays empty, and the only symptom is a pipeline message nobody
 * reads — the same silent-nonarrival failure this module exists to end.
 * Returns `null` for anything unparseable, so a caller must decide deliberately.
 */
export function toGitLabTimestamp(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const d = value instanceof Date ? value : new Date(String(value));
  if (Number.isNaN(d.getTime())) return null;
  return formatGitLabTimestamp(d);
}

/** The ONE place the schema's timestamp shape is produced. */
function formatGitLabTimestamp(d: Date): string {
  return d.toISOString().slice(0, 19);
}

/**
 * "Now", schema-shaped. TOTAL by construction — the last-resort substitute when a
 * scan recorded no usable timestamp at all. It is total on purpose: `start_time`
 * and `end_time` are REQUIRED, so a nullable fallback here would leave the whole
 * report invalid and un-ingested over a missing clock reading. Every use of it is
 * disclosed in `scan.messages`.
 */
function nowGitLabTimestamp(): string {
  return formatGitLabTimestamp(new Date());
}

function truncate(s: string, max: number): string {
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}

/**
 * Build a vulnerability's `identifiers`. REQUIRED with `minItems: 1`.
 *
 * The first element is GitLab's Primary Identifier, which tracking and
 * deduplication key on, so it is the STABLE RULE ID — not the CWE, which is
 * shared by thousands of unrelated findings and would collapse them into one.
 * A finding with no rule id at all still gets a primary derived from its scanner,
 * because an empty `identifiers` array invalidates the entire report and would
 * take every other finding down with it.
 */
function buildIdentifiers(f: Record<string, unknown>, scanner: string): GitLabIdentifier[] {
  const ruleId = typeof f.rule_id === 'string' && f.rule_id.length > 0
    ? f.rule_id
    : `${scanner}-finding`;

  const identifiers: GitLabIdentifier[] = [
    { type: CODEHARDENER_IDENTIFIER_TYPE, name: ruleId, value: ruleId },
  ];

  const cwe = typeof f.cwe_id === 'string' ? f.cwe_id.replace(/\D/g, '') : '';
  if (cwe.length > 0) {
    identifiers.push({
      type: 'cwe',
      name: `CWE-${cwe}`,
      value: cwe,
      url: `https://cwe.mitre.org/data/definitions/${cwe}.html`,
    });
  }

  const owasp = typeof f.owasp_category === 'string' ? f.owasp_category : '';
  if (owasp.length > 0) {
    // No `url`: the schema constrains it to ^(https?|ftp)://.+ and we have no
    // per-category URL we can construct correctly, so it is omitted rather than
    // guessed into a 404.
    identifiers.push({ type: 'owasp', name: owasp, value: owasp });
  }

  return identifiers;
}

// ─── Coverage: the house rule, in GitLab's vocabulary ─────────────────────────

/**
 * ── HOW COVERAGE GAPS ARE REPRESENTED, AND WHY ───────────────────────────────
 *
 * The rule: a Code Hardener report must never present an ABSENT analyzer as a
 * CLEAN one. `sarif-generator.ts` satisfies it with one `invocation` per analyzer
 * carrying `executionSuccessful` plus a `toolExecutionNotification`.
 *
 * GITLAB'S SAST SCHEMA HAS NO EQUIVALENT, AND THIS IS A REAL LIMITATION, NOT A
 * STYLISTIC ONE. The schema models ONE report produced by ONE analyzer wrapping
 * ONE scanner: `scan.analyzer` and `scan.scanner` are single objects, there is no
 * per-analyzer array, no invocation record, and no property bag on `scan`. Code
 * Hardener runs 70+ analyzers into a single report. Per-analyzer coverage
 * therefore CANNOT be expressed structurally in this format. It can only be
 * expressed as (a) prose in `scan.messages`, and (b) a `details` named-list hung
 * off a vulnerability. That is stated here explicitly because an unacknowledged
 * limitation is how "we did not look" becomes "we looked and found nothing".
 *
 * Given that, three mechanisms are used together:
 *
 *  1. `scan.messages[]` — one entry per analyzer that produced no reading:
 *     `warn` for a gap or an error, `info` for a genuine not-applicable, plus an
 *     `info` summary naming the analyzers that DID read. This is the closest
 *     analogue of `toolExecutionNotifications`. It is NOT sufficient on its own:
 *     GitLab's own documentation says nothing about surfacing `scan.messages` in
 *     the SAST widget, so this channel must be assumed invisible to the reader.
 *
 *  2. `scan.status` — `failure` if and ONLY IF the scan is NOT ASSESSED. A scan
 *     that graded normally with some analyzers missing is partial, not failed,
 *     and the schema has no "partial" state (`partial_scan` means differential
 *     mode only). Reporting `failure` for one crashed analyzer out of seventy
 *     would be this surface inventing a verdict that disagrees with the one the
 *     scan was stored under and that the CI gates act on.
 *
 *  3. A SYNTHETIC VULNERABILITY — the only mechanism the widget actually renders.
 *     Operator ruling Q34 recorded this as a MEASURED INSUFFICIENCY for SARIF:
 *     run-level metadata did not stop consumers reading a zero-result document as
 *     clean, because CONSUMERS COUNT RESULTS. GitLab's SAST widget counts
 *     `vulnerabilities`. So:
 *
 *       - NOT ASSESSED (persisted `quality_level === 'unknown'`, or persisted
 *         `coverage_assessment.zeroCoverage`) emits a `Critical` marker. Critical
 *         because REQ-SB-061 makes this a hard FAIL that `gitlab-ci.yml` already
 *         exits 1 on; the export must not be more permissive than the gate.
 *
 *       - GAPS ON A GRADED SCAN emit an `Info` marker enumerating them. `Info` is
 *         a deliberate calibration, not timidity. It RENDERS, so the absence is
 *         visible on the surface the reader actually looks at — but it does not
 *         trip GitLab severity gates or MR approval rules, because the coverage
 *         gap has ALREADY been priced by the quality score's ceiling, and gating
 *         it a second time here would be a third opinion on a scan the product
 *         itself grades as passing. `quality-score.ts` makes the companion
 *         argument in its own words: a signal that fires identically on almost
 *         every scan "carries no information" and "trains people to ignore the
 *         coverage signal entirely". Profile exclusions are real gaps and appear
 *         on most scans, so a Critical here would be exactly that dead alarm.
 *
 *     Neither marker claims to be a finding about the code, and both say so in
 *     their name, description and rule identifier.
 */
interface CoverageAssessmentForReport {
  messages: GitLabScanMessage[];
  /** Analyzers that produced no reading and should have: gap, errored, ambiguous. */
  gapScanners: string[];
  /** Per-analyzer facts, machine-readable, for the marker's `details`. */
  details: Record<string, GitLabDetail>;
  coveredCount: number;
  /** True when the scan recorded no per-analyzer coverage at all. */
  noCoverageRecorded: boolean;
}

function assessCoverage(rows: ScannerExecutedRow[]): CoverageAssessmentForReport {
  const messages: GitLabScanMessage[] = [];
  const gapScanners: string[] = [];
  const details: Record<string, GitLabDetail> = {};
  const covered: string[] = [];

  for (const row of rows) {
    const entry = {
      scanner: row.scanner,
      success: row.success === true,
      skipped: row.skipped === true,
      skipReason: row.skipReason ?? null,
      error: row.error ?? null,
    };
    const { classification, reason } = classifyScannerEntry(entry);
    const { coverageState, filesScanned } = classifyCoverage({
      success: entry.success,
      skipped: entry.skipped,
      evidence: row.evidence ?? null,
    });

    const facts = [
      `classification=${classification}`,
      `coverage=${coverageState}`,
      // Present ONLY when measured. A `not_measured` analyzer omits the key
      // entirely rather than reporting a 0 that reads as "scanned nothing".
      ...(coverageState === 'measured' ? [`filesScanned=${filesScanned}`] : []),
      // Free text (a skip reason, tool output, an operator hint with a target URL)
      // as a JSON string literal: a ` · ` or `key=` inside it stays inside the
      // quotes, so a tool's output cannot add a fact (review claim d, 2026-11-15).
      ...(reason ? [`reason=${JSON.stringify(reason)}`] : []),
      ...(row.error ? [`error=${JSON.stringify(row.error)}`] : []),
      ...(row.skipHint ? [`hint=${JSON.stringify(row.skipHint)}`] : []),
    ].join(' · ');

    details[row.scanner] = { name: row.scanner, type: 'text', value: facts };

    if (classification === 'covered') {
      covered.push(
        coverageState === 'measured' ? `${row.scanner} (${filesScanned} files)` : `${row.scanner} (files not measured)`,
      );
      continue;
    }

    if (classification === 'not_applicable') {
      messages.push({
        level: 'info',
        value: `Analyzer '${row.scanner}' was not applicable to this project (${reason ?? 'no reason recorded'}). Nothing to scan is not the same as nothing found.`,
      });
      continue;
    }

    // gap | errored | ambiguous — all three are absences of a reading, and
    // `ambiguous` (an unrecognised reason) is reported as the gap the scorer
    // treated it as. Fail closed, same as every other surface.
    gapScanners.push(row.scanner);
    messages.push({
      level: 'warn',
      value: classification === 'errored'
        ? `Analyzer '${row.scanner}' FAILED and produced no reading (${reason ?? 'errored'})${row.error ? `: ${row.error}` : ''}. This is a coverage gap, not a clean result.`
        : `Analyzer '${row.scanner}' produced no reading (skipReason=${reason ?? 'unreported'})${row.skipHint ? ` — ${row.skipHint}` : ''}. This is a coverage gap, not a clean result.`,
    });
  }

  const noCoverageRecorded = rows.length === 0;

  // The summary goes FIRST, so a reader who stops after one line learns what was
  // actually read before learning what was not.
  messages.unshift(
    noCoverageRecorded
      ? {
        level: 'warn',
        value: 'This scan recorded no per-analyzer coverage at all, so this report cannot show that any analyzer read anything. Absence of vulnerabilities below is NOT evidence of a clean codebase.',
      }
      : {
        level: 'info',
        value: `${covered.length} analyzer(s) produced a reading: ${covered.length > 0 ? covered.join(', ') : 'none'}.`,
      },
  );

  return { messages, gapScanners, details, coveredCount: covered.length, noCoverageRecorded };
}

function buildNotAssessedVulnerability(
  verdict: { qualityLevel: string | null; zeroCoverage: boolean; explanation: string | null },
  details: Record<string, GitLabDetail>,
): GitLabVulnerability {
  const description =
    'Code Hardener could not assess this code: the scan\'s verdict is "unknown" — not assessed. '
    + 'No analyzer produced a usable reading: either no analyzer was dispatched at all, or every '
    + 'dispatched analyzer failed, skipped, or read zero files (REQ-SB-061 / operator ruling Q22). '
    + 'THIS REPORT IS NOT A CLEAN RESULT. The absence of other vulnerabilities is an artefact of '
    + 'nothing having been read, not evidence that nothing is wrong.'
    + (verdict.explanation ? ` Coverage assessment: ${verdict.explanation}` : '')
    + ` Persisted verdict: quality_level=${verdict.qualityLevel ?? 'none'}, zeroCoverage=${verdict.zeroCoverage}.`;

  return {
    id: NOT_ASSESSED_VULNERABILITY_ID,
    name: 'Code Hardener could not assess this code (scan not assessed)',
    description,
    severity: 'Critical',
    solution:
      'Do not treat this pipeline as a passing security check. Open the scan\'s coverage report to see, '
      + 'per analyzer, why no reading was produced, and re-run once the cause is addressed.',
    identifiers: [{
      type: CODEHARDENER_IDENTIFIER_TYPE,
      name: NOT_ASSESSED_RULE_ID,
      value: NOT_ASSESSED_RULE_ID,
    }],
    location: { file: SCAN_LEVEL_LOCATION_FILE },
    ...(Object.keys(details).length > 0
      ? { details: { analyzer_coverage: { name: 'Analyzer coverage', description: 'Per-analyzer coverage as persisted on the scan.', type: 'named-list' as const, items: details } } }
      : {}),
  };
}

function buildCoverageGapVulnerability(
  gapScanners: string[],
  noCoverageRecorded: boolean,
  details: Record<string, GitLabDetail>,
): GitLabVulnerability {
  const description = noCoverageRecorded
    ? 'This scan recorded no per-analyzer coverage, so Code Hardener cannot show that any analyzer read '
      + 'anything. The vulnerability list in this report is therefore not evidence of a clean codebase.'
    : `${gapScanners.length} analyzer(s) produced no reading on this scan: ${gapScanners.join(', ')}. `
      + 'Anything those analyzers would have found is absent from this report. This is an informational '
      + 'coverage record, NOT a defect in your code — it is reported so that an analyzer which did not run '
      + 'is never mistaken for one that ran and found nothing.';

  return {
    id: COVERAGE_GAP_VULNERABILITY_ID,
    name: 'Incomplete analyzer coverage on this scan',
    description,
    // Info by deliberate calibration — see the block comment above `assessCoverage`.
    severity: 'Info',
    solution:
      'Review the per-analyzer coverage in this report\'s details, or the scan\'s coverage report in Code '
      + 'Hardener, to decide whether the missing analyzers matter for this project.',
    identifiers: [{
      type: CODEHARDENER_IDENTIFIER_TYPE,
      name: COVERAGE_GAP_RULE_ID,
      value: COVERAGE_GAP_RULE_ID,
    }],
    location: { file: SCAN_LEVEL_LOCATION_FILE },
    ...(Object.keys(details).length > 0
      ? { details: { analyzer_coverage: { name: 'Analyzer coverage', description: 'Per-analyzer coverage as persisted on the scan.', type: 'named-list' as const, items: details } } }
      : {}),
  };
}

// ─── Entry point ──────────────────────────────────────────────────────────────

export async function generateGitLabSastReport(
  scanId: string,
  userId: string,
): Promise<GitLabSastReport> {
  const [findingsResult, dispositions, scanResult] = await Promise.all([
    // The same projection and the same ownership join `sarif-generator.ts` uses.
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
    // Widened past SARIF's projection by `started_at`/`completed_at`/`created_at`,
    // because the GitLab schema REQUIRES `scan.start_time` and `scan.end_time` and
    // there is nowhere else to get them.
    db.execute(sql`
      SELECT scanners_executed, quality_level, coverage_assessment, started_at, completed_at, created_at
      FROM scans WHERE id = ${scanId}
    `),
  ]);

  const findings = findingsResult.rows as Array<Record<string, unknown>>;
  const scanRow = scanResult.rows[0] as Record<string, unknown> | undefined;

  // ── Per-analyzer coverage rows. `_`-prefixed pseudo-scanner audit rows are
  // excluded: they are not analyzers. Same exclusion as every other surface.
  const coverageRows: ScannerExecutedRow[] = [];
  if (Array.isArray(scanRow?.scanners_executed)) {
    for (const item of scanRow.scanners_executed as ScannerExecutedRow[]) {
      if (!item || typeof item !== 'object') continue;
      if (typeof item.scanner !== 'string' || item.scanner.length === 0) continue;
      if (item.scanner.startsWith('_')) continue;
      coverageRows.push(item);
    }
  }
  const coverage = assessCoverage(coverageRows);
  const messages: GitLabScanMessage[] = [...coverage.messages];

  // "Nothing hidden": one info message per rule that left something out by
  // default, from the analyzers' rows and the pipeline's own `_` rows alike
  // (a skipped or failed row reports none).
  for (const e of leftOutRowsOf(scanRow?.scanners_executed)) {
    messages.push({
      level: 'info',
      value: `Left out by default by '${e.scanner}' (${e.rule}): ${e.what} Count: ${formatLeftOutCount(e)}. Why: ${e.why} Source: ${e.source}`,
    });
  }

  // ── Timestamps. Required by the schema, so a missing pair cannot simply be
  // omitted — but a substituted one is DISCLOSED rather than silently invented.
  let startTime = toGitLabTimestamp(scanRow?.started_at);
  let endTime = toGitLabTimestamp(scanRow?.completed_at);
  if (startTime === null || endTime === null) {
    const fallback = toGitLabTimestamp(scanRow?.created_at) ?? nowGitLabTimestamp();
    messages.push({
      level: 'warn',
      value: `This scan did not record a start and end timestamp; the timestamp shown is a substitute (${fallback}) and is not a measurement of when the scan ran.`,
    });
    startTime = startTime ?? fallback;
    endTime = endTime ?? fallback;
  }

  // ── The persisted verdict. TWO reads of stored state, no third opinion — the
  // same pair, in the same order, as `sarif-generator.ts`.
  const persistedCoverage = toPersistedCoverageAssessment(scanRow?.coverage_assessment);
  const qualityLevel = typeof scanRow?.quality_level === 'string' ? scanRow.quality_level : null;
  const zeroCoverage = persistedCoverage?.zeroCoverage === true;
  const notAssessed = qualityLevel === 'unknown' || zeroCoverage;

  // ── Dismissed findings are EXCLUDED, and the exclusion is disclosed.
  //
  // GitLab's SAST schema has NO suppression construct — nothing corresponding to
  // SARIF's `suppressions[]`. The only adjacent member is `flags`, whose single
  // enum value is `flagged-as-likely-false-positive`, which would assert a
  // judgement nobody made about a `deferred`, `fixed` or cross-scanner-duplicate
  // disposition. Exporting a dismissed finding unflagged is worse still: GitLab
  // would ingest it as an ACTIVE vulnerability, reopening in the widget what the
  // operator dismissed in Code Hardener. So they are withheld, and the count is
  // stated in `scan.messages` so the export is never quietly smaller than the scan.
  const dismissedIds = new Set(dispositions.dismissedFindings.map((d) => d.id));

  const vulnerabilities: GitLabVulnerability[] = [];

  if (notAssessed) {
    // FIRST in the array, so a truncating renderer truncates detail and not the verdict.
    vulnerabilities.push(buildNotAssessedVulnerability(
      { qualityLevel, zeroCoverage, explanation: persistedCoverage?.explanation ?? null },
      coverage.details,
    ));
    messages.push({
      level: 'fatal',
      value: 'Code Hardener could not assess this code (verdict "unknown" — not assessed). This report is not a clean result.',
    });
  }

  if (coverage.gapScanners.length > 0 || coverage.noCoverageRecorded) {
    vulnerabilities.push(buildCoverageGapVulnerability(
      coverage.gapScanners,
      coverage.noCoverageRecorded,
      coverage.details,
    ));
  }

  let excluded = 0;
  for (const f of findings) {
    const id = typeof f.id === 'string' ? f.id : '';
    if (id.length === 0) continue;
    if (dismissedIds.has(id)) { excluded += 1; continue; }

    const scanner = (typeof f.scanner === 'string' && f.scanner) || (typeof f.tool_name === 'string' && f.tool_name) || 'unknown';
    const title = typeof f.title === 'string' ? f.title : 'Untitled finding';
    const description = typeof f.description === 'string' && f.description.length > 0 ? f.description : title;

    const location: GitLabVulnerability['location'] = {};
    if (typeof f.file_path === 'string' && f.file_path.length > 0) location.file = f.file_path;
    if (typeof f.line_number === 'number' && Number.isFinite(f.line_number)) location.start_line = f.line_number;

    vulnerabilities.push({
      id,
      name: truncate(title, 255),
      description: truncate(description, 1048576),
      severity: severityToGitLab(f.severity),
      ...(typeof f.fix_description === 'string' && f.fix_description.length > 0
        ? { solution: truncate(f.fix_description, 7000) }
        : {}),
      identifiers: buildIdentifiers(f, scanner),
      location,
    });
  }

  if (excluded > 0) {
    messages.push({
      level: 'info',
      value: `${excluded} finding(s) dismissed or suppressed in Code Hardener are omitted from this report. GitLab's SAST schema has no suppression construct, so exporting them would reopen them here as active vulnerabilities.`,
    });
  }

  return {
    schema: GITLAB_SAST_SCHEMA_URL,
    version: GITLAB_SAST_SCHEMA_VERSION,
    scan: {
      analyzer: {
        id: 'codehardener',
        name: 'Code Hardener',
        version: CODEHARDENER_VERSION,
        vendor: { name: 'Code Hardener' },
      },
      scanner: {
        id: 'codehardener-assurance-layer',
        name: 'Code Hardener Assurance Layer',
        version: CODEHARDENER_VERSION,
        vendor: { name: 'Code Hardener' },
      },
      type: 'sast',
      // `failure` iff the scan produced no usable reading. See the block comment
      // above `assessCoverage` for why a partial scan is not a failed one.
      status: notAssessed ? 'failure' : 'success',
      start_time: startTime,
      end_time: endTime,
      ...(messages.length > 0 ? { messages } : {}),
    },
    vulnerabilities,
  };
}
