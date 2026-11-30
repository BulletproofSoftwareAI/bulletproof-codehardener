import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { getScanDispositions, type ScanDispositions, type DismissedFinding, type FindingDisposition } from './disposition-data.js';
// REQ-SB-SEC-057: the SAME redaction mechanism the scanner read boundary uses.
import { redactSecrets } from '../scanners/redact-secrets.js';
import { isDedupReason } from '../scanners/cross-scanner-dedup.js';
import { leftOutRowsOf, formatLeftOutCount, type LeftOutRow } from './left-out-rows.js';
import { sanitizeScanPath } from '../scanners/scan-target-files.js';
import { AUTOMATIC_DISMISSAL_CLASSES, DISMISSAL_ORIGIN_LABELS, type DismissalOrigin } from '../assurance/dismissal-reasons.js';
// REQ-SB-052: the shared model-anchor reader. Same import, same function, same
// values as `sarif-generator.ts` and `findings.controller.ts` — see that
// module's header for why three local readers would reopen the defect.
import {
  readModelAnchors,
  formatAnchorLocation,
  GENERIC_CWE_PROSE_LABEL,
} from './finding-anchors.js';
// INC-G. Coverage facts are SERVED, never composed here.
//
// `classifyScannerEntry` is the single source of truth for "did this analyzer
// cover anything, and if not, why not?" — the same function that ceilinged the
// score and the same one INC-E's signed predicate uses. Importing it (rather
// than mirroring the gap/not-applicable vocabulary into a report-local table)
// is operator decision D3: a third copy of `kind` would be free to drift from
// the one that reduced the number, which is precisely the defect INC-F's
// parity test exists to catch.
//
// `classifyCoverage` is likewise mandatory — `coverage-state.ts`'s header is
// binding on every backend surface that renders per-scanner file counts, so a
// report-local read of `evidence.filesAnalyzed` would be a violation, not a
// shortcut.
import { calculateQualityScore, classifyScannerEntry, type CoverageAssessment } from '../assurance/quality-score.js';
import { toCoverageEntries, toPersistedCoverageAssessment } from '../assurance/scan-coverage.js';
import { splitOpenCounts } from '../assurance/open-findings.js';
import { classifyCoverage, COVERAGE_NOT_MEASURED_LABEL } from './coverage-state.js';
import type { ParsedThreat } from '../../types/index.js';
import { CODEHARDENER_VERSION } from '../../version.js';

// ─── §11 B1: markdown-injection defense for LLM-sourced fields ────────────────

/**
 * Escape markdown control characters in an LLM/scan-sourced string so attacker
 * content embedded in a finding cannot break out of its cell/inline context or
 * forge structure (spec §11 B1). Escapes `|`, backticks, `[`, `]`, `<`, `>` and
 * neutralizes leading block markers (#, >, -, *, +, =, ~, and `1.` / `1)`).
 *
 * `=` and `~` are there for a value that keeps its newlines (a description, a
 * fix): a line of `===` under a line of text makes that text a heading, and a
 * line of `~~~` opens a code block that runs to the end of the report.
 */
export function escapeMarkdownField(s: string | null | undefined): string {
  if (s == null) return '';
  let out = String(s)
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]');
  // Neutralize leading line markers (#, >, -, *, +, =, ~) that would forge headings/quotes/lists/fences.
  // Done BEFORE angle-bracket encoding so a leading `>` is backslash-escaped here.
  out = out.replace(/^(\s*)([#>\-*+=~]+)/gm, (_m, ws: string, marks: string) => `${ws}${marks.replace(/[#>\-*+=~]/g, (c) => '\\' + c)}`);
  // An ordered-list marker (`1.` or `1)` followed by a space or the line's end).
  out = out.replace(/^(\s*\d{1,9})([.)])(?=\s|$)/gm, '$1\\$2');
  // Encode angle brackets last so HTML/JSX cannot be injected.
  out = out.replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return out;
}

/**
 * Flatten a scanner-supplied string into something safe to truncate and drop
 * into a single table cell: collapse every whitespace run (including newlines,
 * which would otherwise terminate the table row) to one space, then truncate.
 *
 * Truncation happens on the RAW text and must run BEFORE escapeMarkdownField,
 * never after: slicing escaped text can cut an escape sequence in half and
 * leave a dangling backslash that re-exposes the very character it was hiding.
 */
export function collapseToCell(s: string | null | undefined, maxLength: number): string {
  if (s == null) return '';
  return String(s).replace(/\s+/g, ' ').trim().slice(0, maxLength);
}

/**
 * A scan-target path (with its `:line`) as an inline code span it cannot break
 * out of. A path is the scanned repository's own name, and Linux allows a
 * backtick, `<`, `[` and a newline in one: inside single backticks, a backtick
 * closed the span and the rest rendered as live Markdown (a link, an image,
 * HTML; markdown-generator.injection.test.ts). The span's fence is one backtick
 * longer than the longest run inside it (CommonMark 6.1: a shorter run cannot
 * close it), padded with a space when the text starts or ends with a backtick;
 * control characters are written as `\xNN` (`sanitizeScanPath`), so a newline
 * cannot end the line.
 */
export function pathCodeSpan(path: string, line?: number | null): string {
  return codeSpan(`${sanitizeScanPath(path)}${line ? `:${line}` : ''}`);
}

/**
 * One line of scan-supplied text (a rule id, a scanner name, a commit) as an
 * inline code span it cannot close: the fence rule of `pathCodeSpan`, after
 * `collapseToCell` (a newline would end the line the span is on). For text
 * OUTSIDE a table: in a table cell a `|` splits the cell even inside a code
 * span, so cells use `escapeMarkdownField` between the backticks instead.
 */
function inlineCodeSpan(s: string | null | undefined, maxLength: number): string {
  return codeSpan(collapseToCell(s, maxLength));
}

function codeSpan(text: string): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = '`'.repeat(longest + 1);
  const pad = text.startsWith('`') || text.endsWith('`') ? ' ' : '';
  return `${fence}${pad}${text}${pad}${fence}`;
}

/**
 * Break any embedded ``` fence sequences so attacker content inside a fenced
 * block cannot close the fence early and inject live markdown (spec §11 B1/R4).
 */
export function neutralizeFences(s: string | null | undefined): string {
  if (s == null) return '';
  // Insert a zero-width space between backticks of any run of 3+ to break the fence.
  return String(s).replace(/`{3,}/g, (m) => m.split('').join('​'));
}

export interface MarkdownReportOptions {
  scanId: string;
  userId: string;
  includeInfo?: boolean;       // include info-severity findings (default false)
  maxFindingsPerSeverity?: number;  // default 50
  minSeverity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

export async function generateMarkdownReport(options: MarkdownReportOptions): Promise<string> {
  const { scanId, userId, includeInfo = false, maxFindingsPerSeverity = 50, minSeverity } = options;

  // 1. Fetch scan metadata
  const scanResult = await db.execute(sql`
    SELECT s.*, p.name as project_name, p.repo_url
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE s.id = ${scanId}
    AND p.user_id = ${userId}
  `);

  if (scanResult.rows.length === 0) {
    throw new Error('Scan not found');
  }

  const scan = scanResult.rows[0] as any;

  // 2. Fetch open findings ordered by severity (suppressed/dismissed shown in appendix)
  const severityFilter = minSeverity ? getSeverityFilter(minSeverity) : (includeInfo ? [] : ['info']);

  const [findingsResult, dispositions] = await Promise.all([
    db.execute(sql`
      SELECT * FROM findings
      WHERE scan_id = ${scanId}
        AND status = 'open'
      ${severityFilter.length > 0 ? sql`AND severity NOT IN (${sql.raw(severityFilter.map(s => `'${s}'`).join(','))})` : sql``}
      ORDER BY
        CASE severity
          WHEN 'critical' THEN 1
          WHEN 'high' THEN 2
          WHEN 'medium' THEN 3
          WHEN 'low' THEN 4
          WHEN 'info' THEN 5
        END,
        created_at DESC
    `),
    getScanDispositions(scanId),
  ]);

  const findings = findingsResult.rows as any[];

  // 3. Build markdown
  const lines: string[] = [];

  // Header
  // The project's name is typed by a user; branch, commit and profile arrive with the scan request.
  lines.push(`# Security Scan Report: ${escapeMarkdownField(collapseToCell(scan.project_name, 200))}`);
  lines.push('');
  lines.push(`**Scan ID:** \`${scan.id}\``);
  lines.push(`**Date:** ${new Date(scan.completed_at || scan.created_at).toISOString()}`);
  lines.push(`**Score:** ${scan.score ?? 'N/A'}/1000 (${scan.quality_level || 'unknown'})`);

  // INC-G — the not-assessed banner, BESIDE the score rather than in an
  // appendix. A reader must not be able to see the number without the caveat;
  // an appendix is a caveat you can miss, and the number is the thing that gets
  // quoted. Same three-state contract the dashboard's ScoreGauge renders, and
  // every word of it is the assessment's own `explanation` — the field
  // `CoverageAssessment` documents as "never empty when ceilingApplied is true".
  const coverageAssessment = assessScanCoverage(scan);
  lines.push(...renderCoverageBanner(coverageAssessment));

  lines.push(`**Branch:** ${escapeMarkdownField(collapseToCell(scan.branch, 200)) || 'N/A'} | **Commit:** ${inlineCodeSpan(scan.commit_sha || 'N/A', 64)}`);
  lines.push(`**Profile:** ${escapeMarkdownField(collapseToCell(scan.profile, 50)) || 'standard'}`);
  lines.push('');

  // Summary table
  const counts = parseFindingsCount(scan.findings_count);
  lines.push('## Summary');
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('|----------|-------|');
  lines.push(`| Critical | ${counts.critical} |`);
  lines.push(`| High | ${counts.high} |`);
  lines.push(`| Medium | ${counts.medium} |`);
  lines.push(`| Low | ${counts.low} |`);
  lines.push(`| Info | ${counts.info} |`);
  lines.push(`| **Total (open)** | **${counts.total}** |`);
  // "Zero open" (operator ruling 2026-11-29): the open findings that still need
  // work are low and above. The Info row above counts the rest.
  lines.push(`| **Needs work (open, low and above)** | **${splitOpenCounts(counts).actionable}** |`);
  lines.push('');

  // Disposition summary inline so the reader knows the live numbers exclude these
  const dispSummary = dispositions.summary;
  if (dispSummary.totalDismissed > 0 || dispSummary.skippedScannerCount > 0) {
    lines.push('> **Note:** The counts above reflect _open_ findings only.');
    if (dispSummary.totalDismissed > 0) {
      const parts: string[] = [];
      if (dispSummary.byStatus.false_positive > 0) parts.push(`${dispSummary.byStatus.false_positive} false positive`);
      if (dispSummary.byStatus.deferred > 0) parts.push(`${dispSummary.byStatus.deferred} accepted (deferred)`);
      if (dispSummary.byStatus.ignored > 0) parts.push(`${dispSummary.byStatus.ignored} ignored`);
      if (dispSummary.byStatus.fixed > 0) parts.push(`${dispSummary.byStatus.fixed} fixed`);
      lines.push(`> ${dispSummary.totalDismissed} additional finding(s) excluded — ${parts.join(', ')} — see "Suppressed & Dismissed Findings" below.`);
    }
    if (dispSummary.skippedScannerCount > 0) {
      lines.push(`> ${dispSummary.skippedScannerCount} scanner(s) were skipped — see "Skipped Scanners" below.`);
    }
    lines.push('');
  }

  // Scanners executed table
  const scanners = parseScannerExecuted(scan.scanners_executed);
  if (scanners.length > 0) {
    lines.push('## Scanners Executed');
    lines.push('');
    lines.push('| Scanner | Status | Coverage | Findings | Duration | Notes |');
    lines.push('|---------|--------|----------|----------|----------|-------|');
    for (const s of scanners) {
      const status = s.skipped ? 'skipped' : s.success ? 'pass' : 'fail';
      let notes = '';
      if (s.skipped && s.skipReason) {
        notes = `_skipped: ${escapeMarkdownField(collapseToCell(s.skipReason, 80))}_`;
      } else if (!s.success && !s.skipped && s.error) {
        notes = `_error: ${escapeMarkdownField(collapseToCell(s.error, 80))}_`;
      }
      lines.push(
        `| ${escapeMarkdownField(collapseToCell(s.scanner, 60))} | ${status} | ${coverageCell(s)} | ${escapeMarkdownField(collapseToCell(String(s.findings ?? ''), 20))} | ${(s.duration / 1000).toFixed(1)}s | ${notes} |`,
      );
    }
    lines.push('');
  }

  // "Nothing hidden" (2026-11-14): what the scanners and the pipeline's own stages
  // left out by default, per rule, from `evidence.leftOut` in scanners_executed.
  lines.push(...renderLeftOutSection(leftOutRowsOf(scan.scanners_executed)));

  // Severities the report does not list unless asked: said where the severity
  // sections start, with the number of open findings hidden and how to list them.
  lines.push(...renderHiddenSeverities(counts, minSeverity ? getSeverityFilter(minSeverity) : [], includeInfo));

  // Findings by severity
  for (const severity of ['critical', 'high', 'medium', 'low', 'info']) {
    const severityFindings = findings.filter(f => f.severity === severity);
    if (severityFindings.length === 0) continue;
    if (severity === 'info' && !includeInfo) continue;

    lines.push(`## ${capitalize(severity)} Findings (${severityFindings.length})`);
    lines.push('');

    const displayFindings = severityFindings.slice(0, maxFindingsPerSeverity);

    if (severity === 'low' || severity === 'info') {
      // Condensed format for low/info
      for (const f of displayFindings) {
        const location = f.file_path ? pathCodeSpan(f.file_path, f.line_number) : 'N/A';
        // Escaped like every other title: deepeval.ts, for one, puts the file's path in its titles.
        lines.push(`- **${escapeMarkdownField(f.rule_id || f.scanner)}**: ${escapeMarkdownField(collapseToCell(f.title, 300))} (${location})`);
      }
      lines.push('');
    } else {
      // Full detail for critical/high/medium
      for (const f of displayFindings) {
        lines.push(renderFinding(f, severity));
      }
    }

    if (severityFindings.length > maxFindingsPerSeverity) {
      lines.push(`> ... and ${severityFindings.length - maxFindingsPerSeverity} more ${severity} findings`);
      lines.push('');
    }
  }

  // Candidate Patches (LLM-generated) — joined to this scan's findings.
  const patchRows = await fetchCandidatePatches(scanId);
  if (patchRows.length > 0) {
    lines.push('## Candidate Patches (LLM-generated)');
    lines.push('');
    lines.push('> ⚠️ These candidate patches were authored by an LLM reading source code. They were NOT compiled, run, or re-attacked. Validation notes are LLM self-assessment, unverified. Patches are never auto-applied — review carefully before use.');
    lines.push('');
    for (const p of patchRows) {
      const location = p.filePath ? pathCodeSpan(p.filePath, p.lineNumber) : '_(no file)_';
      lines.push(`### ${escapeMarkdownField(collapseToCell(p.findingTitle, 300))} — ${location}`);
      lines.push('');
      lines.push('```diff');
      lines.push(neutralizeFences(p.patchDiff));
      lines.push('```');
      lines.push('');
      if (p.rationale) {
        lines.push(`**Rationale:** ${escapeMarkdownField(p.rationale)}`);
        lines.push('');
      }
      if (p.validationNotes) {
        lines.push(`**Validation notes (LLM self-assessment, unverified):** ${escapeMarkdownField(p.validationNotes)}`);
        lines.push('');
      }
      lines.push('---');
      lines.push('');
    }
  }

  // Threat Model Summary — rendered from parsed threats_json fields (never raw markdown; §11 B1).
  const threatModel = await fetchThreatModel(scanId);
  if (threatModel) {
    lines.push(...renderThreatModelSummary(threatModel));
  }

  // Appendix: skipped scanners, SPLIT BY COVERAGE KIND (INC-G).
  //
  // One flat list made an analyzer that COULD have run and did not visually
  // identical to one whose subject matter is genuinely absent from the target.
  // The first ceilings the quality score; the second does not. That is the exact
  // defect INC-F removed from the dashboard, and it was still live here.
  //
  // ── Coverage Gaps ──
  //
  // Built from `coverageAssessment.gaps`, NOT from `skippedScanners`, and the
  // difference is not cosmetic. An analyzer that RAN AND FAILED is a coverage
  // gap (`classification: 'errored'`) but it is not *skipped*, so it never
  // appears in `dispositions.skippedScanners`. Sourcing this section from the
  // skipped list therefore produced a banner reading "12 of 63 analyzers did not
  // run" above a table listing 10, with a "See Coverage Gaps below" pointer to
  // a table that did not contain the two the reader most wanted to find.
  //
  // Caught against live data, not in unit tests, because the fixtures happened
  // to have no errored analyzer. Deriving the banner and the section from ONE
  // source makes the two numbers equal BY CONSTRUCTION rather than by care.
  //
  // The hint is joined in from `skippedScanners` where one exists; an errored
  // analyzer has an error string instead, which the Scanners Executed table
  // already shows.
  const gapList = coverageAssessment?.gaps ?? [];
  if (gapList.length > 0) {
    const hintByScanner = new Map(dispositions.skippedScanners.map((s) => [s.scanner, s]));
    lines.push(`## Coverage Gaps (${gapList.length})`);
    lines.push('');
    lines.push(
      'These analyzers did not run, and something scannable may have gone unexamined. '
      + 'Coverage gaps **cap the quality score** — the number above has already been reduced '
      + 'for them. Each row states how to close the gap.',
    );
    lines.push('');
    lines.push(...renderSkippedTable(
      gapList.map((g) => ({
        scanner: g.scanner,
        // `reason` here is the classifier's, which is the skipReason, or the
        // sentinel 'errored'/'unreported'. Same string the score was justified
        // with and the same one the signed predicate carries.
        skipReason: g.reason,
        skipHint: hintByScanner.get(g.scanner)?.skipHint
          ?? (g.kind === 'errored' ? 'The analyzer ran and failed — see the error in "Scanners Executed" above.' : null),
      })),
      'How to close it',
    ));
  }

  // ── Not Applicable ──
  //
  // Still sourced from the skipped list: by definition these analyzers skipped,
  // so none of them can be an errored row. The partition comes from
  // `classifyScannerEntry`, NOT a report-local reason list, so a reason the
  // scorer treats as a gap can never be filed here as "not applicable".
  if (dispositions.skippedScanners.length > 0) {
    const notApplicable = dispositions.skippedScanners.filter(
      (s) => classifyScannerEntry({
        scanner: s.scanner, success: true, skipped: true, skipReason: s.skipReason,
      }).classification === 'not_applicable',
    );

    if (notApplicable.length > 0) {
      lines.push(`## Not Applicable (${notApplicable.length})`);
      lines.push('');
      lines.push(
        'These analyzers looked, and the thing each one scans is genuinely absent from this '
        + 'target. Nothing went uncovered and the score is not reduced for them.',
      );
      lines.push('');
      lines.push(...renderSkippedTable(notApplicable, 'Detail'));
    }
  }

  // Appendix: Suppressed & Dismissed Findings
  if (dispositions.dismissedFindings.length > 0) {
    lines.push(`## Suppressed & Dismissed Findings (${dispositions.dismissedFindings.length})`);
    lines.push('');
    lines.push('Findings that exist in this scan but are not counted as open. Each disposition is documented here for audit and compliance evidence.');
    lines.push('');
    lines.push(...renderDismissalOrigins(dispositions));
    const dispositionLabels: Record<FindingDisposition, string> = {
      false_positive: 'False Positives',
      deferred: 'Accepted (Deferred)',
      ignored: 'Ignored',
      fixed: 'Fixed',
    };

    // Cross-scanner duplicates are STORED as `false_positive` because that is the
    // only "present but not counted" value in the findings.status CHECK
    // constraint. They are not false positives and must never be shown to a
    // customer as such: the vulnerability is real, it is simply already listed
    // once under the surviving scanner. They are identified by dismissed_reason
    // rather than by metadata because getScanDispositions does not select the
    // metadata column.
    const duplicates = dispositions.dismissedFindings.filter(f => isDedupReason(f.dismissedReason));
    if (duplicates.length > 0) {
      lines.push(`### Duplicates (${duplicates.length})`);
      lines.push('');
      lines.push(
        'Reported by more than one scanner. Each is listed once under the surviving ' +
        'scanner above and suppressed here to avoid double-counting. These are **not** ' +
        'false positives — the underlying issue is real.',
      );
      lines.push('');
      for (const f of duplicates) {
        lines.push(renderDismissedFinding(f, dispositions));
      }
    }

    for (const status of ['false_positive', 'deferred', 'ignored', 'fixed'] as FindingDisposition[]) {
      const group = dispositions.dismissedFindings.filter(
        f => f.status === status && !isDedupReason(f.dismissedReason),
      );
      if (group.length === 0) continue;
      lines.push(`### ${dispositionLabels[status]} (${group.length})`);
      lines.push('');
      for (const f of group) {
        lines.push(renderDismissedFinding(f, dispositions));
      }
    }
  }

  // Appendix: Suppression Rules Applied
  if (dispositions.autoSuppressedRules.length > 0) {
    lines.push(`## Suppression Rules Applied (${dispositions.autoSuppressedRules.length})`);
    lines.push('');
    lines.push('Project-level suppression rules that auto-dismissed findings on this scan.');
    lines.push('');
    lines.push('| Rule ID | Match | Disposition | Findings | Reason |');
    lines.push('|---------|-------|-------------|----------|--------|');
    for (const r of dispositions.autoSuppressedRules) {
      // The match value and the reason are typed by whoever wrote the rule.
      const match = `${r.matchType}=\`${escapeMarkdownField(collapseToCell(r.matchValue, 200))}\``;
      lines.push(`| \`${r.ruleId.slice(0, 8)}\` | ${match} | ${r.targetStatus} | ${r.matchedFindingsCount} | ${escapeMarkdownField(collapseToCell(r.reason, 300)) || '_(none)_'} |`);
    }
    lines.push('');
  }

  // Recommendations
  lines.push('## Recommendations');
  lines.push('');
  const recommendations = generateRecommendations(findings, coverageAssessment);
  recommendations.forEach((rec, i) => {
    lines.push(`${i + 1}. ${rec}`);
  });
  lines.push('');

  // Footer
  lines.push('---');
  lines.push(`*Generated by Code Hardener v${CODEHARDENER_VERSION} | ${new Date().toISOString()}*`);

  return lines.join('\n');
}

function renderFinding(f: any, severity: string): string {
  const lines: string[] = [];
  const tag = `[${severity.toUpperCase()}]`;
  // §11 B1 (conductor-approved): escape the title for ALL findings (defense in
  // depth — any scanner output can carry attacker content from scanned code).
  // REQ-SB-052. The heading was `f.description_simple || f.title` — and
  // `description_simple` is the canned per-CWE paragraph
  // (`translator/plain-language.ts:148-150`), so every SQL-injection finding in
  // the report opened with the SAME two sentences about SQL injection in general
  // while the model's one-line title sat unused. The analyzer's own title leads
  // now; the canned paragraph is kept, moved to the end, and labelled.
  // Collapsed to one line: a newline in a title would end the heading.
  const title = escapeMarkdownField(collapseToCell(f.title || f.description_simple, 1000));
  const anchors = readModelAnchors(f);

  lines.push(`### ${tag} ${title}`);
  lines.push('');

  if (f.file_path) {
    lines.push(`- **File:** ${pathCodeSpan(f.file_path, f.line_number)}`);
  }
  // Every value below is escaped for EVERY finding, whichever scanner wrote it.
  // The description, the fix and the action were escaped only for an AI stage's
  // finding, and the scanner, rule, CWE and OWASP values not at all: a scanner's
  // text quotes the scanned repository (lychee's description is a URL found in
  // its files), so a repository could put a link, an image, HTML or a heading in
  // the report. The CWE link's target is digits only; its text is escaped.
  lines.push(`- **Scanner:** ${escapeMarkdownField(collapseToCell(f.scanner || f.tool_name, 60)) || 'unknown'}`);
  if (f.rule_id) lines.push(`- **Rule:** ${inlineCodeSpan(f.rule_id, 200)}`);
  if (f.cwe_id) lines.push(`- **CWE:** [${escapeMarkdownField(collapseToCell(f.cwe_id, 100))}](https://cwe.mitre.org/data/definitions/${String(f.cwe_id).replace(/\D/g, '')}.html)`);
  if (f.owasp_category) lines.push(`- **OWASP:** ${escapeMarkdownField(collapseToCell(f.owasp_category, 200))}`);
  lines.push('');

  // Description
  if (f.description && f.description !== f.title) {
    lines.push(`**What's wrong:** ${escapeMarkdownField(f.description)}`);
    lines.push('');
  }

  // Code snippet — fence-neutralized inside a fenced block for ALL findings (§11 B1).
  if (f.code_snippet) {
    const lang = inferLanguage(f.file_path);
    lines.push('**Code:**');
    lines.push(`\`\`\`${lang}`);
    lines.push(neutralizeFences(f.code_snippet));
    lines.push('```');
    lines.push('');
  }

  // Fix guidance
  if (f.fix_description) {
    lines.push(`**How to fix:** ${escapeMarkdownField(f.fix_description)}`);
    lines.push('');
  }

  // Action from metadata
  const metadata = typeof f.metadata === 'string' ? JSON.parse(f.metadata) : f.metadata;
  if (metadata?.actionRequired) {
    lines.push(`**Action:** ${escapeMarkdownField(String(metadata.actionRequired))}`);
    lines.push('');
  }

  // A framework's default (metadata.frameworkNote, framework-suppressions.ts): a note for the
  // reader. The finding is open; the note says so itself.
  if (typeof metadata?.frameworkNote === 'string' && metadata.frameworkNote) {
    lines.push(`**Framework note (not a dismissal):** ${escapeMarkdownField(metadata.frameworkNote)}`);
    lines.push('');
  }

  // ── REQ-SB-052: the model anchors ──────────────────────────────────────────
  //
  // `escapeMarkdownField` on EVERY value, unconditionally, like the description
  // and fix above. The chain is recovered from model prose about
  // attacker-controlled source files, so it is exactly the class §11 B1 escapes.
  if (anchors.citationChain.length > 0) {
    lines.push(`**Citation chain (${anchors.citationChain.length} additional location${anchors.citationChain.length === 1 ? '' : 's'}):**`);
    for (const anchor of anchors.citationChain) {
      const where = escapeMarkdownField(formatAnchorLocation(anchor));
      const what = anchor.contribution ? ` — ${escapeMarkdownField(anchor.contribution)}` : '';
      lines.push(`- \`${where}\`${what}`);
    }
    lines.push('');
  }

  if (anchors.dataflowSteps.length > 0) {
    lines.push(`**Dataflow:** ${anchors.dataflowSteps.map((s) => escapeMarkdownField(s)).join(' → ')}`);
    lines.push('');
  }

  for (const item of anchors.evidence) {
    lines.push(`**Evidence:** ${escapeMarkdownField(item)}`);
    lines.push('');
  }

  // The canned paragraph, last and named as canned.
  //
  // Gated on `f.title`, NOT on `anchors.narrative`: the heading above falls back
  // to `description_simple` when there is no title, and printing the same
  // paragraph twice would be worse than the inversion this fixes. A finding with
  // a title but no description still gets the paragraph — it just gets it here,
  // labelled, instead of masquerading as the heading.
  if (anchors.genericCweProse && f.title) {
    lines.push(`**${GENERIC_CWE_PROSE_LABEL}:** ${escapeMarkdownField(anchors.genericCweProse)}`);
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  return lines.join('\n');
}

function inferLanguage(filePath: string | null): string {
  if (!filePath) return '';
  const ext = filePath.split('.').pop()?.toLowerCase();
  const langMap: Record<string, string> = {
    ts: 'typescript', tsx: 'typescript', js: 'javascript', jsx: 'javascript',
    py: 'python', go: 'go', java: 'java', rb: 'ruby', rs: 'rust',
    php: 'php', cs: 'csharp', cpp: 'cpp', c: 'c', swift: 'swift',
    kt: 'kotlin', scala: 'scala', yaml: 'yaml', yml: 'yaml',
    json: 'json', xml: 'xml', sql: 'sql', sh: 'bash', bash: 'bash',
    tf: 'hcl', hcl: 'hcl', dockerfile: 'dockerfile',
  };
  return langMap[ext || ''] || '';
}

function parseFindingsCount(raw: any): { critical: number; high: number; medium: number; low: number; info: number; total: number } {
  if (!raw) return { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
  const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
  return {
    critical: parsed.critical || 0,
    high: parsed.high || 0,
    medium: parsed.medium || 0,
    low: parsed.low || 0,
    info: parsed.info || 0,
    total: parsed.total || 0,
  };
}

/**
 * INC-G — `evidence` added to the declared shape. It was always present in the
 * persisted JSONB; this function simply never admitted it existed, which is why
 * the report could not render a file count without inventing one.
 */
interface ScannerExecutedRow {
  scanner: string;
  success: boolean;
  skipped: boolean;
  skipReason?: string | null;
  skipHint?: string | null;
  findings: number;
  duration: number;
  error: string | null;
  evidence?: { filesAnalyzed?: number | null; coverageSource?: string } | null;
}

function parseScannerExecuted(raw: any): ScannerExecutedRow[] {
  if (!raw) return [];
  const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
  return Array.isArray(parsed) ? parsed : [];
}

// ─── INC-G: coverage rendering ────────────────────────────────────────────────

/**
 * The per-analyzer Coverage cell.
 *
 * Delegates to `classifyCoverage` because `coverage-state.ts`'s header is
 * binding: "Every backend surface that serializes or renders per-scanner
 * coverage MUST call this." Reading `evidence.filesAnalyzed` directly here
 * would re-create the inference that module exists to delete — a count with no
 * `coverageSource: 'scanner'` provenance marker is not a measurement.
 *
 * THE ASYMMETRY IS LOAD-BEARING. `measured` may legitimately render `0` ("we
 * measured, and it was zero"); `not_measured` renders the words, never a
 * number. Collapsing the two is the whole defect.
 */
function coverageCell(s: ScannerExecutedRow): string {
  const { coverageState, filesScanned } = classifyCoverage({
    success: s.success,
    skipped: s.skipped,
    evidence: s.evidence ?? null,
  });
  return coverageState === 'measured' ? String(filesScanned) : COVERAGE_NOT_MEASURED_LABEL;
}

/**
 * Recompute this scan's coverage assessment from the row already in hand.
 *
 * No extra query: `scan.scanners_executed` is the same JSONB `parseScannerExecuted`
 * reads a few lines above. This is the identical path `scans.controller.ts` uses
 * to serve `coverage` (INC-F) and `attestation` uses to sign it (INC-E), so the
 * report, the API and the signed predicate cannot disagree about how many
 * analyzers ran.
 *
 * Returns `null` only when the scan was never scored — a different fact from
 * `evaluated: false` (computed, but no coverage data supplied), and BRD Z.2
 * clause 3 requires the two stay distinguishable.
 */
function assessScanCoverage(scan: any): CoverageAssessment | null {
  const counts = parseFindingsCount(scan.findings_count);
  if (scan.score == null && scan.status !== 'completed') return null;
  // REQ-SB-061. The entries alone cannot reproduce the 0-of-N hard FAIL —
  // `toCoverageEntries` strips the `_file_inventory` row that is the rule's
  // denominator — so the scan's PERSISTED verdict rides along. Without it a report
  // for a scan that read nothing printed the "Full coverage ... No ceiling applied"
  // banner, which is the sentence this requirement exists to abolish.
  const { coverage } = calculateQualityScore(
    counts,
    undefined,
    //
    // REQ-SB-031 AC-003 (B5). `scan.profile` is the evidence that lets a PRE-031
    // row report the analyzers its profile never dispatched. The report is the
    // artifact that outlives the session, so this is the surface on which "Full
    // coverage — No ceiling applied" for a 12-of-69 scan does the most durable
    // damage: it is the sentence an operator files and quotes months later. The
    // same `s.*` row already in hand carries the column.
    {
      entries: toCoverageEntries(scan.scanners_executed, scan.profile),
      persisted: [toPersistedCoverageAssessment(scan.coverage_assessment)],
    }
  );
  return coverage;
}

/**
 * The coverage caveat rendered beside the score.
 *
 * Deliberately mirrors the dashboard's `CoverageCaveat` three-state contract
 * (`ScoreGauge.tsx`), and like it, every word is SERVED: the analyzer counts and
 * the `explanation` come from the assessment, and the gap list names the actual
 * scanners rather than gesturing at "some". Only claims a cap when
 * `ceilingApplied` is true — the field exists precisely so a report cannot
 * assert a reduction that did not happen.
 */
function renderCoverageBanner(coverage: CoverageAssessment | null): string[] {
  if (coverage === null) return [];

  if (!coverage.evaluated) {
    return [`> ⚠️ **Coverage not evaluated** — this score is NOT coverage-verified. ${escapeMarkdownField(coverage.explanation)}`];
  }
  if (coverage.gapCount === 0) return [];

  // Name them. `gaps[].scanner` and `.reason` originate in scanner-written
  // JSONB, so they are escaped like any other untrusted field.
  const named = coverage.gaps
    .slice(0, 10)
    .map((g) => `\`${escapeMarkdownField(collapseToCell(g.scanner, 60))}\` (${escapeMarkdownField(collapseToCell(g.reason, 60))})`)
    .join(', ');
  const more = coverage.gaps.length > 10 ? `, and ${coverage.gaps.length - 10} more` : '';
  const cap = coverage.ceilingApplied && coverage.ceiling !== null
    ? ` Score capped at ${coverage.ceiling}.`
    : '';

  return [
    `> ⚠️ **Partial coverage** — ${coverage.gapCount} of ${coverage.totalScanners} analyzer(s) did not run, `
    + `so this score does not describe the whole target.${cap}`,
    `> Unassessed: ${named}${more}.`,
  ];
}

/**
 * One skipped-scanner table. Shared by the Coverage Gaps and Not Applicable
 * sections so the escaping discipline cannot diverge between them.
 *
 * INC-D (operator decision D1) — PRESERVED VERBATIM, and it is why this is one
 * function rather than two copies. These rows previously interpolated
 * `skipReason` and `skipHint` RAW, with no `escapeMarkdownField` and no
 * `collapseToCell` — asymmetric with the Scanners Executed table, which escapes
 * both.
 *
 * It was latent rather than exploitable only because every skipHint in the tree
 * was a hardcoded English literal. INC-D is the change that ARMED IT:
 * llm-verifier, llm-triage, llm-patch and llm-vuln-scan now put variable text
 * into skipHint — redacted agent error text and failed-area counts derived from
 * a model-authored threat model, which is itself derived from attacker-authored
 * source. A single `|` inserts a column; a newline terminates the row and breaks
 * every row after it.
 *
 * `collapseToCell` runs FIRST (truncate raw, kill newlines), then
 * `escapeMarkdownField` — the order documented on those two helpers, because
 * slicing already-escaped text can cut an escape sequence in half and leave a
 * dangling backslash that re-exposes the character it was hiding. INC-G split
 * the single appendix in two; it did NOT relax this, and the injection arm of
 * the INC-D suite still covers both sections.
 */
function renderSkippedTable(
  rows: ReadonlyArray<{ scanner: string; skipReason: string | null; skipHint: string | null }>,
  hintHeading: string,
): string[] {
  const lines: string[] = [];
  lines.push(`| Scanner | Reason | ${hintHeading} |`);
  lines.push('|---------|--------|---------------|');
  for (const s of rows) {
    const reason = escapeMarkdownField(collapseToCell(s.skipReason, 80)) || 'unknown';
    const hint = escapeMarkdownField(collapseToCell(s.skipHint, 300)) || '_(no hint)_';
    lines.push(`| \`${escapeMarkdownField(collapseToCell(s.scanner, 60))}\` | ${reason} | ${hint} |`);
  }
  lines.push('');
  return lines;
}

function capitalize(str: string): string {
  return str.charAt(0).toUpperCase() + str.slice(1);
}

function getSeverityFilter(minSeverity: string): string[] {
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const idx = order.indexOf(minSeverity);
  return idx >= 0 ? order.slice(idx + 1) : [];
}

function renderDismissedFinding(f: DismissedFinding, dispositions: ScanDispositions): string {
  const lines: string[] = [];
  const location = f.filePath ? pathCodeSpan(f.filePath, f.lineNumber) : '_(no file)_';
  const sevTag = `[${f.severity.toUpperCase()}]`;

  // Title, reason and comment are escaped: a reason can carry scanner text (a
  // default exclusion's rule and source) or a model's words (LLM triage).
  lines.push(`#### ${sevTag} ${escapeMarkdownField(collapseToCell(f.title, 300))}`);
  lines.push('');
  lines.push(`- **Scanner:** ${inlineCodeSpan(f.scanner, 60)}${f.ruleId ? ` (rule ${inlineCodeSpan(f.ruleId, 200)})` : ''}`);
  lines.push(`- **Location:** ${location}`);
  if (f.cweId) lines.push(`- **CWE:** ${escapeMarkdownField(collapseToCell(f.cweId, 100))}`);
  if (f.owaspCategory) lines.push(`- **OWASP:** ${escapeMarkdownField(collapseToCell(f.owaspCategory, 200))}`);
  lines.push(`- **Disposition:** ${dismissedFindingLabel(f)}`);
  lines.push(`- **Reason:** ${f.dismissedReason ? escapeMarkdownField(collapseToCell(f.dismissedReason, 2000)) : '_(none provided)_'}`);
  if (f.dismissedComment) lines.push(`- **Comment:** ${escapeMarkdownField(collapseToCell(f.dismissedComment, 2000))}`);
  if (f.dismissedBy) {
    const who = escapeMarkdownField(collapseToCell(f.dismissedBy.name || f.dismissedBy.email || f.dismissedBy.id, 200));
    lines.push(`- **Dismissed by:** ${who}${f.dismissedAt ? ` on ${f.dismissedAt}` : ''}`);
  } else if (f.dismissedAt) {
    lines.push(`- **Dismissed at:** ${f.dismissedAt}`);
  }
  if (f.suppressionRuleId) {
    const rule = dispositions.autoSuppressedRules.find(r => r.ruleId === f.suppressionRuleId);
    if (rule) {
      lines.push(`- **Auto-suppressed by rule:** \`${rule.ruleId.slice(0, 8)}\` (${rule.matchType}=${inlineCodeSpan(rule.matchValue, 200)})`);
    }
  } else {
    lines.push(`- **Source:** ${DISMISSAL_ORIGIN_LABELS[f.origin]}`);
  }
  lines.push('');
  lines.push('---');
  lines.push('');
  return lines.join('\n');
}

/**
 * The "Left out by default" section: one row per `evidence.leftOut` entry of the
 * scan, scanner first. Every cell is scanner-supplied text and is escaped like
 * the "Scanners Executed" notes (collapse, cut, then escapeMarkdownField).
 */
export function renderLeftOutSection(rows: readonly LeftOutRow[]): string[] {
  const lines: string[] = [`## Left out by default (${rows.length})`, ''];
  if (rows.length === 0) {
    lines.push('No scanner and no pipeline stage recorded a default exclusion for this scan.', '');
    return lines;
  }
  lines.push(
    'What a built-in default left out of this scan: input that was not read, or results that '
    + 'did not become findings. Counts are measured in this scan ("not counted" when they could '
    + 'not be). Rows from `_file_inventory` and `_finding_intake` are the pipeline\'s own stages. '
    + 'Findings a default rule set aside individually are listed under "Suppressed & Dismissed '
    + 'Findings" as "Default exclusion".',
    '',
    '| Scanner | Rule | What | Count | Why | Source |',
    '|---------|------|------|-------|-----|--------|',
  );
  const cell = (s: string | null | undefined, max: number) => escapeMarkdownField(collapseToCell(s, max));
  for (const r of rows) {
    const what = r.examples?.length ? `${r.what} Examples: ${r.examples.join(', ')}` : r.what;
    lines.push(
      `| ${cell(r.scanner, 60)} | ${cell(r.rule, 100)} | ${cell(what, 600)} | ${cell(formatLeftOutCount(r), 40)} `
      + `| ${cell(r.why, 300)} | ${cell(r.source, 300)} |`,
    );
  }
  lines.push('');
  return lines;
}

/**
 * Severities the report does not list: those below `minSeverity`
 * (`belowMinSeverity`), and info unless `includeInfo` (the default hides it, and
 * the severity loop skips info without it even when `minSeverity` is `info`).
 * Said with the open count of each and how to list them.
 */
export function renderHiddenSeverities(
  counts: Record<string, number>,
  severityFilter: readonly string[],
  includeInfo: boolean,
): string[] {
  const hidden = new Set(severityFilter);
  if (!includeInfo) hidden.add('info');
  const order = ['critical', 'high', 'medium', 'low', 'info'].filter((s) => hidden.has(s));
  if (order.length === 0) return [];
  const parts = order.map((s) => `${counts[s] ?? 0} ${s}`);
  const total = order.reduce((n, s) => n + (counts[s] ?? 0), 0);
  const how = severityFilter.length > 0
    ? 'Lower `minSeverity` (and set `includeInfo=true` for info) on GET /scans/{id}/report to list them.'
    : 'Set `includeInfo=true` on GET /scans/{id}/report to list them.';
  return [
    `> **Not listed below:** ${order.join(', ')}-severity findings are hidden in this report by default — `
    + `${total} open finding(s) hidden (${parts.join(', ')}). They are counted in the Summary above. ${how}`,
    '',
  ];
}

/** Dismissed findings per origin: a person, a user rule, or one of the platform's automatic classes. */
function renderDismissalOrigins(dispositions: ScanDispositions): string[] {
  const by = dispositions.summary.byOrigin;
  const order: DismissalOrigin[] = ['manual', 'user_rule', ...AUTOMATIC_DISMISSAL_CLASSES.map((c) => c.origin), 'auto_other'];
  const rows = order.filter((o) => (by[o] ?? 0) > 0);
  if (rows.length === 0) return [];
  return [
    '| Dismissed by | Findings |',
    '|--------------|----------|',
    ...rows.map((o) => `| ${DISMISSAL_ORIGIN_LABELS[o]} | ${by[o]} |`),
    '',
  ];
}

function dispositionLabel(s: FindingDisposition): string {
  switch (s) {
    case 'false_positive': return 'False Positive';
    case 'deferred': return 'Accepted (Deferred)';
    case 'ignored': return 'Ignored';
    case 'fixed': return 'Fixed';
  }
}

/**
 * Per-finding label. Duplicates are stored as `false_positive` but must read as
 * "Duplicate" wherever a customer sees them — see the Duplicates section above.
 */
function dismissedFindingLabel(f: DismissedFinding): string {
  return isDedupReason(f.dismissedReason) ? 'Duplicate' : dispositionLabel(f.status);
}

// ─── Candidate patches (LLM-generated) ────────────────────────────────────────

interface PatchRow {
  findingTitle: string;
  filePath: string | null;
  lineNumber: number | null;
  patchDiff: string;
  rationale: string;
  validationNotes: string;
}

async function fetchCandidatePatches(scanId: string): Promise<PatchRow[]> {
  const result = await db.execute(sql`
    SELECT cp.patch_diff, cp.rationale, cp.validation_notes,
           f.title AS finding_title, f.file_path, f.line_number
    FROM candidate_patches cp
    JOIN findings f ON f.id = cp.finding_id
    WHERE cp.scan_id = ${scanId}
    ORDER BY cp.created_at DESC
  `);
  return (result.rows as any[]).map((row) => ({
    findingTitle: (row.finding_title as string) ?? 'Finding',
    filePath: (row.file_path as string | null) ?? null,
    lineNumber: (row.line_number as number | null) ?? null,
    patchDiff: (row.patch_diff as string) ?? '',
    rationale: (row.rationale as string) ?? '',
    validationNotes: (row.validation_notes as string) ?? '',
  }));
}

// ─── Threat model summary (parsed threats_json only — §11 B1) ─────────────────

async function fetchThreatModel(scanId: string): Promise<ParsedThreat[] | null> {
  const result = await db.execute(sql`
    SELECT tm.threats_json
    FROM scans s
    JOIN threat_models tm ON tm.project_id = s.project_id
    WHERE s.id = ${scanId}
  `);
  if (result.rows.length === 0) return null;
  const raw = (result.rows[0] as Record<string, unknown>).threats_json;
  if (typeof raw !== 'string') return null;
  try {
    // REQ-SB-SEC-057 (R2-H4 at the REPORT read boundary) — the SAME mechanism as
    // llm-threatmodel.ts's `buildCachedResult`, not a second one. A secret persisted
    // into `threats_json` before the round-1 redaction fix shipped was otherwise
    // rendered into EVERY Markdown report generated for ANY scan of that project:
    // the same pre-fix rows closed for the scanner path, reached by another surface.
    //
    // Redacted AS A STRING, BEFORE `JSON.parse`, so a secret in any field of any
    // threat row is covered without enumerating fields. `redactSecrets` preserves
    // JSON structure because every emitted marker contains no quote, brace, comma or
    // backslash character. Do NOT enumerate and redact per field after parsing, and
    // do NOT write a report-local redaction helper — one mechanism, four call sites.
    //
    // ORDERING IS NOT INTERCHANGEABLE: redact -> JSON.parse -> escapeMarkdownField.
    // Escaping FIRST would corrupt redaction — `escapeMarkdownField` backslash-escapes
    // `\`, `` ` ``, `|`, `[`, `]` and encodes `<`/`>` as entities; injected backslashes
    // are then consumed as escape sequences by the escape-aware quoted-value classes,
    // changing what `redactSecrets` sees, and entity-encoding `<`/`>` defeats the
    // angle-bracket placeholder signal. Redaction must see the RAW stored bytes.
    // Escaping AFTER redaction is harmless and stays MANDATORY: a marker survives as
    // `\[REDACTED\]`, rendering as the literal `[REDACTED]`. The markdown-injection
    // defence must NOT be weakened, reordered or removed to make a marker look prettier.
    //
    // DO NOT REWRITE THE STORED ROW — no `UPDATE threat_models`, no backfill, and no
    // write-back of the redacted string from the report path; a report generator must
    // not mutate scan data at all. Same decision as llm-threatmodel.ts, not a
    // coincidence: redaction at read is `autonomous`, mutating stored rows is
    // `human_in_loop` per the envelope and is a separate operator decision.
    //
    // DISCLOSED TRADE-OFF (CISO C-3): because a THREAT_MODEL.md legitimately discusses
    // credentials, a Top Unmitigated Threats cell may render `[REDACTED]` where the
    // threat model was describing key rotation rather than carrying a secret — a
    // report-fidelity loss that is on-platform and cosmetic, accepted here.
    //
    // FOUR-SITE INVARIANT (CISO C-6): every read of `threat_models.content` /
    // `threats_json` redacts at its own read boundary. Adding a reader without
    // redacting reopens `REQ-SB-SEC-053` / `-057` / `-059` / `-060`. The other three
    // readers are `llm-threatmodel.ts` (`buildCachedResult`), `llm-triage.ts`
    // (`loadThreats`) and `llm-vuln-scan.ts` (`loadThreatModelContent`).
    //
    // THE RULE IS THE READ BOUNDARY, NOT THE COLUMN NAME: every stored threat-model
    // column this function selects must pass through here. Verified — the SELECT list
    // is `tm.threats_json` alone, and nothing under `services/reports/` reads
    // `tm.content`. If the SELECT list grows, the new column gets identical treatment.
    const parsed = JSON.parse(redactSecrets(raw));
    return Array.isArray(parsed) ? (parsed as ParsedThreat[]) : null;
  } catch {
    return null;
  }
}

function renderThreatModelSummary(threats: ParsedThreat[]): string[] {
  const lines: string[] = [];
  lines.push('## Threat Model Summary');
  lines.push('');

  // Counts by status and by impact.
  const byStatus: Record<string, number> = {};
  const byImpact: Record<string, number> = {};
  for (const t of threats) {
    byStatus[t.status] = (byStatus[t.status] ?? 0) + 1;
    byImpact[t.impact] = (byImpact[t.impact] ?? 0) + 1;
  }
  lines.push(`**Total threats modeled:** ${threats.length}`);
  lines.push('');
  lines.push('| Status | Count | | Impact | Count |');
  lines.push('|--------|-------|-|--------|-------|');
  const statusKeys = ['unmitigated', 'partially_mitigated', 'mitigated', 'risk_accepted'];
  const impactKeys = ['existential', 'critical', 'high', 'medium', 'low'];
  const rows = Math.max(statusKeys.length, impactKeys.length);
  for (let i = 0; i < rows; i++) {
    const sk = statusKeys[i];
    const ik = impactKeys[i];
    const sCell = sk ? `${sk} | ${byStatus[sk] ?? 0}` : ' | ';
    const iCell = ik ? `${ik} | ${byImpact[ik] ?? 0}` : ' | ';
    lines.push(`| ${sCell} | | ${iCell} |`);
  }
  lines.push('');

  // Top 5 unmitigated threats as an escaped table.
  const unmitigated = threats
    .filter((t) => t.status === 'unmitigated')
    .sort((a, b) => impactRank(a.impact) - impactRank(b.impact))
    .slice(0, 5);
  if (unmitigated.length > 0) {
    lines.push('### Top Unmitigated Threats');
    lines.push('');
    lines.push('| ID | Threat | Actor | Surface | Impact | Likelihood |');
    lines.push('|----|--------|-------|---------|--------|------------|');
    for (const t of unmitigated) {
      lines.push(
        `| ${escapeMarkdownField(t.id)} | ${escapeMarkdownField(t.title)} | ${escapeMarkdownField(t.actor)} | ` +
        `${escapeMarkdownField(t.surface)} | ${escapeMarkdownField(t.impact)} | ${escapeMarkdownField(t.likelihood)} |`,
      );
    }
    lines.push('');
  }
  return lines;
}

function impactRank(impact: string): number {
  const order = ['existential', 'critical', 'high', 'medium', 'low'];
  const idx = order.indexOf(impact);
  return idx < 0 ? order.length : idx;
}

function generateRecommendations(findings: any[], coverage: CoverageAssessment | null): string[] {
  const recs: string[] = [];
  const criticalCount = findings.filter(f => f.severity === 'critical').length;
  const highCount = findings.filter(f => f.severity === 'high').length;
  const secretFindings = findings.filter(f => f.scanner === 'gitleaks');
  const depFindings = findings.filter(f => f.scanner === 'trivy' || f.scanner === 'grype');

  if (criticalCount > 0) recs.push(`**Immediately** address ${criticalCount} critical finding(s) -- these represent active exploitable vulnerabilities`);
  if (highCount > 0) recs.push(`Schedule remediation for ${highCount} high severity finding(s) within the current sprint`);
  if (secretFindings.length > 0) recs.push(`Rotate ${secretFindings.length} detected secret(s) and add them to .gitignore or environment variables`);
  if (depFindings.length > 0) recs.push(`Update ${depFindings.length} vulnerable dependency/dependencies -- run \`npm audit fix\` or equivalent`);

  // INC-G. "No findings detected -- maintain current security practices" used to
  // fire whenever the open-findings list was empty, REGARDLESS of how many
  // analyzers never ran. On a scan with a dead DAST analyzer that sentence is
  // the single most load-bearing lie in the report, because it is the one a
  // reader quotes into a vendor questionnaire. An empty findings list means
  // "nothing was found", which equals "nothing is there" ONLY when everything
  // that could have looked did look.
  //
  // The inverse matters just as much and is asserted by a non-vacuity test: a
  // genuinely fully-covered clean scan must STILL read as clean, or the signal
  // is worthless in the other direction.
  const gapCount = coverage?.gapCount ?? 0;
  if (gapCount > 0) {
    recs.push(
      `**Close ${gapCount} coverage gap(s) before treating this scan as evidence** -- `
      + `${gapCount} of ${coverage!.totalScanners} analyzer(s) did not run, so this is not a `
      + 'clean bill of health. See "Coverage Gaps" below.',
    );
  }
  if (findings.length === 0 && gapCount === 0) {
    recs.push('No findings detected -- maintain current security practices and scan regularly');
  }

  return recs;
}
