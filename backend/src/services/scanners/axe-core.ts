import { randomUUID } from 'crypto';
import { readFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import { runTool } from './run-tool.js';
import { redactUrlUserinfo, scrubDiagnostic } from './scrub-diagnostic.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';

const logger = createLogger('scanner-axe-core');

const SCAN_TARGET = '/scan-target';
void SCAN_TARGET; // DAST scanner — uses targetUrl, not filesystem

interface AxeViolation {
  id: string;
  impact: 'critical' | 'serious' | 'moderate' | 'minor';
  description: string;
  help: string;
  helpUrl: string;
  tags: string[];
  nodes: AxeNode[];
}

interface AxeNode {
  target: string[];
  html: string;
  failureSummary: string;
}

interface AxeOutput {
  violations: AxeViolation[];
  passes: unknown[];
  incomplete: unknown[];
  inapplicable: unknown[];
  url: string;
}

/** True for the error page Chrome renders when it could not load the URL. */
function isChromeErrorPage(result: AxeOutput | null | undefined): boolean {
  return typeof result?.url === 'string' && result.url.startsWith('chrome-error://');
}

function mapImpactToSeverity(impact: string): Severity {
  const map: Record<string, Severity> = {
    critical: 'critical',
    serious: 'high',
    moderate: 'medium',
    minor: 'low',
  };
  return map[impact] || 'info';
}

export async function runAxeCore(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  const targetUrl = jobData.targetUrl;
  if (!targetUrl || !targetUrl.startsWith('http')) {
    logger.info('No target URL provided, skipping axe-core accessibility scan');
    return {
      scanner: 'axe-core',
      success: true,
      skipped: true,
      findings: [],
      duration: Date.now() - startTime,
      skipReason: 'no_target_url',
      skipHint: 'Add a target URL to enable WCAG accessibility testing',
    };
  }

  // Concurrent scans share /tmp, so the report name must not be derivable from
  // the clock alone — two scanners starting in the same millisecond would
  // otherwise read each other's report or clobber it mid-write.
  const outputDir = tmpdir();
  const reportName = `axe-${Date.now()}-${randomUUID()}.json`;
  const reportPath = join(outputDir, reportName);

  try {
    // ── The invocation, exactly ─────────────────────────────────────────────
    // `--format json` is GONE: axe 4.13 has no such option ("error: unknown
    //   option '--format'") and, more importantly, no JSON-to-stdout mode at all.
    //   JSON is produced ONLY via `--dir`/`--save`, which is why this scanner
    //   reads a file rather than a stream.
    // `--chromedriver-path` is LOAD-BEARING: without it selenium-webdriver dies
    //   with `Server was killed with SIGTRAP` *before* Chrome starts, so
    //   `--chrome-options` never takes effect and the no-sandbox fix is inert.
    // `--chrome-options=no-sandbox,disable-dev-shm-usage`: the container runs
    //   unprivileged with no CapAdd and default seccomp, so the Chromium zygote
    //   cannot enter a new namespace and aborts at
    //   `zygote_host_impl_linux.cc:207`.
    // `--save` resolves RELATIVE to `--dir`; omitting `--dir` writes to
    //   `/app/tmp/...` and fails ENOENT.
    const chromedriverPath = process.env.CHROMEDRIVER_PATH || '/usr/bin/chromedriver';
    const run = await runTool('axe-core',
      'axe',
      [
        targetUrl,
        '--chromedriver-path', chromedriverPath,
        '--chrome-options=no-sandbox,disable-dev-shm-usage',
        '--dir', outputDir,
        '--save', reportName,
      ],
      {
        maxBuffer: 50 * 1024 * 1024,
        timeout: 120000,
        // Exit 1 is declared because a violations-present run MAY report it, and
        // failing a real accessibility finding as a crash would be loud and wrong.
        // A genuine crash surfaces as a spawn error, a signal, or an exit outside
        // {0, 1} — and the saved-report read below is the authoritative
        // discriminator on every path either way.
        findingsExitCodes: [1],
      },
    );

    if (!run.success) {
      logger.error({ failureReason: run.failureReason, error: run.error }, 'axe-core scan failed');
      return {
        scanner: 'axe-core',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: run.stderr || run.stdout,
        error: run.error,
      };
    }

    // ── The report read: three distinct outcomes, no fabricated frame ───────
    // Absent, empty and unparseable are three different operator situations and
    // must not collapse into "clean". A `catch { report = '{}' }` here would
    // re-introduce the exact defect this requirement removes, inside the fix.
    let report: string;
    try {
      report = await readFile(reportPath, 'utf-8');
    } catch (error) {
      return {
        scanner: 'axe-core',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        // REAL bytes from the run that failed to produce a report — never a
        // synthesized frame.
        rawOutput: run.stderr || run.stdout,
        error:
          `axe exited ${run.code} but wrote no report to ${reportPath}, so nothing was `
          + `assessed: ${error instanceof Error ? error.message : String(error)}. `
          + `stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
      };
    }

    if (report.trim() === '') {
      return {
        scanner: 'axe-core',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: report,
        error:
          `axe wrote a zero-length report to ${reportPath}. An empty report is not a clean `
          + `accessibility audit. stderr: ${scrubDiagnostic(run.stderr.trim(), 500)}`,
      };
    }

    let results: AxeOutput[];
    try {
      // axe CLI can output an array of page results or a single result object.
      const parsed: unknown = JSON.parse(report);
      results = Array.isArray(parsed) ? (parsed as AxeOutput[]) : [parsed as AxeOutput];
    } catch (error) {
      return {
        scanner: 'axe-core',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: report,
        error:
          `axe wrote ${report.length} bytes to ${reportPath} that could not be parsed as JSON `
          + `(a truncated report reads exactly like this): `
          + `${scrubDiagnostic(error instanceof Error ? error.message : String(error))}`,
      };
    }

    // When Chrome cannot load the target it renders its own error page, and axe
    // audits THAT: the report's `url` is `chrome-error://chromewebdata/` and its
    // violations (landmark-one-main, meta-viewport, region) are Chrome's, not the
    // target's (checked against axe 4.13.0 on a closed port). Such a page is a
    // target that was never reached, not a set of findings.
    const unreachable = results.filter((r) => isChromeErrorPage(r));
    const assessed = results.filter((r) => !isChromeErrorPage(r));
    if (unreachable.length > 0 && assessed.length === 0) {
      return {
        scanner: 'axe-core',
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint:
          `Chrome could not load ${redactUrlUserinfo(targetUrl)} (axe audited Chrome's error page, ${redactUrlUserinfo(String(unreachable[0].url))}), `
          + 'so no page was assessed. Confirm the URL is running and reachable from the scanner container.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: report,
      };
    }

    // axe lists every rule it ran under violations, passes, incomplete or
    // inapplicable (a clean page in axe 4.13.0: 13 passes, 76 inapplicable). No
    // rule in any list means no rule was evaluated, which is not a clean audit.
    const rulesEvaluated = assessed.reduce(
      (n, r) => n + (['violations', 'passes', 'incomplete', 'inapplicable'] as const)
        .reduce((m, k) => m + (Array.isArray(r?.[k]) ? r[k].length : 0), 0),
      0,
    );
    if (rulesEvaluated === 0) {
      return {
        scanner: 'axe-core',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `axe wrote a report for ${redactUrlUserinfo(targetUrl)} that lists no evaluated rule, so the page was not audited.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: report,
      };
    }

    for (const result of assessed) {
      for (const violation of result.violations || []) {
        const severity = mapImpactToSeverity(violation.impact);
        const ruleId = `AXECORE-${violation.id.toUpperCase()}`;

        // Create one finding per violation, aggregating affected nodes
        const affectedNodes = violation.nodes.slice(0, 5);
        const nodeDetails = affectedNodes
          .map((n: AxeNode) => `Target: ${n.target.join(', ')}\nHTML: ${n.html}\n${n.failureSummary}`)
          .join('\n---\n');

        const wcagTags = violation.tags
          .filter((t: string) => t.startsWith('wcag'))
          .join(', ');

        findings.push({
          ruleId,
          severity,
          title: `${violation.help} (${violation.impact})`,
          description: `${violation.description}${wcagTags ? ` [${wcagTags}]` : ''}. Affects ${violation.nodes.length} element(s).`,
          filePath: null,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: nodeDetails.slice(0, 2000),
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `See: ${violation.helpUrl}`,
          metadata: {
            impact: violation.impact,
            tags: violation.tags,
            wcagCriteria: wcagTags || null,
            affectedElements: violation.nodes.length,
            pageUrl: redactUrlUserinfo(result.url),
          },
        });
      }
    }

    logger.info({ findingsCount: findings.length }, 'axe-core scan completed');

    return {
      scanner: 'axe-core',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: report,
      evidence: {
        checksPerformed: [
          'WCAG 2.0 Level A compliance',
          'WCAG 2.0 Level AA compliance',
          'WCAG 2.1 Level A compliance',
          'WCAG 2.1 Level AA compliance',
          'Section 508 compliance',
          'Best practices checks',
        ],
        scanScope: `WCAG accessibility audit of ${targetUrl}`,
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: `Default axe-core ruleset, chromedriver ${chromedriverPath}, headless Chromium without sandbox`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'axe-core scan failed');
    return {
      scanner: 'axe-core',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  } finally {
    // The report is scan-scoped and /tmp is shared; removing it on every path
    // keeps concurrent scans from accumulating reports they will never read.
    await rm(reportPath, { force: true }).catch(() => {});
  }
}
