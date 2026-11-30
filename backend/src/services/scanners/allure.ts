/** @deprecated Removed from active scanner rotation in v2. Passive report aggregator; replaced by unified test results pipeline. */
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgvTolerant, readFileOr } from './argv-exec.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-allure');

interface AllureTestCase {
  uid: string;
  name: string;
  fullName: string;
  status: 'passed' | 'failed' | 'broken' | 'skipped' | 'unknown';
  statusDetails?: {
    message?: string;
    trace?: string;
  };
  time: {
    start: number;
    stop: number;
    duration: number;
  };
  flaky: boolean;
  newFailed: boolean;
  newBroken: boolean;
  retriesCount: number;
  severity?: string;
}

interface AllureSummary {
  statistic: {
    failed: number;
    broken: number;
    skipped: number;
    passed: number;
    unknown: number;
    total: number;
  };
  time: {
    start: number;
    stop: number;
    duration: number;
    minDuration: number;
    maxDuration: number;
    sumDuration: number;
  };
}

export async function runAllure(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for Allure results directory
    const { stdout: resultsSearch } = await execArgvTolerant('allure', 'find', ['/scan-target', '-type', 'd', '-name', 'allure-results'], { maxLines: 1 });

    const resultsDir = resultsSearch.trim();
    if (!resultsDir) {
      logger.info('No Allure results directory found');
      return {
        scanner: 'allure',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        skipReason: 'no_matching_files',
        skipHint: 'No allure-results/ directory found',
      };
    }

    // Generate Allure report
    const reportDir = `/tmp/allure-report-${Date.now()}`;
    // No shell: resultsDir is a directory NAME from the untrusted repo.
    await execArgvTolerant('allure', 'allure', ['generate', resultsDir, '-o', reportDir, '--clean'], { timeout: 120000 });

    // Read summary
    const summaryPath = `${reportDir}/widgets/summary.json`;
    const summaryContent = await readFileOr(summaryPath, '{}');

    if (summaryContent.trim() && summaryContent.trim() !== '{}') {
      const summary: AllureSummary = JSON.parse(summaryContent);
      const stats = summary.statistic;

      // A report over 0 tests verified nothing: not a clean pass.
      if (!(typeof stats?.total === 'number' && stats.total > 0)) {
        return {
          scanner: 'allure',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint: `The Allure summary counts ${stats?.total ?? 'no'} test(s), so the results directory held no test results. The result is unknown, not clean.`,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: summaryContent.slice(0, 2000),
        };
      }

      // Report test failures
      if (stats.failed > 0 || stats.broken > 0) {
        const failureCount = stats.failed + stats.broken;
        const failureRate = failureCount / stats.total;

        findings.push({
          ruleId: 'ALLURE-FAILURES',
          severity: failureRate > 0.2 ? 'critical' : failureRate > 0.1 ? 'high' : 'medium',
          title: 'Allure: Test Failures Detected',
          description: `${stats.failed} failed and ${stats.broken} broken tests out of ${stats.total} total (${(failureRate * 100).toFixed(1)}% failure rate)`,
          filePath: resultsDir.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: false,
          fixDescription: 'Review and fix failing tests',
          metadata: {
            failed: stats.failed,
            broken: stats.broken,
            passed: stats.passed,
            skipped: stats.skipped,
            total: stats.total,
            duration: summary.time.duration,
          },
        });
      }
    }

    // Check for flaky tests
    const flakyPath = `${reportDir}/widgets/flaky.json`;
    const flakyContent = await readFileOr(flakyPath, '[]');

    if (flakyContent.trim() && flakyContent.trim() !== '[]') {
      const flakyTests: AllureTestCase[] = JSON.parse(flakyContent);

      if (flakyTests.length > 0) {
        findings.push({
          ruleId: 'ALLURE-FLAKY',
          severity: flakyTests.length > 5 ? 'medium' : 'low',
          title: 'Allure: Flaky Tests Detected',
          description: `${flakyTests.length} flaky tests detected that pass/fail intermittently`,
          filePath: resultsDir.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: false,
          fixDescription: 'Investigate and fix flaky tests for reliable CI/CD',
          metadata: {
            flakyCount: flakyTests.length,
            flakyTests: flakyTests.slice(0, 10).map(t => t.name),
          },
        });
      }
    }

    // Check for slow tests
    const durationPath = `${reportDir}/widgets/duration.json`;
    const durationContent = await readFileOr(durationPath, '[]');

    if (durationContent.trim() && durationContent.trim() !== '[]') {
      const durations = JSON.parse(durationContent);
      const slowTests = durations.filter((d: any) => d.duration > 60000); // > 60 seconds

      if (slowTests.length > 0) {
        findings.push({
          ruleId: 'ALLURE-SLOW',
          severity: 'low',
          title: 'Allure: Slow Tests Detected',
          description: `${slowTests.length} tests take longer than 60 seconds`,
          filePath: resultsDir.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: false,
          fixDescription: 'Consider optimizing slow tests or marking them for separate execution',
          metadata: {
            slowCount: slowTests.length,
            slowTests: slowTests.slice(0, 5).map((t: any) => ({ name: t.name, duration: t.duration })),
          },
        });
      }
    }

    logger.info({ findingsCount: findings.length }, 'Allure report analysis completed');

    return {
      scanner: 'allure',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: summaryContent,
    };
  } catch (error) {
    logger.error({ error }, 'Allure report analysis failed');
    return {
      scanner: 'allure',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
