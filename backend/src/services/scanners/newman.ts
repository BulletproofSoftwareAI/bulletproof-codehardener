import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { execArgv, execArgvTolerant, readFileOr } from './argv-exec.js';
import { reported, toolDidNotRun } from './tool-did-not-run.js';
import { detectedSpecPath } from './scan-target-path.js';
import { tmpdir } from 'os';
import { join } from 'path';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-newman');

interface NewmanAssertion {
  assertion: string;
  skipped: boolean;
  error?: {
    name: string;
    index: number;
    test: string;
    message: string;
    stack: string;
  };
}

interface NewmanExecution {
  item: { name: string };
  assertions: NewmanAssertion[];
  response: {
    code: number;
    status: string;
    responseTime: number;
  };
}

interface NewmanRun {
  stats: {
    assertions: { total: number; pending: number; failed: number };
    requests: { total: number; pending: number; failed: number };
  };
  executions: NewmanExecution[];
  failures: NewmanFailure[];
}

interface NewmanFailure {
  error: { name?: string; message: string; test?: string };
  at: string;
  source: { name?: string };
}

/**
 * A failure is a finding only when newman says what failed: an error message,
 * and a name for the request or test it came from. An entry missing either
 * (`{"error":{}}`, `{}`) is not a failed test and is dropped instead of being
 * reported as "Test Failed - Unknown" / "undefined: undefined".
 */
export function isRealNewmanFailure(failure: unknown): failure is NewmanFailure {
  if (!failure || typeof failure !== 'object') return false;
  const f = failure as { error?: { message?: unknown; test?: unknown }; source?: { name?: unknown } };
  const message = f.error?.message;
  if (typeof message !== 'string' || message.trim() === '') return false;
  return newmanFailureName(f as NewmanFailure) !== null;
}

function newmanFailureName(failure: NewmanFailure): string | null {
  for (const name of [failure.source?.name, failure.error?.test]) {
    if (typeof name === 'string' && name.trim() !== '') return name;
  }
  return null;
}

interface NewmanResult {
  run: NewmanRun;
}

export async function runNewman(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Use pre-detected Postman collection from project context, fall back to filesystem search
    let collectionFile = jobData.detectedSpecs?.postmanCollections?.[0]
      ? detectedSpecPath(jobData.detectedSpecs.postmanCollections[0])
      : '';

    if (!collectionFile) {
      const { stdout: collectionSearch } = await execArgvTolerant('newman', 'find',
        ['/scan-target', '-name', '*.postman_collection.json', '-o', '-name', 'postman_collection.json'], { maxLines: 1 });
      collectionFile = collectionSearch.trim();
    }

    if (!collectionFile) {
      logger.info('No Postman collection found');
      return {
        scanner: 'newman',
        success: true,
        skipped: true,
        skipReason: 'no_postman_collection',
        skipHint: 'Add a *.postman_collection.json file to your project, or import your API into Postman and export the collection.',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('newman', startTime);
    if (notInImage) return notInImage;

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('newman', startTime);
    if (notOptedIn) return notOptedIn;

    const outputFile = claimRepoCodeScratch('newman', join(tmpdir(), `newman-report-${Date.now()}.json`));

    // Run Newman
    // No shell: collectionFile is a NAME from the untrusted repo — one argv element.
    const run = await reported(execArgv('newman',
      'newman',
      ['run', collectionFile, '--reporters', 'json', '--reporter-json-export', outputFile],
      { maxBuffer: 50 * 1024 * 1024, timeout: 300000 }
    ));

    const stdout = await readFileOr(outputFile, '');

    // No report file: newman did not start, or did not run the collection. Measured 2026-11-15,
    // newman in the scanner image: a collection it cannot load exits 1, writes no report and says
    // `error: collection could not be loaded` on stderr; one it loads gets a report even when every
    // request fails. Both were reported as a clean API test run.
    if (run.notStarted !== null || !stdout.trim()) {
      return toolDidNotRun('newman', startTime, { ...run, stdout }, {
        tool: 'newman', notChecked: `the API tests in ${collectionFile.replace('/scan-target/', '')} were`,
      });
    }

    if (stdout.trim() !== '{}') {
      const result: NewmanResult = JSON.parse(stdout);
      const run = result.run;
      const requests = run.stats.requests;

      // newman counts the requests it sent. None sent means no API test ran,
      // whatever the assertion counters say: not a clean pass.
      if (!(requests.total > 0)) {
        return {
          scanner: 'newman',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint:
            `newman ran ${collectionFile.replace('/scan-target/', '')} but its report counts `
            + `${requests.total ?? 'no'} requests sent, so no API test ran. Check that the collection has requests.`,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: stdout,
        };
      }

      // Every request failed to get a response (connection refused, DNS, TLS):
      // the API was never reached, so the failures are about reachability, not
      // about the API under test.
      if (requests.failed === requests.total) {
        const firstMessage = (run.failures || []).find((f) => f?.at === 'request')?.error?.message;
        const firstError = typeof firstMessage === 'string' ? scrubDiagnostic(firstMessage, 300) : firstMessage;
        return {
          scanner: 'newman',
          success: true,
          skipped: true,
          skipReason: 'target_unreachable',
          skipHint:
            `All ${requests.total} request(s) in the collection failed before a response`
            + `${firstError ? ` (${firstError})` : ''}, so no API test ran. Confirm the API is running and reachable from the scanner.`,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: stdout,
        };
      }

      // Report failures
      for (const failure of (run.failures || []).filter(isRealNewmanFailure)) {
        const name = newmanFailureName(failure) as string;
        findings.push({
          ruleId: 'NEWMAN-FAIL',
          severity: 'high',
          title: `Newman: Test Failed - ${name}`,
          description: failure.error.name ? `${failure.error.name}: ${failure.error.message}` : failure.error.message,
          filePath: collectionFile.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: false,
          fixDescription: `Fix the failing assertion at: ${failure.at}`,
          metadata: {
            assertionLocation: failure.at,
            sourceName: name,
          },
        });
      }

      // Report high failure rate
      const stats = run.stats;
      if (stats.assertions.failed > 0) {
        const failRate = stats.assertions.failed / stats.assertions.total;
        if (failRate > 0.1) {
          findings.push({
            ruleId: 'NEWMAN-HIGH-FAIL',
            severity: failRate > 0.5 ? 'critical' : 'high',
            title: 'Newman: High Assertion Failure Rate',
            description: `${stats.assertions.failed} of ${stats.assertions.total} assertions failed (${(failRate * 100).toFixed(1)}%)`,
            filePath: collectionFile.replace('/scan-target/', ''),
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A04:2021-Insecure Design',
            fixAvailable: false,
            fixDescription: 'Review and fix failing API tests',
            metadata: {
              totalAssertions: stats.assertions.total,
              failedAssertions: stats.assertions.failed,
              totalRequests: stats.requests.total,
              failedRequests: stats.requests.failed,
            },
          });
        }
      }
    }

    logger.info({ findingsCount: findings.length }, 'Newman API test completed');

    return {
      scanner: 'newman',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
    };
  } catch (error) {
    logger.error({ error }, 'Newman API test failed');
    return {
      scanner: 'newman',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
