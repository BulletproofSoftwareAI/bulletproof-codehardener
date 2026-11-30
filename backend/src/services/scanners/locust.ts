import { writeFile } from 'fs/promises';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';
import { execArgv, readFileOr, rejectedInputResult, validateHttpUrl } from './argv-exec.js';
import { reported, toolDidNotRun } from './tool-did-not-run.js';
import { tmpdir } from 'os';
import { join } from 'path';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutFiles, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The old search's names: `locustfile.py`, `locustfile*.py`, `locust_*.py`. */
const LOAD_TEST_FILE = /^(locustfile.*|locust_.*)\.py$/;

/**
 * The locustfiles in the target, from the one file walk at any depth, the
 * shallowest first, then in path order: the first is the one run. The old
 * search was `find -maxdepth 3`, and a failed find read as "none" (measured
 * 2026-11-15: a lone file at depth 4 was not found and the scanner skipped as
 * `no_test_config`). null when the walk failed. Exported for the adapter test.
 */
export async function findLoadTestFiles(): Promise<{ files: string[]; truncated: boolean } | null> {
  const listing = await enumerateScanTargetFiles('/scan-target');
  if (listing.status === 'failed') return null;
  const depth = (p: string) => p.split('/').length;
  const files = listing.paths.map((p) => p.replace('/scan-target/', ''))
    .filter((p) => LOAD_TEST_FILE.test(p.split('/').pop() as string))
    .sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : a > b ? 1 : 0));
  return { files, truncated: listing.status === 'truncated' };
}

const logger = createLogger('scanner-locust');

interface LocustStats {
  name: string;
  method: string;
  num_requests: number;
  num_failures: number;
  median_response_time: number;
  avg_response_time: number;
  min_response_time: number;
  max_response_time: number;
  avg_content_length: number;
  requests_per_sec: number;
  failures_per_sec: number;
  response_time_percentiles: Record<string, number>;
}

function getSeverityFromMetrics(stats: LocustStats): Severity {
  const failureRate = stats.num_failures / Math.max(stats.num_requests, 1);
  if (failureRate > 0.1) return 'critical';
  if (failureRate > 0.05) return 'high';
  if (stats.avg_response_time > 5000) return 'high';
  if (stats.avg_response_time > 2000) return 'medium';
  if (stats.avg_response_time > 1000) return 'low';
  return 'info';
}

export async function runLocust(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  // Require targetUrl from job data (not env var)
  if (!jobData.targetUrl) {
    logger.info('No targetUrl set — skipping Locust load test');
    return {
      scanner: 'locust',
      success: true,
      skipped: true,
      skipReason: 'no_target_url',
      skipHint: 'Add Target URL in Project Settings to run load tests',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  const urlCheck = validateHttpUrl(jobData.targetUrl);
  if (!urlCheck.ok) return rejectedInputResult('locust', urlCheck.error, startTime);

  try {
    // Look for locustfiles in the scan target, at any depth
    const found = await findLoadTestFiles();
    if (found === null) {
      return {
        scanner: 'locust',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has a locustfile is unknown. Locust was NOT run.',
      };
    }
    const locustfile = found.files.length > 0 ? `/scan-target/${found.files[0]}` : '';

    if (!locustfile) {
      logger.info('No locustfile found in repo — skipping');
      return {
        scanner: 'locust',
        success: true,
        skipped: true,
        skipReason: 'no_test_config',
        skipHint: 'Add load test scripts (e.g., locustfile.py) to your repo',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('locust', startTime);
    if (notOptedIn) return notOptedIn;

    const outputFile = claimRepoCodeScratch('locust', join(tmpdir(), `locust-stats-${Date.now()}.json`));

    // Run Locust in headless mode with quick test. No shell: the locustfile path
    // is a NAME from the untrusted repo and targetUrl is user-supplied; each is
    // one argv element. `> outputFile` is reproduced with fs.
    const run = await reported(execArgv('locust',
      'locust',
      ['-f', locustfile, '--host', jobData.targetUrl, '--headless', '-u', '10', '-r', '2', '-t', '30s', '--json'],
      { maxBuffer: 50 * 1024 * 1024, timeout: 60000 }
    ));
    // locust --json prints its stats array whenever the test ran, also against a closed port (measured
    // 2026-11-15, locust 2.47.0 in the scanner image: exit 1, 952 bytes); a locustfile it cannot load
    // gives exit 1 and nothing on stdout. Both, and a binary that cannot start, were a clean run.
    if (run.notStarted !== null || !run.stdout.trim()) {
      return toolDidNotRun('locust', startTime, run, {
        tool: 'locust', notChecked: `the endpoints of ${jobData.targetUrl} were`,
        printsWhenClean: 'its stats as a JSON array',
      });
    }
    const locustJson = run.stdout;
    await writeFile(outputFile, locustJson);

    const stdout = await readFileOr(outputFile, '[]');

    if (stdout.trim() && stdout.trim() !== '[]') {
      const results: LocustStats[] = JSON.parse(stdout);

      for (const stats of results) {
        if (stats.name === 'Aggregated') continue;

        const failureRate = stats.num_failures / Math.max(stats.num_requests, 1);
        const severity = getSeverityFromMetrics(stats);

        if (failureRate > 0.01 || stats.avg_response_time > 1000) {
          findings.push({
            ruleId: 'LOAD-001',
            severity,
            title: `Load Test Issue: ${stats.method} ${stats.name}`,
            description: `Endpoint ${stats.name} shows ${(failureRate * 100).toFixed(1)}% failure rate with ${stats.avg_response_time.toFixed(0)}ms avg response time`,
            filePath: stats.name,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A04:2021-Insecure Design',
            fixAvailable: false,
            fixDescription: 'Review endpoint performance and error handling under load',
            metadata: {
              method: stats.method,
              numRequests: stats.num_requests,
              numFailures: stats.num_failures,
              avgResponseTime: stats.avg_response_time,
              maxResponseTime: stats.max_response_time,
              requestsPerSec: stats.requests_per_sec,
            },
          });
        }
      }
    }

    logger.info({ findingsCount: findings.length, targetUrl: jobData.targetUrl }, 'Locust load test completed');

    return {
      scanner: 'locust',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        leftOut: leftOutList(leftOutFiles({
          rule: 'locust.one-locustfile',
          what: `Locustfiles other than the one run (${locustfile.replace('/scan-target/', '')}: the shallowest, then first in path order) are not run.${found.truncated ? ' The file listing was cut at its limit, so this is a lower bound.' : ''}`,
          countKind: found.truncated ? 'lower-bound' : undefined,
          why: 'One load test of 30 s per scan bounds the load put on the target.',
          source: 'the adapter: the first locustfile found is run, in backend/src/services/scanners/locust.ts',
        }, found.files.slice(1), () => true)),
        checksPerformed: ['Locust load test execution', 'Failure rate analysis', 'Response time analysis'],
        scanScope: `Load test against ${jobData.targetUrl} using ${locustfile.replace('/scan-target/', '')}`,
        configuration: `Target: ${jobData.targetUrl}, Users: 10, Spawn rate: 2, Duration: 30s`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Locust load test failed');
    return {
      scanner: 'locust',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
