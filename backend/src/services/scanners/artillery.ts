import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, readFileOr } from './argv-exec.js';
import { reported, toolDidNotRun } from './tool-did-not-run.js';
import { tmpdir } from 'os';
import { join } from 'path';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutFiles, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The old search's names: `artillery.json`, `.artillery.yml`, `artillery*.yml`, `artillery*.yaml`, outside node_modules/. */
const LOAD_TEST_FILE = /^(artillery\.json|\.artillery\.yml|artillery.*\.ya?ml)$/;

/**
 * The artillery configs in the target, from the one file walk at any depth, the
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
    .filter((p) => LOAD_TEST_FILE.test(p.split('/').pop() as string) && !p.split('/').slice(0, -1).includes('node_modules'))
    .sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : a > b ? 1 : 0));
  return { files, truncated: listing.status === 'truncated' };
}

const logger = createLogger('scanner-artillery');

interface ArtilleryCounter {
  [counter: string]: number | undefined;
  'http.requests'?: number;
  'http.responses'?: number;
  'http.codes.200'?: number;
  'http.codes.400'?: number;
  'http.codes.500'?: number;
  'http.request_rate'?: number;
  'vusers.failed'?: number;
  'vusers.completed'?: number;
}

interface ArtillerySummary {
  min: number;
  max: number;
  median: number;
  p95: number;
  p99: number;
}

interface ArtilleryResult {
  aggregate: {
    counters: ArtilleryCounter;
    rates: Record<string, number>;
    summaries: {
      'http.response_time'?: ArtillerySummary;
    };
  };
}

export async function runArtillery(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  // Require targetUrl from job data (not env var)
  if (!jobData.targetUrl) {
    logger.info('No targetUrl set — skipping Artillery load test');
    return {
      scanner: 'artillery',
      success: true,
      skipped: true,
      skipReason: 'no_target_url',
      skipHint: 'Add Target URL in Project Settings to run load tests',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  try {
    // Look for artillery config files in the repo, at any depth
    const found = await findLoadTestFiles();
    if (found === null) {
      return {
        scanner: 'artillery',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has an artillery config is unknown. Artillery was NOT run.',
      };
    }
    const configFile = found.files.length > 0 ? `/scan-target/${found.files[0]}` : '';

    if (!configFile) {
      logger.info('No artillery config found in repo — skipping');
      return {
        scanner: 'artillery',
        success: true,
        skipped: true,
        skipReason: 'no_test_config',
        skipHint: 'Add load test scripts (e.g., artillery.yml) to your repo',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('artillery', startTime);
    if (notOptedIn) return notOptedIn;

    const outputFile = claimRepoCodeScratch('artillery', join(tmpdir(), `artillery-report-${Date.now()}.json`));
    const relConfigPath = configFile.replace('/scan-target/', '');

    // Run the artillery config found in the repo
    // No shell: configFile is a NAME from the untrusted repo — one argv element.
    const run = await reported(execArgv('artillery', 'artillery', ['run', configFile, '--output', outputFile], {
      maxBuffer: 50 * 1024 * 1024,
      timeout: 120000,
    }));

    const stdout = await readFileOr(outputFile, '');
    // artillery writes its report whenever the test ran, also against a closed port (measured
    // 2026-11-15, Artillery 2.0.21 in the scanner image: exit 0, a report with `aggregate`); a config
    // it cannot load gives exit 1 and no report file. Both, and a binary that cannot start, were a
    // clean run.
    if (run.notStarted !== null || !stdout.trim()) {
      return toolDidNotRun('artillery', startTime, { ...run, stdout }, {
        tool: 'artillery', notChecked: `the endpoints in ${relConfigPath} were`,
      });
    }

    if (stdout.trim() && stdout.trim() !== '{}') {
      const result: ArtilleryResult = JSON.parse(stdout);
      const agg = result.aggregate;

      // Artillery always writes an `aggregate` block; a report without one says
      // nothing about whether a load test ran.
      if (!agg || typeof agg !== 'object') {
        return {
          scanner: 'artillery',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: stdout,
          error: `Artillery wrote a report for ${relConfigPath} with no aggregate block, so the load test result is unknown`,
        };
      }

      if (agg) {
        const counters = agg.counters || {};
        const summaries = agg.summaries || {};
        const responseTime = summaries['http.response_time'];

        // Artillery counts the requests it sent and the responses it got back
        // (checked against Artillery 2.0.21). No request sent means no load test
        // ran; requests with no response at all (every one ended in an
        // `errors.*` counter such as ECONNREFUSED) means the target was never
        // reached. Neither is a clean load test.
        const sent = counters['http.requests'] ?? 0;
        const responses = counters['http.responses'] ?? 0;
        if (sent === 0) {
          return {
            scanner: 'artillery',
            success: true,
            skipped: true,
            skipReason: 'analysis_incomplete',
            skipHint: `Artillery ran ${relConfigPath} but its report counts no HTTP request sent, so no load test ran. Check the config's phases and scenarios.`,
            findings: [],
            duration: Date.now() - startTime,
            rawOutput: stdout,
          };
        }
        if (responses === 0) {
          const errors = Object.entries(counters)
            .filter(([name, n]) => name.startsWith('errors.') && typeof n === 'number' && n > 0)
            .map(([name, n]) => `${name.slice('errors.'.length)} x${n}`);
          return {
            scanner: 'artillery',
            success: true,
            skipped: true,
            skipReason: 'target_unreachable',
            skipHint:
              `Artillery sent ${sent} request(s) from ${relConfigPath} and got no response to any of them`
              + `${errors.length ? ` (${errors.join(', ')})` : ''}, so nothing was load-tested. `
              + "Confirm the config's target is running and reachable from the scanner.",
            findings: [],
            duration: Date.now() - startTime,
            rawOutput: stdout,
          };
        }

        const errorCount = (counters['http.codes.400'] || 0) + (counters['http.codes.500'] || 0);
        const totalRequests = (counters['vusers.completed'] || 0) + (counters['vusers.failed'] || 0);
        const errorRate = totalRequests > 0 ? errorCount / totalRequests : 0;

        if (errorRate > 0.01) {
          findings.push({
            ruleId: 'ARTILLERY-ERR',
            severity: errorRate > 0.1 ? 'critical' : errorRate > 0.05 ? 'high' : 'medium',
            title: 'Artillery: High Error Rate Under Load',
            description: `Load test shows ${(errorRate * 100).toFixed(1)}% error rate (${errorCount} errors out of ${totalRequests} requests)`,
            filePath: relConfigPath,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A04:2021-Insecure Design',
            fixAvailable: false,
            fixDescription: 'Review error handling and capacity under load',
            metadata: {
              errorRate,
              errorCount,
              totalRequests,
              codes: counters,
            },
          });
        }

        if (responseTime && responseTime.p99 > 5000) {
          findings.push({
            ruleId: 'ARTILLERY-SLOW',
            severity: responseTime.p99 > 10000 ? 'high' : 'medium',
            title: 'Artillery: Slow Response Times Under Load',
            description: `P99 response time is ${responseTime.p99}ms (median: ${responseTime.median}ms)`,
            filePath: relConfigPath,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A04:2021-Insecure Design',
            fixAvailable: false,
            fixDescription: 'Optimize endpoint performance',
            metadata: {
              min: responseTime.min,
              max: responseTime.max,
              median: responseTime.median,
              p95: responseTime.p95,
              p99: responseTime.p99,
            },
          });
        }
      }
    }

    logger.info({ findingsCount: findings.length, targetUrl: jobData.targetUrl }, 'Artillery load test completed');

    return {
      scanner: 'artillery',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        leftOut: leftOutList(leftOutFiles({
          rule: 'artillery.one-config',
          what: `Artillery configs other than the one run (${relConfigPath}: the shallowest, then first in path order) are not run.${found.truncated ? ' The file listing was cut at its limit, so this is a lower bound.' : ''}`,
          countKind: found.truncated ? 'lower-bound' : undefined,
          why: 'One load test per scan bounds the load put on the target.',
          source: 'the adapter: the first artillery config found is run, in backend/src/services/scanners/artillery.ts',
        }, found.files.slice(1), () => true)),
        checksPerformed: ['Artillery load test execution', 'Error rate analysis', 'Response time percentile analysis'],
        scanScope: `Load test against ${jobData.targetUrl} using ${relConfigPath}`,
        configuration: `Config: ${relConfigPath}, Target: ${jobData.targetUrl}`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Artillery load test failed');
    return {
      scanner: 'artillery',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
