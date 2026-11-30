import { apiRequest, printJson, scoreBar } from '../api.js';
import { evaluateGate, applyGate, totalFindings, type GateResult } from '../verdict.js';

interface ScanOptions {
  profile: string;
  scanners?: string[];
  url: string;
  apiKey?: string;
  wait: boolean;
  json?: boolean;
  /** See `../verdict.ts`. Documented since `TODO/08d-docs-cli.md:129`, shipped now. */
  failOn: string;
}

export async function scanCommand(opts: ScanOptions): Promise<void> {
  const cwd = process.cwd();
  const projectName = cwd.split('/').pop() || 'Project';

  console.log(`Scanning ${projectName} with ${opts.profile} profile...`);

  // Computed inside the try, APPLIED outside it — `applyGate` exits, and an exit
  // raised inside the try would be caught below and mis-reported as a transport
  // "Error:". See the same note in `score.ts`.
  let gate: GateResult | null = null;

  try {
    const result = await apiRequest('POST', '/scans', {
      url: opts.url,
      apiKey: opts.apiKey,
    }, {
      projectName,
      repositoryUrl: `file://${cwd}`,
      profile: opts.profile,
      scanners: opts.scanners,
    }) as Record<string, any>;

    const scanId = result.data?.id || result.data?.scanId;

    if (!opts.wait) {
      if (opts.json) {
        printJson(result);
      } else {
        console.log(`Scan queued: ${scanId}`);
        console.log(`Check status: codehardener status ${scanId}`);
      }
      return;
    }

    // Poll for completion
    console.log(`Scan ${scanId} started. Waiting for results...`);
    const maxWait = 300000;
    const pollInterval = 3000;
    const start = Date.now();

    while (Date.now() - start < maxWait) {
      await new Promise(r => setTimeout(r, pollInterval));

      const status = await apiRequest('GET', `/scans/${scanId}`, {
        url: opts.url,
        apiKey: opts.apiKey,
      }) as Record<string, any>;

      const scan = status.data;
      if (!scan) continue;

      if (scan.status === 'completed') {
        // ONE read of the severity map, summed once. See `totalFindings` for
        // what interpolating the object itself used to render.
        const total = totalFindings(scan.findingsCount);

        if (opts.json) {
          printJson(scan);
        } else {
          console.log('\n' + '='.repeat(50));
          console.log(`Score: ${scoreBar(scan.score || 0)}`);
          console.log(`Risk:  ${scan.riskLevel || 'unknown'}`);
          console.log(`Findings: ${total}`);
          console.log(`Duration: ${scan.duration || 0}ms`);
          console.log('='.repeat(50));

          if (total > 0) {
            console.log(`\nView findings: codehardener findings ${scanId}`);
          }
        }

        // The gate runs on BOTH output modes. `--json` selects a rendering; it
        // is not an opt-out from the verdict, and a CI job that pipes JSON to a
        // file still needs the exit code to mean something.
        gate = evaluateGate(scan.riskLevel, scan.findingsCount, opts.failOn ?? 'never');
        break;
      }

      if (scan.status === 'failed') {
        gate = { exitCode: 1, messages: ['Scan failed.'] };
        break;
      }

      process.stdout.write('.');
    }

    // A poll timeout is NOT a clean scan — it is no scan result at all. This
    // used to fall off the end of the function and exit 0, so `--wait` in CI
    // reported success for a scan nobody ever saw finish.
    if (gate === null) {
      gate = {
        exitCode: 1,
        messages: [
          `\nFAILED: scan ${scanId} did not complete within ${maxWait / 1000}s. No verdict was produced, so this is not a pass.`,
          `Check status: codehardener status ${scanId}`,
        ],
      };
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }

  if (gate) applyGate(gate);
}
