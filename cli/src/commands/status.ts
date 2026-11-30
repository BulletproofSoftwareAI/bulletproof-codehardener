import { apiRequest, printJson } from '../api.js';
import { evaluateGate, applyGate, totalFindings, type GateResult } from '../verdict.js';

interface StatusOptions {
  url: string;
  apiKey?: string;
  json?: boolean;
  failOn: string;
}

export async function statusCommand(scanId: string, opts: StatusOptions): Promise<void> {
  // Computed inside the try, APPLIED outside it — `applyGate` exits, and an exit
  // raised inside the try would be caught below and mis-reported as a transport
  // error. See the same note in `score.ts`.
  let gate: GateResult | null = null;

  try {
    const result = await apiRequest('GET', `/scans/${scanId}`, {
      url: opts.url,
      apiKey: opts.apiKey,
    }) as Record<string, any>;

    const scan = result.data;

    if (opts.json) {
      printJson(result);
    } else {
      console.log(`Scan:   ${scan.id}`);
      console.log(`Status: ${scan.status}`);
      if (scan.score !== null) console.log(`Score:  ${scan.score}/1000`);
      if (scan.riskLevel) console.log(`Risk:   ${scan.riskLevel}`);
      // `findingsCount` is the severity MAP; interpolating it printed
      // `[object Object]`, and the `if` guarding it was truthy for `{}` too.
      const total = totalFindings(scan.findingsCount);
      if (total > 0) console.log(`Findings: ${total}`);
    }

    // Only a COMPLETED scan has a verdict to judge. A queued or running scan is
    // not a pass and not a fail — reporting progress is this command's job — so
    // the gate is scoped to the terminal state rather than firing `unknown` at
    // every scan that simply has not finished yet.
    if (scan.status === 'completed') {
      gate = evaluateGate(scan.riskLevel, scan.findingsCount, opts.failOn ?? 'never');
    } else if (scan.status === 'failed') {
      gate = {
        exitCode: 1,
        messages: [`FAILED: scan ${scan.id} terminated with status 'failed'. No verdict was produced.`],
      };
    }
  } catch (error) {
    console.error('Error:', error instanceof Error ? error.message : error);
    process.exit(1);
  }

  if (gate) applyGate(gate);
}
