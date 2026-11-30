/**
 * What the chokepoint starts in place of a repository-code step: this program, in the
 * scanner, which runs the step in the repo-runner and relays it (client.ts).
 *
 *   node client-main.js <base64 JSON StepSpec>
 *
 * Exit status: the step's own; 128+n when a signal ended it; 125 when the runner
 * could not run it or returned something that broke a rule (reason on stderr).
 */
import * as os from 'os';
import { endpointFromEnv, parseStepSpec, runStep } from './client.js';

export const RUNNER_FAILURE_EXIT = 125;

async function main(): Promise<number> {
  const spec = parseStepSpec(JSON.parse(Buffer.from(process.argv[2] ?? '', 'base64').toString('utf8')));
  const r = await runStep(endpointFromEnv(), spec, { stdout: process.stdout, stderr: process.stderr });
  if (r.signal !== null) return 128 + ((os.constants.signals as Record<string, number>)[r.signal] ?? 0);
  return r.code ?? 1;
}

main().then(
  (code) => { process.exitCode = code; },
  (e: unknown) => {
    process.stderr.write(`repo-code-runner: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = RUNNER_FAILURE_EXIT;
  },
);
