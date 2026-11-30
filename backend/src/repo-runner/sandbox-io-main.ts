/** Entry point of the repo-runner's file helper (sandbox-io.ts). */
import { sandboxIo } from './sandbox-io.js';

let spec: Record<string, unknown>;
try {
  spec = JSON.parse(process.argv[3] ?? '') as Record<string, unknown>;
} catch {
  process.stderr.write('sandbox-io: the second argument is not JSON\n');
  process.exit(1);
}
sandboxIo(process.argv[2] ?? '', spec, process.stdin, process.stdout).then(
  () => { process.stdout.end(() => process.exit(0)); },
  (e: unknown) => {
    process.stderr.write(`sandbox-io: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exit(1);
  },
);
