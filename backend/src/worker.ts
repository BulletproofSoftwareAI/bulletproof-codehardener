import { env } from './config/env.js';
import { logger } from './utils/logger.js';
import { checkDbConnection, closeDbConnection } from './db/client.js';
import { waitForDb } from './db/wait-for-db.js';
import { createScanWorker } from './services/queue/scan.queue.js';
import { execArgv } from './services/scanners/argv-exec.js';

// The test runner's two variables put the spawn chokepoint and the repository-code isolation
// into their test behaviour (spawn/chokepoint.ts TEST_MODE, repo-code-isolation.ts TEST_RUNNER):
// any program may be started, and a repository-code step starts where it is instead of in the
// repo-runner. Both are fixed when those modules load, so a worker started with the two
// variables set would run a scanned repository's code in this container. It does not start.
export const TEST_RUNNER_REFUSAL = 'scanner worker: refusing to start with VITEST=true and NODE_ENV=test. '
  + 'Those are the test runner\'s variables; with them a scanned repository\'s code would run in this container. Unset them.';
if (process.env.VITEST === 'true' && process.env.NODE_ENV === 'test') {
  process.stderr.write(`${TEST_RUNNER_REFUSAL}\n`);
  process.exit(1);
}

// Graceful shutdown handler
async function shutdown(signal: string) {
  logger.info({ signal }, 'Received shutdown signal');

  try {
    await closeDbConnection();
    logger.info('Graceful shutdown completed');
    process.exit(0);
  } catch (error) {
    logger.error({ error }, 'Error during graceful shutdown');
    process.exit(1);
  }
}

// Handle shutdown signals
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// Handle uncaught errors
process.on('uncaughtException', (error) => {
  logger.fatal({ error }, 'Uncaught exception');
  process.exit(1);
});

process.on('unhandledRejection', (reason) => {
  logger.error({ reason }, 'Unhandled rejection');
});

// Start worker
async function start() {
  try {
    logger.info({ env: env.NODE_ENV }, 'Starting scan worker');

    // Wait for the database: on a new install it accepts connections later than this starts
    const dbConnected = await waitForDb(checkDbConnection);
    if (!dbConnected) {
      logger.fatal('Database connection required for worker');
      process.exit(1);
    }
    logger.info('Database connected successfully');

    // Verify scanner tools are available
    const scannerChecks = await verifyScanners();
    logger.info({ scanners: scannerChecks }, 'Scanner availability check');

    // Create and start worker (worker runs in background, no need to reference it)
    createScanWorker();
    logger.info('Scan worker started and listening for jobs');

    // Keep process alive
    await new Promise(() => {});
  } catch (error) {
    logger.fatal({ error }, 'Failed to start worker');
    process.exit(1);
  }
}

// Verify installed scanners
async function verifyScanners(): Promise<Record<string, boolean>> {
  const o = { timeout: 10000 };
  // argv, no shell, each program a literal (the chokepoint's 'worker' declaration). checkov is not checked
  // here: it is a gated tool, which the chokepoint starts only for its gated adapter with the opt-in.
  const scanners: Array<{ name: string; run: () => Promise<unknown> }> = [
    { name: 'trivy', run: () => execArgv('worker', 'trivy', ['--version'], o) },
    { name: 'gitleaks', run: () => execArgv('worker', 'gitleaks', ['version'], o) },
    { name: 'semgrep', run: () => execArgv('worker', 'semgrep', ['--version'], o) },
    { name: 'nuclei', run: () => execArgv('worker', 'nuclei', ['-version'], o) },
    { name: 'bandit', run: () => execArgv('worker', 'bandit', ['--version'], o) },
    { name: 'gosec', run: () => execArgv('worker', 'gosec', ['--version'], o) },
    { name: 'grype', run: () => execArgv('worker', 'grype', ['version'], o) },
    { name: 'syft', run: () => execArgv('worker', 'syft', ['version'], o) },
    // detect-secrets removed: redundant with Gitleaks
  ];

  const results: Record<string, boolean> = {};

  for (const scanner of scanners) {
    try {
      await scanner.run();
      results[scanner.name] = true;
    } catch {
      results[scanner.name] = false;
      logger.warn({ scanner: scanner.name }, 'Scanner not available');
    }
  }

  return results;
}

start();
