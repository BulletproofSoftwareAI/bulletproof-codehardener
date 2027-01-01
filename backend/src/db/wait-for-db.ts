import { createLogger } from '../utils/logger.js';

const logger = createLogger('database');

/** How long a starting process waits for the database, and how often it asks. */
export const DB_WAIT_MS = 120_000;
export const DB_RETRY_MS = 2_000;

/**
 * Asks `check` until it answers true, or until `waitMs` has passed: on a new install the
 * database accepts connections later than its clients start. False means the database was
 * not reached in that time; what to do then is the caller's decision.
 */
export async function waitForDb(
  check: () => Promise<boolean>,
  {
    waitMs = DB_WAIT_MS,
    retryMs = DB_RETRY_MS,
    now = Date.now,
    sleep = (ms: number) => new Promise<void>((resolve) => { setTimeout(resolve, ms); }),
  }: { waitMs?: number; retryMs?: number; now?: () => number; sleep?: (ms: number) => Promise<void> } = {},
): Promise<boolean> {
  const giveUpAt = now() + waitMs;
  for (let attempt = 1; ; attempt++) {
    if (await check()) return true;
    if (now() + retryMs > giveUpAt) return false;
    logger.warn({ attempt, retryInMs: retryMs, waitMs }, 'Database not reachable yet, trying again');
    await sleep(retryMs);
  }
}
