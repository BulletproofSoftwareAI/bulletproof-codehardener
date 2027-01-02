/**
 * The scan worker waits for a database that is still starting, and gives up after a fixed time.
 * worker.ts starts on import, so that it uses the wait is read from its text.
 */
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { waitForDb, DB_WAIT_MS, DB_RETRY_MS } from './wait-for-db.js';

/** A clock that only `sleep` moves. */
function clock() {
  let t = 0;
  return { now: () => t, sleep: vi.fn(async (ms: number) => { t += ms; }) };
}

describe('waitForDb', () => {
  it('asks again until the database answers', async () => {
    const c = clock();
    const check = vi.fn<() => Promise<boolean>>().mockResolvedValueOnce(false).mockResolvedValueOnce(false).mockResolvedValue(true);
    expect(await waitForDb(check, c)).toBe(true);
    expect(check).toHaveBeenCalledTimes(3);
    expect(c.sleep).toHaveBeenCalledTimes(2);
  });

  it('does not wait when the database answers at once', async () => {
    const c = clock();
    expect(await waitForDb(async () => true, c)).toBe(true);
    expect(c.sleep).not.toHaveBeenCalled();
  });

  it('gives up after the fixed time', async () => {
    const c = clock();
    const check = vi.fn(async () => false);
    expect(await waitForDb(check, c)).toBe(false);
    expect(c.now()).toBe(DB_WAIT_MS);
    expect(check).toHaveBeenCalledTimes(DB_WAIT_MS / DB_RETRY_MS + 1);
  });

  it('is what the worker starts with, and the worker still exits when it gives up', () => {
    const worker = readFileSync(path.resolve(__dirname, '../worker.ts'), 'utf8');
    expect(worker).toMatch(/const dbConnected = await waitForDb\(checkDbConnection\);\s+if \(!dbConnected\) \{[^}]*process\.exit\(1\);/);
  });
});
