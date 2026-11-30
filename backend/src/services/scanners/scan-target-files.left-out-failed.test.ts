/**
 * A listing that fails leaves every inventory rule "not counted", with the reason
 * in `what` (the contract: never an estimate, never a silent 0). `execArgvTolerant`
 * rejects on a spawn failure or a timeout; it is made to reject here.
 */
import { describe, it, expect, vi } from 'vitest';

vi.mock('./argv-exec.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./argv-exec.js')>()),
  execArgvTolerant: vi.fn().mockRejectedValue(Object.assign(new Error('spawn find ETIMEDOUT'), { stdout: '', stderr: '' })),
}));

import { inventoryLeftOut } from './scan-target-files.js';
import { DEFAULT_EXCLUDED_DIRS } from './file-walk.js';

describe('inventoryLeftOut when the listing fails', () => {
  it('every rule is listed with count null and says why', async () => {
    const list = await inventoryLeftOut('/scan-target-that-is-not-listed');
    expect(list.length).toBe(DEFAULT_EXCLUDED_DIRS.size + 1);
    for (const e of list) {
      expect(e.count).toBeNull();
      expect(e.unit).toBe('files');
      expect(e.what).toContain('Not counted in this scan: the listing of these files failed.');
    }
  });
});
