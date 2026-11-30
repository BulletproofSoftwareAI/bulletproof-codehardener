/**
 * Test fixture (not shipped: __fixtures__ is outside the build): a file that is
 * NOT trivy.ts starting trivy's program under trivy's adapter id. The
 * chokepoint's caller check must refuse it, in the test runner too (only test
 * files and tests/ helpers are exempt there).
 */
import { startTool } from '../spawn/chokepoint.js';

export function startAsTrivy(): unknown {
  return startTool('trivy', 'trivy', ['--version'], { env: {} });
}
