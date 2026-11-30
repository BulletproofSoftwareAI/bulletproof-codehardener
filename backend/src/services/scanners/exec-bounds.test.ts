import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { SCANNER_EXEC_TIMEOUT_MS, SCANNER_EXEC_TIMEOUT_HEAVY_MS } from './exec-timeouts.js';

/**
 * No scanner subprocess may be unbounded.
 *
 * Found by running a real comprehensive scan: `grype` and `trivy` both reported
 * `success: false` / "Scanner timeout". Neither exec set a `timeout`, so each ran
 * until the PIPELINE's `SCANNER_TIMEOUT_MS` killed it — a killer that cannot say
 * which tool was running or why. A sweep found the same shape in 22 execs across
 * 20 files: `maxBuffer` present, `timeout` absent.
 *
 * This is a SOURCE-level invariant rather than a behavioural one on purpose. The
 * behavioural version would need every scanner driven with a mocked
 * `child_process` — 97 modules, most needing bespoke fixtures — and would still
 * only cover the paths a test happens to reach. The defect is textual and
 * uniform, so the cheap total check is the honest one. `grype-timeout.test.ts`
 * carries the behavioural assertions for the scanner this was found on.
 *
 * There is a precedent for reading source in this suite: `pipeline.test.ts` does
 * the same to assert `applyFileInventoryCounts` never synthesizes a count.
 */

const SCANNER_DIR = path.join(process.cwd(), 'src/services/scanners');

/** `{ maxBuffer: ... }` option objects — the exec-options shape used repo-wide. */
const OPTIONS_BLOCK = /\{\s*maxBuffer:[^{}]*\}/g;

function scannerSources(): Array<{ name: string; source: string }> {
  return readdirSync(SCANNER_DIR)
    .filter((f) => f.endsWith('.ts'))
    .filter((f) => !f.endsWith('.test.ts') && !f.endsWith('.spec.ts'))
    .map((name) => ({ name, source: readFileSync(path.join(SCANNER_DIR, name), 'utf-8') }));
}

describe('scanner subprocess bounds', () => {
  it('finds scanner sources to check (guards against a vacuous pass)', () => {
    const files = scannerSources();
    // If the glob broke, every assertion below would trivially pass.
    expect(files.length).toBeGreaterThan(50);
    expect(files.some((f) => f.name === 'trivy.ts')).toBe(true);
    expect(files.some((f) => f.name === 'grype.ts')).toBe(true);
  });

  it('every exec options object that sets maxBuffer also sets a timeout', () => {
    const offenders: string[] = [];

    for (const { name, source } of scannerSources()) {
      for (const match of source.match(OPTIONS_BLOCK) ?? []) {
        if (!match.includes('timeout')) {
          const line = source.slice(0, source.indexOf(match)).split('\n').length;
          offenders.push(`${name}:${line}`);
        }
      }
    }

    // An unbounded exec cannot fail attributably: the pipeline's generic killer
    // wins, and the operator gets "Scanner timeout" naming no tool.
    expect(offenders, `unbounded scanner execs: ${offenders.join(', ')}`).toEqual([]);
  });

  it('the shared bound sits below the pipeline cap, or it is not a bound', () => {
    // docker-compose.yml sets SCANNER_TIMEOUT_MS: 720000. A scanner bound at or
    // above that never fires first, so the failure stays anonymous.
    expect(SCANNER_EXEC_TIMEOUT_MS).toBeLessThan(720_000);
    expect(SCANNER_EXEC_TIMEOUT_HEAVY_MS).toBeLessThan(720_000);
    expect(SCANNER_EXEC_TIMEOUT_MS).toBeGreaterThan(0);
  });
});
