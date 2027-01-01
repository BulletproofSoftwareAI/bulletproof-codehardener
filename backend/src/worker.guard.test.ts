/**
 * The scanner worker does not start with the test runner's variables set (worker.ts).
 * With them the spawn chokepoint and the repository-code isolation are in their test
 * behaviour, where a scanned repository's code would run in the scanner container.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const BACKEND = path.resolve(__dirname, '..');
const WORKER = path.join(__dirname, 'worker.ts');

describe('worker.ts refuses the test runner\'s variables', () => {
  it('exits 1 with the reason before it does anything else', () => {
    const r = spawnSync(process.execPath, ['--import', 'tsx', WORKER], {
      cwd: BACKEND,
      encoding: 'utf8',
      timeout: 60000,
      // Made-up values: the process must stop before any of them is used.
      env: {
        PATH: process.env.PATH ?? '', VITEST: 'true', NODE_ENV: 'test',
        DB_PASSWORD: 'EXAMPLE_changeme', JWT_SECRET: 'EXAMPLE_changeme_0123456789abcdef0123456789', INTERNAL_API_KEY: 'EXAMPLE_changeme_0123456789abcdef',
      },
    });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('scanner worker: refusing to start with VITEST=true and NODE_ENV=test');
  }, 70000);

  it('the check stands before the worker is created or the database is contacted', () => {
    const src = readFileSync(WORKER, 'utf8');
    const guard = src.indexOf("process.env.VITEST === 'true' && process.env.NODE_ENV === 'test'");
    expect(guard).toBeGreaterThan(0);
    for (const later of ['createScanWorker(', 'waitForDb(checkDbConnection)']) {
      const at = src.indexOf(later);
      expect(at, later).toBeGreaterThan(guard);
    }
  });
});
