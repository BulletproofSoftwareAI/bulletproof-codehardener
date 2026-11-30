/**
 * A target URL must never reach a shell. These tests run
 * the Playwright smoke path with REAL child processes (child_process is NOT
 * mocked) and hostile URLs, and assert that no marker file is created. Before
 * the fix, the URL was pasted into `node -e "..."` and run through exec()
 * (`sh -c`), so `$(...)` and backticks executed in the scanner container.
 */
import { describe, it, expect } from 'vitest';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { runSmokeTests } from './playwright.js';

const dir = mkdtempSync(path.join(tmpdir(), 'smoke-inj-'));
const payloads: Array<[string, (m: string) => string]> = [
  ['$(...)', (m) => `http://127.0.0.1:9/$(touch ${m})`],
  ['backticks', (m) => `http://127.0.0.1:9/\`touch ${m}\``],
  ['semicolon', (m) => `http://127.0.0.1:9/;touch ${m};`],
  ['quotes', (m) => `http://127.0.0.1:9/'");touch ${m};echo "('`],
  ['newline', (m) => `http://127.0.0.1:9/\ntouch ${m}\n`],
];

describe('runSmokeTests: hostile target URLs never execute', () => {
  it.each(payloads)('%s', async (name, build) => {
    const marker = path.join(dir, `marker-${name.replace(/\W/g, '')}`);
    const r = await runSmokeTests(build(marker), Date.now());
    expect(existsSync(marker)).toBe(false);
    // Never a clean pass: either rejected as an invalid URL or a loud gap.
    expect(r.success === false || r.skipped === true).toBe(true);
    expect(r.findings).toHaveLength(0);
  }, 90_000);

  it('a non-http URL is rejected before anything runs', async () => {
    const r = await runSmokeTests('file:///etc/passwd', Date.now());
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/not a valid http\(s\) URL/);
  });
});
