/**
 * What a test runner said when it wrote no report. The fixtures are the tools' real output,
 * captured 2026-11-16 in the scanner image (0.2.2) under the repo-runner's conditions, on
 * bulletproof-agentic-data-plane at the scanned commit.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { toolErrorSummary } from './no-report-reason.js';

const fx = (n: string) => readFileSync(path.join(__dirname, '__fixtures__', 'tool-errors', n), 'utf8');

describe('toolErrorSummary', () => {
  it('jest: the error and the frame that names the file, without the ts-jest warnings and colour codes', () => {
    expect(toolErrorSummary(fx('jest-coverage-threshold-crash.stderr'))).toBe(
      "TypeError: Cannot read properties of undefined (reading 'sync') (at /scan-target/node_modules/@jest/reporters/build/CoverageReporter.js:375:27)",
    );
  });

  it('stryker: its logged error once (node prints the same error again), without the runtime\'s crash banner', () => {
    const out = toolErrorSummary(`${fx('stryker-typescript-not-found.stdout')}\n${fx('stryker-typescript-not-found.stderr')}`);
    expect(out).toMatch(/^ERROR Stryker Unexpected error occurred while running Stryker Error \[ERR_MODULE_NOT_FOUND\]: Cannot find package 'typescript' imported from \/tmp\/ch-home-[A-Za-z]+\/\.npm\/_npx\/[0-9a-f]+\/node_modules\/@stryker-mutator\/core\/dist\/src\/sandbox\/ts-config-preprocessor\.js$/);
    expect(out).not.toContain(' | ');
  });

  it('no error line: the last three lines; empty output: empty', () => {
    expect(toolErrorSummary('one\ntwo\n\nthree\n  at x (y.js:1:1)\nfour\n')).toBe('two | three | four');
    expect(toolErrorSummary('')).toBe('');
    expect(toolErrorSummary('\n \n')).toBe('');
  });

  it('is bounded', () => {
    const out = toolErrorSummary(`Error: ${'x'.repeat(5000)}`, 100);
    expect(out).toHaveLength(101);
    expect(out.endsWith('…')).toBe(true);
  });
});
