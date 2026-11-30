import { defineConfig } from 'vitest/config';

/**
 * BRD §6 proof-harness suite.
 *
 * A SEPARATE config, for the same reason `vitest.integration.config.ts` is:
 * the root `vitest.config.ts` includes only `src/**\/*.test.ts`, so nothing
 * under `tests/` is picked up by `npm test` and these files would otherwise
 * never run. They also read artifacts from the repository (`reports/llm-scan-ab/`)
 * and shell out to `git` against the pinned fixture, which the fast unit run
 * should not pay for.
 *
 * Run with, from backend/:
 *   npx vitest run --config tests/acceptance/vitest.config.ts
 *
 * No database, no network, no Anthropic quota. Everything here is either pure or
 * reads a file already on disk.
 */
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    root: import.meta.dirname,
    include: ['**/*.test.ts'],
    exclude: ['node_modules', 'dist'],
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
