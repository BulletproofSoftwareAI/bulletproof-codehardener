import { defineConfig } from 'vitest/config';

/**
 * INC-G (operator decision D1, options 1a + 1b).
 *
 * The CLI had NO test runner, NO test files and NO CI job. That is not a
 * cosmetic gap: `ch score` read five response keys that have never existed
 * (`stats.score`, `.riskLevel`, `.name`, `.findings`, `.lastScanAt` against a
 * handler returning raw snake_case columns), so it printed `Score: 0/1000,
 * Risk: unknown` for every project since it was written. Nothing executed the
 * command, so nothing noticed.
 *
 * STATED LIMITATION — option 1c was NOT taken and this is a known hole, not an
 * oversight. These tests mock `apiRequest`, so THE MOCK IS THE CONTRACT.
 * Drift between `projects.controller.getProjectStats` and what the CLI reads
 * remains ungated: if the controller renames `riskLevel` tomorrow, the backend
 * suite stays green, this suite stays green, and `ch score` breaks exactly the
 * way it was already broken. Closing that needs the renderer extracted from
 * `console.log` and a shared response fixture — its own increment.
 */
export default defineConfig({
  test: {
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
});
