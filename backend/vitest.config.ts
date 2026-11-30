import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['src/**/*.test.ts', 'src/**/*.spec.ts'],
    exclude: ['node_modules', 'dist'],
    // The adapter tests drive the scanners that run repository code past their
    // opt-in gate. The gate itself, with the opt-in unset, is pinned for every
    // such scanner by src/services/scanners/repo-code.test.ts, which clears it.
    env: { CODEHARDENER_RUN_REPO_CODE: '1' },
    // A refused start the test did not take fails the test (in production it is the scanner's tool_error).
    setupFiles: ['./tests/helpers/no-silent-refusals.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'json', 'html'],
      exclude: [
        'node_modules/',
        'dist/',
        'src/**/*.d.ts',
        'src/**/types/**',
        'vitest.config.ts',
      ],
    },
    testTimeout: 10000,
    hookTimeout: 10000,
  },
});
