/**
 * REQ-SB-065 / INT-005 — the dashboard's first test runner.
 *
 * ── Why this exists ──────────────────────────────────────────────────────────
 * Until now `dashboard/` had NO tests. `next lint` was removed in Next 16, so
 * `npx tsc --noEmit` was this package's only gate — and a compiler cannot see
 * that a coverage GAP renders to an operator as "Not Applicable". That is the
 * whole defect class REQ-SB-065 names, and it lives in the rendered output, not
 * in the types.
 *
 * ── Why not Playwright, which INT-005's acceptance criterion names ───────────
 * Recorded here so the deviation is not silent. A Playwright rig ALREADY exists
 * at `tests/e2e/` (170 tests, 9 spec files) and:
 *   - cannot load: `tests/e2e/playwright.config.ts` declares an
 *     `allure-playwright` reporter that is not installed at the repo root, so
 *     the config throws before collecting a single test;
 *   - is run by nothing: `.github/workflows/ci.yml` has four jobs
 *     (backend-check, dashboard-build, cli-check, docker-build) and none is e2e;
 *   - never touches this surface: no spec under `tests/e2e/` mentions Scanner
 *     Coverage, `skipReason`, or "Not Applicable".
 * Extending it would have added a fourth dead control to a branch whose whole
 * story is dead controls. Operator ruling 2026-08-17: build the component-level
 * runner, amend INT-005's wording to name what is actually proven.
 *
 * ── Cost, which is the other half of that ruling ─────────────────────────────
 * No browser download (chromium is 356M on this machine, the headless shell
 * 196M), no running dashboard, no backend, no database, no seeded scan row. The
 * CI minutes budget documented at `ci.yml:1-11` was 90% consumed.
 */
import { fileURLToPath } from 'node:url';

import react from '@vitejs/plugin-react';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [react()],
  resolve: {
    // Mirrors the `@/*` -> `./src/*` mapping in tsconfig.json. Declared rather
    // than inferred: a test that resolves `@/` differently from the compiler is
    // testing a different module graph than the one that ships.
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./tests/setup.ts'],
    // Tests live OUTSIDE src/ so that Next's route scanner never sees them and
    // `.dockerignore` can drop them from the image build in one line.
    include: ['tests/**/*.test.{ts,tsx}'],
    // Tailwind's directives are not parseable as plain CSS and nothing here
    // asserts on style. See the jsdom limitation in the test file header.
    css: false,
  },
});
