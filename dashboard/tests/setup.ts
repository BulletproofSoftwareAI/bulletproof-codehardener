/**
 * Vitest setup for the dashboard component suite (REQ-SB-065 / INT-005).
 *
 * Registers `@testing-library/jest-dom`'s matchers against Vitest's `expect`
 * and unmounts every rendered tree between tests. Without the cleanup, a
 * `getAllByText` count in one test would see nodes left behind by the previous
 * one — and every count assertion in this suite (how many badges say
 * "Not Applicable", how many chips say "Coverage gap") would silently become
 * meaningless rather than fail.
 */
import '@testing-library/jest-dom/vitest';

import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

afterEach(() => {
  cleanup();
});
