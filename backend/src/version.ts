/**
 * The running release's version, read at load time from `backend/package.json`,
 * which is the single version source (see version-consistency.test.ts).
 *
 * Every surface that reports "which Code Hardener produced this" -- the MCP stdio
 * and SSE servers, SARIF and GitLab SAST `driver`/`scanner` versions, the
 * Markdown report footer, `/health` -- uses this constant. It used to be a
 * literal in each file, and four of them still said 0.1.0 in the 0.2.0 release.
 *
 * Resolved relative to this module, so it works both from `src/` (tsx, vitest:
 * backend/src/../package.json) and from the compiled `dist/` (the backend and
 * scanner images copy package.json next to dist/: /app/dist/../package.json).
 */
import { readFileSync } from 'fs';
import { join } from 'path';

export const CODEHARDENER_VERSION: string = (
  JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8')) as { version: string }
).version;
