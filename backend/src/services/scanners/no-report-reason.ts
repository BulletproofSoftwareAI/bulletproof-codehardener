/**
 * What a test runner said when it wrote no report (jest, stryker).
 *
 * Both adapters ran their tool as `... 2>/dev/null || true` and, when no report file appeared,
 * returned a fixed sentence ("Jest produced no JSON report. Ensure jest is configured correctly.").
 * Measured 2026-11-16 on bulletproof-agentic-data-plane, in the scanner image under the
 * repo-runner's conditions, both tools had printed the reason and it was thrown away:
 *   jest     all 78 tests passed, then "TypeError: Cannot read properties of undefined (reading
 *            'sync')" at @jest/reporters/build/CoverageReporter.js:375 (the coverage threshold check)
 *   stryker  "Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'typescript' imported from
 *            .../.npm/_npx/.../@stryker-mutator/core/dist/src/sandbox/ts-config-preprocessor.js"
 * The fixtures `__fixtures__/tool-errors/jest-coverage-threshold-crash.stderr` and
 * `stryker-typescript-not-found.{stdout,stderr}` are those outputs.
 *
 * `toolErrorSummary` picks the tool's own error lines out of such output, for the result's `error`.
 * The text comes from a step that ran repository code, so it is untrusted: it is bounded here and
 * is only ever shown as that scanner's own error.
 */
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** Lines that say nothing about the cause. */
const NOISE = /^ts-jest\[config\] \(WARN\)|^npm (notice|warn)\b|^\(node:\d+\)|^\(Use `node |^node:internal\/|^triggerUncaughtException|^\^+$|^Node\.js v\d|^Did you mean to import/i;
/** A line that names an error: `TypeError: ...`, `Error [ERR_X]: ...`, a log line at ERROR level, jest's `● ` block title. */
const TELLING = /(^|[\s(])[A-Z]\w*Error\b|^Error\b|\bERROR\b|\bFATAL\b|^● /;
const STACK_FRAME = /^at /;
/** Stryker's log prefix: `14:01:12 (217) `. */
const LOG_PREFIX = /^\d\d:\d\d:\d\d \(\d+\) /;

/**
 * The tool's own error lines from `output` (its stdout and stderr): the last two distinct lines
 * that name an error, each with the first stack frame under it (that frame names the file that
 * threw). The last three lines when none names an error; '' for empty output. Colour codes and
 * the runtime's own crash banner are left out, and the text is cut at `max` characters.
 */
export function toolErrorSummary(output: string, max = 500): string {
  const lines = output.replace(/\u001b\[[0-9;]*m/g, '').split(/\r?\n/)
    .map((l) => l.trim().replace(LOG_PREFIX, '').replace(/\s+/g, ' '))
    .filter((l) => l !== '' && !NOISE.test(l));
  const telling: string[] = [];
  const bare: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (STACK_FRAME.test(lines[i]) || !TELLING.test(lines[i])) continue;
    // The frame directly under the error, unless it is the runtime's own (`node:internal/...`).
    const frame = lines[i + 1];
    const own = frame !== undefined && STACK_FRAME.test(frame) && !frame.includes('(node:');
    telling.push(own ? `${lines[i]} (${frame})` : lines[i]);
    bare.push(lines[i]);
  }
  // A line another error line already contains adds nothing (stryker logs its error, then node prints it again).
  const distinct = telling.filter((_, i) => !bare.some((o, j) => j !== i && o.includes(bare[i]) && (o.length > bare[i].length || j < i)));
  const picked = distinct.length > 0 ? distinct.slice(-2) : lines.filter((l) => !STACK_FRAME.test(l)).slice(-3);
  return scrubDiagnostic(picked.join(' | '), max);
}
