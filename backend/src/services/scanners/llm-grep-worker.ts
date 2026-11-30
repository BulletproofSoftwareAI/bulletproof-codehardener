/**
 * REQ-SB-SEC-052 (R2-H2) — the grep scanning loop, executed in a worker_threads
 * Worker so it can be CANCELLED.
 *
 * Why this file exists at all. `toolGrep`'s pattern is LLM-supplied. The two
 * pre-existing guards — the 256-char `MAX_REGEX_PATTERN_CHARS` cap and the
 * `NESTED_QUANTIFIER_RE` heuristic — are both denylists over pattern SHAPE, and
 * neither bounds work: `(a|aa)+$` is 8 characters, passes both, and took 4.417 s
 * against a 36-byte input (measured). Quantified-alternation blowup scales with
 * INPUT length, not pattern length, so no length cap can bound it.
 *
 * The main thread races this worker against a hard wall-clock budget
 * (`LLM_GREP_TIMEOUT_MS`) and calls `worker.terminate()` on expiry. `terminate()`
 * DOES interrupt a hot regex because a Worker is a separate V8 isolate — that is
 * the property that makes worst-case work bounded regardless of pattern shape. A
 * main-thread timer cannot do this: a synchronous `RegExp.test` blocks the event
 * loop, so the timer never fires.
 *
 * ONE worker per `grep` tool call — not per file (up to MAX_GREP_FILES = 2000
 * spawns) and not per line (one message per line).
 *
 * `new Worker(code, { eval: true })` is PROHIBITED for this module. The pattern
 * would arrive as `workerData` and not as code, so the eval form is not literally
 * arbitrary code execution — but a string-eval'd worker in the one module whose
 * job is to safely execute attacker-influenced regexes is indefensible under
 * review, and it defeats static analysis of the worker body. Hence a real file.
 * (Re-litigated twice and settled — see spec §9.3 / CR-R2-01.)
 *
 * RE2 was considered and rejected (spec §9.6), and the conclusion is recorded here
 * so the trade-off is not silently re-decided: (1) `node-re2` is a C++ addon that
 * must build in the backend image AND in `Dockerfile.scanner` across every
 * architecture, with no pure-JS fallback — a substantial container-build change for
 * a defect a ~40-line worker closes; (2) RE2 rejects backreferences and lookarounds,
 * which LLM-supplied patterns use freely, so switching would turn working patterns
 * into rejections — a functional regression in the tool the model relies on most,
 * for the same bound; (3) the worker generalizes — the budget bounds ANY
 * pathological workload in the grep path (huge inventories, adversarial file
 * content), not only regex blowup. If a future increment adopts RE2, this worker
 * remains correct and complementary.
 *
 * SECURITY INVARIANTS this file must preserve, all load-bearing:
 *  - Path confinement is a CODE property, not a thread property. Every path is
 *    resolved through the SAME exported `resolveConfined` the main thread uses —
 *    never a reimplementation.
 *  - `recordRead` semantics: a file is recorded on its FIRST match line only; files
 *    merely EXAMINED are never recorded. A regression here silently corrupts
 *    REQ-SB-060 coverage measurement. This worker returns the list; the main thread
 *    folds it into `ctx.filesRead`.
 *  - This worker must NOT call `redactSecrets`. Redaction is applied centrally in
 *    `dispatchTool` on the main thread; splitting that chokepoint across two
 *    isolates would undermine the property REQ-SB-SEC-045 rests on.
 */

import { promises as fs } from 'node:fs';
import { threadChannel } from './spawn/chokepoint.js';
import { resolveConfined, compileBoundedRegExp } from './llm-agent.js';

export interface GrepWorkerInput {
  realRoot: string;
  relPaths: string[];
  pattern: string;
  flags?: string;
  caps: {
    maxFiles: number;
    maxMatches: number;
    maxReadBytes: number;
  };
}

export interface GrepWorkerOutput {
  matches: string[];
  /** Files that contributed >=1 match line, in first-match order. */
  filesRead: string[];
  examined: number;
  truncatedFiles: string[];
}

/**
 * The scanning loop, extracted verbatim from `toolGrep` so its cap and truncation
 * semantics are preserved exactly. Exported for direct unit testing.
 */
export async function runGrepScan(input: GrepWorkerInput): Promise<GrepWorkerOutput> {
  const { realRoot, relPaths, pattern, flags, caps } = input;

  // Compile INSIDE the worker: a RegExp is not structured-cloneable, and compiling
  // here keeps the bounded-compiler guards on the same side of the boundary as the
  // execution they guard.
  const compiled = compileBoundedRegExp(pattern, flags);
  if ('error' in compiled) {
    // The main thread rejects before spawning, so this is defence in depth only.
    throw new Error(`grep pattern rejected: ${compiled.error}`);
  }
  const re = compiled.re;

  const matches: string[] = [];
  const filesRead: string[] = [];
  const truncatedFiles: string[] = [];
  let examined = 0;

  for (const rel of relPaths) {
    if (examined >= caps.maxFiles || matches.length >= caps.maxMatches) break;
    examined++;
    const resolved = await resolveConfined(realRoot, rel);
    if (!resolved) continue;
    let buf: Buffer;
    try {
      buf = await fs.readFile(resolved);
    } catch {
      continue;
    }
    // F8: cap per-file bytes scanned. Truncate larger files so a single huge file
    // can't blow memory; note the truncation in the match output so the model knows
    // the tail was not searched.
    let content = buf.toString('utf8');
    let truncated = false;
    if (Buffer.byteLength(content, 'utf8') > caps.maxReadBytes) {
      content = buf.subarray(0, caps.maxReadBytes).toString('utf8');
      truncated = true;
    }
    const lines = content.split('\n');
    let recorded = false;
    for (let i = 0; i < lines.length; i++) {
      if (matches.length >= caps.maxMatches) break;
      if (re.test(lines[i])) {
        // REQ-SB-060: recorded on the FIRST match only. Files merely EXAMINED are
        // deliberately not recorded — no content from them was surfaced, and
        // counting them would recreate the "all files" figure this increment removes.
        if (!recorded) {
          filesRead.push(rel);
          recorded = true;
        }
        matches.push(`${rel}:${i + 1}:${lines[i].slice(0, 300)}`);
      }
    }
    if (truncated && matches.length < caps.maxMatches) {
      truncatedFiles.push(rel);
      matches.push(`${rel}: …[file truncated at ${caps.maxReadBytes} bytes; tail not searched]`);
    }
  }

  return { matches, filesRead, examined, truncatedFiles };
}

// ── Worker entry point ───────────────────────────────────────────────────────
// Guarded so the module stays importable from the test suite on the main thread
// (where `parentPort` is null) without spawning anything.
const { port: parentPort, data: workerData } = threadChannel();
if (parentPort) {
  const port = parentPort;
  runGrepScan(workerData as GrepWorkerInput).then(
    (result) => port.postMessage({ ok: true, result }),
    (err: unknown) => port.postMessage({ ok: false, error: err instanceof Error ? err.message : 'grep worker failed' }),
  );
}
