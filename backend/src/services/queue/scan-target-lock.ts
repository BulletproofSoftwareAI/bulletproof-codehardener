/**
 * One scan job at a time owns the checkout directory.
 *
 * Every scan checks out into the single `/scan-target` (pipeline.ts
 * `SCAN_TARGET`; the scanner adapters read the same path), and the queue stages
 * that run after `runScanPipeline` (reachability, LLM triage/verify/patch) still
 * read it. Two jobs in that section at once empty and re-clone the directory
 * under each other: one fails "Failed to clone ... (branch X)", or the other
 * scores the files of a different repository.
 *
 * `withScanTargetLock` runs its callbacks strictly one after another, in call
 * order, within this process. The scan worker also runs BullMQ `concurrency: 1`
 * (scan.queue.ts); this lock is what still holds if that is ever raised. It does
 * not reach across processes: run one scanner container per `scan_targets`
 * volume (README, "Scans run one at a time").
 */
let tail: Promise<void> = Promise.resolve();

export function withScanTargetLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = tail.then(fn);
  // The next caller waits for this one to settle, whether it resolved or threw.
  tail = run.then(() => undefined, () => undefined);
  return run;
}
