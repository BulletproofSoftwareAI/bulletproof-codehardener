/**
 * Wall-clock bounds for scanner subprocesses.
 *
 * WHY THIS EXISTS: a real comprehensive scan reported `grype` and `trivy` as
 * `success: false` with the bare message "Scanner timeout". Neither exec set a
 * `timeout`, so each ran until the PIPELINE's own `SCANNER_TIMEOUT_MS` killed
 * it — and that killer knows nothing about which tool was running or what it was
 * doing. A sweep found 21 more execs in the same shape: `maxBuffer` set,
 * `timeout` absent. One bug, twenty-two sites.
 *
 * The value sits deliberately BELOW the pipeline cap (300_000). That ordering is
 * the whole point: the scanner's own bound must win the race, so an overrun is
 * reported as "this tool exceeded its budget" rather than as an anonymous
 * pipeline timeout. A bound at or above the cap is not a bound at all.
 *
 * This does NOT substitute for fixing why a tool is slow — grype and trivy were
 * slow because their vulnerability databases were not baked into the image
 * (see Dockerfile.scanner). A timeout turns an unattributable hang into a
 * legible failure; it does not make the failure acceptable.
 */

/** Default bound for a scanner subprocess, in ms. Below the pipeline cap. */
export const SCANNER_EXEC_TIMEOUT_MS = 240_000;

/**
 * Bound for `zap`'s four heavy scan invocations (REQ-SB-074.1).
 *
 * This is NOT `SCANNER_EXEC_TIMEOUT_MS` and must not be "harmonised" to it. Each
 * of those four call sites wraps an INNER shell bound — `timeout 300 python3 …` —
 * and the file-level invariant above is that the more specific bound wins the
 * race. Anchoring the outer bound to 240_000 would fire BEFORE the inner 300 s
 * and destroy exactly the attribution this module exists to create.
 *
 * The ordering that must hold is:
 *
 *   inner `timeout(1)` (300 s)  <  this bound  <  SCANNER_TIMEOUT_MS (720 s)
 *
 * **The 30 s margin over the inner `timeout 300` is the invariant, not a round
 * number.** It exists so the inner bound always expires first and reports "this
 * ZAP scan exceeded its budget"; the outer bound is the backstop for the case
 * where `timeout(1)` itself cannot fire (it was dropped, or the process ignored
 * the signal). Changing the inner bound requires changing this one with it —
 * dropping the inner bound while leaving 330_000 in place silently widens the
 * worst case by 30 s and removes the attributable inner failure.
 */
export const ZAP_EXEC_TIMEOUT_MS = 330_000;

/**
 * Bound for the heavyweight whole-tree SCA scanners (trivy, grype).
 *
 * MEASURED, not guessed. `trivy fs` with the pipeline's exact flags completes in
 * **6 seconds** standing alone in the scanner container against the same target.
 * Inside a real scan it was SIGTERM'd at 239_974ms — it had not finished in
 * FORTY TIMES its solo runtime. It also overran the previous 300s pipeline cap,
 * so this scanner has never once completed in a comprehensive scan.
 *
 * The gap is contention, not the tool: `SCANNER_MAX_CONCURRENT=5` runs trivy
 * beside semgrep, opengrep, grype and others, all walking the same tree over a
 * Docker Desktop filesystem. Four scanner types (vuln, misconfig, secret,
 * license) plus `--list-all-pkgs` over a whole repo is the heaviest I/O profile
 * of any scanner here.
 *
 * Raising this is therefore the honest fix — the work is real and was never
 * given room to finish. The alternative levers (lowering SCANNER_MAX_CONCURRENT,
 * or dropping --list-all-pkgs) trade away scan throughput or SBOM completeness
 * for every project, to accommodate one host's I/O.
 */
export const SCANNER_EXEC_TIMEOUT_HEAVY_MS = 600_000;
