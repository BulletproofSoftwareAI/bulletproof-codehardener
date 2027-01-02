/**
 * Internal API endpoints for n8n -> backend communication.
 * Auth: Internal API key (not user JWT).
 */

import { Router, Request, Response, NextFunction } from 'express';
import { db } from '../db/client.js';
import { sql } from 'drizzle-orm';
import { env } from '../config/env.js';
import { createLogger } from '../utils/logger.js';
// S1 (CISO review 2026-08-17). Four functions, all pre-existing exports, all
// imported read-only. They are the pipeline's OWN — not copies of its rules — and
// that is the entire point of the fix below: see `deriveImportCoverage`.
import {
  SCANNER_MAP,
  switchOffTargetGitPrograms,
  applyFileInventoryCounts,
  fileCoverageGapResult,
  fileInventoryAuditRow,
  runScannerAsPipelineDoes,
  type FileInventory,
} from '../services/scanners/pipeline.js';
import { applyNonVacuityGate } from '../services/scanners/non-vacuity-gate.js';
import {
  calculateQualityScore,
  qualityLevelForScore,
} from '../services/assurance/quality-score.js';
import { toCoverageEntries } from '../services/assurance/scan-coverage.js';
// R1 (CISO re-review 2026-08-15). The SAME projection the scan read paths serve,
// imported read-only — see the response block at the end of /findings/import.
import { scoreScanWithCoverage } from '../services/mcp/coverage-verdict.js';
import { importScanToDefectDojo } from '../services/defectdojo/index.js';
// Q22 / CISO B1 (2026-08-17). `terminalVerdictForUnassessedScan` is the in-process
// path's own not-assessed rule, imported rather than restated — see the closed block
// at `finalQualityLevel`. It owns its `_`-prefix pseudo-row exclusion internally, so
// it is handed the derived pipeline-shaped array whole, exactly as `scan.queue.ts`
// hands it `runScanPipeline`'s.
import {
  batchGetPriorDismissedStatuses,
  createFindingIntake,
  dispositionAtInsert,
  inScanDedupKey,
  isUniqueViolation,
  matchPriorDismissals,
  redactEvidenceProse,
  terminalVerdictForUnassessedScan,
  toExecutedEntry,
} from '../services/queue/scan.queue.js';
import { applySuppressions } from '../controllers/suppressions.controller.js';
import type { ScannerResult, ScannerCoverageEntry } from '../types/index.js';
import { scrubDiagnostic } from '../services/scanners/scrub-diagnostic.js';
import { scanRateLimiter } from '../middleware/rateLimiter.js';
import { readInternalScan, startInternalScan } from './n8n-scan-start.js';

const logger = createLogger('n8n-hooks');
const router = Router();

type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'info';

/**
 * Map an untrusted severity string from a request body onto a fixed key.
 *
 * The counter objects below are indexed by this result. Returning a literal
 * rather than the caller's own string means a payload such as
 * {"severity": "__proto__"} or {"severity": "total"} can never become the
 * property name being written — previously it created a junk key on the
 * counter object and, in the "total" case, silently corrupted the scan totals
 * that feed the quality score.
 */
function toSeverityKey(severity: unknown): SeverityKey | null {
  switch (severity) {
    case 'critical': return 'critical';
    case 'high': return 'high';
    case 'medium': return 'medium';
    case 'low': return 'low';
    case 'info': return 'info';
    default: return null;
  }
}

/**
 * S1 (CISO review 2026-08-17) — THE TWO SCORE-WRITING TRANSPORTS NOW READ COVERAGE
 * THROUGH THE SAME CODE.
 *
 * ── The asymmetry, as measured ──────────────────────────────────────────────
 * `POST /internal/findings/import` is the SECOND transport that writes
 * `scans.score`. The first is `scan.queue.ts`, which scores the array
 * `runScanPipeline` returns — an array that has been through
 * `applyFileInventoryCounts` (pipeline.ts), the ONLY consulter of
 * `FILES_ANALYZED_READ_COUNT_SCANNERS` and therefore the only place a per-scanner
 * `filesAnalyzed` is checked for UNIT rather than merely for magnitude.
 *
 * This handler ran none of that. It called `toCoverageEntries` on the array the
 * CLIENT posted, and `classifyCoverage` (reports/coverage-state.ts:68-83) admits
 * any row carrying `coverageSource === 'scanner'` plus a plausible integer — so a
 * client-authored provenance marker was taken at face value. Executed, pre-fix,
 * on the payload CISO supplied:
 *
 *     [gitleaks filesAnalyzed:0, syft filesAnalyzed:412, both coverageSource:'scanner']
 *       -> score 1000 | qualityLevel "excellent" | zeroCoverage false
 *          "Full coverage: 2 analyzer(s) ran, 0 not applicable to this target,
 *           0 coverage gaps."
 *
 * That is the C1 false-clean verbatim — `syft` counts SBOM PACKAGES, not files —
 * reproduced on a shipped transport AFTER the C1 fix, because the C1 fix was
 * installed at a gate this transport does not pass through.
 *
 * ── What this function does, and why it is not a second copy of the rule ────
 * Every rule below is the pipeline's own function, called; none is restated here.
 * A rule with one implementation cannot drift from itself, which is the property
 * asked for ("agree BY CONSTRUCTION rather than by two copies of a rule").
 *
 *  1. `applyFileInventoryCounts` — THE gate. It re-derives `coverageSource`
 *     SERVER-SIDE and unconditionally: on its measured branch it OVERWRITES the
 *     marker, on its demoted branch it DELETES `filesAnalyzed`, `coverageSource`
 *     and `filesReadLog` together. So this is remedy (a) and remedy (b) at once —
 *     the semantic gate is applied, AND no client-supplied provenance survives it,
 *     by construction rather than by a separate stripping pass that could be
 *     forgotten. `syft`'s 412 is demoted for the same reason and by the same list
 *     that demotes it in-process; the 23 names are not copied into this file.
 *
 *  2. `fileCoverageGapResult` — the census gap. `applyFileInventoryCounts` needs a
 *     denominator (it rejects any count above the target's own file total), and
 *     THIS TRANSPORT NEVER WALKS THE TARGET. The honest reading of "an import that
 *     CLAIMS file coverage supplied no census" is not "assume the census is fine";
 *     it is `status: 'failed'` — literally, we could not look — which is a state the
 *     pipeline already has a gap row for. Reusing that row rather than inventing a
 *     policy is what makes CISO's payload score 600/`moderate` ("file-inventory /
 *     file_inventory_failed") instead of 1000/`excellent`.
 *
 *     SCOPED by `claimsFileCoverage` below, and the scoping is not a softening — see
 *     that comment. An import that carries no file counts at all is not penalised,
 *     because it asserts nothing to corroborate; that is the same population
 *     `isPreCoverageVintage` already exempts, and clamping it would re-score every
 *     pass/fail-only n8n workflow for a measurement it never claimed to make.
 *
 *  3. `fileInventoryAuditRow` — the denominator itself. REQ-SB-061's hard FAIL
 *     needs `filesPresent > 0` (`assessZeroCoverage`, quality-score.ts), and
 *     `toCoverageEntries` STRIPS the `_file_inventory` pseudo-row that carries it.
 *     `scan.queue.ts` never hits that because it hands `calculateQualityScore` the
 *     whole pipeline array, pseudo-row included. Without this line the gate in (1)
 *     is provably INERT on this transport — measured: with `syft` demoted and
 *     `gitleaks` at 0 the score is still 1000, because with no denominator the
 *     0-of-N rule cannot fire for ANY input. A gate that cannot change a verdict
 *     is not a fix, so the denominator travels too.
 *
 * ── The census is the CLIENT's, and that is bounded ─────────────────────────
 * The `_file_inventory` row is read from what the caller posted, because on this
 * transport there is nothing else to read. Both directions were checked:
 *  - a LARGER claimed census can only make the 0-of-N FAIL more likely (it is the
 *    denominator), so overclaiming is fail-CLOSED;
 *  - an ABSENT or zero census yields `status: 'failed'` and the 600 ceiling from
 *    (2), so omitting it is no longer an escape either.
 * The census is not re-gated against itself (that would be circular); neither is
 * the in-process one, which is `collectFileInventory`'s own output and is appended
 * AFTER `applyFileInventoryCounts` runs. Same authority, same position.
 * `router.use(internalAuth)` already bounds who may post any of this at all.
 *
 * @returns `entries` for the scorer (analyzer rows, narrowed by `toCoverageEntries`
 *   from untrusted JSON, PLUS the denominator) and `executed` — the same rows in
 *   `ScannerResult` shape, for the response projection and the terminal-verdict
 *   check, so all three read one derivation rather than three.
 */
function deriveImportCoverage(results: unknown): {
  entries: ScannerCoverageEntry[];
  executed: ScannerResult[];
} {
  const posted = Array.isArray(results) ? results : [];

  // Analyzer rows only. `_`-prefixed rows are audit evidence, not analyzers
  // (`toCoverageEntries` strips them, `assessZeroCoverage` skips them in the
  // numerator); the one that matters is rebuilt canonically below rather than
  // passed through, so a client cannot hand-author the audit record.
  //
  // Each is put through the non-vacuity gate, as the pipeline does: the executor
  // (POST /scanners/execute) already applied it, and a client that posts a result
  // the executor did not produce gets it here (the gate leaves a gated result as
  // it is). `findings` is made an array first: the gate and the row projection
  // read its length.
  const analyzers = posted
    .filter(
      (r): r is ScannerResult =>
        !!r && typeof r === 'object' && typeof (r as ScannerResult).scanner === 'string'
        && !(r as ScannerResult).scanner.startsWith('_')
    )
    .map((r) => applyNonVacuityGate({ ...r, findings: Array.isArray(r.findings) ? r.findings : [] }));

  // The caller's own file census, if it posted one.
  const censusRow = posted.find(
    (r) => !!r && typeof r === 'object' && (r as ScannerResult).scanner === '_file_inventory'
  ) as ScannerResult | undefined;
  const claimed = censusRow?.evidence?.filesAnalyzed;
  const totalFiles =
    typeof claimed === 'number' && Number.isInteger(claimed) && claimed >= 0 ? claimed : 0;

  // Does this import ASSERT file coverage at all? Measured on what the CLIENT posted,
  // before the gate, so a claim that the gate then refuses still counts as having been
  // made — a refused assertion is still an unsubstantiated one.
  //
  // This predicate is the line NFR-SB-C005 / operator ruling Q11 already draws and
  // `isPreCoverageVintage` (quality-score.ts) already implements: an entry set in which
  // NOTHING carries the provenance marker never measured a file count, and "absence of
  // a measurement is not a measurement of zero" — it must not be clamped for file
  // coverage. An n8n workflow that reports only pass/fail per scanner is exactly that
  // shape and is deliberately left alone.
  //
  // An import that DOES carry counts is the opposite case, and it is the S1 case: it is
  // making a corroborable claim, and the census is the only thing that could corroborate
  // it. Without one we did not fail to find files — we could not look.
  const claimsFileCoverage = analyzers.some(
    (r) =>
      typeof r.evidence?.coverageSource === 'string' ||
      typeof r.evidence?.filesAnalyzed === 'number'
  );

  // `status` is the field that keeps "we counted zero" apart from "we could not count"
  // (see `fileInventoryAuditRow`'s C6/R2-K4 note). A claim with no census to check it
  // against is the SECOND of those.
  const inventory: FileInventory = {
    totalFiles,
    sourceFiles: totalFiles,
    byExtension: {},
    byLanguage: {},
    status: totalFiles > 0 || !claimsFileCoverage ? 'ok' : 'failed',
    paths: [],
  };

  const gated = applyFileInventoryCounts(analyzers, inventory);
  const censusGap = fileCoverageGapResult(inventory);
  const withGap = censusGap ? [...gated, censusGap] : gated;
  const census = fileInventoryAuditRow(inventory);

  return {
    entries: [
      ...toCoverageEntries(withGap),
      // The denominator, projected onto the scorer's entry shape by the SAME mapper
      // `scan.queue.ts` uses for the in-process transport. Every SEMANTIC decision —
      // whether a count exists at all, and whether it is provenanced — was made by
      // `fileInventoryAuditRow` above, so a change to the audit row's contract
      // arrives here rather than being shadowed by a literal.
      toExecutedEntry(census),
    ],
    executed: [...withGap, census],
  };
}

// Internal API key auth middleware
function internalAuth(req: Request, res: Response, next: NextFunction): void {
  const key = req.headers['x-internal-api-key'] as string;
  if (!key || key !== env.INTERNAL_API_KEY) {
    res.status(401).json({ error: 'Invalid internal API key' });
    return;
  }
  next();
}

router.use(internalAuth);

// What the shipped scan workflows call: the scan runs as a queue job in the scanner service.
router.post('/scans', scanRateLimiter, startInternalScan);
router.get('/scans/:id', readInternalScan);

/**
 * Execute a specific scanner
 * POST /internal/scanners/execute
 */
router.post('/scanners/execute', async (req: Request, res: Response): Promise<void> => {
  try {
    const { scanId, projectId, userId, scanner, branch, profile } = req.body;

    if (!scanId || !scanner) {
      res.status(400).json({ error: 'scanId and scanner are required' });
      return;
    }

    // Only the map's OWN entries are scanners. A plain lookup also answered for
    // inherited names (`constructor`, `toString`, `__proto__`), so
    // `scanner: "constructor"` called Object() as a scanner
    // (CodeQL js/unvalidated-dynamic-method-call).
    const runScanner = (typeof scanner === 'string'
      ? Object.getOwnPropertyDescriptor(SCANNER_MAP, scanner)?.value
      : undefined) as (typeof SCANNER_MAP)[string] | undefined;
    if (typeof runScanner !== 'function') {
      res.status(400).json({ error: `Unknown scanner: ${scanner}` });
      return;
    }

    // As the pipeline does before its scanners: the programs the target's git configuration names are
    // switched off for the tools this scanner starts. A configuration that cannot be read fails the call.
    await switchOffTargetGitPrograms(scanId);

    // The result as the pipeline records it (runOneScanner): run in the scanner's own refusal scope,
    // then the registry's evidence, the non-vacuity gate and any refused start applied; a scanner that
    // throws is a failed result. Until 0.2.2 this answered with a reduced object (no skipped, skipReason,
    // skipHint or evidence) and applied neither gate, so a tool_not_installed skip or a vacuous run was
    // imported as a clean pass. scan-orchestrator.json posts this answer whole to /findings/import.
    const result = await runScannerAsPipelineDoes(scanId, scanner, () => runScanner({
      scanId,
      projectId,
      userId,
      profile: profile || 'standard',
      branch: branch || 'main',
      scanners: [scanner],
    }));

    // `findingsCount` is kept for the callers that read it (it was in the reduced answer).
    // n8n keeps response bodies in its own execution store, so the operator prose this
    // answer now carries is redacted as the stored row is (toExecutedEntry): `skipHint`
    // and the evidence's `configuration` / `scanScope` can name a DAST target URL with
    // credentials in it. `error` can quote a tool's own first line of output
    // (tool-did-not-run.ts), so it is redacted here as well.
    //
    // Scrubbed, not just redacted (gate (e) round 9, MEDIUM). run-tool.ts's
    // `briefly()` covers every `error` runTool builds, but a scanner's own catch
    // block can build one without it — sqlmap.ts returns a rejected shell exec's
    // "Command failed: <cmd>", with the DAST login it put on the command line, and
    // an ordinary password has no shape `redactSecrets` can recognise, so the argv
    // line is DROPPED. `skipHint` takes the same scrubber as the stored row.
    // `rawOutput` (in `...result`) was already scrubbed by runScannerAsPipelineDoes
    // (pipeline.ts `withScrubbedRawOutput`), structure-preserving, so it is not touched here.
    res.json({
      ...result,
      error: result.error ? scrubDiagnostic(result.error) : result.error,
      skipHint: result.skipHint ? scrubDiagnostic(result.skipHint) : result.skipHint,
      evidence: redactEvidenceProse(result.evidence) ?? undefined,
      findingsCount: result.findings.length,
    });
  } catch (error) {
    logger.error({ error }, 'Scanner execution failed');
    res.status(500).json({ error: 'Scanner execution failed' });
  }
});

/**
 * Bulk import findings from n8n scan results
 * POST /internal/findings/import
 */
router.post('/findings/import', async (req: Request, res: Response): Promise<void> => {
  try {
    const { scanId, projectId, results, score, qualityLevel, duration } = req.body;

    if (!scanId || !results) {
      res.status(400).json({ error: 'scanId and results are required' });
      return;
    }

    let totalFindings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
    // All stored findings (for score_raw), counted as they are stored.
    const rawFindings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
    let deduplicatedCount = 0;

    // Batch-fetch all prior dismissed statuses in ONE query (replaces per-finding N+1)
    const dismissedMap = await batchGetPriorDismissedStatuses(projectId, scanId);
    // The same match as the in-process queue (scanner, rule, file and line; the
    // snippet when lines shift), decided over the whole import at once.
    const carryMatches = matchPriorDismissals(dismissedMap, results);
    // The queue's in-scan dedup: a copy of a finding already stored for this scan is
    // not stored again, and every copy dropped (here, or refused by the unique index)
    // is counted in the `_finding_intake` row of scanners_executed. Until 0.2.2 this
    // route had none: a posted copy hit idx_findings_unique_per_scan and failed the
    // import part-way, with the findings before it stored and the scan not completed.
    const intake = createFindingIntake();

    // Insert findings (with deduplication from prior dismissed findings)
    for (const result of results) {
      for (const finding of result.findings || []) {
        if (!intake.admit(result.scanner, finding)) continue;
        // The same insert-time rule as the in-process queue: a carried-forward status
        // names its earlier scan and how it matched, `fixed` is not carried, a default
        // exclusion is stored `ignored` with its rule as the reason.
        const match = carryMatches.get(inScanDedupKey(result.scanner, finding)) ?? null;
        const disposition = dispositionAtInsert(finding, match);
        const effectiveStatus = disposition.status;

        try {
            await db.execute(sql`
            INSERT INTO findings (
              scan_id, project_id, scanner, rule_id, severity, status,
              title, description, file_path, line_number, column_number,
              code_snippet, cwe_id, owasp_category, fix_available, fix_description, metadata,
              dismissed_reason, dismissed_at
            ) VALUES (
              ${scanId}, ${projectId}, ${result.scanner}, ${finding.ruleId},
              ${finding.severity}, ${effectiveStatus}, ${finding.title}, ${finding.description},
              ${finding.filePath}, ${finding.lineNumber}, ${finding.columnNumber},
              ${finding.codeSnippet}, ${finding.cweId}, ${finding.owaspCategory},
              ${finding.fixAvailable}, ${finding.fixDescription},
              ${JSON.stringify({ ...(finding.metadata || {}), ...disposition.metadata })},
              ${disposition.dismissedReason},
              ${disposition.dismissedReason ? sql`NOW()` : null}
            )
          `);
        } catch (insertErr: unknown) {
          // The same key with a null rule read as '' and a null line as 0 (the index),
          // counted with the copies dropped above, as in the queue.
          if (isUniqueViolation(insertErr)) {
            intake.duplicate(result.scanner, finding);
            continue;
          }
          throw insertErr;
        }

        const severityKey = toSeverityKey(finding.severity);
        if (severityKey) rawFindings[severityKey]++;
        rawFindings.total++;
        if (effectiveStatus === 'open') {
          if (severityKey) totalFindings[severityKey]++;
          totalFindings.total++;
        } else {
          deduplicatedCount++;
        }
      }
    }

    if (deduplicatedCount > 0) {
      logger.info({ scanId, deduplicatedCount }, 'Findings auto-dismissed from prior scan resolutions');
    }

    // Apply project-level suppression rules to auto-triage findings
    const suppressedCount = await applySuppressions(scanId, projectId);
    if (suppressedCount > 0) {
      logger.info({ scanId, suppressedCount }, 'Findings auto-suppressed by project rules');
      // Recalculate adjusted counts from DB since suppressions changed open status
      const adjResult = await db.execute(sql`
        SELECT
          COUNT(*) FILTER (WHERE severity = 'critical' AND status = 'open') as critical,
          COUNT(*) FILTER (WHERE severity = 'high'     AND status = 'open') as high,
          COUNT(*) FILTER (WHERE severity = 'medium'   AND status = 'open') as medium,
          COUNT(*) FILTER (WHERE severity = 'low'      AND status = 'open') as low,
          COUNT(*) FILTER (WHERE severity = 'info'     AND status = 'open') as info,
          COUNT(*) FILTER (WHERE status = 'open') as total
        FROM findings WHERE scan_id = ${scanId}
      `);
      const adjRow = adjResult.rows[0] as Record<string, unknown>;
      totalFindings = {
        critical: parseInt(adjRow.critical as string) || 0,
        high: parseInt(adjRow.high as string) || 0,
        medium: parseInt(adjRow.medium as string) || 0,
        low: parseInt(adjRow.low as string) || 0,
        info: parseInt(adjRow.info as string) || 0,
        total: parseInt(adjRow.total as string) || 0,
      };
    }

    // Raw score (all stored findings before triage, counted above) and adjusted score (open only).
    // REQ-SB-SEC-072, option (a) — real coverage, built from the caller's own
    // scanner results. This is the SAME data the in-process pipeline passes; n8n
    // posts one entry per scanner it ran, carrying the identical
    // success/skipped/skipReason vocabulary, so it maps straight across.
    //
    // This endpoint WRITES `scans.score`, so a coverage-blind computation here
    // stores an un-ceilinged number that every read path then faithfully repeats.
    //
    // S1 (CISO review 2026-08-17). This used to be a bare `toCoverageEntries(results)`
    // on the CLIENT-POSTED array, which is how the C1 false-clean survived on this
    // transport after being closed on the other one. Coverage is now derived through
    // the pipeline's own gate — see `deriveImportCoverage` for what that reuses and
    // why each piece is load-bearing.
    const { entries: coverage, executed } = deriveImportCoverage(results);

    const { score: rawScore } = calculateQualityScore(rawFindings, undefined, coverage);
    const computed = calculateQualityScore(totalFindings, undefined, coverage);

    // The client MAY supply its own score. It does not get to supply one that
    // exceeds the coverage ceiling: an externally-posted 1000 for a scan whose
    // deep analyzer never ran would reintroduce the whole defect through the
    // front door. A supplied score is clamped, never trusted outright, and the
    // quality level is re-derived from whatever score actually survives so the
    // two can never disagree.
    // C2 (CISO review 2026-08-15). `score ?` and `if (score &&` read a legitimately
    // posted `score: 0` as NO SCORE SUPPLIED — the falsy-zero bug, on the one
    // endpoint whose score arrives from outside the process. A supplied 0 was
    // silently discarded in favour of the computed number, and no clamp warning was
    // ever logged for it. Presence is now tested by TYPE, not truthiness.
    const suppliedScore =
      typeof score === 'number' && Number.isFinite(score) ? score : null;
    const finalScore =
      suppliedScore !== null
        ? Math.min(suppliedScore, computed.coverage.ceiling ?? suppliedScore)
        : computed.score;

    // C3. `qualityLevelForScore` CANNOT return 'unknown' — it is a graded-band
    // table — so re-deriving the verdict from a clamped score wrote 'critical' for a
    // scan that was not assessed at all. 'critical' ranks ABOVE 'unknown' in
    // `QUALITY_LEVEL_RANK`, so that write then defeated `clampToStoredAssessment`'s
    // floor on every later read: the terminal verdict was laundered into a graded
    // one by the act of storing it. The not-assessed verdict is therefore taken from
    // the computation that produced it, never re-derived from its number.
    //
    // ── CLOSED: Q22 / CISO B1 ON THIS TRANSPORT (2026-08-17) ────────────────────
    //
    // There are TWO not-assessed verdicts, and this handler used to reach only one.
    // `zeroCoverage` (REQ-SB-061) is the verdict for analyzers that RAN and read zero
    // of a target known to contain files. Q22's `terminalVerdictForUnassessedScan` is
    // the verdict for a scan that produced no reading at all — every analyzer errored,
    // every analyzer skipped, or none was dispatched. Only the first was called here,
    // so an n8n-completed scan that assessed NOTHING reported a graded band while the
    // identical input in-process reported the terminal `unknown`. Measured against
    // `scan.queue.ts:1127` reading the same arrays, before this wiring:
    //
    //   every analyzer errored   n8n  600/"moderate"    in-process  600/"unknown"
    //   every analyzer skipped   n8n  600/"moderate"    in-process  600/"unknown"
    //   nothing dispatched       n8n 1000/"excellent"   in-process 1000/"unknown"
    //
    // The SCORE column moves with the payload (it is whatever the coverage ceiling
    // leaves standing); the VERDICT column did not — "moderate"/"excellent"/"good"
    // for a scan that read nothing is the same false clean S1 is about, arriving
    // through the verdict rather than through the number. A client-supplied
    // `qualityLevel` survived all three, so a caller could post "excellent" for a scan
    // whose every analyzer died — which is why the terminal check is placed ABOVE that
    // branch and not below it. A terminal verdict is a statement about what was
    // measured; nothing posted over the wire can overrule it.
    //
    // WHAT IS PASSED, and why it is the whole array. `executed` is the derived,
    // pipeline-shaped array — the GATED analyzer rows, the `file-inventory` census gap
    // when one was raised, and the canonical `_file_inventory` pseudo-row — which is
    // the same shape `scan.queue.ts` hands the function (`runScanPipeline`'s results,
    // pseudo-row included). The `_`-prefix exclusion is NOT re-implemented here: CISO
    // B1 moved it INSIDE the function precisely so that a second call site could not
    // get it subtly different, and stripping the row before the call would defeat that.
    // The census-gap row cannot mask a not-assessed scan either — it is `skipped: true`,
    // so it never counts toward `assessed`.
    //
    // AND IT COMPOSES WITH THE `claimsFileCoverage` SCOPING ABOVE (NFR-SB-C005 /
    // ruling Q11): that scoping decides whether an import is CLAMPED for a file-coverage
    // claim it never made. This check asks a different question — did any analyzer
    // produce a reading — and an import claiming nothing still answers it. A pass/fail-only
    // workflow reporting one successful scanner is assessed, keeps its graded band, and
    // is untouched here; one reporting nothing but failures was never assessed on either
    // transport.
    //
    // THE PRESERVED NEGATIVE, which is the load-bearing half: the function returns
    // `null` the moment ONE analyzer ran successfully, so a genuinely assessed import
    // that is genuinely terrible still reports its graded band — including `critical`.
    // `unknown` is reachable only when nothing was assessed.
    const terminalVerdict = terminalVerdictForUnassessedScan(executed);

    const finalQualityLevel = computed.coverage.zeroCoverage
      ? computed.qualityLevel
      : terminalVerdict
        ?? (finalScore === suppliedScore && qualityLevel
          ? qualityLevel
          : qualityLevelForScore(finalScore));

    if (suppliedScore !== null && finalScore !== suppliedScore) {
      logger.warn(
        { scanId, suppliedScore, finalScore, coverage: computed.coverage.explanation },
        'Client-supplied scan score exceeded the coverage ceiling and was clamped'
      );
    }

    // Update scan
    await db.execute(sql`
      UPDATE scans
      SET status = 'completed',
          score = ${finalScore},
          score_raw = ${rawScore},
          quality_level = ${finalQualityLevel},
          -- REQ-SB-063 / INT-010. This endpoint completes a scan but never wrote the
          -- coverage columns, so an n8n-completed scan had NO persisted assessment and
          -- every read path fell back to re-deriving from scanners_executed -- where
          -- the REQ-SB-061 denominator has been stripped and the 0-of-N verdict is
          -- unreachable. Persisted from the SAME assessment that ceilinged the score
          -- above, exactly as scan.queue.ts does on the in-process path.
          coverage_assessment = ${JSON.stringify(computed.coverage)},
          coverage_evaluated = ${computed.coverage.evaluated},
          coverage_gap_count = ${computed.coverage.gapCount},
          coverage_executed_count = ${computed.coverage.executedCount},
          coverage_total_scanners = ${computed.coverage.totalScanners},
          findings_count = ${JSON.stringify({ ...totalFindings, raw: rawFindings })},
          -- What the queue stores (scan.queue.ts): the gated analyzer rows, the census
          -- rows, and the _finding_intake row, appended after scoring as there. Until
          -- 0.2.2 this column was not written here, so no scanner's evidence.leftOut
          -- and no in-scan duplicate count reached the reports of an n8n scan.
          scanners_executed = ${JSON.stringify([...executed.map(toExecutedEntry), toExecutedEntry(intake.auditRow())])},
          duration = ${duration || 0},
          completed_at = NOW(),
          updated_at = NOW()
      WHERE id = ${scanId}
    `);

    // Update project
    await db.execute(sql`
      UPDATE projects
      SET last_scan_id = ${scanId}, last_scan_at = NOW(), last_score = ${finalScore}, updated_at = NOW()
      WHERE id = ${projectId}
    `);

    // Import to DefectDojo
    try {
      await importScanToDefectDojo(scanId, projectId, results);
    } catch (ddError) {
      logger.warn({ error: ddError }, 'DefectDojo import from n8n failed (non-fatal)');
    }

    // R1 (CISO re-review 2026-08-15, condition 2). This endpoint is the ORIGIN of
    // the verdict for an n8n-orchestrated scan — there is no earlier persisted
    // assessment to carry — and it used to answer with `{scanId, imported, score,
    // qualityLevel}` and nothing else. So the automation that called it was handed a
    // number that had just been ceilinged for a coverage gap, with no statement that
    // a gap existed, no gap count and no caveat: a ceilinged scan read as a clean
    // one on the one transport whose caller acts on the response rather than on a
    // later GET.
    //
    // The verdict is PROJECTED, not re-derived. `scoreScanWithCoverage` is fed the
    // row this handler has just written, field for field, so what n8n is told is by
    // construction what `GET /scans/:id` and the MCP scan tools will serve for the
    // same scan. `score`/`qualityLevel` keep emitting the values actually persisted
    // above — a response that disagreed with the database would be its own defect —
    // and the projection contributes the coverage block and the capped-score notice,
    // the latter present ONLY when a gap really bound (a caveat that is always there
    // is one an integration learns to ignore).
    const served = scoreScanWithCoverage({
      findings_count: totalFindings,
      // S1. The GATED rows, not the posted ones. This projection re-derives coverage
      // from whatever it is handed, so feeding it the raw client array would have let
      // the response reassert the very provenance the gate above just refused —
      // `syft analyzed 412 files` — while the stored score said otherwise.
      scanners_executed: executed,
      coverage_assessment: computed.coverage,
      score: finalScore,
      quality_level: finalQualityLevel,
      status: 'completed',
      // Deliberately no `profile`: these entries are a client-POSTED result array
      // that no profile of ours ever scoped, and attributing profile exclusions to
      // it would fabricate ~66 gaps. See `toCoverageEntries`' @param note.
    });

    res.json({
      scanId,
      imported: totalFindings.total,
      score: finalScore,
      qualityLevel: finalQualityLevel,
      coverage: served.coverage,
      ...(served.notice ? { notice: served.notice } : {}),
    });
  } catch (error) {
    logger.error({ error }, 'Findings import failed');
    res.status(500).json({ error: 'Import failed' });
  }
});

/**
 * Evaluate findings against policy rules
 * POST /internal/policies/evaluate
 */
router.post('/policies/evaluate', async (req: Request, res: Response): Promise<void> => {
  try {
    const { projectId, scanId, findings } = req.body;

    // Get active policies for the project owner
    const policies = await db.execute(sql`
      SELECT p.* FROM policies p
      JOIN projects proj ON proj.user_id = p.user_id
      WHERE proj.id = ${projectId} AND p.is_active = true
    `);

    const violations: Array<{ policy: string; rule: string; severity: string; message: string }> = [];
    let shouldBlock = false;

    for (const policy of policies.rows as Record<string, unknown>[]) {
      const rules = await db.execute(sql`
        SELECT * FROM policy_rules WHERE policy_id = ${policy.id} AND enabled = true ORDER BY order_index
      `);

      for (const rule of rules.rows as Record<string, unknown>[]) {
        const condition = rule.condition as Record<string, unknown>;
        const ruleType = rule.rule_type as string;

        if (ruleType === 'severity_threshold') {
          const threshold = condition.severity as string;
          const maxAllowed = (condition.max_allowed as number) || 0;
          const count = (findings || []).filter(
            (f: Record<string, unknown>) => f.severity === threshold
          ).length;

          if (count > maxAllowed) {
            violations.push({
              policy: policy.name as string,
              rule: `Max ${maxAllowed} ${threshold} findings`,
              severity: threshold,
              message: rule.message as string || `Found ${count} ${threshold} findings (max: ${maxAllowed})`,
            });
            if (rule.action === 'block') shouldBlock = true;
          }
        }
      }
    }

    res.json({
      projectId,
      scanId,
      passed: violations.length === 0,
      shouldBlock,
      violations,
    });
  } catch (error) {
    logger.error({ error }, 'Policy evaluation failed');
    res.status(500).json({ error: 'Policy evaluation failed' });
  }
});

/**
 * WITHDRAWN — POST /internal/attestations/create (INC-E, operator decision D2).
 *
 * This endpoint used to insert an attestation row built entirely from the
 * request body: a CALLER-SUPPLIED predicate, a hardcoded
 * `'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1'` type, no `predicate_type`, no signature,
 * no certificate, and no relationship to anything the scanner actually observed.
 *
 * Three separate reasons it cannot stay:
 *
 *  1. It writes UNSIGNED rows into the table whose entire purpose is signed
 *     provenance. `verifyAttestationEndpoint` reports them as "not signed", so
 *     they attest nothing while still counting as attestations everywhere that
 *     merely COUNTS rows (compliance-generator, the GDPR export).
 *  2. It lets the caller author the statement. Every other writer derives the
 *     predicate from measured scan results; this one signs nothing and checks
 *     nothing, so REQ-SB-028's "MUST NOT claim a skipped analyzer as used" is
 *     not merely unenforced here, it is unenforceable.
 *  3. After the v2 bump it would keep stamping rows `.../scan/v1` — mislabelling
 *     them as a schema they do not follow, in the one place where a wrong
 *     version string is worst.
 *
 * Attestations are created from a completed scan, by code that can see what ran:
 * the scan pipeline, or `POST /api/attestations` (attestations.controller.ts).
 *
 * 410 rather than 404: the route exists and is deliberately gone, and an n8n
 * workflow still calling it should fail loudly with a reason rather than get a
 * generic not-found it might treat as a routing typo.
 */
router.post('/attestations/create', async (req: Request, res: Response): Promise<void> => {
  logger.warn(
    { scanId: (req.body as Record<string, unknown> | undefined)?.scanId },
    'Rejected withdrawn endpoint POST /internal/attestations/create — unsigned, caller-authored attestations are no longer accepted',
  );
  res.status(410).json({
    error: 'Endpoint withdrawn',
    message:
      'POST /internal/attestations/create no longer creates attestations. It inserted unsigned, '
      + 'caller-supplied predicates that attested nothing and could not honour REQ-SB-028. '
      + 'Attestations are created from measured scan results by the scan pipeline, or via '
      + 'POST /api/attestations with a completed scanId.',
  });
});

/**
 * Get project scanner config (what scanners to run for a profile)
 * GET /internal/projects/:id/config
 */
router.get('/projects/:id/config', async (req: Request, res: Response): Promise<void> => {
  try {
    const { id } = req.params;

    const result = await db.execute(sql`
      SELECT id, name, repo_url, default_branch, defectdojo_product_id
      FROM projects WHERE id = ${id}
    `);

    if (result.rows.length === 0) {
      res.status(404).json({ error: 'Project not found' });
      return;
    }

    const project = result.rows[0] as Record<string, unknown>;

    res.json({
      project,
      availableScanners: Object.keys(SCANNER_MAP).filter(s => !['semgrep', 'eslint'].includes(s)),
    });
  } catch (error) {
    logger.error({ error }, 'Config fetch failed');
    res.status(500).json({ error: 'Failed to get config' });
  }
});

export { router as n8nHooksRoutes };
