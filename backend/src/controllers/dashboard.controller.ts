import type { Request, Response } from 'express';
import { z } from 'zod';
import { db } from '../db/client.js';
import { sql } from 'drizzle-orm';
import { sendSuccess } from '../utils/apiResponse.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import { combineScanCoverage, toPersistedCoverageAssessment } from '../services/assurance/scan-coverage.js';
import { scoreScanWithCoverage } from '../services/mcp/coverage-verdict.js';
import { splitOpenCounts } from '../services/assurance/open-findings.js';

export async function getDashboardSummary(req: Request, res: Response) {
  const userId = req.user!.id;

  // Get aggregated dashboard data
  const [projectStats, scanStats, coverageStats, findingStats, recentScans, recentProjects] = await Promise.all([
    // Project count
    db.execute(sql`
      SELECT COUNT(*) as count FROM projects WHERE user_id = ${userId}
    `),
    // Scan stats this month
    db.execute(sql`
      SELECT
        COUNT(*) as total,
        COUNT(*) FILTER (WHERE s.status = 'completed') as completed,
        AVG(s.score) FILTER (WHERE s.score IS NOT NULL) as avg_score
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE p.user_id = ${userId}
      AND s.created_at >= date_trunc('month', CURRENT_DATE)
    `),
    // REQ-SB-SEC-072: the scans the finding stats below are scoped to — the
    // latest completed scan per project. Identical CTE, so the rollup score is
    // ceilinged by exactly the scans whose findings it counts.
    //
    // REQ-SB-061: `coverage_assessment` is aggregated ALONGSIDE, in the same row
    // order, because the 0-of-N hard-FAIL verdict is not recoverable from
    // `scanners_executed` once `toCoverageEntries` has stripped the
    // `_file_inventory` denominator. Without it the account headline could read
    // 1000 directly above a project whose latest scan read nothing.
    //
    // Q29 rollup half (operator ratification 2026-08-17): `quality_level` is the
    // THIRD aggregate, and it is a separate column for the same reason it is a
    // separate field on `CoverageWithPersistedVerdict`. The two verdicts are
    // different facts in different columns: `coverage_assessment` records
    // REQ-SB-061's verdict about measured FILE COUNTS, while Q22's terminal verdict
    // is about analyzer OUTCOMES (no analyzer produced a reading at all) and has
    // only ever been persisted in `scans.quality_level`. Neither implies the other.
    // This rollup does not go through either `scan-coverage.ts` loader — it
    // aggregates the columns itself — so it inherited the first fix and NOT the
    // second, and the headline could read `moderate` above a portfolio whose worst
    // scan assessed nothing at all.
    db.execute(sql`
      SELECT COALESCE(jsonb_agg(s.scanners_executed), '[]'::jsonb) as coverage,
             COALESCE(jsonb_agg(s.coverage_assessment), '[]'::jsonb) as coverage_assessments,
             COALESCE(jsonb_agg(s.quality_level), '[]'::jsonb) as quality_levels
      FROM (
        SELECT DISTINCT ON (s.project_id) s.id, s.scanners_executed, s.coverage_assessment,
               s.quality_level
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE p.user_id = ${userId} AND s.status = 'completed'
        ORDER BY s.project_id, s.created_at DESC
      ) s
    `),
    // Finding stats — scoped to latest completed scan per project
    db.execute(sql`
      SELECT
        COUNT(*) FILTER (WHERE f.status = 'open') as open_total,
        COUNT(*) FILTER (WHERE f.status = 'open' AND f.severity = 'critical') as critical,
        COUNT(*) FILTER (WHERE f.status = 'open' AND f.severity = 'high') as high,
        COUNT(*) FILTER (WHERE f.status = 'open' AND f.severity = 'medium') as medium,
        COUNT(*) FILTER (WHERE f.status = 'open' AND f.severity = 'low') as low,
        COUNT(*) FILTER (WHERE f.status = 'open' AND f.severity = 'info') as info
      FROM findings f
      JOIN (
        SELECT DISTINCT ON (s.project_id) s.id
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        WHERE p.user_id = ${userId} AND s.status = 'completed'
        ORDER BY s.project_id, s.created_at DESC
      ) latest ON latest.id = f.scan_id
    `),
    // Recent scans — compute live open-finding counts instead of stale JSONB
    db.execute(sql`
      SELECT s.id, s.status, s.score, s.score_raw, s.quality_level, s.created_at, s.project_id,
             p.name as project_name,
             (SELECT jsonb_build_object(
               'critical', COUNT(*) FILTER (WHERE f.severity = 'critical' AND f.status = 'open'),
               'high',     COUNT(*) FILTER (WHERE f.severity = 'high'     AND f.status = 'open'),
               'medium',   COUNT(*) FILTER (WHERE f.severity = 'medium'   AND f.status = 'open'),
               'low',      COUNT(*) FILTER (WHERE f.severity = 'low'      AND f.status = 'open'),
               'info',     COUNT(*) FILTER (WHERE f.severity = 'info'     AND f.status = 'open')
             ) FROM findings f WHERE f.scan_id = s.id) as findings_count
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE p.user_id = ${userId}
      ORDER BY s.created_at DESC
      LIMIT 5
    `),
    // Recent projects.
    //
    // R3 (CISO re-review 2026-08-15). This used to select the latest scan's
    // `score` COLUMN and nothing else, and the home page's Projects panel is fed
    // from HERE — not from `GET /projects`. Closing R3 in `projects.controller`
    // alone would therefore have left the home panel painting the same bare band
    // the fix exists to remove, one card away from a projects list that had
    // stopped. The verdict columns are now selected so the same
    // `scoreScanWithCoverage` projection can run over them below.
    //
    // LATERAL, not five correlated subqueries: every column has to come from the
    // SAME latest scan row, and repeating `ORDER BY created_at DESC LIMIT 1` per
    // column is how a score and a coverage assessment end up describing
    // different runs.
    db.execute(sql`
      SELECT p.id, p.name, p.updated_at,
        latest.score as last_score,
        latest.findings_count, latest.scanners_executed, latest.coverage_assessment,
        latest.quality_level, latest.status, latest.profile,
        (SELECT MAX(created_at) FROM scans WHERE project_id = p.id) as last_scan_at
      FROM projects p
      LEFT JOIN LATERAL (
        SELECT s.score, s.findings_count, s.scanners_executed, s.coverage_assessment,
               s.quality_level, s.status, s.profile
        FROM scans s
        WHERE s.project_id = p.id
        ORDER BY s.created_at DESC
        LIMIT 1
      ) latest ON TRUE
      WHERE p.user_id = ${userId}
      ORDER BY p.updated_at DESC
      LIMIT 5
    `),
  ]);

  const projectCount = parseInt((projectStats.rows[0] as any).count);
  const scans = scanStats.rows[0] as any;
  const findings = findingStats.rows[0] as any;

  // Security score = computed from the same aggregated findings the dashboard displays
  // This ensures the score and open findings counts are always consistent
  const openCounts = {
    critical: parseInt(findings.critical) || 0,
    high: parseInt(findings.high) || 0,
    medium: parseInt(findings.medium) || 0,
    low: parseInt(findings.low) || 0,
    info: 0,
    total: parseInt(findings.open_total) || 0,
  };
  // REQ-SB-SEC-072, option (a) — real coverage, unioned over the contributing scans.
  //
  // This is an ACCOUNT-WIDE ROLLUP over the latest completed scan of every
  // project, not a scan-level score, and it is served as `summary.qualityScore`
  // — deliberately a different field name from the per-scan `score` carried by
  // each entry of `summary.recentScans`. Scored coverage-blind, the headline
  // figure could read 1000 directly above a scan card STORED at 600. Unioning
  // the constituent scans' coverage makes the headline inherit the worst gap in
  // the portfolio, so it can never out-score its own worst constituent.
  //
  // `jsonb_agg` produces an array of per-scan arrays. `combineScanCoverage`
  // concatenates them and fails closed if any CONTRIBUTING scan recorded no
  // analyzer coverage at all — the subquery is restricted to completed scans, so
  // such a scan is genuinely unassessable rather than merely still running.
  const coverageRow = coverageStats.rows[0] as
    | { coverage?: unknown; coverage_assessments?: unknown; quality_levels?: unknown }
    | undefined;
  const portfolioCoverage = combineScanCoverage(
    Array.isArray(coverageRow?.coverage) ? coverageRow.coverage : []
  );
  // REQ-SB-061: each contributing scan's PERSISTED verdict, carried in beside the
  // combined entries. A rollup is a hard FAIL when ANY constituent is — the same
  // direction `combineScanCoverage` already fails in, and the only reading that
  // stops the headline out-scoring its own worst constituent.
  const portfolioAssessments = (
    Array.isArray(coverageRow?.coverage_assessments) ? coverageRow.coverage_assessments : []
  ).map(toPersistedCoverageAssessment);
  // Q29 rollup half. Each contributing scan's STORED `quality_level`, carried in
  // RAW — narrowing is `isTerminalStoredVerdict`'s job inside the scorer, and doing
  // it twice is how two copies of one decision start to disagree.
  //
  // INHERIT FROM ANY ONE CONSTITUENT, which is what `applyStoredTerminalVerdict`'s
  // `.some(isTerminalStoredVerdict)` already means, and the only rule available to a
  // rollup: there is no single stored pair to clamp against here, so a portfolio may
  // never read cleaner than its own worst scan. Order-independent and NOT
  // index-aligned with `entries` — deliberately, because `combineScanCoverage`
  // flattens the per-scan boundary away and may collapse the whole set to `[]`. A
  // flat per-scan list of verdicts survives both.
  //
  // MONOTONIC DOWNWARD ONLY, and it does not move the SCORE (operator ruling Q2 —
  // the number keeps carrying trend). `isTerminalStoredVerdict` answers true for
  // exactly `'unknown'`, so this can only ever replace a graded band with the
  // terminal one, never the reverse and never one graded band with another.
  //
  // ABSENCE IS NOT A TERMINAL VERDICT. An empty portfolio aggregates to `[]` and a
  // scan with a NULL `quality_level` aggregates to a JSON `null` element (measured
  // against the real column, not assumed) — `.some()` is false for both, so neither
  // an unscanned account nor a legacy unscored row can MANUFACTURE a hard FAIL.
  // That is the same direction `clampToStoredAssessment` reads absence in.
  const portfolioStoredVerdicts = Array.isArray(coverageRow?.quality_levels)
    ? coverageRow.quality_levels
    : [];
  // R3 (CISO re-review 2026-08-15). `qualityLevel` USED TO BE DROPPED HERE. The
  // rollup was scored coverage-aware, its ceiling was applied, and then the one
  // field that says what the resulting number MEANS was discarded in the
  // destructure — so `summary` carried a bare figure and the home gauge had no
  // choice but to derive a band from it. A portfolio whose worst constituent
  // hard-FAILED read as "600, amber, 60% ring". The verdict is now carried
  // through to the surface that renders it.
  const {
    score: qualityScore,
    qualityLevel: qualityScoreLevel,
    coverage: qualityScoreCoverage,
  } = calculateQualityScore(openCounts, undefined, {
    entries: portfolioCoverage,
    persisted: portfolioAssessments,
    storedVerdicts: portfolioStoredVerdicts,
  });

  // Determine score trend based on recent scans
  let scoreTrend: 'up' | 'down' | 'stable' = 'stable';
  if (recentScans.rows.length >= 2) {
    const latest = (recentScans.rows[0] as any).score;
    const previous = (recentScans.rows[1] as any).score;
    if (latest !== null && previous !== null) {
      if (latest > previous + 10) scoreTrend = 'up';
      else if (latest < previous - 10) scoreTrend = 'down';
    }
  }

  // Score history for trendline chart (last 10 completed scans, chronological)
  const scoreHistoryResult = await db.execute(sql`
    SELECT s.score, s.created_at, p.name as project_name
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE p.user_id = ${userId}
      AND s.score IS NOT NULL
      AND s.status = 'completed'
    ORDER BY s.created_at ASC
    LIMIT 20
  `);
  const scoreHistory = scoreHistoryResult.rows.map((row: any) => ({
    score: row.score,
    date: row.created_at,
    project: row.project_name,
  }));

  // Get critical findings — scoped to latest completed scan per project
  const criticalFindings = await db.execute(sql`
    SELECT f.id, f.title, f.severity, f.tool_name as scanner,
           f.file_path, f.line_number, f.fix_available, f.created_at,
           p.id as project_id, p.name as project_name
    FROM findings f
    JOIN (
      SELECT DISTINCT ON (s.project_id) s.id, s.project_id
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE p.user_id = ${userId} AND s.status = 'completed'
      ORDER BY s.project_id, s.created_at DESC
    ) latest ON latest.id = f.scan_id
    JOIN projects p ON p.id = latest.project_id
    WHERE f.status = 'open'
    AND f.severity = 'critical'
    ORDER BY f.created_at DESC
    LIMIT 5
  `);

  // Transform recent scans to expected format
  const transformedScans = recentScans.rows.map((row: any) => {
    const findingsCount = row.findings_count as Record<string, number> | null;
    return {
      id: row.id,
      projectId: row.project_id,
      projectName: row.project_name,
      status: row.status,
      score: row.score,
      scoreRaw: row.score_raw ?? row.score,
      qualityLevel: row.quality_level,
      createdAt: row.created_at,
      findingsCount: {
        critical: findingsCount?.critical ?? 0,
        high: findingsCount?.high ?? 0,
        medium: findingsCount?.medium ?? 0,
        low: findingsCount?.low ?? 0,
        info: findingsCount?.info ?? 0,
      },
    };
  });

  // Transform recent projects to expected format.
  //
  // R3. The SAME `scoreScanWithCoverage` projection `projects.controller.ts`
  // serves, fed the same seven columns — reused, not reimplemented, so this
  // panel and the projects list can never disagree about one project. A row with
  // no scan passes `{}` and comes back `score: null` + `'unknown'` + the
  // not-assessed block, which is the deliberate absence of a third state: a
  // payload that sometimes carries a verdict and sometimes a bare number is the
  // shape R3 exists to remove.
  //
  // `lastScore` is consequently the PROJECTED, coverage-clamped score rather
  // than the stored column. The clamp is bounded by the scan's own persisted
  // pair, so it can only confirm or LOWER what was stored, never raise it.
  const transformedProjects = recentProjects.rows.map((row: any) => {
    const verdict = scoreScanWithCoverage({
      findings_count: row.findings_count,
      scanners_executed: row.scanners_executed,
      coverage_assessment: row.coverage_assessment,
      score: row.score ?? row.last_score,
      quality_level: row.quality_level,
      status: row.status,
      profile: row.profile,
    });
    return {
      id: row.id,
      name: row.name,
      updatedAt: row.updated_at,
      lastScore: verdict.score,
      lastQualityLevel: verdict.qualityLevel,
      lastScoreCoverage: verdict.coverage,
      lastScoreNotice: verdict.notice ?? null,
      lastScanAt: row.last_scan_at,
    };
  });

  // Transform critical findings to expected format
  const transformedCriticalFindings = criticalFindings.rows.map((row: any) => ({
    id: row.id,
    title: row.title,
    titleSimple: row.title, // Use title as titleSimple for now
    severity: row.severity,
    scanner: row.scanner,
    filePath: row.file_path || '',
    lineNumber: row.line_number || 0,
    fixAvailable: row.fix_available || false,
    createdAt: row.created_at,
    project: {
      id: row.project_id,
      name: row.project_name,
    },
  }));

  const summary = {
    qualityScore,
    // R3. The VERDICT for the figure above. A renderer that receives
    // `'unknown'` must draw the not-assessed treatment and no band, however the
    // number reads — see `dashboard/src/components/ProjectScoreVerdict.tsx`.
    qualityScoreLevel,
    // Every skip must be LOUD, including on the headline figure. Served beside
    // the score so the UI can say WHY it is capped instead of showing a number
    // that quietly means something different from the scan scores below it.
    qualityScoreCoverage: {
      evaluated: qualityScoreCoverage.evaluated,
      gapCount: qualityScoreCoverage.gapCount,
      ceilingApplied: qualityScoreCoverage.ceilingApplied,
      explanation: qualityScoreCoverage.explanation,
    },
    scoreTrend,
    projectCount,
    openFindings: {
      total: parseInt(findings.open_total) || 0,
      critical: parseInt(findings.critical) || 0,
      high: parseInt(findings.high) || 0,
      medium: parseInt(findings.medium) || 0,
      low: parseInt(findings.low) || 0,
      info: parseInt(findings.info) || 0,
      // "Zero open" (operator ruling 2026-11-29): the headline counts low and
      // above. `total` keeps counting every open finding, info included.
      ...splitOpenCounts(findings),
    },
    scansThisMonth: parseInt(scans.total) || 0,
    scanLimit: null, // No limit for now
    scoreHistory,
    recentScans: transformedScans,
    recentProjects: transformedProjects,
    criticalFindings: transformedCriticalFindings,
  };

  return sendSuccess(res, summary);
}

export async function getSecurityTrend(req: Request, res: Response) {
  const userId = req.user!.id;
  const { days } = z.object({
    days: z.coerce.number().int().min(1).max(90).default(30),
  }).passthrough().parse(req.query);

  const result = await db.execute(sql`
    SELECT
      date_trunc('day', s.created_at)::date as date,
      AVG(s.score) FILTER (WHERE s.score IS NOT NULL) as avg_score,
      COUNT(*) as scan_count,
      SUM(CASE WHEN s.status = 'completed' THEN 1 ELSE 0 END) as completed_count
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE p.user_id = ${userId}
    AND s.created_at >= CURRENT_DATE - ${days}::integer
    GROUP BY date_trunc('day', s.created_at)::date
    ORDER BY date
  `);

  return sendSuccess(res, result.rows);
}

export async function getScannerBreakdown(req: Request, res: Response) {
  const userId = req.user!.id;

  // Scoped to latest completed scan per project
  const result = await db.execute(sql`
    SELECT
      f.tool_name as scanner,
      COUNT(*) as total,
      COUNT(*) FILTER (WHERE f.status = 'open') as open,
      COUNT(*) FILTER (WHERE f.severity = 'critical') as critical,
      COUNT(*) FILTER (WHERE f.severity = 'high') as high
    FROM findings f
    JOIN (
      SELECT DISTINCT ON (s.project_id) s.id
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE p.user_id = ${userId} AND s.status = 'completed'
      ORDER BY s.project_id, s.created_at DESC
    ) latest ON latest.id = f.scan_id
    GROUP BY f.tool_name
    ORDER BY total DESC
  `);

  return sendSuccess(res, result.rows);
}

export async function getActivityFeed(req: Request, res: Response) {
  const userId = req.user!.id;
  const { limit } = z.object({
    limit: z.coerce.number().int().min(1).max(50).default(20),
  }).passthrough().parse(req.query);

  // Combine scans and finding status changes into activity feed
  const result = await db.execute(sql`
    (
      SELECT
        'scan' as type,
        s.id,
        s.status,
        s.score,
        s.created_at as timestamp,
        p.name as project_name,
        NULL as finding_title
      FROM scans s
      JOIN projects p ON p.id = s.project_id
      WHERE p.user_id = ${userId}
      ORDER BY s.created_at DESC
      LIMIT ${limit}
    )
    UNION ALL
    (
      SELECT
        'finding_resolved' as type,
        f.id,
        f.status,
        NULL::integer as score,
        f.dismissed_at as timestamp,
        p.name as project_name,
        f.title as finding_title
      FROM findings f
      JOIN scans sc ON sc.id = f.scan_id
      JOIN projects p ON p.id = sc.project_id
      WHERE p.user_id = ${userId}
      AND f.status = 'fixed'
      AND f.dismissed_at IS NOT NULL
      ORDER BY f.dismissed_at DESC
      LIMIT ${limit}
    )
    ORDER BY timestamp DESC
    LIMIT ${limit}
  `);

  return sendSuccess(res, result.rows);
}
