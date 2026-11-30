import { db } from '../../../db/client.js';
import { sql } from 'drizzle-orm';
import { getDefectDojoClient } from '../../defectdojo/client.js';
import { scoreRollupWithCoverage, scoreScanWithCoverage } from '../coverage-verdict.js';
export const queryDefectdojoTools = [
  {
    name: 'codehardener_get_findings',
    description:
      'Query security findings with filters. Returns findings from DefectDojo if available, otherwise from local database.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        projectId: {
          type: 'string',
          description: 'Filter by project ID',
        },
        severity: {
          type: 'string',
          enum: ['critical', 'high', 'medium', 'low', 'info'],
          description: 'Filter by severity',
        },
        status: {
          type: 'string',
          enum: ['open', 'fixed', 'ignored', 'false_positive', 'deferred'],
          description: 'Filter by status (default: open)',
        },
        limit: {
          type: 'number',
          description: 'Max findings to return (default: 25)',
        },
      },
    },
  },
  {
    name: 'codehardener_get_quality_score',
    description:
      'Get the current quality score and finding breakdown for a project.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        projectId: {
          type: 'string',
          description: 'Project ID',
        },
      },
      required: ['projectId'],
    },
  },
  {
    name: 'codehardener_get_trends',
    description:
      'Get historical scan data and score trends for a project.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        projectId: {
          type: 'string',
          description: 'Project ID',
        },
        days: {
          type: 'number',
          description: 'Number of days to look back (default: 30)',
        },
      },
      required: ['projectId'],
    },
  },
];

export async function handleGetFindings(
  args: Record<string, unknown>,
  userId: string
): Promise<unknown> {
  const projectId = args.projectId as string | undefined;
  const severity = args.severity as string | undefined;
  const status = (args.status as string) || 'open';
  const limit = (args.limit as number) || 25;

  // Try DefectDojo first
  const client = getDefectDojoClient();
  if (client.isEnabled() && projectId) {
    const productResult = await db.execute(sql`
      SELECT defectdojo_product_id FROM projects
      WHERE id = ${projectId} AND user_id = ${userId}
    `);

    const row = productResult.rows[0] as Record<string, unknown> | undefined;
    if (row?.defectdojo_product_id) {
      const ddFindings = await client.getFindings(
        row.defectdojo_product_id as number,
        { severity: severity ? severity.charAt(0).toUpperCase() + severity.slice(1) : undefined, active: status === 'open', limit }
      );

      if (ddFindings) {
        return {
          source: 'defectdojo',
          total: ddFindings.count,
          findings: ddFindings.results.map(f => ({
            id: f.id,
            title: f.title,
            severity: f.severity.toLowerCase(),
            description: f.description,
            filePath: f.file_path,
            line: f.line,
            active: f.active,
          })),
        };
      }
    }
  }

  // Fallback to local DB
  const conditions = [sql`p.user_id = ${userId}`];
  if (projectId) conditions.push(sql`f.project_id = ${projectId}`);
  if (severity) conditions.push(sql`f.severity = ${severity}`);
  if (status === 'open') conditions.push(sql`f.status = 'open'`);
  else if (status) conditions.push(sql`f.status = ${status}`);

  const whereClause = conditions.reduce((acc, cond, i) => i === 0 ? cond : sql`${acc} AND ${cond}`);

  const result = await db.execute(sql`
    SELECT f.id, f.severity, f.title, f.description, f.file_path, f.line_number,
           f.scanner, f.status, f.fix_available, f.created_at
    FROM findings f
    JOIN projects p ON p.id = f.project_id
    WHERE ${whereClause}
    ORDER BY
      CASE f.severity
        WHEN 'critical' THEN 1 WHEN 'high' THEN 2
        WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5
      END
    LIMIT ${limit}
  `);

  return {
    source: 'local',
    total: result.rows.length,
    findings: result.rows,
  };
}

export async function handleGetQualityScore(
  args: Record<string, unknown>,
  userId: string
): Promise<unknown> {
  const projectId = args.projectId as string;

  // Try DefectDojo metrics
  const client = getDefectDojoClient();
  if (client.isEnabled()) {
    const productResult = await db.execute(sql`
      SELECT defectdojo_product_id, name, last_score,
        (SELECT array_agg(id::text) FROM scans WHERE project_id = projects.id AND status = 'completed') as scan_ids
      FROM projects
      WHERE id = ${projectId} AND user_id = ${userId}
    `);

    const row = productResult.rows[0] as Record<string, unknown> | undefined;
    if (row?.defectdojo_product_id) {
      const metrics = await client.getProductMetrics(row.defectdojo_product_id as number);
      if (metrics) {
        const findings = {
          critical: metrics.critical,
          high: metrics.high,
          medium: metrics.medium,
          low: metrics.low,
          info: metrics.info,
          total: metrics.total,
        };
        const assessed = await scoreRollupWithCoverage(
          (row.scan_ids as string[] | null) ?? [],
          findings
        );
        return {
          source: 'defectdojo',
          projectName: row.name,
          score: assessed.score,
          qualityLevel: assessed.qualityLevel,
          coverage: assessed.coverage,
          ...(assessed.notice ? { notice: assessed.notice } : {}),
          findings,
        };
      }
    }
  }

  // Fallback to local
  const result = await db.execute(sql`
    SELECT p.name, p.last_score,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open' AND f.severity = 'critical') as critical,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open' AND f.severity = 'high') as high,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open' AND f.severity = 'medium') as medium,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open' AND f.severity = 'low') as low,
      -- REQ-SB-026: the completed scans whose coverage this rollup must be
      -- ceilinged by. Restricted to completed ones because loadCoverageForScans
      -- fails closed on a scan with no coverage record, and a queued scan
      -- legitimately has none yet.
      (SELECT array_agg(id::text) FROM scans WHERE project_id = p.id AND status = 'completed') as scan_ids
    FROM projects p
    WHERE p.id = ${projectId} AND p.user_id = ${userId}
  `);

  if (result.rows.length === 0) {
    return { error: 'Project not found' };
  }

  const p = result.rows[0] as Record<string, unknown>;
  const findings = {
    critical: parseInt(p.critical as string) || 0,
    high: parseInt(p.high as string) || 0,
    medium: parseInt(p.medium as string) || 0,
    low: parseInt(p.low as string) || 0,
    info: 0,
    total: 0,
  };
  findings.total = findings.critical + findings.high + findings.medium + findings.low;

  // REQ-SB-026. This tool shipped serving `projects.last_score` bare — a number
  // with no statement of what was assessed, from the tool an agent reaches for
  // BY NAME when asked "how secure is this project?". A project whose deepest
  // analyzer never ran read as a clean score with nothing to contradict it.
  // Same helper, same ceiling and same caveat as `codehardener_score`.
  const assessed = await scoreRollupWithCoverage(
    (p.scan_ids as string[] | null) ?? [],
    findings
  );

  return {
    source: 'local',
    projectName: p.name,
    score: assessed.score,
    qualityLevel: assessed.qualityLevel,
    coverage: assessed.coverage,
    ...(assessed.notice ? { notice: assessed.notice } : {}),
    findings,
  };
}

export async function handleGetTrends(
  args: Record<string, unknown>,
  userId: string
): Promise<unknown> {
  const projectId = args.projectId as string;
  const days = (args.days as number) || 30;

  const result = await db.execute(sql`
    SELECT s.id, s.status, s.score, s.quality_level, s.findings_count, s.duration,
           s.completed_at, s.profile,
           -- INT-004. The two coverage columns the scan-level clamp needs, on
           -- rows this query already fetches — no extra round trip.
           s.scanners_executed, s.coverage_assessment
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE s.project_id = ${projectId}
      AND p.user_id = ${userId}
      AND s.status = 'completed'
      AND s.completed_at >= NOW() - INTERVAL '1 day' * ${days}
    ORDER BY s.completed_at DESC
  `);

  const scans = result.rows as Record<string, unknown>[];
  // INT-004 / REQ-SB-026. `best`, `worst`, `average` and `current` were computed
  // over the STORED scores, so a scan whose deepest analyzer never ran donated a
  // laundered 1000 to the series — and `best: 1000` on a project with a dead
  // analyzer is precisely the "clean on the basis of absent data" claim this
  // requirement forbids. Every point is now the coverage-clamped value, via the
  // same helper `codehardener_status` and `codehardener_history` use.
  const assessed = scans.map(s => ({ row: s, verdict: scoreScanWithCoverage(s) }));

  // REQ-SB-061 / CISO C2. `.filter(Boolean)` DELETED a score of 0 from the trend
  // series, so a scan that scored zero was not merely mis-ranked — it vanished,
  // and `current`/`direction` then described the PREVIOUS, PASSING scan. An AI
  // assistant reading this tool saw "stable" across a run that scored nothing.
  // A zero is DATA here, not absence; only a non-number is absence. Absence is
  // judged on the STORED score; the value consumed is the clamped one.
  const scores = assessed
    .filter(a => typeof a.row.score === 'number' && typeof a.verdict.score === 'number')
    .map(a => a.verdict.score as number);

  return {
    projectId,
    period: `${days} days`,
    totalScans: scans.length,
    scans: assessed.map(({ row, verdict }) => ({
      scanId: row.id,
      score: verdict.score,
      qualityLevel: verdict.qualityLevel,
      coverage: verdict.coverage,
      ...(verdict.notice ? { notice: verdict.notice } : {}),
      findingsCount: row.findings_count,
      completedAt: row.completed_at,
      profile: row.profile,
    })),
    trend: {
      current: scores.length > 0 ? scores[0] : 0,
      average: scores.length > 0 ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 0,
      best: scores.length > 0 ? Math.max(...scores) : 0,
      worst: scores.length > 0 ? Math.min(...scores) : 0,
      direction: scores.length >= 2 ? (scores[0] > scores[1] ? 'improving' : scores[0] < scores[1] ? 'degrading' : 'stable') : 'insufficient_data',
      // The head of the series is what an agent quotes as "where this project is
      // now", so its coverage verdict travels beside it.
      coverage: assessed.length > 0 ? assessed[0].verdict.coverage : { ...TRENDS_NO_SCANS_COVERAGE },
      ...(assessed.length > 0 && assessed[0].verdict.notice
        ? { notice: assessed[0].verdict.notice }
        : {}),
    },
  };
}

/**
 * The coverage verdict for a window containing NO completed scans.
 *
 * `current: 0` / `best: 0` on an empty window are arithmetic placeholders, not
 * measurements, and REQ-SB-026 forbids letting a placeholder read as an
 * assessment in either direction.
 */
const TRENDS_NO_SCANS_COVERAGE = {
  evaluated: false,
  gapCount: 0,
  ceilingApplied: false,
  explanation:
    'Not assessed: no completed scans in this window, so there is no coverage to report. ' +
    'The trend values are placeholders, not measurements.',
} as const;
