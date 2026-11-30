import type { Request, Response } from 'express';
import { z } from 'zod';
import { db } from '../db/client.js';
import { sql } from 'drizzle-orm';
import { sendSuccess, sendCreated, sendNoContent, sendValidationError, sendError } from '../utils/apiResponse.js';
import { NotFoundError } from '../middleware/errorHandler.js';
import { createLogger } from '../utils/logger.js';
import { syncProjectToDefectDojo } from '../services/defectdojo/index.js';
import { encryptAuthConfig } from '../services/crypto/credential-encryption.js';
import { pythonTestExtrasSchema, pytestTimeoutSecondsSchema } from '../services/scanners/test-run-settings.js';
// INC-G. The 13th coverage-blind read path (see getProjectStats). Same three
// helpers every other scored surface uses, so the project score, the scan score
// and the signed predicate cannot disagree about coverage.
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import { loadScanCoverage, toAttestedCoverage } from '../services/assurance/scan-coverage.js';
import { splitOpenCounts } from '../services/assurance/open-findings.js';
import type { AttestedCoverage } from '../services/assurance/attestation.js';
// R3 (CISO re-review 2026-08-15). The coverage-verdict projection the SCAN
// surfaces serve, imported read-only — see `lastScanVerdict` below.
import { scoreScanWithCoverage, type ScanScoreRow } from '../services/mcp/coverage-verdict.js';
// REQ-SB-SEC-034 / -036. The create path may not apply a server-side consent
// default, and no consent may be written without a ledger row.
import {
  appendConsentEvent,
  requireConsentDecision,
  ConsentRequiredError,
  CONSENT_INSERT_COLUMN,
  CONSENT_STATE_ROW_KEY,
} from '../services/consent/consent-events.js';

const logger = createLogger('projects-controller');

/**
 * The seven `scans` columns {@link scoreScanWithCoverage} narrows, aliased so they
 * can ride on a joined `projects` row without colliding with `projects.last_scan_id`
 * / `last_scan_at`. Used verbatim in the two read queries below; kept in one place
 * so the SELECT list and {@link lastScanRowFromJoin} cannot drift apart.
 */
const LAST_SCAN_COLUMNS = sql`
  ls.findings_count      as last_scan_findings_count,
  ls.scanners_executed   as last_scan_scanners_executed,
  ls.coverage_assessment as last_scan_coverage_assessment,
  ls.score               as last_scan_score,
  ls.quality_level       as last_scan_quality_level,
  ls.status              as last_scan_status,
  ls.profile             as last_scan_profile
`;

/** Lift the aliased columns off a joined row. `null` when the LEFT JOIN missed. */
function lastScanRowFromJoin(row: Record<string, unknown>): ScanScoreRow | null {
  if (row.last_scan_status == null && row.last_scan_score == null) return null;
  return {
    findings_count: row.last_scan_findings_count,
    scanners_executed: row.last_scan_scanners_executed,
    coverage_assessment: row.last_scan_coverage_assessment,
    score: row.last_scan_score,
    quality_level: row.last_scan_quality_level,
    status: row.last_scan_status,
    profile: (row.last_scan_profile ?? null) as string | null,
  };
}

/**
 * Fetch the scoring columns of the scan `projects.last_score` came from.
 *
 * For the WRITE handlers only. The read handlers join instead — this issues one
 * extra round trip, which is right for a mutation answering with a single project
 * and wrong for `listProjects`, which would turn it into N+1.
 */
async function loadLastScanScoreRow(lastScanId: unknown): Promise<ScanScoreRow | null> {
  if (typeof lastScanId !== 'string' || lastScanId.length === 0) return null;
  const result = await db.execute(sql`
    SELECT findings_count, scanners_executed, coverage_assessment, score, quality_level, status, profile
    FROM scans WHERE id = ${lastScanId}
  `);
  return (result.rows[0] as ScanScoreRow | undefined) ?? null;
}

/**
 * The project headline number, AS A VERDICT (R3, CISO re-review 2026-08-15).
 *
 * ── The defect ──────────────────────────────────────────────────────────────
 * `transformProject` served `lastScore: row.last_score` and nothing else, so the
 * project payload carried no statement of what had and had not been assessed. The
 * dashboard has no verdict to honour and falls back to a graded band: a project
 * whose latest scan HARD-FAILED REQ-SB-061 renders as "600, amber, 60% ring" — a
 * moderate-looking result for a scan that measured nothing. That is one level up
 * from defect B3 (a scan verdict rendered as a graded band) and it cannot be closed
 * in the dashboard alone, because the number it is drawing has no verdict attached.
 *
 * ── Reused, not reimplemented ───────────────────────────────────────────────
 * `scoreScanWithCoverage` is the SAME projection the scan surfaces serve — itself a
 * step-for-step mirror of `scans.controller.ts`'s `transformScan`, with the same
 * `clampToStoredAssessment` bound and the same "persisted assessment wins over the
 * recompute" preference. A project summary and the scan detail it summarises can
 * therefore never disagree about coverage, and a future change to the clamp moves
 * both. It is synchronous, so the read paths pay one JOIN and no extra query.
 *
 * ── Direction of travel ─────────────────────────────────────────────────────
 * `lastScore` is now the PROJECTED score rather than `projects.last_score`. The
 * projection is bounded by the scan's own stored pair, so it can only ever confirm
 * or LOWER the number — never raise it. A project whose stored `last_score` was
 * laundered above its coverage ceiling stops being served at the laundered value.
 *
 * ── No third state ──────────────────────────────────────────────────────────
 * A project with no derivable last scan routes through the SAME helper with an
 * empty row, which answers `score: null` + `qualityLevel: 'unknown'` + the
 * not-assessed coverage block. There is deliberately no "verdict absent" branch: a
 * payload that sometimes carries a verdict and sometimes carries a bare number is
 * the shape this fix exists to remove, and "we have no assessment" must not read as
 * "assessed, and fine".
 */
function lastScanVerdict(lastScan: ScanScoreRow | null) {
  return scoreScanWithCoverage(lastScan ?? {});
}

// Transform database row to API response format (camelCase).
//
// `lastScan` is REQUIRED, not optional, and `null` is an explicit answer ("this
// project has no scan to derive a verdict from"). An optional parameter would let a
// new call site silently reintroduce the bare-band payload by forgetting it.
function transformProject(row: Record<string, unknown>, lastScan: ScanScoreRow | null) {
  const verdict = lastScanVerdict(lastScan);
  return {
    id: row.id,
    name: row.name,
    description: row.description,
    repositoryUrl: row.repo_url || null,
    repositoryProvider: row.repo_provider || null,
    defaultBranch: row.default_branch || 'main',
    lastScanId: row.last_scan_id || null,
    lastScanAt: row.last_scan_at || null,
    // R3. The coverage-verified score, its VERDICT, and the caveat — never a bare
    // band. `null` here means NEVER SCORED, which stays a different fact from a low
    // number (BRD Z.2 clause 3); `lastQualityLevel: 'unknown'` is the terminal
    // not-assessed verdict, ranked below `critical`, that a renderer must not paint
    // as any graded colour.
    lastScore: verdict.score,
    lastQualityLevel: verdict.qualityLevel,
    lastScoreCoverage: verdict.coverage,
    lastScoreNotice: verdict.notice ?? null,
    targetUrl: row.target_url || null,
    containerImage: row.container_image || null,
    openapiSpecPath: row.openapi_spec_path || null,
    // Migration 031: the project's test-run settings. null means the default (no extra extras; 600 s).
    pythonTestExtras: typeof row.python_test_extras === 'string' && row.python_test_extras !== '' ? row.python_test_extras.split(',') : null,
    pytestTimeoutSeconds: row.pytest_timeout_seconds == null ? null : Number(row.pytest_timeout_seconds),
    authConfigured: row.auth_config != null,
    registryCredentialsId: row.registry_credentials_id || null,
    // REQ-SB-SEC-034. The three-state primitive, surfaced verbatim rather than
    // as a boolean: a client that receives `false` cannot tell a declination
    // from a project that was never asked, which is the exact conflation this
    // requirement exists to end. `null` only for a row read before migration 027.
    llmAnalysisConsent: row[CONSENT_STATE_ROW_KEY] ?? null,
    scanCount: parseInt(row.scan_count as string) || 0,
    openFindings: parseInt(row.open_findings as string) || 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    recentScans: row.recent_scans || [],
  };
}

const createProjectSchema = z.object({
  name: z.string().min(1).max(100),
  description: z.string().max(500).optional(),
  repositoryUrl: z.string().url().optional(),
  defaultBranch: z.string().default('main'),
  targetUrl: z.string().url().optional(),
  containerImage: z.string().max(500).optional(),
  openapiSpecPath: z.string().max(500).optional(),
  // REQ-SB-SEC-034. Required, with no default and no `.optional()`. Declared
  // here so the contract is visible on the schema, though `createProject`
  // enforces it before parsing — see the note on that handler for why.
  // `consent_pending` is absent deliberately: it is not a decision an actor can
  // take, only a state the schema assigns when nobody has decided.
  consent: z.enum(['granted', 'denied']),
});

const updateProjectSchema = z.object({
  name: z.string().min(1).max(100).optional(),
  description: z.string().max(500).optional(),
  repositoryUrl: z.string().url().optional(),
  defaultBranch: z.string().optional(),
  targetUrl: z.string().url().nullable().optional(),
  containerImage: z.string().max(500).nullable().optional(),
  openapiSpecPath: z.string().max(500).nullable().optional(),
  // Owner ruling 2026-11-29 (scanner decisions 2 and 6). Extras a Python test run installs besides
  // test, tests, testing, dev; pytest's step limit in seconds. null (or an empty list) restores the default.
  pythonTestExtras: pythonTestExtrasSchema.nullable().optional(),
  pytestTimeoutSeconds: pytestTimeoutSecondsSchema.nullable().optional(),
});

const authConfigSchema = z.object({
  loginUrl: z.string().url(),
  usernameField: z.string().min(1),
  passwordField: z.string().min(1),
  username: z.string().min(1),
  password: z.string().min(1),
  csrfTokenSelector: z.string().optional(),
  successIndicator: z.string().min(1),
});

export async function listProjects(req: Request, res: Response) {
  const querySchema = z.object({
    page: z.coerce.number().int().positive().default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
  }).passthrough();
  const { page, limit } = querySchema.parse(req.query);
  const offset = (page - 1) * limit;

  const [projects, countResult] = await Promise.all([
    db.execute(sql`
      SELECT p.*,
        (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) as scan_count,
        (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open') as open_findings,
        ${LAST_SCAN_COLUMNS}
      FROM projects p
      -- R3. One JOIN, not N queries: the verdict for lastScore is derived from the
      -- scan that number was written from. last_scan_id is set only when a scan
      -- COMPLETES (scan.queue.ts, n8n-hooks.routes.ts), so an in-flight scan cannot
      -- blank a project's score here.
      LEFT JOIN scans ls ON ls.id = p.last_scan_id
      WHERE p.user_id = ${req.user!.id}
      ORDER BY p.updated_at DESC
      LIMIT ${limit} OFFSET ${offset}
    `),
    db.execute(sql`
      SELECT COUNT(*) as count FROM projects WHERE user_id = ${req.user!.id}
    `),
  ]);

  const total = parseInt((countResult.rows[0] as Record<string, unknown>).count as string);
  const transformedProjects = projects.rows.map(row => {
    const r = row as Record<string, unknown>;
    return transformProject(r, lastScanRowFromJoin(r));
  });

  return sendSuccess(res, transformedProjects, 200, {
    page,
    limit,
    total,
    totalPages: Math.ceil(total / limit),
  });
}

export async function getProject(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const result = await db.execute(sql`
    SELECT p.*,
      (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) as scan_count,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = p.id AND f.status = 'open') as open_findings,
      (SELECT json_agg(json_build_object(
        'id', s.id,
        'status', s.status,
        'score', s.score,
        'createdAt', s.created_at
      ) ORDER BY s.created_at DESC)
      FROM (SELECT * FROM scans WHERE project_id = p.id ORDER BY created_at DESC LIMIT 5) s) as recent_scans,
      ${LAST_SCAN_COLUMNS}
    FROM projects p
    -- R3. See listProjects.
    LEFT JOIN scans ls ON ls.id = p.last_scan_id
    WHERE p.id = ${id} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  const row = result.rows[0] as Record<string, unknown>;
  return sendSuccess(res, transformProject(row, lastScanRowFromJoin(row)));
}

/**
 * REQ-SB-SEC-034 (RULING SB-CISO-001 Part 2): creation REQUIRES an explicit
 * egress-consent decision, and no server-side default may be applied.
 *
 * ── Why the consent check runs BEFORE the schema parse ───────────────────────
 * So the named error is deterministic. If it ran after, a body that omitted both
 * `name` and `consent` would come back as a generic `VALIDATION_ERROR`, and the
 * acceptance criterion ("a create request omitting the field is rejected with a
 * NAMED error") would hold only for bodies that were otherwise perfect. A
 * security gate that reports itself only when everything else is already correct
 * is a gate you cannot test for.
 *
 * ── Why 400 and not the repo's usual 422 ─────────────────────────────────────
 * `sendValidationError` answers 422 (`apiResponse.ts:84`). REQ-SB-SEC-034 names
 * `400` specifically, and the distinction is worth keeping: 422 says "your body
 * was the wrong shape", 400 + `CONSENT_REQUIRED` says "the body was fine and the
 * decision is missing". Only the second tells a client what to do next.
 */
export async function createProject(req: Request, res: Response) {
  let consent;
  try {
    consent = requireConsentDecision((req.body as Record<string, unknown> | undefined)?.consent);
  } catch (error) {
    if (error instanceof ConsentRequiredError) {
      return sendError(res, error.code, error.message, 400);
    }
    throw error;
  }

  const validation = createProjectSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error.issues);
  }

  const { name, description, repositoryUrl, defaultBranch, targetUrl, containerImage, openapiSpecPath } = validation.data;

  // ONE TRANSACTION. A project whose consent state exists without the ledger row
  // that says who set it is the "carries no actor, timestamp or disclosure
  // version" defect REQ-SB-SEC-036 closes — so a crash between the two must roll
  // the project back, not leave a consent with no provenance.
  const newProject = await db.transaction(async (tx) => {
    const result = await tx.execute(sql`
      INSERT INTO projects (user_id, name, description, repo_url, default_branch, target_url, container_image, openapi_spec_path, ${CONSENT_INSERT_COLUMN})
      VALUES (${req.user!.id}, ${name}, ${description || null}, ${repositoryUrl || null}, ${defaultBranch}, ${targetUrl || null}, ${containerImage || null}, ${openapiSpecPath || null}, ${consent})
      RETURNING *
    `);
    const created = result.rows[0] as Record<string, unknown>;

    await appendConsentEvent(tx, {
      projectId: created.id as string,
      actor: { kind: 'user', id: req.user!.id },
      entryPoint: 'rest',
      // NULL, not `consent_pending`: there was no prior state because there was
      // no project. See migration 027's comment on the column.
      prior: null,
      next: consent,
    });

    return created;
  });

  logger.info({ projectId: newProject.id, consent }, 'Project created');

  // Sync to DefectDojo (non-blocking)
  syncProjectToDefectDojo(
    newProject.id as string,
    name,
    description
  ).catch(err => logger.warn({ error: err }, 'DefectDojo sync failed (non-fatal)'));

  // `null`, not a lookup: the project was created microseconds ago inside the
  // transaction above and cannot yet have a scan. Stated rather than inferred.
  return sendCreated(res, transformProject(newProject, null));
}

export async function updateProject(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const validation = updateProjectSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error.issues);
  }

  // Check ownership
  const existing = await db.execute(sql`
    SELECT id FROM projects WHERE id = ${id} AND user_id = ${req.user!.id}
  `);

  if (existing.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  const updates = validation.data;

  // Check if any updates provided
  if (Object.keys(updates).length === 0) {
    const project = await db.execute(sql`SELECT * FROM projects WHERE id = ${id}`);
    const unchanged = project.rows[0] as Record<string, unknown>;
    return sendSuccess(res, transformProject(unchanged, await loadLastScanScoreRow(unchanged.last_scan_id)));
  }

  // Build dynamic SET clauses. For nullable fields (targetUrl, containerImage, openapiSpecPath),
  // explicit null means "clear this field", undefined means "don't touch".
  // COALESCE won't work for clearing to NULL, so we handle nullable fields explicitly.
  const hasTargetUrl = 'targetUrl' in updates;
  const hasContainerImage = 'containerImage' in updates;
  const hasOpenapiSpecPath = 'openapiSpecPath' in updates;
  const hasPythonTestExtras = 'pythonTestExtras' in updates;
  const hasPytestTimeoutSeconds = 'pytestTimeoutSeconds' in updates;
  // Stored as the names joined by commas (a name cannot hold one: PEP 508); none is NULL.
  const pythonTestExtras = updates.pythonTestExtras && updates.pythonTestExtras.length > 0 ? updates.pythonTestExtras.join(',') : null;

  const result = await db.execute(sql`
    UPDATE projects
    SET name = COALESCE(${updates.name ?? null}, name),
        description = COALESCE(${updates.description ?? null}, description),
        repo_url = COALESCE(${updates.repositoryUrl ?? null}, repo_url),
        default_branch = COALESCE(${updates.defaultBranch ?? null}, default_branch),
        target_url = ${hasTargetUrl ? (updates.targetUrl ?? null) : sql`target_url`},
        container_image = ${hasContainerImage ? (updates.containerImage ?? null) : sql`container_image`},
        openapi_spec_path = ${hasOpenapiSpecPath ? (updates.openapiSpecPath ?? null) : sql`openapi_spec_path`},
        python_test_extras = ${hasPythonTestExtras ? pythonTestExtras : sql`python_test_extras`},
        pytest_timeout_seconds = ${hasPytestTimeoutSeconds ? (updates.pytestTimeoutSeconds ?? null) : sql`pytest_timeout_seconds`},
        updated_at = NOW()
    WHERE id = ${id}
    RETURNING *
  `);

  const updated = result.rows[0] as Record<string, unknown>;
  return sendSuccess(res, transformProject(updated, await loadLastScanScoreRow(updated.last_scan_id)));
}

export async function deleteProject(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const result = await db.execute(sql`
    DELETE FROM projects WHERE id = ${id} AND user_id = ${req.user!.id}
    RETURNING id
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  logger.info({ projectId: id }, 'Project deleted');

  return sendNoContent(res);
}

export async function updateAuthConfig(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const validation = authConfigSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error.issues);
  }

  // Verify ownership
  const existing = await db.execute(sql`
    SELECT id FROM projects WHERE id = ${id} AND user_id = ${req.user!.id}
  `);

  if (existing.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  // Encrypt the password and store the whole auth config as JSONB
  const stored = encryptAuthConfig(validation.data);

  const result = await db.execute(sql`
    UPDATE projects
    SET auth_config = ${JSON.stringify(stored)}::jsonb,
        updated_at = NOW()
    WHERE id = ${id}
    RETURNING *
  `);

  logger.info({ projectId: id }, 'Auth config updated');

  const withAuth = result.rows[0] as Record<string, unknown>;
  return sendSuccess(res, transformProject(withAuth, await loadLastScanScoreRow(withAuth.last_scan_id)));
}

export async function deleteAuthConfig(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const result = await db.execute(sql`
    UPDATE projects
    SET auth_config = NULL,
        updated_at = NOW()
    WHERE id = ${id} AND user_id = ${req.user!.id}
    RETURNING *
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  logger.info({ projectId: id }, 'Auth config deleted');

  const withoutAuth = result.rows[0] as Record<string, unknown>;
  return sendSuccess(res, transformProject(withoutAuth, await loadLastScanScoreRow(withoutAuth.last_scan_id)));
}

/**
 * Project-level statistics, including a COVERAGE-VERIFIED score.
 *
 * ── The two defects INC-G closes here ────────────────────────────────────────
 *
 * (1) THE SCORE WAS A RAW `AVG(score)`. Averaging already-ceilinged scores is
 *     not the same operation as ceilinging an average, and the error runs in the
 *     dangerous direction. A fully-covered scan at 900 averaged with a
 *     coverage-ceilinged 600 yields 750 — a number ABOVE the worst constituent,
 *     asserting a coverage level no scan in this project ever achieved. This was
 *     the THIRTEENTH coverage-blind read path; REQ-SB-SEC-072's census of twelve
 *     missed it, and defect (2) explains why nobody noticed.
 *
 * (2) THE RESPONSE DID NOT CARRY THE KEYS ITS CONSUMER READ. This endpoint has
 *     exactly one consumer in the repo, `cli/src/commands/score.ts`, which reads
 *     `stats.name`, `.score`, `.riskLevel`, `.findings` and `.lastScanAt`. The
 *     handler returned raw snake_case SQL columns and `sendSuccess` performs no
 *     key transformation, so not one of those five keys existed. `ch score`
 *     printed `Score: 0/1000, Risk: unknown` for every project, always. The
 *     coverage-blind average never reached a human, which is precisely why no
 *     census pass had a symptom to chase.
 *
 * ── Why the LATEST COMPLETED SCAN (operator decision D2) ─────────────────────
 * Matching `dashboard.controller.ts` and matching what a user means by "the
 * project's score". It also fixes a lifetime-wide finding count that
 * double-counted the same critical across every scan that ever saw it, inflating
 * the penalty in proportion to how often you scanned.
 *
 * `score: null` means NEVER COMPUTED (no completed scan) and is a different fact
 * from a low number — BRD Z.2 clause 3. `coverage` is projected through
 * `toAttestedCoverage`, the SAME helper INC-E's signed predicate and INC-F's
 * `GET /scans/:id` use, so all three are the same projection of the same
 * assessment and an operator can diff them.
 */
export async function getProjectStats(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const result = await db.execute(sql`
    SELECT
      p.name,
      (SELECT COUNT(*) FROM scans WHERE project_id = ${id}) as total_scans,
      (SELECT COUNT(*) FROM scans WHERE project_id = ${id} AND status = 'completed') as completed_scans,
      (SELECT AVG(score) FROM scans WHERE project_id = ${id} AND score IS NOT NULL) as avg_score,
      (SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) as latest_scan_id,
      (SELECT completed_at FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) as last_scan_at,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = ${id}) as total_findings,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = ${id} AND f.status = 'open') as open_findings,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = ${id} AND f.severity = 'critical') as critical_findings,
      (SELECT COUNT(*) FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.project_id = ${id} AND f.severity = 'high') as high_findings,
      -- D2: the LATEST COMPLETED scan's OPEN findings, by severity. The
      -- lifetime-wide counts above are kept as descriptive statistics but no
      -- longer feed the score.
      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = (
        SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) AND f.status = 'open' AND f.severity = 'critical') as latest_critical,
      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = (
        SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) AND f.status = 'open' AND f.severity = 'high') as latest_high,
      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = (
        SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) AND f.status = 'open' AND f.severity = 'medium') as latest_medium,
      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = (
        SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) AND f.status = 'open' AND f.severity = 'low') as latest_low,
      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = (
        SELECT id FROM scans WHERE project_id = ${id} AND status = 'completed'
        ORDER BY created_at DESC LIMIT 1) AND f.status = 'open' AND f.severity = 'info') as latest_info
    FROM projects p
    WHERE p.id = ${id} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Project not found');
  }

  const row = result.rows[0] as Record<string, unknown>;
  const latestScanId = row.latest_scan_id as string | null;

  let score: number | null = null;
  let qualityLevel: string | null = null;
  let coverage: AttestedCoverage | null = null;
  let findings: Record<string, number> | null = null;

  if (latestScanId) {
    const counts = {
      critical: Number(row.latest_critical) || 0,
      high: Number(row.latest_high) || 0,
      medium: Number(row.latest_medium) || 0,
      low: Number(row.latest_low) || 0,
      info: Number(row.latest_info) || 0,
      total: 0,
    };
    counts.total = counts.critical + counts.high + counts.medium + counts.low + counts.info;
    findings = counts;

    // Real coverage, read back from the scan that produced these counts.
    // `loadScanCoverage` returns `[]` — not the fail-open sentinel — when the
    // scan recorded nothing, and `calculateQualityScore` reads `[]` as "no
    // analyzer ran at all" (ceiling 600). A completed scan that vouched for
    // nothing is a scan we cannot vouch for.
    const entries = await loadScanCoverage(latestScanId);
    const assessed = calculateQualityScore(counts, undefined, entries);
    score = assessed.score;
    qualityLevel = assessed.qualityLevel;
    coverage = toAttestedCoverage(assessed.coverage);
  }

  const openSplit = findings ? splitOpenCounts(findings) : null;

  return sendSuccess(res, {
    ...row,
    // camelCase aliases for the fields the CLI reads. The snake_case columns are
    // retained so no existing consumer breaks; `avg_score` stays as an honest
    // descriptive statistic, which is what an average is — it is only dishonest
    // when presented AS the score.
    name: row.name,
    score,
    qualityLevel,
    riskLevel: qualityLevel,
    coverage,
    findings,
    // "Zero open" (operator ruling 2026-11-29): of `findings`, the ones of severity
    // low and above, and the info ones beside them. `findings.total` keeps
    // counting both.
    openActionable: openSplit?.actionable ?? null,
    openInformational: openSplit?.informational ?? null,
    lastScanAt: row.last_scan_at,
  });
}
