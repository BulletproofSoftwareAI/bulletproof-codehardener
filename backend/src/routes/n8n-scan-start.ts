/**
 * Start and read a scan for an automation (the shipped n8n workflows).
 *
 * POST /internal/scans     queues a scan, as POST /api/v1/scans does
 * GET  /internal/scans/:id  says how far it is and, once scored, its verdict
 *
 * The scan is a queue job like any other: the scanner service checks out the code, runs the
 * profile and completes the scan. Nothing is scanned or stored here. Mounted behind the internal
 * API key (n8n-hooks.routes.ts).
 */
import { createHash } from 'node:crypto';
import type { Request, Response } from 'express';
import { z } from 'zod';
import { sql } from 'drizzle-orm';
import { db } from '../db/client.js';
import { createLogger } from '../utils/logger.js';
import { enforceScanLimit } from '../middleware/tierEnforcement.js';
import { buildScanContext } from '../services/scan-context.js';
import { scoreScanWithCoverage } from '../services/mcp/coverage-verdict.js';
import { addScanJob, scanQueue } from '../services/queue/scan.queue.js';
import { REQUESTABLE_PROFILES, SCANNER_MAP } from '../services/scanners/pipeline.js';
import { isValidBranchName, isValidCommitSha } from '../services/scanners/scan-target.js';

const logger = createLogger('n8n-scan-start');

const startSchema = z.object({
  projectId: z.string().guid().optional(),
  repository: z.string().min(1).max(2048).optional(),
  branch: z.string().refine(isValidBranchName, { message: 'not a branch name git accepts, or longer than 1024 characters' }).optional(),
  commitSha: z.string().refine(isValidCommitSha, { message: 'not a 7-40 character hex object name' }).optional(),
  profile: z.enum(REQUESTABLE_PROFILES).default('standard'),
  scanners: z.array(z.string().refine((s) => Object.hasOwn(SCANNER_MAP, s), { message: 'unknown scanner' })).default([]),
}).refine((b) => (b.projectId === undefined) !== (b.repository === undefined), {
  message: 'give either projectId or repository',
});

/**
 * `host/path` of a repository address, so that https, ssh and `git@host:path` forms of one
 * repository compare equal. Null for anything without a host and a path.
 */
export function repositoryKey(address: string): string | null {
  const scp = /^[^/@\s]+@([^/:\s]+):(?!\/\/)(.+)$/.exec(address);
  let host: string;
  let path: string;
  if (scp) {
    [, host, path] = scp;
  } else {
    let url: URL;
    try {
      url = new URL(address);
    } catch {
      return null;
    }
    host = url.protocol === 'ssh:' ? url.hostname : url.host;
    path = url.pathname;
  }
  path = path.replace(/^\/+|\/+$/g, '').replace(/\.git$/i, '');
  return host && path ? `${host}/${path}`.toLowerCase() : null;
}

/**
 * The branch name as `scans.branch` holds it (100 characters). A longer name is cut and ends in
 * `~` and a hash of the whole name: two long names stay two names, and because git allows no `~`
 * in a name it is never taken for another branch. The job carries the whole name.
 */
export function storedBranchName(branch: string): string {
  const characters = Array.from(branch);
  if (characters.length <= 100) return branch;
  return `${characters.slice(0, 87).join('')}~${createHash('sha256').update(branch).digest('hex').slice(0, 12)}`;
}

interface ProjectRow { id: string; user_id: string; repo_url: string | null; default_branch: string | null }

async function findProjects(projectId: string | undefined, repository: string | undefined): Promise<ProjectRow[]> {
  if (projectId) {
    const found = await db.execute(sql`
      SELECT id, user_id, repo_url, default_branch FROM projects WHERE id = ${projectId}
    `);
    return found.rows as unknown as ProjectRow[];
  }
  const key = repositoryKey(repository!);
  if (!key) return [];
  // The path narrows the rows; the whole key decides.
  const found = await db.execute(sql`
    SELECT id, user_id, repo_url, default_branch FROM projects
    WHERE strpos(lower(repo_url), ${key.slice(key.indexOf('/') + 1)}) > 0
  `);
  return (found.rows as unknown as ProjectRow[]).filter((p) => p.repo_url && repositoryKey(p.repo_url) === key);
}

export async function startInternalScan(req: Request, res: Response): Promise<void> {
  // The scan worker sends the id of a scan it already holds when N8N_ENABLED is set on it. Starting
  // another scan for that one would send the worker here again, without end. Refused, the worker
  // runs its own scan in its local pipeline.
  if (req.body?.scanId !== undefined) {
    res.status(400).json({ error: 'scanId is not accepted: this route starts a new scan' });
    return;
  }
  const parsed = startSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: 'Invalid scan request',
      details: parsed.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`),
    });
    return;
  }
  const { projectId, repository, commitSha, profile, scanners } = parsed.data;

  let scanId: string | undefined;
  try {
    const projects = await findProjects(projectId, repository);
    if (projects.length === 0) {
      res.status(404).json({ error: 'No project for this request. Create one with this repository address first.' });
      return;
    }
    if (projects.length > 1) {
      res.status(409).json({ error: 'More than one project has this repository. Send projectId in place of repository.' });
      return;
    }
    const project = projects[0];
    if (!project.repo_url) {
      // Without an address the worker would scan whatever the last job left in its checkout.
      res.status(422).json({ error: 'The project has no repository address, so there is no code to fetch.' });
      return;
    }
    const branch = parsed.data.branch ?? project.default_branch ?? 'main';

    // The owner's monthly limit, as for a scan the owner starts. It answers 403 itself.
    let allowed = false;
    await enforceScanLimit({ user: { id: project.user_id } } as Request, res, () => { allowed = true; });
    if (!allowed) return;

    const inserted = await db.execute(sql`
      INSERT INTO scans (project_id, status, profile, branch, commit_sha, trigger_type)
      VALUES (${project.id}, 'pending', ${profile}, ${storedBranchName(branch)}, ${commitSha ?? null}, 'n8n')
      RETURNING id
    `);
    scanId = (inserted.rows[0] as { id: string }).id;

    await addScanJob({
      scanId,
      projectId: project.id,
      userId: project.user_id,
      profile,
      branch,
      commitSha,
      repositoryUrl: project.repo_url,
      scanners,
      options: {},
      ...(await buildScanContext(project.id)),
    });
    // Only from `pending`, as in createScan: the worker may already have the job. The scan runs
    // whether or not this is written, so a failure here is not a failed start.
    await db.execute(sql`UPDATE scans SET status = 'queued' WHERE id = ${scanId} AND status = 'pending'`)
      .catch((error: unknown) => logger.warn({ error, scanId }, 'Could not mark the scan queued'));

    logger.info({ scanId, projectId: project.id, profile }, 'Scan started by an automation');
    res.status(202).json({ scanId, projectId: project.id, status: 'queued', profile, branch });
  } catch (error) {
    logger.error({ error, scanId }, 'Could not start the scan');
    if (scanId) {
      await db.execute(sql`
        UPDATE scans SET status = 'failed', error_message = 'The scan could not be queued', completed_at = NOW()
        WHERE id = ${scanId} AND status = 'pending'
      `).catch((e: unknown) => logger.error({ error: e, scanId }, 'Could not mark the scan failed'));
    }
    res.status(503).json({ error: 'The scan could not be started' });
  }
}

export async function readInternalScan(req: Request, res: Response): Promise<void> {
  const id = z.string().guid().safeParse(req.params.id);
  if (!id.success) {
    res.status(400).json({ error: 'Invalid scan id' });
    return;
  }
  try {
    const found = await db.execute(sql`
      SELECT id, project_id, status, profile, branch, commit_sha, score, quality_level, findings_count,
             scanners_executed, coverage_assessment, error_message
      FROM scans WHERE id = ${id.data}
    `);
    if (found.rows.length === 0) {
      res.status(404).json({ error: 'Scan not found' });
      return;
    }
    const row = found.rows[0] as Record<string, unknown>;

    let finished = ['completed', 'failed', 'cancelled'].includes(row.status as string);
    if (row.status === 'failed' || row.status === 'cancelled') {
      const state = await (await scanQueue.getJob(id.data))?.getState();
      // The worker writes `failed` after every attempt; the queue may still hold another one.
      // It skips a cancelled scan, but finishes one that was cancelled while it ran.
      finished = row.status === 'cancelled' ? state !== 'active' : !state || ['failed', 'completed'].includes(state);
    }

    const base = {
      scanId: row.id,
      projectId: row.project_id,
      status: row.status,
      finished,
      profile: row.profile,
      branch: row.branch,
      commitSha: row.commit_sha,
    };
    if (row.status !== 'completed') {
      res.json({ ...base, error: row.error_message ?? null });
      return;
    }
    const verdict = scoreScanWithCoverage(row);
    res.json({ ...base, findings: row.findings_count, ...verdict });
  } catch (error) {
    logger.error({ error, scanId: id.data }, 'Could not read the scan');
    res.status(500).json({ error: 'The scan could not be read' });
  }
}
