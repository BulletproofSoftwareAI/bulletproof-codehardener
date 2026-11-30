/**
 * Vercel Integration Stub
 *
 * Vercel Marketplace integration that runs Code Hardener scans
 * as part of the deployment pipeline via Vercel Checks API.
 *
 * CODEHARDENER_API_KEY is sent as `Authorization: ApiKey <key>` (here and in
 * scan-verdict.ts); a key sent as `Bearer` is read as a JWT and answers 401.
 * It needs the permissions scans:write and scans:read.
 *
 * CODEHARDENER_PROJECT_ID (or `options.projectId`) is REQUIRED: the id (a UUID)
 * of the Code Hardener project to scan. POST /api/v1/scans answers 422 without
 * it, so the handler throws before any request when it is missing.
 */

import { pollScanOutcome, evaluateVerdict, type Verdict } from './scan-verdict.js';

export interface VercelIntegrationConfig {
  slug: string;
  name: string;
  description: string;
  checks: Array<{
    name: string;
    path: string;
    blocking: boolean;
  }>;
}

export const vercelConfig: VercelIntegrationConfig = {
  slug: 'codehardener',
  name: 'Code Hardener',
  description: 'Security scanning for Vercel deployments',
  checks: [
    {
      name: 'Security Scan',
      path: '/api/integrations/vercel/check',
      blocking: true,
    },
  ],
};

/**
 * Webhook handler for Vercel deployment events.
 *
 * RETURNS A CONCLUSION, not just an id. `vercelConfig` above advertises this
 * check as `blocking: true`, and until now nothing here ever concluded it: the
 * handler POSTed a scan, returned the scan id, and stopped. A check that is
 * declared blocking and never resolves blocks nothing — it is the strongest
 * claim any of these integrations makes and it was backed by no evaluation at
 * all. The verdict logic is shared with the other stubs via `scan-verdict.ts`
 * precisely so this surface cannot drift out of parity again.
 */
export async function handleVercelWebhook(payload: {
  type: string;
  deployment: { id: string; url: string; meta: { githubRepo?: string } };
  teamId: string;
}, options: { failOn?: string; projectId?: string } = {}): Promise<{ checkId: string; verdict: Verdict | null }> {
  if (payload.type !== 'deployment.created') {
    return { checkId: '', verdict: null };
  }

  const apiUrl = process.env.CODEHARDENER_URL || 'http://localhost:4000';
  const apiKey = process.env.CODEHARDENER_API_KEY || '';
  const failOn = options.failOn || process.env.CODEHARDENER_FAIL_ON || 'high';
  const projectId = options.projectId || process.env.CODEHARDENER_PROJECT_ID || '';
  if (!projectId) {
    throw new Error('Code Hardener: CODEHARDENER_PROJECT_ID is not set (POST /api/v1/scans requires the id of the project to scan)');
  }

  const result = await fetch(`${apiUrl}/api/v1/scans`, {
    method: 'POST',
    headers: {
      'Authorization': `ApiKey ${apiKey}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      projectId,
      repositoryUrl: payload.deployment.meta.githubRepo,
      profile: 'standard',
      triggerType: 'vercel',
      metadata: {
        vercelDeploymentId: payload.deployment.id,
        vercelTeamId: payload.teamId,
      },
    }),
  }).then(r => r.json()) as Record<string, any>;

  const checkId = result.data?.id || '';

  // `pollScanOutcome` fails closed on an empty id, on poll exhaustion and on a
  // transport error, so there is no path from here to a `passed` conclusion that
  // did not observe a completed scan.
  const outcome = await pollScanOutcome(apiUrl, apiKey, checkId);

  return { checkId, verdict: evaluateVerdict(outcome, failOn) };
}
