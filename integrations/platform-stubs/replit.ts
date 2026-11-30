/**
 * Replit Integration Stub
 *
 * Replit extension that adds a "Security Scan" button to the workspace.
 * Uses Replit Extensions API to register a tool pane.
 *
 * `context.apiKey` is sent as `Authorization: ApiKey <key>` (here and in
 * scan-verdict.ts); a key sent as `Bearer` is read as a JWT and answers 401.
 * It needs the permissions scans:write and scans:read.
 *
 * `context.projectId` is REQUIRED for the `scan` action: the id (a UUID) of the
 * Code Hardener project to scan. POST /api/v1/scans answers 422 without it, so
 * the action throws before any request when it is missing.
 */

import { pollScanOutcome, evaluateVerdict } from './scan-verdict.js';

export interface ReplitExtensionConfig {
  name: string;
  description: string;
  icon: string;
  commands: Array<{
    id: string;
    label: string;
    action: string;
  }>;
}

export const replitExtension: ReplitExtensionConfig = {
  name: 'Code Hardener',
  description: 'Security scanning for your Replit projects',
  icon: 'shield-check',
  commands: [
    {
      id: 'codehardener.scan',
      label: 'Run Security Scan',
      action: 'scan',
    },
    {
      id: 'codehardener.findings',
      label: 'View Findings',
      action: 'findings',
    },
    {
      id: 'codehardener.score',
      label: 'Security Score',
      action: 'score',
    },
  ],
};

/**
 * Entry point for Replit extension.
 *
 * The `scan` action now RESOLVES to a verdict instead of returning the raw
 * creation response. Previously it POSTed the scan and handed back whatever JSON
 * came out of that one call — so the pane could report "scan started" and
 * nothing else, and no caller of this function could distinguish a clean project
 * from one where every analyzer failed. The verdict is computed by the shared
 * `scan-verdict.ts`, which fails closed on a scan it never saw complete and
 * treats the terminal `unknown` reading as a hard FAIL rather than a zero-finding
 * pass (REQ-SB-061 / operator ruling Q22).
 */
export async function handleReplitAction(
  action: string,
  context: { replId: string; language: string; apiKey: string; projectId?: string; failOn?: string }
): Promise<unknown> {
  const apiUrl = process.env.CODEHARDENER_URL || 'http://localhost:4000';

  switch (action) {
    case 'scan': {
      if (!context.projectId) {
        throw new Error('Code Hardener: context.projectId is not set (POST /api/v1/scans requires the id of the project to scan)');
      }
      const created = await fetch(`${apiUrl}/api/v1/scans`, {
        method: 'POST',
        headers: {
          'Authorization': `ApiKey ${context.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          projectId: context.projectId,
          repositoryUrl: `replit://${context.replId}`,
          profile: 'auto',
          triggerType: 'replit',
        }),
      }).then(r => r.json()) as Record<string, any>;

      const scanId = created?.data?.id || '';
      const outcome = await pollScanOutcome(apiUrl, context.apiKey, scanId);
      const verdict = evaluateVerdict(outcome, context.failOn || 'high');

      return { scanId, score: outcome.score, riskLevel: outcome.riskLevel, counts: outcome.counts, verdict };
    }

    default:
      return { error: `Unknown action: ${action}` };
  }
}
