/**
 * What a request authenticated by an API key may reach. FAIL-CLOSED.
 *
 * An API key carries a list of permissions chosen when it is created
 * (API_KEY_PERMISSIONS). Until this module those permissions were stored and
 * never consulted: `requireScope` existed but no route used it, so a key created
 * with `scans:read` could do anything its user could, including minting more
 * keys with any permission.
 *
 * Now authenticate() (auth.ts) asks apiKeyRouteDecision() for every request that
 * an API key authenticated:
 *   - the route must appear in API_KEY_ROUTES, and
 *   - the key must hold that route's permission.
 * A route that is not listed is refused to API keys (403), whatever permissions
 * the key holds, so a route added later is unreachable by API key until someone
 * decides which permission it needs. JWT sessions are not affected.
 *
 * Deliberately NOT listed (API keys get 403): the API-key routes themselves
 * (a key can never create, regenerate, change or delete keys, nor list them),
 * auth, team, billing, SSO, GDPR, integrations, GitHub, registry credentials,
 * notifications, dashboard (except GET /dashboard/summary), tools, prompts, tests, test-generator, suppressions,
 * MCP (/api/v1/mcp and /mcp), POST /scans/recalculate-scores, and badge changes
 * (no `badges:write` permission exists). `admin` and the `*:delete` permissions
 * without a DELETE route (attestations:delete) are accepted at key creation but
 * grant no route.
 *
 * Matching: the request path (req.originalUrl without the query string, one
 * trailing slash ignored) is compared case-sensitively against each pattern;
 * `:param` matches one non-empty path segment. A path Express would route but
 * these patterns do not match (different case, doubled slashes, ...) is refused,
 * never widened. HEAD is treated as GET (Express serves HEAD with GET handlers).
 */

/** The permissions a key can be created with (api-keys.controller.ts validates against this list). */
export const API_KEY_PERMISSIONS = [
  'projects:read',
  'projects:write',
  'projects:delete',
  'scans:read',
  'scans:write',
  'findings:read',
  'findings:write',
  'attestations:read',
  'attestations:write',
  'attestations:delete',
  'policies:read',
  'policies:write',
  'policies:delete',
  'webhooks:read',
  'webhooks:write',
  'webhooks:delete',
  'reports:read',
  'reports:write',
  'badges:read',
  'dashboard:read',
  'admin',
] as const;

export type ApiKeyPermission = (typeof API_KEY_PERMISSIONS)[number];

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface ApiKeyRoute {
  method: Method;
  path: string;
  permission: ApiKeyPermission;
}

const r = (method: Method, path: string, permission: ApiKeyPermission): ApiKeyRoute => ({ method, path, permission });

/** Every route an API key may reach, and the permission it needs. */
export const API_KEY_ROUTES: readonly ApiKeyRoute[] = [
  // projects.routes.ts
  r('GET', '/api/v1/projects', 'projects:read'),
  r('POST', '/api/v1/projects', 'projects:write'),
  r('GET', '/api/v1/projects/:id', 'projects:read'),
  r('PATCH', '/api/v1/projects/:id', 'projects:write'),
  r('DELETE', '/api/v1/projects/:id', 'projects:delete'),
  r('GET', '/api/v1/projects/:id/stats', 'projects:read'),
  r('PUT', '/api/v1/projects/:id/auth-config', 'projects:write'),
  r('DELETE', '/api/v1/projects/:id/auth-config', 'projects:write'),
  // scans.routes.ts
  r('GET', '/api/v1/scans', 'scans:read'),
  r('POST', '/api/v1/scans', 'scans:write'),
  r('GET', '/api/v1/scans/:id', 'scans:read'),
  r('POST', '/api/v1/scans/:id/cancel', 'scans:write'),
  r('POST', '/api/v1/scans/:id/retry', 'scans:write'),
  r('GET', '/api/v1/scans/:id/findings', 'findings:read'),
  r('GET', '/api/v1/scans/:id/attestation', 'attestations:read'),
  r('GET', '/api/v1/scans/:id/dispositions', 'scans:read'),
  r('GET', '/api/v1/scans/:id/report', 'reports:read'),
  // findings.routes.ts
  r('GET', '/api/v1/findings', 'findings:read'),
  r('GET', '/api/v1/findings/stats', 'findings:read'),
  r('GET', '/api/v1/findings/top', 'findings:read'),
  r('GET', '/api/v1/findings/:id', 'findings:read'),
  r('GET', '/api/v1/findings/:id/patches', 'findings:read'),
  r('PATCH', '/api/v1/findings/:id', 'findings:write'),
  r('PATCH', '/api/v1/findings/:id/status', 'findings:write'),
  r('POST', '/api/v1/findings/bulk-status', 'findings:write'),
  // attestations.routes.ts
  r('GET', '/api/v1/attestations', 'attestations:read'),
  r('GET', '/api/v1/attestations/:id', 'attestations:read'),
  r('POST', '/api/v1/attestations', 'attestations:write'),
  r('POST', '/api/v1/attestations/:id/resign', 'attestations:write'),
  r('GET', '/api/v1/attestations/:id/verify', 'attestations:read'),
  r('GET', '/api/v1/attestations/:id/bundle', 'attestations:read'),
  // policies.routes.ts
  r('GET', '/api/v1/policies', 'policies:read'),
  r('GET', '/api/v1/policies/:id', 'policies:read'),
  r('POST', '/api/v1/policies', 'policies:write'),
  r('PATCH', '/api/v1/policies/:id', 'policies:write'),
  r('DELETE', '/api/v1/policies/:id', 'policies:delete'),
  // webhooks.routes.ts
  r('GET', '/api/v1/webhooks/events', 'webhooks:read'),
  r('GET', '/api/v1/webhooks', 'webhooks:read'),
  r('POST', '/api/v1/webhooks', 'webhooks:write'),
  r('GET', '/api/v1/webhooks/:id', 'webhooks:read'),
  r('PATCH', '/api/v1/webhooks/:id', 'webhooks:write'),
  r('DELETE', '/api/v1/webhooks/:id', 'webhooks:delete'),
  r('POST', '/api/v1/webhooks/:id/regenerate-secret', 'webhooks:write'),
  r('GET', '/api/v1/webhooks/:id/deliveries', 'webhooks:read'),
  r('POST', '/api/v1/webhooks/:id/deliveries/:deliveryId/retry', 'webhooks:write'),
  r('POST', '/api/v1/webhooks/:id/test', 'webhooks:write'),
  // reports.routes.ts (there is no reports:delete; deleting a report is a write)
  r('GET', '/api/v1/reports', 'reports:read'),
  r('GET', '/api/v1/reports/:id', 'reports:read'),
  r('POST', '/api/v1/reports', 'reports:write'),
  r('GET', '/api/v1/reports/:id/download', 'reports:read'),
  r('DELETE', '/api/v1/reports/:id', 'reports:write'),
  // badges.routes.ts (read only: no badges:write permission exists)
  r('GET', '/api/v1/badges', 'badges:read'),
  r('GET', '/api/v1/badges/:id', 'badges:read'),
  r('GET', '/api/v1/badges/:id/preview', 'badges:read'),
  // dashboard.routes.ts (the summary only: trend, scanners and activity stay refused)
  r('GET', '/api/v1/dashboard/summary', 'dashboard:read'),
];

function compile(path: string): RegExp {
  const body = path
    .split('/')
    .map((seg) => (seg.startsWith(':') ? '[^/]+' : seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
    .join('/');
  return new RegExp(`^${body}$`);
}

const COMPILED = API_KEY_ROUTES.map((route) => ({ ...route, re: compile(route.path) }));

/** The permission a route needs, or null when API keys may not reach it at all. */
export function requiredApiKeyPermission(method: string, url: string): ApiKeyPermission | null {
  const m = method.toUpperCase() === 'HEAD' ? 'GET' : method.toUpperCase();
  let path = url.split('?')[0]!.split('#')[0]!;
  if (path.length > 1 && path.endsWith('/')) path = path.slice(0, -1);
  const hit = COMPILED.find((route) => route.method === m && route.re.test(path));
  return hit ? hit.permission : null;
}

export type ApiKeyRouteDecision =
  | { allowed: true; permission: ApiKeyPermission }
  | { allowed: false; message: string };

export function apiKeyRouteDecision(
  scopes: readonly string[],
  method: string,
  url: string
): ApiKeyRouteDecision {
  const permission = requiredApiKeyPermission(method, url);
  if (permission === null) {
    return { allowed: false, message: 'This endpoint is not available to API keys' };
  }
  if (!scopes.includes(permission)) {
    return { allowed: false, message: `API key lacks the required permission: ${permission}` };
  }
  return { allowed: true, permission };
}
