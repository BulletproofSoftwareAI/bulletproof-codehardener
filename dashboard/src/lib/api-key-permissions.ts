/**
 * The permissions an API key can be created with. The SAME names, in the same
 * order, as API_KEY_PERMISSIONS in backend/src/middleware/api-key-permissions.ts,
 * which decides what a key may reach (dashboard/tests/api-keys-client.test.ts
 * fails if the two lists differ).
 */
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

/** Preselected in the create form: start a scan and read its results. */
export const DEFAULT_API_KEY_PERMISSIONS: readonly string[] = [
  'projects:read',
  'scans:read',
  'scans:write',
  'findings:read',
];
