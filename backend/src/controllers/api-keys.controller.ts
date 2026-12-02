import { Request, Response } from 'express';
import { z } from 'zod';
import { pool } from '../db/client.js';
import { issueApiKey } from '../services/api-key.js';
import { API_KEY_PERMISSIONS } from '../middleware/api-key-permissions.js';
import { createLogger } from '../utils/logger.js';
import { apiSuccess, apiError } from '../utils/apiResponse.js';

const logger = createLogger('api-keys-controller');

interface ApiKey {
  id: string;
  user_id: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  permissions: string[];
  is_active: boolean;
  last_used_at: Date | null;
  expires_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

// Available permissions: the one list the auth middleware enforces
// (middleware/api-key-permissions.ts maps each route to one of these).
const AVAILABLE_PERMISSIONS: readonly string[] = API_KEY_PERMISSIONS;

// Get available permissions
export async function getAvailablePermissions(_req: Request, res: Response) {
  return apiSuccess(res, { permissions: AVAILABLE_PERMISSIONS });
}

// List API keys
export async function listApiKeys(req: Request, res: Response) {
  const userId = req.user!.id;
  const querySchema = z.object({
    page: z.coerce.number().int().positive().default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    isActive: z.enum(['true', 'false']).optional(),
  }).passthrough();
  const { page, limit: rawLimit, isActive: isActiveStr } = querySchema.parse(req.query);
  const limit = Math.min(rawLimit, 100);
  const isActive = isActiveStr === 'true' ? true : isActiveStr === 'false' ? false : undefined;
  const offset = (page - 1) * limit;

  let whereClause = 'WHERE user_id = $1';
  const params: unknown[] = [userId];
  let paramIndex = 2;

  if (isActive !== undefined) {
    whereClause += ` AND is_active = $${paramIndex++}`;
    params.push(isActive);
  }

  const countResult = await pool.query<{ count: string }>(
    `SELECT COUNT(*) as count FROM api_keys ${whereClause}`,
    params
  );
  const total = parseInt(countResult.rows[0]?.count ?? '0', 10);

  const keysResult = await pool.query<ApiKey>(
    `SELECT * FROM api_keys ${whereClause}
     ORDER BY created_at DESC
     LIMIT $${paramIndex++} OFFSET $${paramIndex}`,
    [...params, limit, offset]
  );

  const keys = keysResult.rows.map((k) => ({
    id: k.id,
    name: k.name,
    keyPrefix: k.key_prefix,
    permissions: k.permissions,
    isActive: k.is_active,
    lastUsedAt: k.last_used_at?.toISOString() ?? null,
    expiresAt: k.expires_at?.toISOString() ?? null,
    createdAt: k.created_at.toISOString(),
  }));

  return apiSuccess(res, {
    data: keys,
    pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
  });
}

// Get single API key
export async function getApiKey(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);
  const userId = req.user!.id;

  const keyResult = await pool.query<ApiKey>(
    'SELECT * FROM api_keys WHERE id = $1 AND user_id = $2',
    [id, userId]
  );

  const k = keyResult.rows[0];
  if (!k) {
    return apiError(res, 'API key not found', 404);
  }

  return apiSuccess(res, {
    id: k.id,
    name: k.name,
    keyPrefix: k.key_prefix,
    permissions: k.permissions,
    isActive: k.is_active,
    lastUsedAt: k.last_used_at?.toISOString() ?? null,
    expiresAt: k.expires_at?.toISOString() ?? null,
    createdAt: k.created_at.toISOString(),
    updatedAt: k.updated_at.toISOString(),
  });
}

// Create API key
export async function createApiKey(req: Request, res: Response) {
  const userId = req.user!.id;
  const { name, permissions, expiresAt } = req.body;

  if (!name || !permissions || !Array.isArray(permissions) || permissions.length === 0) {
    return apiError(res, 'Name and permissions are required', 400);
  }

  // Validate permissions
  const invalidPermissions = permissions.filter((p: string) => !AVAILABLE_PERMISSIONS.includes(p));
  if (invalidPermissions.length > 0) {
    return apiError(res, `Invalid permissions: ${invalidPermissions.join(', ')}`, 400);
  }

  // Generate the key, its lookup prefix and its argon2id hash (services/api-key.ts,
  // the same definitions the auth middleware uses to find and verify it).
  const { key: fullKey, prefix: keyPrefix, hash: keyHash } = await issueApiKey();

  const result = await pool.query<ApiKey>(
    `INSERT INTO api_keys (user_id, name, key_prefix, key_hash, permissions, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING *`,
    [
      userId,
      name,
      keyPrefix,
      keyHash,
      // api_keys.permissions is JSONB. A JS array is sent by node-postgres as a
      // PostgreSQL array literal ('{"scans:read"}'), which is not JSON, so every
      // create failed with "invalid input syntax for type json" (HTTP 500).
      JSON.stringify(permissions),
      expiresAt ? new Date(expiresAt) : null,
    ]
  );

  // The stored row: metadata only (the key itself exists only in fullKey and is never logged).
  const created = result.rows[0];
  if (!created) {
    return apiError(res, 'Failed to create API key', 500);
  }

  logger.info({ keyRecordId: created.id, userId }, 'API key created');

  // Return the full key - this is the only time it will be shown
  return apiSuccess(res, {
    id: created.id,
    name: created.name,
    key: fullKey,
    keyPrefix: created.key_prefix,
    permissions: created.permissions,
    expiresAt: created.expires_at?.toISOString() ?? null,
    createdAt: created.created_at.toISOString(),
  }, 201);
}

// Update API key
export async function updateApiKey(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);
  const userId = req.user!.id;
  const { name, permissions, isActive } = req.body;

  // Verify ownership
  const existingResult = await pool.query(
    'SELECT id FROM api_keys WHERE id = $1 AND user_id = $2',
    [id, userId]
  );

  if (existingResult.rows.length === 0) {
    return apiError(res, 'API key not found', 404);
  }

  // Validate permissions if provided
  if (permissions) {
    const invalidPermissions = permissions.filter((p: string) => !AVAILABLE_PERMISSIONS.includes(p));
    if (invalidPermissions.length > 0) {
      return apiError(res, `Invalid permissions: ${invalidPermissions.join(', ')}`, 400);
    }
  }

  const updates: string[] = [];
  const values: unknown[] = [];
  let paramIndex = 1;

  if (name !== undefined) {
    updates.push(`name = $${paramIndex++}`);
    values.push(name);
  }
  if (permissions !== undefined) {
    updates.push(`permissions = $${paramIndex++}`);
    values.push(JSON.stringify(permissions)); // JSONB: see createApiKey
  }
  if (isActive !== undefined) {
    updates.push(`is_active = $${paramIndex++}`);
    values.push(isActive);
  }

  if (updates.length === 0) {
    return apiError(res, 'No fields to update', 400);
  }

  updates.push(`updated_at = NOW()`);
  values.push(id);

  const result = await pool.query<ApiKey>(
    `UPDATE api_keys SET ${updates.join(', ')} WHERE id = $${paramIndex} RETURNING *`,
    values
  );

  const apiKey = result.rows[0];
  logger.info({ keyRecordId: id, userId }, 'API key updated');

  return apiSuccess(res, {
    id: apiKey!.id,
    name: apiKey!.name,
    permissions: apiKey!.permissions,
    isActive: apiKey!.is_active,
    updatedAt: apiKey!.updated_at.toISOString(),
  });
}

// Delete API key
export async function deleteApiKey(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);
  const userId = req.user!.id;

  const existingResult = await pool.query(
    'SELECT id FROM api_keys WHERE id = $1 AND user_id = $2',
    [id, userId]
  );

  if (existingResult.rows.length === 0) {
    return apiError(res, 'API key not found', 404);
  }

  await pool.query('DELETE FROM api_keys WHERE id = $1', [id]);

  logger.info({ keyRecordId: id, userId }, 'API key deleted');

  return apiSuccess(res, { message: 'API key deleted successfully' });
}

// Regenerate API key
export async function regenerateApiKey(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);
  const userId = req.user!.id;

  // Verify ownership
  const existingResult = await pool.query<ApiKey>(
    'SELECT * FROM api_keys WHERE id = $1 AND user_id = $2',
    [id, userId]
  );

  if (existingResult.rows.length === 0) {
    return apiError(res, 'API key not found', 404);
  }

  // Generate the new key exactly as createApiKey does (services/api-key.ts).
  const { key: fullKey, prefix: keyPrefix, hash: keyHash } = await issueApiKey();

  const result = await pool.query<ApiKey>(
    `UPDATE api_keys
     SET key_prefix = $1, key_hash = $2, updated_at = NOW()
     WHERE id = $3
     RETURNING *`,
    [keyPrefix, keyHash, id]
  );

  const apiKey = result.rows[0];

  logger.info({ keyRecordId: id, userId }, 'API key regenerated');

  return apiSuccess(res, {
    id: apiKey!.id,
    name: apiKey!.name,
    key: fullKey,
    keyPrefix: apiKey!.key_prefix,
    permissions: apiKey!.permissions,
    updatedAt: apiKey!.updated_at.toISOString(),
  });
}
