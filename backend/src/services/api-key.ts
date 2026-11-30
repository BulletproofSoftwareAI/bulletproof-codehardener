/**
 * API keys: the one definition of a key's format, its lookup prefix and its hash.
 *
 * Issuing (controllers/api-keys.controller.ts: create and regenerate) and
 * authenticating (middleware/auth.ts) both go through this module, so the prefix
 * that is stored and the prefix that is looked up cannot drift apart again (they
 * were 10 and 8 characters, and no key ever matched), and the hash that is stored
 * is the hash that is verified (keys were hashed with argon2id and compared with
 * bcrypt).
 */
import crypto from 'node:crypto';
import * as argon2 from 'argon2';

/**
 * Characters of a key stored in api_keys.key_prefix and used to find its row:
 * `ah_` plus the first 7 hex characters of the key id. Equal to the column width
 * (postgres/init.sql: key_prefix VARCHAR(10)). Not unique: several rows can share
 * a prefix, and every one of them is verified.
 */
export const API_KEY_PREFIX_LENGTH = 10;

/** The lookup prefix of a presented or issued key. */
export function apiKeyPrefix(key: string): string {
  return key.slice(0, API_KEY_PREFIX_LENGTH);
}

const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536,
  timeCost: 3,
  parallelism: 4,
} as const;

export interface IssuedApiKey {
  /** The full key, shown to the user once. */
  key: string;
  /** What api_keys.key_prefix stores. */
  prefix: string;
  /** What api_keys.key_hash stores (argon2id, PHC string). */
  hash: string;
}

/** A new key: format `ah_<8 hex key id>_<48 hex secret>`, its prefix and its argon2id hash. */
export async function issueApiKey(): Promise<IssuedApiKey> {
  const keyId = crypto.randomBytes(4).toString('hex');
  const secret = crypto.randomBytes(24).toString('hex');
  const key = `ah_${keyId}_${secret}`;
  const hash = await argon2.hash(key, ARGON2_OPTIONS);
  return { key, prefix: apiKeyPrefix(key), hash };
}

/**
 * Whether `key` matches the stored hash. Only an argon2 hash can match: a row
 * holding anything else (a bcrypt hash, an empty or malformed value) is a
 * non-match, never an exception, so it cannot turn a request into a 500 or stop
 * the other candidates for the same prefix from being checked. Nothing is logged.
 */
export async function verifyApiKey(key: string, storedHash: string): Promise<boolean> {
  try {
    return await argon2.verify(storedHash, key);
  } catch {
    return false;
  }
}
