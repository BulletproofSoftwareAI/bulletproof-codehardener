import rateLimit from 'express-rate-limit';
import { env } from '../config/env.js';
import { sendError } from '../utils/apiResponse.js';

/**
 * The only client addresses the general limiter exempts: this host's own
 * loopback (health checks and tooling inside the container). Exact matches.
 *
 * This used to exempt any address CONTAINING "172." or "192.168." — so
 * 10.172.0.9, 203.0.172.5 and ::ffff:203.0.172.5 were exempt, and so was every
 * client that reaches the backend through the compose network or Docker's port
 * publishing (whose peer address is a 172.x / 192.168.x gateway): in the shipped
 * topology that was nearly every request.
 */
export const RATE_LIMIT_EXEMPT_ADDRESSES: ReadonlySet<string> = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

const HEALTH_PATHS: ReadonlySet<string> = new Set(['/health', '/live', '/ready']);

export function rateLimitExempt(path: string, ip: string | undefined): boolean {
  if (HEALTH_PATHS.has(path)) return true;
  return ip !== undefined && RATE_LIMIT_EXEMPT_ADDRESSES.has(ip);
}

export const rateLimiter = rateLimit({
  windowMs: env.RATE_LIMIT_WINDOW_MS,
  max: env.RATE_LIMIT_MAX_REQUESTS,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    sendError(
      res,
      'RATE_LIMIT_EXCEEDED',
      'Too many requests, please try again later',
      429
    );
  },
  // req.ip is the client as Express's `trust proxy` setting resolves it
  // (TRUST_PROXY, config/trust-proxy.ts): the TCP peer unless a trusted proxy
  // stands in front. Failed API-key attempts (one argon2 verification per key
  // row sharing the presented prefix) are counted here like every other request.
  skip: (req) => rateLimitExempt(req.path, req.ip ?? req.socket?.remoteAddress),
});

// Stricter rate limit for auth endpoints
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 attempts per window
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    sendError(
      res,
      'RATE_LIMIT_EXCEEDED',
      'Too many authentication attempts, please try again later',
      429
    );
  },
});

// Rate limit for scan endpoints
export const scanRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10, // 10 scans per minute
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    sendError(
      res,
      'RATE_LIMIT_EXCEEDED',
      'Too many scan requests, please try again later',
      429
    );
  },
});

// Rate limit for prompt analysis endpoints (SEC-021: 100/hour/user)
export const promptRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 100, // 100 requests per hour
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    sendError(
      res,
      'RATE_LIMIT_EXCEEDED',
      'Too many prompt analysis requests, please try again later',
      429
    );
  },
});

// Rate limit for test generation endpoints (SEC-022: 20/hour per user)
export const testGeneratorRateLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 20, // 20 test case generations per hour
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, res) => {
    sendError(
      res,
      'RATE_LIMIT_EXCEEDED',
      'Too many test generation requests, please try again later (20/hour limit)',
      429
    );
  },
});
