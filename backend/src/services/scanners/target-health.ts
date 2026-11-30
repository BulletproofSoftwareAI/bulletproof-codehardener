import http from 'node:http';
import https from 'node:https';
import { createLogger } from '../../utils/logger.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('target-health');

const DEFAULT_TIMEOUT_MS = 5000;

/**
 * Quick HTTP HEAD check to verify targetUrl is reachable before running DAST scanners.
 * Returns true if the target responds with 2xx or 3xx within the timeout.
 */
export async function checkTargetHealth(
  targetUrl: string,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<boolean> {
  try {
    const timeoutPromise = new Promise<never>((_, reject) => {
      setTimeout(() => reject(new Error('Health check timed out')), timeoutMs);
    });

    const fetchPromise = fetch(targetUrl, {
      method: 'HEAD',
      signal: AbortSignal.timeout(timeoutMs),
      redirect: 'manual', // Don't follow redirects, just check reachability
    });

    const response = await Promise.race([fetchPromise, timeoutPromise]);

    const reachable = response.status < 400;
    logger.info({ targetUrl, status: response.status, reachable }, 'Target health check');
    return reachable;
  } catch (error) {
    logger.warn({ targetUrl, error: (error as Error).message }, 'Target health check failed');
    return false;
  }
}

export interface TargetProbe {
  /** The target answered HTTP at all (any status, including 4xx and 5xx). */
  answered: boolean;
  status?: number;
  error?: string;
}

/**
 * Did the target answer HTTP? A DAST scanner can test a target that answers
 * 401, 404 or 500 (an API with auth, an app with no route at `/`); it can test
 * nothing at all against a closed port, a DNS failure or a timeout. This is the
 * gate the pipeline applies before the scanners whose only input is the target
 * URL (`checkTargetHealth` above is the stricter "healthy" view, status < 400).
 */
export async function probeTarget(targetUrl: string, timeoutMs: number = DEFAULT_TIMEOUT_MS): Promise<TargetProbe> {
  let url: URL;
  try { url = new URL(targetUrl); } catch { return { answered: false, error: 'invalid URL' }; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { answered: false, error: `unsupported scheme ${url.protocol}` };
  // Some servers drop HEAD; one GET before calling the target unreachable.
  const head = await requestOnce(url, 'HEAD', timeoutMs);
  const result = head.answered ? head : await requestOnce(url, 'GET', timeoutMs);
  logger.info({ targetUrl, ...result }, 'Target reachability probe');
  return result;
}

/**
 * One request with node:http(s), not `fetch`: undici's fetch refuses the WHATWG
 * "bad ports" (6000, 6665-6669, 5060/5061, 10080, ...) with "bad port", so a live
 * app on one of them was reported unreachable and every URL-only DAST scanner
 * was skipped. The status line is all that is read; the body is discarded.
 * TLS certificates are not verified here: the question is only whether the
 * target answers HTTP, and the probe sends nothing but the request line.
 */
function requestOnce(url: URL, method: 'HEAD' | 'GET', timeoutMs: number): Promise<TargetProbe> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: TargetProbe) => { if (!settled) { settled = true; clearTimeout(deadline); resolve(r); } };
    const mod = url.protocol === 'https:' ? https : http;
    const req = mod.request(url, {
      method,
      timeout: timeoutMs,
      headers: { 'user-agent': 'codehardener-reachability-probe' },
      ...(url.protocol === 'https:' ? { rejectUnauthorized: false } : {}),
    }, (res) => {
      done({ answered: true, status: res.statusCode ?? 0 });
      res.resume();
      req.destroy();
    });
    // Hard deadline for the whole attempt (connect + first response line).
    const deadline = setTimeout(() => { req.destroy(); done({ answered: false, error: 'timed out' }); }, timeoutMs);
    req.on('timeout', () => { req.destroy(); done({ answered: false, error: 'timed out' }); });
    req.on('error', (e: NodeJS.ErrnoException) => done({ answered: false, error: e.code ?? scrubDiagnostic(e.message) }));
    req.end();
  });
}
