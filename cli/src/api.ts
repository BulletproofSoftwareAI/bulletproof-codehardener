/**
 * HTTP client for Code Hardener API
 */

interface ApiOptions {
  url: string;
  apiKey?: string;
}

export async function apiRequest(
  method: string,
  path: string,
  opts: ApiOptions,
  body?: Record<string, unknown>
): Promise<unknown> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  if (opts.apiKey) {
    // The backend reads API keys from `Authorization: ApiKey <key>` only
    // (backend/src/middleware/auth.ts); `Bearer` is for JWTs, so a key sent as
    // Bearer was always rejected.
    headers['Authorization'] = `ApiKey ${opts.apiKey}`;
  } else {
    // Development header login: honoured only by a backend started with
    // CODEHARDENER_DEV_HEADER_AUTH=1 outside production. Pass --api-key (or set
    // CODEHARDENER_API_KEY) for any other backend.
    headers['X-User-Id'] = 'dev@codehardener.local';
  }

  const response = await fetch(`${opts.url}/api/v1${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`API error ${response.status}: ${text}`);
  }

  return response.json();
}

export function printJson(data: unknown): void {
  console.log(JSON.stringify(data, null, 2));
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '\x1b[31m',  // red
  high: '\x1b[33m',      // yellow
  medium: '\x1b[36m',    // cyan
  low: '\x1b[37m',       // white
  info: '\x1b[90m',      // gray
};
const RESET = '\x1b[0m';

export function colorSeverity(severity: string): string {
  return `${SEVERITY_COLORS[severity] || ''}${severity.toUpperCase()}${RESET}`;
}

/**
 * ─── REQ-SB-SEC-030 — THE TERMINAL IS A RENDERER, AND IT HAD NO ESCAPER ───────
 *
 * Acceptance for this row names six surfaces a hostile finding must not break out
 * of, and the CLI is the one where "breaking out" is most literal: the commands
 * above emit REAL ANSI control sequences (`SEVERITY_COLORS`, `RESET`, `scoreBar`'s
 * block characters) interleaved with server-supplied finding fields printed raw.
 * A `title` containing `\x1B[2J\x1B[H` therefore does not merely look wrong — it
 * clears the operator's scrollback mid-report, and an OSC sequence can retitle
 * their window. There is no markdown escaper here, no DOMPurify, no JSON encoder;
 * `console.log` writes the bytes to the tty exactly as received.
 *
 * WHY THIS EXISTS SEPARATELY FROM THE BACKEND STRIP. The backend now sanitizes at
 * the model-output boundary, so `llm-*` findings arrive clean. But this renderer
 * prints EVERY scanner's findings — ~70 of them, none of which pass through that
 * boundary — plus rows written before the boundary existed. The producer-side
 * strip is the right primary control and it does not cover this surface, so the
 * consumer keeps its own.
 *
 * DUPLICATED, DELIBERATELY. This is a near-copy of
 * `backend/src/services/scanners/sanitize-model-text.ts`. `cli/` is a separate npm
 * package with no dependency on `backend/` and adding one to share ~10 lines would
 * couple the CLI's build to the server's — a worse trade than the duplication.
 * KEEP THE TWO IN STEP: if a character class is added there, add it here.
 *
 * WHAT IS DIFFERENT FROM THE BACKEND COPY, and it matters: `\t` is NOT preserved.
 * A tab inside a value would disturb this renderer's two-space indentation, and
 * unlike the backend — whose consumers include markdown and PDF, where tabs are
 * meaningful — every consumer of this function is a single terminal line.
 *
 * ReDoS: as in the backend copy, every quantifier is over a single
 * non-overlapping character class with a constant bound, so each pass is O(n) with
 * no reachable backtracking.
 */
export function terminalSafe(value: unknown): string {
  if (value === null || value === undefined) return '';
  return String(value)
    // CSI (7-bit and 8-bit), with the payload — strip the introducer alone and
    // `[31m` survives as literal text in the operator's report.
    .replace(/(?:\x1B\[|\u009B)[0-9;:<=>?]{0,32}[\x20-\x2F]{0,8}[\x40-\x7E]?/g, '')
    // OSC (body class excludes its own terminators so it cannot run past them),
    // the two-byte escapes, and a dangling ESC.
    .replace(/\x1B\][^\x07\x1B]{0,512}(?:\x07|\x1B\\)?|\x1B[\x20-\x2F]{0,4}[\x30-\x7E]|\x1B/g, '')
    // Bare C0/C1, INCLUDING \t, \n and \r: a finding field is one line here, and
    // \r is a cursor-to-column-zero primitive that lets one finding erase the one
    // printed before it.
    .replace(/[\x00-\x1F\x7F-\x9F]/g, '')
    // Bidi overrides and zero-width characters — Trojan Source. Without these a
    // path renders in reversed order and the operator reads a filename that is not
    // the filename.
    .replace(/[\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g, '');
}

export function scoreBar(score: number): string {
  const width = 20;
  const filled = Math.round((score / 1000) * width);
  const empty = width - filled;
  const color = score >= 750 ? '\x1b[32m' : score >= 500 ? '\x1b[33m' : '\x1b[31m';
  return `${color}${'█'.repeat(filled)}${'░'.repeat(empty)}${RESET} ${score}/1000`;
}
