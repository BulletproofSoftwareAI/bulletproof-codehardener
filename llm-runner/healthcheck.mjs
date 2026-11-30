#!/usr/bin/env node
/**
 * llm-runner container health probe.
 *
 * `GET /health` on the bridge is authenticated like every other route (an anonymous
 * caller must not be able to tell which paths exist), so the probe presents the bearer
 * token the bridge itself wrote. The token is read and sent; it is never printed, and
 * on failure only a status code or an error code is written.
 *
 * Exit 0 = the bridge answered 200. Anything else = unhealthy.
 */
import { readFileSync } from 'node:fs';

const port = Number(process.env.CLAUDE_BRIDGE_PORT || 7010);
const tokenFile = process.env.CLAUDE_BRIDGE_TOKEN_FILE || '/run/claude-bridge/token';

let token;
try {
  token = readFileSync(tokenFile, 'utf8').trim();
} catch (e) {
  process.stderr.write(`llm-runner healthcheck: cannot read the bridge token file (${e.code || 'error'})\n`);
  process.exit(1);
}

try {
  const res = await fetch(`http://127.0.0.1:${port}/health`, {
    headers: { authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(4000),
  });
  if (res.status !== 200) {
    process.stderr.write(`llm-runner healthcheck: /health answered ${res.status}\n`);
    process.exit(1);
  }
  process.exit(0);
} catch (e) {
  process.stderr.write(`llm-runner healthcheck: ${e.cause?.code || e.name || 'request failed'}\n`);
  process.exit(1);
}
