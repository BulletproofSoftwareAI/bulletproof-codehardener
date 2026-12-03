import { describe, it, expect, vi, afterEach } from 'vitest';

/**
 * Gate (e) round 9 (MEDIUM, both models) — `POST /internal/scanners/execute`
 * SCRUBS `error` AT ITS OWN BOUNDARY.
 *
 * run-tool.ts's `briefly()` covers every `error` that `runTool` builds, but a
 * scanner's own catch block can build one without it: sqlmap.ts returns
 * `error.message` from a rejected shell exec, which reads
 * "Command failed: <cmd>" — and that command carries the DAST login it put in
 * `--data`. This route returned `result.error` verbatim, and n8n stores response
 * bodies in its own execution store. Drives the REAL handler off the router stack;
 * only the scanner is a stand-in, registered in the real SCANNER_MAP.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
vi.mock('../db/client.js', () => ({ db: { execute: vi.fn().mockResolvedValue({ rows: [] }) } }));

/** Synthetic fixture, marked as one; an ordinary shape no redaction rule knows. */
const ORDINARY_PASSWORD = 'plainEXAMPLEpass9';
const STUB = '__round9_catch_block_scanner';

function mockRes() {
  const res: any = {};
  res.status = vi.fn(() => res);
  res.json = vi.fn(() => res);
  return res;
}

async function executeHandler() {
  const { n8nHooksRoutes } = await import('./n8n-hooks.routes.js');
  const layer = (n8nHooksRoutes as any).stack.find(
    (l: any) => l.route?.path === '/scanners/execute' && l.route.methods.post,
  );
  return layer.route.stack[layer.route.stack.length - 1].handle;
}

describe('POST /internal/scanners/execute — `error` is scrubbed at the route boundary', () => {
  afterEach(async () => {
    const { SCANNER_MAP } = await import('../services/scanners/pipeline.js');
    delete (SCANNER_MAP as Record<string, unknown>)[STUB];
  });

  it('a catch-block exec rejection does not return the argv it carries', async () => {
    const { SCANNER_MAP } = await import('../services/scanners/pipeline.js');
    const raw = `Command failed: sqlmap -u "http://t/login" --data="user=admin&pwd=${ORDINARY_PASSWORD}" --batch\n`
      + 'sqlmap: connection timed out';
    (SCANNER_MAP as Record<string, unknown>)[STUB] = async () => ({
      scanner: STUB, success: false, findings: [], duration: 1, error: raw,
    });

    const handler = await executeHandler();
    const res = mockRes();
    await handler({ body: { scanId: 's', projectId: 'p', userId: 'u', scanner: STUB } } as any, res);

    const body = res.json.mock.calls[0][0];
    expect(body.success, 'the stub did not run — the arm would be vacuous').toBe(false);
    expect(JSON.stringify(body)).not.toContain(ORDINARY_PASSWORD);
    expect(body.error).toContain('[argv dropped');
    expect(body.error).toContain('connection timed out');
  });

  it('rawOutput is returned scrubbed, and a JSON report stays JSON', async () => {
    // The retained-raw-output limb of BRD:614. `...result` carries rawOutput into the
    // answer n8n stores; the executor's gate (pipeline.ts withScrubbedRawOutput) scrubs it.
    const { SCANNER_MAP } = await import('../services/scanners/pipeline.js');
    const raw = JSON.stringify({
      site: [{ '@name': 'https://user:secret@host/' }],
      stderr: `Command failed: /zap/zap.sh -config formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`,
    });
    (SCANNER_MAP as Record<string, unknown>)[STUB] = async () => ({
      scanner: STUB, success: true, findings: [], duration: 1, rawOutput: raw,
    });

    const handler = await executeHandler();
    const res = mockRes();
    await handler({ body: { scanId: 's', projectId: 'p', userId: 'u', scanner: STUB } } as any, res);

    const body = res.json.mock.calls[0][0];
    expect(raw, 'the fixture lost the planted values — the arm would be vacuous').toContain(ORDINARY_PASSWORD);
    expect(body.rawOutput).not.toContain(ORDINARY_PASSWORD);
    expect(body.rawOutput).not.toContain('user:secret@');
    expect(JSON.parse(body.rawOutput).site[0]['@name']).toBe('https://[REDACTED]@host/');
  });

  it('a successful scanner still returns error: undefined, not a string', async () => {
    const { SCANNER_MAP } = await import('../services/scanners/pipeline.js');
    (SCANNER_MAP as Record<string, unknown>)[STUB] = async () => ({
      scanner: STUB, success: true, findings: [], duration: 1,
    });

    const handler = await executeHandler();
    const res = mockRes();
    await handler({ body: { scanId: 's', projectId: 'p', userId: 'u', scanner: STUB } } as any, res);

    expect(res.json.mock.calls[0][0].error).toBeUndefined();
  });
});

describe('POST /internal/scanners/execute — only registered scanners run', () => {
  // CodeQL js/unvalidated-dynamic-method-call. `SCANNER_MAP[scanner]` also
  // answered for names every object inherits, so `constructor` called Object()
  // as if it were a scanner instead of being refused as unknown.
  it.each(['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'])('refuses the inherited name %s as unknown', async (name) => {
    const handler = await executeHandler();
    const res = mockRes();
    await handler({ body: { scanId: 's', projectId: 'p', userId: 'u', scanner: name } } as any, res);
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].error).toBe(`Unknown scanner: ${name}`);
  });

  it('refuses a scanner name that is not a string', async () => {
    const handler = await executeHandler();
    const res = mockRes();
    await handler({ body: { scanId: 's', projectId: 'p', userId: 'u', scanner: ['gitleaks'] } } as any, res);
    expect(res.status).toHaveBeenCalledWith(400);
  });
});
