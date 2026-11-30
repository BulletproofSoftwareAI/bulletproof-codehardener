import { describe, it, expect, vi } from 'vitest';

/**
 * REQ-SB-SEC-028 — THE RETAINED-RAW-OUTPUT LIMB (BRD-scanner-blindness.md:614).
 *
 * #57 scrubbed `error` and `skipHint` and left `rawOutput` open: for most scanners
 * it IS the raw tool stdout or stderr, the n8n executor returns it, and
 * `defectdojo/import.ts` uploads it to DefectDojo's native parsers. It is now
 * scrubbed where it enters the result (`pipeline.ts` `withScrubbedRawOutput`),
 * which both transports pass through, and the scrub keeps JSON valid because those
 * parsers read it.
 *
 * Also here: `failedScannerResult`, the result of a scanner that THROWS, whose
 * `error` was `redactSecrets(message)` — which keeps an execFile "Command failed:
 * <argv>" line and the ordinary password on it.
 *
 * SYNTHETIC values, marked as such: the ZAP-style login value round 9 used, and a
 * URL with userinfo.
 */

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
  logger: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
}));
vi.mock('../../db/client.js', () => ({ db: { execute: vi.fn().mockResolvedValue({ rows: [] }) } }));

/** An ordinary password shape no redaction rule knows: only an argv DROP removes it. */
const ORDINARY_PASSWORD = 'plainEXAMPLEpass9';
const USERINFO_URL = 'https://user:secret@host';
/** What zap.ts puts on the command line for an authenticated scan, as execFile quotes it back. */
const ZAP_ARGV_LINE = 'Command failed: /zap/zap.sh -cmd -quickurl https://host/ '
  + `-config formhandler.fields.field(1).value="${ORDINARY_PASSWORD}"`;

function expectNoCredential(text: string | undefined): void {
  expect(text).toBeDefined();
  expect(text).not.toContain(ORDINARY_PASSWORD);
  expect(text).not.toContain('user:secret@');
}

describe('scrubRawOutput — credentials out, structure kept', () => {
  it('a JSON report keeps valid JSON and its shape, with the credentials gone', async () => {
    const { scrubRawOutput } = await import('./scrub-diagnostic.js');
    const report = JSON.stringify({
      site: [{ '@name': `${USERINFO_URL}/app`, alerts: [{ pluginid: '10021', name: 'X-Content-Type-Options', instances: [{ uri: `${USERINFO_URL}/app/login` }] }] }],
      log: `${ZAP_ARGV_LINE}\nZAP exited 1`,
      count: 1,
    }, null, 2);
    expect(report, 'the fixture lost the planted values — the arm would be vacuous').toContain(ORDINARY_PASSWORD);

    const out = scrubRawOutput(report);

    expectNoCredential(out);
    const parsed = JSON.parse(out);
    expect(parsed.site[0].alerts[0].pluginid).toBe('10021');
    expect(parsed.site[0].alerts[0].instances[0].uri).toBe('https://[REDACTED]@host/app/login');
    expect(parsed.count).toBe(1);
    expect(parsed.log).toContain('[argv dropped');
  });

  it('a clean report is returned byte for byte (the non-vacuity gate matches exact frames)', async () => {
    const { scrubRawOutput } = await import('./scrub-diagnostic.js');
    const clean = JSON.stringify({ Results: [{ Target: 'package-lock.json', Vulnerabilities: [] }] }, null, 2);
    expect(scrubRawOutput(clean)).toBe(clean);
    for (const frame of ['[]', '{}', '[{}]']) expect(scrubRawOutput(frame)).toBe(frame);
  });

  it('trivy/grype `\\n---\\n`-joined reports and nuclei JSONL stay parseable part by part', async () => {
    const { scrubRawOutput } = await import('./scrub-diagnostic.js');
    const joined = [JSON.stringify({ ArtifactName: USERINFO_URL }), JSON.stringify({ ArtifactName: 'img:1' })].join('\n---\n');
    const jsonl = [JSON.stringify({ host: USERINFO_URL, 'matched-at': `${USERINFO_URL}/x` }), JSON.stringify({ host: 'h' })].join('\n');

    const parts = scrubRawOutput(joined).split('\n---\n');
    const lines = scrubRawOutput(jsonl).split('\n');

    expect(parts).toHaveLength(2);
    expect(lines).toHaveLength(2);
    for (const p of [...parts, ...lines]) expectNoCredential(p);
    expect(parts.map((p) => JSON.parse(p).ArtifactName)).toEqual(['https://[REDACTED]@host', 'img:1']);
    expect(lines.map((l) => JSON.parse(l).host)).toEqual(['https://[REDACTED]@host', 'h']);
  });

  it('plain stderr kept as rawOutput loses the argv line and the URL userinfo', async () => {
    const { scrubRawOutput } = await import('./scrub-diagnostic.js');
    const out = scrubRawOutput(`${ZAP_ARGV_LINE}\nConnection refused: ${USERINFO_URL}/`);
    expectNoCredential(out);
    expect(out).toContain('Connection refused: https://[REDACTED]@host/');
  });

  it('an oversized string value is replaced by a marker and the document stays valid', async () => {
    const { scrubRawOutput, SANITIZE_LIMIT } = await import('./scrub-diagnostic.js');
    const out = scrubRawOutput(JSON.stringify({ big: `${USERINFO_URL} ${'x'.repeat(SANITIZE_LIMIT)}`, keep: 'ok' }));
    expectNoCredential(out);
    const parsed = JSON.parse(out);
    expect(parsed.big).toMatch(/^\[DROPPED: \d+ chars exceeds/);
    expect(parsed.keep).toBe('ok');
  });
});

describe('the pipeline gate — rawOutput as the scan stores, uploads and returns it', () => {
  it('runScannerAsPipelineDoes scrubs a scanner\'s rawOutput (the gate runOneScanner shares)', async () => {
    const { runScannerAsPipelineDoes } = await import('./pipeline.js');
    const raw = JSON.stringify({ site: [{ '@name': `${USERINFO_URL}/` }], stderr: ZAP_ARGV_LINE });

    const r = await runScannerAsPipelineDoes('s', 'zap', async () => ({
      scanner: 'zap', success: true, findings: [], duration: 1, rawOutput: raw,
    }));

    expect(raw, 'the fixture lost the planted values — the arm would be vacuous').toContain(ORDINARY_PASSWORD);
    expectNoCredential(r.rawOutput);
    // Still the JSON DefectDojo's native ZAP parser reads.
    expect(JSON.parse(r.rawOutput as string).site[0]['@name']).toBe('https://[REDACTED]@host/');
  });

  it('a scanner that THROWS an exec rejection does not record the argv it carries', async () => {
    const { runScannerAsPipelineDoes } = await import('./pipeline.js');
    const r = await runScannerAsPipelineDoes('s', 'zap', async () => {
      throw new Error(`${ZAP_ARGV_LINE}\nzap.sh: connection timed out`);
    });

    expect(r.success).toBe(false);
    expectNoCredential(r.error);
    expect(r.error).toContain('[argv dropped');
    expect(r.error).toContain('connection timed out');
  });
});

describe('toolDidNotRun — the first stderr line is scrubbed where it is picked', () => {
  it('a tool that printed no report does not quote a credentialed URL from its stderr', async () => {
    const { toolDidNotRun } = await import('./tool-did-not-run.js');
    const r = toolDidNotRun('pmd', 0, { stdout: '', stderr: `fetch ${USERINFO_URL}/rules.xml failed\n`, notStarted: null, status: 1 },
      { tool: 'PMD', notChecked: 'the Java files were' });
    expectNoCredential(r.error);
    expect(r.error).toContain('https://[REDACTED]@host/rules.xml');
  });
});
