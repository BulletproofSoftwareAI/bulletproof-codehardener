import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * `POST /attestations/:id/resign` (and the create path's "an unsigned
 * attestation already exists" branch, which calls the same function).
 *
 * Review note, 0.2.2: it signed whatever predicate was in the database. The
 * server's key therefore vouched for stored content it never checked, and
 * `GET /attestations/:id/verify` then reported it valid.
 *
 * `createScanAttestation` is NOT mocked: the predicate the controller derives
 * from the scan row is the thing compared and signed, so it is the real one.
 * Only the signer is replaced (it shells out to cosign before falling back),
 * and what it is handed is what these tests assert on.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

const mockSign = vi.fn();
vi.mock('../services/assurance/attestation.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../services/assurance/attestation.js')>()),
  signAttestation: (...args: unknown[]) => mockSign(...args),
}));

import { createAttestationFromScan, resignAttestationEndpoint } from './attestations.controller.js';
import { ConflictError, NotFoundError } from '../middleware/errorHandler.js';
import { PREDICATE_TYPE_V2 } from '../services/assurance/attestation.js';

type Query = { strings: string[]; values: unknown[] };
const sqlText = (q: Query) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const OWNER = '11111111-1111-1111-1111-111111111111';
const STRANGER = '22222222-2222-2222-2222-222222222222';

const SIGNED = { signature: 'c2ln', certificate: 'test-certificate', rekorLogId: '', algorithm: 'ed25519-local' };

function baseScan(): Record<string, unknown> {
  return {
    id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
    profile: 'standard', score: 800, quality_level: 'good',
    started_at: '2026-08-01T00:00:00.000Z', completed_at: '2026-08-01T00:01:00.000Z',
    duration: 60000,
    findings_count: { critical: 0, high: 1, medium: 2, low: 0, info: 0, total: 3 },
    scanners_executed: [
      {
        scanner: 'bandit', success: true, skipped: false, skipReason: null,
        findings: 4, duration: 1500, error: null,
        evidence: { filesAnalyzed: 12, coverageSource: 'scanner' },
      },
      {
        scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed',
        findings: 0, duration: 3, error: null, evidence: null,
      },
    ],
    llm_analysis_enabled: false,
  };
}

/** The mocked database: one scan, at most one attestation row, both OWNER's. */
let scan: Record<string, unknown>;
let attestationRow: Record<string, any> | null;
let inserts: Query[];
let updates: Query[];

function mockRes() {
  const res: Record<string, unknown> = {};
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn().mockReturnValue(res);
  return res as { status: ReturnType<typeof vi.fn>; json: ReturnType<typeof vi.fn> };
}

async function resign(userId = OWNER) {
  const res = mockRes();
  await resignAttestationEndpoint(
    { params: { id: attestationRow?.id ?? SCAN }, user: { id: userId } } as never,
    res as never,
  );
  return res;
}

/** The predicate handed to the signer, i.e. the statement that gets signed. */
const signedAttestation = () => mockSign.mock.calls[0][0] as Record<string, any>;

/**
 * An unsigned row exactly as the create path stores one when no signing method
 * is available: produced by running that path, not written by hand.
 */
async function storeUnsignedAttestation() {
  mockSign.mockResolvedValueOnce(null);
  await createAttestationFromScan({ body: { scanId: SCAN }, user: { id: OWNER } } as never, mockRes() as never);
  expect(inserts, 'the create path did not store an attestation').toHaveLength(1);
  const v = inserts[0].values;
  attestationRow = {
    id: v[0], scan_id: v[1], attestation_type: v[2], subject_name: v[3], subject_digest: v[4],
    predicate_type: v[5], attestation_json: JSON.parse(v[6] as string),
    signature: v[7], signature_algorithm: v[8], certificate: v[9], rekor_log_id: v[10],
    created_at: v[12], project_id: PROJECT, project_name: 'demo',
  };
  expect(attestationRow.signature).toBeNull();
  mockSign.mockClear();
  inserts = [];
}

beforeEach(async () => {
  vi.clearAllMocks();
  scan = baseScan();
  attestationRow = null;
  inserts = [];
  updates = [];
  mockSign.mockResolvedValue(SIGNED);
  dbExecute.mockImplementation((q: Query) => {
    const t = sqlText(q);
    const owned = q.values.includes(OWNER);
    if (t.includes('FROM scans s') && t.includes('as project_name')) {
      return Promise.resolve({ rows: owned && q.values.includes(SCAN) ? [scan] : [] });
    }
    if (t.includes('FROM attestations a')) {
      return Promise.resolve({ rows: owned && attestationRow ? [attestationRow] : [] });
    }
    if (t.includes('FROM attestations WHERE scan_id')) {
      return Promise.resolve({
        rows: attestationRow ? [{ id: attestationRow.id, signature: attestationRow.signature }] : [],
      });
    }
    if (t.includes('INSERT INTO attestations')) inserts.push(q);
    if (t.includes('UPDATE attestations')) updates.push(q);
    return Promise.resolve({ rows: [] });
  });
  await storeUnsignedAttestation();
});

describe('re-sign: a stored predicate that does not match the scan is not signed', () => {
  async function expectRefused(section: string) {
    const attempt = resign();
    await expect(attempt).rejects.toBeInstanceOf(ConflictError);
    await expect(attempt).rejects.toMatchObject({ statusCode: 409 });
    await expect(attempt).rejects.toThrow('does not match the scan');
    await expect(attempt).rejects.toThrow(section);
    expect(mockSign, 'the server signed a predicate that does not match the scan').not.toHaveBeenCalled();
    expect(updates, 'the attestation row was written').toHaveLength(0);
  }

  it('a predicate rewritten in the database (score and findings) is refused, and the row is not updated', async () => {
    attestationRow!.attestation_json.score = 1000;
    attestationRow!.attestation_json.qualityLevel = 'excellent';
    attestationRow!.attestation_json.findings = {
      total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    };
    await expectRefused('findings, qualityLevel, score');
  });

  it('a predicate that claims an analyzer ran which the scan recorded as skipped is refused', async () => {
    const analyzers = attestationRow!.attestation_json.analyzers;
    analyzers.executed.push({ ...analyzers.notExecuted.pop(), outcome: 'executed' });
    await expectRefused('analyzers');
  });

  it('a predicate with a rewritten coverage block is refused', async () => {
    attestationRow!.attestation_json.coverage = {
      ...attestationRow!.attestation_json.coverage, gapCount: 0, gaps: [], ceiling: null,
    };
    await expectRefused('coverage');
  });

  it('a scan whose stored results changed after the attestation was built is refused', async () => {
    scan.score = 640;
    scan.findings_count = { critical: 1, high: 1, medium: 2, low: 0, info: 0, total: 4 };
    await expectRefused('findings, score');
  });

  it('a predicate of an older version is refused: v2 is not minted or signed again', async () => {
    const { leftOut: _leftOut, ...v2 } = attestationRow!.attestation_json;
    attestationRow!.attestation_json = { ...v2, type: PREDICATE_TYPE_V2 };
    await expectRefused('leftOut, type');
  });

  it('a row with no readable predicate is refused', async () => {
    attestationRow!.attestation_json = null;
    await expectRefused('predicate');
  });

  it('a section the builder never emits is refused, not signed along with the rest', async () => {
    attestationRow!.attestation_json.sbom = { format: 'cyclonedx', componentCount: 0 };
    await expectRefused('sbom');
  });

  it('the create path refuses it too when it finds the unsigned attestation', async () => {
    attestationRow!.attestation_json.score = 1000;
    const attempt = createAttestationFromScan(
      { body: { scanId: SCAN }, user: { id: OWNER } } as never,
      mockRes() as never,
    );
    await expect(attempt).rejects.toBeInstanceOf(ConflictError);
    expect(mockSign).not.toHaveBeenCalled();
    expect(updates).toHaveLength(0);
    expect(inserts).toHaveLength(0);
  });

  it('an attestation of a scan that is no longer completed is refused', async () => {
    scan.status = 'running';
    await expect(resign()).rejects.toBeInstanceOf(ConflictError);
    expect(mockSign).not.toHaveBeenCalled();
    expect(updates).toHaveLength(0);
  });
});

describe('re-sign: a stored predicate that matches the scan is signed', () => {
  it('signs it under the same id and stores the signature with the signed predicate', async () => {
    const stored = structuredClone(attestationRow!.attestation_json);
    const res = await resign();

    expect(mockSign).toHaveBeenCalledTimes(1);
    const signed = signedAttestation();
    expect(signed.id).toBe(attestationRow!.id);
    expect(signed.scanId).toBe(SCAN);
    // Same claims as the stored predicate; only the read time is this build's.
    expect({ ...signed.predicate, consent: { ...signed.predicate.consent, observedAt: stored.consent.observedAt } })
      .toEqual(stored);

    expect(updates).toHaveLength(1);
    const text = sqlText(updates[0]);
    expect(text).toContain('signature IS NULL');
    // The row holds exactly what was signed.
    expect(updates[0].values).toContain(JSON.stringify(signed.predicate));
    expect(updates[0].values).toContain(signed.subject.digest.sha256);
    expect(updates[0].values).toContain(signed.timestamp);
    expect(updates[0].values).toContain(SIGNED.signature);

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json.mock.calls[0][0].data).toMatchObject({ id: attestationRow!.id, isSigned: true });
  });

  it('signs the values it derives, not the stored ones, for the fields it cannot compare', async () => {
    // Build-time observations are not compared (a worker-built predicate carries
    // its own clock readings), so a stored value there must never reach the signer.
    const p = attestationRow!.attestation_json;
    p.scanMetadata.startTime = '1999-01-01T00:00:00.000Z';
    p.scanMetadata.endTime = '1999-01-01T00:01:00.000Z';
    p.consent.observedAt = '1999-01-01T00:00:00.000Z';
    p.transport.apiKeyConfigured = !p.transport.apiKeyConfigured;
    attestationRow!.subject_digest = 'f'.repeat(64);
    attestationRow!.created_at = '1999-01-01T00:00:00.000Z';

    await resign();

    const signed = signedAttestation();
    expect(signed.predicate.scanMetadata.startTime).toBe('2026-08-01T00:00:00.000Z');
    expect(signed.predicate.scanMetadata.endTime).toBe('2026-08-01T00:01:00.000Z');
    expect(signed.predicate.consent.observedAt).not.toContain('1999');
    expect(signed.predicate.transport.apiKeyConfigured).toBe(!p.transport.apiKeyConfigured);
    expect(signed.subject.digest.sha256).not.toBe(attestationRow!.subject_digest);
    expect(signed.timestamp).not.toContain('1999');
    expect(updates[0].values).toContain(JSON.stringify(signed.predicate));
  });

  it('signs a predicate that carries the scan\'s own stored coverage assessment, as the scan worker builds it', async () => {
    const assessment = {
      evaluated: true, totalScanners: 2, executedCount: 1, notApplicableCount: 0, gapCount: 1,
      gaps: [{ scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' }],
      ceiling: 600, ceilingApplied: true, scoreBeforeCeiling: 930,
      explanation: 'the assessment the worker scored with',
    };
    scan.coverage_assessment = assessment;
    attestationRow!.attestation_json.coverage = structuredClone(assessment);

    await resign();

    expect(mockSign).toHaveBeenCalledTimes(1);
    expect(signedAttestation().predicate.coverage).toEqual(assessment);
    expect(updates).toHaveLength(1);
  });

  it('reports a failed signing and leaves the row as it was', async () => {
    mockSign.mockResolvedValue(null);
    const res = await resign();
    expect(res.json.mock.calls[0][0].data).toMatchObject({ isSigned: false });
    expect(updates).toHaveLength(0);
  });
});

describe('re-sign: ownership and the already-signed case are unchanged', () => {
  it('another user\'s attestation is not found, and nothing is signed or written', async () => {
    await expect(resign(STRANGER)).rejects.toBeInstanceOf(NotFoundError);
    expect(mockSign).not.toHaveBeenCalled();
    expect(updates).toHaveLength(0);
  });

  it('an attestation that is already signed is returned as it is', async () => {
    attestationRow!.signature = SIGNED.signature;
    attestationRow!.signature_algorithm = SIGNED.algorithm;
    // Even if its predicate no longer matches: the short-circuit comes first.
    attestationRow!.attestation_json.score = 1000;

    const res = await resign();

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json.mock.calls[0][0].data).toMatchObject({
      message: 'Attestation is already signed', isSigned: true,
    });
    expect(mockSign).not.toHaveBeenCalled();
    expect(updates).toHaveLength(0);
  });
});
