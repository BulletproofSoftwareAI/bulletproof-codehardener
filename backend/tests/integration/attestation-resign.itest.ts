/**
 * `POST /attestations/:id/resign` against real PostgreSQL, with the real signer.
 *
 * ── The defect this file reproduces (review note, 0.2.2) ────────────────────
 * Re-sign rebuilt the attestation from the stored row and signed it: the
 * server's key vouched for whatever predicate was in the database, and
 * `GET /attestations/:id/verify` then reported it valid. It now builds the
 * attestation again from the scan's stored data, refuses when the stored
 * predicate says something else, and signs and stores the built one.
 *
 * ── Why here and not only in the unit suite ─────────────────────────────────
 * The unit suite mocks `db/client.js` and the signer. Three things only the
 * real database and the real key can show: the UPDATE that stores the signed
 * statement runs on the real schema; what was signed still verifies after the
 * JSONB and `timestamptz` round trip; and a predicate built the way the scan
 * worker builds one (its own clock readings, the coverage assessment it scored
 * with) is recognised as matching the scan it was stored beside.
 *
 * The unsigned rows are made with the worker's own calls, in the worker's order
 * (`scan.queue.ts`, "Create and store attestation"), not written by hand.
 */
import { describe, it, expect, beforeAll, afterAll, inject, vi } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  connectAttestationSut,
  createUser,
  createProject,
  uniqueEmail,
  sql,
  type AttestationSut,
} from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

// This server's signing key directory: empty, so the first signature creates the
// key. Set before `connectAttestationSut` imports attestation.ts, which reads it then.
process.env['SIGNING_KEYS_DIR'] = mkdtempSync(join(tmpdir(), 'attestation-resign-itest-keys-'));

const FINDINGS = { critical: 0, high: 1, medium: 2, low: 0, info: 0, total: 3 };
const SCANNERS_EXECUTED = [
  {
    scanner: 'bandit', success: true, skipped: false, skipReason: null,
    findings: 3, duration: 1500, error: null,
    evidence: { filesAnalyzed: 12, coverageSource: 'scanner' },
  },
  {
    scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed',
    findings: 0, duration: 3, error: null, evidence: null,
  },
];
const PROJECT_NAME = 'attestation-resign';

describe.skipIf(!pgFresh)(
  `re-sign derives the attestation from the scan, against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let sut: AttestationSut;
    let controller: typeof import('../../src/controllers/attestations.controller.js');
    let errors: typeof import('../../src/middleware/errorHandler.js');
    let qualityScore: typeof import('../../src/services/assurance/quality-score.js');
    let coverage: typeof import('../../src/services/assurance/scan-coverage.js');
    let consentGate: typeof import('../../src/services/consent/consent-gate.js');
    let ownerId: string;
    let strangerId: string;
    let projectId: string;

    beforeAll(async () => {
      sut = await connectAttestationSut(pgFresh as string);
      [controller, errors, qualityScore, coverage, consentGate] = await Promise.all([
        import('../../src/controllers/attestations.controller.js'),
        import('../../src/middleware/errorHandler.js'),
        import('../../src/services/assurance/quality-score.js'),
        import('../../src/services/assurance/scan-coverage.js'),
        import('../../src/services/consent/consent-gate.js'),
      ]);
      ownerId = await createUser(sut as never, uniqueEmail('resign-owner'));
      strangerId = await createUser(sut as never, uniqueEmail('resign-stranger'));
      projectId = await createProject(sut as never, ownerId, { name: PROJECT_NAME });
    });

    afterAll(async () => {
      await sut?.close();
    });

    /**
     * A completed scan and its UNSIGNED attestation, stored as the scan worker
     * stores them when it has no signing method: the scan row first, then the
     * attestation from the same in-memory values.
     */
    async function workerStoresUnsigned() {
      const scored = qualityScore.calculateQualityScore(FINDINGS, undefined, SCANNERS_EXECUTED);
      const duration = 60_000;
      const scan = await sut.db.execute(sql`
        INSERT INTO scans (project_id, status, profile, score, quality_level, findings_count,
                           scanners_executed, coverage_assessment, duration, started_at, completed_at)
        VALUES (${projectId}, 'completed', 'standard', ${scored.score}, ${scored.qualityLevel},
                ${JSON.stringify({ ...FINDINGS, raw: FINDINGS })}::jsonb,
                ${JSON.stringify(SCANNERS_EXECUTED)}::jsonb, ${JSON.stringify(scored.coverage)}::jsonb,
                ${duration}, NOW() - INTERVAL '5 minutes', NOW() - INTERVAL '4 minutes')
        RETURNING id
      `);
      const scanId = (scan.rows[0] as { id: string }).id;

      const projectRow = (await sut.db.execute(sql`
        SELECT p.name, ${consentGate.CONSENT_SELECT} FROM projects p WHERE p.id = ${projectId}
      `)).rows[0] as Record<string, unknown>;
      const analyzers = coverage.toAttestedAnalyzers(SCANNERS_EXECUTED);
      const attestation = await sut.attestation.createScanAttestation(scanId, projectId, PROJECT_NAME, {
        profile: 'standard',
        analyzers,
        coverage: coverage.toAttestedCoverage(scored.coverage),
        transport: coverage.summarizeLlmTransport(analyzers, { bridgeUrlConfigured: false, apiKeyConfigured: false }),
        consent: consentGate.toAttestedConsent(consentGate.classifyConsentRow(projectRow), new Date().toISOString()),
        // The worker's own clock, not the scan row's started_at/completed_at.
        startTime: new Date(Date.now() - duration),
        endTime: new Date(),
        duration,
        findings: FINDINGS,
        score: scored.score,
        qualityLevel: scored.qualityLevel,
        leftOut: sut.attestedLeftOut.toAttestedLeftOut(
          SCANNERS_EXECUTED,
          await sut.attestedLeftOut.readDefaultExclusionDismissals(scanId),
        ),
      });
      await sut.attestation.storeAttestation(attestation);
      return { scanId, attestation };
    }

    function mockRes() {
      const res: Record<string, unknown> = {};
      res.status = vi.fn().mockReturnValue(res);
      res.json = vi.fn().mockReturnValue(res);
      return res as { status: ReturnType<typeof vi.fn>; json: ReturnType<typeof vi.fn> };
    }

    async function call(
      handler: (req: never, res: never) => Promise<unknown>,
      id: string,
      userId = ownerId,
    ): Promise<Record<string, any>> {
      const res = mockRes();
      await handler({ params: { id }, user: { id: userId } } as never, res as never);
      return res.json.mock.calls[0][0].data;
    }

    const readRow = async (id: string) => (await sut.db.execute(sql`
      SELECT a.*, s.completed_at AS scan_completed_at FROM attestations a JOIN scans s ON s.id = a.scan_id WHERE a.id = ${id}
    `)).rows[0] as Record<string, any>;

    it('signs a worker-built unsigned attestation that matches its scan, and it then verifies', async () => {
      const { attestation } = await workerStoresUnsigned();

      expect(await call(controller.verifyAttestationEndpoint, attestation.id)).toMatchObject({ valid: false, unsigned: true });

      const resigned = await call(controller.resignAttestationEndpoint, attestation.id);
      expect(resigned).toMatchObject({ id: attestation.id, isSigned: true, signatureAlgorithm: 'ed25519-local' });

      const row = await readRow(attestation.id);
      expect(row.signature).toBeTruthy();
      // The stored predicate is the one the server built: the scan row's end time,
      // not the worker's clock reading, and the same coverage the worker attested.
      expect(row.attestation_json.scanMetadata.endTime).toBe(new Date(row.scan_completed_at).toISOString());
      expect(row.attestation_json.scanMetadata.endTime).not.toBe(attestation.predicate.scanMetadata.endTime);
      expect(row.attestation_json.coverage).toEqual((attestation.predicate as { coverage?: unknown }).coverage);
      expect(row.attestation_json.score).toBe(attestation.predicate.score);

      expect(await call(controller.verifyAttestationEndpoint, attestation.id)).toMatchObject({ valid: true, unsigned: false });
    });

    it('refuses a stored predicate that was changed in the database, and writes nothing', async () => {
      const { attestation } = await workerStoresUnsigned();
      await sut.db.execute(sql`
        UPDATE attestations SET attestation_json = jsonb_set(attestation_json, '{score}', '1000'::jsonb) WHERE id = ${attestation.id}
      `);
      const before = await readRow(attestation.id);

      const attempt = call(controller.resignAttestationEndpoint, attestation.id);
      await expect(attempt).rejects.toBeInstanceOf(errors.ConflictError);
      await expect(attempt).rejects.toThrow(/does not match the scan's stored data \(differs in: score\)/);

      const after = await readRow(attestation.id);
      expect(after.signature).toBeNull();
      expect(after).toEqual(before);
      expect(await call(controller.verifyAttestationEndpoint, attestation.id)).toMatchObject({ valid: false, unsigned: true });
    });

    it('does not find another user\'s attestation', async () => {
      const { attestation } = await workerStoresUnsigned();
      await expect(call(controller.resignAttestationEndpoint, attestation.id, strangerId))
        .rejects.toBeInstanceOf(errors.NotFoundError);
      expect((await readRow(attestation.id)).signature).toBeNull();
    });
  }
);
