/**
 * INC-E — attestation predicate versioning, against a real PostgreSQL.
 *
 * WHY A UNIT TEST CANNOT COVER THIS
 * ---------------------------------
 * Two of the three claims INC-E makes are claims about a DATABASE ROUND TRIP,
 * and the unit suite mocks `db/client.js` — so the mock is the database and a
 * round trip does not happen.
 *
 *   1. "A pre-change attestation row still verifies." The row has to actually be
 *      written and read back, through the real `attestations` table, with the
 *      real JSONB column and the real `pg` type parser.
 *
 *   2. "The v2 predicate digest survives storage." PostgreSQL JSONB does NOT
 *      preserve object key order — it decomposes the object and re-emits it in
 *      its own order. The v2 local signing payload includes
 *      `sha256(canonicalJson(predicate))`, so if the canonicalization were wrong
 *      (or absent), signing would succeed, verification in memory would succeed,
 *      and verification AFTER STORAGE would fail. That is a defect that ships
 *      green: it is invisible to every unit test and appears the first time a
 *      user clicks "verify" on an attestation they did not create in the same
 *      process.
 *
 * The third claim — that tampering with a v2 predicate breaks the signature — is
 * covered in the unit suite where it belongs (`attestation.test.ts`, the
 * byte-flip pair). It is repeated here once, post-round-trip, because tamper
 * detection that only works before storage is not tamper detection.
 */

import { describe, it, expect, beforeAll, afterAll, inject } from 'vitest';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  connectAttestationSut,
  createProject,
  createScan,
  createUser,
  uniqueEmail,
  sql,
  type AttestationSut,
} from './support/harness.js';

const pgFresh = inject('pgFresh');
const pgSkipReason = inject('pgSkipReason');

/**
 * A v1 predicate exactly as the pre-INC-E pipeline wrote them.
 *
 * FROZEN. This is a description of rows that already exist and are already
 * signed. Do not "update" it.
 */
const V1_PREDICATE = {
  type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
  scanMetadata: {
    scanId: '00000000-0000-0000-0000-000000000000',
    profile: 'standard',
    scannersUsed: ['trivy', 'gitleaks', 'opengrep', 'checkov', 'nuclei'],
    startTime: '2026-03-14T10:00:00.000Z',
    endTime: '2026-03-14T10:05:00.000Z',
    duration: 300000,
  },
  findings: { total: 5, bySeverity: { critical: 0, high: 1, medium: 2, low: 1, info: 1 } },
  score: 800,
  qualityLevel: 'good',
};

/**
 * A v2 predicate exactly as 0.2.0/0.2.1 wrote them (no `leftOut`). FROZEN, like
 * V1_PREDICATE: such rows are signed and stored.
 */
const V2_PREDICATE = {
  type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2',
  scanMetadata: {
    scanId: '00000000-0000-0000-0000-000000000002', profile: 'standard',
    startTime: '2026-10-01T10:00:00.000Z', endTime: '2026-10-01T10:05:00.000Z', duration: 300000,
  },
  analyzers: {
    executed: [{
      scanner: 'bandit', outcome: 'executed', skipReason: null, classification: null,
      filesAnalyzed: 12, findings: 3, durationMs: 1200, transport: null,
    }],
    notExecuted: [],
    excluded: [{ scanner: 'llm-patch', reason: 'runs after signing' }],
  },
  coverage: {
    evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0, gapCount: 0, gaps: [],
    ceiling: null, ceilingApplied: false, scoreBeforeCeiling: 800, explanation: 'Full coverage.',
  },
  transport: { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false },
  consent: {
    llmAnalysis: 'not_granted', source: 'projects.llm_analysis_enabled',
    mechanics: 'pre-consent-record', observedAt: '2026-10-01T10:05:00.000Z',
  },
  findings: { total: 3, bySeverity: { critical: 0, high: 1, medium: 1, low: 1, info: 0 } },
  score: 800,
  qualityLevel: 'good',
};

/** A v3 left-out section with a counted, an uncounted and a pipeline entry. */
const V3_LEFT_OUT = {
  recorded: true,
  entries: [
    { scanner: '_finding_intake', rule: 'finding-intake.in-scan-duplicate', count: 0, countKind: 'exact' as const, unit: 'findings', source: 'the pipeline' },
    { scanner: 'trivy', rule: 'trivy.secret-allow-rules', count: null, countKind: null, unit: 'findings', source: "trivy's own default" },
    { scanner: 'trivy', rule: 'trivy.secret-skip-node-modules', count: 412, countKind: 'exact' as const, unit: 'files', source: "trivy's own default" },
  ],
  malformedDropped: [],
  dismissedByDefaultRule: [{ scanner: 'gosec', rule: 'gosec.nosec', findings: 2 }],
};

/**
 * This server's signing key directory. Local verification uses the key there,
 * never the public key stored in the row (review claim e, 2026-11-15), so each
 * signer below installs its key as this server's key before it signs; set
 * before `connectAttestationSut` imports attestation.ts, which reads it then.
 */
const KEYS_DIR = mkdtempSync(join(tmpdir(), 'attestation-itest-keys-'));
process.env['SIGNING_KEYS_DIR'] = KEYS_DIR;

function makeSigner() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  writeFileSync(join(KEYS_DIR, 'attestation-signing.pem'), privateKey, { mode: 0o600 });
  return {
    certificate: publicKey.trim(),
    sign: (payload: string) => cryptoSign(null, Buffer.from(payload), privateKey).toString('base64'),
  };
}

describe.skipIf(!pgFresh)(
  `INC-E attestation version compatibility against real PostgreSQL${pgSkipReason ? ` — SKIPPED: ${pgSkipReason}` : ''}`,
  () => {
    let sut: AttestationSut;
    let projectId: string;

    beforeAll(async () => {
      sut = await connectAttestationSut(pgFresh as string);
      const userId = await createUser(sut as never, uniqueEmail('attest'));
      projectId = await createProject(sut as never, userId, { name: 'attestation-compat' });
    });

    afterAll(async () => {
      await sut?.close();
    });

    /** Write a row the way the pre-INC-E code did, then read it back out. */
    async function storeAndReload(
      scanId: string,
      predicate: unknown,
      signature: string,
      certificate: string
    ) {
      const id = crypto.randomUUID();
      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, signature, signature_algorithm,
          certificate, created_at
        ) VALUES (
          ${id}, ${scanId}, ${'in-toto'}, ${'attestation-compat'},
          ${SUBJECT_DIGEST},
          ${(predicate as { type: string }).type},
          ${JSON.stringify(predicate)},
          ${signature}, ${'ed25519-local'}, ${certificate}, NOW()
        )
      `);

      const read = await sut.db.execute(
        sql`SELECT * FROM attestations WHERE id = ${id}`
      );
      const row = read.rows[0] as Record<string, unknown>;
      return {
        id: row.id as string,
        scanId: row.scan_id as string,
        projectId,
        timestamp: String(row.created_at),
        subject: {
          name: row.subject_name as string,
          digest: { sha256: row.subject_digest as string },
        },
        // The real reader's precedence — `attestation_json` first, `predicate`
        // second — exercised against the column the writer actually uses.
        predicate: (row.attestation_json ?? row.predicate) as never,
        signature: row.signature as string,
        signatureAlgorithm: row.signature_algorithm as string,
        certificate: row.certificate as string,
      };
    }

    const SUBJECT_DIGEST = 'deadbeef'.repeat(8);

    // ── 1. THE COMPATIBILITY PROOF ──────────────────────────────────────────

    it('a pre-change (v1) attestation row still verifies after a real round trip', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();
      const id = crypto.randomUUID();

      // The pre-INC-E payload format, written out literally.
      const signature = signer.sign(`${id}:${scanId}:${SUBJECT_DIGEST}`);

      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, signature, signature_algorithm,
          certificate, created_at
        ) VALUES (
          ${id}, ${scanId}, ${'in-toto'}, ${'legacy'}, ${SUBJECT_DIGEST},
          ${V1_PREDICATE.type}, ${JSON.stringify(V1_PREDICATE)},
          ${signature}, ${'ed25519-local'}, ${signer.certificate}, NOW()
        )
      `);

      const read = await sut.db.execute(sql`SELECT * FROM attestations WHERE id = ${id}`);
      const row = read.rows[0] as Record<string, unknown>;

      const result = await sut.attestation.verifyAttestation({
        id: row.id as string,
        scanId: row.scan_id as string,
        projectId,
        timestamp: String(row.created_at),
        subject: { name: row.subject_name as string, digest: { sha256: row.subject_digest as string } },
        predicate: (row.attestation_json ?? row.predicate) as never,
        signature: row.signature as string,
        signatureAlgorithm: row.signature_algorithm as string,
        certificate: row.certificate as string,
      });

      expect(result).toEqual({ valid: true, error: undefined });
    });

    it('a stored v1 predicate is still recognised as v1 and keeps its fields', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();
      const reloaded = await storeAndReload(
        scanId,
        V1_PREDICATE,
        signer.sign(`x:${scanId}:${SUBJECT_DIGEST}`),
        signer.certificate
      );

      expect(sut.attestation.predicateVersion(reloaded.predicate)).toBe('v1');
      // The flat, undiscriminated list is preserved exactly as signed. It is a
      // known defect and it stays on the record; the fix is v2, not a rewrite.
      expect((reloaded.predicate as unknown as typeof V1_PREDICATE).scanMetadata.scannersUsed)
        .toEqual(['trivy', 'gitleaks', 'opengrep', 'checkov', 'nuclei']);
    });

    // ── 2. THE CANONICALIZATION PROOF ───────────────────────────────────────

    it('JSONB really does reorder keys — the hazard this guards is real, not theoretical', async () => {
      // Establishes the premise rather than assuming it. If a future PostgreSQL
      // preserved insertion order this assertion would fail and the canonical-
      // ization comments would need revisiting rather than silently rotting.
      const probe = await sut.db.execute(
        sql`SELECT ${JSON.stringify({ zebra: 1, apple: 2, mango: 3 })}::jsonb AS v`
      );
      const roundTripped = JSON.stringify((probe.rows[0] as { v: unknown }).v);
      expect(roundTripped).not.toBe('{"zebra":1,"apple":2,"mango":3}');
      // ...but the canonical form is stable across the reordering.
      expect(sut.attestation.canonicalJson((probe.rows[0] as { v: unknown }).v))
        .toBe(sut.attestation.canonicalJson({ zebra: 1, apple: 2, mango: 3 }));
    });

    it('a v3 attestation (built now) verifies after the predicate has been through JSONB', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();

      const built = await sut.attestation.createScanAttestation(
        scanId,
        projectId,
        'attestation-compat',
        {
          profile: 'standard',
          analyzers: [
            {
              scanner: 'bandit', outcome: 'executed', skipReason: null, classification: null,
              filesAnalyzed: 12, findings: 3, durationMs: 1200, transport: null,
            },
            {
              scanner: 'opengrep', outcome: 'skipped', skipReason: 'tool_not_installed',
              classification: 'gap', filesAnalyzed: null, findings: 0, durationMs: 4,
              transport: null,
            },
          ],
          coverage: {
            evaluated: true, totalScanners: 2, executedCount: 1, notApplicableCount: 0,
            gapCount: 1,
            gaps: [{ scanner: 'opengrep', reason: 'tool_not_installed', tier: 'deep', kind: 'gap' }],
            ceiling: 600, ceilingApplied: true, scoreBeforeCeiling: 950,
            explanation: '1 coverage gap(s); worst is tier "deep".',
          },
          transport: { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false },
          consent: {
            llmAnalysis: 'not_granted',
            source: 'projects.llm_analysis_enabled',
            mechanics: 'pre-consent-record',
            observedAt: '2026-08-10T00:00:00.000Z',
          },
          startTime: new Date('2026-08-10T00:00:00Z'),
          endTime: new Date('2026-08-10T00:01:00Z'),
          duration: 60000,
          findings: { critical: 0, high: 1, medium: 2, low: 0, info: 0, total: 3 },
          score: 600,
          qualityLevel: 'moderate',
          leftOut: V3_LEFT_OUT,
        }
      );

      built.signature = signer.sign(sut.attestation.localSigningPayload(built)!);
      built.signatureAlgorithm = 'ed25519-local';
      built.certificate = signer.certificate;

      // Verifies in memory...
      expect((await sut.attestation.verifyAttestation(built)).valid).toBe(true);

      // ...and, the part that matters, after the predicate has been decomposed
      // and re-emitted by JSONB.
      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, signature, signature_algorithm,
          certificate, created_at
        ) VALUES (
          ${built.id}, ${built.scanId}, ${'in-toto'}, ${built.subject.name},
          ${built.subject.digest.sha256}, ${built.predicate.type},
          ${JSON.stringify(built.predicate)}, ${built.signature},
          ${built.signatureAlgorithm}, ${built.certificate}, NOW()
        )
      `);

      const read = await sut.db.execute(sql`SELECT * FROM attestations WHERE id = ${built.id}`);
      const row = read.rows[0] as Record<string, unknown>;

      const reloaded = {
        ...built,
        timestamp: String(row.created_at),
        predicate: (row.attestation_json ?? row.predicate) as never,
      };

      // Guard against the test passing because the row came back byte-identical
      // by luck: prove the serialization DID change while the canonical form
      // did not.
      const storedOrder = JSON.stringify(row.attestation_json);
      expect(storedOrder).not.toBe(JSON.stringify(built.predicate));
      expect(sut.attestation.canonicalJson(reloaded.predicate))
        .toBe(sut.attestation.canonicalJson(built.predicate));

      expect(await sut.attestation.verifyAttestation(reloaded))
        .toEqual({ valid: true, error: undefined });
    });

    it('tamper detection survives the round trip too', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();

      const built = await sut.attestation.createScanAttestation(
        scanId, projectId, 'attestation-compat',
        {
          profile: 'standard',
          analyzers: [{
            scanner: 'bandit', outcome: 'executed', skipReason: null, classification: null,
            filesAnalyzed: 1, findings: 0, durationMs: 1, transport: null,
          }],
          coverage: {
            evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0,
            gapCount: 0, gaps: [], ceiling: null, ceilingApplied: false,
            scoreBeforeCeiling: 1000, explanation: 'Full coverage.',
          },
          transport: { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false },
          consent: {
            llmAnalysis: 'not_granted', source: 'projects.llm_analysis_enabled',
            mechanics: 'pre-consent-record', observedAt: '2026-08-10T00:00:00.000Z',
          },
          startTime: new Date('2026-08-10T00:00:00Z'),
          endTime: new Date('2026-08-10T00:01:00Z'),
          duration: 60000,
          findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
          score: 1000,
          qualityLevel: 'excellent',
          leftOut: V3_LEFT_OUT,
        }
      );

      built.signature = signer.sign(sut.attestation.localSigningPayload(built)!);
      built.signatureAlgorithm = 'ed25519-local';
      built.certificate = signer.certificate;

      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, signature, signature_algorithm,
          certificate, created_at
        ) VALUES (
          ${built.id}, ${built.scanId}, ${'in-toto'}, ${built.subject.name},
          ${built.subject.digest.sha256}, ${built.predicate.type},
          ${JSON.stringify(built.predicate)}, ${built.signature},
          ${built.signatureAlgorithm}, ${built.certificate}, NOW()
        )
      `);

      // An attacker with database write access rewrites the signed claim.
      await sut.db.execute(sql`
        UPDATE attestations
        SET attestation_json = jsonb_set(attestation_json, '{score}', '1000'::jsonb)
        WHERE id = ${built.id}
      `);
      await sut.db.execute(sql`
        UPDATE attestations
        SET attestation_json = jsonb_set(
              attestation_json, '{coverage,gapCount}', '0'::jsonb)
        WHERE id = ${built.id}
      `);
      await sut.db.execute(sql`
        UPDATE attestations
        SET attestation_json = jsonb_set(
              attestation_json, '{analyzers,executed}',
              (attestation_json -> 'analyzers' -> 'executed')
                || '[{"scanner":"opengrep","outcome":"executed","skipReason":null,
                      "classification":null,"filesAnalyzed":999,"findings":0,
                      "durationMs":1,"transport":null}]'::jsonb)
        WHERE id = ${built.id}
      `);

      const read = await sut.db.execute(sql`SELECT * FROM attestations WHERE id = ${built.id}`);
      const row = read.rows[0] as Record<string, unknown>;

      const result = await sut.attestation.verifyAttestation({
        ...built,
        timestamp: String(row.created_at),
        predicate: (row.attestation_json ?? row.predicate) as never,
      });

      expect(result.valid).toBe(false);
    });

    // ── 3. FAIL CLOSED ──────────────────────────────────────────────────────

    it('a row with a signature but no readable predicate does NOT verify', async () => {
      // The shape `n8n-hooks` used to write (predicate column, no attestation_json)
      // combined with the shape `storeAttestation` writes (attestation_json, no
      // predicate) is why this needs a real row rather than a hand-built object.
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();
      const id = crypto.randomUUID();
      const signature = signer.sign(`${id}:${scanId}:${SUBJECT_DIGEST}`);

      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          signature, signature_algorithm, certificate, created_at
        ) VALUES (
          ${id}, ${scanId}, ${'in-toto'}, ${'no-predicate'}, ${SUBJECT_DIGEST},
          ${signature}, ${'ed25519-local'}, ${signer.certificate}, NOW()
        )
      `);

      const read = await sut.db.execute(sql`SELECT * FROM attestations WHERE id = ${id}`);
      const row = read.rows[0] as Record<string, unknown>;

      // Both predicate columns really are NULL.
      expect(row.attestation_json).toBeNull();
      expect(row.predicate).toBeNull();

      const result = await sut.attestation.verifyAttestation({
        id: row.id as string,
        scanId: row.scan_id as string,
        projectId,
        timestamp: String(row.created_at),
        subject: { name: row.subject_name as string, digest: { sha256: row.subject_digest as string } },
        predicate: (row.attestation_json ?? row.predicate) as never,
        signature: row.signature as string,
        signatureAlgorithm: row.signature_algorithm as string,
        certificate: row.certificate as string,
      });

      // The Ed25519 signature over id:scanId:digest is genuinely valid. It is
      // still not a verified attestation, because there is no statement.
      expect(result.valid).toBe(false);
      expect(result.error).toMatch(/predicate is absent or of an unrecognised type/);
    });

    it('getAttestationByScanId reads the column storeAttestation actually writes', async () => {
      // Pre-INC-E this read `row.predicate` while the writer wrote
      // `attestation_json`, so it returned `undefined` for every pipeline row.
      const scanId = await createScan(sut as never, projectId);
      const id = crypto.randomUUID();

      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, created_at
        ) VALUES (
          ${id}, ${scanId}, ${'in-toto'}, ${'read-back'}, ${SUBJECT_DIGEST},
          ${V1_PREDICATE.type}, ${JSON.stringify(V1_PREDICATE)}, NOW()
        )
      `);

      const loaded = await sut.attestation.getAttestationByScanId(scanId);
      expect(loaded).not.toBeNull();
      expect(loaded!.predicate).toBeDefined();
      expect(sut.attestation.predicateVersion(loaded!.predicate)).toBe('v1');
    });
    // ── 4. v2 STAYS v2, v3 BINDS leftOut (0.2.2) ───────────────────────────

    it('a v2 row signed the 0.2.1 way still verifies after a real round trip, and reads as v2', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();
      const id = crypto.randomUUID();
      // The 0.2.1 v2 payload, spelled out: id:scanId:digest:sha256(canonicalJson(predicate)).
      const { createHash } = await import('node:crypto');
      const payload = `${id}:${scanId}:${SUBJECT_DIGEST}:`
        + createHash('sha256').update(sut.attestation.canonicalJson(V2_PREDICATE)).digest('hex');

      await sut.db.execute(sql`
        INSERT INTO attestations (
          id, scan_id, attestation_type, subject_name, subject_digest,
          predicate_type, attestation_json, signature, signature_algorithm,
          certificate, created_at
        ) VALUES (
          ${id}, ${scanId}, ${'in-toto'}, ${'attestation-compat'}, ${SUBJECT_DIGEST},
          ${V2_PREDICATE.type}, ${JSON.stringify(V2_PREDICATE)}, ${signer.sign(payload)},
          ${'ed25519-local'}, ${signer.certificate}, NOW()
        )
      `);

      const loaded = await sut.attestation.getAttestationByScanId(scanId);
      expect(sut.attestation.predicateVersion(loaded!.predicate)).toBe('v2');
      expect('leftOut' in (loaded!.predicate as object)).toBe(false);
      expect(await sut.attestation.verifyAttestation({ ...loaded!, projectId }))
        .toEqual({ valid: true, error: undefined });
    });

    it('v3: changing one left-out count in the stored row fails verification after the round trip', async () => {
      const scanId = await createScan(sut as never, projectId);
      const signer = makeSigner();
      const built = await sut.attestation.createScanAttestation(scanId, projectId, 'attestation-compat', {
        profile: 'standard',
        analyzers: [],
        coverage: {
          evaluated: false, totalScanners: 0, executedCount: 0, notApplicableCount: 0, gapCount: 0, gaps: [],
          ceiling: null, ceilingApplied: false, scoreBeforeCeiling: 1000, explanation: 'Coverage not evaluated.',
        },
        transport: { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false },
        consent: {
          llmAnalysis: 'not_granted', source: 'projects.llm_analysis_enabled',
          mechanics: 'pre-consent-record', observedAt: '2026-11-15T00:00:00.000Z',
        },
        startTime: new Date('2026-11-15T00:00:00Z'),
        endTime: new Date('2026-11-15T00:01:00Z'),
        duration: 60000,
        findings: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
        score: 1000,
        qualityLevel: 'excellent',
        leftOut: V3_LEFT_OUT,
      });
      built.signature = signer.sign(sut.attestation.localSigningPayload(built)!);
      built.signatureAlgorithm = 'ed25519-local';
      built.certificate = signer.certificate;
      await sut.attestation.storeAttestation(built);

      const loaded = await sut.attestation.getAttestationByScanId(scanId);
      expect(sut.attestation.predicateVersion(loaded!.predicate)).toBe('v3');
      expect((loaded!.predicate as unknown as { leftOut: unknown }).leftOut).toEqual(V3_LEFT_OUT);
      expect(await sut.attestation.verifyAttestation({ ...loaded!, projectId }))
        .toEqual({ valid: true, error: undefined });

      // Database write access, one number changed.
      await sut.db.execute(sql`
        UPDATE attestations
        SET attestation_json = jsonb_set(attestation_json, '{leftOut,entries,2,count}', '0'::jsonb)
        WHERE id = ${built.id}
      `);
      const tampered = await sut.attestation.getAttestationByScanId(scanId);
      expect((tampered!.predicate as unknown as { leftOut: { entries: Array<{ count: unknown }> } }).leftOut.entries[2].count).toBe(0);
      expect((await sut.attestation.verifyAttestation({ ...tampered!, projectId })).valid).toBe(false);
    });

    it('readDefaultExclusionDismissals counts the stored default-exclusion dismissals per scanner and rule (real SQL)', async () => {
      const scanId = await createScan(sut as never, projectId);
      // A distinct line per finding: idx_findings_unique_per_scan keys on scanner, rule, title, file and line.
      let line = 0;
      const insert = (scanner: string, status: string, reason: string | null, metadata: unknown) => sut.db.execute(sql`
        INSERT INTO findings (scan_id, project_id, scanner, rule_id, severity, status, title, line_number, metadata, dismissed_reason)
        VALUES (${scanId}, ${projectId}, ${scanner}, ${'R1'}, ${'medium'}, ${status}, ${'t'}, ${++line},
                ${JSON.stringify(metadata)}::jsonb, ${reason})
      `);
      const gosecMark = { defaultExclusion: { rule: 'gosec.nosec', why: 'w', source: 's' } };
      const trivyMark = { defaultExclusion: { rule: 'trivy.secret-allow-tests', why: 'w', source: 's' } };
      await insert('gosec', 'ignored', '[Auto] Default exclusion gosec.nosec: w (s)', gosecMark);
      await insert('gosec', 'ignored', '[Auto] Default exclusion gosec.nosec: w (s)', gosecMark);
      await insert('trivy', 'false_positive', '[Auto] Default exclusion trivy.secret-allow-tests: w (s)', trivyMark);
      // Not counted: re-opened by a person (the reason stays), another automatic reason, an open finding.
      await insert('gosec', 'open', '[Auto] Default exclusion gosec.nosec: w (s)', gosecMark);
      await insert('trivy', 'false_positive', '[Auto] duplicate of grype finding CVE-1', {});
      await insert('bandit', 'open', null, {});
      // A marked reason whose metadata lost the rule: counted, and named as such.
      await insert('pmd', 'ignored', '[Auto] Default exclusion pmd.suppressed: w (s)', {});

      const counted = await sut.attestedLeftOut.readDefaultExclusionDismissals(scanId);
      expect([...(counted ?? [])].sort((a, b) => a.scanner.localeCompare(b.scanner))).toEqual([
        { scanner: 'gosec', rule: 'gosec.nosec', findings: 2 },
        { scanner: 'pmd', rule: '(rule not recorded)', findings: 1 },
        { scanner: 'trivy', rule: 'trivy.secret-allow-tests', findings: 1 },
      ]);
      // Another scan's findings are not counted.
      expect(await sut.attestedLeftOut.readDefaultExclusionDismissals(await createScan(sut as never, projectId))).toEqual([]);
    });
  }
);
