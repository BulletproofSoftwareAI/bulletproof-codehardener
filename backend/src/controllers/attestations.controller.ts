import type { Request, Response } from 'express';
import { z } from 'zod';
import { db } from '../db/client.js';
import { sql } from 'drizzle-orm';
import { sendSuccess, sendCreated, sendValidationError } from '../utils/apiResponse.js';
import { ConflictError, NotFoundError } from '../middleware/errorHandler.js';
import { createLogger } from '../utils/logger.js';
import {
  createScanAttestation,
  signAttestation,
  verifyAttestation,
  generateAttestationBundle,
  canonicalJson,
  type AttestedConsent,
  type AttestedCoverage,
} from '../services/assurance/attestation.js';
import { calculateQualityScore } from '../services/assurance/quality-score.js';
import {
  classifyConsentRow,
  toAttestedConsent,
  CONSENT_SELECT,
} from '../services/consent/consent-gate.js';
import {
  toCoverageEntries,
  toAttestedAnalyzers,
  toAttestedCoverage,
  toPersistedCoverageAssessment,
  summarizeLlmTransport,
} from '../services/assurance/scan-coverage.js';
import { toAttestedLeftOut, readDefaultExclusionDismissals } from '../services/assurance/attested-left-out.js';
import { env } from '../config/env.js';

const logger = createLogger('attestations-controller');

// Transform database row to API response format
function transformAttestation(row: Record<string, unknown>) {
  // The DB column is attestation_json, not predicate
  const predicateData = row.attestation_json || row.predicate;

  // Extract score from predicate JSON if available
  let score = 0;
  if (predicateData) {
    const predicate = typeof predicateData === 'string'
      ? JSON.parse(predicateData as string)
      : predicateData;
    score = predicate?.scanResults?.score ?? predicate?.score ?? 0;
  }

  return {
    id: row.id,
    scanId: row.scan_id,
    projectId: row.project_id,
    projectName: row.project_name,
    score,
    attestationType: row.attestation_type,
    predicateType: row.predicate_type || row.attestation_type,
    subjectName: row.subject_name,
    subjectDigest: row.subject_digest,
    predicate: predicateData,
    signature: row.signature ? '***SIGNED***' : null,
    signatureAlgorithm: row.signature_algorithm,
    hasCertificate: !!row.certificate,
    rekorLogId: row.rekor_log_id,
    rekorLogIndex: row.rekor_log_index,
    transparencyLogUrl: row.transparency_log_url,
    signedAt: row.created_at,
    createdAt: row.created_at,
    isSigned: !!row.signature,
    isVerifiable: !!row.signature && !!row.certificate,
  };
}

export async function listAttestations(req: Request, res: Response) {
  const querySchema = z.object({
    page: z.coerce.number().int().positive().default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    scanId: z.string().guid().optional(),
  }).passthrough();
  const { page, limit, scanId } = querySchema.parse(req.query);
  const offset = (page - 1) * limit;

  let whereClause = sql`p.user_id = ${req.user!.id}`;

  if (scanId) {
    whereClause = sql`${whereClause} AND a.scan_id = ${scanId}`;
  }

  const [attestations, countResult] = await Promise.all([
    db.execute(sql`
      SELECT a.*, s.project_id, p.name as project_name
      FROM attestations a
      JOIN scans s ON s.id = a.scan_id
      JOIN projects p ON p.id = s.project_id
      WHERE ${whereClause}
      ORDER BY a.created_at DESC
      LIMIT ${limit} OFFSET ${offset}
    `),
    db.execute(sql`
      SELECT COUNT(*) as count FROM attestations a
      JOIN scans s ON s.id = a.scan_id
      JOIN projects p ON p.id = s.project_id
      WHERE ${whereClause}
    `),
  ]);

  const total = parseInt((countResult.rows[0] as Record<string, unknown>).count as string);
  const transformedAttestations = attestations.rows.map(row =>
    transformAttestation(row as Record<string, unknown>)
  );

  return sendSuccess(res, transformedAttestations, 200, {
    page,
    limit,
    total,
    totalPages: Math.ceil(total / limit),
  });
}

export async function getAttestation(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  const result = await db.execute(sql`
    SELECT a.*, s.project_id, p.name as project_name
    FROM attestations a
    JOIN scans s ON s.id = a.scan_id
    JOIN projects p ON p.id = s.project_id
    WHERE a.id = ${id} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Attestation not found');
  }

  return sendSuccess(res, transformAttestation(result.rows[0] as Record<string, unknown>));
}

/**
 * The scan row an attestation is built from, or `undefined` when the scan does
 * not exist or is not this user's. One query for both attestation write paths
 * (create, re-sign), so they read the same columns.
 */
async function fetchOwnedScan(scanId: string, userId: string): Promise<any | undefined> {
  // Verify scan ownership and get scan data.
  //
  // `CONSENT_SELECT` is REQ-SB-SEC-033's consent state. Added to this existing
  // join rather than fetched separately: one round trip, and it cannot race a
  // project update between two reads. `s.*` already carries `scanners_executed`,
  // which is this path's analyzer and coverage source.
  //
  // INC-H: the JOIN STAYS. Replacing it with `resolveConsent` would add a round
  // trip and open a TOCTOU window directly underneath a cryptographic
  // signature — the consent read and the analyzer read must see the same
  // instant. What INC-H consolidates here is the DECISION, not the fetch.
  const scanResult = await db.execute(sql`
    SELECT s.*, p.name as project_name, p.id as project_id, ${CONSENT_SELECT}
    FROM scans s
    JOIN projects p ON p.id = s.project_id
    WHERE s.id = ${scanId} AND p.user_id = ${userId}
  `);
  return scanResult.rows[0];
}

/**
 * Build the attestation for a completed scan from the scan's stored data. The
 * only builder in this controller: create signs its result, and re-sign signs
 * its result too, never the predicate stored in the attestation row.
 *
 * `coverage` is for re-sign alone: the scan's own stored coverage assessment,
 * which is what the scan worker attests (see `resignExistingAttestation`).
 */
async function deriveScanAttestation(scan: any, scanId: string, coverage?: AttestedCoverage) {
  // Parse findings count
  const findingsCount = scan.findings_count || {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    total: 0,
  };

  // REQ-SB-SEC-072, option (a) — real coverage, already in hand.
  //
  // Used only when the scan row has no stored score/quality_level; the stored
  // values are preferred (they are the pipeline's own coverage-ceilinged
  // figures) and this is the fallback. Getting the fallback wrong is the most
  // expensive of the twelve: the number goes into an in-toto attestation that is
  // then CRYPTOGRAPHICALLY SIGNED, so an un-ceilinged fallback would not just
  // display a wrong score, it would attest to one — a signed claim that a scan
  // with a dead analyzer was clean. The SELECT above is `s.*`, so
  // `scan.scanners_executed` is already loaded; no extra query.
  //
  // Computed once and shared by both fields, which also removes the previous
  // duplicate scoring of the identical inputs.
  const fallbackScore = calculateQualityScore(
    {
      critical: findingsCount.critical || 0,
      high: findingsCount.high || 0,
      medium: findingsCount.medium || 0,
      low: findingsCount.low || 0,
      info: findingsCount.info || 0,
      total: findingsCount.total || 0,
    },
    undefined,
    // REQ-SB-061. This is the most expensive place to lose the verdict: the
    // coverage block below is CRYPTOGRAPHICALLY SIGNED, so a recompute that could
    // not see the 0-of-N hard FAIL would attest "Full coverage" for a scan that
    // read nothing. The entries cannot carry it (the `_file_inventory` denominator
    // is stripped), so the persisted assessment is carried in beside them.
    //
    // REQ-SB-031 AC-003 (B5). `scan.profile` rides along for the same reason the
    // persisted assessment does, and here the stakes are the highest of the four
    // call sites: this fallback score is SIGNED. Without the profile a pre-031
    // `standard` row re-derives to "Full coverage ... No ceiling applied", so the
    // predicate would carry a cryptographically signed claim that a scan which
    // assessed 12 of 69 analyzers was fully covered. The SELECT above is `s.*`.
    {
      entries: toCoverageEntries(scan.scanners_executed, scan.profile),
      persisted: [toPersistedCoverageAssessment(scan.coverage_assessment)],
    }
  );

  // REQ-SB-028 / INT-009 (INC-E). What used to be here:
  //
  //     scannersUsed: ['trivy', 'gitleaks', 'opengrep', 'checkov', 'nuclei']
  //
  // — a hardcoded five-name list, signed regardless of what the scan actually
  // ran, on a scan that may have run none of them. That is not an inaccuracy in
  // a display field; it is a false statement inside a cryptographically signed
  // record, on the one code path a user reaches by explicitly asking for an
  // attestation.
  //
  // The real data was already loaded. `s.*` above includes `scanners_executed`,
  // which `:205` was ALREADY reading three lines up to ceiling the fallback
  // score. Narrowed by the same helper the queue path uses, so both entry points
  // attest the same shape for the same scan.
  //
  // The empty case is real here in a way it is not in the queue: every scan row
  // written before REQ-SB-SEC-072 has `scanners_executed = NULL`, which yields
  // no analyzers and a `coverage.evaluated: false` assessment. Such an
  // attestation says "coverage unknown" and asserts that NOTHING executed —
  // which is the honest reading, and the one the critic gate requires, rather
  // than a confident list of five scanners nobody observed.
  const attestedAnalyzers = toAttestedAnalyzers(scan.scanners_executed);

  // INC-H: one classification path, shared with the queue's attestation write
  // and with all five gated stages. FAIL HONEST — a row we could not read
  // becomes `unknown`, never `not_granted`, because `not_granted` is a claim
  // about the customer and this value is about to be signed.
  const consent: AttestedConsent = toAttestedConsent(
    classifyConsentRow(scan as Record<string, unknown>),
    new Date().toISOString(),
  );

  // Create attestation
  return createScanAttestation(
    scanId,
    scan.project_id,
    scan.project_name,
    {
      profile: scan.profile || 'standard',
      analyzers: attestedAnalyzers,
      // The coverage assessment is a property of the scan's recorded analyzer
      // set, not of which score won below — so it is attested whether or not the
      // fallback score is the one used.
      coverage: coverage ?? toAttestedCoverage(fallbackScore.coverage),
      transport: summarizeLlmTransport(attestedAnalyzers, {
        bridgeUrlConfigured: !!env.CLAUDE_BRIDGE_URL,
        apiKeyConfigured: !!env.ANTHROPIC_API_KEY,
      }),
      consent,
      startTime: new Date(scan.started_at),
      endTime: new Date(scan.completed_at),
      duration: scan.duration || 0,
      findings: {
        critical: findingsCount.critical || 0,
        high: findingsCount.high || 0,
        medium: findingsCount.medium || 0,
        low: findingsCount.low || 0,
        info: findingsCount.info || 0,
        total: findingsCount.total || 0,
      },
      score: scan.score ?? fallbackScore.score,
      qualityLevel: scan.quality_level || fallbackScore.qualityLevel,
      // v3: from the same stored `scanners_executed` (`s.*` above). A scan stored
      // before 0.2.2 has no `_finding_intake` row, so this attests
      // `recorded: false` rather than an empty list that would read as "nothing
      // left out". The dismissal count is read now, from `findings`.
      leftOut: toAttestedLeftOut(scan.scanners_executed, await readDefaultExclusionDismissals(scanId)),
    }
  );
}

const createAttestationSchema = z.object({
  scanId: z.string().guid(),
});

export async function createAttestationFromScan(req: Request, res: Response) {
  const validation = createAttestationSchema.safeParse(req.body);
  if (!validation.success) {
    return sendValidationError(res, validation.error.issues);
  }

  const { scanId } = validation.data;

  const scan = await fetchOwnedScan(scanId, req.user!.id);

  if (!scan) {
    throw new NotFoundError('Scan not found');
  }

  // Check if attestation already exists
  const existingAttestation = await db.execute(sql`
    SELECT id, signature FROM attestations WHERE scan_id = ${scanId}
  `);

  if (existingAttestation.rows.length > 0) {
    const existing = existingAttestation.rows[0] as any;
    if (existing.signature) {
      // Already signed — return as-is
      return sendSuccess(res, {
        id: existing.id,
        message: 'Attestation already exists for this scan',
      }, 200);
    }
    // Unsigned — fall through to re-sign it
    return await resignExistingAttestation(req, res, existing.id);
  }

  // Check scan is completed
  if (scan.status !== 'completed') {
    return sendValidationError(res, [
      { path: ['scanId'], message: 'Scan must be completed before creating attestation' },
    ]);
  }

  const attestation = await deriveScanAttestation(scan, scanId);

  // Sign attestation (Sigstore first, local Ed25519 fallback)
  const sigResult = await signAttestation(attestation);
  if (sigResult) {
    attestation.signature = sigResult.signature;
    attestation.signatureAlgorithm = sigResult.algorithm;
    attestation.certificate = sigResult.certificate;
    attestation.rekorLogId = sigResult.rekorLogId;
  }

  // Store in database
  await db.execute(sql`
    INSERT INTO attestations (
      id, scan_id, attestation_type, subject_name, subject_digest,
      predicate_type, attestation_json, signature, signature_algorithm,
      certificate, rekor_log_id, transparency_log_url, created_at
    ) VALUES (
      ${attestation.id},
      ${attestation.scanId},
      ${'in-toto'},
      ${attestation.subject.name},
      ${attestation.subject.digest.sha256},
      ${attestation.predicate.type},
      ${JSON.stringify(attestation.predicate)},
      ${attestation.signature || null},
      ${attestation.signatureAlgorithm || null},
      ${attestation.certificate || null},
      ${attestation.rekorLogId || null},
      ${attestation.rekorLogId ? `https://search.sigstore.dev/?logIndex=${attestation.rekorLogId}` : null},
      ${attestation.timestamp}
    )
  `);

  logger.info(
    { attestationId: attestation.id, scanId, signed: !!sigResult, algorithm: sigResult?.algorithm },
    'Attestation created'
  );

  return sendCreated(res, {
    id: attestation.id,
    scanId: attestation.scanId,
    isSigned: !!attestation.signature,
    signatureAlgorithm: attestation.signatureAlgorithm || null,
    rekorLogId: attestation.rekorLogId || null,
    transparencyLogUrl: attestation.rekorLogId
      ? `https://search.sigstore.dev/?logIndex=${attestation.rekorLogId}`
      : null,
    createdAt: attestation.timestamp,
  });
}

export async function verifyAttestationEndpoint(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  // Get attestation with full data
  const result = await db.execute(sql`
    SELECT a.*, s.project_id, p.name as project_name
    FROM attestations a
    JOIN scans s ON s.id = a.scan_id
    JOIN projects p ON p.id = s.project_id
    WHERE a.id = ${id} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Attestation not found');
  }

  const row = result.rows[0] as any;

  // Check if attestation has a real signature (not the legacy 'unsigned' string)
  const hasSignature = row.signature && row.signature !== 'unsigned';
  const hasCertificate = !!row.certificate;

  if (!hasSignature || !hasCertificate) {
    return sendSuccess(res, {
      valid: false,
      message: 'This attestation was created without a cryptographic signature. Sigstore/cosign signing is not configured in this environment.',
      error: 'Attestation is not signed',
      unsigned: true,
      canVerify: false,
    });
  }

  // Reconstruct attestation for verification
  const attestation = {
    id: row.id,
    scanId: row.scan_id,
    projectId: row.project_id,
    timestamp: row.created_at,
    subject: {
      name: row.subject_name,
      digest: { sha256: row.subject_digest },
    },
    predicate: row.attestation_json || row.predicate,
    signature: row.signature,
    signatureAlgorithm: row.signature_algorithm,
    certificate: row.certificate,
    rekorLogId: row.rekor_log_id,
  };

  const verifyResult = await verifyAttestation(attestation);

  return sendSuccess(res, {
    valid: verifyResult.valid,
    message: verifyResult.valid ? 'Signature verified successfully' : (verifyResult.error || null),
    error: verifyResult.error || null,
    unsigned: false,
    canVerify: true,
    signatureAlgorithm: row.signature_algorithm || null,
    rekorLogId: row.rekor_log_id,
    transparencyLogUrl: row.transparency_log_url,
  });
}

/**
 * The predicate fields that record when and where an attestation was BUILT, as
 * opposed to what the scan found. They are read from the clock and the
 * container's configuration at build time (the scan worker stamps
 * `startTime`/`endTime` from its own clock, not from the scan row), so they
 * cannot be derived again and are left out of the comparison below. They are
 * never signed as stored: re-sign signs the values this server derives now.
 */
const BUILD_OBSERVATIONS: Record<string, readonly string[]> = {
  scanMetadata: ['startTime', 'endTime'],
  consent: ['observedAt'],
  transport: ['bridgeUrlConfigured', 'apiKeyConfigured'],
};

/** One top-level predicate section in a form two readings can be compared in. */
function comparableSection(name: string, value: unknown): string {
  if (value === undefined) return '';
  const observed = BUILD_OBSERVATIONS[name];
  if (observed && value && typeof value === 'object' && !Array.isArray(value)) {
    const kept = { ...(value as Record<string, unknown>) };
    for (const field of observed) delete kept[field];
    return canonicalJson(kept);
  }
  return canonicalJson(value);
}

/**
 * The top-level sections in which a stored predicate says something else than
 * the predicate derived from the scan. Empty means they make the same claims.
 */
function predicateSectionsThatDiffer(stored: unknown, derived: Record<string, unknown>): string[] {
  if (!stored || typeof stored !== 'object' || Array.isArray(stored)) return ['predicate'];
  const storedSections = stored as Record<string, unknown>;
  return [...new Set([...Object.keys(storedSections), ...Object.keys(derived)])]
    .sort()
    .filter((name) => comparableSection(name, storedSections[name]) !== comparableSection(name, derived[name]));
}

/** The predicate as stored in an attestation row; `undefined` when unreadable. */
function storedPredicate(row: Record<string, unknown>): unknown {
  const raw = row.attestation_json || row.predicate;
  if (typeof raw !== 'string') return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

/**
 * Sign an existing unsigned attestation.
 *
 * The stored predicate is never what gets signed. An unsigned row is content
 * nobody has vouched for: it may have been changed in the database, written by
 * an older version or by another path, or the scan's findings may have changed
 * since. So the attestation is built again from the scan's stored data, by the
 * builder the create path uses, and:
 *
 *   - if the stored predicate makes a different claim in any section, nothing is
 *     signed and nothing is written (409);
 *   - otherwise the DERIVED attestation is signed and stored under the same id.
 *     It differs from the stored one only in the build observations above, the
 *     subject digest and the timestamp, all of which this server produced now.
 */
async function resignExistingAttestation(req: Request, res: Response, attestationId: string) {
  const result = await db.execute(sql`
    SELECT a.*, s.project_id, p.name as project_name
    FROM attestations a
    JOIN scans s ON s.id = a.scan_id
    JOIN projects p ON p.id = s.project_id
    WHERE a.id = ${attestationId} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Attestation not found');
  }

  const row = result.rows[0] as any;

  if (row.signature) {
    return sendSuccess(res, {
      id: row.id,
      message: 'Attestation is already signed',
      isSigned: true,
      signatureAlgorithm: row.signature_algorithm,
    }, 200);
  }

  const scan = await fetchOwnedScan(row.scan_id, req.user!.id);
  if (!scan) {
    throw new NotFoundError('Attestation not found');
  }
  if (scan.status !== 'completed') {
    throw new ConflictError(
      'The scan this attestation belongs to is not completed, so the attestation was not signed.'
    );
  }

  const stored = storedPredicate(row);

  // Coverage has two honest derivations and a stored predicate carries one of
  // them. The scan worker attests the assessment it scored with, which it also
  // stores as `scans.coverage_assessment`; the create path recomputes one from
  // `scanners_executed` (`deriveScanAttestation`). When the stored predicate's
  // coverage IS the scan's stored assessment, that is the one derived here.
  // Otherwise the recomputed one is, and a predicate matching neither differs.
  const persistedCoverage = toPersistedCoverageAssessment(scan.coverage_assessment);
  const scanCoverage = persistedCoverage ? toAttestedCoverage(persistedCoverage) : undefined;
  const storedCoverage = stored && typeof stored === 'object'
    ? (stored as Record<string, unknown>).coverage
    : undefined;
  const derived = await deriveScanAttestation(
    scan,
    row.scan_id,
    scanCoverage && comparableSection('coverage', storedCoverage) === comparableSection('coverage', scanCoverage)
      ? scanCoverage
      : undefined,
  );

  const differing = predicateSectionsThatDiffer(stored, derived.predicate as unknown as Record<string, unknown>);
  if (differing.length > 0) {
    logger.warn(
      { attestationId, scanId: row.scan_id, differing },
      'Refusing to sign: the stored attestation does not match the scan'
    );
    throw new ConflictError(
      `The stored attestation does not match the scan's stored data (differs in: ${differing.join(', ')}), `
      + 'so it was not signed. An unsigned attestation is signed only when it says what the scan\'s stored '
      + 'results say now. Run a new scan to get a signed attestation.'
    );
  }

  // The derived attestation under the stored row's id. Its predicate, subject
  // digest and timestamp are the ones just built, not the stored ones.
  const attestation = { ...derived, id: row.id as string };

  const sigResult = await signAttestation(attestation);
  if (!sigResult) {
    logger.error({ attestationId }, 'Re-sign attempt failed — no signing method available');
    return sendSuccess(res, {
      id: attestationId,
      message: 'Attestation exists but signing failed',
      isSigned: false,
    }, 200);
  }

  // Store what was signed together with its signature, so the row is the signed
  // statement. `signature IS NULL`: never write over a signature a concurrent
  // request stored first.
  await db.execute(sql`
    UPDATE attestations
    SET subject_name = ${attestation.subject.name},
        subject_digest = ${attestation.subject.digest.sha256},
        predicate_type = ${attestation.predicate.type},
        attestation_json = ${JSON.stringify(attestation.predicate)},
        created_at = ${attestation.timestamp},
        signature = ${sigResult.signature},
        signature_algorithm = ${sigResult.algorithm},
        certificate = ${sigResult.certificate},
        rekor_log_id = ${sigResult.rekorLogId || null},
        transparency_log_url = ${sigResult.rekorLogId ? `https://search.sigstore.dev/?logIndex=${sigResult.rekorLogId}` : null}
    WHERE id = ${attestationId} AND signature IS NULL
  `);

  logger.info(
    { attestationId, algorithm: sigResult.algorithm },
    'Unsigned attestation re-signed successfully'
  );

  return sendSuccess(res, {
    id: attestationId,
    message: 'Attestation re-signed successfully',
    isSigned: true,
    signatureAlgorithm: sigResult.algorithm,
    rekorLogId: sigResult.rekorLogId || null,
  });
}

export async function resignAttestationEndpoint(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);
  return resignExistingAttestation(req, res, id);
}

export async function downloadAttestationBundle(req: Request, res: Response) {
  const { id } = z.object({ id: z.string().guid() }).parse(req.params);

  // Get attestation with full data
  const result = await db.execute(sql`
    SELECT a.*, s.project_id
    FROM attestations a
    JOIN scans s ON s.id = a.scan_id
    JOIN projects p ON p.id = s.project_id
    WHERE a.id = ${id} AND p.user_id = ${req.user!.id}
  `);

  if (result.rows.length === 0) {
    throw new NotFoundError('Attestation not found');
  }

  const row = result.rows[0] as any;

  // Reconstruct attestation for bundle generation
  const attestation = {
    id: row.id,
    scanId: row.scan_id,
    projectId: row.project_id,
    timestamp: row.created_at,
    subject: {
      name: row.subject_name,
      digest: { sha256: row.subject_digest },
    },
    predicate: row.attestation_json || row.predicate,
    signatureAlgorithm: row.signature_algorithm,
    signature: row.signature,
    certificate: row.certificate,
    rekorLogId: row.rekor_log_id,
  };

  const bundle = generateAttestationBundle(attestation);

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="attestation-${id}.json"`);
  res.send(bundle);
}
