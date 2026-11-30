import { describe, it, expect, vi, beforeEach } from 'vitest';

// ── Mocks ──────────────────────────────────────────────────────

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: {
    execute: (...args: unknown[]) => mockDbExecute(...args),
  },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({
    strings,
    values,
    _tag: 'sql',
  }),
}));

// This server's signing key directory, set before attestation.ts reads it at
// import. Verification uses the key here, never the one stored in the row
// (review claim e): `makeSigner()` installs its key as this server's key.
const KEYS_DIR = await vi.hoisted(async () => {
  const { mkdtempSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const dir = mkdtempSync(join(tmpdir(), 'attestation-test-keys-'));
  process.env['SIGNING_KEYS_DIR'] = dir;
  return dir;
});

// ── Imports ────────────────────────────────────────────────────

import { createHash, generateKeyPairSync, sign as cryptoSign } from 'crypto';
import { writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';

import {
  createScanAttestation,
  verifyAttestation,
  storeAttestation,
  getAttestationByScanId,
  generateAttestationBundle,
  canonicalJson,
  predicateVersion,
  localSigningPayload,
  PREDICATE_TYPE_V1,
  PREDICATE_TYPE_V2,
  PREDICATE_TYPE_V3,
  type ScanAttestation,
  type ScanPredicateV1,
  type ScanPredicateV2,
  type ScanPredicateV3,
  type AttestedLeftOut,
  type AttestedAnalyzer,
  type AttestedCoverage,
  type AttestedTransport,
  type AttestedConsent,
} from './attestation.js';

// ── Helpers ────────────────────────────────────────────────────

function makeAnalyzers(): AttestedAnalyzer[] {
  return [
    {
      scanner: 'bandit',
      outcome: 'executed',
      skipReason: null,
      classification: null,
      filesAnalyzed: 12,
      findings: 3,
      durationMs: 1200,
      transport: null,
    },
    {
      scanner: 'trivy',
      outcome: 'executed',
      skipReason: null,
      classification: null,
      filesAnalyzed: null,
      findings: 17,
      durationMs: 4400,
      transport: null,
    },
    {
      scanner: 'gitleaks',
      outcome: 'skipped',
      skipReason: 'no_matching_files',
      classification: 'not_applicable',
      filesAnalyzed: null,
      findings: 0,
      durationMs: 30,
      transport: null,
    },
  ];
}

function makeCoverage(overrides: Partial<AttestedCoverage> = {}): AttestedCoverage {
  return {
    evaluated: true,
    totalScanners: 3,
    executedCount: 2,
    notApplicableCount: 1,
    gapCount: 0,
    gaps: [],
    ceiling: null,
    ceilingApplied: false,
    scoreBeforeCeiling: 800,
    explanation: 'Full coverage: 2 analyzer(s) ran, 1 not applicable to this target, 0 coverage gaps. No ceiling applied.',
    ...overrides,
  };
}

function makeTransport(overrides: Partial<AttestedTransport> = {}): AttestedTransport {
  return { llm: 'none', bridgeUrlConfigured: false, apiKeyConfigured: false, ...overrides };
}

function makeConsent(overrides: Partial<AttestedConsent> = {}): AttestedConsent {
  return {
    llmAnalysis: 'not_granted',
    source: 'projects.llm_analysis_enabled',
    mechanics: 'pre-consent-record',
    observedAt: '2026-03-14T10:05:00.000Z',
    ...overrides,
  };
}

function makeLeftOut(overrides: Partial<AttestedLeftOut> = {}): AttestedLeftOut {
  return {
    recorded: true,
    entries: [
      { scanner: '_finding_intake', rule: 'finding-intake.in-scan-duplicate', count: 0, countKind: 'exact', unit: 'findings', source: 'the pipeline: scan.queue.ts in-scan dedup key' },
      { scanner: 'trivy', rule: 'trivy.secret-allow-rules', count: null, countKind: null, unit: 'findings', source: "trivy's own default: its built-in secret allow rules" },
      { scanner: 'trivy', rule: 'trivy.secret-skip-node-modules', count: 412, countKind: 'exact', unit: 'files', source: "trivy's own default: secret scanning skips node_modules" },
    ],
    malformedDropped: [],
    dismissedByDefaultRule: [{ scanner: 'gosec', rule: 'gosec.nosec', findings: 2 }],
    ...overrides,
  };
}

function makeScanResult() {
  return {
    profile: 'standard',
    analyzers: makeAnalyzers(),
    coverage: makeCoverage(),
    transport: makeTransport(),
    consent: makeConsent(),
    startTime: new Date('2026-03-14T10:00:00Z'),
    endTime: new Date('2026-03-14T10:05:00Z'),
    duration: 300000,
    findings: {
      critical: 0,
      high: 2,
      medium: 5,
      low: 10,
      info: 3,
      total: 20,
    },
    score: 800,
    qualityLevel: 'good',
    leftOut: makeLeftOut(),
  };
}

/**
 * A v1 predicate exactly as production wrote them before INC-E.
 *
 * FROZEN FIXTURE. This is not a convenience builder — it is the shape of rows
 * that are already signed and sitting in the database. Editing it to match a
 * newer idea of what a predicate looks like would delete the only evidence that
 * those rows still verify.
 */
const FROZEN_V1_PREDICATE: ScanPredicateV1 = {
  type: PREDICATE_TYPE_V1,
  scanMetadata: {
    scanId: 'scan-legacy-1',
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
 * A v2 predicate exactly as 0.2.0 and 0.2.1 wrote them (`createScanAttestation`
 * at 2a6cda4, the last commit that emitted v2), written out literally.
 *
 * FROZEN FIXTURE, like FROZEN_V1_PREDICATE: rows of this shape are signed and
 * stored. It has no `leftOut`, and must keep verifying and keep reading as v2.
 */
const FROZEN_V2_PREDICATE: ScanPredicateV2 = {
  type: PREDICATE_TYPE_V2,
  scanMetadata: {
    scanId: 'scan-v2-legacy',
    profile: 'standard',
    startTime: '2026-10-01T10:00:00.000Z',
    endTime: '2026-10-01T10:05:00.000Z',
    duration: 300000,
  },
  analyzers: {
    executed: [{
      scanner: 'bandit', outcome: 'executed', skipReason: null, classification: null,
      filesAnalyzed: 12, findings: 3, durationMs: 1200, transport: null,
    }],
    notExecuted: [{
      scanner: 'gitleaks', outcome: 'skipped', skipReason: 'no_matching_files', classification: 'not_applicable',
      filesAnalyzed: null, findings: 0, durationMs: 30, transport: null,
    }],
    excluded: [{ scanner: 'llm-patch', reason: 'Candidate patch generation runs after the attestation is signed.' }],
  },
  coverage: {
    evaluated: true, totalScanners: 2, executedCount: 1, notApplicableCount: 1, gapCount: 0, gaps: [],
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

/**
 * The v2 local signing payload as 0.2.0/0.2.1 computed it, spelled out here
 * rather than taken from the module: `id:scanId:subjectDigest:sha256(canonicalJson(predicate))`.
 * `canonicalJson` is itself pinned by the canonicalJson tests below.
 */
const literalV2Payload = (a: Pick<ScanAttestation, 'id' | 'scanId' | 'subject' | 'predicate'>) =>
  `${a.id}:${a.scanId}:${a.subject.digest.sha256}:${createHash('sha256').update(canonicalJson(a.predicate)).digest('hex')}`;

/**
 * An Ed25519 keypair plus a signer, for building genuinely-signed fixtures.
 * By default its private key becomes THIS SERVER'S signing key (written where
 * attestation.ts reads it), as `signWithLocalKey` would have used it;
 * `{ install: false }` makes a key the server does not hold.
 */
function makeSigner({ install = true }: { install?: boolean } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  if (install) writeFileSync(join(KEYS_DIR, 'attestation-signing.pem'), privateKey, { mode: 0o600 });
  return {
    certificate: publicKey.trim(),
    sign: (payload: string) => cryptoSign(null, Buffer.from(payload), privateKey).toString('base64'),
  };
}

const sha256Hex = (value: string) => createHash('sha256').update(value).digest('hex');

// ── Tests ──────────────────────────────────────────────────────

describe('attestation - createScanAttestation', () => {
  it('generates attestation with correct structure', async () => {
    const attestation = await createScanAttestation(
      'scan-1',
      'proj-1',
      'My Project',
      makeScanResult(),
    );

    expect(attestation.id).toBeDefined();
    expect(attestation.id).toMatch(/^[0-9a-f-]{36}$/); // UUID format
    expect(attestation.scanId).toBe('scan-1');
    expect(attestation.projectId).toBe('proj-1');
    expect(attestation.timestamp).toBeDefined();
    expect(attestation.subject.name).toBe('My Project');
    expect(attestation.subject.digest.sha256).toMatch(/^[0-9a-f]{64}$/);
    // Newly-minted attestations are v3 (0.2.2). v1 and v2 are read-only history.
    expect(attestation.predicate.type).toBe('https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3');
  });

  it('includes scan metadata in predicate', async () => {
    const scanResult = makeScanResult();
    const attestation = await createScanAttestation('scan-2', 'proj-1', 'Test', scanResult);

    expect(attestation.predicate.scanMetadata.scanId).toBe('scan-2');
    expect(attestation.predicate.scanMetadata.profile).toBe('standard');
    expect(attestation.predicate.scanMetadata.duration).toBe(300000);
    expect(attestation.predicate.scanMetadata.startTime).toBe('2026-03-14T10:00:00.000Z');
    expect(attestation.predicate.scanMetadata.endTime).toBe('2026-03-14T10:05:00.000Z');
    // `scannersUsed` is GONE from v2. It was a flat list with no executed/skipped
    // discriminator, which is what let a dead analyzer be attested as "used".
    expect('scannersUsed' in attestation.predicate.scanMetadata).toBe(false);
  });

  it('includes findings summary in predicate', async () => {
    const attestation = await createScanAttestation('scan-3', 'proj-1', 'Test', makeScanResult());

    expect(attestation.predicate.findings.total).toBe(20);
    expect(attestation.predicate.findings.bySeverity).toEqual({
      critical: 0,
      high: 2,
      medium: 5,
      low: 10,
      info: 3,
    });
  });

  it('includes score and quality level in predicate', async () => {
    const attestation = await createScanAttestation('scan-4', 'proj-1', 'Test', makeScanResult());

    expect(attestation.predicate.score).toBe(800);
    expect(attestation.predicate.qualityLevel).toBe('good');
  });

  it('generates unique content hash (different inputs produce different hashes)', async () => {
    const result1 = makeScanResult();
    const result2 = { ...makeScanResult(), score: 600 };

    const att1 = await createScanAttestation('scan-a', 'proj-1', 'Test', result1);
    const att2 = await createScanAttestation('scan-b', 'proj-1', 'Test', result2);

    expect(att1.subject.digest.sha256).not.toBe(att2.subject.digest.sha256);
  });
});

describe('attestation - verifyAttestation', () => {
  it('returns invalid when attestation has no signature', async () => {
    const attestation: ScanAttestation = {
      id: 'att-1',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: new Date().toISOString(),
      subject: {
        name: 'Test',
        digest: { sha256: 'abc123' },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'standard',
          scannersUsed: [],
          startTime: new Date().toISOString(),
          endTime: new Date().toISOString(),
          duration: 1000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
    };

    const result = await verifyAttestation(attestation);
    expect(result.valid).toBe(false);
    expect(result.error).toBe('Attestation is not signed');
  });

  it('returns invalid when attestation has no certificate', async () => {
    const attestation: ScanAttestation = {
      id: 'att-2',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: new Date().toISOString(),
      subject: {
        name: 'Test',
        digest: { sha256: 'abc123' },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'standard',
          scannersUsed: [],
          startTime: new Date().toISOString(),
          endTime: new Date().toISOString(),
          duration: 1000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
      signature: 'some-sig',
      // no certificate
    };

    const result = await verifyAttestation(attestation);
    expect(result.valid).toBe(false);
    expect(result.error).toBe('Attestation is not signed');
  });
});

describe('attestation - storeAttestation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('inserts attestation into database', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });

    const attestation: ScanAttestation = {
      id: 'att-store-1',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: {
        name: 'My Project',
        digest: { sha256: 'deadbeef'.repeat(8) },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'standard',
          scannersUsed: ['bandit'],
          startTime: '2026-03-14T10:00:00.000Z',
          endTime: '2026-03-14T10:05:00.000Z',
          duration: 300000,
        },
        findings: { total: 5, bySeverity: { critical: 0, high: 1, medium: 2, low: 1, info: 1 } },
        score: 800,
        qualityLevel: 'good',
      },
      signature: 'base64sig==',
      signatureAlgorithm: 'ed25519-local',
      certificate: '-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----',
    };

    await storeAttestation(attestation);
    expect(mockDbExecute).toHaveBeenCalledTimes(1);
  });

  it('stores unsigned attestation (null signature fields)', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });

    const attestation: ScanAttestation = {
      id: 'att-unsigned',
      scanId: 'scan-2',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: {
        name: 'Test',
        digest: { sha256: 'abc'.repeat(21) + 'a' },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-2',
          profile: 'quick',
          scannersUsed: [],
          startTime: '2026-03-14T10:00:00.000Z',
          endTime: '2026-03-14T10:00:01.000Z',
          duration: 1000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
      // No signature, certificate, etc.
    };

    await storeAttestation(attestation);
    expect(mockDbExecute).toHaveBeenCalledTimes(1);
  });
});

describe('attestation - getAttestationByScanId', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('returns null when no attestation found', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });
    const result = await getAttestationByScanId('scan-nonexistent');
    expect(result).toBeNull();
  });

  it('returns attestation with correct fields when found', async () => {
    mockDbExecute.mockResolvedValueOnce({
      rows: [{
        id: 'att-1',
        scan_id: 'scan-1',
        subject_name: 'My Project',
        subject_digest: 'deadbeef'.repeat(8),
        predicate: {
          type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
          scanMetadata: { scanId: 'scan-1', profile: 'standard', scannersUsed: [], startTime: '', endTime: '', duration: 0 },
          findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
          score: 1000,
          qualityLevel: 'excellent',
        },
        signature: 'sig123',
        signature_algorithm: 'ed25519-local',
        certificate: '-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----',
        rekor_log_id: null,
        created_at: '2026-03-14T10:00:00.000Z',
      }],
    });

    const result = await getAttestationByScanId('scan-1');
    expect(result).not.toBeNull();
    expect(result!.id).toBe('att-1');
    expect(result!.scanId).toBe('scan-1');
    expect(result!.subject.name).toBe('My Project');
    expect(result!.signature).toBe('sig123');
    expect(result!.signatureAlgorithm).toBe('ed25519-local');
  });
});

describe('attestation - generateAttestationBundle', () => {
  it('generates valid JSON bundle with in-toto format', () => {
    const attestation: ScanAttestation = {
      id: 'att-bundle',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: {
        name: 'My Project',
        digest: { sha256: 'deadbeef'.repeat(8) },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'standard',
          scannersUsed: ['bandit'],
          startTime: '2026-03-14T10:00:00.000Z',
          endTime: '2026-03-14T10:05:00.000Z',
          duration: 300000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
      signature: 'base64sig==',
      signatureAlgorithm: 'ed25519-local',
      certificate: '-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----',
    };

    const bundleStr = generateAttestationBundle(attestation);
    const bundle = JSON.parse(bundleStr);

    expect(bundle.mediaType).toBe('application/vnd.codehardener.attestation+json');
    expect(bundle.attestation._type).toBe('https://in-toto.io/Statement/v0.1');
    expect(bundle.attestation.subject).toEqual([attestation.subject]);
    expect(bundle.attestation.predicateType).toBe('https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1');
    expect(bundle.signatureAlgorithm).toBe('ed25519-local');
    expect(bundle.signatures).toHaveLength(1);
    expect(bundle.signatures[0].keyid).toBe('local-ed25519');
    expect(bundle.signatures[0].sig).toBe('base64sig==');
  });

  it('generates bundle with empty signatures when unsigned', () => {
    const attestation: ScanAttestation = {
      id: 'att-unsigned-bundle',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: {
        name: 'Test',
        digest: { sha256: 'abc'.repeat(21) + 'a' },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'quick',
          scannersUsed: [],
          startTime: '2026-03-14T10:00:00.000Z',
          endTime: '2026-03-14T10:00:01.000Z',
          duration: 1000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
    };

    const bundleStr = generateAttestationBundle(attestation);
    const bundle = JSON.parse(bundleStr);

    expect(bundle.signatures).toEqual([]);
    expect(bundle.signatureAlgorithm).toBe('unknown');
    expect(bundle.rekorBundle).toBeNull();
  });

  it('includes rekor bundle when rekorLogId is present', () => {
    const attestation: ScanAttestation = {
      id: 'att-rekor',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: {
        name: 'Test',
        digest: { sha256: '1234'.repeat(16) },
      },
      predicate: {
        type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1',
        scanMetadata: {
          scanId: 'scan-1',
          profile: 'standard',
          scannersUsed: [],
          startTime: '2026-03-14T10:00:00.000Z',
          endTime: '2026-03-14T10:05:00.000Z',
          duration: 300000,
        },
        findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
        score: 1000,
        qualityLevel: 'excellent',
      },
      signature: 'sig',
      signatureAlgorithm: 'sigstore-cosign',
      certificate: 'cert-data',
      rekorLogId: '12345',
    };

    const bundleStr = generateAttestationBundle(attestation);
    const bundle = JSON.parse(bundleStr);

    expect(bundle.rekorBundle).toEqual({
      logId: '12345',
      logIndex: '12345',
    });
    expect(bundle.signatures[0].keyid).toBe(''); // non-ed25519-local gets empty keyid
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// INC-E — versioned predicate (REQ-SB-028, REQ-SB-SEC-033, INT-009)
// ═══════════════════════════════════════════════════════════════════════════

describe('INC-E predicate versioning — v1 stays parseable and stays verifiable', () => {
  /**
   * THE COMPATIBILITY PROOF.
   *
   * A row signed before INC-E, reconstructed exactly as it was stored, must
   * still verify. The signature is produced here over the LITERAL v1 payload
   * format written out by hand — not by calling into the module — so this test
   * fails if the module's v1 payload ever changes by a single character.
   */
  it('verifies a v1 attestation signed with the pre-INC-E payload format', async () => {
    const signer = makeSigner();
    const id = 'att-legacy-1';
    const scanId = 'scan-legacy-1';
    const digest = 'deadbeef'.repeat(8);

    // The pre-INC-E payload, spelled out. Do not replace this with a call to
    // the module: this literal IS the contract under test.
    const legacyPayload = `${id}:${scanId}:${digest}`;

    const attestation: ScanAttestation = {
      id,
      scanId,
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Legacy Project', digest: { sha256: digest } },
      predicate: FROZEN_V1_PREDICATE,
      signature: signer.sign(legacyPayload),
      signatureAlgorithm: 'ed25519-local',
      certificate: signer.certificate,
    };

    expect(await verifyAttestation(attestation)).toEqual({ valid: true, error: undefined });
  });

  it('still reads a v1 predicate as v1 and a v2 predicate as v2; a new one is v3', async () => {
    expect(predicateVersion(FROZEN_V1_PREDICATE)).toBe('v1');
    expect(predicateVersion(FROZEN_V2_PREDICATE)).toBe('v2');

    const v3 = await createScanAttestation('scan-v3', 'proj-1', 'Test', makeScanResult());
    expect(predicateVersion(v3.predicate)).toBe('v3');
    expect(PREDICATE_TYPE_V3).toBe('https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3');
  });

  it('verifies a v2 attestation signed the 0.2.1 way (payload spelled out, not taken from the module)', async () => {
    const signer = makeSigner();
    const attestation: ScanAttestation = {
      id: 'att-v2-legacy',
      scanId: 'scan-v2-legacy',
      projectId: 'proj-1',
      timestamp: '2026-10-01T10:05:00.000Z',
      subject: { name: 'Legacy v2', digest: { sha256: 'ab'.repeat(32) } },
      predicate: structuredClone(FROZEN_V2_PREDICATE),
      signatureAlgorithm: 'ed25519-local',
      certificate: signer.certificate,
    };
    attestation.signature = signer.sign(literalV2Payload(attestation));

    expect(await verifyAttestation(attestation)).toEqual({ valid: true, error: undefined });
    // ...and its predicate is still bound: v2 kept its tamper detection.
    (attestation.predicate as ScanPredicateV2).score = 1000;
    expect((await verifyAttestation(attestation)).valid).toBe(false);
  });

  it('bundles a v2 predicate as v2', () => {
    const bundle = JSON.parse(generateAttestationBundle({
      id: 'att-v2-bundle', scanId: 'scan-v2-legacy', projectId: 'proj-1', timestamp: '2026-10-01T10:05:00.000Z',
      subject: { name: 'Legacy v2', digest: { sha256: 'ab'.repeat(32) } }, predicate: FROZEN_V2_PREDICATE,
    }));
    expect(bundle.attestation.predicateType).toBe(PREDICATE_TYPE_V2);
    expect('leftOut' in bundle.attestation.predicate).toBe(false);
  });

  it('bundles a v1 predicate as v1 — the bump does not relabel history', () => {
    const bundle = JSON.parse(
      generateAttestationBundle({
        id: 'att-legacy-bundle',
        scanId: 'scan-legacy-1',
        projectId: 'proj-1',
        timestamp: '2026-03-14T10:00:00.000Z',
        subject: { name: 'Legacy', digest: { sha256: 'ab'.repeat(32) } },
        predicate: FROZEN_V1_PREDICATE,
      })
    );
    expect(bundle.attestation.predicateType).toBe(PREDICATE_TYPE_V1);
  });

  it('FAILS CLOSED on an attestation whose predicate is absent', async () => {
    const signer = makeSigner();
    const id = 'att-nopredicate';
    const scanId = 'scan-nopredicate';
    const digest = 'cd'.repeat(32);

    const attestation = {
      id,
      scanId,
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Test', digest: { sha256: digest } },
      // The shape `getAttestationByScanId` produced for every pipeline-written
      // row: signature and certificate present, predicate missing entirely.
      predicate: undefined,
      signature: signer.sign(`${id}:${scanId}:${digest}`),
      signatureAlgorithm: 'ed25519-local',
      certificate: signer.certificate,
    } as unknown as ScanAttestation;

    const result = await verifyAttestation(attestation);
    // The signature over id:scanId:digest is genuinely valid. It is still not a
    // verified attestation, because there is no statement to have verified.
    expect(result.valid).toBe(false);
    expect(result.error).toMatch(/predicate is absent or of an unrecognised type/);
  });

  it('an unsigned attestation still reports "not signed", not a predicate error', async () => {
    // Ordering guard: the predicate check must sit AFTER the signature check, or
    // the API's unsigned branch and the v1 compat cases change their message.
    const result = await verifyAttestation({
      id: 'att-unsigned-order',
      scanId: 'scan-1',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Test', digest: { sha256: 'ef'.repeat(32) } },
      predicate: undefined,
    } as unknown as ScanAttestation);

    expect(result.error).toBe('Attestation is not signed');
  });
});

describe('INC-E — the byte-flip pair (operator decision D1)', () => {
  /**
   * ── THE PRE-EXISTING GAP, RECORDED DELIBERATELY ──────────────────────────
   *
   * This test asserts that tampering with a **v1** predicate does NOT invalidate
   * its signature. That is not a bug being introduced — it is the state of every
   * v1 row already in the database, and it is the defect that motivated D1.
   *
   * The pre-INC-E local signing payload was `id:scanId:subject.digest.sha256`,
   * and that digest was computed over `{scanId, projectId, findings, score,
   * timestamp}` — the predicate was never an input. Under `sigstore-cosign` the
   * whole attestation is signed, so the predicate WAS bound there; but the
   * backend image is node:20-alpine with no cosign, so `ed25519-local` is the
   * only live path and the predicate has never been bound on it.
   *
   * It is asserted rather than merely noted so that the gap cannot be quietly
   * "fixed" for v1 later. Retro-binding v1 would mean re-deriving payloads for
   * rows that were signed the other way, i.e. breaking every existing
   * attestation — exactly the silent break the CISO gate forbids. v1 keeps its
   * weakness on the record; v2 is where the weakness ends.
   */
  it('v1: flipping a byte of the predicate does NOT invalidate the signature (pre-existing, on the record)', async () => {
    const signer = makeSigner();
    const id = 'att-flip-v1';
    const scanId = 'scan-flip-v1';
    const digest = '11'.repeat(32);

    const attestation: ScanAttestation = {
      id,
      scanId,
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Test', digest: { sha256: digest } },
      predicate: structuredClone(FROZEN_V1_PREDICATE),
      signature: signer.sign(`${id}:${scanId}:${digest}`),
      signatureAlgorithm: 'ed25519-local',
      certificate: signer.certificate,
    };

    expect((await verifyAttestation(attestation)).valid).toBe(true);

    // Rewrite the signed claim: a perfect score, and an analyzer list naming
    // tools that never ran. Nothing about the signature notices.
    const tampered = attestation.predicate as ScanPredicateV1;
    tampered.score = 1000;
    tampered.qualityLevel = 'excellent';
    tampered.scanMetadata.scannersUsed = ['everything', 'ran', 'perfectly'];

    expect((await verifyAttestation(attestation)).valid).toBe(true);
  });

  /**
   * ── THE PROOF THAT D1 LANDED ─────────────────────────────────────────────
   *
   * The same attack against a v2 predicate is refused, because the v2 payload
   * includes `sha256(canonicalJson(predicate))`. This is the counterpart of the
   * test above and the two are only meaningful as a pair.
   */
  /**
   * ── THE PROOF THAT D1 LANDED ─────────────────────────────────────────────
   *
   * The same attack against a v2 predicate is refused, because the v2 payload
   * includes `sha256(canonicalJson(predicate))`. This is the counterpart of the
   * test above and the two are only meaningful as a pair.
   *
   * NOTE ON CONSTRUCTION: the fixture is signed with `localSigningPayload` —
   * whatever the module currently specifies — NOT with a hardcoded v2 format.
   * That is deliberate. If the binding were removed and this test hardcoded the
   * bound payload, it would fail at its own pre-condition ("signature does not
   * match") rather than at the claim it exists to make ("tampering is
   * detected") — red for the wrong reason, which is not evidence. Signing with
   * the module's own payload guarantees the pre-condition always holds and the
   * refutation lands on the tamper assertion. Verified by removing the binding:
   * both tests below then fail on `expected true to be false` at the tamper
   * check, with the pre-condition still green.
   */
  it('v2 binding (on a built predicate, now v3): flipping a byte of the predicate DOES invalidate the signature', async () => {
    const signer = makeSigner();
    const built = await createScanAttestation('scan-flip-v2', 'proj-1', 'Test', makeScanResult());

    built.signature = signer.sign(localSigningPayload(built)!);
    built.signatureAlgorithm = 'ed25519-local';
    built.certificate = signer.certificate;

    expect((await verifyAttestation(built)).valid).toBe(true);

    const tampered = built.predicate as ScanPredicateV2;
    tampered.score = 1000;

    const after = await verifyAttestation(built);
    expect(after.valid).toBe(false);
    expect(after.error).toBe('Signature verification failed');
  });

  it('v2 binding (on a built predicate, now v3): moving a skipped analyzer into the executed set invalidates the signature', async () => {
    // The specific lie REQ-SB-028 exists to prevent, aimed at a signed record.
    const signer = makeSigner();
    const built = await createScanAttestation('scan-flip-v2b', 'proj-1', 'Test', makeScanResult());

    built.signature = signer.sign(localSigningPayload(built)!);
    built.signatureAlgorithm = 'ed25519-local';
    built.certificate = signer.certificate;

    expect((await verifyAttestation(built)).valid).toBe(true);

    const predicate = built.predicate as ScanPredicateV2;
    const promoted = predicate.analyzers.notExecuted.pop()!;
    promoted.outcome = 'executed';
    predicate.analyzers.executed.push(promoted);

    expect((await verifyAttestation(built)).valid).toBe(false);
  });

  it('the v2 payload is the v1 payload plus the predicate digest', async () => {
    // Pins the actual construction, so "bound" cannot degrade to "we call it
    // bound" without this failing.
    const v2: ScanAttestation = {
      id: 'att-shape-v2', scanId: 'scan-shape', projectId: 'proj-1', timestamp: 't',
      subject: { name: 'Test', digest: { sha256: 'cd'.repeat(32) } }, predicate: FROZEN_V2_PREDICATE,
    };
    expect(localSigningPayload(v2)).toBe(
      `${v2.id}:${v2.scanId}:${v2.subject.digest.sha256}:`
      + sha256Hex(canonicalJson(v2.predicate))
    );
  });

  it('the v3 payload is built the same way, over the whole predicate (leftOut included)', async () => {
    const built = await createScanAttestation('scan-shape', 'proj-1', 'Test', makeScanResult());
    expect(built.predicate.type).toBe(PREDICATE_TYPE_V3);
    expect(localSigningPayload(built)).toBe(
      `${built.id}:${built.scanId}:${built.subject.digest.sha256}:`
      + sha256Hex(canonicalJson(built.predicate))
    );
    expect(canonicalJson(built.predicate)).toContain('"leftOut":{');
  });
});

describe('INC-E — the v1 signing payload is a frozen carve-out', () => {
  /**
   * The compatibility guarantee reduced to one assertion.
   *
   * `v1LocalSigningPayload` takes no predicate and reads none, so no predicate
   * change can reach it. This pins the literal it produces, so if anyone ever
   * "tidies" the v1 branch into the v2 one, every stored v1 attestation would
   * stop verifying and THIS test says so first.
   */
  it('produces exactly `id:scanId:subject.digest.sha256` for a v1 predicate', () => {
    const attestation: ScanAttestation = {
      id: 'att-frozen',
      scanId: 'scan-frozen',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Test', digest: { sha256: 'ab'.repeat(32) } },
      predicate: FROZEN_V1_PREDICATE,
    };

    expect(localSigningPayload(attestation)).toBe(`att-frozen:scan-frozen:${'ab'.repeat(32)}`);
  });

  it('is unaffected by any change to the v1 predicate contents', () => {
    // Same identity fields, wildly different predicate: identical payload.
    const base = {
      id: 'att-frozen',
      scanId: 'scan-frozen',
      projectId: 'proj-1',
      timestamp: '2026-03-14T10:00:00.000Z',
      subject: { name: 'Test', digest: { sha256: 'ab'.repeat(32) } },
    };

    const a: ScanAttestation = { ...base, predicate: FROZEN_V1_PREDICATE };
    const b: ScanAttestation = {
      ...base,
      predicate: {
        ...FROZEN_V1_PREDICATE,
        score: 1,
        qualityLevel: 'critical',
        scanMetadata: { ...FROZEN_V1_PREDICATE.scanMetadata, scannersUsed: [] },
      },
    };

    expect(localSigningPayload(a)).toBe(localSigningPayload(b));
  });

  it('refuses to produce a payload for an unrecognised predicate', () => {
    expect(
      localSigningPayload({
        id: 'x',
        scanId: 'y',
        projectId: 'p',
        timestamp: 't',
        subject: { name: 'n', digest: { sha256: 'z' } },
        predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v99' },
      } as unknown as ScanAttestation)
    ).toBeNull();
  });
});

describe('INC-E canonicalJson', () => {
  it('is insensitive to key insertion order', () => {
    expect(canonicalJson({ b: 1, a: 2 })).toBe(canonicalJson({ a: 2, b: 1 }));
    expect(canonicalJson({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
  });

  it('sorts keys at every depth, not just the top level', () => {
    expect(canonicalJson({ z: { d: 1, c: 2 }, a: [{ y: 1, x: 2 }] }))
      .toBe('{"a":[{"x":2,"y":1}],"z":{"c":2,"d":1}}');
  });

  it('preserves array order, which IS significant', () => {
    expect(canonicalJson(['b', 'a'])).toBe('["b","a"]');
  });

  it('drops undefined-valued keys exactly as JSON.stringify does', () => {
    // The predicate reaches the verifier via JSON.parse of a JSONB column, where
    // an undefined-valued key cannot survive. Canonicalizing it as present would
    // make a signature verify before storage and fail after.
    expect(canonicalJson({ a: 1, b: undefined })).toBe('{"a":1}');
    expect(canonicalJson({ a: 1, b: undefined })).toBe(canonicalJson(JSON.parse(JSON.stringify({ a: 1, b: undefined }))));
  });

  it('round-trips a built v2 predicate through JSON unchanged', () => {
    const predicate = {
      type: PREDICATE_TYPE_V2,
      scanMetadata: { scanId: 's', profile: 'p', startTime: 'a', endTime: 'b', duration: 1 },
      analyzers: { executed: makeAnalyzers(), notExecuted: [], excluded: [] },
      coverage: makeCoverage(),
      transport: makeTransport(),
      consent: makeConsent(),
      findings: { total: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } },
      score: 900,
      qualityLevel: 'excellent',
    };
    expect(canonicalJson(JSON.parse(JSON.stringify(predicate)))).toBe(canonicalJson(predicate));
  });

  it('refuses a non-finite number rather than silently emitting null', () => {
    expect(() => canonicalJson({ score: NaN })).toThrow(/non-finite/);
    expect(() => canonicalJson({ score: Infinity })).toThrow(/non-finite/);
  });
});

describe('INC-E v2 predicate contents', () => {
  it('partitions analyzers and never lists a skipped analyzer as executed (REQ-SB-028)', async () => {
    const attestation = await createScanAttestation('scan-p', 'proj-1', 'Test', makeScanResult());
    const predicate = attestation.predicate as ScanPredicateV2;

    expect(predicate.analyzers.executed.map((a) => a.scanner)).toEqual(['bandit', 'trivy']);
    expect(predicate.analyzers.notExecuted.map((a) => a.scanner)).toEqual(['gitleaks']);
    expect(predicate.analyzers.executed.every((a) => a.outcome === 'executed')).toBe(true);
    // The whole requirement in one line.
    expect(predicate.analyzers.executed.map((a) => a.scanner)).not.toContain('gitleaks');
  });

  it('states its exclusions rather than leaving them to be inferred (Q7)', async () => {
    const attestation = await createScanAttestation('scan-x', 'proj-1', 'Test', makeScanResult());
    const predicate = attestation.predicate as ScanPredicateV2;

    const patch = predicate.analyzers.excluded.find((e) => e.scanner === 'llm-patch');
    expect(patch).toBeDefined();
    expect(patch!.reason).toMatch(/NOT evidence that it did not run/);
  });

  it('carries coverage, transport and consent (REQ-SB-SEC-033)', async () => {
    const attestation = await createScanAttestation('scan-c', 'proj-1', 'Test', {
      ...makeScanResult(),
      coverage: makeCoverage({ gapCount: 1, ceiling: 749, ceilingApplied: true, explanation: '1 coverage gap(s)' }),
      transport: makeTransport({ llm: 'bridge', bridgeUrlConfigured: true }),
      consent: makeConsent({ llmAnalysis: 'granted' }),
    });
    const predicate = attestation.predicate as ScanPredicateV2;

    expect(predicate.coverage.ceilingApplied).toBe(true);
    expect(predicate.coverage.gapCount).toBe(1);
    expect(predicate.transport).toEqual({ llm: 'bridge', bridgeUrlConfigured: true, apiKeyConfigured: false });
    expect(predicate.consent).toEqual({
      llmAnalysis: 'granted',
      source: 'projects.llm_analysis_enabled',
      mechanics: 'pre-consent-record',
      observedAt: '2026-03-14T10:05:00.000Z',
    });
  });

  it('attests coverage.evaluated:false and an EMPTY executed set for a scan with no coverage record (critic-gate rider)', async () => {
    // Every scan row written before REQ-SB-SEC-072 has scanners_executed = NULL.
    // Such an attestation must say "coverage unknown" and claim nothing ran —
    // not print a confident list of analyzers nobody observed.
    const attestation = await createScanAttestation('scan-nocov', 'proj-1', 'Test', {
      ...makeScanResult(),
      analyzers: [],
      coverage: makeCoverage({
        evaluated: false,
        totalScanners: 0,
        executedCount: 0,
        notApplicableCount: 0,
        gapCount: 0,
        explanation: 'Coverage not evaluated: no scanner coverage recorded for this scan.',
      }),
    });
    const predicate = attestation.predicate as ScanPredicateV2;

    expect(predicate.coverage.evaluated).toBe(false);
    expect(predicate.analyzers.executed).toEqual([]);
    expect(predicate.analyzers.notExecuted).toEqual([]);
  });

  it('REFUSES to attest LLM analyzer execution without consent (REQ-SB-SEC-033)', async () => {
    await expect(
      createScanAttestation('scan-noconsent', 'proj-1', 'Test', {
        ...makeScanResult(),
        analyzers: [
          ...makeAnalyzers(),
          {
            scanner: 'llm-verifier',
            outcome: 'executed',
            skipReason: null,
            classification: null,
            filesAnalyzed: null,
            findings: 0,
            durationMs: 10,
            transport: 'bridge',
          },
        ],
        consent: makeConsent({ llmAnalysis: 'not_granted' }),
      })
    ).rejects.toThrow(/Refusing to attest LLM analyzer execution without consent/);
  });

  it('does not refuse when an LLM analyzer merely SKIPPED without consent', async () => {
    // The opt-out path itself: llm-verifier reports llm_not_opted_in. That is a
    // record of not running, and it must remain attestable.
    const attestation = await createScanAttestation('scan-optout', 'proj-1', 'Test', {
      ...makeScanResult(),
      analyzers: [
        ...makeAnalyzers(),
        {
          scanner: 'llm-verifier',
          outcome: 'skipped',
          skipReason: 'llm_not_opted_in',
          classification: 'gap',
          filesAnalyzed: null,
          findings: 0,
          durationMs: 5,
          transport: null,
        },
      ],
      consent: makeConsent({ llmAnalysis: 'not_granted' }),
    });
    const predicate = attestation.predicate as ScanPredicateV2;
    expect(predicate.analyzers.notExecuted.map((a) => a.scanner)).toContain('llm-verifier');
    // REQ-SB-SEC-033's AC is a conjunction on ONE artifact: the non-consented
    // scan's attestation must BOTH verify cryptographically AND not claim the
    // analyzer as executed. Asserting predicate content alone was hollow — in
    // this environment createScanAttestation returns UNSIGNED (measured: the
    // bare conjunction failed here with "Attestation is not signed"), so the
    // "does not claim executed" half was being read off a statement nobody
    // could verify. Sign it with the module's own payload (the makeSigner
    // pattern at the v2 tamper test) and assert the conjunction on the signed
    // artifact.
    const signer = makeSigner();
    attestation.signature = signer.sign(localSigningPayload(attestation)!);
    attestation.signatureAlgorithm = 'ed25519-local';
    attestation.certificate = signer.certificate;
    expect(await verifyAttestation(attestation)).toEqual({ valid: true, error: undefined });
    expect(predicate.analyzers.executed.map((a) => a.scanner)).not.toContain('llm-verifier');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// v3 — the "left out by default" section (owner's ruling 2026-11-15)
// ═══════════════════════════════════════════════════════════════════════════

describe('v3 predicate — leftOut', () => {
  async function signedV3(leftOut: AttestedLeftOut = makeLeftOut()) {
    const signer = makeSigner();
    const built = await createScanAttestation('scan-v3', 'proj-1', 'Test', { ...makeScanResult(), leftOut });
    built.signature = signer.sign(localSigningPayload(built)!);
    built.signatureAlgorithm = 'ed25519-local';
    built.certificate = signer.certificate;
    expect((await verifyAttestation(built)).valid).toBe(true);
    return built;
  }

  it('carries the section it is given, unconditionally, beside everything v2 carries', async () => {
    const built = await createScanAttestation('scan-v3', 'proj-1', 'Test', makeScanResult());
    const predicate = built.predicate as ScanPredicateV3;
    expect(predicate.leftOut).toEqual(makeLeftOut());
    // v2's sections are all still there.
    for (const key of ['scanMetadata', 'analyzers', 'coverage', 'transport', 'consent', 'findings', 'score', 'qualityLevel']) {
      expect(key in predicate, key).toBe(true);
    }
    expect('scannersUsed' in predicate.scanMetadata).toBe(false);
  });

  it('emits the section when nothing was left out: an empty list, not an absent key', async () => {
    const built = await createScanAttestation('scan-v3-empty', 'proj-1', 'Test', {
      ...makeScanResult(), leftOut: makeLeftOut({ entries: [], dismissedByDefaultRule: [] }),
    });
    const stored = JSON.parse(JSON.stringify(built.predicate));
    expect(stored.leftOut).toEqual({ recorded: true, entries: [], malformedDropped: [], dismissedByDefaultRule: [] });
  });

  it('keeps the v2 build-time consent refusal', async () => {
    await expect(createScanAttestation('scan-v3-noconsent', 'proj-1', 'Test', {
      ...makeScanResult(),
      analyzers: [...makeAnalyzers(), {
        scanner: 'llm-triage', outcome: 'executed', skipReason: null, classification: null,
        filesAnalyzed: null, findings: 0, durationMs: 1, transport: 'bridge',
      }],
    })).rejects.toThrow(/Refusing to attest LLM analyzer execution without consent/);
  });

  it('does not put leftOut into the subject digest (identity, computed the same since v1)', async () => {
    // Two attestations that differ ONLY in leftOut, built at the same instant.
    vi.useFakeTimers({ now: new Date('2026-11-15T12:00:00Z') });
    try {
      const a = await createScanAttestation('scan-same', 'proj-1', 'Test', makeScanResult());
      const b = await createScanAttestation('scan-same', 'proj-1', 'Test', { ...makeScanResult(), leftOut: makeLeftOut({ entries: [] }) });
      expect(a.subject.digest.sha256).toBe(b.subject.digest.sha256);
      // ...and the signing payload, which binds the predicate, differs.
      expect(localSigningPayload({ ...a, id: 'x' })).not.toBe(localSigningPayload({ ...b, id: 'x' }));
    } finally {
      vi.useRealTimers();
    }
  });

  it('TAMPER: changing one count in a signed v3 attestation makes verification fail', async () => {
    const built = await signedV3();
    (built.predicate as ScanPredicateV3).leftOut.entries[2].count = 0;
    const after = await verifyAttestation(built);
    expect(after.valid).toBe(false);
    expect(after.error).toBe('Signature verification failed');
  });

  it('TAMPER: turning "not counted" into 0 fails too', async () => {
    const built = await signedV3();
    (built.predicate as ScanPredicateV3).leftOut.entries[1].count = 0;
    expect((await verifyAttestation(built)).valid).toBe(false);
  });

  it('TAMPER: deleting an entry, or the whole section, fails', async () => {
    const a = await signedV3();
    (a.predicate as ScanPredicateV3).leftOut.entries.pop();
    expect((await verifyAttestation(a)).valid).toBe(false);

    const b = await signedV3();
    delete (b.predicate as Partial<ScanPredicateV3>).leftOut;
    expect((await verifyAttestation(b)).valid).toBe(false);
  });

  it('TAMPER: changing a dismissal count, or `recorded`, fails', async () => {
    const a = await signedV3();
    (a.predicate as ScanPredicateV3).leftOut.dismissedByDefaultRule![0].findings = 0;
    expect((await verifyAttestation(a)).valid).toBe(false);

    const b = await signedV3();
    (b.predicate as ScanPredicateV3).leftOut.recorded = false;
    expect((await verifyAttestation(b)).valid).toBe(false);
  });

  it('TAMPER: relabelling a signed v3 predicate as v2 fails (the type is inside the digest)', async () => {
    const built = await signedV3();
    (built.predicate as unknown as { type: string }).type = PREDICATE_TYPE_V2;
    expect(predicateVersion(built.predicate)).toBe('v2');
    expect((await verifyAttestation(built)).valid).toBe(false);
  });

  it('round-trips through JSON with null counts unchanged (canonical form)', async () => {
    const built = await createScanAttestation('scan-v3-json', 'proj-1', 'Test', makeScanResult());
    expect(canonicalJson(JSON.parse(JSON.stringify(built.predicate)))).toBe(canonicalJson(built.predicate));
    expect(canonicalJson(built.predicate)).toContain('"count":null');
  });

  it('bundles a v3 predicate as v3 with its leftOut', async () => {
    const built = await createScanAttestation('scan-v3-bundle', 'proj-1', 'Test', makeScanResult());
    const bundle = JSON.parse(generateAttestationBundle(built));
    expect(bundle.attestation.predicateType).toBe(PREDICATE_TYPE_V3);
    expect(bundle.attestation.predicate.leftOut.entries).toHaveLength(3);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// Review claim e (2026-11-15): verification trusted the key stored in the row
// ═══════════════════════════════════════════════════════════════════════════
//
// The reviewer's probe: rewrite a stored v3 attestation's `leftOut`, re-sign it
// with a key of one's own and store that key as the `certificate`. On 3f07a4b
// `verifyAttestation` returned {"valid":true}: it verified the signature with the
// public key read from the same row. The local Ed25519 path now verifies with
// this server's own key (the one under $SIGNING_KEYS_DIR).

describe('attestation - local verification uses this server\'s key, not the stored one', () => {
  async function signedBy(signer: ReturnType<typeof makeSigner>) {
    const built = await createScanAttestation('scan-key', 'proj-1', 'Test', makeScanResult());
    built.signature = signer.sign(localSigningPayload(built)!);
    built.signatureAlgorithm = 'ed25519-local';
    built.certificate = signer.certificate;
    return built;
  }

  it('a database writer\'s own key: the rewritten, re-signed attestation is not valid', async () => {
    const genuine = await signedBy(makeSigner());
    expect(await verifyAttestation(genuine)).toEqual({ valid: true, error: undefined });

    const forged = structuredClone(genuine);
    (forged.predicate as ScanPredicateV3).leftOut.entries = [];
    const own = makeSigner({ install: false });
    forged.signature = own.sign(localSigningPayload(forged)!);
    forged.certificate = own.certificate;
    const result = await verifyAttestation(forged);
    expect(result.valid).toBe(false);
    expect(result.error).toMatch(/^Signed by a key this server does not hold/);
  });

  it('a rotated key: an attestation signed by a key this server no longer has is reported so, never valid', async () => {
    const signed = await signedBy(makeSigner());
    expect((await verifyAttestation(signed)).valid).toBe(true);
    makeSigner(); // the key is replaced
    expect(await verifyAttestation(signed)).toEqual({
      valid: false, error: expect.stringMatching(/^Signed by a key this server does not hold/),
    });
  });

  it('a tampered predicate under this server\'s key still fails', async () => {
    const signed = await signedBy(makeSigner());
    (signed.predicate as ScanPredicateV3).score = 1;
    expect(await verifyAttestation(signed)).toEqual({ valid: false, error: 'Signature verification failed' });
  });

  it('no key on this server: nothing verifies, and verifying does not create one', async () => {
    const signed = await signedBy(makeSigner());
    rmSync(join(KEYS_DIR, 'attestation-signing.pem'));
    const result = await verifyAttestation(signed);
    expect(result.valid).toBe(false);
    expect(result.error).toMatch(/holds no attestation signing key/);
    expect(() => rmSync(join(KEYS_DIR, 'attestation-signing.pem'))).toThrow(/ENOENT/);
  });

  it('a stored certificate that is not a key is not valid', async () => {
    const signed = await signedBy(makeSigner());
    signed.certificate = '-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----';
    expect(await verifyAttestation(signed)).toEqual({ valid: false, error: 'The public key stored with the attestation cannot be read' });
  });
});
