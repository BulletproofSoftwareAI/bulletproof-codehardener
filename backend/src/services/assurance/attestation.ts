import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  randomUUID,
} from 'crypto';
import { writeFile, readFile, mkdir, mkdtemp, rm, link, rename } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
// REQ-SB-SEC-028. A leaf module (imports nothing), so this cannot form a cycle.
import { redactSecrets } from '../scanners/redact-secrets.js';
import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { execArgv } from '../scanners/argv-exec.js';
import type { LeftOutCountKind } from '../../types/index.js';
const logger = createLogger('attestation');

// Directory for local signing keys (scanner container runs as non-root user)
const KEYS_DIR = process.env.SIGNING_KEYS_DIR || '/app/keys';
const PRIVATE_KEY_PATH = `${KEYS_DIR}/attestation-signing.pem`;
const PUBLIC_KEY_PATH = `${KEYS_DIR}/attestation-signing.pub`;

export interface ScanAttestation {
  id: string;
  scanId: string;
  projectId: string;
  timestamp: string;
  subject: AttestationSubject;
  predicate: ScanPredicate;
  signature?: string;
  signatureAlgorithm?: string;
  certificate?: string;
  rekorLogId?: string;
}

interface AttestationSubject {
  name: string;
  digest: { sha256: string };
}

export const PREDICATE_TYPE_V1 = 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1' as const;
export const PREDICATE_TYPE_V2 = 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2' as const;
export const PREDICATE_TYPE_V3 = 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3' as const;

/** Findings summary. Identical in v1 and v2 — carried over untouched. */
interface AttestedFindings {
  total: number;
  bySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

/** SBOM summary. Identical in v1 and v2 — carried over untouched. */
interface AttestedSbom {
  format: string;
  packageCount: number;
  generatedAt: string;
}

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * PREDICATE v1 — FROZEN. DO NOT MODIFY THIS INTERFACE, EVER.
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * This describes rows that are ALREADY SIGNED and sitting in the database. It is
 * a description of history, not a schema we control any more. Editing it does
 * not change one byte of any stored attestation; it only makes this codebase
 * disagree with what was actually signed.
 *
 * Nothing emits v1 any more (`createScanAttestation` emits v2). v1 exists solely
 * to be READ and VERIFIED. If v1 needs to say something new, that is a v3.
 *
 * KNOWN DEFECT, PRESERVED DELIBERATELY: `scanMetadata.scannersUsed` is a flat
 * list with no executed/skipped discriminator, so a v1 attestation names dead
 * analyzers as "used" (REQ-SB-028, INT-009). That is what v1 says. Correcting it
 * in place would be the silent break the CISO gate forbids — the fix is v2.
 */
export interface ScanPredicateV1 {
  type: typeof PREDICATE_TYPE_V1;
  scanMetadata: {
    scanId: string;
    profile: string;
    scannersUsed: string[];
    startTime: string;
    endTime: string;
    duration: number;
  };
  findings: AttestedFindings;
  score: number;
  qualityLevel: string;
  sbom?: AttestedSbom;
}

/**
 * One analyzer, as attested (REQ-SB-028 / INT-009).
 *
 * The `outcome` field IS the discriminator the requirement asks for. There is no
 * longer any list in the predicate that mixes "ran" with "did not run".
 */
export interface AttestedAnalyzer {
  scanner: string;
  /** The discriminator. `executed` means it ran to completion and reported. */
  outcome: 'executed' | 'errored' | 'skipped';
  /**
   * The reason the analyzer reported, or `null` if it reported none. Carried on
   * `errored` records too: a stage that sets both `success: false` and a
   * `skipReason` (llm-verifier's degraded path does exactly that) would
   * otherwise lose the more informative half.
   */
  skipReason: string | null;
  /**
   * How the coverage rule reads this analyzer, using the same tables
   * (`GAP_REASONS` / `NOT_APPLICABLE_REASONS`) that ceilinged the score. `null`
   * when `outcome === 'executed'`. Present so a reader can tell a genuine
   * coverage gap from something that was never applicable WITHOUT re-deriving
   * the classification and possibly disagreeing with the score.
   */
  classification: 'not_applicable' | 'gap' | 'ambiguous' | 'errored' | null;
  /**
   * Files this analyzer MEASURED itself, and only when it said so
   * (`evidence.coverageSource === 'scanner'`). `null` means NOT MEASURED and
   * MUST NOT be read as zero — see the note on `ScanEvidence.filesAnalyzed`.
   */
  filesAnalyzed: number | null;
  findings: number;
  durationMs: number;
  /**
   * OBSERVED transport (REQ-SB-SEC-033). `null` = not recorded, never inferred.
   * See `ScanEvidence.transport` for why most analyzers legitimately say null.
   */
  transport: 'bridge' | 'api' | 'mixed' | null;
}

/**
 * The coverage assessment that ceilinged the score, as attested.
 *
 * DELIBERATELY A STRUCTURAL COPY of `CoverageAssessment` (quality-score.ts)
 * rather than a re-export of it. A signed schema must not change shape because
 * an internal type was refactored — that is precisely how a predicate mutates in
 * place without anyone deciding to mutate it. The duplication is the mechanism
 * that forces a version bump instead of a silent drift, and it is worth the
 * twelve lines.
 */
export interface AttestedCoverage {
  evaluated: boolean;
  totalScanners: number;
  executedCount: number;
  notApplicableCount: number;
  gapCount: number;
  gaps: Array<{
    scanner: string;
    reason: string;
    tier: 'deep' | 'core' | 'supporting';
    kind: 'errored' | 'gap' | 'ambiguous';
  }>;
  ceiling: number | null;
  ceilingApplied: boolean;
  scoreBeforeCeiling: number;
  explanation: string;
}

/** Transport identity (REQ-SB-SEC-033). */
export interface AttestedTransport {
  /**
   * Summary over the LLM stages that RECORDED a transport. `'none'` when no LLM
   * analyzer executed at all — the shipped-stack value. `'unknown'` when an LLM
   * analyzer executed but recorded nothing, which is honest rather than a guess.
   */
  llm: 'none' | 'bridge' | 'api' | 'mixed' | 'unknown';
  /**
   * What was AVAILABLE at signing time, from configuration. Deliberately kept
   * separate from `llm` above: availability is not identity, and conflating them
   * would let "a bridge was configured" masquerade as "the bridge was used".
   */
  /** R-4: configuration hint about the container that produced this attestation —
   *  NOT evidence of the transport the scan used. See scan-coverage.ts. */
  bridgeUrlConfigured: boolean;
  apiKeyConfigured: boolean;
}

/** Consent state at signing time (REQ-SB-SEC-033). */
export interface AttestedConsent {
  /**
   * `'not_granted'` covers BOTH "explicitly declined" and "never asked"
   * (operator ruling, INC-E Q5). It still does, IN THIS PREDICATE VERSION, and
   * the reason has changed — read on.
   *
   * WAS: `projects.llm_analysis_enabled` was `NOT NULL DEFAULT FALSE` and
   * carried no actor, timestamp or disclosure version, so the two were
   * indistinguishable IN THE DATA.
   *
   * NOW (migration 027, REQ-SB-SEC-034/-036): they are distinguishable in the
   * data. `projects.llm_analysis_consent` holds three states
   * (`granted | denied | consent_pending`), `consent_events` holds the actor,
   * timestamp and disclosure version of every decision, and
   * `scans.consent_at_dispatch` holds the state as it stood when the scan was
   * dispatched. What has NOT changed is this union: v2 still reports the
   * narrowed boolean projection, so `denied` and `consent_pending` both arrive
   * as `not_granted`. That is a deliberate hold, not an oversight — see
   * `mechanics`.
   */
  llmAnalysis: 'granted' | 'not_granted' | 'unknown';
  /** Where the value came from. `'unavailable'` accompanies `'unknown'`. */
  source: 'projects.llm_analysis_enabled' | 'unavailable';
  /**
   * Pins the consent MECHANICS generation this value was produced under.
   *
   * FOR INC-L / INC-H: when the append-only consent event record
   * (`REQ-SB-SEC-036`) and the corrected disclosure text (`REQ-SB-073`) land,
   * the honest field becomes a consent-event id plus a disclosure version. By
   * the SAME gate that governs INC-E — versioned, not mutated in place — that is
   * `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`, NOT an edit to v2. This increment
   * deliberately pre-commits you to that bump; do not widen this union.
   *
   * ── STATUS AS OF MIGRATION 027 ─────────────────────────────────────────────
   * THE RECORD NOW EXISTS. `consent_events` (append-only, actor-attributed,
   * timestamped, disclosure-versioned) and `scans.consent_at_dispatch` shipped
   * with REQ-SB-SEC-036. The pre-commitment above is therefore DUE, not
   * hypothetical, and it is still the only legitimate way to surface them:
   *
   *   - `llmAnalysis` must gain `denied` vs `consent_pending`,
   *   - `source` must be able to say `scans.consent_at_dispatch`, because a
   *     value read from the scan row is not a value read from `projects`, and
   *   - `mechanics` must leave `'pre-consent-record'`.
   *
   * All three change what a SIGNED field means to an existing verifier, which is
   * exactly what v2 may not do. So this file still carries `'pre-consent-record'`
   * and the two builders — `scan.queue.ts:1033` and
   * `attestations.controller.ts:266` — still project the live join through
   * `toAttestedConsent`. That join answers "what is consent NOW", not "what was
   * it at dispatch", and the two diverge the moment a user changes their mind:
   * that divergence is the residual REQ-SB-SEC-036 leaves open and a later
   * version closes (see 0.2.2 below).
   *
   * ── STATUS AS OF 0.2.2 ──────────────────────────────────────────────────────
   * `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3` was taken by the "left out by default"
   * section (owner's ruling 2026-11-15) and carries THIS block unchanged, with
   * the same meaning as in v2. The consent change described above is still not
   * made; it is now the next version after v3, not v3.
   *
   * The read path that version needs is already written and already covered by a
   * real-PostgreSQL test: `readConsentAtDispatch` in `consent/consent-gate.ts`.
   * It deliberately returns a type that is NOT a `ConsentDecision`, so a stale
   * at-dispatch value cannot be handed to `mayTransmitSource` and authorise a
   * live transmission.
   */
  mechanics: 'pre-consent-record';
  /** When the value was read (attestation build time), ISO-8601. */
  observedAt: string;
}

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * PREDICATE v2 — the versioned successor (INC-E).
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * Covers REQ-SB-028, REQ-SB-SEC-033, INT-009 and the attestation half of
 * REQ-SB-029.
 *
 * Added over v1: `analyzers` (the executed/not-executed discriminator),
 * `coverage`, `transport`, `consent`.
 * Removed from v1: `scanMetadata.scannersUsed` — see the note on
 * `ScanPredicateV1`. The honest projection is
 * `analyzers.executed.map(a => a.scanner)`; keeping a field whose NAME asserts
 * "used" beside a list that must contain skipped analyzers to stay complete
 * would preserve the same falsehood one indirection deeper.
 * Carried over byte-identically: `findings`, `score`, `qualityLevel`, `sbom`,
 * and every `scanMetadata` field except `scannersUsed`.
 */
export interface ScanPredicateV2 {
  type: typeof PREDICATE_TYPE_V2;
  scanMetadata: {
    scanId: string;
    profile: string;
    startTime: string;
    endTime: string;
    duration: number;
  };
  analyzers: {
    /** `outcome === 'executed'`. Nothing else may appear here. */
    executed: AttestedAnalyzer[];
    /** `outcome === 'errored' | 'skipped'`. */
    notExecuted: AttestedAnalyzer[];
    /**
     * Analyzers deliberately OUTSIDE the attested set, with the reason. Emitted
     * unconditionally so that omission can never be mistaken for "did not run"
     * (operator ruling, INC-E Q7).
     */
    excluded: Array<{ scanner: string; reason: string }>;
  };
  coverage: AttestedCoverage;
  transport: AttestedTransport;
  consent: AttestedConsent;
  findings: AttestedFindings;
  score: number;
  qualityLevel: string;
  sbom?: AttestedSbom;
}

/**
 * One rule that left something out of the scan by default, as attested (v3).
 *
 * Projected from one `evidence.leftOut` entry (`LeftOutByDefault`,
 * types/index.ts) of one stored `scans.scanners_executed` row, field by field
 * (see `toAttestedLeftOut`), so a field added to the internal type cannot widen
 * this signed schema without a version bump.
 *
 * NOT CARRIED, deliberately:
 *  - `examples`: they are scan-target text (paths, URLs, `<scanner> <rule>
 *    <file>:<line>` strings), which a statement handed to third parties must not
 *    carry.
 *  - `what` and `why`: measured on a realistic stored `scanners_executed` (a
 *    `full` scan, 69 analyzers, 98 entries; attested-left-out.test.ts), they
 *    raise the canonical size of the left-out section from 19,999 to 47,297
 *    bytes (the whole predicate from 32,241 to 59,539), and `what` interpolates
 *    per-scan text (a tool's error message, a config value, a count). Both are served beside the same `scanner` and
 *    `rule`, for the same scan, by the scan API (`scannerResults[].evidence.leftOut`
 *    and `pipelineLeftOut` on `GET /scans/:id`) and by the reports' "Left out by
 *    default" section. The rule id and `source` say where the rule lives; the
 *    signed `count` says how much it left out, and the signed `countKind` says
 *    whether that number is the whole effect: the qualifiers `what` used to
 *    carry alone ("a lower bound", "files under vendor/ are NOT counted") are
 *    signed through it (review claim 9, 2026-11-15).
 */
export interface AttestedLeftOutEntry {
  /** The analyzer, or the `_`-prefixed pipeline stage (`_file_inventory`, `_finding_intake`), that reported it. */
  scanner: string;
  /** Stable id, `<scanner>.<kebab-rule>`. */
  rule: string;
  /** Measured in this scan. `null` = not counted (never 0, never an estimate). */
  count: number | null;
  /**
   * What `count` claims (`LeftOutCountKind`, types/index.ts): `exact`, `lower-bound`
   * (at least), `partial` (at least; a part named in the scan's `what` is not
   * counted) or `upper-bound` (at most). `null` exactly when `count` is null.
   * Always present, so a number is never signed without saying what it claims.
   */
  countKind: LeftOutCountKind | null;
  /** What `count` counts: `files`, `findings`, `commits`, ... */
  unit: string;
  /** Where the rule lives (a shipped file and key, an adapter argument, the tool's own default, the pipeline). */
  source: string;
}

/** Findings stored dismissed by one default rule (status in the dismissed set, reason `[Auto] Default exclusion ...`). */
export interface AttestedDefaultExclusionDismissal {
  scanner: string;
  rule: string;
  findings: number;
}

/**
 * What the scan left out by default (owner's ruling 2026-11-15, "nothing
 * hidden" in the signed record). Emitted on EVERY v3 predicate, so absence can
 * never be read as "nothing left out".
 */
export interface AttestedLeftOut {
  /**
   * Whether the stored scan result carries the left-out record at all. `false`
   * when `scans.scanners_executed` has no `_finding_intake` row: the queue
   * writes that row on every completed scan since 0.2.2, so a scan without it
   * was stored before what a scan leaves out was recorded (or was imported from
   * outside the pipeline). Then `entries` is empty because NOTHING WAS
   * RECORDED, not because nothing was left out.
   */
  recorded: boolean;
  /**
   * One entry per stored `evidence.leftOut` entry, sorted by `scanner`, then
   * `rule`, then `unit`, `source` and `count` (code-unit order; `null` count
   * first), so the signed bytes do not depend on the order the scanners
   * finished in. An entry is attested as the scanner stored it: two entries a
   * scanner stored under one rule stay two entries (a stable rule id appears
   * once per scanner in practice); they are never summed into a number the scan
   * did not report.
   */
  entries: AttestedLeftOutEntry[];
  /**
   * Stored entries that were dropped because they are malformed (no rule, what,
   * why or source: `narrowLeftOut`), per scanner, sorted by scanner. Empty when
   * none. Every reader drops the same entries; this says how many.
   */
  malformedDropped: Array<{ scanner: string; entries: number }>;
  /**
   * Findings the scan stored as dismissed by a default rule (`metadata.defaultExclusion`,
   * stored `ignored` with reason `[Auto] Default exclusion <rule>: ...`), per
   * scanner and rule, read from `findings` when the attestation was built.
   * Sorted by scanner, then rule. `null` = not counted (the read failed; the
   * failure is logged), never an empty list standing in for one.
   */
  dismissedByDefaultRule: AttestedDefaultExclusionDismissal[] | null;
}

/**
 * ─────────────────────────────────────────────────────────────────────────────
 * PREDICATE v3 — v2 plus `leftOut` (owner's ruling 2026-11-15).
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * v2 shipped in 0.2.0 and 0.2.1 and is frozen like v1: stored v2 rows still
 * verify and are still read as v2. Everything v2 carries is carried by v3 with
 * the same meaning, and the same build-time checks apply (the consent refusal
 * in `createScanAttestation`). v3 adds one section, `leftOut`.
 */
export type ScanPredicateV3 = Omit<ScanPredicateV2, 'type'> & {
  type: typeof PREDICATE_TYPE_V3;
  leftOut: AttestedLeftOut;
};

export type ScanPredicate = ScanPredicateV1 | ScanPredicateV2 | ScanPredicateV3;

/**
 * Analyzers that are structurally outside the attested set, and why.
 *
 * Declared as a constant and emitted by `createScanAttestation` on EVERY v2
 * predicate rather than supplied per call site, so that no caller can forget it
 * and leave a reader inferring "did not run" from an absence.
 */
export const ATTESTATION_EXCLUDED_ANALYZERS: ReadonlyArray<{ scanner: string; reason: string }> = [
  {
    scanner: 'llm-patch',
    reason:
      'Candidate patch generation runs after the attestation is signed and is not an '
      + 'assurance analyzer: it proposes fixes, it does not look for findings. Its absence '
      + 'from this predicate is by design and is NOT evidence that it did not run. Its '
      + 'coverage record is appended to scans.scanners_executed after signing.',
  },
];

/**
 * Deterministic JSON serialization, used for the v2 predicate digest.
 *
 * RFC 8785 in spirit: object keys in ascending code-unit order, no insignificant
 * whitespace, `undefined`-valued keys dropped exactly as `JSON.stringify` drops
 * them. Every key in `ScanPredicateV2` is ASCII, so `Array.prototype.sort`'s
 * UTF-16 code-unit order and code-point order coincide.
 *
 * WHY CANONICALIZATION IS NOT OPTIONAL HERE: the predicate is stored in a JSONB
 * column, and PostgreSQL JSONB does not preserve key order — it decomposes the
 * object and re-emits it in its own order. `JSON.stringify` of the value read
 * back is therefore NOT the string that was signed, so a naive hash would verify
 * at signing time and fail after a single database round trip. That failure mode
 * is invisible to a unit test holding an in-memory object, which is exactly why
 * `tests/integration/attestation-version-compat.itest.ts` exists.
 *
 * NUMBERS: every numeric field in `ScanPredicateV2` is an integer (scores,
 * counts, durations, file counts), and integers round-trip through JSONB
 * `numeric` unchanged. Non-finite values are rejected outright rather than
 * silently emitted as `null` the way `JSON.stringify` does — a signature over a
 * value that quietly became `null` is worse than a thrown error.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';

  const type = typeof value;

  if (type === 'string') return JSON.stringify(value);
  if (type === 'boolean') return (value as boolean) ? 'true' : 'false';
  if (type === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('canonicalJson: non-finite number cannot be canonicalized');
    }
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    // Array order is significant and is preserved. `undefined` holes serialize
    // as `null`, matching JSON.stringify.
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  }

  if (type === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
  }

  throw new Error(`canonicalJson: unsupported value of type ${type}`);
}

/**
 * Read the schema version off a predicate. THE ONLY PLACE that inspects `type`.
 *
 * Returns `'unknown'` for a missing, non-object or unrecognised predicate, and
 * every caller treats `'unknown'` as FAIL CLOSED. That matters more than it
 * looks: `storeAttestation` writes the `attestation_json` column while
 * `getAttestationByScanId` historically read the `predicate` column, so an
 * attestation object with NO predicate at all is a shape this codebase really
 * produces. Reporting `valid: true` for a signature over a statement we cannot
 * read would be a verification result with no referent.
 */
export function predicateVersion(predicate: unknown): 'v1' | 'v2' | 'v3' | 'unknown' {
  if (!predicate || typeof predicate !== 'object') return 'unknown';
  const type = (predicate as { type?: unknown }).type;
  if (type === PREDICATE_TYPE_V1) return 'v1';
  if (type === PREDICATE_TYPE_V2) return 'v2';
  if (type === PREDICATE_TYPE_V3) return 'v3';
  return 'unknown';
}

/**
 * Read the signing keypair off disk. Returns null if it has not been created
 * yet; any other error (permissions, unreadable key) is surfaced.
 *
 * The private key file is the single source of truth and the public half is
 * derived from it. Two files cannot be created in one step, so reading both
 * would let a caller arriving mid-creation see half a keypair — which is
 * exactly the race this function exists to avoid. PUBLIC_KEY_PATH is written
 * for operators who need to hand the key out; nothing reads it back.
 */
async function readSigningKeys(): Promise<{ privateKey: string; publicKey: string } | null> {
  let privateKey: string;
  try {
    privateKey = await readFile(PRIVATE_KEY_PATH, 'utf-8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw error;
  }

  const publicKey = createPublicKey(privateKey)
    .export({ type: 'spki', format: 'pem' })
    .toString();

  return { privateKey, publicKey };
}

/**
 * Ensure local signing keypair exists. Generate if missing.
 * Uses Ed25519 for fast, compact signatures.
 */
async function ensureSigningKeys(): Promise<{ privateKey: string; publicKey: string }> {
  const existing = await readSigningKeys();
  if (existing) {
    return existing;
  }

  // Create keys directory
  await mkdir(KEYS_DIR, { recursive: true });

  const { privateKey, publicKey } = generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  // Publish the keypair through a staging directory rather than writing
  // straight to PRIVATE_KEY_PATH. The old existsSync()-then-writeFile sequence
  // left a window in which the path could be replaced by a symlink and the
  // Ed25519 *private* key written through it, and in which two workers
  // starting together would each write a different keypair over the other.
  //
  // link() is the commit: it is atomic, it fails with EEXIST instead of
  // clobbering, it will not follow a symlink at the destination, and it only
  // ever exposes a file whose contents are already complete.
  const stagingDir = await mkdtemp(join(KEYS_DIR, '.staging-'));
  try {
    const stagedPrivate = join(stagingDir, 'private.pem');
    const stagedPublic = join(stagingDir, 'public.pem');
    await writeFile(stagedPrivate, privateKey, { mode: 0o600 });
    await writeFile(stagedPublic, publicKey, { mode: 0o644 });

    try {
      await link(stagedPrivate, PRIVATE_KEY_PATH);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
        throw error;
      }
      // Another worker committed first. Use its key and discard ours, so every
      // worker in the process group signs with the same key.
      const winner = await readSigningKeys();
      if (!winner) {
        throw error;
      }
      return winner;
    }

    // We own the keypair now, so the public half is ours to publish. rename()
    // replaces any stale .pub left behind by an interrupted earlier run, and
    // replaces a symlink rather than writing through it.
    await rename(stagedPublic, PUBLIC_KEY_PATH);
  } finally {
    await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
  }

  logger.info({ keysDir: KEYS_DIR }, 'Generated new Ed25519 signing keypair for attestations');

  return { privateKey, publicKey };
}

/**
 * Create an in-toto style attestation for a scan result.
 *
 * Always emits a **v3** predicate. v1 and v2 are never minted again (see
 * {@link ScanPredicateV1}, {@link ScanPredicateV3}); stored ones are read and
 * verified as what they are.
 */
export async function createScanAttestation(
  scanId: string,
  projectId: string,
  projectName: string,
  scanResult: {
    profile: string;
    /**
     * Every analyzer the scan reported, executed or not. Partitioned into
     * `executed`/`notExecuted` HERE rather than by the caller, so the two halves
     * cannot disagree with each other at one call site and not another.
     */
    analyzers: AttestedAnalyzer[];
    coverage: AttestedCoverage;
    transport: AttestedTransport;
    consent: AttestedConsent;
    startTime: Date;
    endTime: Date;
    duration: number;
    findings: {
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
      total: number;
    };
    score: number;
    qualityLevel: string;
    sbom?: AttestedSbom;
    /**
     * What the scan left out by default (`toAttestedLeftOut`). Required, so no
     * call site can omit it and sign a predicate that says nothing about it.
     */
    leftOut: AttestedLeftOut;
  }
): Promise<ScanAttestation> {
  const attestationId = randomUUID();
  const timestamp = new Date().toISOString();

  // REQ-SB-SEC-033, the operative half: "MUST NOT attest analyzer execution
  // performed under a non-consented path."
  //
  // REFUSE TO BUILD rather than quietly relocate the offender into
  // `notExecuted` — moving it would produce a signed statement that an analyzer
  // did not run when it did, which is the same class of lie in the opposite
  // direction. The queue treats attestation failure as non-fatal, so the
  // observable consequence is NO attestation for that scan, which is the correct
  // fail-closed outcome: better an absent claim than a false one.
  //
  // Not reachable through the shipped pipeline — all five LLM stages gate on the
  // same `projects.llm_analysis_enabled` this consent value is read from — so
  // this is a guard against a future path that forgets, not a workflow branch.
  if (scanResult.consent.llmAnalysis !== 'granted') {
    const offenders = scanResult.analyzers
      .filter((a) => a.scanner.startsWith('llm-') && a.outcome === 'executed')
      .map((a) => a.scanner);
    if (offenders.length > 0) {
      throw new Error(
        `Refusing to attest LLM analyzer execution without consent (REQ-SB-SEC-033): `
        + `consent.llmAnalysis="${scanResult.consent.llmAnalysis}" but `
        + `${offenders.join(', ')} executed`
      );
    }
  }

  // Create content hash for subject.
  //
  // v3: `leftOut` is NOT added here, deliberately. This digest is the subject's
  // identity (`attestations.subject_digest`, the in-toto subject), computed the
  // same way for every version since v1; it was never the binding of the
  // predicate. The predicate is bound by the local signing payload, which since
  // v2 appends sha256(canonicalJson(predicate)) — the WHOLE predicate, `leftOut`
  // included — and by cosign, which signs the whole serialized attestation.
  // Widening this digest would change what `subject_digest` means for some rows
  // and not others and bind nothing the signature does not already bind.
  const contentToHash = JSON.stringify({
    scanId,
    projectId,
    findings: scanResult.findings,
    score: scanResult.score,
    timestamp,
  });
  const contentHash = createHash('sha256').update(contentToHash).digest('hex');

  const attestation: ScanAttestation = {
    id: attestationId,
    scanId,
    projectId,
    timestamp,
    subject: {
      name: projectName,
      digest: { sha256: contentHash },
    },
    predicate: {
      type: PREDICATE_TYPE_V3,
      scanMetadata: {
        scanId,
        profile: scanResult.profile,
        startTime: scanResult.startTime.toISOString(),
        endTime: scanResult.endTime.toISOString(),
        duration: scanResult.duration,
      },
      analyzers: {
        executed: scanResult.analyzers.filter((a) => a.outcome === 'executed'),
        notExecuted: scanResult.analyzers.filter((a) => a.outcome !== 'executed'),
        excluded: [...ATTESTATION_EXCLUDED_ANALYZERS],
      },
      coverage: scanResult.coverage,
      transport: scanResult.transport,
      consent: scanResult.consent,
      findings: {
        total: scanResult.findings.total,
        bySeverity: {
          critical: scanResult.findings.critical,
          high: scanResult.findings.high,
          medium: scanResult.findings.medium,
          low: scanResult.findings.low,
          info: scanResult.findings.info,
        },
      },
      score: scanResult.score,
      qualityLevel: scanResult.qualityLevel,
      ...(scanResult.sbom ? { sbom: scanResult.sbom } : {}),
      leftOut: scanResult.leftOut,
    },
  };

  logger.info({ attestationId, scanId }, 'Created scan attestation');

  return attestation;
}

/**
 * Sign attestation using Sigstore (cosign) if available,
 * falling back to local Ed25519 signing.
 */
export async function signAttestation(
  attestation: ScanAttestation
): Promise<{ signature: string; certificate: string; rekorLogId: string; algorithm: string } | null> {
  // Try Sigstore first
  const sigstoreResult = await signWithSigstore(attestation);
  if (sigstoreResult) {
    return { ...sigstoreResult, algorithm: 'sigstore-cosign' };
  }

  // Fall back to local Ed25519 signing
  const localResult = await signWithLocalKey(attestation);
  if (localResult) {
    return { ...localResult, algorithm: 'ed25519-local' };
  }

  return null;
}

/**
 * Sign with Sigstore/cosign (requires cosign binary + OIDC identity)
 */
async function signWithSigstore(
  attestation: ScanAttestation
): Promise<{ signature: string; certificate: string; rekorLogId: string } | null> {
  // mkdtemp creates a 0700 directory with a random suffix, atomically. The
  // previous `/tmp/attestation-<id>.<ext>` names were predictable, and cosign
  // is told to WRITE the signature and certificate to two of them — another
  // local user could pre-create those paths as symlinks and capture or
  // substitute the signing output (CodeQL js/insecure-temporary-file).
  const workDir = await mkdtemp(join(tmpdir(), 'attestation-'));
  const tempFile = join(workDir, 'attestation.json');
  const sigFile = join(workDir, 'attestation.sig');
  const certFile = join(workDir, 'attestation.crt');

  try {
    await writeFile(tempFile, JSON.stringify(attestation, null, 2));

    // argv, no shell; `2>&1`: cosign prints the Rekor entry on stderr, so both streams are read.
    const signed = await execArgv('attestation', 'cosign',
      ['sign-blob', '--yes', '--output-signature', sigFile, '--output-certificate', certFile, tempFile],
      { timeout: 10000 },
    );
    const stdout = `${signed.stdout}${signed.stderr}`;

    const rekorMatch = stdout.match(/tlog entry created with index: (\d+)/);
    const rekorLogId = rekorMatch ? rekorMatch[1] : null;

    const signature = await readFile(sigFile, 'utf-8');
    const certificate = await readFile(certFile, 'utf-8');

    logger.info(
      { attestationId: attestation.id, rekorLogId },
      'Attestation signed with Sigstore'
    );

    return {
      signature: signature.trim(),
      certificate: certificate.trim(),
      rekorLogId: rekorLogId || '',
    };
  } catch {
    logger.debug(
      { attestationId: attestation.id },
      'Sigstore not available, will use local signing'
    );
    return null;
  } finally {
    // Remove the whole mkdtemp directory, not the three files individually —
    // cosign may leave other output behind and the directory itself must go.
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// LOCAL Ed25519 SIGNING PAYLOADS — versioned, not mutated (CISO §4.5 gate)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * V1 LOCAL SIGNING PAYLOAD — **FROZEN CARVE-OUT. DO NOT EDIT. DO NOT REFACTOR.**
 *
 * This single expression is the entire v1 verification contract, lifted VERBATIM
 * from the pre-INC-E `signWithLocalKey`/`verifyWithLocalKey` pair. It is a
 * separate named function for one reason: so a reviewer can confirm BY
 * INSPECTION, without tracing anything, that no predicate change can reach it.
 * The function does not take a predicate, does not read `attestation.predicate`,
 * and closes over nothing. Therefore v1 verification is not merely "believed
 * unaffected" by INC-E — it is structurally incapable of being affected.
 *
 * `attestation.test.ts` pins the exact literal string this produces.
 */
function v1LocalSigningPayload(attestation: ScanAttestation): string {
  // Sign using deterministic fields that survive DB round-trip without change.
  // subject.digest.sha256 already covers scan content + timestamp via createScanAttestation.
  return `${attestation.id}:${attestation.scanId}:${attestation.subject.digest.sha256}`;
}

/**
 * V2 LOCAL SIGNING PAYLOAD — operator decision D1, bind at sign AND verify.
 *
 * WHAT THIS FIXES. The v1 payload above covers `id`, `scanId` and
 * `subject.digest.sha256`, and that digest is computed over
 * `{scanId, projectId, findings, score, timestamp}` — it never touched the
 * predicate. `signWithSigstore` signs the whole serialized attestation, so under
 * cosign the predicate WAS bound; but the backend image is `node:20-alpine` with
 * no cosign binary, so `signWithSigstore` always fails and `ed25519-local` is the
 * only live signing path in the shipped stack. The practical consequence was
 * that `scanMetadata.scannersUsed` — and, had INC-E stopped at adding fields,
 * the whole coverage/consent/transport block — was UNSIGNED metadata inside a
 * record labelled "signed attestation". Anyone able to write the database could
 * rewrite it and `verifyAttestation` would still return `valid: true`.
 *
 * v2 therefore appends `sha256(canonicalJson(predicate))`. Tampering with any
 * attested claim now changes the payload and the signature fails. The
 * canonicalization is load-bearing, not cosmetic — see {@link canonicalJson}.
 */
function v2LocalSigningPayload(attestation: ScanAttestation): string {
  const predicateDigest = createHash('sha256')
    .update(canonicalJson(attestation.predicate))
    .digest('hex');
  return `${attestation.id}:${attestation.scanId}:${attestation.subject.digest.sha256}:${predicateDigest}`;
}

/**
 * Select the payload format from the predicate version. THE ONLY dispatch point.
 *
 * `null` means "unrecognised predicate" and every caller fails closed on it:
 * we neither sign nor verify a statement whose shape we cannot read.
 *
 * EXPORTED FOR TESTS, deliberately. The tamper-detection tests must sign with
 * whatever payload this module currently specifies, so that the assertion under
 * test is "tampering was detected" and not "the test and the module happen to
 * agree on a format". If a test hardcoded the v2 payload and the binding were
 * later removed, the test would go red at its own PRE-CONDITION — red for the
 * wrong reason, which INC1-06 §3.1 rejects as no evidence. Exporting it makes
 * the refutation land on the tampering assertion itself.
 */
export function localSigningPayload(attestation: ScanAttestation): string | null {
  switch (predicateVersion(attestation.predicate)) {
    case 'v1':
      return v1LocalSigningPayload(attestation);
    case 'v2':
      return v2LocalSigningPayload(attestation);
    // v3 is bound the same way as v2: the payload's last part is the digest of
    // the canonical WHOLE predicate, so it covers `leftOut` (and its `type`, so a
    // v3 predicate relabelled v2 no longer verifies).
    case 'v3':
      return v2LocalSigningPayload(attestation);
    default:
      return null;
  }
}

/**
 * Sign with local Ed25519 keypair.
 * The public key PEM is stored as the "certificate" field for verification.
 */
async function signWithLocalKey(
  attestation: ScanAttestation
): Promise<{ signature: string; certificate: string; rekorLogId: string } | null> {
  try {
    const { privateKey, publicKey } = await ensureSigningKeys();

    const payload = localSigningPayload(attestation);
    if (payload === null) {
      logger.error(
        { attestationId: attestation.id },
        'Refusing to sign: attestation predicate is absent or of an unrecognised type'
      );
      return null;
    }

    // Ed25519 uses crypto.sign directly (null algorithm — Ed25519 has built-in hashing)
    const signature = cryptoSign(null, Buffer.from(payload), privateKey).toString('base64');

    logger.info(
      { attestationId: attestation.id },
      'Attestation signed with local Ed25519 key'
    );

    return {
      signature,
      certificate: publicKey.trim(),
      rekorLogId: '',
    };
  } catch (error) {
    logger.error(
      { error, attestationId: attestation.id },
      'Local signing failed'
    );
    return null;
  }
}

/**
 * Verify an attestation signature.
 * Supports both Sigstore (cosign) and local Ed25519 signatures.
 */
export async function verifyAttestation(
  attestation: ScanAttestation
): Promise<{ valid: boolean; error?: string }> {
  if (!attestation.signature || !attestation.certificate) {
    return { valid: false, error: 'Attestation is not signed' };
  }

  // FAIL CLOSED on an unreadable statement (operator decision D1).
  //
  // Deliberately AFTER the signature check, so an unsigned attestation still
  // reports "Attestation is not signed" — that message is load-bearing for the
  // API (`verifyAttestationEndpoint` branches on the unsigned case) and for the
  // v1 compatibility tests.
  //
  // Why this is needed at all: `storeAttestation` writes the `attestation_json`
  // column, `getAttestationByScanId` historically read the `predicate` column,
  // and `n8n-hooks` wrote a third shape again — so an attestation object whose
  // `predicate` is `undefined` is a shape this codebase really produces. A
  // "valid" verdict on a signature over a statement nobody can read is a
  // verification result with no referent, and it is exactly the kind of hollow
  // green tick this whole increment exists to remove.
  if (predicateVersion(attestation.predicate) === 'unknown') {
    return {
      valid: false,
      error:
        'Attestation predicate is absent or of an unrecognised type; refusing to report '
        + 'a verified signature over a statement that cannot be read',
    };
  }

  // Detect if this is a local Ed25519 signature (certificate is a PEM public key)
  if (attestation.certificate.includes('PUBLIC KEY')) {
    return verifyWithLocalKey(attestation);
  }

  // Otherwise try cosign verification
  return verifyWithSigstore(attestation);
}

/**
 * Verify a local Ed25519 signature against THIS SERVER'S signing key.
 *
 * The key is the one this server signs with (the private key under
 * `$SIGNING_KEYS_DIR`, its public half derived from it: `readSigningKeys`),
 * never the public key stored in the attestation's own row. The stored
 * `certificate` sits in the same row as the predicate and the signature, so
 * whoever can write that row could rewrite the predicate, sign it with a key
 * of their own and store that key beside it: verifying against the stored key
 * then said `valid: true` (review claim e, 2026-11-15; reproduced in
 * attestation.test.ts "a database writer's own key"). This predates 0.2.2.
 *
 * An attestation whose stored key is not this server's key is reported as
 * signed by a key this server does not hold, and is not valid here: that is a
 * forgery, or a genuine attestation signed before the key was rotated or
 * replaced; this server cannot tell which. No key on disk: nothing verifies.
 * Verifying never creates a key (only signing does, `ensureSigningKeys`).
 */
async function verifyWithLocalKey(
  attestation: ScanAttestation
): Promise<{ valid: boolean; error?: string }> {
  try {
    // Must match the payload format used in signWithLocalKey. Same helper, so
    // the two cannot drift apart, and the v1 branch inside it is a frozen
    // verbatim carve-out (see v1LocalSigningPayload).
    const payload = localSigningPayload(attestation);
    if (payload === null) {
      return {
        valid: false,
        error: 'Attestation predicate is absent or of an unrecognised type',
      };
    }

    const held = await readSigningKeys();
    if (!held) {
      logger.warn({ attestationId: attestation.id }, 'No local signing key on this server; attestation not verifiable');
      return {
        valid: false,
        error: 'This server holds no attestation signing key, so a locally signed attestation cannot be verified here',
      };
    }
    const serverKey = createPublicKey(held.publicKey);
    let storedKey: ReturnType<typeof createPublicKey>;
    try {
      storedKey = createPublicKey(attestation.certificate!);
    } catch {
      return { valid: false, error: 'The public key stored with the attestation cannot be read' };
    }
    const der = (k: ReturnType<typeof createPublicKey>) => k.export({ type: 'spki', format: 'der' });
    if (!der(storedKey).equals(der(serverKey))) {
      logger.warn({ attestationId: attestation.id }, 'Attestation signed by a key this server does not hold');
      return {
        valid: false,
        error: 'Signed by a key this server does not hold: the public key stored with the attestation is not '
          + 'this server\'s signing key (a rotated or replaced key, or a signature made elsewhere), so it is not '
          + 'verified here',
      };
    }

    // Ed25519 uses crypto.verify directly (null algorithm — Ed25519 has built-in hashing)
    const valid = cryptoVerify(
      null,
      Buffer.from(payload),
      serverKey,
      Buffer.from(attestation.signature!, 'base64')
    );

    if (valid) {
      logger.info({ attestationId: attestation.id }, 'Attestation verified with this server\'s key');
    } else {
      logger.warn({ attestationId: attestation.id }, 'Attestation signature mismatch');
    }

    return { valid, error: valid ? undefined : 'Signature verification failed' };
  } catch (error) {
    const errorMsg = error instanceof Error ? error.message : 'Local verification failed';
    logger.warn({ error, attestationId: attestation.id }, 'Local attestation verification failed');
    return { valid: false, error: errorMsg };
  }
}

/**
 * Verify with Sigstore/cosign
 */
async function verifyWithSigstore(
  attestation: ScanAttestation
): Promise<{ valid: boolean; error?: string }> {
  // Same reasoning as signWithSigstore, and it matters more here: these three
  // files are the inputs to `cosign verify-blob`, so swapping them at a
  // predictable path would decide the outcome of the verification.
  const workDir = await mkdtemp(join(tmpdir(), 'verify-'));
  const tempFile = join(workDir, 'attestation.json');
  const sigFile = join(workDir, 'attestation.sig');
  const certFile = join(workDir, 'attestation.crt');

  try {
    await writeFile(tempFile, JSON.stringify(attestation, null, 2));
    await writeFile(sigFile, attestation.signature!);
    await writeFile(certFile, attestation.certificate!);

    await execArgv('attestation', 'cosign',
      ['verify-blob', '--signature', sigFile, '--certificate', certFile, '--certificate-identity-regexp', '.*', '--certificate-oidc-issuer-regexp', '.*', tempFile],
      { timeout: 30000 },
    );

    logger.info({ attestationId: attestation.id }, 'Attestation verified with Sigstore');
    return { valid: true };
  } catch (error) {
    const errorMsg = error instanceof Error ? error.message : 'Sigstore verification failed';
    // REQ-SB-SEC-028 (log limb). NOT `{ error }`: `promisify(exec)` rejects with
    // own ENUMERABLE `stdout`/`stderr`/`cmd`, so pino renders cosign's full output
    // and the whole command line verbatim. Measured:
    //   {"error":{"code":3,"cmd":"…","stdout":"…","stderr":"…"}}
    // `message` already begins "Command failed: <cmd>\n<stderr>", so the redacted
    // message keeps the diagnostic without the raw-output channel.
    logger.warn(
      { error: redactSecrets(errorMsg), attestationId: attestation.id },
      'Sigstore attestation verification failed',
    );
    return { valid: false, error: errorMsg };
  } finally {
    // Remove the whole mkdtemp directory, not the three files individually —
    // cosign may leave other output behind and the directory itself must go.
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

/**
 * Store attestation in database
 */
export async function storeAttestation(attestation: ScanAttestation): Promise<void> {
  await db.execute(sql`
    INSERT INTO attestations (
      id, scan_id, attestation_type, subject_name, subject_digest,
      predicate_type, attestation_json, signature, signature_algorithm,
      certificate, rekor_log_id, created_at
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
      ${attestation.timestamp}
    )
  `);

  logger.info({ attestationId: attestation.id }, 'Attestation stored in database');
}

/**
 * Get attestation by scan ID
 */
export async function getAttestationByScanId(scanId: string): Promise<ScanAttestation | null> {
  const result = await db.execute(sql`
    SELECT * FROM attestations WHERE scan_id = ${scanId}
  `);

  if (result.rows.length === 0) {
    return null;
  }

  const row = result.rows[0] as Record<string, unknown>;

  return {
    id: row.id as string,
    scanId: row.scan_id as string,
    projectId: '',
    timestamp: row.created_at as string,
    subject: {
      name: row.subject_name as string,
      digest: { sha256: row.subject_digest as string },
    },
    // INC-E §6 collision 1. `storeAttestation` above writes `attestation_json`
    // and never `predicate`, so reading `row.predicate` alone returned
    // `undefined` for EVERY row this module wrote — a silent hole that only did
    // not bite because nothing consumed the field. It is now on the verify path
    // (predicateVersion → fail closed), so it is read the same way every other
    // reader in the codebase reads it: json column first, legacy column second.
    // A row with neither yields `undefined`, which `verifyAttestation` refuses.
    predicate: (row.attestation_json ?? row.predicate) as ScanPredicate,
    signature: row.signature as string | undefined,
    signatureAlgorithm: row.signature_algorithm as string | undefined,
    certificate: row.certificate as string | undefined,
    rekorLogId: row.rekor_log_id as string | undefined,
  };
}

/**
 * Generate attestation bundle (for download/verification)
 */
export function generateAttestationBundle(attestation: ScanAttestation): string {
  const bundle = {
    mediaType: 'application/vnd.codehardener.attestation+json',
    attestation: {
      _type: 'https://in-toto.io/Statement/v0.1',
      subject: [attestation.subject],
      predicateType: attestation.predicate.type,
      predicate: attestation.predicate,
    },
    signatureAlgorithm: attestation.signatureAlgorithm || 'unknown',
    signatures: attestation.signature
      ? [
          {
            keyid: attestation.signatureAlgorithm === 'ed25519-local' ? 'local-ed25519' : '',
            sig: attestation.signature,
            cert: attestation.certificate,
          },
        ]
      : [],
    rekorBundle: attestation.rekorLogId
      ? {
          logId: attestation.rekorLogId,
          logIndex: attestation.rekorLogId,
        }
      : null,
  };

  return JSON.stringify(bundle, null, 2);
}
