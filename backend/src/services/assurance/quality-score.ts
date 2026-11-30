import { createLogger } from '../../utils/logger.js';
import type { QualityLevel, ScannerCoverageEntry, ScannerResult } from '../../types/index.js';
// REQ-SB-061 reads the file count through REQ-SB-067's OWN classifier rather than
// re-deriving "is this a measurement?" here. A second copy of that predicate would
// be free to disagree with the one the API, the reports and the attestation use,
// and the whole point of this rule is that a 0 it acts on is the same 0 every
// other surface shows. Aliased because this module already has a
// `classifyCoverage` (entry → gap), and the two answer different questions.
import { classifyCoverage as classifyMeasuredFiles } from '../reports/coverage-state.js';

const logger = createLogger('quality-score');

interface FindingCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

interface QualityBonuses {
  /** SBOM was generated (syft ran successfully) */
  hasSbom?: boolean;
  /** Attestation was signed (Sigstore/Ed25519) */
  hasSignedAttestation?: boolean;
  /** Secrets detection ran with no findings */
  cleanSecrets?: boolean;
  /** IaC scanning ran with no findings */
  cleanIac?: boolean;
  /** Supply chain tools ran (cosign, in-toto) */
  hasSupplyChainVerification?: boolean;
  /** Multiple scan profiles used (defense in depth) */
  multipleProfilesUsed?: boolean;
  /** Mutation testing passed with score >= 70% */
  highMutationScore?: boolean;
  /** All packages verified to exist in registries */
  cleanPackageValidation?: boolean;
  /** No copyleft license snippets detected */
  cleanLicenseSnippets?: boolean;
  /** All exploitable findings are 'theoretical' or 'unlikely' */
  noConfirmedExploits?: boolean;
  /** All test suites pass (jest/pytest ran with 0 failures) */
  allTestsPassing?: boolean;
  /** Test coverage >= 80% across all test runners */
  highTestCoverage?: boolean;
}

/**
 * RE-EXPORTED, NOT DECLARED (Q35 item (c), 2026-08-17). The declaration moved to
 * `types/index.ts` — see its docstring for why (four authors imported it from the
 * barrel that never exported it, and declaring it there removes a latent
 * runtime cycle instead of relying on type-erasure to hide one).
 *
 * The re-export is kept so the eight modules that import the type from HERE, on a
 * line adjacent to their `calculateQualityScore` import, are unaffected. It costs
 * nothing: `export type` emits no runtime binding, so the suites that mock this
 * module wholesale are untouched.
 */
export type { ScannerCoverageEntry };

/**
 * The ONLY way to score without scanner-coverage data.
 *
 * REQ-SB-SEC-072. `coverage` used to be an optional third parameter, so a bare
 * two-argument call silently scored as if coverage were perfect. Twelve read
 * paths did exactly that, and one of them (the MCP server) is what Claude and
 * Cursor read — so the agent-facing number was the un-ceilinged one. Optionality
 * turned a defect into something every future caller has to REMEMBER not to do.
 *
 * Making the parameter required converts it into something the COMPILER catches:
 * `calculateQualityScore(counts)` no longer type-checks. A caller that genuinely
 * has no scanner results must now say so out loud, and give a reason, which is
 * carried into `CoverageAssessment.explanation` and surfaced to whoever reads
 * the score. There is no longer any way to be silently coverage-blind.
 */
export interface CoverageNotEvaluated {
  readonly kind: 'coverage-not-evaluated';
  /**
   * Why this caller has no scanner results. Reproduced verbatim in the returned
   * `CoverageAssessment.explanation` — a score that skipped coverage enforcement
   * always says which caller skipped it and why.
   */
  readonly reason: string;
}

/**
 * Declare, explicitly and on the record, that this call has no scanner-coverage
 * data. Prefer passing the scan's real `scanners_executed`; reach for this only
 * when the number being computed is genuinely not a scan-level score.
 */
export function coverageNotEvaluated(reason: string): CoverageNotEvaluated {
  return { kind: 'coverage-not-evaluated', reason };
}

function isCoverageNotEvaluated(
  value: CoverageInput
): value is CoverageNotEvaluated {
  return !Array.isArray(value) && (value as CoverageNotEvaluated)?.kind === 'coverage-not-evaluated';
}

/**
 * Entries PLUS the coverage assessment(s) already persisted for the scan(s) they
 * came from (REQ-SB-063, `scans.coverage_assessment`, migration 026).
 *
 * WHY THIS EXISTS — the REQ-SB-061 hard-FAIL verdict was unreachable off the
 * pipeline. {@link assessZeroCoverage} needs a DENOMINATOR (`filesPresent`), and
 * in practice that denominator is the `_file_inventory` pseudo-row. Every read
 * path narrows persisted JSONB through `toCoverageEntries`, which strips
 * `_`-prefixed rows on purpose (they are audit evidence, not analyzers). With the
 * denominator gone `filesPresent === 0`, the `filesPresent > 0` conjunct fails,
 * and the rule could never return true on ANY read path for ANY scan — total
 * unreachability by construction, not a fail-open edge case. Three of those paths
 * then `UPDATE scans.score`, so a scan STORED at 0 was rewritten to 1000.
 *
 * THE FIX IS TO CARRY THE VERDICT, NOT TO RE-DERIVE IT. Restoring the denominator
 * on the read path was the other option and it was rejected: it would put a second
 * copy of the 0-of-N decision on a second set of inputs, free to disagree with the
 * one that was scored and SIGNED at pipeline time, and it would inherit every
 * numerator hazard the gate recorded (scanners whose `evidence.filesAnalyzed`
 * does not mean "files read"; an inventory walk that failed and reported 0). The
 * pipeline evaluated this rule ONCE, with the inventory row in hand, and persisted
 * the answer. A read path's job is to honour that answer, not to re-litigate it.
 *
 * `persisted` is a LIST so one shape serves both a single scan (length 1) and a
 * rollup over several (`loadCoverageForScans`). A rollup is zero-coverage when ANY
 * constituent is — the same "a rollup may never be cleaner than its own worst
 * constituent" rule that already governs `combineScanCoverage`.
 *
 * A `null` element means that scan carries no persisted assessment (it predates
 * migration 026, or its write failed). Absence is NOT a verdict: it contributes
 * nothing and the recomputed reading stands, exactly as
 * `toPersistedCoverageAssessment` and `clampToStoredAssessment` both already treat
 * an absent stored value.
 *
 * NO `kind` DISCRIMINATOR AND NO CONSTRUCTOR, unlike its neighbour
 * {@link CoverageNotEvaluated}, and the difference is deliberate. That type is
 * built by exactly one factory whose whole job is to force a caller to state a
 * reason out loud; this one is a plain pairing of two values a caller already has
 * in hand. Shipping it as an interface a call site writes as an object literal
 * means adding it introduces NO new runtime export from this module — which
 * matters because several suites mock `quality-score.js` wholesale, and a new
 * runtime export would break every one of them for a change that alters no
 * behaviour they test. The type is imported `import type`, erased at compile time.
 */
export interface CoverageWithPersistedVerdict {
  readonly entries: ScannerCoverageEntry[];
  readonly persisted: readonly (CoverageAssessment | null)[];
  /**
   * The scans' STORED `quality_level` values (operator ratification 2026-08-17).
   *
   * WHY A THIRD FIELD AND NOT A SECOND USE OF `persisted`. `persisted` carries the
   * REQ-SB-061 zero-coverage verdict, which is a fact about FILE COUNTS and lives
   * inside `coverage_assessment`. Q22's terminal verdict is a fact about ANALYZER
   * OUTCOMES — no analyzer ran, or every one of them skipped or failed
   * ({@link terminalVerdictForUnassessedScan} in `scan.queue.ts`) — and it is
   * persisted in a different column, `scans.quality_level`. Neither one implies the
   * other, and `coverage_assessment` has never recorded the second. A read path
   * that carried only the first therefore recomputed a GRADED band over a stored
   * TERMINAL one, which is the laundering this field closes.
   *
   * CARRIED, NOT RE-DERIVED — the same choice, for the same reason, that
   * {@link CoverageWithPersistedVerdict} was introduced to make for REQ-SB-061.
   * Re-deriving Q22 from the narrowed entries would put a second copy of that
   * decision on a second set of inputs, free to disagree with the one the pipeline
   * made with the live `ScannerResult[]` in hand and wrote to the row.
   *
   * OPTIONAL, and that is safe HERE specifically: this is evidence a loader
   * supplies, not a decision a call site makes. Both loaders in `scan-coverage.ts`
   * populate it unconditionally, so every caller that reads coverage out of the
   * database inherits it without changing a line — which is precisely the "fix it
   * at the read, not at each call site that must remember" shape this type already
   * uses for `persisted`. The two call sites that build the pairing by hand
   * (`scans.controller.ts`, `mcp/coverage-verdict.ts`) omit it and are unaffected:
   * both already bound their result with `clampToStoredAssessment`, which reads the
   * same column.
   *
   * Values are `unknown` because they arrive straight off a JSONB/text column.
   * {@link isTerminalStoredVerdict} does the narrowing, fail-closed in the only
   * direction that matters: anything that is not the terminal band is ignored.
   */
  readonly storedVerdicts?: readonly unknown[];
}

/** Every shape {@link calculateQualityScore} accepts for its coverage argument. */
export type CoverageInput =
  | ScannerCoverageEntry[]
  | CoverageNotEvaluated
  | CoverageWithPersistedVerdict;

/**
 * Structural, because the type carries no tag. Both properties are required, and
 * an array (the bare-entries case) is excluded first, so the only value that can
 * satisfy this is the pairing itself — {@link CoverageNotEvaluated} carries
 * neither key.
 */
function isCoverageWithPersistedVerdict(
  value: CoverageInput
): value is CoverageWithPersistedVerdict {
  if (Array.isArray(value)) return false;
  const candidate = value as Partial<CoverageWithPersistedVerdict>;
  return Array.isArray(candidate?.entries) && Array.isArray(candidate?.persisted);
}

/** How one non-executed scanner was classified by the coverage rule. */
export interface CoverageGap {
  scanner: string;
  /** The skipReason as reported by the scanner, or 'errored' / 'unreported'. */
  reason: string;
  /** Depth band the scanner belongs to — drives how far the ceiling drops. */
  tier: CoverageTier;
  /**
   * - `errored`     — scanner ran and failed (success === false)
   * - `gap`         — skipReason is a known coverage gap (failure/misconfiguration)
   * - `ambiguous`   — skipReason unrecognised; treated as a gap, fail-closed
   */
  kind: 'errored' | 'gap' | 'ambiguous';
}

export interface CoverageAssessment {
  /**
   * False when the caller supplied no coverage data at all. Enforcement is
   * IMPOSSIBLE in that case, and the absence is reported rather than hidden —
   * a consumer showing a score with `evaluated: false` is showing an
   * unverified-coverage score and should say so.
   */
  evaluated: boolean;
  /** Scanners considered (registered for the profile and reported back). */
  totalScanners: number;
  /** Scanners that produced results. */
  executedCount: number;
  /** Scanners that skipped for a reason that is NOT a coverage gap. */
  notApplicableCount: number;
  /** Scanners that constitute a real coverage gap. */
  gapCount: number;
  gaps: CoverageGap[];
  /** Worst (lowest) ceiling implied by the gaps; null when there are none. */
  ceiling: number | null;
  /** True only when the ceiling actually reduced the score. */
  ceilingApplied: boolean;
  /** Score before the coverage ceiling was applied (after penalties + bonuses). */
  scoreBeforeCeiling: number;
  /**
   * Human-readable justification for the cap. Never empty when
   * `ceilingApplied` is true — a number that silently dropped is as bad as a
   * skip that silently happened.
   */
  explanation: string;
  /**
   * REQ-SB-061 — 0-of-N coverage, the hard-fail state.
   *
   * True when ALL of the following held:
   *  - coverage was EVALUATED (there were entries to read);
   *  - at least one analyzer reported a MEASURED file count, so this is a fact
   *    about measurements and not about their absence;
   *  - every one of those measurements was ZERO; and
   *  - the target demonstrably CONTAINED files (`filesPresent > 0`).
   *
   * See {@link assessZeroCoverage} for why each conjunct is there.
   */
  zeroCoverage: boolean;
  /**
   * The scan's STORED terminal verdict, when it has one (operator ratification
   * 2026-08-17). `'unknown'` or absent — never a graded band.
   *
   * This is the field that makes `assessCoverage` the ONE seam owning the terminal
   * decision, so that all of `calculateQualityScore`'s call sites inherit it rather
   * than each remembering to clamp. It is the same argument REQ-SB-025 made when it
   * moved the per-analyzer `coverageGapPenalty` out of the scan worker and into the
   * scorer: a rule that lives at one call site protects one call site.
   *
   * WHAT IT IS NOT. It is not `zeroCoverage` and it does not move the SCORE.
   * `zeroCoverage` is a measured fact about file counts that carries a ceiling of
   * {@link COVERAGE_CEILINGS.deep}; this is a verdict about whether the scan was
   * assessed AT ALL, and operator ruling Q2 is explicit that a hard FAIL is "a
   * terminal `qualityLevel`, plus a non-zero CI exit code. NOT score 0. Score
   * carries trend data". Setting `zeroCoverage` here instead would have been
   * cheaper and dishonest: it would print the "ZERO COVERAGE: n analyzer(s)
   * reported a MEASURED file count of 0" sentence for a scan that measured nothing
   * at all and reported no file counts either way.
   *
   * OPTIONAL because it is an OUTPUT of {@link assessCoverage} and no caller
   * constructs it. Absence means "no stored terminal verdict was carried in", which
   * is the reading every pre-existing assessment already has.
   */
  terminalVerdict?: QualityLevel | null;
}

interface QualityScoreResult {
  score: number;
  qualityLevel: QualityLevel;
  breakdown: {
    criticalPenalty: number;
    highPenalty: number;
    mediumPenalty: number;
    lowPenalty: number;
    infoPenalty: number;
    bonusTotal: number;
    bonusDetails: Record<string, number>;
    baseScore: number;
  };
  coverage: CoverageAssessment;
}

// Square-root penalty scaling.
// Every additional finding adds penalty, but with diminishing marginal cost.
// Unlike logarithmic scaling (which flattened too aggressively — 125 mediums
// cost only 64pts), sqrt keeps penalties meaningful at volume:
//   penalty = weight * sqrt(count), capped at cap
//
// Severity ceilings enforce hard limits: any critical finding caps the score
// at 600 ("Moderate"), any high finding caps at 800 ("Good"). You cannot have
// an "Excellent" score with open high/critical findings.
//
// Reference points (penalty only, before caps):
//   1 critical → 200pts    5 critical → 447pts
//   1 high     → 60pts     15 high    → 232pts
//   10 medium  → 57pts     125 medium → 201pts
//   50 low     → 28pts     425 low    → 82pts

const SEVERITY_CONFIG = {
  critical: { weight: 200, cap: 450 },
  high:     { weight: 60,  cap: 300 },
  medium:   { weight: 18,  cap: 250 },
  low:      { weight: 4,   cap: 150 },
  info:     { weight: 1,   cap: 20  },
};

// Hard ceilings: presence of ANY findings at this severity caps the max score
const SEVERITY_CEILINGS: Partial<Record<string, number>> = {
  critical: 600,  // Any criticals → max "Moderate"
  high:     800,  // Any highs → max "Good"
};

// ---------------------------------------------------------------------------
// COVERAGE ENFORCEMENT (REQ-SB-SEC-071)
// ---------------------------------------------------------------------------
// Mission law:
//   "Score 1000 / zero open findings MUST BE UNREACHABLE while any analyzer was
//    skipped or any file went uncovered. Every skip must be LOUD and must
//    DEGRADE THE VERDICT. A scan whose deepest analyzer was skipped is NOT a
//    passing scan. Coverage is a first-class metric. NEVER silently under-scan
//    and report clean."
//
// This law exists because CodeHardener once reported success with the semantic
// analyzer skipped and silently missed 76 real findings.
//
// Why a CEILING and not a penalty: bonuses are worth 280 points. Any subtractive
// penalty small enough to be proportionate is one a well-decorated project can
// simply climb back over, which would restore the exact defect. The ceiling is
// therefore applied AFTER penalties AND bonuses, and is a hard min().

/** Depth band of a scanner. Drives how far a gap drops the ceiling. */
export type CoverageTier = 'deep' | 'core' | 'supporting';

// Quality-level thresholds, hoisted so the coverage ceilings can be expressed
// in terms of the verdict bands they are meant to deny.
const QUALITY_THRESHOLDS = {
  excellent: 900,
  good: 750,
  moderate: 500,
  poor: 250,
} as const;

// Ceilings by the worst tier that gapped. These deliberately reuse the values
// SEVERITY_CEILINGS already assigns to open findings, because an analyzer that
// did not run is an UNKNOWN of that analyzer's severity class, and an unknown
// must not score better than a known:
//
//   deep       → 600  Same cap as an open CRITICAL. A deep semantic analyzer is
//                     the only thing that finds a whole class of vulnerability;
//                     if it did not run, the result set has an unbounded hole in
//                     it. This is precisely the 76-missed-findings incident, so
//                     it is priced as the incident was: not a passing scan.
//   core       → 800  Same cap as an open HIGH. Core detectors overlap with each
//                     other more than deep analyzers do, so one missing core
//                     detector degrades but does not blind the scan.
//   supporting → 899  One point below the "excellent" floor. Chosen by DERIVATION
//                     from QUALITY_THRESHOLDS.excellent rather than picked, so
//                     that even the mildest coverage gap demonstrably degrades
//                     the VERDICT (the printed quality level) and not merely the
//                     number. The law says every skip must degrade the verdict;
//                     a ceiling of 900 would still print "excellent".
//
// Count of gaps is not modelled HERE. The worst tier wins the ceiling and that
// is all — a "2 supporting gaps are 1.4x worse than 1" CEILING would be precision
// this data cannot support. Count is priced separately and subtractively by
// COVERAGE_GAP_PENALTY below (REQ-SB-023), because a ceiling cannot price it:
// min() is idempotent, so once findings have already pushed the score under the
// ceiling, the 1st and the 50th skipped analyzer cost identically nothing.
const COVERAGE_CEILINGS: Record<CoverageTier, number> = {
  deep: 600,
  core: 800,
  supporting: QUALITY_THRESHOLDS.excellent - 1,
};

// ---------------------------------------------------------------------------
// REQ-SB-023 — THE PER-ANALYZER COST OF A SKIP
// ---------------------------------------------------------------------------
// BRD row: "Skip→score effect MUST be per-analyzer, replacing the all-or-nothing
// guard. Any skipped or unassessed analyzer MUST degrade the score." Acceptance
// is a k-matrix: monotonically non-increasing in k, and strictly below the k = 0
// score for every k >= 1.
//
// The ceiling above cannot deliver that and never could. It is a min(), so it
// binds only while the score is ABOVE it; the probe that reopened this row found
// k = 0 and k = 1 both scoring 800, because one open HIGH had already taken the
// score to the severity ceiling and the coverage ceiling of 899 had nothing left
// to bite. The all-or-nothing guard in scan.queue.ts was the only per-count
// pricing in the product, and it fired at k = n only: skipping n-1 of n analyzers
// cost nothing, skipping the last one cost everything.
//
// So: the TIER is priced by the ceiling, the COUNT is priced here. The two are
// deliberately different mechanisms answering different questions — "how deep is
// the deepest hole" and "how many holes".
//
// WEIGHT — one unassessed analyzer costs what one open HIGH finding costs. Not a
// new calibration: this module's own rule is that "an analyzer that did not run
// is an UNKNOWN of that analyzer's severity class, and an unknown must not score
// better than a known", and the ceiling for the modal (core) gap is already
// SEVERITY_CEILINGS.high. The penalty takes the weight from the same severity the
// ceiling takes its cap from.
//
// CAP — the distance between the two closest tier ceilings. This is the load-
// bearing constraint, not a convenience: it makes it arithmetically impossible
// for any VOLUME of mild gaps to outrank a single gap one tier deeper, which is
// the precision the ceiling comment above correctly refuses to claim. It also has
// the consequence that this penalty can only ever surface BELOW the ceiling — a
// scan whose findings are clean still lands on its ratified ceiling (899 quick,
// 600 deep-gap, 1000 full) no matter how many analyzers gapped, so Q17's ratified
// numbers and the whole ceiling table are preserved exactly.
const COVERAGE_GAP_PENALTY = {
  weight: SEVERITY_CONFIG.high.weight,
  cap: COVERAGE_CEILINGS.supporting - COVERAGE_CEILINGS.core,
} as const;

/**
 * Points to subtract for the NUMBER of analyzers that went unassessed.
 *
 * Exported so the k-matrix acceptance test exercises the production rule rather
 * than a local copy of it.
 *
 * `not_in_profile` is excluded, and that exclusion is a ruling, not a taste.
 * Operator Q4 (2026-08-07): "a profile that deliberately excludes a scanner is
 * not a coverage gap — it is the user's declared intent." Operator Q17
 * (2026-08-15) then priced disclosed exclusion at exactly one thing: the 101-point
 * drop from 1000 to the supporting ceiling of 899, ratified as the product's
 * headline score for `quick`/`standard`/`comprehensive`/`deep`. Counting the ~50
 * excluded analyzers of a `quick` scan here would re-price a ratified number by
 * the back door and would cap the most-run profile far below the ceiling the
 * operator signed. Every OTHER gap reason is counted, including the deliberate
 * ones (`llm_not_opted_in`) — a disclosed choice is still an un-run analyzer, and
 * only never-having-been-dispatched-by-profile carries an operator ruling.
 */
export function coverageGapPenalty(gaps: readonly CoverageGap[]): number {
  const counted = gaps.filter((g) => g.reason !== NOT_IN_PROFILE_REASON).length;
  return sqrtPenalty(counted, COVERAGE_GAP_PENALTY.weight, COVERAGE_GAP_PENALTY.cap);
}

const TIER_SEVERITY_ORDER: CoverageTier[] = ['deep', 'core', 'supporting'];

// Scanners whose absence blinds the scan to an entire vulnerability class.
// Semantic/dataflow reasoning over the whole codebase — nothing else substitutes.
const DEEP_SCANNERS = new Set([
  'semgrep',
  'opengrep',
  'llm-vuln-scan',
  // Not a detector itself, but it scopes llm-vuln-scan; without it that scanner
  // degrades to untargeted recon, so its absence degrades the deepest analyzer.
  'llm-threatmodel',
  // REQ-SB-SEC-074. Also not a detector — it is the DENOMINATOR. If the file walk
  // was truncated or failed, every other scanner's coverage is a fraction of an
  // unknown, so the loss is at least as severe as losing the deepest analyzer.
  // Operator decision 2026-08-07: ceiling 600, on §12.14's own reasoning that an
  // unknown must not outscore a known.
  'file-inventory',
]);

// Primary detectors: each owns a category (SAST / SCA / secrets / IaC / DAST /
// finding verification) that no supporting tool covers, but which overlaps with
// sibling core tools enough that one loss is degradation, not blindness.
const CORE_SCANNERS = new Set([
  'bandit', 'gosec', 'eslint-security', 'pmd', 'phpstan', 'ruff', // SAST
  'trivy', 'grype',                                              // SCA / CVE
  'gitleaks',                                                    // secrets
  'checkov',                                                     // IaC
  'syft',                                                        // SBOM
  'zap', 'nuclei',                                               // DAST
  'llm-triage',                                                  // finding verification
]);

// Everything else defaults to 'supporting'. New scanners therefore land in the
// LOWEST band automatically — a scanner is promoted deliberately, never by
// accident of being added.
function scannerTier(scanner: string): CoverageTier {
  if (DEEP_SCANNERS.has(scanner)) return 'deep';
  if (CORE_SCANNERS.has(scanner)) return 'core';
  return 'supporting';
}

// ---------------------------------------------------------------------------
// THE CLASSIFICATION TABLE — applicable vs. coverage gap
// ---------------------------------------------------------------------------
// Distinguishing these two is the difference between a signal and noise.
// Penalising a language-inapplicable scanner (a Python linter on a Go repo)
// would make every polyglot score meaningless and would train people to ignore
// the coverage signal entirely — which is the failure mode this rule exists to
// prevent.
//
// The dividing question is: WAS THERE SOMETHING WE COULD HAVE SCANNED AND DIDN'T?
//
//   NOT_APPLICABLE — determined by the TARGET'S OWN CONTENTS. The scanner looked,
//                    and the thing it scans is genuinely absent from this repo.
//                    Nothing went uncovered. No penalty.
//   GAP            — determined by FAILURE or by MISSING CONFIGURATION. Something
//                    scannable existed (or might have) and we did not scan it.
//
// Any reason NOT in this table is treated as a GAP (fail-closed) — see
// classifyCoverage. A new skipReason added by a scanner author who forgets to
// update this table will therefore make scores WORSE, never falsely better.
// EXPORTED for the INC-D union-completeness gate
// (`skip-reason-table-completeness.test.ts`). These are `Set<string>`, NOT
// `Set<ScannerResult['skipReason']>`, so `tsc` CANNOT catch a union member that
// was added to types/index.ts and forgotten here — the compiler sees only
// strings. That hole is closed by a test, not by the type system, and the test
// needs to read the tables to do it.
export const NOT_APPLICABLE_REASONS = new Set<string>([
  // --- language / ecosystem genuinely absent from the target ---
  'no_python_project',
  'no_java_project',
  'no_c_project',
  'no_rust_project',
  // --- artifact genuinely absent from the target ---
  'no_matching_files',      // scanner's file glob matched nothing
  'no_web_endpoints',       // no HTTP endpoints exist in the code
  'no_llm_integration',     // no LLM SDK usage to test
  'no_property_tests',      // no property tests exist to run
  'no_mock_files',          // no mock definitions exist
  'no_pact_contracts',      // no contracts committed
  'no_postman_collection',  // no collection committed
  'no_policy_dir',          // no OPA policy directory
  'no_k8s_manifests',       // no k8s manifests
  'no_ci_config',           // no CI config
  'no_config_files',        // no config files of the scanned kind
  'no_package_manifest',    // no package manifest to resolve
  'no_test_config',         // no test suite configured (absence is priced by the
                            // allTestsPassing / highTestCoverage bonuses NOT being
                            // awarded, not by a coverage ceiling)
  'no_git_repo',            // target is not a git checkout (e.g. uploaded tarball)
  // --- INC-D ---
  'no_verifiable_findings', // llm-verifier found no confirmed/likely OPEN findings to
                            // verify. Determined by the target's own state: nothing
                            // went unverified, so nothing was missed.
                            //
                            // THIS CLASSIFICATION IS LOAD-BEARING AND THE FAIL-CLOSED
                            // DEFAULT IS WRONG HERE. Omit it from this table and
                            // classifyCoverage treats it as an `ambiguous` gap on every
                            // clean scan; llm-verifier tiers `supporting` (see
                            // DEEP_SCANNERS / CORE_SCANNERS above), so every spotless
                            // repo would be permanently capped at 899 and barred from
                            // "excellent" for the crime of having nothing to verify.
                            // That is exactly the "trains people to ignore the score"
                            // failure mode this table exists to prevent.
]);

/**
 * REQ-SB-031's reason, hoisted to a constant because two rules key on it: its
 * membership of {@link GAP_REASONS} below, and the tier pin in
 * {@link classifyCoverage}. A second string literal would be free to drift from
 * the first, and the drift would be silent — the gap would still be a gap, it
 * would just be priced at 600 instead of 899 on every standard scan.
 */
export const NOT_IN_PROFILE_REASON = 'not_in_profile';

// Reasons that ARE coverage gaps, listed explicitly for the record even though
// fail-closed would catch them anyway. Kept as documentation of intent.
// EXPORTED for the INC-D union-completeness gate — see NOT_APPLICABLE_REASONS above.
export const GAP_REASONS = new Set<string>([
  // --- the tool itself did not run ---
  'binary_not_found',
  'tool_not_installed',
  // --- we bailed out on work we could have done ---
  'coverage_threshold',     // scanner refused the repo for being TOO LARGE. This
                            // is literally "files went uncovered" — the single
                            // most on-the-nose gap in the whole vocabulary.
  // --- REQ-SB-SEC-074: the FILE half of mission law item 4 ---
  'file_inventory_truncated', // the file walk hit its limit, so files beyond it were
                              // never inventoried and never scanned. "Any file went
                              // uncovered", stated directly.
  'file_inventory_failed',    // the walk threw. We cannot show that ANY file was
                              // covered, which is strictly worse than knowing some
                              // were not.
  // --- configuration we did not supply ---
  // --- REQ-SB-075: the analyzer ran but had nothing to evaluate ---
  'no_scanner_templates',   // nuclei resolved no template root holding >=1 template,
                            // so it evaluated zero rules against a live target. The
                            // tempting classification is not-applicable ("no rules
                            // existed"); by the dividing question the answer is plainly
                            // yes — the entire target was scannable and no question was
                            // asked of it. The rules are missing from OUR image, not
                            // from the target.
  // --- REQ-SB-078 / ruling Q35: we do not know that anything was scanned ---
  'tool_unavailable_offline', // npx could not fetch the tool (registry unreachable): it
                              // never ran, so its silence is unknown, not clean.
  'repo_code_not_opted_in', // The scanner runs the repository's own code (install
                            // scripts, tests, builds), which is off unless the operator
                            // sets CODEHARDENER_RUN_REPO_CODE=1. It did not run.
  'repo_code_isolation_unavailable', // The opt-in is set, but repository code runs only in
                            // the repo-runner container and that could not be used
                            // (not started, unhealthy, busy). It did not run, and it
                            // is never run in the scanner instead.
  'analysis_incomplete',    // The tool ran but reported that part of the target could
                            // not be analysed (gosec "Golang errors"). Its findings are
                            // kept, but what it did not analyse is unknown, not clean.
  'vacuous_success',        // The analyzer claimed a clean scan while emitting a frame
                            // that carries no evidence it ran. This is the most severe
                            // member of the vocabulary and the one it was written for:
                            // every other reason says "we did not look at X", this one
                            // says "we cannot show we looked at all, and the result
                            // claimed otherwise". Not-applicable is not a defensible
                            // reading under any target contents.
  'no_target_url',          // DAST target not configured
  'no_container_image',     // container image not configured
  'no_api_spec',            // AMBIGUOUS: could be "repo has no spec" or "spec not
                            // configured". Fail-closed → GAP.
  'empty_api_spec',         // A spec file EXISTS but is zero-length. Something
                            // scannable was meant to be there, so this is a gap
                            // — and a louder one than no_api_spec, because the
                            // repo asserts an API surface it does not describe.
  'unreadable_api_spec',    // Spec file exists but could not be read (permissions,
                            // dangling symlink). We could have scanned it; we did not.
  'target_unreachable',     // configured target was down
  // --- LLM assurance stages that did not complete ---
  'no_llm_api_key',
  'llm_transport_misconfigured', // Two AI transports configured with no LLM_TRANSPORT
                            // choice, or LLM_TRANSPORT naming an unconfigured one.
                            // Nothing was picked, so the analyzer did not run.
  'llm_not_opted_in',       // A deliberate privacy opt-out is still an un-run
                            // analyzer. Not a moral judgement — a coverage fact.
  'llm_budget_exhausted',
  'llm_threatmodel_incomplete',
  'llm_vote_quorum_failed',
  'llm_patch_generation_failed',
  'llm_stage_error',
  // --- INC-D ---
  'llm_bridge_unavailable', // The LLM transport was down, so the analyzer did not run.
                            // Operator decision Q12. NOTE ON LOAD-BEARINGNESS: in
                            // practice this reason rides a `success: false` entry, and
                            // classifyCoverage short-circuits on success===false WITHOUT
                            // consulting this table (kind: 'errored'). The entry here is
                            // therefore defence-in-depth plus documentation of intent —
                            // it makes any future success:true use classify as 'gap'
                            // rather than 'ambiguous'.
  'llm_no_focus_areas',     // llm-vuln-scan reviewed NO code region because it could not
                            // determine where to look. Here the table IS load-bearing:
                            // this reason rides `success: true, skipped: true`, so
                            // classifyCoverage reaches the GAP_REASONS lookup. The
                            // tempting error is calling it not-applicable ("there was
                            // nothing to focus on"). By this table's own dividing
                            // question — WAS THERE SOMETHING WE COULD HAVE SCANNED AND
                            // DIDN'T? — the answer is yes: the entire repository.
  // --- REQ-SB-SEC-032 ---
  'llm_all_findings_filtered', // The review PRODUCED well-formed findings and the output
                               // filter discarded every one of them. This is the most
                               // on-the-nose gap in the vocabulary after
                               // coverage_threshold: the analysis was performed, the
                               // result was destroyed, and the empty finding list is a
                               // FILTERING artefact rather than a property of the code.
                               // Load-bearing exactly as llm_no_focus_areas is — it
                               // rides `success: true, skipped: true`, so
                               // classifyCoverage reaches this lookup. The tempting
                               // error is not-applicable ("nothing survived, so nothing
                               // applied"); by the dividing question the answer is yes,
                               // we had N results and shipped zero.
  // --- REQ-SB-012 ---
  'llm_output_unparseable', // The review RAN and its output could not be read as a
                            // verdict at all (malformed blocks, a prose reply, or an
                            // empty one), and no explicit category=none clean sentinel
                            // was emitted. Load-bearing exactly as the two above are —
                            // it rides `success: true, skipped: true`, so
                            // classifyCoverage reaches this lookup. By the dividing
                            // question — WAS THERE SOMETHING WE COULD HAVE SCANNED AND
                            // DIDN'T? — the answer is yes: the region that agent was
                            // given. Not-applicable would restore the very conflation
                            // the state exists to delete, scoring an unreadable verdict
                            // as if the code had been shown clean.
  // --- REQ-SB-SEC-026 ---
  'llm_output_truncated',   // The host response exceeded the bridge's output byte cap
                            // and was DISCARDED, so the analyzer produced nothing at
                            // all. By the dividing question — WAS THERE SOMETHING WE
                            // COULD HAVE SCANNED AND DIDN'T? — the answer is the whole
                            // region that stage was given. Sibling of
                            // `file_inventory_truncated` above and classified the same
                            // way: a cap fired, and everything past it went unexamined.
                            // Load-bearingness matches `llm_bridge_unavailable`: in
                            // practice it rides `success: false`, so classifyCoverage
                            // short-circuits before this lookup; the entry is
                            // defence-in-depth plus documentation of intent.
  // --- INC-N ---
  'llm_no_files_read',      // llm-vuln-scan produced candidate findings while its agents
                            // read NOT ONE FILE, so the stage refused to emit them
                            // (operator ruling 2026-08-17: fail closed on an empty read
                            // log). Load-bearing exactly as `llm_no_focus_areas` is — it
                            // rides `success: true, skipped: true`, so classifyCoverage
                            // reaches this lookup. By the dividing question — WAS THERE
                            // SOMETHING WE COULD HAVE SCANNED AND DIDN'T? — the answer
                            // is the entire repository: the review was dispatched over
                            // every focus area and read none of it. Not-applicable is
                            // the one classification this state must never receive; it
                            // is a fact about OUR TRANSPORT, never about the target's
                            // contents.
                            //
                            // OPERATOR RULING 2026-08-18 (REQ-SB-061), recorded here and
                            // at the guard so a future reader does not mistake it for an
                            // oversight: THE GAP CEILING IS ACCEPTED. Post-fix the row
                            // becomes `not_measured`, so `assessZeroCoverage` below goes
                            // silent on llm-vuln-scan and the 0-of-N HARD FAIL can no
                            // longer fire on it — today's confabulated `filesAnalyzed: 0`
                            // is what made it a measured analyzer able to trip that rule.
                            // Ruled acceptable: membership here at the deep tier ceilings
                            // the score, consistent with the five sibling llm-vuln-scan
                            // terminal states and with this file's convention that
                            // loudness comes from `skipped` + GAP_REASONS rather than
                            // from a hard fail.
  // --- INC-N round 2 ---
  'llm_all_paths_fabricated', // llm-vuln-scan produced well-formed findings and EVERY one
                            // was anchored at a file the scan target does not contain, so
                            // the whole result set was discarded as unsourced. Load-bearing
                            // exactly as `llm_all_findings_filtered` is — it rides
                            // `success: true, skipped: true`, so classifyCoverage reaches
                            // this lookup. By the dividing question — WAS THERE SOMETHING
                            // WE COULD HAVE SCANNED AND DIDN'T? — the answer is every
                            // region the review was dispatched over: it reported on files
                            // that do not exist, so it reported on none that do.
                            //
                            // NOT_APPLICABLE is the one classification this state must
                            // never receive, for the same reason as `llm_no_files_read`
                            // above: it is a fact about OUR ANALYZER'S OUTPUT, never about
                            // the target's contents. Classifying it not-applicable would
                            // score a confabulation as if the code had been shown clean —
                            // the conflation the whole state exists to delete.
  // --- REQ-SB-031 ---
  NOT_IN_PROFILE_REASON,    // The analyzer is in the fleet but not in the profile this
                            // scan ran under, so it was never dispatched.
                            //
                            // WHY GAP AND NOT NOT_APPLICABLE — the tempting reading, and
                            // the wrong one, is that a lighter profile is an operator's
                            // deliberate choice and therefore "nothing was missed". Apply
                            // this table's own dividing question — WAS THERE SOMETHING WE
                            // COULD HAVE SCANNED AND DIDN'T? — and the answer is an
                            // unqualified yes: the whole repository, by the analyzer that
                            // was not run. Every other member of NOT_APPLICABLE_REASONS is
                            // a fact about the TARGET'S OWN CONTENTS (no Python here, no
                            // k8s manifests here, no findings to verify here). This one is
                            // a fact about OUR CONFIGURATION, which is the exact side of
                            // the line the table draws. It sits beside `llm_not_opted_in`,
                            // already classified here with the identical reasoning: "a
                            // deliberate privacy opt-out is still an un-run analyzer. Not
                            // a moral judgement — a coverage fact."
                            //
                            // REQ-SB-031 also forecloses the question in terms: the
                            // analyzer "MUST prevent score 1000, and MUST NOT be presented
                            // as inapplicable". NOT_APPLICABLE means no penalty at all, so
                            // it cannot prevent 1000; the two clauses of the row are only
                            // simultaneously satisfiable by a gap.
                            //
                            // WHY THE GAP IS TIER-PINNED (see classifyCoverage) — the
                            // ceilings are calibrated on "an analyzer that did not run is
                            // an UNKNOWN of that analyzer's severity class", and taken
                            // literally that puts every standard scan at 600, because
                            // `standard` omits llm-vuln-scan and llm-threatmodel and both
                            // are DEEP_SCANNERS. That calibration was derived from the
                            // 76-missed-findings incident, where the operator believed the
                            // analyzer HAD run. Profile exclusion is the opposite epistemic
                            // situation: it is disclosed, chosen, reproducible from the
                            // profile name, and now itemised row by row in the scan record.
                            // Pricing a disclosed choice identically to an undisclosed
                            // failure would make 600 the score of the MODAL scan, and a
                            // ceiling that fires on almost every scan carries no
                            // information — which is the "trains people to ignore the
                            // coverage signal entirely" failure mode this table's own
                            // header says it exists to prevent. So the gap is real and
                            // pinned to `supporting`: 899, one point below "excellent",
                            // the value COVERAGE_CEILINGS derives specifically to deny the
                            // verdict without pretending the scan was bad.
]);

/** How one scanner entry reads to the coverage rule. */
export type CoverageClassification =
  | 'covered'
  | 'not_applicable'
  | 'errored'
  | 'gap'
  | 'ambiguous';

/**
 * Classify ONE scanner entry. The single source of truth for the question
 * "did this analyzer cover anything, and if not, why not?"
 *
 * Exported because INC-E's signed predicate has to answer the same question,
 * and a second copy of this table would be free to drift from the one that
 * ceilinged the score — an attestation whose classification disagrees with the
 * number it is attesting to. `classifyCoverage` below is its only other caller,
 * so the score and the predicate are classified by literally the same code.
 *
 * Fail-closed by construction: a scanner that errored, a scanner that skipped
 * with no reason at all, and a scanner that skipped with an unrecognised reason
 * are ALL gaps.
 */
export function classifyScannerEntry(
  entry: ScannerCoverageEntry
): { classification: CoverageClassification; reason: string | null } {
  // A scanner that ran and failed is a gap regardless of any skipReason.
  if (entry.success === false) {
    return {
      classification: 'errored',
      reason: entry.skipReason || entry.error || 'errored',
    };
  }

  if (!entry.skipped) return { classification: 'covered', reason: null }; // ran successfully

  const reason = entry.skipReason ?? null;

  // Skipped with NO reason recorded. Invisible to every skipReason
  // aggregation and to the dashboard. Exactly the silent skip the law
  // forbids, so it is a gap.
  if (!reason) return { classification: 'ambiguous', reason: 'unreported' };

  if (NOT_APPLICABLE_REASONS.has(reason)) {
    return { classification: 'not_applicable', reason }; // genuinely nothing to scan
  }

  return {
    classification: GAP_REASONS.has(reason) ? 'gap' : 'ambiguous',
    reason,
  };
}

/**
 * The tier a GAP is priced at.
 *
 * Normally the excluded scanner's own depth band — an analyzer that did not run
 * is an unknown of that analyzer's severity class, and an unknown must not score
 * better than a known.
 *
 * REQ-SB-031 is the single exception, and it is an exception about EPISTEMICS,
 * not about severity. A profile-excluded analyzer is exactly as absent as a
 * crashed one, but the operator KNOWS it is absent: they named the profile, the
 * profile is recorded on the scan, and every excluded analyzer is now itemised in
 * `scanners_executed` with the profile in its hint. The deep=600 calibration was
 * derived from the opposite case — an analyzer the operator believed had run.
 *
 * Taken unpinned, `standard` omits two DEEP_SCANNERS (llm-vuln-scan,
 * llm-threatmodel) and `quick` omits opengrep as well, so EVERY quick and
 * standard scan in the product would cap at 600 / "moderate" regardless of its
 * findings. A ceiling that fires identically on every scan of the two most-used
 * profiles reports nothing about any of them, and it would drown the deep gaps
 * that DO mean an analyzer failed unexpectedly. `supporting` (899) is the value
 * COVERAGE_CEILINGS derives from `QUALITY_THRESHOLDS.excellent - 1` precisely to
 * degrade the VERDICT — 1000 becomes unreachable and "excellent" becomes
 * unreachable, which is the whole of what REQ-SB-031 and AC-003 ask for — without
 * asserting that a scan the operator scoped deliberately is a moderate-quality
 * scan.
 *
 * NOTE the asymmetry this preserves: an analyzer that IS in the profile and then
 * fails, errors, or skips for any other reason still prices at its own tier. Only
 * never-having-been-dispatched is pinned.
 */
function gapTier(scanner: string, reason: string): CoverageTier {
  if (reason === NOT_IN_PROFILE_REASON) return 'supporting';
  return scannerTier(scanner);
}

/**
 * Classify a scan's scanner results into coverage gaps.
 */
function classifyCoverage(entries: ScannerCoverageEntry[]): CoverageGap[] {
  const gaps: CoverageGap[] = [];

  for (const entry of entries) {
    const { classification, reason } = classifyScannerEntry(entry);
    if (classification === 'covered' || classification === 'not_applicable') continue;

    gaps.push({
      scanner: entry.scanner,
      reason: reason as string, // non-null for every gap classification
      tier: gapTier(entry.scanner, reason as string),
      kind: classification,
    });
  }

  return gaps;
}

// ---------------------------------------------------------------------------
// REQ-SB-061 — 0-of-N COVERAGE IS A HARD FAIL
// ---------------------------------------------------------------------------
// BRD row, verbatim: "0-of-N coverage is a hard FAIL, never a pass and never a
// clean result — including when the analyzer reported no error."
//
// The defect this closes, measured 2026-08-15: a scan whose analyzers reported
// "0 of 633 files", with `coverageState: 'measured'`, `filesScanned: 0`, no error
// and no skip, scored 1000 / excellent. Every rule above this line keys on WHETHER
// an analyzer ran. None of them keys on HOW MUCH it covered, so an analyzer that
// ran, succeeded, and read nothing was scored as an analyzer that ran and found
// nothing — `silent_under_scan_reported_as_clean`, the prohibited behaviour, at the
// top of the score.
//
// WHY NOT A NEW `QualityLevel` ('fail'). The row says "hard FAIL", and a distinct
// level was considered and rejected. `QualityLevel` is a closed union consumed by
// `Record<QualityLevel, …>` maps in the badge table, the read-path rank table, the
// dashboard and the PDF; adding a member is a cross-surface change whose blast
// radius is far wider than this defect, and every one of those maps would have to
// pick a rendering for it. The codebase ALREADY HAS a fail state with exactly this
// meaning and it is used for exactly this fact: `scan.queue.ts` sets
// `score = 0, qualityLevel = 'unknown'` for "every scanner skipped — nothing was
// actually scanned". 0-of-N is the same fact discovered by a different instrument —
// nothing was actually scanned — so it gets the same verdict. `unknown` also ranks
// BELOW `critical` in the read-path clamp (scan-coverage.ts QUALITY_LEVEL_RANK) and
// is defined there as the not-assessed state that REQ-SB-026 forbids presenting as
// any graded verdict. A score of 0 makes it not a pass; `unknown` makes it not a
// clean result; the gap entries below make it not silent. That is the whole of what
// "hard FAIL" asks for, expressed in mechanisms that already exist.
//
// SCOPE — deliberately the SCAN, not the individual analyzer. The BRD's test clause
// is phrased singularly ("an analyzer with filesScanned = 0"), but a per-analyzer
// trigger necessarily re-scores scans that DID measure files (a scan where semgrep
// read 633 and llm-vuln-scan read 0), and the blast-radius constraint on this build
// is that no scan which measured >= 1 file may move by a single point. The rule is
// therefore collective: it fires only when the scan as a whole measured zero. The
// per-analyzer half is left OPEN and is recorded as open — a single analyzer reading
// 0 of 633 inside an otherwise-covered scan still scores exactly as it does today.
// Raising a gap for it unconditionally is not a free way to be louder: `gaps[]` is
// what the ceiling is derived from, so an unconditional gap would cap that scan at
// its tier and move a score this build is forbidden to move.

/**
 * Reason recorded on a gap raised by the 0-of-N rule.
 *
 * NOT a member of {@link GAP_REASONS}: those are `skipReason` values a scanner
 * reports about itself, and this is a conclusion the SCORER drew from a scanner
 * that reported no skip reason at all. Keeping it out of that table also keeps the
 * INC-D union-completeness gate honest — it checks `ScannerResult['skipReason']`
 * against the tables, and this string is not one.
 */
export const ZERO_FILES_MEASURED_REASON = 'zero_files_measured';

/**
 * The file count this entry MEASURED, or `null` for "not measured".
 *
 * Delegates the entire measured/not-measured decision to REQ-SB-067's classifier,
 * including its plausibility bounds. `null` is returned for every non-measurement —
 * skipped, failed, no provenance marker, absent count, implausible count — and the
 * caller must treat `null` and `0` as different facts. Conflating them is the
 * defect this whole module keeps closing, in the other direction.
 */
function measuredFileCount(entry: ScannerCoverageEntry): number | null {
  const classification = classifyMeasuredFiles({
    success: entry.success,
    skipped: entry.skipped,
    evidence: entry.evidence,
  });
  return classification.coverageState === 'measured' ? classification.filesScanned! : null;
}

interface ZeroCoverageReading {
  /** True when the scan measured coverage and the measurement was zero. */
  zeroCoverage: boolean;
  /**
   * One gap per analyzer that measured zero. Merged into the assessment ONLY when
   * `zeroCoverage` is true — see the SCOPE note: `gaps[]` drives the ceiling, so
   * merging these unconditionally would re-score scans that did measure files.
   */
  gaps: CoverageGap[];
  /** Largest measured count anywhere in the entry list, including the inventory row. */
  filesPresent: number;
}

/**
 * Read a scan's measured file counts and decide whether it covered NOTHING.
 *
 * Each conjunct earns its place:
 *
 *  - **At least one analyzer measured.** A scan where nothing reported a count is
 *    NOT-MEASURED, which NFR-SB-C005 says renders as unknown and never as a hard
 *    fail. Absence is not zero. Without this conjunct every scan predating
 *    REQ-SB-067 — none of which carry a provenance marker, so none of which measure
 *    — would fail retroactively.
 *
 *  - **Every measurement was zero.** Collective, per the SCOPE note above.
 *
 *  - **`filesPresent > 0`.** `applyFileInventoryCounts` accepts a count only if it
 *    is <= the target's own inventory, so on a genuinely EMPTY target every analyzer
 *    measures a truthful 0. That is 0-of-0, not 0-of-N, and failing it would fire the
 *    rule on a fact that is not a coverage hole. The denominator is read from the
 *    largest measurement present, which in practice is the `_file_inventory` pseudo-row
 *    the pipeline appends carrying the target's total file count.
 *
 *    Consequence, stated rather than hidden: a caller that has stripped the pseudo-row
 *    (`toCoverageEntries` does, deliberately — it is evidence, not an analyzer) has no
 *    denominator, `filesPresent` is 0, and the rule cannot fire. That is fail-OPEN for
 *    that one path, and it is contained: the pipeline evaluates this rule with the row
 *    present, persists the verdict, and `clampToStoredAssessment` forbids any later
 *    recompute from serving a cleaner result than the one stored.
 *
 * Pseudo-scanner rows (`_`-prefixed) are excluded from the NUMERATOR — they are audit
 * evidence, not analyzers, and counting the inventory row as an analyzer that read 633
 * files would let the file walk itself satisfy the rule for scanners that read nothing.
 * They are read for the DENOMINATOR only.
 */
function assessZeroCoverage(entries: ScannerCoverageEntry[]): ZeroCoverageReading {
  let filesPresent = 0;
  let measuredAnalyzers = 0;
  let measuredTotal = 0;
  const gaps: CoverageGap[] = [];

  for (const entry of entries) {
    const measured = measuredFileCount(entry);
    if (measured === null) continue;
    if (measured > filesPresent) filesPresent = measured;

    if (isAuditRow(entry.scanner)) continue; // audit evidence, not an analyzer

    measuredAnalyzers++;
    measuredTotal += measured;
    if (measured === 0) {
      gaps.push({
        scanner: entry.scanner,
        reason: ZERO_FILES_MEASURED_REASON,
        tier: scannerTier(entry.scanner),
        kind: 'gap',
      });
    }
  }

  return {
    zeroCoverage: measuredAnalyzers > 0 && measuredTotal === 0 && filesPresent > 0,
    gaps,
    filesPresent,
  };
}

// ---------------------------------------------------------------------------
// NFR-SB-C005 / operator ruling Q11 clause 2 — the VINTAGE MARKER
// ---------------------------------------------------------------------------
//
// Clause 1 of the ruling ("pre-SEC-074 scans are NOT retroactively re-scored")
// is implemented by the `measuredAnalyzers > 0` conjunct in
// {@link assessZeroCoverage}: with no measurement anywhere the rule stays silent
// and the score is un-clamped by file coverage.
//
// Clause 2 is what this constant closes. Until now that state was signalled ONLY
// by `evidence.coverageSource` being ABSENT — a reader had to infer the whole
// distinction from a missing key, which is precisely what the ruling forbids:
//
//     "NOT APPLICABLE TO THIS SCAN'S VINTAGE. … Add an explicit vintage marker
//      so the distinction is legible rather than inferred."
//     (docs/operator-decisions-2026-08-07.md:138-143)
//
// It is carried in `explanation` rather than as a new field, deliberately:
// `toAttestedCoverage` is a field-by-field projection into the SIGNED predicate,
// so a new field is a schema widening that the INC-E gate prices at a predicate
// version bump (see the recorded `zeroCoverage` gap in scan-coverage.ts). The
// string travels every path the assessment already travels — REST
// (`scans.controller.ts` serves `result.coverage` verbatim when no assessment was
// persisted), the PDF, the markdown report — with no call site asked to remember
// anything.

/**
 * The marker itself. ONE definition, because it is asserted by test and read by
 * humans, and two copies would be free to drift.
 *
 * NOTE WHAT THE OPERATIVE CLAUSE ASSERTS. The headline is the ruling's own
 * wording, but the clause after the colon states an OBSERVABLE fact about the
 * data being served — "no entry carries the provenance marker" — not a claim
 * about when the scan ran. That distinction is load-bearing; see
 * {@link isPreCoverageVintage} for the one case where the two diverge.
 */
export const PRE_COVERAGE_VINTAGE_MARKER =
  "FILE COVERAGE NOT APPLICABLE TO THIS SCAN'S VINTAGE (pre-coverage-machinery): " +
  'no entry in this scan\'s coverage set carries the REQ-SB-067 coverageSource ' +
  'provenance marker, so no file count was ever measured and the 0-of-N rule ' +
  '(REQ-SB-061) did not evaluate. Absence of a measurement is not a measurement ' +
  'of zero (NFR-SB-C005, operator ruling Q11) — no file-coverage clamp was applied.';

/**
 * True when NOTHING in this entry set was touched by the REQ-SB-067 coverage
 * machinery.
 *
 * The predicate is the PRESENCE OF THE PROVENANCE MARKER, not the presence of a
 * measurement, and the difference matters in both directions:
 *
 *  - A modern scan whose one measuring analyzer reported an IMPLAUSIBLE count
 *    still carries `coverageSource`. The machinery ran and its output was
 *    unusable — a different fact from never having run, and it must not borrow
 *    this marker.
 *  - A pre-REQ-SB-067 row storing a bare `filesAnalyzed: 633` (the inferred
 *    counts this project stopped writing) carries NO marker, and is vintage,
 *    which is the correct reading: that number was never a measurement.
 *
 * In the PIPELINE the answer is exact. Every modern scan appends the
 * `_file_inventory` pseudo-row stamped `coverageSource: 'scanner'`
 * (`pipeline.ts`), so a modern scan can never satisfy this predicate no matter
 * how many of its analyzers skipped.
 *
 * ON A READ PATH THERE IS ONE RESIDUAL AMBIGUITY, stated rather than left to be
 * discovered: `toCoverageEntries` strips the `_`-prefixed inventory row from
 * EVERY scan, so a modern scan whose analyzers ALL skipped or failed presents the
 * same entry shape as a vintage one. It is contained twice over — such a row
 * carries a persisted `coverage_assessment` (migration 026) which the read paths
 * PREFER over this recompute, so the marker only reaches a response for a row
 * that has no persisted assessment; and the marker's operative clause asserts
 * only what is verifiably true of the entries in hand, so even in that corner it
 * states nothing false.
 */
function isPreCoverageVintage(entries: readonly ScannerCoverageEntry[]): boolean {
  return entries.every((e) => typeof e.evidence?.coverageSource !== 'string');
}

/**
 * Re-apply a PERSISTED REQ-SB-061 hard-FAIL verdict to a freshly recomputed
 * assessment. See {@link CoverageWithPersistedVerdict} for why the verdict is
 * carried rather than re-derived.
 *
 * The recomputed reading supplies the STRUCTURAL facts (how many analyzers this
 * caller actually handed over, which of them gapped) because those describe the
 * entry set in front of us, and for a rollup they describe several scans at once.
 * The persisted reading supplies the VERDICT — `zeroCoverage`, the ceiling of 0,
 * and the sentence that names it — because that is the reading that ceilinged the
 * score and went into the signed attestation.
 *
 * The persisted scan's own zero-file gaps are MERGED IN rather than discarded:
 * without them a hard-failed scan would serve `ceiling: 0` with no itemised
 * reason, which is the silent half of `silent_under_scan_reported_as_clean`.
 * De-duplicated by (scanner, reason) so a gap the recompute already found is not
 * counted twice.
 *
 * `ceilingApplied` is deliberately left false here; `calculateQualityScore`
 * finalises it after the ceiling has actually been min()'d in, and that is the
 * only place that can tell whether it bound.
 */
function applyPersistedZeroCoverage(
  base: CoverageAssessment,
  persisted: readonly (CoverageAssessment | null)[]
): CoverageAssessment {
  // `find`, not `some`: the failing constituent's own explanation and gaps are
  // what get served, so the verdict a reader sees is the one that was persisted
  // for a real scan and not a sentence assembled here.
  const failed = persisted.find((p): p is CoverageAssessment => p?.zeroCoverage === true);
  if (!failed) return base;

  const gaps = [
    ...base.gaps,
    ...failed.gaps.filter(
      (g) => !base.gaps.some((b) => b.scanner === g.scanner && b.reason === g.reason)
    ),
  ];

  return {
    ...base,
    gaps,
    gapCount: gaps.length,
    // Never re-derived here: whatever the persisted assessment was capped at is
    // what a recompute serves, so the read path cannot disagree with the number
    // that was scored and signed. `?? COVERAGE_CEILINGS.deep` covers only the
    // impossible-by-construction case of a persisted zero-coverage verdict with a
    // null ceiling — fail-closed to the cap this rule uses, never to "no cap".
    //
    // A persisted ceiling of 0 is honoured AS 0, not raised to 600. Such rows can
    // only have been written by the unreleased build that predates operator ruling
    // Q2; raising them would be a recompute serving a CLEANER result than the
    // stored one, which is the exact direction REQ-SB-030 closes off.
    ceiling: failed.ceiling ?? COVERAGE_CEILINGS.deep,
    ceilingApplied: false,
    zeroCoverage: true,
    explanation:
      `${failed.explanation} ` +
      `(REQ-SB-061 verdict read from the scan's PERSISTED coverage assessment ` +
      `(migration 026), not re-derived: the file-count denominator this rule needs ` +
      `is the \`_file_inventory\` row, which every read path strips.)`,
  };
}

// ---------------------------------------------------------------------------
// The terminal verdict, hoisted (operator ratification 2026-08-17)
// ---------------------------------------------------------------------------
//
// THE DEFECT. Three recompute paths — `findings.controller.refreshScanFindingsCount`
// (triage/dismiss), `mcp/server.refreshScanScores` (the `codehardener_dismiss` tool),
// and `projects.controller.getProjectStats` (which feeds `ch score`) — recomputed a
// quality level from FINDINGS ALONE and wrote it over the stored one. Two of the
// three then persist it. So dismissing a single finding flipped a hard-FAILED scan
// back to a graded band, and because `integrations/github-action/action.yml` exits 1
// on `unknown` and 0 on everything else, a user action laundered a hard FAIL into a
// passing CI gate. Q22 (commit b21bcebf) widened the blast radius by mapping the
// all-failed and no-scanner-ran cases to `unknown` too.
//
// THE RATIFIED FIX. Own the decision at ONE seam — `assessCoverage` — so that all of
// `calculateQualityScore`'s call sites inherit it, exactly as REQ-SB-025 did for
// `coverageGapPenalty`. The evidence rides in on `CoverageWithPersistedVerdict`,
// which both `scan-coverage.ts` loaders populate, so none of the three call sites
// changes at all.

/**
 * The one band that is not a band. `qualityLevelForScore` cannot return it — that
 * function is a threshold table over graded verdicts — so a level of `unknown` can
 * only ever have come from a deliberate statement that the scan was NOT ASSESSED:
 * REQ-SB-061's 0-of-N hard FAIL, or Q22's `terminalVerdictForUnassessedScan`.
 */
const TERMINAL_QUALITY_LEVEL = 'unknown' as const;

/**
 * Is this row AUDIT EVIDENCE rather than an analyzer reading?
 *
 * `_` is this codebase's settled predicate for "not an analyzer" — the same test is
 * applied by {@link assessZeroCoverage} (numerator exclusion), by
 * `scan-coverage.ts`'s `toCoverageEntries` and its combiner, and by
 * {@link terminalVerdictForUnassessedScan} below. The pipeline appends
 * `_file_inventory` to EVERY completed run, `success: true` and with no `skipped`
 * key, even when the file walk threw; anything that forgets this test counts the
 * file walk as an analyzer that ran.
 *
 * Hoisted to a named function 2026-08-17 because the two rules directly below —
 * the terminal VERDICT (Q22) and the terminal SCORE ceiling — must range over the
 * SAME population or they disagree about the same scan, which is exactly the defect
 * the second one closes.
 */
function isAuditRow(scanner: string): boolean {
  return scanner.startsWith('_');
}

/**
 * REQ-SB-023 — what is LEFT of the all-or-nothing guard, which is the verdict and
 * nothing else.
 *
 * What stood here until 2026-08-15: three branches setting `score = 0` and
 * `scoreRaw = 0` when no scanner ran, when every scanner skipped, or when every
 * scanner failed. Two defects in one guard.
 *
 * ALL-OR-NOTHING. It priced skips only at k = n. Skipping n-1 of n analyzers cost
 * exactly zero and skipping the nth cost the entire score — the discontinuity
 * REQ-SB-023's row exists to delete ("Skip→score effect MUST be per-analyzer,
 * replacing the all-or-nothing guard"). Per-analyzer cost now lives in
 * `coverageGapPenalty` INSIDE the scorer, so it reaches all seven
 * `calculateQualityScore` call sites (REQ-SB-025) instead of this one worker.
 *
 * SCORE ZERO. Operator ruling Q2 (`docs/operator-decisions-2026-08-07.md:59-61`):
 * a hard FAIL is "a terminal `qualityLevel`, plus a non-zero CI exit code. NOT
 * score 0. Score carries trend data; zeroing it destroys the history that makes
 * the signal useful." `quality-score.ts` already caps a scan with no analyzer
 * results at `COVERAGE_CEILINGS.deep`, and the ruling's named harm was concrete:
 * 0 is falsy, and `mcp/server.ts`'s `.filter(Boolean)` deletes a 0 from the trend
 * an assistant reads. So the score is left where the scorer put it and only the
 * verdict is forced.
 *
 * THE VERDICT IS `unknown` FOR ALL THREE BRANCHES — operator ruling Q22, RATIFIED
 * 2026-08-17 (`docs/operator-decisions-2026-08-17.md:30-35`):
 *
 *     "An all-*failed* scan no longer reports `critical` (a graded band asserting
 *      'we looked and it's terrible'); it reports `unknown` ('we looked at
 *      nothing'). … The no-scanner-ran-at-all case follows the same mapping."
 *
 * What shipped until now mapped no-results and all-failed to `critical` and only
 * all-skipped to `unknown`. That was a graded verdict for a scan that produced no
 * assessment at all: `critical` is a BAND off `qualityLevelForScore`'s threshold
 * table, and printing it here asserts a measurement that was never taken. It is
 * the same masquerade this increment has been closing everywhere else — SEC-026
 * (a truncated bridge reply must not present as an unreachable bridge), C1
 * (a package count must not present as file coverage). A failed analyzer produced
 * no reading; the honest verdict for no reading is the not-assessed state.
 *
 * The three branches are not collapsed into one because the DISTINCTION still has
 * to hold in the other direction, and that is the load-bearing half: this function
 * returns `null` — no override, keep the scorer's graded verdict — the moment ONE
 * analyzer ran successfully. A scan that was genuinely assessed and is genuinely
 * terrible still reports `critical`, from `qualityLevelForScore`, untouched.
 * `unknown` is reachable ONLY when nothing was assessed.
 *
 * WHY THIS IS NOT A SOFTENING. `unknown` ranks BELOW `critical` in
 * `scan-coverage.ts`'s `QUALITY_LEVEL_RANK` (0 vs 1) — it is the floor of that
 * table, and `clampToStoredAssessment` takes the minimum rank, so a stored
 * `unknown` can never be lifted to a graded band by any later recompute, whereas a
 * stored `critical` could be. The verdict this ruling produces is strictly more
 * terminal than the one it replaces, not less. Its badge is 'Not Assessed'
 * (`getQualityBadge`), which is what actually happened.
 *
 * The return type is `'unknown' | null` and no longer names `'critical'`: after
 * Q22 no input can produce it here, and a signature advertising a value the
 * function cannot return is the same class of dishonesty as the band it removes.
 *
 * ── THIS FUNCTION OWNS THE PSEUDO-ROW EXCLUSION (CISO B1, 2026-08-17) ────────
 * Q22 shipped as a control that could never fire, and the reason was one row.
 * `runScanPipeline` UNCONDITIONALLY appends `fileInventoryAuditRow(fileInventory)`
 * to its results (pipeline.ts, end of the pipeline). That pseudo-row carries
 * `success: true` and no `skipped` key — deliberately, and it must keep doing so:
 * `classifyCoverage` has no `_`-prefix exclusion, so flipping it to `success:
 * false` would book a second coverage gap for a fact already booked by
 * `fileCoverageGapResult` and would move scores (see `fileInventoryAuditRow`'s
 * "two things deliberately NOT changed"). It is `success: true` EVEN WHEN THE
 * FILE WALK FAILED; `measured` gates only whether `filesAnalyzed` is emitted.
 *
 * So `results.filter(r => r.success && !r.skipped).length` was satisfied by that
 * row alone, on EVERY completed pipeline run: `assessed >= 1` always, the function
 * returned `null` always, and `results.length === 0` was unreachable because a
 * pipeline that dispatched no analyzer at all still appended the audit row. Q22's
 * three terminal branches were live in the source and dead in production.
 *
 * The suite did not catch it because the fixtures hand-built results arrays with no
 * `_file_inventory` row — the mock was not the production shape, the same failure
 * mode CLAUDE.md records for `sso_sessions.updated_at`. The regression arms in
 * `coverage-skip-monotonicity.test.ts` therefore build their input by CALLING the
 * real `fileInventoryAuditRow`, never by writing a literal that can drift.
 *
 * The exclusion lives HERE, not at the call site, so it is safe against future
 * call sites and against future pseudo-rows: any `_`-prefixed row is audit
 * evidence, not a reading, and cannot count as an assessment. `_` is already this
 * codebase's settled predicate for "not an analyzer" — quality-score.ts:966,
 * scan-coverage.ts:81, scan-coverage.ts:554 all skip on it with the same comment.
 * After the filter, "no results" means "no ANALYZER results", which is the
 * population the ruling was ever about.
 *
 * ── MOVED HERE FROM `scan.queue.ts` (Q35 item (b), 2026-08-17) ───────────────
 * Nothing about the rule changed; only its address. It is a pure verdict rule with
 * no I/O and it was living in a BullMQ module that constructs a `Queue` at import
 * time, which is why six suites `vi.mock` that module and why two of those mocks
 * had to be downgraded to PARTIAL factories the moment a third caller imported this
 * symbol. `scan.queue.ts` re-exports it, so every existing caller is unchanged.
 *
 * Its new neighbours are the reason it belongs here: {@link TERMINAL_QUALITY_LEVEL}
 * is the value it returns, and {@link assessCoverage} now applies the SCORE half of
 * this same rule over the SAME population, via the shared {@link isAuditRow}.
 * Verdict and score were in different files and disagreed; they are now adjacent
 * and cannot.
 */
export function terminalVerdictForUnassessedScan(
  results: ScannerResult[]
): 'unknown' | null {
  // Audit evidence is not a reading. See the pseudo-row section above: without
  // this, `_file_inventory` alone makes every scan look assessed.
  const analyzers = results.filter(r => !isAuditRow(r.scanner));
  // No analyzer ran at all. Nothing was assessed.
  if (analyzers.length === 0) return 'unknown';
  const assessed = analyzers.filter(r => r.success && !r.skipped).length;
  // One successful analyzer is enough: the scan WAS assessed, so the scorer's
  // graded verdict stands — including `critical` when it is earned.
  if (assessed > 0) return null;
  // Every analyzer either skipped or failed. Both are non-readings, and Q22 maps
  // them to the same verdict; the two populations stay distinguishable through the
  // coverage assessment's `gaps[]`, which records each analyzer's own reason.
  return 'unknown';
}

// ---------------------------------------------------------------------------
// THE SCORE HALF OF Q22 — A SCAN THAT READ NOTHING MAY NOT STORE 1000
// ---------------------------------------------------------------------------
// Found 2026-08-17 while closing the n8n Q22 parity (commit 49bb2fbc), and MEASURED
// on both transports:
//
//     nothing dispatched  ->  score 1000, quality_level "unknown"
//
// Q22 and CISO B1 made the VERDICT honest. The NUMBER was never touched. The two
// halves of one fact lived in two files and came to opposite conclusions about the
// same scan.
//
// ── WHY THE NUMBER STAYED 1000, PRECISELY ───────────────────────────────────
// `assessCoverage` already caps "no analyzer ran at all" at COVERAGE_CEILINGS.deep,
// but it asked the question as `entries.length === 0` — and that is UNREACHABLE in
// production for exactly the reason CISO B1 documented for the verdict:
// `runScanPipeline` unconditionally appends `fileInventoryAuditRow(...)`, which is
// `success: true` with no `skipped` key. So `classifyScannerEntry` read the file
// walk as an analyzer that COVERED something, `gaps` came back empty, the "Full
// coverage" branch fired, no ceiling bound, and the scan stored 1000. The
// explanation string said so out loud and was believed by nobody who read it:
//
//     "Full coverage: 1 analyzer(s) ran, 0 not applicable, 0 coverage gaps."
//
// ...on a scan that dispatched no analyzer whatsoever. The "1" was the file walk.
//
// A second shape reached the same 1000 by a different door: every analyzer skipped
// with a NOT_APPLICABLE reason. Those raise no gap by design (the table's whole
// purpose — a Python linter on a Go repo is not a coverage hole), so a scan where
// every single analyzer declined also scored 1000 / excellent.
//
// ── THE FIX IS A GAP, NOT A SPECIAL-CASE SCORE ──────────────────────────────
// Raising a coverage GAP, rather than assigning a number, is the choice this
// module's own history keeps arriving at. The ceiling then comes out of
// COVERAGE_CEILINGS by the ordinary "worst tier wins" path — no new constant, no
// new band, no second table to keep in step. It also puts the fact where every
// consumer already looks: `gaps[]` is what `toAttestedCoverage` signs, what
// `coverage_gap_count` persists, and what the Scanner Coverage UI renders. A bare
// ceiling with an empty `gaps[]` would have been a smaller version of the same
// masquerade — the right number with no stated cause.
//
// A SCORER-SYNTHESISED GAP IS ESTABLISHED PRACTICE HERE, not an invention:
// {@link assessZeroCoverage} already emits gaps carrying
// {@link ZERO_FILES_MEASURED_REASON}, documented as "a conclusion the SCORER drew
// from a scanner that reported no skip reason at all". This is the same device for
// the same class of fact.
//
// ── THE NUMBER IS 600, AND IT IS NOT A NEW ONE ──────────────────────────────
// The gap is pinned to tier `deep`, so COVERAGE_CEILINGS.deep = 600 applies. Both
// existing precedents were considered and only one fits:
//
//   600  (REQ-SB-061 zero-coverage / REQ-SB-SEC-074 unusable denominator) — CHOSEN.
//        This module already assigns 600 to "we measured the denominator and read
//        none of it" and to "the file walk is unusable, so every other scanner's
//        coverage is a fraction of an unknown". Reading NOTHING AT ALL is that same
//        blindness with the numerator gone too. It is also, literally, the ceiling
//        the `entries.length === 0` branch has been assigning since REQ-SB-SEC-071
//        for this exact sentence — "no analyzer ran at all". Nothing new is being
//        priced; a rule that could never fire is being made to fire.
//
//   899  (REQ-SB-031 disclosed profile exclusion) — REJECTED, and the reason is
//        epistemic, not arithmetic. {@link gapTier} pins profile exclusion to
//        `supporting` because it is "disclosed, chosen, reproducible from the
//        profile name, and itemised row by row" — the operator KNOWS the analyzer
//        is absent. A scan that dispatched nothing, or whose every analyzer died,
//        is the opposite situation and is the 76-missed-findings incident's own
//        shape: the operator believed the analyzers HAD run. 899 also still prints
//        "good", so a scan that assessed nothing would report a passing verdict on
//        the SCORE side while the verdict side printed "unknown" — the disagreement
//        this change exists to end.
//
//   0    — FORECLOSED by operator ruling Q2 (`operator-decisions-2026-08-07.md:59-61`):
//        "NOT score 0. Score carries trend data; zeroing it destroys the history."
//        The named harm is concrete — `mcp/server.ts`'s `.filter(Boolean)` deletes
//        a 0 from the trend an AI assistant reads.
//
// ── SCOPE: EXACTLY Q22'S POPULATION, BY CONSTRUCTION ────────────────────────
// The predicate is `no analyzer entry classified 'covered'`, over entries filtered
// by the shared {@link isAuditRow}. That is the same set
// {@link terminalVerdictForUnassessedScan} returns 'unknown' for — the three shapes
// Q22 ruled are one population: none dispatched, all skipped, all failed. A scan
// with ONE successful analyzer is untouched, so no scan that was genuinely assessed
// moves by a point.
//
// It is expressed through {@link classifyScannerEntry} rather than by re-testing
// `success`/`skipped` here, so "did this analyzer produce a reading?" has one
// answer in this module and not two.
//
// ── SUBORDINATE TO THE PER-ANALYZER CLASSIFICATION ──────────────────────────
// The synthetic gap is raised only when the ordinary classification raised NOTHING.
// This is the load-bearing half of the scoping and it was NARROWED to this after
// the broader version was tried and measured: pinning `deep` unconditionally
// over Q22's whole population re-prices scans the tier table already prices, and
// two of those prices are RATIFIED. A `quick` scan whose in-profile analyzers all
// skip carries ~50 `not_in_profile` gaps pinned to `supporting` — operator ruling
// Q17's 899, "ratified as the product's headline score" — and a `deep` override
// would move it to 600 by the back door, which is the precise manoeuvre
// {@link coverageGapPenalty}'s header forbids in the other direction.
//
// It is also the CISO B1 objection applied to myself: booking a second gap for a
// fact already booked by name is what made flipping the `_file_inventory` row to
// `success: false` the wrong fix for the verdict. When the classifier can say WHICH
// analyzer died and why, that is strictly better evidence than "the scan as a whole
// got nothing", and the tier table already turns it into a ceiling.
//
// WHAT THIS BUYS, STATED AS THE INVARIANT IT ESTABLISHES:
//
//     readings === 0  =>  ceiling !== null
//
// Either the classifier found gaps (a ceiling always follows — "worst tier wins"
// has no null branch) or this rule supplies one. A scan that read nothing can no
// longer come out of `assessCoverage` un-ceilinged, by ANY route, which is the
// property the "Full coverage" early return silently violated.

/**
 * Reason recorded on the gap raised when NOT ONE analyzer produced a reading.
 *
 * NOT a member of {@link GAP_REASONS}, for the same reason
 * {@link ZERO_FILES_MEASURED_REASON} is not: that table holds `skipReason` values a
 * scanner reports about ITSELF, and this is a conclusion the scorer drew about the
 * scan as a whole. Keeping it out also keeps the INC-D union-completeness gate
 * honest — it checks `ScannerResult['skipReason']` against those tables, and this
 * string is not one.
 */
export const NO_ANALYZER_READING_REASON = 'no_analyzer_reading';

/**
 * The synthetic gap's `scanner` field. `_`-prefixed on purpose: it is not an
 * analyzer, and this codebase's settled reading of that prefix ({@link isAuditRow})
 * keeps it from ever being mistaken for one — including by
 * {@link terminalVerdictForUnassessedScan} if a persisted entry set is ever fed
 * back through it.
 */
export const NO_ANALYZER_READING_SCANNER = '_no_analyzer_reading';

/**
 * How many entries are ANALYZER READINGS — a scanner that ran and reported.
 *
 * Audit rows are excluded ({@link isAuditRow}); everything else is put to
 * {@link classifyScannerEntry}, the module's single source of truth for the
 * question. Deliberately NOT the same number as `CoverageAssessment.executedCount`,
 * which counts audit rows and is left alone because it is persisted to
 * `scans.coverage_executed_count` and changing it would move a stored value on
 * every scan in the product.
 */
function analyzerReadingCount(entries: readonly ScannerCoverageEntry[]): number {
  return entries.filter(
    (e) => !isAuditRow(e.scanner) && classifyScannerEntry(e).classification === 'covered'
  ).length;
}

/**
 * The gap itself. Tier `deep` — see the block above for why 600 and not 899.
 */
function noAnalyzerReadingGap(): CoverageGap {
  return {
    scanner: NO_ANALYZER_READING_SCANNER,
    reason: NO_ANALYZER_READING_REASON,
    // PINNED, not derived via `gapTier`: that function would route this name
    // through `scannerTier`, which defaults unknown names to `supporting` (899) —
    // the band this rule's argument explicitly rejects.
    tier: 'deep',
    kind: 'gap',
  };
}

/**
 * Is a value read out of `scans.quality_level` the TERMINAL verdict?
 *
 * MONOTONIC DOWNWARD, and only downward. This answers `true` for exactly one value,
 * so the fold below can only ever replace a graded band with the terminal one —
 * never the reverse, and never one graded band with another. It preserves the
 * ordering `scan-coverage.ts`'s `QUALITY_LEVEL_RANK` encodes (`unknown` 0, below
 * `critical` 1) without importing it: `scan-coverage.ts` already imports THIS
 * module at runtime, so the reverse edge would be a cycle, and this module already
 * names the terminal band directly for the REQ-SB-061 case.
 *
 * AN UNRECOGNISED STORED STRING IS NOT TERMINAL HERE, which is deliberately
 * narrower than `clampToStoredAssessment`'s reading of the same column (it ranks an
 * unrecognisable legacy `risk_level` as `unknown`, fail-closed). That clamp is a
 * READ-ONLY projection and can afford to be pessimistic; two of the three sites this
 * fold protects WRITE the verdict back, so reading a pre-015 `risk_level` of 'high'
 * as terminal would not preserve a hard FAIL — it would MANUFACTURE one, and then
 * persist it. Preserving a stored terminal verdict and inventing one are different
 * acts, and only the first is ratified.
 */
function isTerminalStoredVerdict(stored: unknown): boolean {
  return stored === TERMINAL_QUALITY_LEVEL;
}

/**
 * Fold a scan's STORED terminal verdict into its freshly recomputed assessment.
 *
 * ANY constituent is enough, for a rollup as for `zeroCoverage` above: a project
 * total may never read cleaner than its own worst scan.
 *
 * The SCORE is untouched, on purpose and per operator ruling Q2. Only the verdict is
 * terminal; the number keeps carrying trend, and — critically — dismissing findings
 * on such a scan still RAISES its score exactly as before. That is what keeps this
 * fold compatible with the write paths, where `clampToStoredAssessment` is documented
 * as the wrong tool precisely because it would freeze the score
 * (`coverage-read-paths.test.ts`, "dismissal still improves the adjusted score").
 *
 * `explanation` gains a sentence rather than being replaced: the recomputed reading
 * still describes the entries in hand truthfully, and a verdict with no stated reason
 * is the silent half of the behaviour this module exists to abolish.
 */
function applyStoredTerminalVerdict(
  base: CoverageAssessment,
  storedVerdicts: readonly unknown[]
): CoverageAssessment {
  if (!storedVerdicts.some(isTerminalStoredVerdict)) return base;
  return {
    ...base,
    terminalVerdict: TERMINAL_QUALITY_LEVEL,
    explanation:
      `${base.explanation} ` +
      `The scan's STORED verdict is "${TERMINAL_QUALITY_LEVEL}" (not assessed), and a ` +
      `recompute may not lift it to a graded band: no analyzer produced a reading, so ` +
      `there is nothing to grade. Verdict carried from \`scans.quality_level\`, not ` +
      `re-derived from the score.`,
  };
}

function sqrtPenalty(count: number, weight: number, cap: number): number {
  if (count === 0 || weight === 0) return 0;
  const raw = weight * Math.sqrt(count);
  return Math.min(Math.round(raw), cap);
}

// Bonus points for positive quality practices.
// These reward proactive measures and can partially offset penalties,
// but cannot push score above 1000.
const BONUS_CONFIG: Record<keyof QualityBonuses, { points: number; label: string }> = {
  hasSbom:                     { points: 25, label: 'SBOM Generated' },
  hasSignedAttestation:        { points: 30, label: 'Signed Attestation' },
  cleanSecrets:                { points: 20, label: 'Clean Secrets Scan' },
  cleanIac:                    { points: 15, label: 'Clean IaC Scan' },
  hasSupplyChainVerification:  { points: 25, label: 'Supply Chain Verified' },
  multipleProfilesUsed:        { points: 10, label: 'Defense in Depth' },
  highMutationScore:           { points: 30, label: 'Strong Mutation Score' },
  cleanPackageValidation:      { points: 25, label: 'All Packages Verified' },
  cleanLicenseSnippets:        { points: 20, label: 'Clean License Scan' },
  noConfirmedExploits:         { points: 25, label: 'No Confirmed Exploits' },
  allTestsPassing:             { points: 30, label: 'All Tests Passing' },
  highTestCoverage:            { points: 25, label: 'High Test Coverage' },
};

/**
 * The score-to-verdict mapping, extracted verbatim from `calculateQualityScore`
 * so that a caller which CLAMPS a score after the fact (n8n-hooks, clamping a
 * client-supplied score down to the coverage ceiling) can re-derive the verdict
 * from the score it actually stored. Thresholds live in exactly one place; a
 * printed level and its number can never disagree.
 */
export function qualityLevelForScore(score: number): QualityLevel {
  if (score >= QUALITY_THRESHOLDS.excellent) return 'excellent';
  if (score >= QUALITY_THRESHOLDS.good) return 'good';
  if (score >= QUALITY_THRESHOLDS.moderate) return 'moderate';
  if (score >= QUALITY_THRESHOLDS.poor) return 'poor';
  return 'critical';
}

/**
 * @param bonuses Positive-practice bonuses, or `undefined` for none. Required
 *   POSITIONALLY (not optional) so that `coverage` cannot be reached by
 *   accident-of-arity — every call site must state both.
 * @param coverage The scan's `scanners_executed` entries, or an explicit
 *   {@link coverageNotEvaluated} sentinel. REQUIRED (REQ-SB-SEC-072): omitting
 *   it is a compile error, not a silent assumption of perfect coverage. When the
 *   sentinel is used, `coverage.evaluated` is false and the caller's stated
 *   reason is reproduced in `coverage.explanation` — a coverage-unverified score
 *   is always self-identifying.
 */
export function calculateQualityScore(
  findings: FindingCounts,
  bonuses: QualityBonuses | undefined,
  coverage: CoverageInput
): QualityScoreResult {
  const baseScore = 1000;

  const criticalPenalty = sqrtPenalty(
    findings.critical, SEVERITY_CONFIG.critical.weight, SEVERITY_CONFIG.critical.cap
  );
  const highPenalty = sqrtPenalty(
    findings.high, SEVERITY_CONFIG.high.weight, SEVERITY_CONFIG.high.cap
  );
  const mediumPenalty = sqrtPenalty(
    findings.medium, SEVERITY_CONFIG.medium.weight, SEVERITY_CONFIG.medium.cap
  );
  const lowPenalty = sqrtPenalty(
    findings.low, SEVERITY_CONFIG.low.weight, SEVERITY_CONFIG.low.cap
  );
  const infoPenalty = sqrtPenalty(
    findings.info, SEVERITY_CONFIG.info.weight, SEVERITY_CONFIG.info.cap
  );

  // Calculate bonuses
  const bonusDetails: Record<string, number> = {};
  let bonusTotal = 0;
  if (bonuses) {
    for (const [key, value] of Object.entries(bonuses)) {
      if (value && BONUS_CONFIG[key as keyof QualityBonuses]) {
        const config = BONUS_CONFIG[key as keyof QualityBonuses];
        bonusDetails[config.label] = config.points;
        bonusTotal += config.points;
      }
    }
  }

  // Calculate final score: base - penalties + bonuses (capped at 1000, floor at 0)
  const totalPenalty = criticalPenalty + highPenalty + mediumPenalty + lowPenalty + infoPenalty;
  let score = Math.max(0, Math.min(1000, baseScore - totalPenalty + bonusTotal));

  // Apply severity ceilings: critical/high findings enforce hard score caps
  const severityKeys = ['critical', 'high', 'medium', 'low'] as const;
  for (const sev of severityKeys) {
    if (findings[sev] > 0 && SEVERITY_CEILINGS[sev] !== undefined) {
      score = Math.min(score, SEVERITY_CEILINGS[sev]!);
    }
  }

  // ---- Coverage ceiling (REQ-SB-SEC-071) ------------------------------------
  // Applied LAST, after penalties AND bonuses, as a hard min(). Bonuses total
  // 280 points; anything subtractive here would be climbable and would leave
  // 1000 reachable with an analyzer dead.
  const scoreBeforeCeiling = score;
  const assessment = assessCoverage(coverage, scoreBeforeCeiling);

  // REQ-SB-023: the count penalty goes BETWEEN the severity ceilings and the
  // coverage ceiling, and the order is the whole point.
  //  - after the severity ceilings, because a min() applied later would erase it
  //    on exactly the scans the probe caught (findings already at 800);
  //  - before the coverage ceiling, so that a ceiling-bound scan still reports its
  //    ratified ceiling rather than the ceiling minus a penalty.
  // `scoreBeforeCeiling` keeps naming the findings-and-bonuses number, which is
  // what it is persisted and read as.
  const gapPenalty = coverageGapPenalty(assessment.gaps);
  const scoreAfterGapPenalty = Math.max(0, score - gapPenalty);
  score = assessment.ceiling !== null
    ? Math.min(scoreAfterGapPenalty, assessment.ceiling)
    : scoreAfterGapPenalty;
  // Compared against the POST-penalty number, not `scoreBeforeCeiling`: this flag
  // is read as "the ceiling moved the score", and a penalty-only drop must not
  // impersonate a ceiling that never bound.
  assessment.ceilingApplied = score < scoreAfterGapPenalty;

  // Determine quality level.
  //
  // REQ-SB-061: a 0-of-N scan is NOT a graded verdict. `qualityLevelForScore(0)`
  // would print "critical", which asserts that we looked and the code is terrible;
  // what actually happened is that we looked at nothing. `unknown` is the codebase's
  // existing not-assessed state — the same one `scan.queue.ts` sets when every
  // scanner skipped — and it ranks below every graded band in the read-path clamp,
  // so no later recompute can lift it.
  //
  // Operator ratification 2026-08-17: `assessment.terminalVerdict` is the SAME
  // not-assessed state, carried in from `scans.quality_level` for a scan whose
  // analyzers produced no reading at all (Q22). It is checked FIRST so that the one
  // seam owning the terminal decision is this expression and nothing downstream:
  // every one of this function's call sites — including the three recompute paths
  // that used to write a graded band over a stored terminal one — inherits it
  // without a clamp of its own.
  const qualityLevel: QualityLevel =
    assessment.terminalVerdict ??
    (assessment.zeroCoverage ? 'unknown' : qualityLevelForScore(score));

  // Every skip must be LOUD. A ceiling that fired is a warning, not a debug line.
  if (assessment.ceilingApplied) {
    logger.warn(
      {
        score,
        scoreBeforeCeiling,
        ceiling: assessment.ceiling,
        gapCount: assessment.gapCount,
        gaps: assessment.gaps,
      },
      `Quality score capped by coverage gap: ${assessment.explanation}`
    );
  }

  // Same rule for the count penalty. A ceiling-bound scan logs above and says
  // nothing about count; this is the only place the per-analyzer cost is visible
  // to an operator reading logs, and it is the arm that fires on precisely the
  // scans the ceiling could not reach.
  if (gapPenalty > 0 && !assessment.ceilingApplied) {
    logger.warn(
      {
        score,
        scoreBeforeGapPenalty: scoreBeforeCeiling,
        gapPenalty,
        gapCount: assessment.gapCount,
        gaps: assessment.gaps,
      },
      `Quality score reduced by ${gapPenalty} for unassessed analyzers (REQ-SB-023)`
    );
  }

  logger.debug(
    { score, qualityLevel, findings, totalPenalty, bonusTotal, coverage: assessment },
    'Quality score calculated'
  );

  return {
    score,
    qualityLevel,
    breakdown: {
      criticalPenalty,
      highPenalty,
      mediumPenalty,
      lowPenalty,
      infoPenalty,
      bonusTotal,
      bonusDetails,
      baseScore,
    },
    coverage: assessment,
  };
}

/**
 * Build the coverage assessment for a scan. The `ceilingApplied` field is
 * finalised by the caller once the ceiling has actually been min()'d in.
 */
function assessCoverage(
  entries: CoverageInput,
  scoreBeforeCeiling: number
): CoverageAssessment {
  // REQ-SB-061 read path. Assess the entries exactly as before, then let the
  // PERSISTED verdict override it. Placed at the very top so the override covers
  // EVERY return below — including the two early ones (`evaluated: false` and
  // "no analyzer ran at all"), which is where a rollup with an unassessable
  // constituent lands and where a hard FAIL would otherwise come back as a
  // 600 ceiling instead of 0.
  if (isCoverageWithPersistedVerdict(entries)) {
    // Operator ratification 2026-08-17. The terminal-verdict fold wraps the
    // zero-coverage one for the same reason that one is at the very top: it must
    // cover EVERY return below, including the two early ones. The order between the
    // two is immaterial — they write different fields and both only ever move the
    // verdict downward — but nesting keeps the "one seam owns the terminal decision"
    // reading literal: a caller cannot obtain an assessment from this function that
    // has skipped either fold.
    return applyStoredTerminalVerdict(
      applyPersistedZeroCoverage(
        assessCoverage(entries.entries, scoreBeforeCeiling),
        entries.persisted
      ),
      entries.storedVerdicts ?? []
    );
  }

  const notEvaluated = (explanation: string): CoverageAssessment => ({
    evaluated: false,
    totalScanners: 0,
    executedCount: 0,
    notApplicableCount: 0,
    gapCount: 0,
    gaps: [],
    ceiling: null,
    ceilingApplied: false,
    scoreBeforeCeiling,
    explanation,
    // Not evaluated means there was nothing to measure, which is not the same fact
    // as having measured zero. NFR-SB-C005: absence renders unknown, never a hard fail.
    zeroCoverage: false,
  });

  // The caller declared, on the record, that it has no scanner results. Its
  // stated reason travels with the score so that a coverage-unverified number is
  // never mistaken for a coverage-verified one.
  if (isCoverageNotEvaluated(entries)) {
    return notEvaluated(
      `Coverage not evaluated: ${entries.reason}. This score is NOT coverage-verified.`
    );
  }

  // Defensive: the types forbid this, but scoring runs inside the scan pipeline
  // and must not throw. A malformed input (including a pre-REQ-SB-SEC-072
  // `undefined` arriving from untyped JS) is reported loudly rather than being
  // coerced into a silent pass.
  if (!Array.isArray(entries)) {
    return notEvaluated(
      'Coverage not evaluated: scanner results were malformed (expected an array). ' +
      'This score is NOT coverage-verified.'
    );
  }

  const gaps = classifyCoverage(entries);
  const executedCount = entries.filter((e) => e.success !== false && !e.skipped).length;
  const notApplicableCount = entries.length - executedCount - gaps.length;

  // Operator ruling Q11 clause 2. Appended to the two returns a pre-coverage-machinery
  // scan can actually reach. The `no_analyzer_reading` and `evaluated: false` returns
  // are deliberately NOT marked: "no analyzer ran at all" and "no coverage data
  // was supplied" are already explicit statements of their own absence, and stacking a
  // second absence note on them would blur two facts this module keeps apart. The
  // zero-coverage return below cannot be reached at all when this is true — a MEASURED
  // count requires the very provenance marker whose absence defines the vintage.
  const vintageNote = isPreCoverageVintage(entries) ? ` ${PRE_COVERAGE_VINTAGE_MARKER}` : '';

  // ---- REQ-SB-061: 0-of-N is a hard FAIL ------------------------------------
  // Checked BEFORE the "no gaps" early return, because this is precisely the case
  // that reaches it: every analyzer succeeded, none skipped, none errored, so the
  // skip-based classification above finds nothing wrong and reports "Full coverage".
  // Placed before the tier ceiling too, so the 0-of-N reading wins over whichever
  // tier the gaps happen to imply.
  //
  // THE CEILING IS 600, NOT 0 — operator ruling Q2, `operator-decisions-2026-08-07.md:59-61`:
  //
  //     "A terminal `qualityLevel`, plus a non-zero CI exit code. NOT score 0.
  //      Score carries trend data; zeroing it destroys the history that makes the
  //      signal useful."
  //
  // The first shipped version of this rule used `ceiling: 0`. That contravened the
  // ruling and the ruling's stated harm turned out to be real and immediate,
  // because 0 is FALSY: `mcp/server.ts:764` `.filter(Boolean)` deletes the failing
  // scan from the trend an AI assistant reads, so a project whose latest scan is a
  // hard FAIL reports the previous PASSING score with `direction: 'stable'`; the
  // dashboard's `scan.score - scan.previousScore` guard turns a 1000 -> 0 drop into
  // no arrow at all. The loudest possible failure was rendering as no change.
  //
  // So the FAIL is carried by the two things the ruling names — the terminal
  // `qualityLevel: 'unknown'` (see `calculateQualityScore`, and `QUALITY_LEVEL_RANK`
  // where `unknown` ranks BELOW `critical` so no recompute can lift it) and a
  // non-zero CI exit code — while the score keeps carrying trend.
  //
  // 600 specifically, and not some new constant: `COVERAGE_CEILINGS.deep` is the
  // cap this module already applies when the file-walk denominator is unusable
  // (REQ-SB-SEC-074, operator decision 2026-08-07, see DEEP_SCANNERS above) and
  // when no analyzer ran at all. Measuring the denominator and then reading none of
  // it is the same class of blindness, so it takes the same cap rather than a
  // bespoke one. 600 is "moderate" at best — never a pass, never a clean result,
  // which is the whole of what the BRD row asks the SCORE to do.
  const zero = assessZeroCoverage(entries);
  if (zero.zeroCoverage) {
    const allGaps = [...gaps, ...zero.gaps];
    const named = zero.gaps.map((g) => g.scanner).join(', ');
    return {
      evaluated: true,
      totalScanners: entries.length,
      executedCount,
      notApplicableCount,
      gapCount: allGaps.length,
      gaps: allGaps,
      // RATIFIED BY THE OPERATOR, 2026-08-15. The ceiling for a zero-coverage
      // scan is 600, not 0 and not a new constant.
      //
      // Operator ruling Q2 (docs/operator-decisions-2026-08-07.md:59-61) fixes the
      // MECHANISM — "a terminal qualityLevel, plus a non-zero CI exit code. NOT
      // score 0. Score carries trend data; zeroing it destroys the history" — but
      // names no ceiling, so the number was a builder judgement and the CISO gate
      // refused to close on it unratified. Put to the operator and ratified:
      // reuse the cap this module ALREADY applies when the file-walk denominator
      // is unusable (REQ-SB-SEC-074), because measuring the denominator and then
      // reading none of it is the same class of blindness. 600 is 'moderate' at
      // worst, so "never a pass, never a clean result" holds while the 1000 -> 600
      // drop stays visible as trend.
      ceiling: COVERAGE_CEILINGS.deep,
      ceilingApplied: false,
      scoreBeforeCeiling,
      explanation:
        `ZERO COVERAGE: ${zero.gaps.length} analyzer(s) reported a MEASURED file ` +
        `count of 0 out of ${zero.filesPresent} file(s) present, and no analyzer ` +
        `measured any file — ${named}. The analyzers reported no error; they read ` +
        `nothing. This is a hard FAIL (REQ-SB-061), not a clean result: verdict ` +
        `"unknown" (not assessed), score capped at ${COVERAGE_CEILINGS.deep}.` +
        (gaps.length > 0 ? ` ${gaps.length} further coverage gap(s) also recorded.` : ''),
      zeroCoverage: true,
    };
  }

  // ---- NOT ONE ANALYZER PRODUCED A READING ----------------------------------
  // The score half of Q22 — see the block above `NO_ANALYZER_READING_REASON` for
  // the argument, the rejected alternatives, and the measurement.
  //
  // PLACED HERE, after REQ-SB-061 and before the "no gaps" early return, for two
  // reasons that are both about not competing with a rule that already fired:
  //
  //  - AFTER `zeroCoverage`, because that verdict is the STRONGER statement — it
  //    knows the denominator and reports the count — and its ceiling is the same
  //    600. The two cannot actually both hold (a MEASURED count requires an entry
  //    that classified 'covered', which is precisely what this branch establishes
  //    there are none of), so the ordering is belt-and-braces rather than a live
  //    tie-break; stated so a future edit to `assessZeroCoverage`'s conjuncts
  //    cannot silently invert it.
  //  - BEFORE the "no gaps" return, because that is exactly the branch the two
  //    measured 1000s came out of.
  //
  // ...and SUBORDINATE to the per-analyzer classification, which is why the
  // `gaps.length === 0` conjunct is here and is load-bearing. See the "SUBORDINATE"
  // section of the block above `NO_ANALYZER_READING_REASON`: when the classifier has
  // already attributed the absence to named analyzers, that attribution is the
  // better evidence and the existing tier table prices it — at numbers operator
  // ruling Q17 RATIFIED. This branch exists for the case where nothing was read and
  // nothing was blamed, which is exactly where both measured 1000s came from.
  const readings = analyzerReadingCount(entries);
  if (readings === 0 && gaps.length === 0) {
    const synthetic = noAnalyzerReadingGap();
    const allGaps = [...gaps, synthetic];
    const analyzerCount = entries.filter((e) => !isAuditRow(e.scanner)).length;
    const auditCount = entries.length - analyzerCount;
    return {
      evaluated: true,
      totalScanners: entries.length,
      executedCount,
      notApplicableCount,
      gapCount: allGaps.length,
      gaps: allGaps,
      // Derived from the gap's own tier, not written as a number here. The gap is
      // the fact; the ceiling is what the existing table already says that fact
      // costs.
      ceiling: COVERAGE_CEILINGS[synthetic.tier],
      ceilingApplied: false,
      scoreBeforeCeiling,
      explanation:
        `No analyzer ran at all — ${analyzerCount} analyzer entr${analyzerCount === 1 ? 'y' : 'ies'} ` +
        `reported, NONE of which produced a reading` +
        (auditCount > 0
          ? ` (${auditCount} audit-evidence row(s) excluded: the file-inventory ` +
            `pseudo-row is not an analyzer, and counting it as one is what scored ` +
            `this shape 1000)`
          : '') +
        `. Nothing about this target was assessed, so there is nothing to grade. ` +
        `Recorded as a "${NO_ANALYZER_READING_REASON}" gap at tier ` +
        `"${synthetic.tier}"; score capped at ${COVERAGE_CEILINGS[synthetic.tier]}.` +
        (gaps.length > 0
          ? ` ${gaps.length} per-analyzer coverage gap(s) also recorded.`
          : ''),
      // NO `vintageNote`, matching the ruling recorded where it is computed: a
      // return that already states its own total absence does not stack a second
      // absence note. This branch inherited that property from the
      // `entries.length === 0` return it replaces.
      // No reading means no measurement, which is not a measurement of zero
      // (NFR-SB-C005). REQ-SB-061's hard FAIL is a different fact and did not fire.
      zeroCoverage: false,
    };
  }

  if (gaps.length === 0) {
    return {
      evaluated: true,
      totalScanners: entries.length,
      executedCount,
      notApplicableCount,
      gapCount: 0,
      gaps: [],
      ceiling: null,
      ceilingApplied: false,
      scoreBeforeCeiling,
      explanation:
        `Full coverage: ${executedCount} analyzer(s) ran, ${notApplicableCount} ` +
        `not applicable to this target, 0 coverage gaps. No ceiling applied.` +
        vintageNote,
      zeroCoverage: false,
    };
  }

  // Worst tier wins.
  const worstTier = TIER_SEVERITY_ORDER.find((t) => gaps.some((g) => g.tier === t))!;
  const ceiling = COVERAGE_CEILINGS[worstTier];
  const worstGaps = gaps.filter((g) => g.tier === worstTier);

  const named = worstGaps.map((g) => `${g.scanner} (${g.reason})`).join(', ');
  const ambiguousCount = gaps.filter((g) => g.kind === 'ambiguous').length;
  const explanation =
    `${gaps.length} coverage gap(s); worst is tier "${worstTier}" — ${named}. ` +
    `Score capped at ${ceiling}` +
    (ambiguousCount > 0
      ? `. ${ambiguousCount} gap(s) had an unrecognised or missing skip reason and were treated as gaps (fail-closed).`
      : '.') +
    vintageNote;

  return {
    evaluated: true,
    totalScanners: entries.length,
    executedCount,
    notApplicableCount,
    gapCount: gaps.length,
    gaps,
    ceiling,
    ceilingApplied: false,
    scoreBeforeCeiling,
    explanation,
    zeroCoverage: false,
  };
}

// Calculate score trend from historical data
export function calculateTrend(
  currentScore: number,
  previousScores: number[]
): 'up' | 'down' | 'stable' {
  if (previousScores.length === 0) return 'stable';

  const avgPrevious = previousScores.reduce((a, b) => a + b, 0) / previousScores.length;
  const diff = currentScore - avgPrevious;

  if (diff > 20) return 'up';
  if (diff < -20) return 'down';
  return 'stable';
}

// Get color for score display
export function getScoreColor(score: number): string {
  if (score >= 900) return '#22c55e'; // green
  if (score >= 750) return '#84cc16'; // lime
  if (score >= 500) return '#eab308'; // yellow
  if (score >= 250) return '#f97316'; // orange
  return '#ef4444'; // red
}

// Get badge text for quality level
export function getQualityBadge(qualityLevel: QualityLevel): { text: string; color: string } {
  const badges: Record<QualityLevel, { text: string; color: string }> = {
    excellent: { text: 'Excellent', color: '#22c55e' },
    good: { text: 'Good', color: '#84cc16' },
    moderate: { text: 'Moderate', color: '#eab308' },
    poor: { text: 'Poor', color: '#f97316' },
    critical: { text: 'Critical', color: '#ef4444' },
    // C4 (CISO review 2026-08-15). Was 'No Data'. For a scan that ran to
    // completion, produced an attestation and HARD-FAILED on 0-of-N coverage,
    // "No Data" reads as "not scanned yet" — it understates a terminal verdict as
    // an absence. 'Not Assessed' is true of BOTH populations this level covers
    // (never scored, and scored but read nothing) and overstates neither. The
    // colour stays neutral grey on purpose: this is not a band.
    unknown: { text: 'Not Assessed', color: '#6b7280' },
  };
  return badges[qualityLevel];
}
