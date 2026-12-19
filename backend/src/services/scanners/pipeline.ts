import { createLogger } from '../../utils/logger.js';
import { env, llmVerifyEnabled } from '../../config/env.js';
import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, ScanEvidence, LeftOutByDefault } from '../../types/index.js';
import { getScannerAuditMeta } from './scanner-registry.js';
import { FULL_HISTORY_PROFILES, prepareRepoCheckout, readTargetGitProgramKeys, redactRepoUrl } from './scan-target.js';
import { redactSecrets } from './redact-secrets.js';
import { scrubDiagnostic, scrubRawOutput } from './scrub-diagnostic.js';
import { applyNonVacuityGate } from './non-vacuity-gate.js';
import { setScanTargetGitPrograms, takeRefusalsWhere, withRefusalScope, type Refusal } from './spawn/chokepoint.js';
import { REPO_CODE_SCANNERS, repoCodeOptedIn } from './repo-code.js';
import { prepareRepoCodeIsolation, releaseRepoCodeIsolation } from './repo-code-isolation.js';

/** Not in REPO_CODE_SCANNERS, but with the opt-in they load the repository's own config, which can run code (repo-code-classes.ts). */
const REPO_CONFIG_SCANNERS: readonly string[] = ['oxlint', 'vale'];
import { SCANNER_FILE_CLASSES } from './repo-code-classes.js';

// ==========================================
// CATEGORY 1: SAST (Static Application Security Testing)
// ==========================================
import { runOpengrep } from './opengrep.js';      // 1. Semgrep/OpenGrep
import { runBandit } from './bandit.js';          // 2. Bandit (Python)
import { runGosec } from './gosec.js';            // 3. Gosec (Go)
import { runESLintSecurity } from './eslint-security.js'; // 4. ESLint Security (JS/TS)
import { runPMD } from './pmd.js';                // 5. PMD (Multi-language)

// ==========================================
// CATEGORY 2: DAST (Dynamic Application Security Testing)
// ==========================================
import { runNuclei } from './nuclei.js';          // 6. Nuclei
import { runZAP } from './zap.js';                // 7. OWASP ZAP

// ==========================================
// CATEGORY 3: SCA (Software Composition Analysis)
// ==========================================
import { runTrivy } from './trivy.js';            // 8. Trivy
import { runGrype } from './grype.js';            // 9. Grype

// ==========================================
// CATEGORY 4: Secrets Detection
// ==========================================
import { runGitleaks } from './gitleaks.js';      // 10. Gitleaks
// detect-secrets removed: redundant with Gitleaks (superset coverage)

// ==========================================
// CATEGORY 5: IaC Security
// ==========================================
import { runCheckov } from './checkov.js';        // 12. Checkov

// ==========================================
// CATEGORY 6: Load Testing
// ==========================================
import { runLocust } from './locust.js';          // 13. Locust
import { runArtillery } from './artillery.js';    // 14. Artillery
// k6 excluded: AGPL-3.0 license incompatible with platform distribution model (per PRD)

// ==========================================
// CATEGORY 7: API Testing
// ==========================================
import { runNewman } from './newman.js';          // 16. Newman
import { runPact } from './pact.js';              // 17. Pact
import { runRESTler } from './restler.js';        // 18. RESTler

// ==========================================
// CATEGORY 8: Browser/Visual Testing
// ==========================================
import { runPlaywright } from './playwright.js';  // 19. Playwright
import { runBackstop } from './backstop.js';      // 20. BackstopJS
import { runPa11y } from './pa11y.js';            // 21. Pa11y

// ==========================================
// CATEGORY 9: Supply Chain Security
// ==========================================
import { runSyft } from './syft.js';              // 22. Syft (SBOM)
// in-toto removed in v2: virtually no projects use .layout/.link files
import { runCosign } from './cosign.js';          // 24. Cosign

// ==========================================
// CATEGORY 10: Policy & Reporting
// ==========================================
import { runOPA } from './opa.js';                // 25. OPA
// allure removed in v2: passive report aggregator, requires pre-existing allure-results/
import { runConftest } from './conftest.js';      // 27. Conftest

// ==========================================
// CATEGORY 12: Additional SCA & Container Hardening
// ==========================================
import { runDockle } from './dockle.js';          // 31. Dockle (container hardening)
import { runHadolint } from './hadolint.js';      // 32. Hadolint (Dockerfile linting)

// ==========================================
// CATEGORY 13: Chaos & Runtime Testing
// ==========================================
// wiremock removed in v2: only validates mock config files, doesn't test actual APIs
// falco removed in v2: static Falco rule analysis too niche (<0.1% of repos use Falco)
import { runToxiproxy } from './toxiproxy.js';    // 34. Toxiproxy (chaos/resilience testing)
// flyway removed in v2: static SQL migration analysis, OpenGrep covers SQL injection patterns
// gatling removed in v2: passive results reader, Artillery + Locust cover load testing

// ==========================================
// CATEGORY 14: AI Code Quality
// ==========================================
import { runPackageValidator } from './package-validator.js';  // 37. Hallucinated package detection
import { runStryker } from './stryker.js';                    // 38. JS/TS mutation testing
import { runMutmut } from './mutmut.js';                      // 39. Python mutation testing
import { runPitest } from './pitest.js';                      // 40. Java mutation testing
import { runScancode } from './scancode.js';                  // 41. License snippet scanning
import { runSchemathesis } from './schemathesis.js';          // 42. Schema-driven API testing
import { runAFLpp } from './aflpp.js';                        // 43. Coverage-guided fuzzing
import { runKeploy } from './keploy.js';                      // 44. Record-replay API test coverage
import { runDeepEval } from './deepeval.js';                  // 45. LLM-as-Judge heuristic analysis
import { runJest } from './jest.js';                          // 47. Jest test runner (JS/TS)
import { runPytest } from './pytest.js';                      // 48. pytest test runner (Python)

// ==========================================
// CATEGORY 15: Threat Modeling
// ==========================================
import { runThreatModel } from './threatmodel.js';            // 46. STRIDE threat model analysis

// ==========================================
// CATEGORY 16: Code Quality & Dead Code
// ==========================================
import { runKnip } from './knip.js';                          // 49. Dead code detection (JS/TS)
import { runOxlint } from './oxlint.js';                      // 50. Fast JS/TS linter
import { runJscpd } from './jscpd.js';                        // 51. Cross-language copy-paste detection
import { runRuff } from './ruff.js';                          // 52. Python linting & formatting
import { runPhpstan } from './phpstan.js';                    // 53. PHP static analysis
import { runTypos } from './typos.js';                        // 54. Source code spell checking
import { runLibyear } from './libyear.js';                    // 55. Dependency freshness scoring

// ==========================================
// CATEGORY 17: CI/CD & Infrastructure Security
// ==========================================
import { runActionlint } from './actionlint.js';              // 56. GitHub Actions linting
import { runPoutine } from './poutine.js';                    // 57. CI/CD pipeline security
import { runScorecard } from './scorecard.js';                // 58. OpenSSF Scorecard
import { runKubeconform } from './kubeconform.js';            // 59. K8s manifest validation
import { runKubeLinter } from './kube-linter.js';             // 60. K8s security linting

// ==========================================
// CATEGORY 18: API & License Compliance
// ==========================================
import { runSpectral } from './spectral.js';                  // 61. OpenAPI spec linting
import { runDotenvLinter } from './dotenv-linter.js';         // 62. .env file validation
import { runCargoAudit } from './cargo-audit.js';             // 63. Rust SCA
import { runLicenseFinder } from './license-finder.js';       // 64. License compliance
import { runCdxgen } from './cdxgen.js';                      // 65. CycloneDX SBOM generation
import { runVale } from './vale.js';                          // 66. Documentation prose linting
import { runSeleniumGen } from './selenium-gen.js';            // 67. Selenium test generator

// ==========================================
// CATEGORY 19: New v2 Tools
// ==========================================
import { runLychee } from './lychee.js';                      // 68. Link checking
import { runAxeCore } from './axe-core.js';                   // 69. WCAG accessibility
import { runC8 } from './c8.js';                              // 70. Code coverage
import { runFastCheck } from './fast-check.js';               // 71. JS/TS property-based testing
import { runHypothesis } from './hypothesis.js';              // 72. Python property-based testing
import { runSqlmap } from './sqlmap.js';                      // 73. SQL injection testing
import { runDalfox } from './dalfox.js';                      // 74. XSS scanning
import { runFfuf } from './ffuf.js';                          // 75. Web fuzzing
import { runSocket } from './socket.js';                      // 76. Supply chain attack detection
import { runGiskard } from './giskard.js';                    // 77. LLM vulnerability testing

// ==========================================
// CATEGORY 20: LLM Assurance (defending-code-reference-harness)
// ==========================================
import { runLlmThreatmodel } from './llm-threatmodel.js';     // 78. LLM threat model
import { runLlmVulnScan } from './llm-vuln-scan.js';          // 79. LLM vulnerability scan
import { ScanTokenBudget } from './llm-agent.js';            // §11 R2 scan-scoped budget

import { detectLanguages } from './language-detector.js';
import { runCodeAnalysis, type FullAnalysisResult } from './code-analysis.js';
import { detectProjectContext } from './detect-context.js';
import { augmentScannersWithContext } from './smart-selection.js';
import { probeTarget, type TargetProbe } from './target-health.js';
// INC-C: the `find` walk itself now lives in ONE place. `collectFileInventory`
// below is a COUNTER over that walk's output, not a second enumeration.
import { FILE_INVENTORY_LIMIT, enumerateScanTargetFiles, inventoryLeftOut } from './scan-target-files.js';
import { pytestPipelineTimeoutMs } from './test-run-settings.js';
// NFR-SB-O001 coverage clause: the per-invocation log line reports coverage through
// THE single classifier every other surface uses, so a log can never disagree with
// the report and the UI about what was measured.
import { classifyCoverage } from '../reports/coverage-state.js';

/**
 * Scanners whose only input, once a target URL is configured, is that URL: they
 * test nothing when it does not answer, so the pipeline reports them as a
 * `target_unreachable` gap instead of running them. Scanners that also work
 * from repo content (schemathesis spec validation, load-test scenarios,
 * BackstopJS with its own config) are not in this set.
 */
export const TARGET_URL_ONLY_SCANNERS: ReadonlySet<string> = new Set([
  'zap', 'nuclei', 'dalfox', 'ffuf', 'sqlmap', 'axe-core', 'pa11y', 'restler',
]);

const logger = createLogger('scan-pipeline');

/** Result of the full scan pipeline including code analysis for enrichment */
export interface ScanPipelineResult {
  scannerResults: ScannerResult[];
  codeAnalysis: FullAnalysisResult | null;
  fileInventory: FileInventory;
  /**
   * Scan-scoped aggregate LLM token budget (spec §11 R2). Present only when
   * llmVerifyEnabled; shared by the in-pipeline LLM scanners AND the post-pipeline
   * triage/patch stages so total LLM cost across all four stages is bounded to a
   * single ceiling (not 4× the ceiling). Null when LLM scanning is disabled.
   */
  llmBudget: ScanTokenBudget | null;
}

// Scanner map for all active tools (removed detect-secrets, pip-audit, garak as redundant)
const SCANNER_MAP: Record<string, (data: ScanJobData) => Promise<ScannerResult>> = {
  // SAST
  opengrep: runOpengrep,
  semgrep: runOpengrep,  // Alias
  bandit: runBandit,
  gosec: runGosec,
  'eslint-security': runESLintSecurity,
  eslint: runESLintSecurity,  // Alias
  pmd: runPMD,

  // DAST
  nuclei: runNuclei,
  zap: runZAP,

  // SCA
  trivy: runTrivy,
  grype: runGrype,

  // Secrets
  gitleaks: runGitleaks,

  // IaC
  checkov: runCheckov,

  // Load Testing
  locust: runLocust,
  artillery: runArtillery,
  // k6 excluded (AGPL-3.0)

  // API Testing
  newman: runNewman,
  pact: runPact,
  restler: runRESTler,
  keploy: runKeploy,

  // Browser/Visual
  playwright: runPlaywright,
  backstop: runBackstop,
  pa11y: runPa11y,

  // Supply Chain
  syft: runSyft,
  cosign: runCosign,

  // Policy
  opa: runOPA,
  conftest: runConftest,

  // Container Hardening
  dockle: runDockle,
  hadolint: runHadolint,

  // Chaos/Resilience
  toxiproxy: runToxiproxy,

  // AI Code Quality
  'package-validator': runPackageValidator,
  stryker: runStryker,
  mutmut: runMutmut,
  pitest: runPitest,
  scancode: runScancode,
  schemathesis: runSchemathesis,
  aflpp: runAFLpp,
  deepeval: runDeepEval,
  jest: runJest,
  pytest: runPytest,

  // Threat Modeling
  threatmodel: runThreatModel,

  // Code Quality & Dead Code
  knip: runKnip,
  oxlint: runOxlint,
  jscpd: runJscpd,
  ruff: runRuff,
  phpstan: runPhpstan,
  typos: runTypos,
  vale: runVale,
  libyear: runLibyear,

  // CI/CD & Infrastructure Security
  actionlint: runActionlint,
  poutine: runPoutine,
  scorecard: runScorecard,
  kubeconform: runKubeconform,
  'kube-linter': runKubeLinter,

  // Additional SCA & Compliance
  'cargo-audit': runCargoAudit,
  spectral: runSpectral,
  'dotenv-linter': runDotenvLinter,
  'license-finder': runLicenseFinder,
  cdxgen: runCdxgen,

  // Test Generation
  'selenium-gen': runSeleniumGen,

  // New v2 Tools
  lychee: runLychee,
  'axe-core': runAxeCore,
  c8: runC8,
  'fast-check': runFastCheck,
  hypothesis: runHypothesis,
  sqlmap: runSqlmap,
  dalfox: runDalfox,
  ffuf: runFfuf,
  socket: runSocket,
  giskard: runGiskard,

  // LLM Assurance (defending-code-reference-harness)
  'llm-threatmodel': runLlmThreatmodel,
  'llm-vuln-scan': runLlmVulnScan,
};

// Scanner profiles optimized for different use cases
const PROFILE_SCANNERS: Record<string, string[]> = {
  // Fast scan for quick feedback (~30 seconds)
  quick: [
    'gitleaks',      // Secrets detection
    'trivy',         // Vulnerability scanning
  ],

  // Standard scan for regular development (~2-5 minutes)
  standard: [
    // Core security
    'trivy',
    'gitleaks',
    'opengrep',
    'checkov',
    // SCA
    'grype',
    'syft',
    // AI code quality (fast, non-blocking)
    'package-validator',
    // Code quality
    'oxlint',
    'ruff',
    'actionlint',
    'jscpd',
    'typos',
  ],

  // Comprehensive scan for releases/audits (~10-15 minutes)
  comprehensive: [
    // SAST (5)
    'opengrep',
    'bandit',
    'gosec',
    'eslint-security',
    'pmd',
    // DAST (2)
    'nuclei',
    'zap',
    // SCA (2)
    'trivy',
    'grype',
    // Secrets (1)
    'gitleaks',
    // IaC (1)
    'checkov',
    // API Testing (4)
    'newman',
    'restler',
    'schemathesis',
    'keploy',
    // Supply Chain (3)
    'syft',
    'cosign',
    'dockle',
    'hadolint',
    // Policy (2)
    'opa',
    'conftest',
    // AI Code Quality (6)
    'package-validator',
    'scancode',
    'stryker',
    'mutmut',
    'pitest',
    'deepeval',
    // Test Runners (2)
    'jest',
    'pytest',
    // Fuzz Testing (1)
    'aflpp',
    // Threat Modeling (1)
    'threatmodel',
    // Code Quality (7)
    'knip',
    'oxlint',
    'jscpd',
    'ruff',
    'phpstan',
    'typos',
    'libyear',
    // CI/CD Security (5)
    'actionlint',
    'poutine',
    'scorecard',
    'kubeconform',
    'kube-linter',
    // Additional SCA & Compliance (5)
    'cargo-audit',
    'spectral',
    'dotenv-linter',
    'license-finder',
    'cdxgen',
    // Test Generation (1)
    'selenium-gen',
    // New v2 Tools (10)
    'lychee',
    'axe-core',
    'c8',
    'fast-check',
    'hypothesis',
    'sqlmap',
    'dalfox',
    'ffuf',
    'socket',
    'giskard',
  ],

  // Security-focused scan
  security: [
    'opengrep',
    'bandit',
    'gosec',
    'eslint-security',
    'nuclei',
    'zap',
    'trivy',
    'grype',
    'gitleaks',
    'checkov',
    'syft',
    'dockle',
    'hadolint',
    'threatmodel',
    'actionlint',
    'poutine',
    'scorecard',
    'cargo-audit',
    'sqlmap',
    'dalfox',
    'ffuf',
    'socket',
  ],

  // API testing focused
  api: [
    'newman',
    'pact',
    'restler',
    'nuclei',
    'schemathesis',
    'keploy',
    'spectral',
  ],

  // Performance/load testing focused
  performance: [
    'locust',
    'artillery',
  ],

  // Frontend/accessibility focused
  frontend: [
    'playwright',
    'backstop',
    'pa11y',
    'axe-core',
    'eslint-security',
    'selenium-gen',
    'lychee',
  ],

  // Supply chain security focused
  'supply-chain': [
    'syft',
    'cosign',
    'trivy',
    'grype',
    'dockle',
    'hadolint',
    'package-validator',
    'scancode',
    'license-finder',
    'cdxgen',
    'cargo-audit',
    'socket',
  ],

  // AI/LLM security focused (code scanning + AI-specific risks)
  'ai-security': [
    'opengrep',
    'gitleaks',
    'package-validator',
    'scancode',
    'trivy',
    'eslint-security',
    'bandit',
    'giskard',
    'socket',
  ],

  // AI code quality — purpose-built for AI-generated codebases
  'ai-code-quality': [
    'package-validator',  // Hallucinated package detection
    'deepeval',          // LLM-as-Judge heuristic analysis
    'stryker',           // JS/TS mutation testing
    'mutmut',            // Python mutation testing
    'pitest',            // Java mutation testing
    'jest',              // JS/TS test runner
    'pytest',            // Python test runner
    'c8',                // Code coverage
    'fast-check',        // Property-based testing (JS/TS)
    'hypothesis',        // Property-based testing (Python)
    'scancode',          // License snippet scanning
    'schemathesis',      // API schema validation
    'keploy',            // API test coverage gaps
    'opengrep',          // SAST
    'trivy',             // SCA
    'gitleaks',          // Secrets
    'eslint-security',   // JS/TS SAST
    'bandit',            // Python SAST
    'knip',              // Dead code detection
    'oxlint',            // Fast JS/TS linting
    'ruff',              // Python linting
    'jscpd',             // Copy-paste detection
    'typos',             // Spell checking
    'libyear',           // Dependency freshness
    'giskard',           // LLM vulnerability testing
    'selenium-gen',      // Selenium test generation
  ],

  // Database/migration security
  database: [
    'opengrep',
    'gitleaks',
  ],

  // Chaos/resilience testing
  chaos: [
    'toxiproxy',
    'artillery',
    'locust',
  ],

  // PR-level incremental scan (fast, security-focused)
  pr: [
    'gitleaks',
    'trivy',
    'opengrep',
    'eslint-security',
    'bandit',
    'ruff',
    'oxlint',
  ],

  // Ultrafast pre-commit hook (~30s, changed files only)
  'pre-commit': [
    'gitleaks',
    'trivy',
    'opengrep',
    'oxlint',
    'ruff',
    'typos',
  ],

  // Compliance audit — maps findings to SOC2/ISO27001/NIST/PCI frameworks
  compliance: [
    'trivy', 'grype', 'gitleaks', 'checkov', 'syft', 'cdxgen',
    'license-finder', 'scancode', 'cosign', 'scorecard', 'opa', 'conftest',
    'dockle', 'hadolint', 'actionlint', 'poutine',
  ],

  // Usability & accessibility testing
  usability: [
    'pa11y', 'axe-core', 'backstop', 'playwright', 'selenium-gen', 'lychee', 'vale',
  ],

  // Unit/mutation testing focused
  'unit-test': [
    'jest', 'pytest', 'stryker', 'mutmut', 'pitest', 'c8', 'fast-check', 'hypothesis',
  ],

  // Full scan with all tools
  full: Object.keys(SCANNER_MAP).filter(s => !['semgrep', 'eslint'].includes(s)), // Exclude aliases
};

// Deep scan = comprehensive + the two LLM assurance scanners (§12). Defined after
// the literal so it can reference the comprehensive list. The LLM scanners are
// cost-gated by the per-project opt-in (spec §11 R3), so always-including them in
// full is intentional.
PROFILE_SCANNERS.deep = [
  ...PROFILE_SCANNERS.comprehensive,
  'llm-threatmodel',
  'llm-vuln-scan',
];

// The profile names a scan request may carry: `auto`, which runScanPipeline
// resolves by language detection rather than a list, then every key above
// (`deep` included). The REST create-scan schema builds its enum from this, so a
// profile added to PROFILE_SCANNERS is requestable without a second edit.
export const REQUESTABLE_PROFILES: readonly [string, ...string[]] = ['auto', ...Object.keys(PROFILE_SCANNERS)];

const SCAN_TARGET = '/scan-target';

// ==========================================
// FILE INVENTORY — Collect codebase metrics for audit evidence
// ==========================================

export interface FileInventory {
  totalFiles: number;
  sourceFiles: number;
  byExtension: Record<string, number>;
  byLanguage: Record<string, number>;
  /**
   * Whether this inventory is a COMPLETE view of the target (REQ-SB-SEC-074).
   *
   *  - `ok`        — the walk finished inside its limit; `totalFiles` is the whole tree.
   *  - `truncated` — the walk hit `FILE_INVENTORY_LIMIT`; files exist that were never
   *                  inventoried, so anything downstream reasoning about "the tree" is
   *                  reasoning about a prefix of it.
   *  - `failed`    — the walk threw; the zero counts are an ABSENCE of measurement, not
   *                  a measurement of zero.
   *
   * This is the field that distinguishes a genuine 0 from a failure 0 — the R2-K4
   * question the `_file_inventory` audit row notes it cannot answer.
   */
  status: 'ok' | 'truncated' | 'failed';
  /**
   * The paths these counts were computed from (INC-C) — sorted, absolute, at
   * most `FILE_INVENTORY_LIMIT` long, empty when `status` is `failed`.
   *
   * Carried here rather than re-derived by each consumer so that the per-file
   * coverage work (`REQ-SB-SEC-074` third path), the WS1 chunk ledger and
   * `REQ-SB-061` all reason about the SAME walk these counts came from. Two
   * walks of a live target can disagree, and a denominator that disagrees with
   * its numerator is the defect class this workstream exists to remove.
   *
   * **Do not `{ ...fileInventory }` this object into anything persisted or
   * serialized.** Nothing does today — `scan.queue.ts:300` destructures only
   * `scannerResults`/`codeAnalysis`/`llmBudget` and the `_file_inventory` audit
   * row below selects named fields — and that is the ONLY reason 50,000
   * attacker-authored paths do not currently reach the database or the API.
   * A spread is what would break it.
   *
   * **Handling (CISO C11):** scan-target-derived, attacker-authored. Never at
   * `info`, never into a prompt or a report without `sanitizeScanPath` plus the
   * sink's own escaping. See `scan-target-files.ts`.
   */
  paths: string[];
  /**
   * What the walk left out, per rule, measured by `inventoryLeftOut`
   * (scan-target-files.ts): untracked contents of the DEFAULT_EXCLUDED_DIRS
   * names, dependency directories whole, and the root-anchored ROOT_EXCLUDED_DIRS.
   * Absent when the walk failed: a failed run reports nothing as left out.
   */
  leftOut?: LeftOutByDefault[];
}

/** Extensions grouped by language for scanner→file count mapping */
const LANGUAGE_EXTENSIONS: Record<string, string[]> = {
  'JavaScript/TypeScript': ['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs'],
  'Python': ['py', 'pyi'],
  'Go': ['go'],
  'Java': ['java'],
  'Ruby': ['rb'],
  'PHP': ['php'],
  'Rust': ['rs'],
  'C/C++': ['c', 'cpp', 'cc', 'h', 'hpp'],
  'C#': ['cs'],
  'Swift': ['swift'],
  'Kotlin': ['kt', 'kts'],
  'Scala': ['scala'],
  'Shell': ['sh', 'bash', 'zsh'],
  'IaC': ['tf', 'hcl', 'bicep'],
  'Config': ['json', 'yaml', 'yml', 'toml', 'xml', 'ini', 'env'],
  'Docker': ['dockerfile'],
  'Markdown': ['md', 'rst', 'txt', 'adoc'],
};

/**
 * Maps scanner names to the language groups they analyze. Empty = all files.
 *
 * REQ-SB-067 note: `applyFileInventoryCounts` was this registry's only reader in
 * this module, and it no longer consults it — inferring coverage from a language
 * scope is precisely the defect that change removed.
 *
 * ── THE "WS5 NEEDS IT" CLAIM IS WITHDRAWN (REQ-SB-051, 2026-08-15) ───────────
 * This comment used to read: "it is still the authoritative language-scope map and
 * REQ-SB-051 (per-shard artifact reachability, WS5) needs it… it should be re-homed
 * or re-consumed by WS5." REQ-SB-051 has now been implemented, and it does not need
 * this map — the claim was wrong when it was written, and the note is corrected
 * rather than left standing as a promise nobody intends to keep.
 *
 * WHY IT CANNOT SERVE THAT ROW. REQ-SB-051 requires deployment artifacts to be
 * REACHED, and its acceptance criterion is a MEASUREMENT: "the analyzer's file-read
 * log records a read". A language-scope entry can only say which files an analyzer
 * would be EXPECTED to touch. Deriving reachability from it would restate a
 * prediction as an observation, which is the identical move REQ-SB-067 deleted from
 * `applyFileInventoryCounts` twenty lines of history ago. The row is discharged
 * instead by `evidence.filesReadLog` — the real read log, emitted by the analyzer.
 * `'llm-vuln-scan': []` remains a true and useful DECLARATION (the analyzer is not
 * language-scoped, so no shard can be scope-starved of an artifact), but a
 * precondition is not evidence, and the row asks for evidence.
 *
 * ── THE REAL, CURRENT CONSTRAINT ────────────────────────────────────────────
 * This registry has ZERO runtime readers — not in this module, not anywhere under
 * `backend/src`. It is dead at runtime and `export`ed for exactly one reason:
 * `noUnusedLocals` would otherwise force its deletion. It is retained, not deleted,
 * because it is still the authoritative language-scope map should a scope-aware
 * consumer ever be funded, and because deleting an exported const is outside the
 * envelope of the increments that have passed through here. No workstream is
 * pending on it. `pipeline.test.ts` pins BOTH halves of this paragraph — the zero
 * readers, and the absence of any REQ-SB-051 dependency — so the narration cannot
 * silently rot back into a promise again.
 */
export const SCANNER_FILE_SCOPE: Record<string, string[]> = {
  'opengrep': ['JavaScript/TypeScript', 'Python', 'Go', 'Java', 'Ruby', 'PHP', 'Rust', 'C/C++', 'C#', 'Kotlin', 'Scala', 'Shell'],
  'bandit': ['Python'],
  'gosec': ['Go'],
  'eslint-security': ['JavaScript/TypeScript'],
  'pmd': ['Java', 'JavaScript/TypeScript'],
  'stryker': ['JavaScript/TypeScript'],
  'mutmut': ['Python'],
  'pitest': ['Java'],
  'jest': ['JavaScript/TypeScript'],
  'pytest': ['Python'],
  'deepeval': ['JavaScript/TypeScript', 'Python', 'Go', 'Java', 'Ruby'],
  'checkov': ['IaC', 'Docker', 'Config'],
  'conftest': ['IaC', 'Config'],
  // Code Quality & Dead Code
  'knip': ['JavaScript/TypeScript'],
  'oxlint': ['JavaScript/TypeScript'],
  'ruff': ['Python'],
  'phpstan': ['PHP'],
  'vale': ['Markdown'],
  'spectral': ['Config'],
  'jscpd': ['JavaScript/TypeScript', 'Python', 'Go', 'Java', 'Ruby', 'PHP', 'Rust', 'C/C++'],
  // CI/CD (analyze workflow/config files, not source)
  'actionlint': ['Config'],
  'kubeconform': ['Config'],
  'kube-linter': ['Config'],
  'dotenv-linter': ['Config'],
  // Rust SCA
  'cargo-audit': ['Rust'],
  // Test Generation
  'selenium-gen': ['JavaScript/TypeScript', 'Python', 'Go', 'Java', 'Ruby', 'PHP'],
  // New v2 tools
  'lychee': ['Markdown'],
  'c8': ['JavaScript/TypeScript'],
  'fast-check': ['JavaScript/TypeScript'],
  'hypothesis': ['Python'],
  'giskard': ['JavaScript/TypeScript', 'Python'],
  // DAST scanners (axe-core, sqlmap, dalfox, ffuf, socket) → empty array = all files
  // LLM Assurance scanners review any language → empty array = all files
  'llm-threatmodel': [],
  'llm-vuln-scan': [],
};

/**
 * Count and categorize all files in /scan-target for audit evidence.
 * This runs ONCE before scanners and provides the "total files analyzed" number.
 */
export async function collectFileInventory(root: string = SCAN_TARGET): Promise<FileInventory> {
  // INC-C: enumeration lives in scan-target-files.ts. This function no longer
  // walks anything — it TALLIES a walk. The `LIMIT + 1` request, the keep-LIMIT
  // slice and the ok/truncated/failed verdict all moved there intact.
  const { paths, status } = await enumerateScanTargetFiles(root);

  if (status === 'failed') {
    // Preserved verbatim from the pre-extraction catch: these zeros are an
    // ABSENCE of measurement, which is what `status` exists to say out loud.
    return { totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {}, status: 'failed', paths: [] };
  }

  const byExtension: Record<string, number> = {};

  for (const file of paths) {
    // Handle Dockerfile specially (no extension)
    const basename = file.split('/').pop() || '';
    let ext: string;
    if (basename.toLowerCase() === 'dockerfile' || basename.toLowerCase().startsWith('dockerfile.')) {
      ext = 'dockerfile';
    } else {
      ext = basename.includes('.') ? (basename.split('.').pop()?.toLowerCase() || 'other') : 'other';
    }
    byExtension[ext] = (byExtension[ext] || 0) + 1;
  }

  // Build language breakdown from extension counts
  const byLanguage: Record<string, number> = {};
  for (const [lang, exts] of Object.entries(LANGUAGE_EXTENSIONS)) {
    const count = exts.reduce((sum, ext) => sum + (byExtension[ext] || 0), 0);
    if (count > 0) byLanguage[lang] = count;
  }

  const sourceExts = new Set(
    Object.entries(LANGUAGE_EXTENSIONS)
      .filter(([lang]) => !['Config', 'Markdown', 'Docker'].includes(lang))
      .flatMap(([, exts]) => exts)
  );
  const sourceFiles = Object.entries(byExtension)
    .filter(([ext]) => sourceExts.has(ext))
    .reduce((sum, [, count]) => sum + count, 0);

  const truncated = status === 'truncated';
  if (truncated) {
    // LOUD, per mission law: a truncated walk means files went uncovered and
    // the score is about to be capped for it. This must never be a debug line.
    logger.warn(
      { limit: FILE_INVENTORY_LIMIT },
      'File inventory hit its limit — target has more files than were inventoried; coverage ceiling applies'
    );
  }
  // COUNTS ONLY — never `paths` (CISO C11a). `languages` is a fixed key set from
  // LANGUAGE_EXTENSIONS, not scan-target-derived; extensions and filenames are,
  // and neither appears here.
  logger.info({ totalFiles: paths.length, sourceFiles, truncated, languages: Object.keys(byLanguage) }, 'File inventory collected');

  // "Nothing hidden": the directories the walk does not list are counted by a
  // second listing and travel on the `_file_inventory` row (fileInventoryAuditRow).
  const leftOut = await inventoryLeftOut(root);

  return {
    totalFiles: paths.length,
    sourceFiles,
    byExtension,
    byLanguage,
    status,
    paths,
    leftOut,
  };
}

/**
 * Translate a file-inventory outcome into a coverage gap, or `null` (REQ-SB-SEC-074).
 *
 * Returns an ordinary `ScannerResult` in the SAME vocabulary every other coverage
 * gap uses. That is the whole design: the entry lands in `scans.scanners_executed`
 * alongside the real scanners, so `toCoverageEntries` reads it back and all twelve
 * read paths fixed by `REQ-SB-SEC-072` inherit the file-coverage ceiling without a
 * single call-site change. Adding a fourth parameter to `calculateQualityScore`
 * would instead have re-opened the bare-call problem that requirement closed.
 *
 * A HEALTHY inventory emits NOTHING rather than a success row. Absence is the
 * healthy signal because `combineScanCoverage` and `calculateQualityScore` treat an
 * EMPTY entry list as the maximal gap ("no analyzer ran at all"); a success row here
 * would make that list non-empty for a scan where nothing actually ran, converting a
 * fail-closed reading into a fail-open one.
 */
export function fileCoverageGapResult(inventory: FileInventory): ScannerResult | null {
  if (inventory.status === 'ok') return null;

  const truncated = inventory.status === 'truncated';
  return {
    scanner: 'file-inventory',
    success: true,
    skipped: true,
    skipReason: truncated ? 'file_inventory_truncated' : 'file_inventory_failed',
    skipHint: truncated
      ? `This target has more than ${FILE_INVENTORY_LIMIT.toLocaleString()} files, so only the first ${FILE_INVENTORY_LIMIT.toLocaleString()} were inventoried and the remainder went unscanned. Narrow the scan with exclusions, or scan sub-directories as separate projects.`
      : 'The file walk failed, so this scan cannot show that any file was covered. Check that the scan target mounted correctly and is readable.',
    findings: [],
    duration: 0,
  };
}

/**
 * The `_file_inventory` AUDIT row — and the one place failure-0 is kept apart
 * from empty-0 (CISO C6 / R2-K4, closed 2026-08-16).
 *
 * ── The conflation ──────────────────────────────────────────────────────────
 * This row used to stamp `filesAnalyzed: inventory.totalFiles` with
 * `coverageSource: 'scanner'` UNCONDITIONALLY. `collectFileInventory` returns
 * `totalFiles: 0` on BOTH a genuinely empty target (`status: 'ok'`) and a walk
 * that THREW (`status: 'failed'`), so `classifyCoverage` (coverage-state.ts) read
 * the failure as `{ coverageState: 'measured', filesScanned: 0 }` — a positive
 * claim that we looked and found nothing, made about a scan where we could not
 * look at all. `scans.controller.ts` then served `totalFiles: 0` for both, and
 * "we couldn't look" reached the operator as "there was nothing to scan".
 *
 * ── The fix, and its exact shape ────────────────────────────────────────────
 * On `failed`, `filesAnalyzed` is OMITTED. Absence is the vocabulary this
 * codebase already reserves for "not measured" (`ScanEvidence.filesAnalyzed`:
 * "Absent means not measured and MUST serialize as absent, never as 0"), so no
 * consumer needs teaching: `classifyCoverage` returns `not_measured`, and
 * `scans.controller.ts`'s `evidence?.filesAnalyzed ?? null` serves `null` instead
 * of a fabricated `0`. An EMPTY target keeps its honest measured `0`, and a
 * TRUNCATED walk keeps its genuine `FILE_INVENTORY_LIMIT` count — that prefix was
 * really counted, and its gap is already reported by
 * {@link fileCoverageGapResult} as `file_inventory_truncated`.
 *
 * ── Two things deliberately NOT changed, because they would move scores ─────
 *  1. `success` stays `true` on the failed row. `classifyCoverage` in
 *     quality-score.ts has no `_`-prefix exclusion, so a `success: false`
 *     pseudo-row would be classified as a coverage GAP with an unrecognised
 *     reason (`ambiguous`, fail-closed) and would change the ceiling. The failed
 *     walk ALREADY has its own real gap entry — `fileCoverageGapResult` emits
 *     `file-inventory` / `file_inventory_failed` — and one fact must not be
 *     counted twice.
 *  2. `coverageSource: 'scanner'` stays. The provenance MACHINERY ran; it is the
 *     MEASUREMENT that is absent, and those are different facts. Dropping the
 *     marker would also let `isPreCoverageVintage` (quality-score.ts) classify a
 *     modern scan as pre-REQ-SB-067 vintage whenever no analyzer happened to
 *     report a corroborated count, appending a false vintage sentence to the
 *     explanation.
 *
 * Net effect on the score is therefore NIL, by construction: the failed row's `0`
 * only ever fed `assessZeroCoverage`'s `filesPresent`, which is a `max` over
 * measured counts, and `0` cannot be the maximum of a set containing it.
 * `file-inventory-failure-signal.test.ts` pins that invariance rather than
 * asserting it here.
 *
 * ── What this does NOT close ────────────────────────────────────────────────
 * The REQ-SB-061 hard-FAIL rule needs `filesPresent > 0` (quality-score.ts
 * `assessZeroCoverage`), and a failed walk supplies no denominator at all. So a
 * scan whose walk failed AND whose analyzers all measured zero still resolves to
 * `moderate` at the 600 file-coverage ceiling rather than to the terminal
 * `unknown`. Making "we could not look" a hard FAIL is a change to the rule, not
 * to this row.
 */
export function fileInventoryAuditRow(inventory: FileInventory): ScannerResult {
  const measured = inventory.status !== 'failed';
  return {
    scanner: '_file_inventory',
    success: true,
    findings: [],
    duration: 0,
    evidence: {
      // Present ONLY when the walk produced a real count. `collectFileInventory`'s
      // own count, genuinely measured — never inferred (REQ-SB-067).
      ...(measured ? { filesAnalyzed: inventory.totalFiles } : {}),
      coverageSource: 'scanner' as const,
      scanScope: measured
        ? `${inventory.totalFiles} total files (${inventory.sourceFiles} source code)`
        : 'File inventory FAILED: the file walk threw, so NO file count was measured. '
          + 'This is an ABSENCE of measurement, not a target containing 0 files — see the '
          + '`file-inventory` / `file_inventory_failed` coverage gap on this scan.',
      checksPerformed: Object.entries(inventory.byLanguage)
        .sort(([, a], [, b]) => b - a)
        .map(([lang, count]) => `${lang}: ${count} files`),
      targetsAnalyzed: Object.entries(inventory.byExtension)
        .sort(([, a], [, b]) => b - a)
        .slice(0, 30)
        .map(([ext, count]) => `.${ext}: ${count}`),
      // What the inventory left out, per rule (inventoryLeftOut). Not on a failed
      // walk: nothing was listed, so nothing can be said to have been left out.
      ...(measured && inventory.leftOut?.length ? { leftOut: inventory.leftOut } : {}),
    },
  };
}

/**
 * REQ-SB-031 — one `not_assessed` row per fleet analyzer the running profile
 * does not include, with the profile NAMED.
 *
 * BRD row, verbatim: "An analyzer excluded by profile membership MUST be reported
 * as `not_assessed` with the profile named as the reason, MUST prevent score
 * 1000, and MUST NOT be presented as inapplicable."
 *
 * ── The defect, measured on this branch ─────────────────────────────────────
 * `PROFILE_SCANNERS.standard` lists 12 of the 69 fleet analyzers. The other 57
 * produced no row anywhere, so `assessCoverage` counted 12 entries, found 0 gaps
 * and reported "Full coverage: 12 analyzer(s) ran, 0 coverage gaps" — a clean
 * standard scan scored 1000 / excellent. That is the live `fa535798` shape (976,
 * `standard`, zero `llm-*` rows, "excellent"). Absence of a row was
 * indistinguishable from a row that ran clean, which is
 * `silent_under_scan_reported_as_clean` at the top of the score.
 *
 * ── Why a synthetic ScannerResult and not a new field ───────────────────────
 * Identical device and identical reasoning to {@link fileCoverageGapResult}
 * (REQ-SB-SEC-074): an ordinary `ScannerResult` in the ordinary vocabulary lands
 * in `scans.scanners_executed`, is read back by `toCoverageEntries`, and inherits
 * the ceiling on all twelve read paths REQ-SB-SEC-072 fixed — with no call-site
 * change and no fourth parameter to `calculateQualityScore`.
 *
 * ── The fleet is `PROFILE_SCANNERS.full`, not `Object.keys(SCANNER_MAP)` ─────
 * `SCANNER_MAP` carries the `semgrep` and `eslint` ALIASES, which resolve to the
 * same runners as `opengrep` and `eslint-security`. Reporting an alias as
 * un-assessed on a scan where its target DID run would be a fabricated gap — the
 * mirror image of the defect being fixed. `full` is defined as the map minus
 * exactly those aliases, so it is the fleet.
 *
 * ── `assessed` is what REPORTED, not what was scheduled ─────────────────────
 * The caller passes the scanner names already carrying a row — ran, skipped, or
 * failed. Anything with a row is by definition not silently omitted, so it is
 * never double-reported here, and a scanner added by
 * `augmentScannersWithContext` after profile selection is correctly treated as
 * assessed.
 *
 * ── `success: true`, `skipped: true` ────────────────────────────────────────
 * Nothing errored — the analyzer was never asked to run — so `success: false`
 * would send an operator to debug a tool that is fine. Loudness comes from
 * `skipped` plus GAP_REASONS membership, exactly as it does for
 * `llm_no_focus_areas` and `llm_all_findings_filtered`. It also keeps
 * `scan.queue.ts`'s all-or-nothing guard (REQ-SB-023's territory, untouched here)
 * behaving identically: these rows count as skipped, never as successful, so they
 * cannot flip a scan into or out of any of its three branches.
 *
 * @param appliedProfile The profile whose membership list was ACTUALLY used —
 *   after the `PROFILE_SCANNERS[profile] || PROFILE_SCANNERS.standard` fallback,
 *   so an unknown profile name is never printed back to the operator as if it
 *   existed.
 * @param mode How the scanner set was chosen. Named honestly per mode: a scan
 *   that passed an explicit scanner list was not narrowed by a profile, and
 *   telling the operator it was would be a false record of their own action.
 */
export function profileExclusionResults(
  appliedProfile: string,
  mode: 'profile' | 'auto' | 'explicit',
  assessed: Iterable<string>
): ScannerResult[] {
  const fleet = PROFILE_SCANNERS.full ?? [];
  const covered = new Set(assessed);

  const selection =
    mode === 'explicit'
      ? 'not in the scanner list this scan requested'
      : mode === 'auto'
        ? "not selected by the 'auto' profile's language detection"
        : `not in the '${appliedProfile}' profile`;

  return fleet
    .filter((scanner) => !covered.has(scanner))
    .map((scanner) => ({
      scanner,
      success: true,
      skipped: true,
      skipReason: 'not_in_profile' as const,
      // The profile is NAMED here rather than in the enum member: `skipReason` is
      // closed machine vocabulary synchronised across five declarations, and a
      // per-profile member (`not_in_profile_standard`, …) would make it
      // open-ended. `skipHint` is the per-instance half of that pair, is
      // persisted by `toExecutedEntry`, and is what the dashboard renders in
      // preference to the static label hint.
      skipHint:
        `${scanner} is ${selection}, so it never ran. This scan reports nothing about `
        + `what it would have found. Re-run with a profile that includes it (the 'full' `
        + `profile runs the whole fleet) to close this gap.`,
      findings: [],
      duration: 0,
    }));
}

/**
 * CISO follow-up C1, condition 4 — the SEMANTIC allowlist for the coverage
 * NUMERATOR. Operator-ratified 2026-08-17; the audit that produced it is
 * `docs/security/C1-files-analyzed-semantics-audit-2026-08-16.md`.
 *
 * ── The defect this closes ──────────────────────────────────────────────────
 * `assessZeroCoverage` (quality-score.ts) decides the REQ-SB-061 hard FAIL from a
 * SUM of every analyzer's `evidence.filesAnalyzed`. A sum is only meaningful if
 * its terms share a unit, and the gate below enforced PLAUSIBILITY, never
 * MEANING: any integer within the inventory was admitted as file coverage. Seven
 * of the fleet's writers do not report files — `syft` reports SBOM packages,
 * `cdxgen` components, `trivy` its own `Results[].Target` entries, `grype`
 * VULNERABLE packages, and `aflpp`/`cargo-audit`/`schemathesis` a literal `1`.
 * A `standard` scan in which every file-reading analyzer measured 0 of 633 files
 * therefore scored `excellent / 1000 / "Full coverage"` the moment `syft` reported
 * 412 packages, and — in the opposite direction — a source-only repo whose supply
 * chain honestly held 0 packages was reported to the operator as three analyzers
 * that "read nothing" out of 633 files.
 *
 * ── Membership rule ─────────────────────────────────────────────────────────
 * A name belongs here iff its module's `filesAnalyzed` is a count of files THAT
 * ANALYZER ITSELF OPENED on the scan target. Not artefacts it derived (packages,
 * components, tool targets), not a stand-in `1` for "the one thing I was pointed
 * at", not files that merely HAD findings (`phpstan` — the `vale`/`pitest` shape
 * `ba3e784d` removed), and not files some OTHER module named (`selenium-gen`,
 * which counts CA-005 endpoint files it never read).
 *
 * Everything absent from this set is demoted to ABSENT by the gate below —
 * `filesAnalyzed` removed, no provenance marker — which is exactly what the gate
 * already did for an implausible value, and exactly what `ba3e784d` did at source
 * for `vale`/`pitest`. Demotion, not correction: the quantity each of those
 * scanners actually measured stays in its own `scanScope`/`targetsAnalyzed`
 * evidence, where it is labelled with its real unit.
 *
 * ── Why scanner NAME, and why this is the whole change ──────────────────────
 * The audit's one confirmed invariant is that `coverageSource: 'scanner'` has
 * exactly TWO writers, both in this file ({@link fileInventoryAuditRow} and the
 * gate below), so gating the numerator is a one-file change rather than a
 * fifty-file sweep. Every scanner module self-names identically to its filename
 * (`syft.ts` → `'syft'`), so this list is the classification table in
 * `files-analyzed-semantics.test.ts` with `.ts` stripped; that test derives its
 * expectation from this export and goes RED on any drift in either direction.
 * `SCANNER_MAP`'s `semgrep`/`eslint` ALIASES never appear here because the runners
 * they resolve to self-name as `opengrep`/`eslint-security`.
 *
 * ── The `_`-prefixed carve-out ──────────────────────────────────────────────
 * Pseudo-rows are authored by this pipeline, not by a scanner, and
 * `assessZeroCoverage` already excludes them from the NUMERATOR by prefix — it
 * reads them for the DENOMINATOR only. Today `_file_inventory` is appended AFTER
 * this gate runs (`runScanPipeline`: the `enrichedResults.push(fileInventoryAuditRow(…))`
 * follows the `applyFileInventoryCounts(results, …)` call) and so never reaches it; the carve-out
 * exists so that if it ever does, the denominator survives. Without it, a reorder
 * would strip the target's own file total and leave `filesPresent === 0`, at which
 * point REQ-SB-061 could never fire at all — fail-OPEN, the worse direction.
 */
export const FILES_ANALYZED_READ_COUNT_SCANNERS: ReadonlySet<string> = new Set([
  'bandit',            // metricKeys.length            — files Bandit parsed
  'checkov',           // uniqueFiles.size             — IaC files checked
  'deepeval',          // per-file counter             — source files read
  'dockle',            // dockerfileList.length        — Dockerfiles read
  'dotenv-linter',     // envFiles.length              — .env files linted
  'eslint-security',   // eslintResults.length         — files ESLint linted
  'gatling',           // resultFiles.length           — Gatling artefacts parsed
  'gitleaks',          // totalFilesScanned            — files found
  'gosec',             // stats.files                  — files gosec parsed
  'hadolint',          // dockerfileList.length        — Dockerfiles read
  'jest',              // numTotalTestSuites           — test files executed
  'keploy',            // sourceFiles + testFiles      — files Keploy read
  'kube-linter',       // manifestCount / filesScanned — K8s manifests read
  'kubeconform',       // uniqueFiles.size             — manifest files validated
  'llm-threatmodel',   // agent.filesRead.length       — files the agent read
  'llm-vuln-scan',     // filesRead.size               — files the agent read
  'opengrep',          // totalFilesScanned            — source files found
  'package-validator', // lockfiles.length             — lockfiles parsed
  'pytest',            // unique nodeid file component — test files executed
  'scancode',          // totalFiles                   — files ScanCode read
  'spectral',          // specFiles.length             — spec files linted
  'stryker',           // Object.keys(report.files)    — files Stryker instrumented
  'threatmodel',       // per-file counter             — source files read
]);

/**
 * Is this row's `filesAnalyzed` a genuine READ-COUNT, and therefore summable into
 * the REQ-SB-061 numerator? See {@link FILES_ANALYZED_READ_COUNT_SCANNERS}.
 */
function isReadCountScanner(scanner: string): boolean {
  return scanner.startsWith('_') || FILES_ANALYZED_READ_COUNT_SCANNERS.has(scanner);
}

/**
 * Stamp coverage provenance on scanner results. REQ-SB-067 / BRD Appendix Z.1.
 *
 * HISTORY — DO NOT RE-INTRODUCE: this function used to *infer* `filesAnalyzed`
 * from the file inventory for any scanner that did not report its own count,
 * assigning `inventory.totalFiles` to scanners whose SCANNER_FILE_SCOPE entry is
 * `[]` — which includes `llm-threatmodel` and `llm-vuln-scan`. Every one of the six
 * `llm-vuln-scan` rows that has ever existed therefore reported 630-634 files
 * analyzed while producing zero findings, four of them with `skipped: false`, i.e.
 * presented as a genuine review of 633 files that found nothing. The old docstring
 * named the intent outright — "infer how many files the scanner WOULD HAVE
 * analyzed". Inference IS the defect: a security report must distinguish *measured*
 * from *would-have*.
 *
 * The function is retained under its original name because BRD Appendix Z.2
 * clause 2 requires a unit test proving `applyFileInventoryCounts` never
 * synthesizes a count for `llm-*` scanners. The name is now a misnomer; renaming it
 * is deliberately left to a later increment rather than widened into this diff.
 *
 * Behaviour now:
 *  - a PLAUSIBLE `filesAnalyzed` from an ALLOWLISTED scanner that SUCCEEDED and did
 *    NOT skip is kept and marked `coverageSource: 'scanner'`;
 *  - anything else has `filesAnalyzed` REMOVED (absent, never 0) and carries no
 *    provenance marker, so `classifyCoverage` reports it as `not_measured`.
 *
 * SEMANTICS (CISO C1 condition 4, ratified 2026-08-17). Plausibility is a claim
 * about MAGNITUDE; the numerator also needs a claim about UNIT, because
 * `assessZeroCoverage` SUMS these values. `Number.isInteger(412) && 412 <= 633`
 * cannot tell 412 files from 412 npm packages, so the sum admitted terms in three
 * incompatible units and a genuinely blind scan could read "Full coverage".
 * {@link FILES_ANALYZED_READ_COUNT_SCANNERS} carries the unit test the magnitude
 * check cannot perform; a name absent from it is demoted exactly as an implausible
 * value is. Like the ceiling, this check can only ever REMOVE a count.
 *
 * REQ-SB-051 — `filesReadLog` RIDES WITH `filesAnalyzed`, on both branches. The read
 * log is the same measurement the count summarises, so the two must be demoted
 * together: an analyzer this function has just declared `not_measured` MUST NOT walk
 * away still carrying a list of paths asserting that it read them. That shape would
 * be a coverage claim surviving the removal of its own provenance — the defect class
 * inverted, and harder to spot because the surviving artefact looks like evidence.
 * This is the ONE place coverage provenance is stamped, so it is the one place the
 * pairing can be enforced; no consumer is asked to remember it.
 *
 * It is kept VERBATIM on the measured branch, never re-sanitized. `sanitizeScanPath`
 * (applied once, by `toEvidenceReadLog` at the emitting analyzer) is injective but
 * NOT idempotent — a second pass would double every backslash and silently rename
 * files in the audit record.
 *
 * PLAUSIBILITY (docs/analysis/inc1-code-review.md §1a, MEDIUM). "Measured" is a claim
 * about evidence, so the value has to be capable of being a file count:
 *  - a non-negative INTEGER — files are countable, so `3.7` is not a measurement;
 *  - no greater than this scan's `inventory.totalFiles` — a scanner cannot have read
 *    more files than the target contains, and `Number.MAX_SAFE_INTEGER` is not a
 *    repository.
 * An implausible value is REJECTED (→ absent → `not_measured`), never clamped or
 * rounded: inventing a plausible-looking number is the same class of defect as the
 * inference this function used to perform.
 *
 * `inventory` is read here for that ceiling ONLY. It is compared against, never
 * assigned from: this branch can only ever REMOVE a count, so it cannot reintroduce
 * the inference path (pipeline.test.ts C8 asserts the shapes that would).
 *
 * Note the deliberate strictness when `inventory.totalFiles` is 0: `collectFileInventory`
 * also returns 0 when the `find` itself failed, so a positive count cannot be
 * corroborated and is rejected. That fails toward `not_measured`, which is loud in the
 * report and the UI, rather than toward an uncorroborated number presented as measured.
 * It is NOT score-degrading as shipped: `quality-score.ts` reads no coverage or skip
 * signal. The score-side gate is INC-2 (REQ-SB-066) and is openly unmet — do not rely on
 * this comment as evidence that half the score gate already exists.
 */
export function applyFileInventoryCounts(
  results: ScannerResult[],
  inventory: FileInventory,
): ScannerResult[] {
  const ceiling = Number.isInteger(inventory.totalFiles) && inventory.totalFiles >= 0
    ? inventory.totalFiles
    : 0;
  return results.map((result) => {
    const reported = result.evidence?.filesAnalyzed;
    const measured =
      isReadCountScanner(result.scanner) &&
      result.success === true &&
      result.skipped !== true &&
      typeof reported === 'number' &&
      Number.isInteger(reported) &&
      reported >= 0 &&
      reported <= ceiling;

    if (measured) {
      return {
        ...result,
        evidence: { ...result.evidence, filesAnalyzed: reported, coverageSource: 'scanner' as const },
      };
    }

    if (result.evidence === undefined) return result;

    // Strip any unmeasured/skipped/non-read-count count so it can never serialize
    // as a number — the artefact counters land here, and the quantity they really
    // measured survives in their own `scanScope`/`targetsAnalyzed` evidence —
    // and the read log with it (REQ-SB-051), so a demoted analyzer cannot keep
    // asserting reads through a path list its own count no longer claims.
    const {
      filesAnalyzed: _dropped,
      coverageSource: _alsoDropped,
      filesReadLog: _logDropped,
      ...rest
    } = result.evidence;
    return { ...result, evidence: rest };
  });
}

/**
 * Prepare the scan target directory with fresh code from the repository.
 * Clones if empty, pulls if already a git repo for the same URL, or re-clones if URL changed.
 */
/**
 * Exported for the one other place that starts scanners (routes/n8n-hooks.routes.ts,
 * /internal/scanners/execute runs a single scanner outside this pipeline): without this call its tools
 * would carry whatever list the last pipeline run left, or none after a restart.
 */
export async function switchOffTargetGitPrograms(scanId: string): Promise<void> {
  const keys = await readTargetGitProgramKeys(SCAN_TARGET);
  const forced = setScanTargetGitPrograms(keys);
  if (keys.length > 0) {
    logger.warn({ scanId, keys: keys.slice(0, 50), forced }, 'The scan target\'s git configuration names programs (filters, diff drivers or hooks); they are switched off for every tool of this scan');
  }
}

async function prepareScanTarget(jobData: ScanJobData): Promise<void> {
  let repoUrl = jobData.repositoryUrl;

  // If no URL in job data, look it up from the project
  if (!repoUrl) {
    const project = await db.execute(sql`
      SELECT repo_url FROM projects WHERE id = ${jobData.projectId}
    `);
    repoUrl = (project.rows[0] as any)?.repo_url || '';
  }

  if (!repoUrl) {
    logger.warn({ scanId: jobData.scanId }, 'No repository URL — scanning existing /scan-target contents');
    return;
  }

  const branch = jobData.branch || 'main';
  const safeUrl = redactRepoUrl(repoUrl);

  // Deliberately NOT wrapped in try/catch. The previous implementation caught every
  // failure and carried on against whatever happened to be on disk, which is how a
  // scan came to report a score for code six commits behind the branch it named. A
  // scan that cannot reach its code must fail, so this throw propagates to the queue
  // worker, which records the scan as `failed` with an `error_message`.
  const outcome = await prepareRepoCheckout({
    targetDir: SCAN_TARGET,
    repoUrl,
    branch,
    commitSha: jobData.commitSha,
    fullHistory: FULL_HISTORY_PROFILES.has(jobData.profile),
  }, {
    onWarn: ({ step, error }) =>
      // SEC-028 sibling: checkout-step subprocess rejections carry own-enumerable
      // `stderr` that can quote a credentialed remote URL — log the redacted
      // message, never the error object (pino serializes those own-enumerables
      // even though a plain Error renders as `{}`).
      logger.warn(
        {
          error: redactSecrets(error instanceof Error ? error.message : String(error)),
          scanId: jobData.scanId,
          step,
        },
        'Non-fatal scan-target step failed',
      ),
  });

  // Record what was ACTUALLY checked out so the measurement is auditable afterwards.
  // Consumed by the queue worker, which persists it to scans.commit_sha.
  jobData.resolvedCommitSha = outcome.headSha;

  logger.info(
    {
      scanId: jobData.scanId,
      repoUrl: safeUrl,
      branch: outcome.branch,
      mode: outcome.mode,
      headSha: outcome.headSha,
      pinnedToCommit: outcome.pinnedToCommit,
    },
    'Scan target prepared',
  );
}

/**
 * Enrich a scanner result with audit evidence from the registry if the scanner
 * didn't provide its own evidence. Ensures every scanner result has evidence
 * for regulatory audit compliance.
 */
function enrichWithEvidence(result: ScannerResult): ScannerResult {
  const meta = getScannerAuditMeta(result.scanner);

  // If scanner already provided evidence, merge with registry defaults
  const evidence: ScanEvidence = {
    checksPerformed: meta.checksPerformed,
    scanScope: meta.scanScope,
    ...result.evidence, // Scanner-provided values override defaults
  };

  return { ...result, evidence };
}

/**
 * What the pipeline makes of the result one scanner returned, before anything
 * reads it: the registry's audit evidence added, the non-vacuity gate
 * (REQ-SB-078), and the starts the spawn chokepoint refused while it ran (a
 * tool_error). `runOneScanner` below and {@link runScannerAsPipelineDoes} (the
 * n8n executor) both use it, so a scanner's result is the same whichever
 * transport ran it.
 */
function gateScannerResult(scanId: string, scanner: string, result: ScannerResult): ScannerResult {
  return applyRefusals(scanner, applyNonVacuityGate(enrichWithEvidence(withScrubbedRawOutput(result))), takeScannerRefusals(scanId, scanner));
}

/**
 * `rawOutput` scrubbed where it enters the result (REQ-SB-SEC-028; BRD-scanner-blindness.md:614,
 * "retained raw output"). For most scanners it IS the raw tool stdout, and from here it is
 * returned by the n8n executor and uploaded by `defectdojo/import.ts`. Scrubbed before the
 * non-vacuity gate, so the gate reads and quotes what is kept. `scrubRawOutput` keeps JSON
 * valid, because DefectDojo's native parsers read it.
 */
function withScrubbedRawOutput(result: ScannerResult): ScannerResult {
  return typeof result.rawOutput === 'string' ? { ...result, rawOutput: scrubRawOutput(result.rawOutput) } : result;
}

/** The result of a scanner that threw (or timed out), for the same two callers as {@link gateScannerResult}. */
function failedScannerResult(scanId: string, scanner: string, error: unknown): ScannerResult {
  return applyRefusals(scanner, {
    scanner,
    success: false,
    findings: [],
    duration: 0,
    // SEC-028 sibling: exec rejections put stderr on the error's own
    // enumerables and quote it in `.message` — this string is PERSISTED
    // into scanners_executed, so it is scrubbed at the source, not just
    // at runOneScanner's log line. Scrubbed, not only redacted: `.message`
    // opens with execFile's "Command failed: <argv>", and an ordinary
    // password on that argv has no shape redactSecrets recognises.
    error: error instanceof Error ? scrubDiagnostic(error.message) : 'Unknown error',
  }, takeScannerRefusals(scanId, scanner));
}

/**
 * One scanner run outside the pipeline (the n8n executor, `POST
 * /internal/scanners/execute`), recorded as `runOneScanner` records it: in the
 * scanner's own refusal scope, then {@link gateScannerResult}; a scanner that
 * throws is {@link failedScannerResult}. No timeout race: the caller's HTTP
 * timeout bounds the call.
 */
export async function runScannerAsPipelineDoes(
  scanId: string,
  scanner: string,
  run: () => Promise<ScannerResult>,
): Promise<ScannerResult> {
  try {
    return gateScannerResult(scanId, scanner, await withRefusalScope({ scanId, scanner }, run));
  } catch (error) {
    return failedScannerResult(scanId, scanner, error);
  }
}

/**
 * The pipeline's limit for one scanner: SCANNER_TIMEOUT_MS (`base`), except pytest, whose limit
 * follows the project's pytest step limit plus a margin (owner ruling 2026-11-29, decision 6:
 * 600 s + 120 s by default, the former 720 s), so the step's own limit, and its plain message,
 * fires first. Never below `base`.
 */
export function scannerTimeoutMs(scanner: string, jobData: Pick<ScanJobData, 'pytestTimeoutSeconds'>, base: number): number {
  return scanner === 'pytest' ? pytestPipelineTimeoutMs(jobData.pytestTimeoutSeconds, base) : base;
}

// ==========================================
// NFR-SB-O001 — per-invocation observability
// ==========================================

/**
 * Terminal state of ONE analyzer invocation.
 *
 * The point of the discriminator is that `skipped` is NEVER collapsed into a clean
 * run: before this, `Scanner completed` with `findingsCount: 0` was emitted both for
 * a scanner that reviewed the target and found nothing AND for one that never
 * looked, and no reader of the log could tell which had happened.
 */
type ScannerTerminalState =
  | 'executed_clean'
  | 'executed_with_findings'
  | 'skipped'
  | 'failed';

/**
 * Logged for a field this pipeline cannot OBSERVE at the invocation site. Explicit
 * rather than absent: a missing key reads as "nobody asked", which is the silence
 * this requirement exists to remove.
 */
const NOT_RECORDED = 'not_recorded';

/**
 * `failed` wins over `skipped` when a scanner returns BOTH (`success: false` +
 * `skipped: true`, e.g. `llm_stage_error` at llm-threatmodel.ts:730-734). Nothing is
 * lost by that precedence: `skipReason` is logged alongside, so a failed skip is
 * legible as both.
 */
/** Each SCANNER_MAP name -> the adapter id the chokepoint records its refusals under (its file's stem). */
const ADAPTER_OF: Readonly<Record<string, string>> = Object.freeze(Object.assign(Object.create(null) as Record<string, string>, Object.fromEntries(
  Object.entries(SCANNER_FILE_CLASSES).flatMap(([file, c]) => (c.kind === 'helper' ? [] : c.scanners.map((s) => [s, file.replace(/\.ts$/, '')]))),
)));

/**
 * The refusals `scanner` caused in scan `scanId`, removed from the chokepoint's record: every refusal
 * recorded in the scanner's refusal scope, whatever id it carries (the adapter's own, a helper's such as
 * file-walk or language-detector, or `(lockdown)`), and an unscoped one under the adapter's own id.
 */
export function takeScannerRefusals(scanId: string, scanner: string): Refusal[] {
  const id = Object.hasOwn(ADAPTER_OF, scanner) ? ADAPTER_OF[scanner] : scanner;
  return takeRefusalsWhere((r) => (r.scanId === scanId && r.scanner === scanner)
    || (r.scanId === undefined && r.scanner === undefined && r.adapter === id));
}

/** The scanners_executed entry for refusals no scanner's result took: a failed entry, never nothing. */
export function unattributedRefusalsResult(refusals: readonly Refusal[]): ScannerResult {
  const first = refusals[0];
  return {
    scanner: 'spawn-chokepoint',
    success: false,
    findings: [],
    duration: 0,
    error: `tool_error: the spawn chokepoint refused ${refusals.length} start(s) during this scan that no scanner's result reported`
      + ` (first: ${first.adapter}: ${JSON.stringify(first.program)}: ${first.reason})`,
  };
}

/**
 * After every scanner of scan `scanId` has returned: a refusal still in the record for this scan (one recorded
 * after its scanner returned, e.g. by a timer or a child's handler, or in the pipeline's own steps) is applied
 * to its scanner's result, or, with no scanner, added as a failed `spawn-chokepoint` entry. Unscoped refusals
 * recorded since `since` are added there too. A refusal never leaves the scan with no gap.
 */
export function settleScanRefusals(scanId: string, results: readonly ScannerResult[], since: number): ScannerResult[] {
  const left = takeRefusalsWhere((r) => r.scanId === scanId || (r.scanId === undefined && r.at >= since));
  if (left.length === 0) return [...results];
  const names = new Set(results.map((r) => r.scanner));
  const byScanner = new Map<string, Refusal[]>();
  const loose: Refusal[] = [];
  for (const r of left) {
    if (r.scanId === scanId && r.scanner !== undefined && names.has(r.scanner)) byScanner.set(r.scanner, [...(byScanner.get(r.scanner) ?? []), r]);
    else loose.push(r);
  }
  const out = results.map((r) => (byScanner.has(r.scanner) ? applyRefusals(r.scanner, r, byScanner.get(r.scanner)!) : r));
  if (loose.length) out.push(unattributedRefusalsResult(loose));
  return out;
}

/**
 * A start the spawn chokepoint refused while `scanner` ran is a tool_error of
 * that scanner, whatever the adapter did with the error: an adapter that
 * caught it and reported "nothing found" or a clean pass is overruled here.
 */
export function applyRefusals(scanner: string, result: ScannerResult, refusals: readonly Refusal[]): ScannerResult {
  if (refusals.length === 0) return result;
  const first = refusals[0];
  const error = `tool_error: the spawn chokepoint refused ${refusals.length} start(s) of ${scanner}`
    + ` (first: ${JSON.stringify(first.program)}: ${first.reason})`;
  return { ...result, success: false, skipped: false, findings: [], error: result.success === false && result.error ? `${error}; ${result.error}` : error };
}

function scannerTerminalState(result: ScannerResult): ScannerTerminalState {
  if (result.success !== true) return 'failed';
  if (result.skipped === true) return 'skipped';
  return result.findings.length > 0 ? 'executed_with_findings' : 'executed_clean';
}

/**
 * The model an invocation ACTUALLY RAN ON, as reported back by its transport.
 *
 * Reads the first-class `evidence.modelUsed` (types/index.ts) and nothing else.
 *
 * This used to regex `model: …` out of the free-text `evidence.configuration`, and
 * that was a FALSE RECORD: three of the four stages that write that clause write
 * `model: ${env.LLM_*_MODEL}` — the CONFIGURED model — and the fourth
 * (`llm-threatmodel.ts:466`) round-trips the same configured value through
 * `threat_models.model_used`. The log therefore claimed to report what ran while
 * reporting what was asked for. Every scanner that cannot observe its model now
 * logs NOT_RECORDED instead, which is the true statement.
 *
 * Deliberately NOT defaulted to `env.LLM_SCAN_MODEL`, and it must never become so:
 * configured is not observed, and pipeline-observability.test.ts has an arm that
 * fails if a future edit wires one in.
 */
function scannerModel(result: ScannerResult): string {
  return result.evidence?.modelUsed?.trim() || NOT_RECORDED;
}

export async function runScanPipeline(jobData: ScanJobData): Promise<ScanPipelineResult> {
  // The scan's refusal scope: a refusal in the pipeline's own steps (prepareScanTarget, the inventory walk,
  // code analysis) belongs to this scan; each scanner runs in a nested scope of its own (runOneScanner).
  return withRefusalScope({ scanId: jobData.scanId }, async () => {
    try {
      return await runScanPipelineScoped(jobData, Date.now());
    } finally {
      // Whatever happened: the repo-runner ends this scan's session (its processes, its copy of the target).
      await releaseRepoCodeIsolation(jobData.scanId);
    }
  });
}

async function runScanPipelineScoped(jobData: ScanJobData, pipelineStart: number): Promise<ScanPipelineResult> {
  const { scanId, profile, scanners: requestedScanners } = jobData;

  // The programs the target's own git configuration names (clean filters, diff drivers, configured
  // hooks) are switched off for every tool this scan starts (chokepoint.ts, setScanTargetGitPrograms).
  // Read twice: what is on disk now, before the product's own git touches it, and what this scan will
  // read once the checkout is in place. A configuration that cannot be read stops the scan here.
  await switchOffTargetGitPrograms(scanId);

  // Refresh /scan-target with latest code before scanning
  await prepareScanTarget(jobData);
  await switchOffTargetGitPrograms(scanId);

  // For incremental (PR) scans, log changed files for filtering
  if (jobData.scope === 'incremental' && jobData.prContext?.changedFiles?.length) {
    logger.info({ scanId, changedFiles: jobData.prContext.changedFiles.length }, 'Incremental scan — filtering to changed files');
  }

  // Collect file inventory BEFORE running scanners (audit evidence of what was analyzed)
  const fileInventory = await collectFileInventory();

  // Run code analysis for finding enrichment (non-blocking — null on failure)
  const codeAnalysis = await runCodeAnalysis(SCAN_TARGET);
  // Thread onto jobData so LLM scanners reuse it instead of re-running CA (§12)
  jobData.codeAnalysis = codeAnalysis;

  // Auto-detect project context (API specs, Docker files, etc.)
  const detectedSpecs = await detectProjectContext(SCAN_TARGET);
  jobData.detectedSpecs = detectedSpecs;

  // Probe the target before the scanners whose only input is the target URL.
  // This used to compute a value nothing read: the log said "DAST scanners will
  // be skipped" while every one of them ran against the dead target and came
  // back covered with 0 findings (ffuf, sqlmap) or worse.
  let unansweredTarget: TargetProbe | null = null;
  if (jobData.targetUrl) {
    const timeout = (jobData.options?.healthCheckTimeout as number | undefined) ?? 5000;
    const probe = await probeTarget(jobData.targetUrl, timeout);
    if (!probe.answered) {
      unansweredTarget = probe;
      logger.warn({ targetUrl: jobData.targetUrl, scanId, error: probe.error }, 'Target URL did not answer — URL-only DAST scanners are reported as target_unreachable');
    }
  }

  // Determine which scanners to run
  let scannersToRun: string[];
  // REQ-SB-031. How the set was chosen, and which profile's membership list was
  // actually applied, so the exclusion rows below can name the operator's real
  // action rather than the argument they passed. `appliedProfile` differs from
  // `profile` on the unknown-name fallback below.
  let selectionMode: 'profile' | 'auto' | 'explicit' = 'profile';
  let appliedProfile = profile;

  if (requestedScanners && requestedScanners.length > 0) {
    // Use explicitly requested scanners
    scannersToRun = requestedScanners.filter(s => SCANNER_MAP[s]);
    selectionMode = 'explicit';
  } else if (profile === 'auto') {
    // Auto-detect languages and select appropriate scanners
    const detection = await detectLanguages();
    if (detection.recommendedScanners.length > 0) {
      scannersToRun = detection.recommendedScanners.filter(s => SCANNER_MAP[s]);
      selectionMode = 'auto';
      logger.info(
        { scanId, languages: detection.languages, recommended: scannersToRun.length },
        'Auto-detected languages, selected scanners'
      );
    } else {
      // Fallback to standard if detection fails
      scannersToRun = PROFILE_SCANNERS.standard;
      appliedProfile = 'standard';
      logger.warn({ scanId }, 'Language detection found nothing, falling back to standard profile');
    }
  } else {
    // Use profile-based selection
    scannersToRun = PROFILE_SCANNERS[profile] || PROFILE_SCANNERS.standard;
    // REQ-SB-031: an unrecognised profile name silently runs `standard`. Naming
    // the argument in the exclusion rows would tell the operator their typo is a
    // profile; name what actually ran.
    if (!PROFILE_SCANNERS[profile]) appliedProfile = 'standard';
  }

  // Context-aware augmentation: add scanners based on detected context
  scannersToRun = augmentScannersWithContext(scannersToRun, profile, {
    targetUrl: jobData.targetUrl,
    containerImage: jobData.containerImage,
    detectedSpecs: jobData.detectedSpecs,
  });

  // §11 R2: construct ONE scan-scoped LLM token budget and thread it onto jobData
  // so every LLM scanner (threatmodel, vuln-scan) shares a single aggregate ceiling
  // instead of each minting its own (which would allow up to 4× the configured cap).
  // Only meaningful when LLM scanning is enabled; returned for the post-pipeline
  // triage/patch stages to consume the same budget.
  const llmBudget = llmVerifyEnabled ? new ScanTokenBudget(env.LLM_SCAN_MAX_TOTAL_TOKENS) : null;
  jobData.llmBudget = llmBudget ?? undefined;

  logger.info({ scanId, profile, scanners: scannersToRun, count: scannersToRun.length }, 'Starting scan pipeline');

  // Repository code runs only in the repo-runner (docs/security/repo-code-isolation.md). With the opt-in
  // set and a scanner that would run it, ask the runner for this scan's session now: it gets a copy of
  // the target as cloned. Not ready means those scanners skip (repo_code_isolation_unavailable); nothing
  // runs repository code in this container instead.
  if (repoCodeOptedIn() && scannersToRun.some((s) => Object.hasOwn(REPO_CODE_SCANNERS, s) || REPO_CONFIG_SCANNERS.includes(s))) {
    const isolation = await prepareRepoCodeIsolation(scanId);
    if (isolation.status === 'unavailable') logger.warn({ scanId, reason: isolation.reason }, 'Repository code will not run: the repo-runner is not available');
    else logger.info({ scanId, status: isolation.status }, 'Repo-runner session for repository code');
  }

  const results: ScannerResult[] = [];
  const timeout = env.SCANNER_TIMEOUT_MS;
  const maxConcurrent = env.SCANNER_MAX_CONCURRENT;

  // Run a single scanner with the standard timeout race + evidence/error handling.
  // Shared by the threat-model pre-pass and the chunked concurrency loop so every
  // scanner's result is recorded through one identical path.
  const runOneScanner = async (scanner: string): Promise<ScannerResult | null> => {
    const runScanner = SCANNER_MAP[scanner];
    if (!runScanner) {
      logger.warn({ scanner }, 'Unknown scanner');
      return null;
    }
    if (unansweredTarget && TARGET_URL_ONLY_SCANNERS.has(scanner)) {
      const unreachable: ScannerResult = {
        scanner,
        success: true,
        skipped: true,
        skipReason: 'target_unreachable',
        skipHint: `The target URL did not answer (${unansweredTarget.error ?? 'no response'}), so ${scanner} tested nothing. `
          + 'Confirm the application is running and reachable from the scanner container.',
        findings: [],
        duration: 0,
      };
      logger.info({ scanner, skipReason: 'target_unreachable' }, 'Scanner completed');
      return unreachable;
    }
    // F3: give each scanner its own abort controller. The LLM scanners thread
    // jobData.llmAbortSignal into their bounded-agent loops; when the timeout
    // race below wins we abort it so those loops stop issuing API calls instead
    // of running orphaned and draining the shared scan-scoped budget. Cleared in
    // `finally` so the signal never leaks to the next scanner in the chunk.
    const llmAbort = new AbortController();
    jobData.llmAbortSignal = llmAbort.signal;
    let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
    // NFR-SB-O001. Hoisted out of the `try` so the FAILURE path can log the same
    // fields the success path does — it used to log neither duration nor findings.
    const startTime = Date.now();
    // Token usage is not reported by scanners; it is OBSERVED here as this
    // invocation's debit against the scan-scoped budget. `llm-threatmodel` runs as a
    // solo pre-pass and `llm-vuln-scan` is the only budget consumer left in the
    // chunked loop, so no two concurrent invocations can debit the same window.
    // `null` when no shared budget exists (LLM analysis off): the stages then mint
    // their own budget (llm-vuln-scan.ts:731), which this pipeline cannot see, and
    // reporting 0 for that would be a fabricated measurement.
    const budgetBefore = llmBudget ? llmBudget.remaining() : null;
    const tokensUsed = (): number | typeof NOT_RECORDED =>
      llmBudget === null || budgetBefore === null ? NOT_RECORDED : budgetBefore - llmBudget.remaining();
    // NFR-SB-O001's four named fields — terminal state, coverage, model, token usage
    // — on BOTH exits. Coverage is stamped through `applyFileInventoryCounts` first
    // because `coverageSource` is not yet on the result at this point in the scan
    // (the pipeline-level pass runs after every scanner); classifying the unstamped
    // result would report `not_measured` for every scanner that did measure.
    const observability = (result: ScannerResult) => ({
      terminalState: scannerTerminalState(result),
      ...(result.skipReason ? { skipReason: result.skipReason } : {}),
      ...classifyCoverage(applyFileInventoryCounts([result], fileInventory)[0]),
      model: scannerModel(result),
      tokensUsed: tokensUsed(),
    });
    try {
      const result = await Promise.race([
        // Its own refusal scope: whatever the scanner (or a helper it calls) has refused is its tool_error.
        withRefusalScope({ scanId, scanner }, () => runScanner(jobData)),
        new Promise<ScannerResult>((_, reject) => {
          timeoutHandle = setTimeout(() => {
            llmAbort.abort();
            reject(new Error('Scanner timeout'));
          }, scannerTimeoutMs(scanner, jobData, timeout));
        }),
      ]);
      // Log the ENRICHED result — that is the record the rest of the pipeline sees,
      // and the one whose evidence carries the model and the coverage count.
      // REQ-SB-078 — the non-vacuity backstop, applied at the ONE point every
      // scanner result passes through (both the llm-threatmodel pre-pass and the
      // chunked loop call this function). Applied BEFORE the log line so the
      // recorded terminal state is the degraded one: a scanner that claimed a
      // clean scan on a degenerate frame must not be logged as `executed_clean`
      // and then reported as a gap. Returns `enriched` unchanged unless it fires.
      // A refused start (spawn/chokepoint.ts) is a tool_error, even if the adapter swallowed it.
      const gated = gateScannerResult(scanId, scanner, result);
      logger.info(
        {
          scanner,
          duration: Date.now() - startTime,
          findingsCount: gated.findings.length,
          ...observability(gated),
        },
        'Scanner completed'
      );
      return gated;
    } catch (error) {
      const failure = failedScannerResult(scanId, scanner, error);
      logger.error(
        {
          error: redactSecrets(error instanceof Error ? error.message : String(error)),
          scanner,
          duration: Date.now() - startTime,
          findingsCount: failure.findings.length,
          ...observability(failure),
        },
        'Scanner failed'
      );
      return failure;
    } finally {
      // F3: clear the timeout (if the scanner finished first) and detach the
      // signal so it never leaks into the next scanner sharing jobData.
      if (timeoutHandle) clearTimeout(timeoutHandle);
      jobData.llmAbortSignal = undefined;
    }
  };

  // ADV-1 dependency ordering: llm-vuln-scan reads the CURRENT scan's threat model
  // for its focus areas, so llm-threatmodel MUST complete first. Pull it out of the
  // concurrency-chunked list and run it to completion as a pre-pass BEFORE the loop,
  // rather than relying on chunk boundaries happening to schedule it first.
  if (scannersToRun.includes('llm-threatmodel')) {
    scannersToRun = scannersToRun.filter((s) => s !== 'llm-threatmodel');
    const tmResult = await runOneScanner('llm-threatmodel');
    if (tmResult !== null) {
      results.push(tmResult);
      // INC-D defect 4. The pre-pass outcome used to be pushed into `results` and
      // otherwise DISCARDED, so llm-vuln-scan had no way to know whether the threat
      // model it was about to read had been produced by THIS scan or was left over
      // from a previous one. See the field's doc comment on ScanJobData.
      //
      // `fresh` is `success && !skipped`, which correctly treats the
      // inventory-hash CACHE HIT as fresh: that path validated the stored model
      // against this scan's own file inventory, which is exactly what freshness
      // means here. An errored or incomplete pre-pass persisted nothing, so the
      // stored row — if any — predates this scan.
      jobData.llmThreatModelOutcome = {
        fresh: tmResult.success && !tmResult.skipped,
        skipReason: tmResult.skipReason,
      };
    }
  }

  // Run remaining scanners with concurrency limit
  const chunks = [];
  for (let i = 0; i < scannersToRun.length; i += maxConcurrent) {
    chunks.push(scannersToRun.slice(i, i + maxConcurrent));
  }

  for (const chunk of chunks) {
    const chunkResults = await Promise.all(chunk.map((scanner) => runOneScanner(scanner)));
    results.push(...chunkResults.filter((r): r is ScannerResult => r !== null));
  }

  // Every scanner has returned: nothing of this scan may keep running in the repo-runner.
  await releaseRepoCodeIsolation(scanId);

  // Refusals no scanner's own result took (late ones, the pipeline's own steps): never left with no gap.
  const settled = settleScanRefusals(scanId, results, pipelineStart);

  // Apply file inventory counts to scanners that didn't report their own
  const enrichedResults = applyFileInventoryCounts(settled, fileInventory);

  const totalFindings = enrichedResults.reduce((acc, r) => acc + r.findings.length, 0);
  const successfulScanners = enrichedResults.filter(r => r.success).length;

  logger.info(
    {
      scanId,
      scannersRun: enrichedResults.length,
      successfulScanners,
      failedScanners: enrichedResults.length - successfulScanners,
      totalFindings,
      fileInventory: { total: fileInventory.totalFiles, source: fileInventory.sourceFiles },
    },
    'Scan pipeline completed'
  );

  // REQ-SB-SEC-074 — the file-coverage gap, if any. This is a REAL coverage entry
  // (no underscore prefix), unlike the `_file_inventory` audit row below: the audit
  // row is evidence and is deliberately stripped by `toCoverageEntries`, whereas
  // this one must survive persistence to cap the score on every read path.
  const fileCoverageGap = fileCoverageGapResult(fileInventory);
  if (fileCoverageGap) {
    enrichedResults.push(fileCoverageGap);
  }

  // REQ-SB-031 — every fleet analyzer this profile does not include, reported
  // rather than omitted. Derived from the rows that actually exist, so a scanner
  // added by `augmentScannersWithContext` (or run in the threat-model pre-pass)
  // is never double-reported. Pushed BEFORE the `_file_inventory` audit row and
  // AFTER `applyFileInventoryCounts`, exactly like the file-coverage gap above:
  // these entries measured nothing, and stamping an inferred file count on an
  // analyzer that never ran is the fabricated-measurement defect REQ-SB-067
  // exists to prevent.
  const profileExclusions = profileExclusionResults(
    appliedProfile,
    selectionMode,
    enrichedResults.map(r => r.scanner)
  );
  if (profileExclusions.length > 0) {
    // LOUD, per mission law — a scan that assessed 12 of 69 analyzers says so in
    // the log at warn level, not only in a JSONB column nobody greps.
    logger.warn(
      {
        scanId,
        profile: appliedProfile,
        selectionMode,
        assessed: enrichedResults.length,
        notAssessed: profileExclusions.length,
        scanners: profileExclusions.map(r => r.scanner),
      },
      `${profileExclusions.length} analyzer(s) were not part of this scan's profile and did not run`
    );
    enrichedResults.push(...profileExclusions);
  }

  // Add file inventory as a pseudo-scanner entry so it gets stored in scanners_executed
  // JSONB. Built by `fileInventoryAuditRow`, which is where failure-0 stops being
  // indistinguishable from empty-0 (CISO C6 / R2-K4) — see that function.
  enrichedResults.push(fileInventoryAuditRow(fileInventory));

  return { scannerResults: enrichedResults, codeAnalysis, fileInventory, llmBudget };
}

// Export for use in other modules
export { SCANNER_MAP, PROFILE_SCANNERS };
