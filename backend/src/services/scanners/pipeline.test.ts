import { describe, it, expect, vi } from 'vitest';

vi.mock('../../config/env.js', () => ({
  env: {},
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

vi.mock('../../db/client.js', () => ({
  db: {
    execute: vi.fn(),
  },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({
    strings,
    values,
    _tag: 'sql',
  }),
}));

vi.mock('../queue/scan.queue.js', () => ({
  addScanJob: vi.fn(),
}));

vi.mock('./scanner-registry.js', () => ({
  getScannerAuditMeta: vi.fn().mockReturnValue({ checksPerformed: [], scanScope: '' }),
}));

vi.mock('./language-detector.js', () => ({
  detectLanguages: vi.fn().mockResolvedValue({ languages: [], recommendedScanners: [] }),
}));

// Each vi.mock factory is hoisted — must be fully self-contained, no variable refs
// SAST
vi.mock('./opengrep.js', () => ({ runOpengrep: vi.fn().mockResolvedValue({ scanner: 'opengrep', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./bandit.js', () => ({ runBandit: vi.fn().mockResolvedValue({ scanner: 'bandit', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./gosec.js', () => ({ runGosec: vi.fn().mockResolvedValue({ scanner: 'gosec', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./eslint-security.js', () => ({ runESLintSecurity: vi.fn().mockResolvedValue({ scanner: 'eslint', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./pmd.js', () => ({ runPMD: vi.fn().mockResolvedValue({ scanner: 'pmd', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// DAST
vi.mock('./nuclei.js', () => ({ runNuclei: vi.fn().mockResolvedValue({ scanner: 'nuclei', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./zap.js', () => ({ runZAP: vi.fn().mockResolvedValue({ scanner: 'zap', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// SCA
vi.mock('./trivy.js', () => ({ runTrivy: vi.fn().mockResolvedValue({ scanner: 'trivy', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./grype.js', () => ({ runGrype: vi.fn().mockResolvedValue({ scanner: 'grype', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Secrets
vi.mock('./gitleaks.js', () => ({ runGitleaks: vi.fn().mockResolvedValue({ scanner: 'gitleaks', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// IaC
vi.mock('./checkov.js', () => ({ runCheckov: vi.fn().mockResolvedValue({ scanner: 'checkov', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Load Testing
vi.mock('./locust.js', () => ({ runLocust: vi.fn().mockResolvedValue({ scanner: 'locust', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./artillery.js', () => ({ runArtillery: vi.fn().mockResolvedValue({ scanner: 'artillery', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// k6 removed from SCANNER_MAP (AGPL-3.0 license incompatible)
// API Testing
vi.mock('./newman.js', () => ({ runNewman: vi.fn().mockResolvedValue({ scanner: 'newman', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./pact.js', () => ({ runPact: vi.fn().mockResolvedValue({ scanner: 'pact', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./restler.js', () => ({ runRESTler: vi.fn().mockResolvedValue({ scanner: 'restler', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Browser/Visual
vi.mock('./playwright.js', () => ({ runPlaywright: vi.fn().mockResolvedValue({ scanner: 'playwright', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./backstop.js', () => ({ runBackstop: vi.fn().mockResolvedValue({ scanner: 'backstop', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./pa11y.js', () => ({ runPa11y: vi.fn().mockResolvedValue({ scanner: 'pa11y', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Supply Chain
vi.mock('./syft.js', () => ({ runSyft: vi.fn().mockResolvedValue({ scanner: 'syft', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./in-toto.js', () => ({ runInToto: vi.fn().mockResolvedValue({ scanner: 'in-toto', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./cosign.js', () => ({ runCosign: vi.fn().mockResolvedValue({ scanner: 'cosign', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Policy & Reporting
vi.mock('./opa.js', () => ({ runOPA: vi.fn().mockResolvedValue({ scanner: 'opa', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./allure.js', () => ({ runAllure: vi.fn().mockResolvedValue({ scanner: 'allure', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./conftest.js', () => ({ runConftest: vi.fn().mockResolvedValue({ scanner: 'conftest', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Container Hardening
vi.mock('./dockle.js', () => ({ runDockle: vi.fn().mockResolvedValue({ scanner: 'dockle', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// API Mock / Chaos / Migration / Load
vi.mock('./wiremock.js', () => ({ runWireMock: vi.fn().mockResolvedValue({ scanner: 'wiremock', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./falco.js', () => ({ runFalco: vi.fn().mockResolvedValue({ scanner: 'falco', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./toxiproxy.js', () => ({ runToxiproxy: vi.fn().mockResolvedValue({ scanner: 'toxiproxy', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./flyway.js', () => ({ runFlyway: vi.fn().mockResolvedValue({ scanner: 'flyway', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./gatling.js', () => ({ runGatling: vi.fn().mockResolvedValue({ scanner: 'gatling', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// AI Code Quality
vi.mock('./package-validator.js', () => ({ runPackageValidator: vi.fn().mockResolvedValue({ scanner: 'package-validator', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./stryker.js', () => ({ runStryker: vi.fn().mockResolvedValue({ scanner: 'stryker', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./mutmut.js', () => ({ runMutmut: vi.fn().mockResolvedValue({ scanner: 'mutmut', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./pitest.js', () => ({ runPitest: vi.fn().mockResolvedValue({ scanner: 'pitest', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./scancode.js', () => ({ runScancode: vi.fn().mockResolvedValue({ scanner: 'scancode', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./schemathesis.js', () => ({ runSchemathesis: vi.fn().mockResolvedValue({ scanner: 'schemathesis', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./aflpp.js', () => ({ runAFLpp: vi.fn().mockResolvedValue({ scanner: 'aflpp', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./deepeval.js', () => ({ runDeepEval: vi.fn().mockResolvedValue({ scanner: 'deepeval', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./jest.js', () => ({ runJest: vi.fn().mockResolvedValue({ scanner: 'jest', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./pytest.js', () => ({ runPytest: vi.fn().mockResolvedValue({ scanner: 'pytest', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Threat Modeling
vi.mock('./threatmodel.js', () => ({ runThreatModel: vi.fn().mockResolvedValue({ scanner: 'threatmodel', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// LLM Assurance
vi.mock('./llm-threatmodel.js', () => ({ runLlmThreatmodel: vi.fn().mockResolvedValue({ scanner: 'llm-threatmodel', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./llm-vuln-scan.js', () => ({ runLlmVulnScan: vi.fn().mockResolvedValue({ scanner: 'llm-vuln-scan', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Code Quality & Dead Code
vi.mock('./knip.js', () => ({ runKnip: vi.fn().mockResolvedValue({ scanner: 'knip', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./oxlint.js', () => ({ runOxlint: vi.fn().mockResolvedValue({ scanner: 'oxlint', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./jscpd.js', () => ({ runJscpd: vi.fn().mockResolvedValue({ scanner: 'jscpd', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./ruff.js', () => ({ runRuff: vi.fn().mockResolvedValue({ scanner: 'ruff', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./phpstan.js', () => ({ runPhpstan: vi.fn().mockResolvedValue({ scanner: 'phpstan', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./typos.js', () => ({ runTypos: vi.fn().mockResolvedValue({ scanner: 'typos', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./vale.js', () => ({ runVale: vi.fn().mockResolvedValue({ scanner: 'vale', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./libyear.js', () => ({ runLibyear: vi.fn().mockResolvedValue({ scanner: 'libyear', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// CI/CD & Infrastructure Security
vi.mock('./actionlint.js', () => ({ runActionlint: vi.fn().mockResolvedValue({ scanner: 'actionlint', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./poutine.js', () => ({ runPoutine: vi.fn().mockResolvedValue({ scanner: 'poutine', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./scorecard.js', () => ({ runScorecard: vi.fn().mockResolvedValue({ scanner: 'scorecard', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./kubeconform.js', () => ({ runKubeconform: vi.fn().mockResolvedValue({ scanner: 'kubeconform', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./kube-linter.js', () => ({ runKubeLinter: vi.fn().mockResolvedValue({ scanner: 'kube-linter', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Additional SCA & Compliance
vi.mock('./cargo-audit.js', () => ({ runCargoAudit: vi.fn().mockResolvedValue({ scanner: 'cargo-audit', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./spectral.js', () => ({ runSpectral: vi.fn().mockResolvedValue({ scanner: 'spectral', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./dotenv-linter.js', () => ({ runDotenvLinter: vi.fn().mockResolvedValue({ scanner: 'dotenv-linter', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./license-finder.js', () => ({ runLicenseFinder: vi.fn().mockResolvedValue({ scanner: 'license-finder', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
vi.mock('./cdxgen.js', () => ({ runCdxgen: vi.fn().mockResolvedValue({ scanner: 'cdxgen', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// API Testing (additional)
vi.mock('./keploy.js', () => ({ runKeploy: vi.fn().mockResolvedValue({ scanner: 'keploy', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Test Generation
vi.mock('./selenium-gen.js', () => ({ runSeleniumGen: vi.fn().mockResolvedValue({ scanner: 'selenium-gen', success: true, findings: [], duration: 1, rawOutput: '{}' }) }));
// Context detection & health (used by runScanPipeline but not needed for static export tests)
vi.mock('./detect-context.js', () => ({
  detectProjectContext: vi.fn().mockResolvedValue({
    openapi: [], postmanCollections: [], pactContracts: [],
    dockerComposeFile: null, dockerfile: null, detectedFramework: null, suggestedDevPort: null,
  }),
}));
vi.mock('./smart-selection.js', () => ({
  augmentScannersWithContext: vi.fn((base: string[]) => base),
}));
vi.mock('./target-health.js', () => ({
  checkTargetHealth: vi.fn().mockResolvedValue(true),
  probeTarget: vi.fn().mockResolvedValue({ answered: true, status: 200 }),
}));
vi.mock('./code-analysis.js', () => ({
  runCodeAnalysis: vi.fn().mockResolvedValue(null),
}));

import { SCANNER_MAP, PROFILE_SCANNERS, applyFileInventoryCounts } from './pipeline.js';
import type { FileInventory } from './pipeline.js';
import { classifyCoverage } from '../reports/coverage-state.js';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { augmentScannersWithContext } from './smart-selection.js';
import type { ScannerResult } from '../../types/index.js';

describe('Scanner Pipeline', () => {
  describe('SCANNER_MAP', () => {
    it('includes all unique scanners plus aliases', () => {
      const keys = Object.keys(SCANNER_MAP);
      // 37 unique scanners + 2 aliases (semgrep, eslint)
      expect(keys.length).toBeGreaterThanOrEqual(37);
    });

    it('has function values for all entries', () => {
      for (const [, fn] of Object.entries(SCANNER_MAP)) {
        expect(typeof fn).toBe('function');
      }
    });

    it('maps core security scanners correctly', () => {
      const coreScanners = [
        'trivy', 'gitleaks', 'opengrep', 'checkov', 'nuclei',
        'bandit', 'gosec', 'grype', 'syft', 'dockle', 'zap',
      ];
      for (const scanner of coreScanners) {
        expect(SCANNER_MAP).toHaveProperty(scanner);
      }
    });

    it('maps AI code quality scanners', () => {
      const aiScanners = [
        'package-validator', 'stryker', 'mutmut', 'pitest',
        'scancode', 'schemathesis', 'aflpp',
      ];
      for (const scanner of aiScanners) {
        expect(SCANNER_MAP).toHaveProperty(scanner);
      }
    });

    it('includes aliases', () => {
      expect(SCANNER_MAP).toHaveProperty('semgrep');
      expect(SCANNER_MAP).toHaveProperty('eslint');
      expect(SCANNER_MAP.semgrep).toBe(SCANNER_MAP.opengrep);
      expect(SCANNER_MAP.eslint).toBe(SCANNER_MAP['eslint-security']);
    });
  });

  describe('PROFILE_SCANNERS', () => {
    it('defines all expected profiles', () => {
      const expectedProfiles = [
        'quick', 'standard', 'comprehensive', 'security', 'api',
        'performance', 'frontend', 'supply-chain', 'ai-security',
        'ai-code-quality', 'database', 'chaos', 'full',
      ];
      for (const profile of expectedProfiles) {
        expect(PROFILE_SCANNERS).toHaveProperty(profile);
      }
    });

    it('quick profile has 2 scanners', () => {
      expect(PROFILE_SCANNERS.quick).toHaveLength(2);
      expect(PROFILE_SCANNERS.quick).toContain('trivy');
      expect(PROFILE_SCANNERS.quick).toContain('gitleaks');
    });

    it('standard profile has 12 scanners', () => {
      expect(PROFILE_SCANNERS.standard).toHaveLength(12);
      expect(PROFILE_SCANNERS.standard).toContain('trivy');
      expect(PROFILE_SCANNERS.standard).toContain('gitleaks');
      expect(PROFILE_SCANNERS.standard).toContain('opengrep');
      expect(PROFILE_SCANNERS.standard).toContain('package-validator');
      expect(PROFILE_SCANNERS.standard).toContain('jscpd');
      expect(PROFILE_SCANNERS.standard).toContain('typos');
    });

    it('comprehensive profile has 59 scanners', () => {
      expect(PROFILE_SCANNERS.comprehensive).toHaveLength(59);
      // Verify key v1 scanners
      expect(PROFILE_SCANNERS.comprehensive).toContain('schemathesis');
      expect(PROFILE_SCANNERS.comprehensive).toContain('aflpp');
      expect(PROFILE_SCANNERS.comprehensive).toContain('dotenv-linter');
      expect(PROFILE_SCANNERS.comprehensive).toContain('hadolint');
      // Verify v2 additions
      expect(PROFILE_SCANNERS.comprehensive).toContain('lychee');
      expect(PROFILE_SCANNERS.comprehensive).toContain('axe-core');
      expect(PROFILE_SCANNERS.comprehensive).toContain('sqlmap');
      expect(PROFILE_SCANNERS.comprehensive).toContain('socket');
      expect(PROFILE_SCANNERS.comprehensive).toContain('giskard');
    });

    it('security profile includes SCA and container hardening', () => {
      expect(PROFILE_SCANNERS.security).toContain('grype');
      expect(PROFILE_SCANNERS.security).toContain('syft');
      expect(PROFILE_SCANNERS.security).toContain('dockle');
      expect(PROFILE_SCANNERS.security.length).toBeGreaterThanOrEqual(11);
    });

    it('ai-security profile includes AI-specific scanners', () => {
      expect(PROFILE_SCANNERS['ai-security']).toContain('package-validator');
      expect(PROFILE_SCANNERS['ai-security']).toContain('scancode');
      expect(PROFILE_SCANNERS['ai-security'].length).toBeGreaterThanOrEqual(7);
    });

    it('all profile scanners exist in SCANNER_MAP', () => {
      for (const [profileName, scanners] of Object.entries(PROFILE_SCANNERS)) {
        for (const scanner of scanners) {
          expect(SCANNER_MAP, `Scanner '${scanner}' in profile '${profileName}' not found in SCANNER_MAP`).toHaveProperty(scanner);
        }
      }
    });

    it('profiles are ordered by increasing coverage', () => {
      expect(PROFILE_SCANNERS.quick.length).toBeLessThan(PROFILE_SCANNERS.standard.length);
      expect(PROFILE_SCANNERS.standard.length).toBeLessThan(PROFILE_SCANNERS.comprehensive.length);
    });

    it('full profile includes all non-alias scanners', () => {
      const aliases = ['semgrep', 'eslint'];
      const allScanners = Object.keys(SCANNER_MAP).filter(s => !aliases.includes(s));
      expect(PROFILE_SCANNERS.full.length).toBe(allScanners.length);
    });
  });

  describe('SCANNER_MAP — new scanner maximization entries', () => {
    it('includes context-aware scanners added in maximization', () => {
      const contextScanners = [
        'keploy', 'deepeval', 'spectral', 'schemathesis',
        'jest', 'pytest', 'selenium-gen', 'threatmodel',
      ];
      for (const scanner of contextScanners) {
        expect(SCANNER_MAP, `Missing scanner: ${scanner}`).toHaveProperty(scanner);
      }
    });

    it('includes code quality & infrastructure scanners', () => {
      const qualityScanners = [
        'knip', 'oxlint', 'jscpd', 'ruff', 'phpstan', 'typos', 'vale', 'libyear',
        'actionlint', 'poutine', 'scorecard', 'kubeconform', 'kube-linter',
        'cargo-audit', 'dotenv-linter', 'license-finder', 'cdxgen',
      ];
      for (const scanner of qualityScanners) {
        expect(SCANNER_MAP, `Missing scanner: ${scanner}`).toHaveProperty(scanner);
      }
    });
  });

  describe('Scanner maximization — augmentation integration', () => {
    it('augmentScannersWithContext is importable from pipeline dependency tree', () => {
      expect(typeof augmentScannersWithContext).toBe('function');
    });

    it('DAST-eligible profiles include scanners that produce skip reasons', () => {
      // Comprehensive, security, and api profiles should include scanners
      // that return skip reasons when context is missing
      const dastScanners = ['zap', 'nuclei'];
      const apiScanners = ['schemathesis', 'spectral', 'restler'];
      const containerScanners = ['cosign', 'dockle'];

      // These scanners should be in comprehensive or can be augmented into it
      for (const scanner of [...dastScanners, ...apiScanners, ...containerScanners]) {
        expect(
          SCANNER_MAP,
          `DAST/API/container scanner '${scanner}' must be in SCANNER_MAP for skip reasons`
        ).toHaveProperty(scanner);
      }
    });
  });

  describe('ScannerResult type — skip reason fields', () => {
    it('accepts a ScannerResult with skip fields', () => {
      const skippedResult: ScannerResult = {
        scanner: 'zap',
        success: true,
        findings: [],
        duration: 5,
        skipped: true,
        skipReason: 'no_target_url',
        skipHint: 'Add Application URL in Project Settings',
      };

      expect(skippedResult.skipped).toBe(true);
      expect(skippedResult.skipReason).toBe('no_target_url');
      expect(skippedResult.skipHint).toBeTruthy();
      expect(skippedResult.findings).toEqual([]);
    });

    it('accepts all valid skip reason values', () => {
      const validReasons: ScannerResult['skipReason'][] = [
        'no_target_url', 'no_container_image', 'no_api_spec',
        'no_matching_files', 'no_test_config', 'coverage_threshold',
        'no_postman_collection', 'no_pact_contracts', 'binary_not_found',
        'target_unreachable',
      ];

      for (const reason of validReasons) {
        const result: ScannerResult = {
          scanner: 'test',
          success: true,
          findings: [],
          duration: 0,
          skipped: true,
          skipReason: reason,
          skipHint: 'test hint',
        };
        expect(result.skipReason).toBe(reason);
      }
    });

    it('non-skipped result omits skip fields', () => {
      const normalResult: ScannerResult = {
        scanner: 'trivy',
        success: true,
        findings: [],
        duration: 100,
        rawOutput: '{}',
      };

      expect(normalResult.skipped).toBeUndefined();
      expect(normalResult.skipReason).toBeUndefined();
      expect(normalResult.skipHint).toBeUndefined();
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC1-04 / REQ-SB-067 — applyFileInventoryCounts must never SYNTHESIZE a count.
// C1-C9 per TODO/INC1-06-tests-and-negative-control.md §4.1 (BRD Z.2 clauses 1, 2).
//
// The function used to infer `filesAnalyzed` from the file inventory for any
// scanner that did not report its own count, assigning `inventory.totalFiles` to
// every scanner whose SCANNER_FILE_SCOPE entry is `[]` — which includes both LLM
// analyzers. All six llm-vuln-scan rows that have ever existed therefore claimed
// 630-634 files analyzed while producing zero findings, four of them with
// `skipped: false`, i.e. presented as a genuine 633-file review that found nothing.
// ─────────────────────────────────────────────────────────────────────────────

/** A FileInventory big enough that any inference would be conspicuous. */
const INVENTORY: FileInventory = {
  totalFiles: 633,
  sourceFiles: 400,
  byExtension: { ts: 300, py: 100, md: 233 },
  byLanguage: { 'JavaScript/TypeScript': 300, Python: 100, Markdown: 233 },
  // REQ-SB-SEC-074. Hand-added: tsconfig excludes src/**/*.test.ts, so the
  // compiler does NOT enforce this literal against FileInventory.
  status: 'ok',
  // INC-C. Hand-added for the same reason. `applyFileInventoryCounts` reads only
  // the counts, so the list is empty here on purpose — a 633-element fixture
  // would imply this function consults it, which is exactly the inference
  // REQ-SB-067 removed.
  paths: [],
};

function result(over: Partial<ScannerResult> & { scanner: string }): ScannerResult {
  return {
    success: true,
    findings: [],
    duration: 1,
    ...over,
  } as ScannerResult;
}

const one = (r: ScannerResult) => applyFileInventoryCounts([r], INVENTORY)[0];

/** The six historical shapes, verbatim from BRD Z.1. */
interface HistoricalRow {
  scanner: string;
  sid: string;
  success: boolean;
  skipped: boolean;
  skipReason: string | null;
  evidence: { filesAnalyzed: number };
}
const HISTORICAL: HistoricalRow[] = JSON.parse(
  readFileSync(path.join(__dirname, '__fixtures__', 'inc1-pre-fix-llm-rows.json'), 'utf8'),
);

describe('INC1-04 / Z.2 clause 2 — no count is ever synthesized', () => {
  it('C1: the named clause-2 test — llm-* scanners with no evidence get no count', () => {
    for (const scanner of ['llm-vuln-scan', 'llm-threatmodel']) {
      const out = one(result({ scanner }));
      expect(out.evidence?.filesAnalyzed, `${scanner} was given an inferred count`).toBeUndefined();
    }
  });

  it('C2: generalised — NO registered scanner inherits a synthesized count', () => {
    // Guarantees the next scanner added to SCANNER_MAP cannot inherit the fabrication.
    const scanners = Object.keys(SCANNER_MAP);
    expect(scanners.length).toBeGreaterThan(50);
    const offenders = applyFileInventoryCounts(
      scanners.map((scanner) => result({ scanner })),
      INVENTORY,
    ).filter((r) => r.evidence?.filesAnalyzed !== undefined);
    expect(offenders.map((r) => r.scanner)).toEqual([]);
  });

  // C8, AMENDED by the numeric-plausibility remediation (docs/analysis/inc1-code-review.md
  // §1a). The original assertion was `expect(body).not.toContain('inventory.totalFiles')`
  // — a blanket ban on the identifier, which was the right shape when the function had
  // no legitimate reason to read the inventory at all.
  //
  // The remediation gives it one: the scanner's SELF-REPORTED count is now rejected when
  // it exceeds `inventory.totalFiles`, because a scanner cannot have read more files than
  // the target contains. That is a COMPARISON, and a comparison is not an inference — it
  // can only ever REMOVE a count, never supply one. Banning the identifier outright would
  // have forced the bound to be laundered through a helper defined just outside the sliced
  // range, which would satisfy the letter of C8 while weakening it.
  //
  // So C8 now bans the assignment/fallback SHAPES that would constitute inference, and a
  // new C8b asserts the property behaviourally: the ceiling can only reject.
  it('C8: the function body contains no inference path at all', () => {
    const src = readFileSync(path.join(__dirname, 'pipeline.ts'), 'utf8');
    const body = src.slice(
      src.indexOf('export function applyFileInventoryCounts'),
      src.indexOf('Prepare the scan target directory'),
    );
    expect(body.length).toBeGreaterThan(100);
    // No shape that ASSIGNS an inventory-derived figure to the count.
    expect(body).not.toMatch(/filesAnalyzed:\s*(?:_?inventory|ceiling|reported\s*\?\?)/);
    expect(body).not.toMatch(/filesAnalyzed\s*=\s*(?:_?inventory|ceiling)/);
    expect(body).not.toMatch(/\?\?\s*(?:_?inventory\.|ceiling)/);
    expect(body).not.toMatch(/\|\|\s*(?:_?inventory\.|ceiling)/);
    // The inventory figure may be COMPARED against, and nothing else.
    expect(body).toMatch(/reported\s*<=\s*ceiling/);
    // Every other inventory field remains categorically out of bounds — those were the
    // routes the deleted inference used (SCANNER_FILE_SCOPE → per-language totals).
    expect(body).not.toContain('inventory.sourceFiles');
    expect(body).not.toContain('byExtension');
    expect(body).not.toContain('byLanguage');
    expect(body).not.toContain('SCANNER_FILE_SCOPE');
  });

  it('C8b: the inventory ceiling can only REJECT a count, never supply one', () => {
    // Behavioural statement of what C8's text assertion is protecting. For every
    // registered scanner, across a range of inventories including one large enough for
    // any inference to be conspicuous, a scanner that reports nothing gets nothing.
    for (const totalFiles of [0, 1, 633, 50_000]) {
      const inv: FileInventory = { ...INVENTORY, totalFiles };
      const out = applyFileInventoryCounts(
        Object.keys(SCANNER_MAP).map((scanner) => result({ scanner })),
        inv,
      );
      expect(out.filter((r) => r.evidence?.filesAnalyzed !== undefined)).toEqual([]);
      expect(out.filter((r) => r.evidence?.coverageSource !== undefined)).toEqual([]);
    }
  });
});

describe('INC1-04 / Z.2 clause 1 — all six historical shapes replay to ABSENT', () => {
  it('the fixture really holds the six shapes from BRD Z.1', () => {
    expect(HISTORICAL).toHaveLength(6);
    expect(HISTORICAL.filter((r) => r.skipped)).toHaveLength(2);
    expect(HISTORICAL.filter((r) => !r.skipped)).toHaveLength(4);
    for (const r of HISTORICAL) expect(r.evidence.filesAnalyzed).toBeGreaterThan(600);
  });

  for (const row of HISTORICAL.filter((r) => r.skipped)) {
    it(`C3: skipped row ${row.sid} (stored ${row.evidence.filesAnalyzed}) replays to absent`, () => {
      const out = one(result({ ...row } as unknown as Partial<ScannerResult> & { scanner: string }));
      expect(out.evidence).toBeDefined();
      expect('filesAnalyzed' in (out.evidence as object)).toBe(false);
    });
  }

  // ── C4, CORRECTED. See the spec-defect note below. ──────────────────────────
  //
  // SPEC DEFECT (INC1-06 §4.1 C4 vs C5) — recorded, not silently absorbed.
  // C4 as written requires the four `skipped: false` historical rows, replayed
  // through `applyFileInventoryCounts`, to yield `filesAnalyzed` ABSENT, "because
  // none carries coverageSource: 'scanner'". But INC1-04 §5's own prescribed
  // predicate does not consult `coverageSource` at all — it is
  // `success === true && skipped !== true && a finite number >= 0` — and C5 requires
  // `{success: true, skipped absent, filesAnalyzed: 42}` to be KEPT and MARKED.
  // Those two are logically incompatible: the only difference between C4's input and
  // C5's is `skipped: false` versus `skipped` absent, which §5's `skipped !== true`
  // deliberately treats identically, and the numeric value. No predicate can strip
  // one and keep the other, and any that tried would also strip INC1-05's genuinely
  // measured counts (T56).
  //
  // The confusion is a path mix-up. `applyFileInventoryCounts` is a WRITE-path
  // function: it runs on fresh pipeline output, where — once inference is deleted —
  // a self-reported count IS by construction a real measurement. The six historical
  // rows are READ-path artifacts; they never pass through the stamper again. Z.1's
  // widening ("no legacy number is presented as measured") is therefore enforced by
  // `classifyCoverage`, which DOES require the provenance marker.
  //
  // So C4 is asserted here in the form that actually carries the property, and
  // INC1-00 §6's own two-path framing is honoured: write path below (C4b), read path
  // immediately above it.
  for (const row of HISTORICAL.filter((r) => !r.skipped)) {
    it(`C4: NON-skipped row ${row.sid} (stored ${row.evidence.filesAnalyzed}) is NOT presented as measured`, () => {
      // The read path — the one that governs stored rows. These four are the more
      // damaging case: they claim a successful review of 633 files that found
      // nothing. A skip-guard-only fix does not touch a single one of them.
      const c = classifyCoverage({
        success: row.success,
        skipped: row.skipped,
        evidence: row.evidence, // as stored: a count, and NO coverageSource marker
      });
      expect(c).toEqual({ coverageState: 'not_measured' });
      expect('filesScanned' in c).toBe(false);
    });
  }

  it('C4b: write path — a non-skipped scanner that reports NOTHING still gets nothing synthesized', () => {
    // The write-path half of clause 1 + Z.1's widening: `skipped: false` explicitly
    // present must not re-open the inference route that assigned inventory.totalFiles.
    for (const scanner of ['llm-vuln-scan', 'llm-threatmodel', 'gitleaks', 'trivy']) {
      const out = one(result({ scanner, success: true, skipped: false, evidence: { scanScope: 'x' } }));
      expect(out.evidence?.filesAnalyzed, `${scanner}`).toBeUndefined();
      expect(out.evidence?.coverageSource, `${scanner}`).toBeUndefined();
      // And conspicuously NOT the inventory figure.
      expect(out.evidence?.filesAnalyzed).not.toBe(INVENTORY.totalFiles);
    }
  });
});

describe('INC1-04 / REQ-SB-067 — a genuine measurement survives and is marked', () => {
  it('C5: a measured count on a successful non-skipped result is kept and marked', () => {
    const out = one(result({ scanner: 'llm-vuln-scan', evidence: { filesAnalyzed: 42 } }));
    expect(out.evidence?.filesAnalyzed).toBe(42);
    expect(out.evidence?.coverageSource).toBe('scanner');
  });

  it('C6: a success:false result with a count has it stripped', () => {
    const out = one(result({ scanner: 'bandit', success: false, evidence: { filesAnalyzed: 42 } }));
    expect('filesAnalyzed' in (out.evidence as object)).toBe(false);
  });

  it('C7: a measured ZERO is KEPT as 0 and marked — measured-zero is real information', () => {
    const out = one(result({ scanner: 'spectral', evidence: { filesAnalyzed: 0 } }));
    expect(out.evidence?.filesAnalyzed).toBe(0);
    expect(out.evidence?.coverageSource).toBe('scanner');
    expect(classifyCoverage({ success: true, evidence: out.evidence })).toEqual({
      coverageState: 'measured',
      filesScanned: 0,
    });
  });

  it('C7b: a SKIPPED result reporting 0 has it stripped, so a skip never reads as measured-zero', () => {
    // spectral.ts sets `filesAnalyzed: 0` on a skip path. It is stripped centrally by
    // the skipped guard — which is the point of having one classifier. spectral.ts
    // itself is deliberately NOT edited.
    const out = one(result({ scanner: 'spectral', skipped: true, evidence: { filesAnalyzed: 0 } }));
    expect('filesAnalyzed' in (out.evidence as object)).toBe(false);
    expect(classifyCoverage({ success: true, skipped: true, evidence: out.evidence })).toEqual({
      coverageState: 'not_measured',
    });
  });

  it('C9: a result whose evidence is undefined is returned untouched — no empty {} manufactured', () => {
    const input = result({ scanner: 'gitleaks' });
    const out = one(input);
    expect(out.evidence).toBeUndefined();
    expect(out).toBe(input);
  });

  // ── Numeric plausibility (docs/analysis/inc1-code-review.md §1a, MEDIUM) ─────
  //
  // REPRODUCED BEFORE THE FIX, against this exact function: `filesAnalyzed: 3.7` and
  // `filesAnalyzed: 9007199254740991` were BOTH stamped `coverageSource: 'scanner'` and
  // rendered as ordinary `measured` evidence. The predicate was
  // `Number.isFinite(reported) && reported >= 0`, with no integer check and no ceiling.
  // These two values are the regression cases named in that review.

  it('C5c: a NON-INTEGER self-reported count is stripped, not stamped as measured', () => {
    for (const filesAnalyzed of [3.7, 0.5, 632.9999]) {
      const out = one(result({ scanner: 'llm-vuln-scan', evidence: { filesAnalyzed } }));
      expect('filesAnalyzed' in (out.evidence as object), `filesAnalyzed=${filesAnalyzed}`).toBe(false);
      expect('coverageSource' in (out.evidence as object)).toBe(false);
      expect(classifyCoverage({ success: true, evidence: out.evidence })).toEqual({
        coverageState: 'not_measured',
      });
    }
  });

  it('C5d: a count EXCEEDING inventory.totalFiles is stripped — no scanner reads more files than exist', () => {
    for (const filesAnalyzed of [Number.MAX_SAFE_INTEGER, 9007199254740991, INVENTORY.totalFiles + 1]) {
      const out = one(result({ scanner: 'llm-vuln-scan', evidence: { filesAnalyzed } }));
      expect('filesAnalyzed' in (out.evidence as object), `filesAnalyzed=${filesAnalyzed}`).toBe(false);
      expect('coverageSource' in (out.evidence as object)).toBe(false);
    }
  });

  it('C5e: a count EQUAL to inventory.totalFiles from a scanner that reported it IS measured', () => {
    // The ceiling is inclusive. Reading every file in the target is a legitimate
    // measurement; what was illegitimate was *assigning* that figure to a scanner that
    // reported nothing (C1/C2/C4b), and those still hold.
    const out = one(result({ scanner: 'opengrep', evidence: { filesAnalyzed: INVENTORY.totalFiles } }));
    expect(out.evidence?.filesAnalyzed).toBe(INVENTORY.totalFiles);
    expect(out.evidence?.coverageSource).toBe('scanner');
  });

  it('C5f: with an UNAVAILABLE inventory (totalFiles 0) a positive count cannot be corroborated and is stripped', () => {
    // collectFileInventory() returns totalFiles: 0 both for an empty target and when the
    // `find` failed, so a positive count has nothing to check against. Failing toward
    // not_measured is loud in the report and the UI; failing toward `measured` would
    // present an uncorroborated number as evidence. It is NOT score-degrading as shipped:
    // quality-score.ts reads no coverage or skip signal. The score-side gate is INC-2
    // (REQ-SB-066) and is openly unmet — do not rely on this comment as evidence that
    // half the score gate already exists.
    // Hand-completed: tsconfig excludes src/**/*.test.ts, so the compiler does
    // NOT enforce this literal against FileInventory. `status` was already
    // missing before INC-C added `paths`; both are supplied here rather than
    // left to the type-check blind spot that has now bitten three times.
    const empty: FileInventory = {
      totalFiles: 0, sourceFiles: 0, byExtension: {}, byLanguage: {}, status: 'failed', paths: [],
    };
    const [out] = applyFileInventoryCounts([result({ scanner: 'opengrep', evidence: { filesAnalyzed: 5 } })], empty);
    expect('filesAnalyzed' in (out.evidence as object)).toBe(false);
    // A measured ZERO against an empty inventory is still consistent, so it survives.
    const [zero] = applyFileInventoryCounts([result({ scanner: 'opengrep', evidence: { filesAnalyzed: 0 } })], empty);
    expect(zero.evidence?.filesAnalyzed).toBe(0);
    expect(zero.evidence?.coverageSource).toBe('scanner');
  });

  it('C5b: a pre-existing coverageSource on an UNMEASURED result is stripped too', () => {
    // A forged/stale marker must not survive a skip — otherwise a legacy row could
    // fake provenance.
    const out = one(
      result({ scanner: 'llm-vuln-scan', skipped: true, evidence: { filesAnalyzed: 633, coverageSource: 'scanner' } }),
    );
    expect('filesAnalyzed' in (out.evidence as object)).toBe(false);
    expect('coverageSource' in (out.evidence as object)).toBe(false);
  });
});

describe('INC1-05 + INC1-04 chain — measured coverage reaches the classifier (T56, T57)', () => {
  it('T56: a measured llm-vuln-scan count survives the stamper and classifies as measured', () => {
    const out = one(
      result({ scanner: 'llm-vuln-scan', evidence: { filesAnalyzed: 17, scanScope: 'Static LLM review' } }),
    );
    expect(out.evidence?.filesAnalyzed).toBe(17);
    expect(out.evidence?.coverageSource).toBe('scanner');
    expect(classifyCoverage({ success: out.success, skipped: out.skipped, evidence: out.evidence })).toEqual({
      coverageState: 'measured',
      filesScanned: 17,
    });
  });

  it('T57: the same result with the count absent classifies as not_measured with no filesScanned', () => {
    const out = one(result({ scanner: 'llm-vuln-scan', evidence: { scanScope: 'Static LLM review' } }));
    const c = classifyCoverage({ success: out.success, skipped: out.skipped, evidence: out.evidence });
    expect(c).toEqual({ coverageState: 'not_measured' });
    expect('filesScanned' in c).toBe(false);
  });
});

describe('PRD §10 item 1 — prepareScanTarget no longer swallows staleness', () => {
  const src = () => readFileSync(path.join(__dirname, 'pipeline.ts'), 'utf8');

  /** The literal C8 above slices on. Protected explicitly so a move fails loudly. */
  const C8_ANCHOR = 'Prepare the scan target directory';

  it('the C8 slice anchor is present exactly once', () => {
    // C8 does `src.indexOf('Prepare the scan target directory')` to bound its slice.
    // If this JSDoc line is moved or reworded, indexOf returns -1, `slice(start, -1)`
    // silently widens to the whole rest of the file, and C8 keeps passing while
    // asserting something entirely different. Guard the anchor itself.
    const body = src();
    const occurrences = body.split(C8_ANCHOR).length - 1;
    expect(occurrences, 'C8 anchor moved, duplicated or reworded').toBe(1);
    expect(body.indexOf('export function applyFileInventoryCounts')).toBeLessThan(
      body.indexOf(C8_ANCHOR),
    );
  });

  it('prepareScanTarget builds no shell command and swallows no failure', () => {
    const body = src();
    const start = body.indexOf('async function prepareScanTarget');
    const end = body.indexOf('function enrichWithEvidence');
    expect(start).toBeGreaterThan(0);
    expect(end).toBeGreaterThan(start);
    const fn = body.slice(start, end);

    // No shell string construction. `cd <dir> && git ...` through /bin/sh is what
    // made every interpolated branch name a command-execution vector.
    expect(fn).not.toContain('execAsync');
    expect(fn).not.toContain('git ');
    expect(fn).not.toMatch(/cd \$\{/);
    expect(fn).not.toMatch(/\brm\b/);

    // No try/catch around the checkout. The old body caught everything and logged
    // "scanning stale contents", which let a scan score code six commits behind the
    // branch it named. The throw must reach the queue worker.
    expect(fn).not.toMatch(/\bcatch\s*[({]/); // the syntax, not the word in a comment
    expect(fn).not.toContain('stale contents');

    // It delegates to the validated, argv-only module and records what it got.
    expect(fn).toContain('prepareRepoCheckout');
    expect(fn).toContain('resolvedCommitSha');
    // The history depth follows the scan's profile (deep and full: the whole branch).
    expect(fn).toContain('fullHistory: FULL_HISTORY_PROFILES.has(jobData.profile)');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-051 — `evidence.filesReadLog` (the read log) travels with `filesAnalyzed`
// (its cardinality) through the ONE place coverage provenance is stamped.
//
// The read log is what makes per-artifact reachability assertable — "was the
// Dockerfile reached" is a membership question that a count cannot answer, which is
// why only-the-count was defect B2. Having added it, the pairing has to hold in both
// directions: kept together when measured, stripped together when not. A
// `not_measured` analyzer still carrying a list of paths would be a coverage claim
// that outlived the removal of its own provenance — and it would look MORE like
// evidence than the number that was withdrawn.
// ─────────────────────────────────────────────────────────────────────────────

const READ_LOG = ['Dockerfile', 'docker-compose.yml', 'package.json'];

describe('REQ-SB-051 -- the read log is stamped and stripped with its own count', () => {
  it('R51-1: a MEASURED analyzer keeps the log verbatim, alongside filesAnalyzed', () => {
    const out = one(result({
      scanner: 'llm-vuln-scan',
      success: true,
      evidence: { filesAnalyzed: 3, filesReadLog: [...READ_LOG] },
    }));
    expect(out.evidence?.filesAnalyzed).toBe(3);
    expect(out.evidence?.coverageSource).toBe('scanner');
    // VERBATIM. `sanitizeScanPath` ran once at the emitting analyzer and is
    // injective but NOT idempotent -- a defensive second pass here would double
    // every backslash and silently rename files in the audit record.
    expect(out.evidence?.filesReadLog).toEqual(READ_LOG);
  });

  it('R51-2: every NOT_MEASURED shape strips the log with the count', () => {
    const notMeasured: Array<[string, Partial<ScannerResult>]> = [
      ['skipped', { success: true, skipped: true, evidence: { filesAnalyzed: 3, filesReadLog: [...READ_LOG] } }],
      ['failed', { success: false, evidence: { filesAnalyzed: 3, filesReadLog: [...READ_LOG] } }],
      // Implausible count: greater than the inventory ceiling, so the count is
      // rejected -- and a log the rejected count cannot vouch for goes with it.
      ['implausible count', { success: true, evidence: { filesAnalyzed: 999_999, filesReadLog: [...READ_LOG] } }],
      ['non-integer count', { success: true, evidence: { filesAnalyzed: 3.7, filesReadLog: [...READ_LOG] } }],
    ];
    for (const [label, over] of notMeasured) {
      const out = one(result({ scanner: 'llm-vuln-scan', ...over }));
      expect(out.evidence?.filesAnalyzed, label).toBeUndefined();
      expect(out.evidence?.coverageSource, label).toBeUndefined();
      expect(
        out.evidence?.filesReadLog,
        `${label}: a not_measured analyzer kept a path list asserting reads its own count no longer claims`,
      ).toBeUndefined();
      // Structural absence -- JSON.stringify drops the key, so a consumer sees it
      // missing rather than `undefined`.
      expect(Object.prototype.hasOwnProperty.call(out.evidence ?? {}, 'filesReadLog'), label).toBe(false);
    }
  });

  it('R51-3: the pairing holds for EVERY registered scanner, not just the LLM ones', () => {
    // Generalised so the next scanner to emit a read log inherits the rule.
    const skipped = applyFileInventoryCounts(
      Object.keys(SCANNER_MAP).map((scanner) => result({
        scanner, success: true, skipped: true,
        evidence: { filesAnalyzed: 3, filesReadLog: [...READ_LOG] },
      })),
      INVENTORY,
    );
    expect(skipped.filter((r) => r.evidence?.filesReadLog !== undefined)).toEqual([]);
  });

  it('R51-4: the log is not synthesized -- an analyzer that reported none gets none', () => {
    // The mirror of C1/C2 for the new field. Inventing a path list would be the
    // REQ-SB-067 fabrication in a shape that reads even more like evidence.
    const out = applyFileInventoryCounts(
      Object.keys(SCANNER_MAP).map((scanner) => result({ scanner, success: true, evidence: { filesAnalyzed: 3 } })),
      INVENTORY,
    );
    expect(out.filter((r) => r.evidence?.filesReadLog !== undefined)).toEqual([]);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// REQ-SB-051 — the SCANNER_FILE_SCOPE narration, pinned.
//
// Its doc comment claimed for two increments that the registry was retained because
// "REQ-SB-051 (per-shard artifact reachability, WS5) needs it… it should be re-homed
// or re-consumed by WS5". REQ-SB-051 is now implemented and does not use it: a
// language scope can only say which files an analyzer would be EXPECTED to touch,
// and the row's acceptance criterion is a measurement ("the analyzer's file-read log
// records a read"). Deriving reachability from the scope map would restate a
// prediction as an observation -- the exact move REQ-SB-067 deleted from
// applyFileInventoryCounts.
//
// The comment now states the real constraint (zero runtime readers; retained, not
// re-homed). These assertions stop that from rotting back into a promise.
// ─────────────────────────────────────────────────────────────────────────────

describe('REQ-SB-051 -- SCANNER_FILE_SCOPE narration matches reality', () => {
  const SRC_DIR = path.resolve(__dirname, '..', '..');

  it('R51-5: the registry has ZERO runtime readers anywhere under backend/src', () => {
    // Walked rather than grepped through a shell so the assertion is the test's own,
    // and so a new reader added in any module fails here rather than in review.
    const readers: string[] = [];
    const walk = (dir: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) { walk(full); continue; }
        if (!entry.name.endsWith('.ts')) continue;
        // Tests may name it (this file does); __fixtures__ holds the PRE-FIX copy of
        // pipeline.ts, whose whole purpose is to preserve the deleted inference.
        if (entry.name.includes('.test.')) continue;
        if (full.includes('__fixtures__')) continue;
        const src = readFileSync(full, 'utf8');
        // Strip block comments and line comments: the identifier appears in prose in
        // pipeline.ts by design, and prose is not a reader.
        const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
        for (const line of code.split('\n')) {
          if (!line.includes('SCANNER_FILE_SCOPE')) continue;
          // Its own declaration is not a reader either.
          if (line.includes('export const SCANNER_FILE_SCOPE')) continue;
          readers.push(`${path.relative(SRC_DIR, full)}: ${line.trim()}`);
        }
      }
    };
    walk(SRC_DIR);
    expect(readers).toEqual([]);
    // Non-vacuity: the walk really did visit pipeline.ts, where the declaration is.
    expect(readFileSync(path.join(__dirname, 'pipeline.ts'), 'utf8'))
      .toContain('export const SCANNER_FILE_SCOPE');
  });

  it('R51-6: the comment no longer promises a WS5 re-homing it is not going to get', () => {
    const src = readFileSync(path.join(__dirname, 'pipeline.ts'), 'utf8');
    const doc = src.slice(
      src.lastIndexOf('/**', src.indexOf('export const SCANNER_FILE_SCOPE')),
      src.indexOf('export const SCANNER_FILE_SCOPE'),
    );
    expect(doc.length).toBeGreaterThan(100);

    // The stale claim MAY still appear -- quoting a withdrawn statement is how a
    // correction is made legible, and deleting it would erase the record of the
    // error. What must not happen is the claim STANDING. So: wherever it appears, a
    // withdrawal precedes it.
    const stale = doc.indexOf('REQ-SB-051 (per-shard artifact reachability, WS5) needs it');
    const withdrawal = doc.indexOf('WITHDRAWN');
    expect(withdrawal, 'the comment states no withdrawal at all').toBeGreaterThan(-1);
    if (stale > -1) {
      expect(withdrawal, 'the WS5 claim is asserted before it is withdrawn').toBeLessThan(stale);
    }
    // Same treatment for the promise the claim carried.
    const promise = doc.search(/re-homed\b[\s\S]{0,20}re-consumed by WS5/);
    if (promise > -1) expect(withdrawal).toBeLessThan(promise);

    // ... and the real constraint is stated, not merely implied by the absence of
    // the old one.
    expect(doc).toContain('ZERO runtime readers');
    // `[\s*]+` absorbs the comment continuation: the sentence wraps across a ` * `
    // prefix, and a regex that cannot cross one would pin formatting, not meaning.
    expect(doc).toMatch(/does not (?:need|use)[\s*]+this map/);
  });
});
