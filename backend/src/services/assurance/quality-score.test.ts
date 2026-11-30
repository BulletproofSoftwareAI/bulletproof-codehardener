import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  calculateQualityScore,
  calculateTrend,
  coverageNotEvaluated,
  getScoreColor,
  getQualityBadge,
  qualityLevelForScore,
} from './quality-score.js';

// Mock the logger to avoid console output during tests
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    warn: vi.fn(),
    error: vi.fn(),
  }),
}));

/**
 * REQ-SB-SEC-072: `coverage` is a REQUIRED parameter of `calculateQualityScore`.
 * The cases below exercise penalty/bonus arithmetic, not coverage enforcement,
 * so they declare that explicitly rather than relying on an omitted argument —
 * an omission is exactly the defect that requirement removed.
 */
const NO_COVERAGE = coverageNotEvaluated('unit test: scoring arithmetic, coverage not under test');

describe('Quality Score Calculation', () => {
  describe('calculateQualityScore', () => {
    it('returns perfect score of 1000 with no findings', () => {
      const findings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
      expect(result.breakdown.baseScore).toBe(1000);
    });

    it('penalizes critical findings heavily', () => {
      const findings = { critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 1 critical: penalty = 200*sqrt(1) = 200, score = 800, ceiling caps at 600
      expect(result.breakdown.criticalPenalty).toBe(200);
      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('moderate');
    });

    it('penalizes high findings moderately', () => {
      const findings = { critical: 0, high: 2, medium: 0, low: 0, info: 0, total: 2 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 2 high: penalty = round(60*sqrt(2)) = 85, score = 915, ceiling caps at 800
      expect(result.breakdown.highPenalty).toBe(85);
      expect(result.score).toBe(800);
      expect(result.qualityLevel).toBe('good');
    });

    it('penalizes medium findings lightly', () => {
      const findings = { critical: 0, high: 0, medium: 3, low: 0, info: 0, total: 3 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      expect(result.score).toBeLessThan(1000);
      expect(result.score).toBeGreaterThan(950);
      expect(result.breakdown.mediumPenalty).toBeGreaterThan(0);
    });

    it('penalizes low findings minimally', () => {
      const findings = { critical: 0, high: 0, medium: 0, low: 4, info: 0, total: 4 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      expect(result.score).toBeLessThan(1000);
      expect(result.score).toBeGreaterThan(980);
      expect(result.breakdown.lowPenalty).toBeGreaterThan(0);
    });

    it('info findings apply minimal penalty', () => {
      const findings = { critical: 0, high: 0, medium: 0, low: 0, info: 100, total: 100 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // info weight=1, cap=20: penalty = min(1*sqrt(100), 20) = min(10, 20) = 10
      expect(result.score).toBe(990);
      expect(result.qualityLevel).toBe('excellent');
    });

    it('applies diminishing returns - doubling findings does not double penalty', () => {
      // Use medium findings (no severity ceiling) to test pure sqrt scaling
      const small = calculateQualityScore({ critical: 0, high: 0, medium: 5, low: 0, info: 0, total: 5 }, undefined, NO_COVERAGE);
      const large = calculateQualityScore({ critical: 0, high: 0, medium: 10, low: 0, info: 0, total: 10 }, undefined, NO_COVERAGE);

      const smallPenalty = small.breakdown.mediumPenalty;  // round(18*sqrt(5))  = 40
      const largePenalty = large.breakdown.mediumPenalty;  // round(18*sqrt(10)) = 57

      // Doubling count should less than double the penalty (diminishing returns)
      expect(largePenalty).toBeLessThan(smallPenalty * 2);
      expect(largePenalty).toBeGreaterThan(smallPenalty);
    });

    it('caps critical penalty at 450', () => {
      const findings = { critical: 100, high: 0, medium: 0, low: 0, info: 0, total: 100 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 100 critical: round(200*10) = 2000, capped at 450. Score = 550, ceiling = 600 → 550
      expect(result.breakdown.criticalPenalty).toBe(450);
      expect(result.score).toBe(550);
    });

    it('caps high penalty at 300', () => {
      const findings = { critical: 0, high: 500, medium: 0, low: 0, info: 0, total: 500 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 500 high: round(60*sqrt(500)) = 1342, capped at 300. Score = 700, ceiling = 800 → 700
      expect(result.breakdown.highPenalty).toBe(300);
      expect(result.score).toBe(700);
    });

    it('caps medium penalty at 250', () => {
      const findings = { critical: 0, high: 0, medium: 500, low: 0, info: 0, total: 500 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 500 medium: round(18*sqrt(500)) = 402, capped at 250. Score = 750
      expect(result.breakdown.mediumPenalty).toBe(250);
      expect(result.score).toBe(750);
    });

    it('caps low penalty at 150', () => {
      const findings = { critical: 0, high: 0, medium: 0, low: 5000, info: 0, total: 5000 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // 5000 low: round(4*sqrt(5000)) = 283, capped at 150. Score = 850
      expect(result.breakdown.lowPenalty).toBe(150);
      expect(result.score).toBe(850);
    });

    it('worst case floors at 0', () => {
      const findings = { critical: 100, high: 500, medium: 500, low: 5000, info: 0, total: 6100 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // All caps hit: 450+300+250+150 = 1150 penalty, score = max(0, 1000-1150) = 0
      expect(result.score).toBe(0);
      expect(result.qualityLevel).toBe('critical');
    });

    it('never returns score below 0', () => {
      const findings = { critical: 5, high: 10, medium: 20, low: 30, info: 0, total: 65 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      expect(result.score).toBeGreaterThanOrEqual(0);
    });

    it('real-world project with many findings scores at floor', () => {
      // Large real-world project: 9 critical, 65 high, 99 medium, 857 low
      // Penalties: crit=min(round(200*3),450)=450, high=min(round(60*8.06),300)=300,
      //   med=round(18*9.95)=179, low=round(4*29.27)=117
      // Total=1046, score=max(0,1000-1046)=0
      const findings = { critical: 9, high: 65, medium: 99, low: 857, info: 0, total: 1030 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      expect(result.score).toBe(0);
      expect(result.qualityLevel).toBe('critical');
    });

    describe('quality level thresholds', () => {
      it('returns "excellent" for scores >= 900', () => {
        const findings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
        expect(calculateQualityScore(findings, undefined, NO_COVERAGE).qualityLevel).toBe('excellent');
      });

      it('returns "good" for scores >= 750 and < 900', () => {
        // 50 medium: penalty = round(18*sqrt(50)) = 127, score = 873 → "good"
        const findings = { critical: 0, high: 0, medium: 50, low: 0, info: 0, total: 50 };
        expect(calculateQualityScore(findings, undefined, NO_COVERAGE).qualityLevel).toBe('good');
      });

      it('returns "moderate" for scores >= 500 and < 750', () => {
        // 50 critical: penalty capped at 450, score = 550, ceiling = 600 → 550 → "moderate"
        const findings = { critical: 50, high: 0, medium: 0, low: 0, info: 0, total: 50 };
        expect(calculateQualityScore(findings, undefined, NO_COVERAGE).qualityLevel).toBe('moderate');
      });

      it('returns "poor" for scores >= 250 and < 500', () => {
        // crit cap 450 + high cap 300 = 750 penalty, score = 250 → "poor"
        const findings = { critical: 50, high: 100, medium: 0, low: 0, info: 0, total: 150 };
        expect(calculateQualityScore(findings, undefined, NO_COVERAGE).qualityLevel).toBe('poor');
      });

      it('returns "critical" for scores < 250', () => {
        // All caps: 450+300+250+150 = 1150 penalty, score = 0 → "critical"
        const findings = { critical: 500, high: 2000, medium: 50000, low: 10000, info: 0, total: 62500 };
        expect(calculateQualityScore(findings, undefined, NO_COVERAGE).qualityLevel).toBe('critical');
      });
    });
  });

  describe('calculateTrend', () => {
    it('returns "stable" when no previous scores', () => {
      expect(calculateTrend(800, [])).toBe('stable');
    });

    it('returns "up" when current score is significantly higher', () => {
      expect(calculateTrend(850, [800, 810, 820])).toBe('up');
    });

    it('returns "down" when current score is significantly lower', () => {
      expect(calculateTrend(750, [800, 810, 820])).toBe('down');
    });

    it('returns "stable" when difference is within threshold', () => {
      expect(calculateTrend(815, [800, 810, 820])).toBe('stable');
    });

    it('calculates average correctly with single previous score', () => {
      expect(calculateTrend(850, [800])).toBe('up');
      expect(calculateTrend(750, [800])).toBe('down');
    });
  });

  describe('getScoreColor', () => {
    it('returns green for excellent scores (>= 900)', () => {
      expect(getScoreColor(1000)).toBe('#22c55e');
      expect(getScoreColor(900)).toBe('#22c55e');
    });

    it('returns lime for good scores (>= 750)', () => {
      expect(getScoreColor(899)).toBe('#84cc16');
      expect(getScoreColor(750)).toBe('#84cc16');
    });

    it('returns yellow for moderate scores (>= 500)', () => {
      expect(getScoreColor(749)).toBe('#eab308');
      expect(getScoreColor(500)).toBe('#eab308');
    });

    it('returns orange for poor scores (>= 250)', () => {
      expect(getScoreColor(499)).toBe('#f97316');
      expect(getScoreColor(250)).toBe('#f97316');
    });

    it('returns red for critical scores (< 250)', () => {
      expect(getScoreColor(249)).toBe('#ef4444');
      expect(getScoreColor(0)).toBe('#ef4444');
    });
  });

  describe('getQualityBadge', () => {
    it('returns correct badge for excellent', () => {
      const badge = getQualityBadge('excellent');
      expect(badge.text).toBe('Excellent');
      expect(badge.color).toBe('#22c55e');
    });

    it('returns correct badge for good', () => {
      const badge = getQualityBadge('good');
      expect(badge.text).toBe('Good');
      expect(badge.color).toBe('#84cc16');
    });

    it('returns correct badge for moderate', () => {
      const badge = getQualityBadge('moderate');
      expect(badge.text).toBe('Moderate');
      expect(badge.color).toBe('#eab308');
    });

    it('returns correct badge for poor', () => {
      const badge = getQualityBadge('poor');
      expect(badge.text).toBe('Poor');
      expect(badge.color).toBe('#f97316');
    });

    it('returns correct badge for critical', () => {
      const badge = getQualityBadge('critical');
      expect(badge.text).toBe('Critical');
      expect(badge.color).toBe('#ef4444');
    });
  });

  describe('Quality Bonuses', () => {
    const noFindings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
    const allBonuses = {
      hasSbom: true,
      hasSignedAttestation: true,
      cleanSecrets: true,
      cleanIac: true,
      hasSupplyChainVerification: true,
      multipleProfilesUsed: true,
      highMutationScore: true,
      cleanPackageValidation: true,
      cleanLicenseSnippets: true,
      noConfirmedExploits: true,
      allTestsPassing: true,
      highTestCoverage: true,
    };

    describe('individual bonus point values', () => {
      it('hasSbom adds 25 points', () => {
        const result = calculateQualityScore(noFindings, { hasSbom: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(25);
        expect(result.breakdown.bonusDetails['SBOM Generated']).toBe(25);
      });

      it('hasSignedAttestation adds 30 points', () => {
        const result = calculateQualityScore(noFindings, { hasSignedAttestation: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(30);
        expect(result.breakdown.bonusDetails['Signed Attestation']).toBe(30);
      });

      it('cleanSecrets adds 20 points', () => {
        const result = calculateQualityScore(noFindings, { cleanSecrets: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(20);
        expect(result.breakdown.bonusDetails['Clean Secrets Scan']).toBe(20);
      });

      it('cleanIac adds 15 points', () => {
        const result = calculateQualityScore(noFindings, { cleanIac: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(15);
        expect(result.breakdown.bonusDetails['Clean IaC Scan']).toBe(15);
      });

      it('hasSupplyChainVerification adds 25 points', () => {
        const result = calculateQualityScore(noFindings, { hasSupplyChainVerification: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(25);
        expect(result.breakdown.bonusDetails['Supply Chain Verified']).toBe(25);
      });

      it('multipleProfilesUsed adds 10 points', () => {
        const result = calculateQualityScore(noFindings, { multipleProfilesUsed: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(10);
        expect(result.breakdown.bonusDetails['Defense in Depth']).toBe(10);
      });

      it('highMutationScore adds 30 points', () => {
        const result = calculateQualityScore(noFindings, { highMutationScore: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(30);
        expect(result.breakdown.bonusDetails['Strong Mutation Score']).toBe(30);
      });

      it('cleanPackageValidation adds 25 points', () => {
        const result = calculateQualityScore(noFindings, { cleanPackageValidation: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(25);
        expect(result.breakdown.bonusDetails['All Packages Verified']).toBe(25);
      });

      it('cleanLicenseSnippets adds 20 points', () => {
        const result = calculateQualityScore(noFindings, { cleanLicenseSnippets: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(20);
        expect(result.breakdown.bonusDetails['Clean License Scan']).toBe(20);
      });

      it('noConfirmedExploits adds 25 points', () => {
        const result = calculateQualityScore(noFindings, { noConfirmedExploits: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(25);
        expect(result.breakdown.bonusDetails['No Confirmed Exploits']).toBe(25);
      });

      it('allTestsPassing adds 30 points', () => {
        const result = calculateQualityScore(noFindings, { allTestsPassing: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(30);
        expect(result.breakdown.bonusDetails['All Tests Passing']).toBe(30);
      });

      it('highTestCoverage adds 25 points', () => {
        const result = calculateQualityScore(noFindings, { highTestCoverage: true }, NO_COVERAGE);
        expect(result.breakdown.bonusTotal).toBe(25);
        expect(result.breakdown.bonusDetails['High Test Coverage']).toBe(25);
      });
    });

    it('all bonuses combined add 280 points', () => {
      const result = calculateQualityScore(noFindings, allBonuses, NO_COVERAGE);
      expect(result.breakdown.bonusTotal).toBe(280);
    });

    it('bonuses cannot push score above 1000', () => {
      // 0 findings + all bonuses = 1000 + 280 = 1280, clamped to 1000
      const result = calculateQualityScore(noFindings, allBonuses, NO_COVERAGE);
      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
    });

    it('bonuses offset penalties from findings', () => {
      // 3 medium findings: penalty = round(18*sqrt(3)) = round(31.18) = 31
      // With cleanSecrets (+20): score = 1000 - 31 + 20 = 989
      const findings = { critical: 0, high: 0, medium: 3, low: 0, info: 0, total: 3 };
      const withoutBonus = calculateQualityScore(findings, undefined, NO_COVERAGE);
      const withBonus = calculateQualityScore(findings, { cleanSecrets: true }, NO_COVERAGE);

      expect(withBonus.score).toBe(withoutBonus.score + 20);
      expect(withBonus.score).toBe(989);
      expect(withBonus.breakdown.bonusTotal).toBe(20);
    });

    it('bonuses do not override severity ceilings', () => {
      // 1 critical: penalty = 200, score = 1000 - 200 + 280 = 1080 → clamped 1000 → ceiling 600
      const findings = { critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1 };
      const result = calculateQualityScore(findings, allBonuses, NO_COVERAGE);

      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('moderate');
      expect(result.breakdown.bonusTotal).toBe(280);
    });

    it('empty bonuses object adds 0 points', () => {
      const result = calculateQualityScore(noFindings, {}, NO_COVERAGE);
      expect(result.breakdown.bonusTotal).toBe(0);
      expect(result.score).toBe(1000);
      expect(Object.keys(result.breakdown.bonusDetails)).toHaveLength(0);
    });

    it('undefined bonuses parameter adds 0 points', () => {
      const result = calculateQualityScore(noFindings, undefined, NO_COVERAGE);
      expect(result.breakdown.bonusTotal).toBe(0);
      expect(result.score).toBe(1000);
      expect(Object.keys(result.breakdown.bonusDetails)).toHaveLength(0);
    });

    it('false bonus values add 0 points', () => {
      const result = calculateQualityScore(noFindings, {
        hasSbom: false,
        hasSignedAttestation: false,
        cleanSecrets: false,
        cleanIac: false,
        hasSupplyChainVerification: false,
        multipleProfilesUsed: false,
        highMutationScore: false,
        cleanPackageValidation: false,
        cleanLicenseSnippets: false,
        noConfirmedExploits: false,
        allTestsPassing: false,
        highTestCoverage: false,
      }, NO_COVERAGE);
      expect(result.breakdown.bonusTotal).toBe(0);
      expect(result.score).toBe(1000);
      expect(Object.keys(result.breakdown.bonusDetails)).toHaveLength(0);
    });
  });

  describe('Scanner coverage and skip reasons', () => {
    it('skipped scanners with no findings do not penalize score', () => {
      // A scan where all scanners skip (no findings) should still get 1000
      const findings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);
      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
    });

    it('quality score only considers actual findings, not scanner count', () => {
      // Even if only 2 of 30 scanners ran (rest skipped), the score is based on findings
      const findings = { critical: 0, high: 0, medium: 2, low: 1, info: 5, total: 8 };
      const resultFew = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // Same findings from a full run — score should be identical
      const resultMany = calculateQualityScore(findings, {
        hasSbom: true,
        cleanSecrets: true,
      }, NO_COVERAGE);

      // Base penalty is the same; only bonuses differ
      expect(resultFew.breakdown.mediumPenalty).toBe(resultMany.breakdown.mediumPenalty);
      expect(resultFew.breakdown.lowPenalty).toBe(resultMany.breakdown.lowPenalty);
    });

    it('bonuses are independent of scanner skip reasons', () => {
      // A scan with many skipped scanners can still earn bonuses for the scanners that ran
      const findings = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
      const result = calculateQualityScore(findings, {
        hasSbom: true,
        cleanSecrets: true,
        cleanIac: true,
        noConfirmedExploits: true,
      }, NO_COVERAGE);

      // 25 + 20 + 15 + 25 = 85
      expect(result.breakdown.bonusTotal).toBe(85);
      // Score capped at 1000 (1000 + 85 = 1085, capped)
      expect(result.score).toBe(1000);
    });

    it('score reflects only reported findings regardless of how many scanners skipped', () => {
      // Simulate: 5 scanners ran, 25 skipped. Only actual findings matter.
      const findings = { critical: 0, high: 1, medium: 3, low: 5, info: 10, total: 19 };
      const result = calculateQualityScore(findings, undefined, NO_COVERAGE);

      // high: 60*sqrt(1) = 60, medium: 18*sqrt(3) = 31, low: 4*sqrt(5) = 9
      expect(result.breakdown.highPenalty).toBe(60);
      expect(result.breakdown.mediumPenalty).toBe(31);
      expect(result.breakdown.lowPenalty).toBe(9);

      // Score: 1000 - 60 - 31 - 9 = 900, but high ceiling = 800
      expect(result.score).toBe(800);
      expect(result.qualityLevel).toBe('good');
    });
  });

  // REQ-LLM-015: llm-vuln-scan findings participate in the score exactly like any
  // other scanner's. calculateQualityScore is intentionally scanner-agnostic — it
  // only consumes severity counts + bonuses, so there is no place to special-case
  // a scanner name. This test pins that contract: identical severity profiles yield
  // identical scores no matter which scanner conceptually produced them.
  describe('REQ-LLM-015: no special-casing of llm-vuln-scan findings', () => {
    // REQ-LLM-015 is structurally satisfied: calculateQualityScore is
    // scanner-blind BY CONSTRUCTION — its only inputs are severity counts and the
    // bonus flags. There is no scanner-name parameter, so there is no place to
    // special-case llm-vuln-scan. We pin that contract (not a vacuous A===A) by
    // asserting the function's arity/shape and one concrete score.
    it('scoring is scanner-blind for FINDINGS: identical severity counts score identically whoever found them', () => {
      // REQ-SB-SEC-071 added a third parameter (coverage). It is scanner-AWARE by
      // design, but only about which analyzers RAN — never about whose findings
      // count for how much. The REQ-LLM-015 contract is therefore unchanged, and
      // this asserts it directly instead of via the old arity proxy: the penalty
      // breakdown is a pure function of the severity counts.
      const counts = { critical: 1, high: 2, medium: 3, low: 4, info: 5, total: 15 };
      const asLlmVulnScan = calculateQualityScore({ ...counts }, undefined, [
        { scanner: 'llm-vuln-scan', success: true, skipped: false },
      ]);
      const asTrivy = calculateQualityScore({ ...counts }, undefined, [
        { scanner: 'trivy', success: true, skipped: false },
      ]);

      expect(asLlmVulnScan.score).toBe(asTrivy.score);
      expect(asLlmVulnScan.breakdown).toEqual(asTrivy.breakdown);

      // And the breakdown is identical to the no-coverage call: coverage data
      // cannot reach into the penalty maths at all.
      expect(asLlmVulnScan.breakdown).toEqual(calculateQualityScore({ ...counts }, undefined, NO_COVERAGE).breakdown);
    });

    it('coverage data never re-weights findings — only which analyzers ran', () => {
      // Same counts, llm-vuln-scan present vs. absent from the coverage list.
      // Penalties are byte-identical; only the ceiling differs.
      const counts = { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 };
      const ran = calculateQualityScore({ ...counts }, undefined, [
        { scanner: 'llm-vuln-scan', success: true, skipped: false },
      ]);
      const dead = calculateQualityScore({ ...counts }, undefined, [
        { scanner: 'llm-vuln-scan', success: false, skipped: false, error: 'boom' },
      ]);

      expect(dead.breakdown).toEqual(ran.breakdown);
      expect(ran.score).toBe(800);   // high ceiling only
      expect(dead.score).toBe(600);  // coverage ceiling is stricter
    });

    it('a single high finding scores 800 (high ceiling, no bonus) — same as any scanner', () => {
      const single = { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 };
      const result = calculateQualityScore({ ...single }, undefined, NO_COVERAGE);
      expect(result.score).toBe(800); // concrete contract anchor
      expect(result.qualityLevel).toBe('good');
    });
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// INC1-03 — REQ-SB-044 / AC-001. T29-T30 per
// TODO/INC1-03-severity-critical-and-categories.md §10.3.
//
// `critical` is the ONLY severity that trips the 600 ceiling. That is why the
// missing `CRITICAL` key in llm-vuln-scan.ts's SEVERITY_MAP mattered: a CRITICAL
// silently persisted as `low` left the score free to reach 1000. These two
// assertions pin the scoring half of that chain — that a critical really does cap
// the score, and that it does so AFTER bonuses are added rather than before.
//
// This spec changes NOTHING in quality-score.ts (INC1-03 §9: "the scoring
// algorithm is not the defect"). These tests assert existing, correct behaviour
// so the end-to-end CRITICAL→600 claim is evidenced rather than assumed.
// ─────────────────────────────────────────────────────────────────────────────

describe('INC1-03 / REQ-SB-044 — a single critical caps the score at 600', () => {
  const ONE_CRITICAL = { critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1 };

  it('T29: one critical finding and no bonuses scores <= 600', () => {
    const r = calculateQualityScore(ONE_CRITICAL, undefined, NO_COVERAGE);
    expect(r.score).toBeLessThanOrEqual(600);
  });

  it('T30: one critical finding with ALL 12 bonuses granted still scores <= 600', () => {
    // The ceiling loop runs after the bonus sum, so bonuses cannot lift a scan
    // with a critical above 600. If the ceiling were applied before bonuses this
    // would come out at 600 + bonusTotal.
    const allBonuses = {
      hasSbom: true,
      hasSignedAttestation: true,
      cleanSecrets: true,
      cleanIac: true,
      hasSupplyChainVerification: true,
      multipleProfilesUsed: true,
      highMutationScore: true,
      cleanPackageValidation: true,
      cleanLicenseSnippets: true,
      noConfirmedExploits: true,
      allTestsPassing: true,
      highTestCoverage: true,
    };
    expect(Object.keys(allBonuses)).toHaveLength(12);

    const withBonuses = calculateQualityScore(ONE_CRITICAL, allBonuses, NO_COVERAGE);
    expect(withBonuses.score).toBeLessThanOrEqual(600);

    // Prove the bonuses were actually granted, so this is not passing because the
    // bonus object was silently ignored (which would make the assertion vacuous).
    const clean = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };
    // TODO/INC1-07-round2-remediation.md §14.2 (R2-K10): the assertion that stood here
    // (`calc(clean, allBonuses).score > calc(clean).score - 1`) was vacuous — both sides
    // clamp to the 1000 base, so it reduced to `1000 > 999` and held even if the bonus
    // object were ignored entirely. Two discriminating assertions replace it.
    // (i) every granted bonus is itemised, and nothing is itemised when none are granted.
    expect(
      Object.keys(calculateQualityScore(clean, allBonuses, NO_COVERAGE).breakdown.bonusDetails ?? {}),
    ).toHaveLength(12);
    expect(
      Object.keys(calculateQualityScore(clean, undefined, NO_COVERAGE).breakdown.bonusDetails ?? {}),
    ).toHaveLength(0);
    // (ii) on a deliberately UN-CLAMPED baseline the bonuses strictly raise the score.
    // Arithmetic from SEVERITY_CONFIG (quality-score.ts:73-79), penalty = round(weight * sqrt(count))
    // capped per severity:
    //   medium 100 -> round(18 * 10) = 180  (cap 250, not binding)
    //   low    900 -> round(4  * 30) = 120  (cap 150, not binding)
    //   info   100 -> round(1  * 10) =  10  (cap  20, not binding)
    //   total penalty = 310  ->  without bonuses: 1000 - 310 = 690 (no 1000 clamp, no 0 floor)
    //                            with the 280-pt bonus total: 970 (< 1000, still un-clamped)
    // Zero criticals and zero highs, so neither SEVERITY_CEILING (600 / 800) binds. The
    // input suggested by the spec ({critical: 1, high: 2, medium: 5, low: 10}, penalty 338)
    // would have been pinned to the 600 critical ceiling on BOTH sides and could not
    // discriminate; this heavier ceiling-free input is used instead.
    const unclamped = { critical: 0, high: 0, medium: 100, low: 900, info: 100, total: 1100 };
    expect(calculateQualityScore(unclamped, undefined, NO_COVERAGE).score).toBe(690);
    expect(calculateQualityScore(unclamped, allBonuses, NO_COVERAGE).score).toBe(970);
    expect(calculateQualityScore(unclamped, allBonuses, NO_COVERAGE).score).toBeGreaterThan(
      calculateQualityScore(unclamped, undefined, NO_COVERAGE).score,
    );
    expect(
      Object.keys(calculateQualityScore(clean, allBonuses, NO_COVERAGE).breakdown.bonusDetails ?? {}).length,
    ).toBeGreaterThan(0);
  });

  it('T30b: the ceiling is severity-triggered, not penalty-driven — a critical with a tiny penalty still caps', () => {
    // sqrtPenalty(1, 200, 450) = 200, so base-penalty alone would be 800.
    // The observed score must be the 600 ceiling, not 800.
    expect(calculateQualityScore(ONE_CRITICAL, undefined, NO_COVERAGE).score).toBe(600);
  });
});

// ---------------------------------------------------------------------------
// REQ-SB-SEC-071 — coverage gaps impose a hard ceiling
// ---------------------------------------------------------------------------
// Mission law: "Score 1000 / zero open findings MUST BE UNREACHABLE while any
// analyzer was skipped or any file went uncovered. Every skip must be LOUD and
// must DEGRADE THE VERDICT."
//
// Every test in this block FAILS against the pre-REQ-SB-SEC-071 implementation,
// which had no coverage input at all and returned 1000 for a clean scan no
// matter which analyzers were dead.
describe('REQ-SB-SEC-071 — coverage ceiling', () => {
  const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

  // Every bonus in the table: 280 points. This is the amount any subtractive
  // penalty would have to survive, which is why the rule is a ceiling.
  const ALL_BONUSES = {
    hasSbom: true,
    hasSignedAttestation: true,
    cleanSecrets: true,
    cleanIac: true,
    hasSupplyChainVerification: true,
    multipleProfilesUsed: true,
    highMutationScore: true,
    cleanPackageValidation: true,
    cleanLicenseSnippets: true,
    noConfirmedExploits: true,
    allTestsPassing: true,
    highTestCoverage: true,
  };

  const ran = (scanner: string) => ({ scanner, success: true, skipped: false });
  const skipped = (scanner: string, skipReason: string | null) => ({
    scanner, success: true, skipped: true, skipReason,
  });
  const errored = (scanner: string, error: string) => ({
    scanner, success: false, skipped: false, error,
  });

  describe('THE HEADLINE RULE: a failed deep analyzer cannot reach 1000', () => {
    it('caps a spotless, fully-bonused scan at 600 when the deep semantic analyzer FAILED', () => {
      // This is the 76-missed-findings incident, reproduced exactly: zero open
      // findings, every bonus earned, and llm-vuln-scan dead.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        ran('gitleaks'),
        errored('llm-vuln-scan', 'ANTHROPIC_API_KEY not configured'),
      ]);

      expect(result.score).not.toBe(1000);
      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('moderate');
      // The pre-ceiling score really was a perfect 1000 — proving the ceiling,
      // not the penalties, is what denied it.
      expect(result.coverage.scoreBeforeCeiling).toBe(1000);
      expect(result.coverage.ceilingApplied).toBe(true);
    });

    it('caps at 600 when semgrep errors, even with 280 points of bonuses applied', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        errored('semgrep', 'exit code 2'),
      ]);
      expect(result.breakdown.bonusTotal).toBe(280);
      expect(result.score).toBe(600);
    });

    it('applies the ceiling AFTER bonuses — bonuses cannot climb back over it', () => {
      const gapped = [ran('trivy'), errored('llm-vuln-scan', 'boom')];
      const withBonuses = calculateQualityScore(CLEAN, ALL_BONUSES, gapped);
      const withoutBonuses = calculateQualityScore(CLEAN, undefined, gapped);
      // 280 points of bonuses buy exactly nothing against the ceiling.
      expect(withBonuses.score).toBe(withoutBonuses.score);
      expect(withBonuses.score).toBe(600);
    });

    it('1000 is unreachable for EVERY gap tier', () => {
      const tiers: Array<[string, number]> = [
        ['llm-vuln-scan', 600],  // deep
        ['trivy', 800],          // core
        ['lychee', 899],         // supporting
      ];
      for (const [scanner, expected] of tiers) {
        const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
          ran('gitleaks'),
          errored(scanner, 'failed'),
        ]);
        expect(result.score).toBe(expected);
        expect(result.score).not.toBe(1000);
      }
    });
  });

  describe('THE OTHER HEADLINE RULE: not-applicable skips are NOT penalised', () => {
    it('does not penalise a Python linter skipping on a repo with no Python', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        ran('gitleaks'),
        skipped('bandit', 'no_python_project'),
        skipped('mutmut', 'no_python_project'),
      ]);

      expect(result.score).toBe(1000);
      expect(result.coverage.gapCount).toBe(0);
      expect(result.coverage.ceiling).toBeNull();
      expect(result.coverage.ceilingApplied).toBe(false);
      expect(result.coverage.notApplicableCount).toBe(2);
    });

    it('leaves a polyglot-inapplicable scan at a perfect score across every not-applicable reason', () => {
      const notApplicable = [
        'no_python_project', 'no_java_project', 'no_c_project', 'no_rust_project',
        'no_matching_files', 'no_web_endpoints', 'no_llm_integration',
        'no_property_tests', 'no_mock_files', 'no_pact_contracts',
        'no_postman_collection', 'no_policy_dir', 'no_k8s_manifests',
        'no_ci_config', 'no_config_files', 'no_package_manifest',
        'no_test_config', 'no_git_repo',
      ];
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        ...notApplicable.map((r, i) => skipped(`scanner-${i}`, r)),
      ]);

      expect(result.score).toBe(1000);
      expect(result.coverage.gapCount).toBe(0);
      expect(result.coverage.notApplicableCount).toBe(notApplicable.length);
    });
  });

  describe('banding by gap severity', () => {
    it('a deep gap costs more than a core gap, which costs more than a supporting gap', () => {
      const score = (scanner: string) =>
        calculateQualityScore(CLEAN, undefined, [ran('gitleaks'), skipped(scanner, 'tool_not_installed')]).score;

      expect(score('semgrep')).toBeLessThan(score('trivy'));
      expect(score('trivy')).toBeLessThan(score('lychee'));
      expect(score('semgrep')).toBe(600);
      expect(score('trivy')).toBe(800);
      expect(score('lychee')).toBe(899);
    });

    it('a supporting gap still DEGRADES THE VERDICT, not just the number', () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        ran('trivy'),
        skipped('lychee', 'tool_not_installed'),
      ]);
      // 899 is one below the excellent floor by construction, so the printed
      // verdict changes — the law requires the verdict to degrade, not just the score.
      expect(result.score).toBe(899);
      expect(result.qualityLevel).not.toBe('excellent');
      expect(result.qualityLevel).toBe('good');
    });

    it('the WORST tier wins when gaps of several tiers coexist', () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        skipped('lychee', 'tool_not_installed'),      // supporting
        skipped('trivy', 'tool_not_installed'),       // core
        skipped('llm-vuln-scan', 'no_llm_api_key'),   // deep
      ]);
      expect(result.coverage.gapCount).toBe(3);
      expect(result.score).toBe(600);
      expect(result.coverage.gaps.find(g => g.scanner === 'llm-vuln-scan')?.tier).toBe('deep');
      expect(result.coverage.gaps.find(g => g.scanner === 'trivy')?.tier).toBe('core');
      expect(result.coverage.gaps.find(g => g.scanner === 'lychee')?.tier).toBe('supporting');
    });

    it('gap COUNT does not change the ceiling — only tier does', () => {
      const one = calculateQualityScore(CLEAN, undefined, [skipped('lychee', 'tool_not_installed')]);
      const many = calculateQualityScore(CLEAN, undefined, [
        skipped('lychee', 'tool_not_installed'),
        skipped('typos', 'tool_not_installed'),
        skipped('vale', 'tool_not_installed'),
      ]);
      expect(one.score).toBe(many.score);
      expect(many.coverage.gapCount).toBe(3);
    });

    it('a new/unknown scanner defaults to the LOWEST band, never to deep', () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        skipped('some-brand-new-scanner', 'tool_not_installed'),
      ]);
      expect(result.coverage.gaps[0].tier).toBe('supporting');
      expect(result.score).toBe(899);
    });
  });

  describe('fail-closed classification', () => {
    it('treats an UNRECOGNISED skipReason as a gap', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('gitleaks'),
        skipped('trivy', 'some_reason_nobody_added_to_the_table'),
      ]);
      expect(result.score).toBe(800);
      expect(result.coverage.gapCount).toBe(1);
      expect(result.coverage.gaps[0].kind).toBe('ambiguous');
    });

    it('treats a skip with NO reason recorded as a gap (the schemathesis case)', () => {
      // Observed in the project's own self-scan: skipped:true, skipReason:null,
      // invisible to every skipReason aggregation. Exactly the silent skip the
      // law forbids.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('gitleaks'),
        skipped('schemathesis', null),
      ]);
      expect(result.coverage.gapCount).toBe(1);
      expect(result.coverage.gaps[0].reason).toBe('unreported');
      expect(result.coverage.gaps[0].kind).toBe('ambiguous');
      expect(result.score).toBe(899);
    });

    it('treats "repo too large, scanner bailed" (coverage_threshold) as a gap', () => {
      // The most on-the-nose gap in the vocabulary: files literally went uncovered.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('gitleaks'),
        skipped('scancode', 'coverage_threshold'),
      ]);
      expect(result.coverage.gapCount).toBe(1);
      expect(result.score).toBeLessThan(1000);
    });

    it('treats a deliberate LLM opt-out as a coverage gap, not a free pass', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('gitleaks'),
        skipped('llm-vuln-scan', 'llm_not_opted_in'),
      ]);
      expect(result.score).toBe(600);
    });

    it('treats an empty scanner list as the MAXIMAL gap, not the absence of one', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, []);
      expect(result.coverage.evaluated).toBe(true);
      expect(result.score).toBe(600);
      expect(result.coverage.explanation).toContain('No analyzer ran at all');
    });

    it('counts an errored scanner as a gap even when it also reports a benign skipReason', () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        { scanner: 'semgrep', success: false, skipped: true, skipReason: 'no_matching_files', error: 'crashed' },
      ]);
      expect(result.coverage.gaps[0].kind).toBe('errored');
      expect(result.score).toBe(600);
    });
  });

  describe('the cap is SURFACED, never silent', () => {
    it('explains which scanner caused the cap and what the cap was', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        errored('llm-vuln-scan', 'ANTHROPIC_API_KEY not configured'),
      ]);

      expect(result.coverage.explanation).toContain('llm-vuln-scan');
      expect(result.coverage.explanation).toContain('deep');
      expect(result.coverage.explanation).toContain('600');
      expect(result.coverage.ceiling).toBe(600);
      expect(result.coverage.scoreBeforeCeiling).toBe(1000);
      expect(result.coverage.gaps).toHaveLength(1);
    });

    it('flags fail-closed ambiguity explicitly in the explanation', () => {
      const result = calculateQualityScore(CLEAN, undefined, [
        skipped('trivy', 'a_reason_from_the_future'),
      ]);
      expect(result.coverage.explanation).toContain('fail-closed');
    });

    it('reports full coverage positively when there are no gaps', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        ran('trivy'),
        skipped('bandit', 'no_python_project'),
      ]);
      expect(result.coverage.explanation).toContain('Full coverage');
      expect(result.coverage.ceilingApplied).toBe(false);
    });

    it('does not claim the ceiling was applied when findings already scored below it', () => {
      // Penalties already put this below 600, so the ceiling changes nothing and
      // must not claim credit for a drop it did not cause.
      const manyCriticals = { critical: 10, high: 0, medium: 0, low: 0, info: 0, total: 10 };
      const result = calculateQualityScore(manyCriticals, undefined, [
        errored('llm-vuln-scan', 'boom'),
      ]);
      expect(result.score).toBeLessThan(600);
      expect(result.coverage.ceiling).toBe(600);
      expect(result.coverage.ceilingApplied).toBe(false);
    });
  });

  // REQ-SB-SEC-072: `coverage` is now a REQUIRED parameter. A caller with no
  // scanner results must say so explicitly, on the record, with a reason.
  describe('the explicit not-evaluated sentinel', () => {
    it('reports coverage as NOT EVALUATED and applies no ceiling', () => {
      const result = calculateQualityScore(
        CLEAN,
        ALL_BONUSES,
        coverageNotEvaluated('unit test: not a scan-level score')
      );
      expect(result.coverage.evaluated).toBe(false);
      expect(result.coverage.ceiling).toBeNull();
      expect(result.score).toBe(1000);
      expect(result.coverage.explanation).toContain('NOT coverage-verified');
    });

    it("surfaces the caller's stated reason, so a blind score names who blinded it", () => {
      const result = calculateQualityScore(
        CLEAN,
        undefined,
        coverageNotEvaluated('portfolio rollup spanning no scans')
      );
      expect(result.coverage.explanation).toContain('portfolio rollup spanning no scans');
    });

    it('treats a pre-REQ-SB-SEC-072 `undefined` from untyped JS as malformed, not as consent', () => {
      // The compiler forbids this now, but an untyped JS caller could still do
      // it. It must NOT be read as "no gaps" — it is reported as malformed and
      // marked not-verified.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, undefined as never);
      expect(result.coverage.evaluated).toBe(false);
      expect(result.coverage.explanation).toContain('malformed');
      expect(result.coverage.explanation).toContain('NOT coverage-verified');
    });
  });

  describe('qualityLevelForScore', () => {
    // Extracted from calculateQualityScore so a caller that clamps a score after
    // the fact re-derives the verdict from ONE threshold table.
    it('agrees with the level calculateQualityScore itself returns', () => {
      for (const total of [0, 1, 3, 10, 40, 200]) {
        const r = calculateQualityScore(
          { critical: 0, high: 0, medium: total, low: 0, info: 0, total },
          undefined,
          coverageNotEvaluated('threshold parity check')
        );
        expect(qualityLevelForScore(r.score)).toBe(r.qualityLevel);
      }
    });

    it('maps the band boundaries', () => {
      expect(qualityLevelForScore(900)).toBe('excellent');
      expect(qualityLevelForScore(899)).toBe('good');
      expect(qualityLevelForScore(750)).toBe('good');
      expect(qualityLevelForScore(749)).toBe('moderate');
      expect(qualityLevelForScore(500)).toBe('moderate');
      expect(qualityLevelForScore(499)).toBe('poor');
      expect(qualityLevelForScore(250)).toBe('poor');
      expect(qualityLevelForScore(249)).toBe('critical');
    });
  });

  describe('the project self-scan (PRD section 5) under the new rule', () => {
    it('caps the real 771-point self-scan at 600 — two deep analyzers were dead', () => {
      // Scan 9fc28998 (profile=deep, commit 39d05643, stored score 771).
      // llm-threatmodel and llm-vuln-scan BOTH errored on a missing
      // ANTHROPIC_API_KEY, and the score reported success anyway. That is the
      // defect this requirement exists to close.
      //
      // MEASURED against that scan's real 62-entry scanners_executed array
      // (not this abridged fixture) on 2026-08-06:
      //   33 executed, 17 not-applicable, 12 coverage gaps
      //   deep gaps:       llm-threatmodel, llm-vuln-scan (both errored)
      //   core gaps:       zap, nuclei (no_target_url)
      //   646 (API, no bonuses)      → 600
      //   771 (stored, 125 bonus pts) → 600
      // The 646/771 figures reproduced exactly from the stored finding counts,
      // confirming the fixture below is drawn from the real row.
      const selfScan = [
        errored('llm-threatmodel', 'ANTHROPIC_API_KEY not configured'),
        errored('llm-vuln-scan', 'ANTHROPIC_API_KEY not configured'),
        errored('typos', "Cannot read properties of undefined (reading 'length')"),
        skipped('schemathesis', null),
        skipped('scancode', 'tool_not_installed'),
        skipped('zap', 'no_target_url'),
        skipped('nuclei', 'no_target_url'),
        skipped('cosign', 'no_container_image'),
        skipped('mutmut', 'no_python_project'),
        skipped('cargo-audit', 'no_rust_project'),
        skipped('pitest', 'no_java_project'),
        skipped('aflpp', 'no_c_project'),
        ran('trivy'),
        ran('gitleaks'),
        ran('llm-triage'),
      ];

      // The stored score was 771 (bonuses included) with a 'moderate' verdict.
      const result = calculateQualityScore(
        { critical: 0, high: 8, medium: 79, low: 24, info: 20, total: 131 },
        undefined,
        selfScan,
      );

      // Severity ceiling for open highs is 800; the coverage ceiling is stricter.
      expect(result.coverage.ceiling).toBe(600);
      // REQ-SB-023 takes it further than the ceiling can. This scan had EIGHT
      // unassessed analyzers, and under the ceiling alone all eight cost exactly
      // what one would have — the row's defect, on the real row. 646 findings-and-
      // bonuses score, minus the capped count penalty of 99, lands below the 600
      // ceiling, so the ceiling stops binding and the count is what the number
      // reports. The verdict is unchanged at 'moderate' (>= 500).
      expect(result.score).toBe(547);
      expect(result.qualityLevel).toBe('moderate');
      expect(result.coverage.gaps.filter(g => g.tier === 'deep').map(g => g.scanner).sort())
        .toEqual(['llm-threatmodel', 'llm-vuln-scan']);
      // The language-inapplicable skips are correctly NOT counted as gaps.
      expect(result.coverage.notApplicableCount).toBe(4);
    });
  });
});

// ---------------------------------------------------------------------------
describe('REQ-SB-061 — 0-of-N coverage is a hard FAIL', () => {
  const CLEAN = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 };

  const ALL_BONUSES = {
    hasSbom: true,
    hasSignedAttestation: true,
    cleanSecrets: true,
    cleanIac: true,
    hasSupplyChainVerification: true,
    multipleProfilesUsed: true,
    highMutationScore: true,
    cleanPackageValidation: true,
    cleanLicenseSnippets: true,
    noConfirmedExploits: true,
    allTestsPassing: true,
    highTestCoverage: true,
  };

  /** A scanner that ran, succeeded, did not skip, and MEASURED `files` files. */
  const measured = (scanner: string, files: number) => ({
    scanner,
    success: true,
    skipped: false,
    skipReason: null,
    error: null,
    evidence: { filesAnalyzed: files, coverageSource: 'scanner' as const },
  });

  /** A scanner that ran and reported NO count at all — not measured, not zero. */
  const unmeasured = (scanner: string) => ({
    scanner, success: true, skipped: false, skipReason: null, error: null,
  });

  /**
   * A count with NO `coverageSource` marker: every row written before REQ-SB-067,
   * where the number may have been inferred from the file inventory.
   */
  const unprovenanced = (scanner: string, files: number) => ({
    scanner, success: true, skipped: false, skipReason: null, error: null,
    evidence: { filesAnalyzed: files },
  });

  /** The pipeline's `_file_inventory` pseudo-row: the DENOMINATOR, not an analyzer. */
  const inventory = (total: number) => ({
    scanner: '_file_inventory',
    success: true,
    skipped: false,
    skipReason: null,
    error: null,
    evidence: { filesAnalyzed: total, coverageSource: 'scanner' as const },
  });

  const skipped = (scanner: string, skipReason: string | null) => ({
    scanner, success: true, skipped: true, skipReason,
  });

  /**
   * Operator ruling Q11 clause 2's marker, TRANSCRIBED VERBATIM rather than
   * imported from the module under test.
   *
   * Importing `PRE_COVERAGE_VINTAGE_MARKER` would assert only that the module
   * equals itself: silently reword the marker in the source and every arm below
   * would follow it green, which is exactly the failure this clause exists to
   * prevent (a distinction nobody can read). Transcribed, a reword goes RED and
   * has to be made deliberately in two places.
   */
  const VINTAGE_MARKER =
    "FILE COVERAGE NOT APPLICABLE TO THIS SCAN'S VINTAGE (pre-coverage-machinery): "
    + "no entry in this scan's coverage set carries the REQ-SB-067 coverageSource "
    + 'provenance marker, so no file count was ever measured and the 0-of-N rule '
    + '(REQ-SB-061) did not evaluate. Absence of a measurement is not a measurement '
    + 'of zero (NFR-SB-C005, operator ruling Q11) — no file-coverage clamp was applied.';

  describe('THE MEASURED DEFECT: "0 of 633 files" scored 1000 / excellent', () => {
    // Probe, 2026-08-15. A `deep` scan of a 633-file target whose analyzers each
    // reported `coverageState: 'measured', filesScanned: 0`, with success:true,
    // skipped:false and no error, scored 1000 / excellent. Nothing in the scorer
    // read a file count, so "ran and read nothing" was indistinguishable from
    // "ran and found nothing".
    const zeroOf633 = [
      measured('llm-threatmodel', 0),
      measured('llm-vuln-scan', 0),
      measured('semgrep', 0),
      inventory(633),
    ];

    it('R1: verdict unknown and score capped at 600 — not 1000 / excellent, and NOT 0', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, zeroOf633);

      expect(result.score).not.toBe(1000);
      expect(result.qualityLevel).not.toBe('excellent');
      // Operator ruling Q2, `operator-decisions-2026-08-07.md:59-61`: hard FAIL is
      // "a terminal qualityLevel, plus a non-zero CI exit code. NOT score 0. Score
      // carries trend data; zeroing it destroys the history." A score of 0 is also
      // FALSY, and the falsy-zero consumers downstream silently DELETE the failing
      // scan from trend data — the loudest failure rendering as no change at all.
      expect(result.score).not.toBe(0);
      expect(result.score).toBe(600);
      // NOT 'critical': we did not assess this code and find it terrible, we did
      // not assess it. Ranks below every graded band in the read-path clamp, so
      // this is the terminal verdict the ruling asks the LEVEL to carry.
      expect(result.qualityLevel).toBe('unknown');
      // The pre-ceiling score really was a perfect 1000 — the coverage rule, not
      // the penalties, is what denied it.
      expect(result.coverage.scoreBeforeCeiling).toBe(1000);
      expect(result.coverage.ceiling).toBe(600);
      expect(result.coverage.ceilingApplied).toBe(true);
      expect(result.coverage.zeroCoverage).toBe(true);
    });

    it('R2: names every analyzer that read nothing, and says 0-of-633 out loud', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, zeroOf633);

      expect(result.coverage.gaps.map((g) => g.scanner).sort()).toEqual([
        'llm-threatmodel', 'llm-vuln-scan', 'semgrep',
      ]);
      expect(result.coverage.gaps.every((g) => g.reason === 'zero_files_measured')).toBe(true);
      expect(result.coverage.gapCount).toBe(3);
      // The pseudo-row is the denominator, never an analyzer that "covered" 633.
      expect(result.coverage.gaps.some((g) => g.scanner.startsWith('_'))).toBe(false);
      expect(result.coverage.explanation).toContain('0 out of 633 file(s) present');
      expect(result.coverage.explanation).toContain('hard FAIL');
      expect(result.coverage.explanation).not.toContain('Full coverage');
    });

    it('R3: fires even though every analyzer reported success and NO error', () => {
      // The clause the BRD row spells out: "including when the analyzer reported
      // no error". Nothing here is skipped, failed, or missing a skipReason, so
      // every pre-existing coverage rule reads this scan as fully covered.
      const skipBased = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unmeasured('llm-vuln-scan'), unmeasured('semgrep'), inventory(633),
      ]);
      expect(skipBased.score).toBe(1000); // no skip signal to find

      const result = calculateQualityScore(CLEAN, ALL_BONUSES, zeroOf633);
      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('unknown');
    });

    // C7, CISO review 2026-08-15. This assertion was titled "replays the four live
    // §2.1.2 llm-vuln-scan rows" and its body scored ONE synthetic fixture four
    // times, iterating scan-id strings that changed nothing. No live row was
    // replayed — and, worse, the title was not merely loose but FALSE: those four
    // rows are `deep` scans with non-zero findings, so analyzers that report their
    // own counts (gitleaks, trivy) measured files, `measuredTotal > 0`, and the
    // scan-wide rule does not fire on any of them. Split into the two claims that
    // are actually true, one per assertion.
    it('R4a: a scan whose ONLY measuring analyzer read 0 of 633 fires', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        measured('llm-vuln-scan', 0),
        inventory(633),
      ]);
      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('unknown');
      expect(result.coverage.zeroCoverage).toBe(true);
    });

    it('R4b: the four live §2.1.2 rows do NOT fire — the rule is scan-wide, per operator ruling Q3', () => {
      // scans c6dc5e8b / 76806a1f / a32dc086 / 1bf8b13e, profile=deep, stored
      // scores 800 / 474 / 474 / 474, non-zero findings. Each recorded
      // llm-vuln-scan as a successful, non-skipped analyzer that reviewed nothing
      // — but each also ran analyzers that measured the repo.
      //
      // `operator-decisions-2026-08-07.md:63-67` (Q3) rules SCAN-WIDE ONLY, on the
      // grounds that per-analyzer "fails every non-SAST tool that legitimately
      // reports no filesAnalyzed, i.e. a false-positive engine aimed at our own
      // product". So the correct expectation for these rows is that the rule stays
      // silent, and the BRD's per-analyzer test clause (`BRD-scanner-blindness.md:444`)
      // is stale against the ruling rather than unmet here.
      for (const sid of ['c6dc5e8b', '76806a1f', 'a32dc086', '1bf8b13e']) {
        const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
          measured('llm-vuln-scan', 0),
          measured('gitleaks', 633),
          measured('trivy', 41),
          inventory(633),
        ]);
        expect(result.coverage.zeroCoverage, sid).toBe(false);
        expect(result.qualityLevel, sid).not.toBe('unknown');
      }
    });
  });

  describe('BLAST RADIUS: a scan that measured >= 1 file does not move by one point', () => {
    /**
     * "Before" and "after" in one process.
     *
     * Before this change, `ScannerCoverageEntry` had NO `evidence` field, so the
     * scorer could not see a file count no matter what the pipeline persisted.
     * Stripping `evidence` from a fixture therefore reproduces the pre-change
     * input EXACTLY, and scoring the same fixture with and without it is a real
     * before/after comparison rather than a hard-coded expectation that could be
     * copied from the new behaviour.
     */
    const withoutEvidence = (entries: ReadonlyArray<Record<string, unknown>>) =>
      entries.map(({ evidence: _dropped, ...rest }) => rest as { scanner: string; success: boolean });

    const FIXTURES: Array<{
      name: string;
      entries: Array<Record<string, unknown>>;
      findings: { critical: number; high: number; medium: number; low: number; info: number; total: number };
      bonuses: typeof ALL_BONUSES | undefined;
    }> = [
      {
        name: 'a spotless fully-bonused scan that really did read the repo (1000)',
        entries: [measured('semgrep', 633), measured('trivy', 41), measured('gitleaks', 633), inventory(633)],
        findings: CLEAN,
        bonuses: ALL_BONUSES,
      },
      {
        name: 'a passing scan where ONE analyzer read nothing and the others read the repo',
        // The per-analyzer reading of the BRD row would re-score this one. The
        // collective rule deliberately does not: this scan measured >= 1 file.
        entries: [measured('semgrep', 633), measured('llm-vuln-scan', 0), inventory(633)],
        findings: CLEAN,
        bonuses: ALL_BONUSES,
      },
      {
        name: 'a scan with findings and a deep coverage gap (the 771 self-scan, capped at 600)',
        entries: [
          { scanner: 'llm-vuln-scan', success: false, skipped: false, error: 'ANTHROPIC_API_KEY not configured' },
          skipped('zap', 'no_target_url'),
          skipped('mutmut', 'no_python_project'),
          measured('trivy', 41),
          measured('gitleaks', 633),
          inventory(633),
        ],
        findings: { critical: 0, high: 8, medium: 79, low: 24, info: 20, total: 131 },
        bonuses: undefined,
      },
      {
        name: 'a mid-band scan with open criticals',
        entries: [measured('bandit', 120), measured('semgrep', 633), inventory(633)],
        findings: { critical: 2, high: 3, medium: 10, low: 5, info: 2, total: 22 },
        bonuses: ALL_BONUSES,
      },
      {
        name: 'a single analyzer that measured exactly ONE file — the boundary',
        entries: [measured('semgrep', 1), inventory(633)],
        findings: CLEAN,
        bonuses: ALL_BONUSES,
      },
    ];

    for (const fixture of FIXTURES) {
      it(`R5: ${fixture.name} — identical score before and after`, () => {
        const before = calculateQualityScore(
          fixture.findings, fixture.bonuses, withoutEvidence(fixture.entries) as never
        );
        const after = calculateQualityScore(fixture.findings, fixture.bonuses, fixture.entries as never);

        expect(after.score).toBe(before.score);
        expect(after.qualityLevel).toBe(before.qualityLevel);
        expect(after.coverage.ceiling).toBe(before.coverage.ceiling);
        expect(after.coverage.ceilingApplied).toBe(before.coverage.ceilingApplied);
        expect(after.coverage.gapCount).toBe(before.coverage.gapCount);
        // The vintage marker (Q11 clause 2) is the ONE legitimate difference, and
        // it is asserted rather than relaxed away. `withoutEvidence` strips every
        // provenance marker, so the "before" input is literally a
        // pre-coverage-machinery row — and the whole point of clause 2 is that such
        // a row now SAYS so instead of being inferred from a missing key. Nothing
        // else moves: score, level, ceiling, ceilingApplied and gapCount above are
        // still exact equalities, which is the blast-radius claim this arm makes.
        expect(before.coverage.explanation).toBe(`${after.coverage.explanation} ${VINTAGE_MARKER}`);
        expect(after.coverage.explanation).not.toContain('VINTAGE');
        expect(after.coverage.zeroCoverage).toBe(false);
      });
    }

    it('R6: the 1000-point scan is still reachable when the analyzers really read the repo', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        measured('semgrep', 633), measured('trivy', 41), inventory(633),
      ]);
      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
      expect(result.coverage.zeroCoverage).toBe(false);
    });
  });

  describe('ABSENT IS NOT ZERO: the not-measured case is untouched (NFR-SB-C005)', () => {
    it('R7: analyzers that reported no count at all do NOT hard-fail', () => {
      // The overwhelming majority of rows. "We do not know how much it read" is
      // not "it read nothing", and reading it as zero would fail every scan
      // written before REQ-SB-067 landed.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unmeasured('semgrep'), unmeasured('trivy'), inventory(633),
      ]);
      expect(result.score).toBe(1000);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.coverage.gaps).toEqual([]);
    });

    it('R8: a count with NO provenance marker is not a measurement, in either direction', () => {
      // A pre-REQ-SB-067 row storing 633 is not proof of coverage...
      const inflated = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unprovenanced('llm-vuln-scan', 633), inventory(633),
      ]);
      expect(inflated.coverage.zeroCoverage).toBe(false);

      // ...and an unmarked 0 is not proof of its absence. Fail-open here is
      // deliberate: the marker is what distinguishes a measurement from an
      // artefact, and a hard FAIL may only be raised on a real measurement.
      const deflated = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unprovenanced('llm-vuln-scan', 0), inventory(633),
      ]);
      expect(deflated.coverage.zeroCoverage).toBe(false);
      expect(deflated.score).toBe(1000);
    });

    // -----------------------------------------------------------------------
    // Q11 CLAUSE 2 — the marker. Clause 1 (arms R7/R8 above) is only half the
    // ruling: it stops the retroactive re-score, but it left the pre-SEC-074
    // case signalled ONLY by the absence of `evidence.coverageSource`. Inferring
    // the whole distinction from a missing key is what the ruling forbids.
    // -----------------------------------------------------------------------

    it('R7b: a pre-SEC-074 row SAYS so, and still scores un-clamped (Q11 clause 2)', () => {
      // The read-path shape of a scan written before the coverage machinery:
      // `toCoverageEntries` strips the `_file_inventory` row from every scan, and
      // this row predates migration 026, so `persisted` is the ABSENT assessment.
      // That pairing is exactly what `scans.controller.ts` hands the scorer.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, {
        entries: [unmeasured('semgrep'), unmeasured('trivy')],
        persisted: [null],
      });

      // Clause 1 must not regress. Absence is still not zero; nothing clamps.
      expect(result.score).toBe(1000);
      expect(result.qualityLevel).toBe('excellent');
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.coverage.ceiling).toBeNull();
      expect(result.coverage.ceilingApplied).toBe(false);
      expect(result.coverage.gaps).toEqual([]);

      // Clause 2. Stated, not inferred.
      expect(result.coverage.explanation).toContain(VINTAGE_MARKER);
    });

    it('R7c: the marker rides the CEILINGED branch too, not just "Full coverage"', () => {
      // The branch that actually reaches a reader: `generate-scan-pdf.ts` renders
      // `explanation` verbatim when `gapCount > 0`. A marker that only existed on
      // the gap-free branch would be invisible on every scan with a real gap.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, {
        entries: [unmeasured('trivy'), skipped('semgrep', 'binary_not_found')],
        persisted: [null],
      });

      expect(result.coverage.ceiling).toBe(600);  // deep-tier gap, unchanged
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.coverage.explanation).toContain(VINTAGE_MARKER);
    });

    it('R8b: an unprovenanced count is vintage in BOTH directions', () => {
      // R8's inflated/deflated pair, read back the way a pre-REQ-SB-067 row
      // actually sits in the database: a bare `filesAnalyzed` with no provenance
      // and no inventory row. Neither 633 nor 0 was ever a measurement, and the
      // served text now says which fact is missing.
      for (const files of [633, 0]) {
        const result = calculateQualityScore(CLEAN, ALL_BONUSES, {
          entries: [unprovenanced('llm-vuln-scan', files)],
          persisted: [null],
        });
        expect(result.coverage.zeroCoverage, `${files}`).toBe(false);
        expect(result.score, `${files}`).toBe(1000);
        expect(result.coverage.explanation, `${files}`).toContain(VINTAGE_MARKER);
      }
    });

    it('R8c: a MODERN scan with real coverage carries NO vintage marker', () => {
      // The negative arm. Without it the marker could be emitted unconditionally
      // and every arm above would still pass.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, {
        entries: [measured('semgrep', 633), measured('trivy', 41), inventory(633)],
        persisted: [null],
      });

      expect(result.score).toBe(1000);
      expect(result.coverage.explanation).toContain('Full coverage');
      expect(result.coverage.explanation).not.toContain('VINTAGE');
      expect(result.coverage.explanation).not.toContain('vintage');
    });

    it('R8d: a modern scan whose analyzers reported NO count is not vintage either', () => {
      // R7's own fixture, re-read for the other half of the distinction. The
      // `_file_inventory` row is stamped `coverageSource: 'scanner'` by the
      // pipeline, so the machinery demonstrably RAN on this scan — its analyzers
      // simply measured nothing. That is not the same fact as pre-dating it, and
      // keying the marker on "nothing was measured" would conflate the two.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unmeasured('semgrep'), unmeasured('trivy'), inventory(633),
      ]);

      expect(result.score).toBe(1000);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.coverage.explanation).not.toContain('VINTAGE');
    });

    it('R9: a SKIPPED analyzer keeps its existing tier ceiling, not the 0-of-N fail', () => {
      // Skips are already priced by REQ-SB-SEC-071. A skip carrying a stray
      // `filesAnalyzed: 0` must not be upgraded into a hard fail by this rule.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        { ...skipped('llm-vuln-scan', 'no_llm_api_key'), evidence: { filesAnalyzed: 0, coverageSource: 'scanner' } },
        measured('semgrep', 633),
        inventory(633),
      ]);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.score).toBe(600); // deep-tier gap ceiling, exactly as before
    });

    it('R10: an implausible or non-integer count is not a measurement and cannot fail the scan', () => {
      for (const files of [3.7, -1, Number.MAX_SAFE_INTEGER, 50_001]) {
        const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
          { scanner: 'semgrep', success: true, skipped: false, evidence: { filesAnalyzed: files, coverageSource: 'scanner' } },
          measured('llm-vuln-scan', 0),
          inventory(633),
        ]);
        // llm-vuln-scan measured 0 and semgrep measured nothing readable, so the
        // scan's only real measurement is 0 — it fails, on the analyzer that
        // actually measured, never on the implausible one.
        expect(result.coverage.gaps.map((g) => g.scanner), `${files}`).toEqual(['llm-vuln-scan']);
      }
    });
  });

  describe('C1: the rule\'s NUMERATOR must be a count of files READ', () => {
    // CISO review 2026-08-15, C1. `evidence.filesAnalyzed` has no enforced semantics
    // across the ~50 scanners that populate it, and two of them emitted a measured 0
    // as evidence of EXCELLENCE:
    //   vale.ts   — `filesAnalyzed: filesWithIssues.length`  (files WITH ISSUES; clean prose => 0)
    //   pitest.ts — `filesAnalyzed: survivedByClass.size`    (classes with SURVIVING mutants; perfect score => 0)
    // `applyFileInventoryCounts` then stamps that 0 with `coverageSource: 'scanner'`,
    // so REQ-SB-061 read a perfect result as an analyzer that read nothing. Both now
    // report NO count — absent is not measured, which is a different fact from zero
    // (NFR-SB-C005) and the only one either tool can actually support.
    //
    // Asserted against the SOURCE because the alternative is executing two external
    // toolchains to observe one field. The precedent is `coverage-state.test.ts`,
    // which likewise asserts a non-derivation statically.
    /**
     * The scanner's source with `//` comment lines removed.
     *
     * Necessary, not fastidious: the fix in both files is documented by QUOTING the
     * expression that was removed, so a naive source match finds the very string it
     * is asserting the absence of and the arm can never go green. Only executable
     * lines are searched.
     */
    const readScanner = (name: string) =>
      readFileSync(new URL(`../scanners/${name}.ts`, import.meta.url), 'utf8')
        .split('\n')
        .filter((line) => !line.trim().startsWith('//') && !line.trim().startsWith('*'))
        .join('\n');

    it('C1a: vale does not report a file count derived from files WITH ISSUES', () => {
      const src = readScanner('vale');
      expect(src).toContain('filesWithIssues');
      expect(src).not.toMatch(/filesAnalyzed:\s*filesWithIssues\.length/);
    });

    it('C1b: pitest does not report a file count derived from SURVIVING mutants', () => {
      const src = readScanner('pitest');
      expect(src).toContain('survivedByClass');
      expect(src).not.toMatch(/filesAnalyzed:\s*survivedByClass\.size/);
    });

    it('C1c: such a scanner, reporting no count, cannot vote for the hard FAIL', () => {
      // The behavioural half. An analyzer that reports NO count is not measured, so
      // it is skipped by the numerator entirely — it can neither cause the verdict
      // nor suppress it.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        unmeasured('vale'), unmeasured('pitest'), measured('semgrep', 633), inventory(633),
      ]);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.score).toBe(1000);
    });
  });

  describe('0-of-0 is not 0-of-N: an empty target does not hard-fail', () => {
    it('R11: every analyzer truthfully measuring 0 on a target with no files does not fire', () => {
      // `applyFileInventoryCounts` bounds a count by the target's own inventory,
      // so on an empty target a truthful 0 is the ONLY count an analyzer can
      // report. That is not a coverage hole, and the rule requires filesPresent > 0.
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        measured('semgrep', 0), measured('gitleaks', 0), inventory(0),
      ]);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.score).toBe(1000);
    });

    it('R12: the same analyzers on a NON-empty target do fire', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, [
        measured('semgrep', 0), measured('gitleaks', 0), inventory(1),
      ]);
      expect(result.coverage.zeroCoverage).toBe(true);
      expect(result.score).toBe(600);
      expect(result.qualityLevel).toBe('unknown');
    });
  });

  describe('the not-evaluated sentinel is not a measurement of zero', () => {
    it('R13: an explicitly coverage-blind caller is unaffected', () => {
      const result = calculateQualityScore(
        CLEAN, ALL_BONUSES, coverageNotEvaluated('unit test: sentinel')
      );
      expect(result.coverage.evaluated).toBe(false);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.score).toBe(1000);
    });

    it('R14: an EMPTY entry list keeps its existing maximal-gap ceiling of 600', () => {
      const result = calculateQualityScore(CLEAN, ALL_BONUSES, []);
      expect(result.coverage.zeroCoverage).toBe(false);
      expect(result.score).toBe(600);
    });
  });
});
