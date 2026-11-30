import { existsSync, readFileSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgv } from './argv-exec.js';
import { reported, noReport, toolDidNotRun } from './tool-did-not-run.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-pmd');

interface PMDViolation {
  beginline: number;
  begincolumn: number;
  endline: number;
  endcolumn: number;
  description: string;
  rule: string;
  ruleset: string;
  priority: number;
  externalInfoUrl: string;
}

interface PMDFile {
  filename: string;
  violations: PMDViolation[];
}

interface PMDResult {
  formatVersion: number;
  pmdVersion: string;
  timestamp: string;
  files: PMDFile[];
  /** With --show-suppressed: the violations a `// NOPMD` comment or `@SuppressWarnings("PMD...")` switched off. */
  suppressedViolations?: PMDFile[];
  processingErrors?: any[];
}

const SCAN_TARGET = '/scan-target';
const SHIPPED_RULESET = '/configs/pmd-ruleset.xml';
/** The files the rulesets here analyse: Java and ECMAScript. */
const PMD_SOURCE = /\.(?:java|js)$/;

/**
 * The `<exclude-pattern>`s of a PMD ruleset: regexes PMD matches against a file's whole absolute path.
 * Measured 2026-11-15, PMD 7.28.0 in the scanner image, A.java in 12 directories with the shipped
 * ruleset: analysed in src/, src/testing/, a/b/c/d/e/f/; not in test/, sub/test/, tests/, spec/,
 * target/, generated/, build/, vendor/. With the fallback categories (no ruleset file): all 12.
 */
export function pmdExcludePatterns(xml: string): RegExp[] {
  const out: RegExp[] = [];
  for (const m of xml.matchAll(/<exclude-pattern>([^<]+)<\/exclude-pattern>/g)) {
    try { out.push(new RegExp(`^(?:${m[1].trim()})$`)); } catch { /* not a pattern JavaScript reads: not counted */ }
  }
  return out;
}

/** The rule names a PMD ruleset excludes (`<exclude name="..."/>` inside a category reference). */
export function pmdExcludedRules(xml: string): string[] {
  return [...xml.matchAll(/<exclude\s+name="([^"]+)"\s*\/>/g)].map((m) => m[1]);
}

/** The excluded names PMD said matched no rule (stderr: `Exclude pattern 'X' did not match any rule`). */
export function pmdUnmatchedExcludes(stderr: string): Set<string> {
  return new Set([...stderr.matchAll(/Exclude pattern '([^']+)' did not match any rule/g)].map((m) => m[1]));
}

/**
 * Violations below the priority the adapter used to ask for (`--minimum-priority 3`). PMD now reports
 * every priority and the adapter marks 4 and 5, so the open findings are the same and the rest are
 * in the scan's dismissed findings.
 */
const BELOW_FLOOR = {
  rule: 'pmd.minimum-priority',
  why: 'priority 4 and 5 rules are style and minor best-practice checks, not security or error-prone ones',
  source: 'the adapter: violations below priority 3 (PMD --minimum-priority 3) are reported dismissed',
};
const SUPPRESSED = {
  rule: 'pmd.suppressed',
  why: 'the repository\'s author switched the rule off with a `// NOPMD` comment or a `@SuppressWarnings("PMD...")` annotation',
  source: 'PMD\'s own default: NOPMD comments and @SuppressWarnings are honoured (reported with --show-suppressed)',
};

function mapSeverity(priority: number): Severity {
  // PMD priority: 1 = highest, 5 = lowest
  if (priority === 1) return 'critical';
  if (priority === 2) return 'high';
  if (priority === 3) return 'medium';
  if (priority === 4) return 'low';
  return 'info';
}

export async function runPMD(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there Java PMD would analyse? From the one file walk, at any depth (the old
    // `find -maxdepth 4` missed deeper packages: a/b/c/d/e/f/A.java), leaving out what the ruleset's
    // exclude-patterns leave out. The walk keeps the files git tracks under build/ and node_modules/.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'pmd',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Java source is unknown. PMD was NOT run.',
      };
    }
    const shipped = existsSync(SHIPPED_RULESET);
    const rulesetXml = (() => { try { return shipped ? readFileSync(SHIPPED_RULESET, 'utf8') : null; } catch { return null; } })();
    const excludePatterns = rulesetXml !== null ? pmdExcludePatterns(rulesetXml) : [];
    const excluded = (abs: string) => excludePatterns.some((re) => re.test(abs));
    const javaAll = listing.paths.filter((p) => p.endsWith('.java'));
    const javaFiles = javaAll.filter((p) => !excluded(p));
    // A truncated walk that shows no Java file proves nothing: PMD then decides.
    if (javaFiles.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'pmd',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: javaAll.length > 0
          ? `The only .java files (${javaAll.length}) match the exclude-patterns of ${SHIPPED_RULESET} (test/, tests/, spec/, build/, target/, generated/, vendor/, ...), so there is no Java of this project for PMD to analyse`
          : 'No .java files found — PMD requires a Java project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Java files found in project',
      };
    }

    // Run PMD with security-focused rulesets. `--minimum-priority 5`: every violation is reported and
    // those below priority 3 are marked (BELOW_FLOOR); `--show-suppressed` lists what NOPMD comments
    // and @SuppressWarnings switched off. Measured 2026-11-15, PMD 7.28.0: a `// NOPMD` line and a
    // `@SuppressWarnings("PMD")` class -> 0 suppressed entries without the flag, 2 with it (4
    // violations each), and the reported violations the same either way.
    const ruleset = shipped
      ? SHIPPED_RULESET
      : 'category/java/security.xml,category/java/errorprone.xml,category/java/bestpractices.xml,category/ecmascript/errorprone.xml,category/ecmascript/bestpractices.xml';
    // PMD always prints its JSON report (`formatVersion`, `files`), also when nothing is found
    // (measured 2026-11-15, PMD 7.28.0 in the scanner image: a clean class -> exit 0, 193 bytes). No
    // report means PMD did not run; it was reported as a clean scan.
    const run = await reported(execArgv('pmd', 'pmd',
      ['check', '-d', SCAN_TARGET, '-R', ruleset, '-f', 'json', '--minimum-priority', '5', '--show-suppressed'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS },
    ));
    if (noReport(run)) {
      return toolDidNotRun('pmd', startTime, run, {
        tool: 'PMD', notChecked: 'the Java and JavaScript source was', printsWhenClean: 'a JSON report with an empty `files` list',
      });
    }
    const { stdout, stderr } = run;

    const toFinding = (file: PMDFile, violation: PMDViolation): NormalizedFinding => ({
      ruleId: violation.rule,
      severity: mapSeverity(violation.priority),
      title: `PMD: ${violation.rule}`,
      description: violation.description,
      filePath: file.filename.replace('/scan-target/', ''),
      lineNumber: violation.beginline,
      columnNumber: violation.begincolumn,
      codeSnippet: null,
      cweId: getPMDCWE(violation.rule),
      owaspCategory: getOWASPCategory(violation.ruleset),
      fixAvailable: true,
      fixDescription: `Review: ${violation.externalInfoUrl}`,
      metadata: {
        ruleset: violation.ruleset,
        endLine: violation.endline,
        endColumn: violation.endcolumn,
        priority: violation.priority,
      },
    });
    const belowFloor: string[] = [];
    const suppressed: string[] = [];
    if (stdout.trim()) {
      const result: PMDResult = JSON.parse(stdout);
      for (const file of result.files || []) {
        for (const violation of file.violations || []) {
          if (violation.priority >= 4) {
            findings.push(withDefaultExclusion(toFinding(file, violation), BELOW_FLOOR));
            belowFloor.push(file.filename.replace(`${SCAN_TARGET}/`, ''));
          } else {
            findings.push(toFinding(file, violation));
          }
        }
      }
      for (const file of result.suppressedViolations || []) {
        for (const violation of file.violations || []) {
          findings.push(withDefaultExclusion(toFinding(file, violation), SUPPRESSED));
          suppressed.push(file.filename.replace(`${SCAN_TARGET}/`, ''));
        }
      }
    }

    logger.info({ findingsCount: findings.length }, 'PMD scan completed');

    // PMD lists files it could not process (e.g. ParseException) in
    // `processingErrors`; those were not analysed.
    let pmdErrors: Array<{ filename?: string; message?: string }> = [];
    try {
      const parsed = stdout.trim() ? JSON.parse(stdout) : {};
      pmdErrors = Array.isArray(parsed.processingErrors) ? parsed.processingErrors : [];
    } catch { pmdErrors = []; }
    const incomplete = analysisIncomplete('PMD', pmdErrors.length, 'file(s) it could not process',
      pmdErrors[0] ? `${String(pmdErrors[0].filename ?? '').replace('/scan-target/', '')}: ${String(pmdErrors[0].message ?? '').split('\n')[0]}` : null);

    const files = listing.paths.filter((p) => PMD_SOURCE.test(p));
    const excludedRules = rulesetXml !== null ? pmdExcludedRules(rulesetXml) : [];
    const unmatched = pmdUnmatchedExcludes(stderr);
    const rulesOff = excludedRules.filter((r) => !unmatched.has(r));
    const leftOut = leftOutList(
      rulesetXml !== null ? leftOutFiles({
        rule: 'pmd.exclude-patterns',
        what: `Java and JavaScript files whose path matches the ruleset's exclude-patterns (${excludePatterns.map((r) => r.source.slice(4, -2)).join(' ')}) are not analysed. Counted in the scan's file listing, which shows only the files git tracks under dist/, build/ and the other build directories, so the count is a lower bound for those; files under node_modules/, vendor/ and the other dependency directories are NOT counted: the listing never enters them`
          + (listing.status === 'truncated' ? '; the listing was also cut at its limit' : ''),
        countKind: 'partial',
        why: 'tests, specs, build output, vendored and generated code are not the project\'s own production source',
        source: 'scanner-configs/pmd-ruleset.xml <exclude-pattern>',
      }, files.map((p) => p.replace(`${SCAN_TARGET}/`, '')), (rel) => excluded(`${SCAN_TARGET}/${rel}`)) : shipped ? leftOutUncounted({
        rule: 'pmd.exclude-patterns',
        what: `files matching the exclude-patterns of ${SHIPPED_RULESET} are not analysed; not counted: the ruleset could not be read`,
        why: 'tests, specs, build output, vendored and generated code are not the project\'s own production source',
        source: 'scanner-configs/pmd-ruleset.xml <exclude-pattern>',
      }, 'files') : null,
      rulesetXml !== null ? leftOutCounted({
        rule: 'pmd.excluded-rules',
        what: 'rules of the referenced categories that the ruleset switches off (`<exclude name>`), so none of their violations is reported; the count is of the rules'
          + (unmatched.size ? ` (${[...unmatched].sort().join(', ')} are also excluded there but PMD said they match no rule, so they switch nothing off)` : ''),
        why: 'they report style or serialization concerns, or test-assertion habits, not security issues',
        source: 'scanner-configs/pmd-ruleset.xml <exclude name>',
      }, rulesOff.length, 'rules', rulesOff) : null,
      leftOutCounted({ ...BELOW_FLOOR, what: 'violations of priority 4 and 5: reported in this scan\'s dismissed findings, marked with this rule' }, belowFloor.length, 'findings', belowFloor),
      leftOutCounted({ ...SUPPRESSED, what: 'violations a `// NOPMD` comment or `@SuppressWarnings("PMD...")` switched off: reported in this scan\'s dismissed findings, marked with this rule' }, suppressed.length, 'findings', suppressed),
    );

    return {
      scanner: 'pmd',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      ...(leftOut ? { evidence: { leftOut } } : {}),
    };
  } catch (error) {
    logger.error({ error }, 'PMD scan failed');
    return {
      scanner: 'pmd',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

function getPMDCWE(rule: string): string | null {
  const cweMap: Record<string, string> = {
    'HardCodedCryptoKey': 'CWE-321',
    'InsecureCryptoIv': 'CWE-329',
    'JakartaServletXSSVulnerability': 'CWE-79',
    'JspXss': 'CWE-79',
    'SqlInjection': 'CWE-89',
  };
  return cweMap[rule] || null;
}

function getOWASPCategory(ruleset: string): string | null {
  if (ruleset.includes('security')) return 'A03:2021-Injection';
  if (ruleset.includes('errorprone')) return 'A04:2021-Insecure Design';
  return null;
}
