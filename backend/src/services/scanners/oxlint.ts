import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { writeFileSync } from 'fs';
import { join } from 'path';
import { removeScanTempDir, scanTempDir } from './report-files.js';
import { repoCodeAllowed } from './repo-code.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
const logger = createLogger('scanner-oxlint');

const SCAN_TARGET = '/scan-target';
/** The most diagnostics that become findings. */
export const OXLINT_MAX_FINDINGS = 200;
/**
 * The extensions oxlint lints (oxlint 1.78, measured: .js .mjs .cjs .mts .cts
 * and the script of a .vue file are linted from `oxlint .`). It lints
 * node_modules/, dist/, build/, .next/ and hidden directories too; it leaves
 * out what .gitignore names, with or without a .git.
 */
const OXLINT_EXTENSIONS = ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro'];
/** The names of an oxlint configuration file. */
const OXLINT_CONFIG_NAMES = new Set(['.oxlintrc.json', 'oxlintrc.json', '.oxlintrc.jsonc', 'oxlint.config.ts']);

interface OxlintDiagnostic {
  ruleId?: string;
  /** oxlint 1.x names the rule here, e.g. `eslint(no-debugger)`. */
  code?: string;
  severity: string;
  message: string;
  causes?: string[];
  labels?: Array<{ span: { offset: number; length: number }; sourceText?: string }>;
  url?: string;
  filename?: string;
  line?: number;
  column?: number;
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/** The rule a diagnostic names: `ruleId` (older output) or `code` (oxlint 1.x). */
function ruleOf(d: OxlintDiagnostic): string | undefined {
  return nonEmpty(d.ruleId) ? d.ruleId : nonEmpty(d.code) ? d.code : undefined;
}

/**
 * A diagnostic is a finding only when oxlint named the rule AND said what is
 * wrong. A `{}` used to become "oxlint: undefined" under rule OXLINT-UNKNOWN.
 * Exported for the adapter test.
 */
export function isRealOxlintDiagnostic(d: unknown): d is OxlintDiagnostic {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  const e = d as OxlintDiagnostic;
  return ruleOf(e) !== undefined && nonEmpty(e.message);
}

function mapSeverity(s: string): Severity {
  if (s === 'error') return 'high';
  if (s === 'warning') return 'medium';
  return 'low';
}

/**
 * How many rules oxlint has (`oxlint --rules` ends with "Total: N", oxlint
 * 1.78), or null when it does not say. With the run's own config arguments:
 * the chokepoint refuses an oxlint start without them.
 */
async function oxlintRuleCount(configArgs: readonly string[]): Promise<number | null> {
  const { stdout } = await execArgvTolerant('oxlint', 'oxlint', [...configArgs, '--rules'], { cwd: SCAN_TARGET, maxBuffer: 5 * 1024 * 1024, timeout: 30000 });
  const m = stdout.match(/^Total:\s*(\d+)\s*$/m);
  return m ? Number(m[1]) : null;
}

/** The rules oxlint's default set leaves out: its report's `number_of_rules` against `oxlint --rules`. */
function defaultRuleSet(rulesRun: number | undefined, rulesTotal: number | null): LeftOutByDefault {
  const rule = {
    rule: 'oxlint.default-rule-set',
    what: rulesRun !== undefined && rulesTotal !== null
      ? `oxlint rules that did not run: it ran ${rulesRun} of the ${rulesTotal} rules it has (its default set: the correctness category).`
      : 'oxlint rules outside its default set (the correctness category). Not counted: oxlint did not say how many rules it ran or has.',
    why: 'oxlint\'s default set is its correctness rules; the other categories (suspicious, pedantic, perf, style, ...) are opt-in.',
    source: 'the tool\'s own default: oxlint default rule set (`oxlint --rules`: "Default"), with the empty configuration the adapter passes',
  };
  return rulesRun !== undefined && rulesTotal !== null
    ? leftOutCounted(rule, Math.max(0, rulesTotal - rulesRun), 'rules')
    : leftOutUncounted(rule, 'rules');
}

/**
 * The JSON report in oxlint's stdout. When it lints no file, oxlint 1.78 prints a sentence BEFORE
 * the report. Measured 2026-11-16 in the scanner image on bulletproof-conductor-kernel, whose one
 * JS file its own .oxlintrc.json ignores (`oxlint --format json .`, exit 0):
 *   No files found to lint. Please check your paths and ignore patterns.
 *   { "diagnostics": [],
 *     "number_of_files": 0, ...
 * JSON.parse failed on the first line, so the scan recorded "oxlint output is not a JSON report
 * with a diagnostics list" instead of the adapter's own `number_of_files: 0` result. Only that
 * sentence is set aside; any other text before the report still fails to parse.
 */
export function oxlintReportText(stdout: string): string {
  return stdout.trim().replace(/^No files found to lint\.[^\n]*\n/, '').trim();
}

export async function runOxlint(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there JS/TS source oxlint would lint? From the one file walk, at
    // any depth (the old `find -maxdepth 4` missed a project whose source sits
    // deeper: measured, a lone a/b/c/d/deep.js gave `no_matching_files` while
    // `oxlint .` lints it, and a failed `find` read as "no files").
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'oxlint', success: false, findings: [], duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has JS/TS source is unknown. oxlint was NOT run.',
      };
    }
    const rel = (p: string) => p.replace(`${SCAN_TARGET}/`, '');
    const listed = listing.paths.map(rel);
    const sources = listed.filter((p) => OXLINT_EXTENSIONS.some((e) => p.toLowerCase().endsWith(e)));
    // A truncated walk that shows no source file proves nothing: oxlint then decides.
    if (sources.length === 0 && listing.status === 'ok') {
      return { scanner: 'oxlint', success: true, skipped: true, findings: [], duration: Date.now() - startTime, rawOutput: 'No JS/TS files found', skipReason: 'no_matching_files', skipHint: 'No .js/.ts (or .mjs/.cjs/.jsx/.tsx/.vue/.svelte/.astro) files found — Oxlint requires a JavaScript/TypeScript project' };
    }

    // A .oxlintrc.json in the repository can name JS plugins, which oxlint
    // loads and runs (measured, oxlint 1.78: a plugin named there wrote a
    // file). Without the repo-code opt-in, oxlint gets an empty config of this
    // run's own and loads no config from the tree (`--disable-nested-config`).
    let configDir: string | null = null;
    let configArgs: string[] = [];
    if (!repoCodeAllowed()) {
      configDir = scanTempDir('oxlint');
      const configPath = join(configDir, 'oxlintrc.json');
      // `wx`: the file is new, in a directory only this run can write.
      writeFileSync(configPath, '{}\n', { flag: 'wx', mode: 0o600 });
      configArgs = ['-c', configPath, '--disable-nested-config'];
    }
    let stdout: string;
    // How many rules oxlint has, to count the ones its default set leaves out.
    // Only without the opt-in: with it the repository's configuration chooses.
    let rulesTotal: number | null = null;
    try {
      ({ stdout } = await execArgvTolerant('oxlint', 'oxlint', [...configArgs, '--format', 'json', '.'],
        { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: 60000 }));
      if (configDir !== null) rulesTotal = await oxlintRuleCount(configArgs);
    } finally {
      removeScanTempDir(configDir);
    }

    // `oxlint --format json` always prints a report object, even for a clean
    // tree (`{ "diagnostics": [], "number_of_files": 1, ... }`, oxlint in the
    // scanner image). No output means oxlint did not run.
    if (!stdout.trim()) {
      return {
        scanner: 'oxlint', success: false, findings: [], duration: Date.now() - startTime,
        error: 'oxlint printed no report, so the JS/TS files were NOT linted (it prints a JSON report even when clean)',
      };
    }

    let diagnostics: OxlintDiagnostic[] | null;
    let filesLinted: number | undefined;
    let rulesRun: number | undefined;
    try {
      const parsed = JSON.parse(oxlintReportText(stdout));
      diagnostics = Array.isArray(parsed) ? parsed
        : Array.isArray(parsed?.diagnostics) ? parsed.diagnostics
        : Array.isArray(parsed?.results) ? parsed.results
        : null;
      if (parsed && !Array.isArray(parsed) && typeof parsed.number_of_files === 'number') filesLinted = parsed.number_of_files;
      if (parsed && !Array.isArray(parsed) && typeof parsed.number_of_rules === 'number') rulesRun = parsed.number_of_rules;
    } catch {
      const lines = stdout.trim().split('\n').filter(Boolean).map(line => {
        try { return JSON.parse(line); } catch { return null; }
      }).filter(Boolean) as OxlintDiagnostic[];
      diagnostics = lines.length > 0 ? lines : null;
    }

    // Not a report: a parse failure is not a clean lint.
    if (diagnostics === null) {
      return {
        scanner: 'oxlint', success: false, findings: [], duration: Date.now() - startTime,
        error: 'oxlint output is not a JSON report with a diagnostics list, so the result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    if (filesLinted === 0) {
      return {
        scanner: 'oxlint', success: true, skipped: true, skipReason: 'analysis_incomplete',
        skipHint: 'oxlint reported number_of_files: 0, so no JS/TS file was linted (all of them ignored or excluded).',
        findings: [], duration: Date.now() - startTime, rawOutput: stdout.slice(0, 5000),
      };
    }

    const real = diagnostics.filter(isRealOxlintDiagnostic);
    if (diagnostics.length > 0 && real.length === 0) {
      return {
        scanner: 'oxlint', success: false, findings: [], duration: Date.now() - startTime,
        error: `oxlint output had ${diagnostics.length} entr(ies) but none named a rule and a message, so the result cannot be read`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    for (const diag of real.slice(0, OXLINT_MAX_FINDINGS)) {
      const cleanPath = (diag.filename || '').replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
      const rule = ruleOf(diag) as string;
      findings.push({
        ruleId: `OXLINT-${rule}`,
        severity: mapSeverity(diag.severity),
        title: `${rule}: ${diag.message}`,
        description: diag.message + (diag.causes?.length ? '\n\n' + diag.causes.join('\n') : ''),
        filePath: cleanPath || null, lineNumber: diag.line || null, columnNumber: diag.column || null,
        codeSnippet: diag.labels?.[0]?.sourceText || null,
        cweId: null, owaspCategory: null, fixAvailable: false, fixDescription: null,
        metadata: { ruleId: rule, url: diag.url },
      });
    }

    // What this run left out, measured where oxlint says it.
    const listingCut = listing.status === 'truncated' ? ' The file listing was cut at its limit, so this is a lower bound.' : '';
    const leftOut = leftOutList(
      leftOutByCap({
        rule: 'oxlint.result-cap',
        what: `oxlint diagnostics past the first ${OXLINT_MAX_FINDINGS}: oxlint reported ${real.length}, the first ${OXLINT_MAX_FINDINGS} became findings.`,
        why: 'Bounds the findings one linter adds to a scan.',
        source: `the adapter: OXLINT_MAX_FINDINGS (${OXLINT_MAX_FINDINGS}) in backend/src/services/scanners/oxlint.ts`,
      }, real.length, findings.length),
      // Without the opt-in the run's own empty config replaces the repository's.
      configDir !== null
        ? leftOutFiles({
            rule: 'oxlint.repo-config-not-loaded',
            what: `The repository's own oxlint configuration files (${[...OXLINT_CONFIG_NAMES].join(', ')}), with the rules, plugins and ignore patterns they set, are not loaded: oxlint runs with an empty configuration of this run's own.${listingCut}`,
            countKind: listing.status === 'truncated' ? 'lower-bound' : undefined,
            why: 'An oxlint configuration can name JS plugins, which oxlint loads and runs; without the operator opt-in to run repository code, none is loaded.',
            source: 'the adapter: `-c <empty oxlintrc.json> --disable-nested-config` unless CODEHARDENER_RUN_REPO_CODE=1',
          }, listed, (p) => OXLINT_CONFIG_NAMES.has(p.split('/').pop() as string))
        : null,
      configDir !== null ? defaultRuleSet(rulesRun, rulesTotal) : null,
      leftOutUncounted({
        rule: 'oxlint.gitignore',
        what: 'JS/TS files named by .gitignore (oxlint leaves them out, with or without a .git) or by an .eslintignore. Not counted: oxlint reports how many files it linted, not which.',
        why: 'Ignored files are not part of the repository\'s source.',
        source: 'the tool\'s own default: oxlint reads .gitignore and .eslintignore',
      }, 'files'),
    );

    logger.info({ findingsCount: findings.length }, 'Oxlint scan completed');
    return {
      scanner: 'oxlint', success: true, findings, duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut,
        // Measured (oxlint 1.78, `oxlint --rules --format json`): the default set
        // is the correctness category and two other rules; the performance and
        // suspicious categories it used to claim are not in it.
        checksPerformed: configDir !== null
          ? ['JavaScript/TypeScript linting', 'Code correctness checks (oxlint default rule set)']
          : ['JavaScript/TypeScript linting', 'The rules the repository\'s oxlint configuration selects'],
        scanScope: 'JS/TS source files',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Oxlint scan failed');
    return { scanner: 'oxlint', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
