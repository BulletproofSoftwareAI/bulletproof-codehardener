import { readFile } from 'fs/promises';
import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { withScanTempDir } from './report-files.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-scancode');

const SCAN_TARGET = '/scan-target';
const CONFIDENCE_THRESHOLD = 80;

/**
 * A copyleft match scoring below CONFIDENCE_THRESHOLD. The adapter dropped these; they are now emitted,
 * marked. Measured 2026-11-15, scancode 32.0.2 in the scanner image: "you can redistribute it under the
 * terms of the GNU Lesser General Public License version 2.1 or something like that" matched gpl-2.0 at
 * 68.18 (dropped) and lgpl-2.1-plus at 90; a cut-down GPL-2.0 notice matched gpl-2.0 at 84.38.
 */
const LOW_CONFIDENCE = {
  rule: 'scancode.confidence-threshold',
  why: `scancode's match score is below ${CONFIDENCE_THRESHOLD}, so the license text is likely a partial or incidental match`,
  source: `the adapter (scancode.ts, CONFIDENCE_THRESHOLD ${CONFIDENCE_THRESHOLD})`,
};

/**
 * What the size gate counts, as the find it replaces did: files outside node_modules/, .git/, vendor/,
 * dist/ and not *.min.js. Counted in the scan's file listing, which leaves out untracked build output
 * and every file in dependency directories, so the gate counts what find counted there.
 */
const GATE_SKIPPED_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'vendor', 'dist']);
const MAX_FILES = 1000;

// Copyleft license families that pose contamination risk. scancode 32.x names "or later" `-plus`
// (measured 2026-11-15, scancode 32.0.2: lgpl-2.1-plus, agpl-3.0-plus); those keys were missing for
// LGPL and AGPL, so such a match was taken for a permissive license and not reported.
const COPYLEFT_LICENSES: Record<string, { severity: Severity; family: string }> = {
  'gpl-2.0': { severity: 'critical', family: 'GPL' },
  'gpl-2.0-only': { severity: 'critical', family: 'GPL' },
  'gpl-2.0-or-later': { severity: 'critical', family: 'GPL' },
  'gpl-2.0-plus': { severity: 'critical', family: 'GPL' },
  'gpl-3.0': { severity: 'critical', family: 'GPL' },
  'gpl-3.0-only': { severity: 'critical', family: 'GPL' },
  'gpl-3.0-or-later': { severity: 'critical', family: 'GPL' },
  'gpl-3.0-plus': { severity: 'critical', family: 'GPL' },
  'agpl-3.0': { severity: 'critical', family: 'AGPL' },
  'agpl-3.0-only': { severity: 'critical', family: 'AGPL' },
  'agpl-3.0-or-later': { severity: 'critical', family: 'AGPL' },
  'agpl-3.0-plus': { severity: 'critical', family: 'AGPL' },
  'lgpl-2.0': { severity: 'high', family: 'LGPL' },
  'lgpl-2.0-only': { severity: 'high', family: 'LGPL' },
  'lgpl-2.0-or-later': { severity: 'high', family: 'LGPL' },
  'lgpl-2.0-plus': { severity: 'high', family: 'LGPL' },
  'lgpl-2.1': { severity: 'high', family: 'LGPL' },
  'lgpl-2.1-only': { severity: 'high', family: 'LGPL' },
  'lgpl-2.1-or-later': { severity: 'high', family: 'LGPL' },
  'lgpl-2.1-plus': { severity: 'high', family: 'LGPL' },
  'lgpl-3.0': { severity: 'high', family: 'LGPL' },
  'lgpl-3.0-only': { severity: 'high', family: 'LGPL' },
  'lgpl-3.0-or-later': { severity: 'high', family: 'LGPL' },
  'lgpl-3.0-plus': { severity: 'high', family: 'LGPL' },
  'sspl-1.0': { severity: 'critical', family: 'SSPL' },
  'eupl-1.1': { severity: 'high', family: 'EUPL' },
  'eupl-1.2': { severity: 'high', family: 'EUPL' },
  'mpl-1.0': { severity: 'medium', family: 'MPL' },
  'mpl-1.1': { severity: 'medium', family: 'MPL' },
  'cpal-1.0': { severity: 'high', family: 'CPAL' },
  'osl-3.0': { severity: 'high', family: 'OSL' },
  'cecill-2.1': { severity: 'high', family: 'CeCILL' },
};

const SEVERITY_RANK: Record<string, number> = { critical: 3, high: 2, medium: 1 };
type Copyleft = { severity: Severity; family: string };

/**
 * The copyleft obligation a license expression carries, or null when it carries none the table names.
 *
 * Operator ruling 2026-11-29 ("parse OR"): `A OR B` is compliant when either side is (the licensee picks),
 * so OR takes the LEAST restrictive side, AND the MOST restrictive, and `A WITH exception` is A (the
 * exception does not change the family). Precedence WITH > AND > OR; parentheses group. Keys are scancode's
 * (`gpl-2.0-plus`) or SPDX ids (`GPL-2.0-only`), compared lower-case. Until this change each match was
 * looked up whole, so `mit OR gpl-2.0` matched no key and `gpl-2.0 AND mit` was not reported either.
 * Returns undefined when the text does not parse; the caller then looks the text up whole, as before.
 */
export function licenseExpressionRisk(expression: string): Copyleft | null | undefined {
  const tokens = expression.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const op = (word: string): boolean => (tokens[i]?.toUpperCase() === word ? (i++, true) : false);
  const worst = (a: Copyleft | null, b: Copyleft | null): Copyleft | null =>
    !a ? b : !b ? a : SEVERITY_RANK[b.severity]! > SEVERITY_RANK[a.severity]! ? b : a;
  const least = (a: Copyleft | null, b: Copyleft | null): Copyleft | null =>
    !a || !b ? null : SEVERITY_RANK[b.severity]! < SEVERITY_RANK[a.severity]! ? b : a;
  const primary = (): Copyleft | null => {
    const t = tokens[i++];
    if (t === undefined || t === ')' || /^(AND|OR|WITH)$/i.test(t)) throw new Error('license expression');
    if (t === '(') {
      const inner = or();
      if (tokens[i++] !== ')') throw new Error('license expression');
      return inner;
    }
    return COPYLEFT_LICENSES[t.toLowerCase()] ?? null;
  };
  const withed = (): Copyleft | null => {
    const left = primary();
    if (op('WITH')) {
      const exception = tokens[i++];
      if (exception === undefined || exception === '(' || exception === ')') throw new Error('license expression');
    }
    return left;
  };
  const and = (): Copyleft | null => { let r = withed(); while (op('AND')) r = worst(r, withed()); return r; };
  const or = (): Copyleft | null => { let r = and(); while (op('OR')) r = least(r, and()); return r; };
  try {
    if (!tokens.length) return undefined;
    const risk = or();
    return i === tokens.length ? risk : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Files the snippet rule reads: source code, by extension (lower-case, without the dot).
 *
 * Operator ruling 2026-11-29 ("code only"): the rule is about copyleft CODE copied into the project. Of
 * its 68 findings in the 0.2.2 closure triage, 53 were in files that only name a licence (26 Markdown,
 * 15 JSON, 10 YAML, 2 Dockerfile.scanner): SBOMs, licence-policy tables, a vendored JSON schema's
 * examples, configuration, Dockerfile comments and saved scan reports. A match in any other file is set aside
 * as a default exclusion (stored dismissed, marked, counted), not dropped. Files with no extension
 * (`Dockerfile`, `Makefile`, extension-less scripts) are not in the list.
 */
export const SOURCE_CODE_EXTENSIONS: ReadonlySet<string> = new Set([
  'c', 'h', 'cc', 'cpp', 'cxx', 'c++', 'hh', 'hpp', 'hxx', 'm', 'mm', 'cs', 'java', 'kt', 'kts', 'scala', 'groovy',
  'go', 'rs', 'swift', 'dart', 'zig', 'nim', 'py', 'pyi', 'pyx', 'rb', 'php', 'pl', 'pm', 'lua', 'r', 'jl',
  'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts', 'vue', 'svelte', 'sh', 'bash', 'zsh', 'ksh', 'ps1',
  'sql', 'ex', 'exs', 'erl', 'hrl', 'hs', 'ml', 'mli', 'clj', 'cljs', 'f', 'f90', 'f95', 'asm', 's',
]);

/** Whether the snippet rule reads this file (see {@link SOURCE_CODE_EXTENSIONS}). */
export function isSourceCodeFile(filePath: string): boolean {
  const base = filePath.split('/').pop() ?? '';
  const dot = base.lastIndexOf('.');
  return dot > 0 && SOURCE_CODE_EXTENSIONS.has(base.slice(dot + 1).toLowerCase());
}

const NOT_SOURCE_CODE = {
  rule: 'scancode.not-source-code',
  why: 'the file is not source code (a document, SBOM, licence list, data or configuration file), so a licence named in it is not copyleft code in the project',
  source: 'the adapter (scancode.ts, SOURCE_CODE_EXTENSIONS; operator ruling 2026-11-29)',
};

interface ScancodeFile {
  path: string;
  /** `file` or `directory` (scancode 32.x lists directories too). */
  type?: string;
  /** scancode 32.x: per-file detections, each with its matches. */
  license_detections?: Array<{
    license_expression?: string;
    matches?: Array<{
      score?: number;
      start_line?: number;
      end_line?: number;
      license_expression?: string;
      license_expression_spdx?: string;
      rule_identifier?: string;
      matched_text?: string;
    }>;
  }>;
  detected_license_expression?: string | null;
  detected_license_expression_spdx?: string | null;
  scan_errors?: string[];
  /** Pre-32 output shape. */
  licenses?: Array<{
    key: string;
    spdx_license_key: string;
    score: number;
    name: string;
    category: string;
    start_line: number;
    end_line: number;
    matched_text?: string;
    matched_rule?: {
      identifier: string;
      license_expression: string;
    };
  }>;
}

interface ScancodeOutput {
  headers: Array<{
    tool_name: string;
    tool_version: string;
    options: Record<string, unknown>;
    start_timestamp: string;
    end_timestamp: string;
    errors?: string[];
    extra_data?: { files_count?: number };
  }>;
  files: ScancodeFile[];
}

/** One license match, whichever output shape it came from. */
export interface ScancodeMatch {
  key: string;
  spdx: string | null;
  name: string;
  score: number;
  category: string | null;
  startLine: number | null;
  endLine: number | null;
  matchedText: string | null;
  rule: string | null;
  /** The expression of the detection the match belongs to (scancode 32.x), or null. */
  detection: string | null;
}

/**
 * The license matches scancode reported for one file. scancode 32.x (the scanner
 * image ships 32.0.2) reports them under `license_detections[].matches[]`; the
 * adapter used to read only the pre-32 `licenses` key, so every file was skipped
 * and a GPL header read as a clean scan. Both shapes are read. Exported for the
 * adapter test.
 */
export function scancodeMatches(file: ScancodeFile): ScancodeMatch[] {
  const out: ScancodeMatch[] = [];
  for (const d of file.license_detections || []) {
    for (const m of d?.matches || []) {
      const key = m?.license_expression || d?.license_expression;
      if (!key || typeof m.score !== 'number') continue;
      const spdx = m.license_expression_spdx
        || (file.detected_license_expression === key ? file.detected_license_expression_spdx : null)
        || null;
      out.push({
        key, spdx, name: key, score: m.score, category: null,
        startLine: m.start_line ?? null, endLine: m.end_line ?? null,
        matchedText: m.matched_text ?? null, rule: m.rule_identifier ?? null,
        detection: d?.license_expression ?? null,
      });
    }
  }
  for (const l of file.licenses || []) {
    if (!l?.key || typeof l.score !== 'number') continue;
    out.push({
      key: l.key, spdx: l.spdx_license_key || null, name: l.name || l.key, score: l.score, category: l.category ?? null,
      startLine: l.start_line ?? null, endLine: l.end_line ?? null,
      matchedText: l.matched_text ?? null, rule: l.matched_rule?.identifier ?? null,
      detection: null,
    });
  }
  return out;
}

/** How many files with a scan error a hint names; the rest are counted. */
const MAX_NAMED_ERROR_FILES = 10;

/**
 * What a scancode `scan_errors` entry says went wrong. An entry is
 * `ERROR: for scanner: licenses:\nERROR: Unknown error:\nTraceback (most recent call last):\n ...\nAttributeError: ...`:
 * its first lines are the same for every failure, and the reason is the last
 * line. Exported for the adapter test.
 */
export function scancodeErrorReason(entry: unknown): string {
  const lines = String(entry).split('\n').map((l) => l.trim()).filter(Boolean);
  const first = lines[0] ?? '';
  const last = lines[lines.length - 1] ?? '';
  const scanner = first.match(/^ERROR: for scanner: ([A-Za-z0-9_-]+)/)?.[1];
  const reason = lines.length > 1 ? last : first.replace(/^ERROR: for scanner: [A-Za-z0-9_-]+:\s*/, '');
  return scrubDiagnostic(`${scanner ? `${scanner}: ` : ''}${reason || 'unknown error'}`, 239);
}

/** A scancode path as the project sees it (`scan-target/docs/a.pdf` -> `docs/a.pdf`). */
function projectPath(p: string): string {
  return p.replace(`${SCAN_TARGET}/`, '').replace(/^\/?scan-target\//, '').replace(/^\//, '');
}

export async function runScancode(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('scancode', (reportDir) => runScancodeIn(_jobData, reportDir));
}

async function runScancodeIn(_jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check if scancode binary is available
    try {
      await execArgv('scancode', 'which', ['scancode'], { timeout: 5000 });
    } catch {
      return {
        scanner: 'scancode',
        success: true,
        skipped: true,
        skipReason: 'tool_not_installed',
        skipHint: 'ScanCode binary not available — install scancode-toolkit to enable license snippet detection',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'scancode binary not found',
      };
    }

    // Count files to estimate scan time — skip if repo is too large (>1000 source files). From the
    // scan's one file listing, not a find of its own.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return { scanner: 'scancode', success: false, findings: [], duration: Date.now() - startTime, error: 'the file listing of the scan target failed, so its size could not be checked and ScanCode did not run' };
    }
    const listed = listing.paths.map(projectPath);
    const repoSize = listed.filter((f) => !hasDirSegmentIn(f, GATE_SKIPPED_DIRS) && !f.endsWith('.min.js')).length;
    if (repoSize > MAX_FILES || listing.status === 'truncated') {
      return {
        scanner: 'scancode',
        success: true,
        skipped: true,
        skipReason: 'coverage_threshold',
        skipHint: `Repository has ${listing.status === 'truncated' ? 'more than ' : ''}${repoSize} files — ScanCode skipped for repos >${MAX_FILES} files to prevent timeout. Use license-finder for large repos.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: `Skipped: ${repoSize} files exceeds ScanCode limit of ${MAX_FILES}`,
      };
    }

    // Run scancode-toolkit with license detection + matched text
    const OUTPUT_FILE = `${reportDir}/output.json`;
    await execArgvTolerant('scancode', 'scancode', [
      '--license',
      '--license-text',
      '--json-pp', OUTPUT_FILE,
      SCAN_TARGET,
      '-n', '4',                 // 4 parallel processes
      '--timeout', '120',        // 2 min timeout per file
      // Skip minified files. Measured 2026-11-15, scancode 32.0.2 in the scanner image: this pattern
      // leaves out src/app.min.js; the adapter's other patterns (`node_modules/*`, `vendor/*`, `venv/*`,
      // `__pycache__/*`) left out nothing (scancode names files `scan-target/...`, so they never
      // matched: node_modules/x, sub/node_modules/x, vendor, venv and __pycache__ were all read) and
      // were removed; `.git/*` was removed because scancode leaves .git out without it.
      '--ignore', '*.min.js',
    ], { maxBuffer: 100 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS });

    if (!existsSync(OUTPUT_FILE)) {
      // NOT `tool_not_installed`. Reaching here means `which scancode` already
      // SUCCEEDED above — the binary is present and we invoked it. Reporting a
      // missing install sends the operator to fix something that is not broken,
      // and it is what hid a real defect for as long as it did: scancode was
      // dying on `ModuleNotFoundError: No module named 'spdx'` from a
      // dependency conflict with checkov, and the dashboard said "tool not
      // installed" while /usr/bin/scancode sat there working fine on --version.
      //
      // A tool that ran and produced nothing is a FAILURE, so it is reported as
      // one: `success: false` makes classifyCoverage record an errored analyzer
      // rather than a tidy skip.
      logger.error('scancode ran but produced no output file — reporting as failure, not a skip');
      return {
        scanner: 'scancode',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error:
          'ScanCode was invoked but produced no output file. It either exceeded its budget or ' +
          'aborted during plugin load (historically a spdx-tools version conflict). Check the scanner image build.',
        rawOutput: 'ScanCode did not produce output. license-finder provides alternative license coverage.',
      };
    }

    const rawOutput = await readFile(OUTPUT_FILE, 'utf-8');
    const result: ScancodeOutput = JSON.parse(rawOutput);

    let totalFiles = 0;
    let filesWithLicenses = 0;
    const detectedLicenses = new Set<string>();
    const filesWithErrors: Array<{ path: string; error: string }> = [];
    const lowConfidenceFiles: string[] = [];
    const notCodeFiles: string[] = [];

    for (const file of result.files || []) {
      // scancode 32.x lists directories as entries; only files are read.
      if (file.type && file.type !== 'file') continue;
      totalFiles++;
      if (file.scan_errors?.length) filesWithErrors.push({ path: projectPath(file.path), error: scancodeErrorReason(file.scan_errors[0]) });
      const matches = scancodeMatches(file);
      if (!matches.length) continue;
      filesWithLicenses++;

      for (const license of matches) {
        const licenseKey = license.key.toLowerCase();
        const lowConfidence = license.score < CONFIDENCE_THRESHOLD;
        if (!lowConfidence) detectedLicenses.add(license.spdx || license.key);

        // Check if this is a copyleft license. An expression is read as one (`mit OR gpl-2.0` carries
        // nothing); a detection whose own expression carries nothing covers its matches.
        if (license.detection && licenseExpressionRisk(license.detection) === null) continue;
        const parsed = licenseExpressionRisk(licenseKey);
        const copyleft = parsed === undefined ? COPYLEFT_LICENSES[licenseKey] : parsed;
        if (!copyleft) continue; // Permissive licenses are fine — don't report

        // scancode prints `scan-target/src/a.c` (measured, 32.0.2): relative, no leading slash.
        const filePath = projectPath(file.path);

        const finding: NormalizedFinding = {
          ruleId: 'LICENSE-SNIPPET-001',
          severity: copyleft.severity,
          title: `${copyleft.family} license detected: ${license.spdx || license.name} in ${filePath}`,
          description: `Code at lines ${license.startLine}-${license.endLine} matches ${copyleft.family} license pattern ` +
            `(${license.name}, confidence: ${license.score}%). ` +
            `AI-generated code can embed copyleft-licensed patterns without explicit imports. ` +
            `${copyleft.family} contamination may require open-sourcing your entire application under the same license.`,
          filePath,
          lineNumber: license.startLine,
          columnNumber: null,
          codeSnippet: license.matchedText?.slice(0, 500) || null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Rewrite the code at lines ${license.startLine}-${license.endLine} to avoid ${copyleft.family}-licensed patterns. ` +
            `Use an alternative implementation or a permissively-licensed library (MIT, Apache-2.0, BSD).`,
          metadata: {
            licenseKey: license.key,
            spdxKey: license.spdx,
            licenseName: license.name,
            licenseCategory: license.category,
            confidence: license.score,
            licenseFamily: copyleft.family,
            startLine: license.startLine,
            endLine: license.endLine,
            matchedRule: license.rule,
          },
        };
        // Not source code, or below the threshold: reported among the scan's dismissed findings, marked,
        // not dropped.
        if (!isSourceCodeFile(filePath)) {
          findings.push(withDefaultExclusion(finding, NOT_SOURCE_CODE));
          notCodeFiles.push(filePath);
        } else if (lowConfidence) {
          findings.push(withDefaultExclusion(finding, LOW_CONFIDENCE));
          lowConfidenceFiles.push(filePath);
        } else {
          findings.push(finding);
        }
      }
    }

    // scancode's own count of files it scanned (headers[0].extra_data.files_count,
    // measured 0 for an empty directory) or, without it, the file entries.
    const header = result.headers?.[0];
    const filesCount = typeof header?.extra_data?.files_count === 'number' ? header.extra_data.files_count : totalFiles;
    if (filesCount === 0) {
      return {
        scanner: 'scancode',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: 'ScanCode scanned 0 files, so no file was checked for copyleft license text.',
        findings,
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify({ totalFiles, filesCount }),
      };
    }
    const runErrors = (header?.errors || []).length;
    const incomplete = analysisIncomplete(
      'ScanCode',
      // The header repeats, per file, the errors the file entries carry: count each file once.
      Math.max(filesWithErrors.length, runErrors),
      'file scan error(s)',
      filesWithErrors[0] ? `${filesWithErrors[0].path}: ${filesWithErrors[0].error}` : (header?.errors?.[0] ? scancodeErrorReason(header.errors[0]) : null),
    );
    // Every file that was not analysed is named (to a bound), not only the first.
    if (incomplete.skipHint && filesWithErrors.length > 0) {
      const named = filesWithErrors.slice(0, MAX_NAMED_ERROR_FILES).map((f) => f.path).join(', ');
      const more = filesWithErrors.length - MAX_NAMED_ERROR_FILES;
      incomplete.skipHint += ` Files not analysed: ${named}${more > 0 ? ` and ${more} more` : ''}.`;
    }

    logger.info({
      totalFiles,
      filesWithLicenses,
      copyleftFindings: findings.length,
      licensesDetected: detectedLicenses.size,
    }, 'Scancode license scan completed');

    return {
      scanner: 'scancode',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify({
        totalFiles,
        filesWithLicenses,
        licensesDetected: [...detectedLicenses],
        copyleftFindings: findings.length,
      }),
      evidence: {
        checksPerformed: [
          'Snippet-level license detection',
          'GPL/AGPL/LGPL contamination scanning',
          'SSPL/EUPL/CPAL copyleft detection',
          'License confidence scoring',
          'AI-generated code license risk assessment',
        ],
        scanScope: `License analysis of ${totalFiles} files, ${filesWithLicenses} with license indicators`,
        filesAnalyzed: totalFiles,
        rulesEvaluated: Object.keys(COPYLEFT_LICENSES).length,
        configuration: `Confidence threshold: ${CONFIDENCE_THRESHOLD}%, 4 parallel processes`,
        leftOut: leftOutList(
          leftOutCounted({ ...LOW_CONFIDENCE, what: `copyleft license matches scoring below ${CONFIDENCE_THRESHOLD}: reported in this scan's dismissed findings, marked with this rule` }, lowConfidenceFiles.length, 'matches', lowConfidenceFiles),
          leftOutCounted({ ...NOT_SOURCE_CODE, what: 'copyleft license matches in files that are not source code (by extension; documents, SBOMs, JSON, YAML, files with no extension): reported in this scan\'s dismissed findings, marked with this rule' }, notCodeFiles.length, 'matches', notCodeFiles),
          leftOutFiles({
            rule: 'scancode.ignore-minified',
            what: 'files named *.min.js are not read for license text. Counted in the scan\'s file listing, which shows only the files git tracks under dist/, build/ and the other build directories and none under node_modules/, vendor/ and the other dependency directories, so the count is a lower bound',
            countKind: 'lower-bound',
            why: 'minified files are generated from source that is scanned',
            source: 'the adapter\'s argument --ignore *.min.js',
          }, listed, (f) => f.endsWith('.min.js')),
        ),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Scancode scan failed');
    return {
      scanner: 'scancode',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
