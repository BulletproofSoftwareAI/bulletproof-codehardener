import { existsSync, writeFileSync } from 'fs';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import { cweToOwasp } from './cwe-owasp-map.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgv, type ArgvExecError } from './argv-exec.js';
import { scanTempDir, removeScanTempDir } from './report-files.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-eslint-security');

const SCAN_TARGET = '/scan-target';
/**
 * The image's Node tool directory (Dockerfile.scanner: /opt/scanner-tools,
 * root-owned). ESLint and its plugins are loaded from here by absolute path.
 */
export const SCANNER_NODE_TOOLS = '/opt/scanner-tools/node_modules';
/** The operator's own config (eslintrc-style JSON), mounted by docker-compose. */
const MOUNTED_CONFIG = '/configs/eslint-security.json';

interface ESLintMessage {
  ruleId: string | null;
  severity: number;
  message: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
  fatal?: boolean;
  /** Set by the runner: the config's `overrides` switch this rule off for this file. */
  offByOverride?: boolean;
  /** On a suppressed message: the `eslint-disable` comments that switched it off. */
  suppressions?: Array<{ kind?: string; justification?: string }>;
}

interface ESLintResult {
  filePath: string;
  messages: ESLintMessage[];
  /** Messages an `eslint-disable` comment switched off (ESLint's `suppressedMessages`). */
  suppressedMessages?: ESLintMessage[];
  errorCount: number;
  warningCount: number;
  fatalErrorCount?: number;
}

/** The directories the runner tells ESLint to ignore, at any depth. */
export const ESLINT_IGNORED_DIRS: ReadonlySet<string> = new Set(['node_modules', 'dist']);
/** The files the runner lints (its FILES pattern). */
const LINTED = /\.(?:js|jsx|mjs|cjs|ts|tsx)$/;

const CONFIG_OVERRIDE = {
  rule: 'eslint-security.config-override',
  why: 'tests, fixtures, mocks and build configuration read files and modules by computed names on purpose',
  source: 'scanner-configs/eslint-security.json overrides (rules "off" for test, fixture and *.config.* / webpack / rollup / vite / next config files)',
};
const DISABLE_DIRECTIVE = {
  rule: 'eslint-security.disable-directive',
  why: 'the repository\'s author switched the rule off with an `eslint-disable` comment',
  source: 'ESLint\'s own default: `eslint-disable` comments are honoured (ESLint lists them as suppressed messages)',
};

function mapSeverity(eslintSeverity: number): Severity {
  // ESLint: 1 = warning, 2 = error
  return eslintSeverity === 2 ? 'high' : 'medium';
}

/**
 * The program that runs ESLint, written into this run's private directory and
 * run with node from there.
 *
 * ── Why not the eslint CLI with `--config <file>.json` ───────────────────────
 * ESLint 10 (the version the image ships) loads only flat config files. Handed
 * the eslintrc-style JSON this adapter used to generate, it crashed
 * (`ERR_IMPORT_ATTRIBUTE_MISSING`), the crash went to a discarded stderr, and
 * the adapter reported `success: true, 0 findings` on files full of `eval`,
 * `child_process.exec` and non-literal `RegExp`: a false clean, measured in an
 * independent check. A flat config FILE in a private directory does not work
 * either: ESLint 10 ignores every file outside the config file's directory.
 *
 * So this program uses ESLint's Node API with `overrideConfigFile: true` (no
 * config file is looked up or loaded: none of the repository's is read, and
 * the repository cannot name a plugin) and the config in `overrideConfig`,
 * with `cwd` the scan target. ESLint and the plugins are the image's own,
 * loaded by absolute path from SCANNER_NODE_TOOLS (the runner's first
 * argument): each name is resolved with `require.resolve(name, { paths: [tools] })`
 * and the program stops (exit 2) unless the file it found is inside that
 * directory. A bare `require('eslint')` would not do: the runner lives in a
 * private directory under the shared /tmp, and Node looks for
 * `<each ancestor>/node_modules` before NODE_PATH, so a `/tmp/node_modules/eslint`
 * left there by repository code of an earlier opt-in run would load first.
 * The operator's mounted
 * eslintrc-style JSON, when present, is translated: its `plugins` must be
 * `security` / `no-unsanitized`, its `extends` those plugins' configs, and its
 * `rules` and `overrides` become flat entries. It prints one JSON object,
 * `{ results }`; any failure (a config it cannot translate, a crash) goes to
 * stderr with exit 2, which the adapter reports as an error, never a clean scan.
 */
export const ESLINT_RUNNER = `'use strict';
const fs = require('node:fs');
const path = require('node:path');
const TOOLS = process.argv[2];
if (!TOOLS || !path.isAbsolute(TOOLS)) throw new Error('the tools directory must be an absolute path: ' + TOOLS);
// Only from the image's tool directory: never from an ancestor's node_modules (see the adapter).
const fromTools = (name) => {
  const file = require.resolve(name, { paths: [TOOLS] });
  if (!file.startsWith(TOOLS + path.sep)) throw new Error(name + ' resolved outside ' + TOOLS + ': ' + file);
  return require(file);
};
const { ESLint } = fromTools('eslint');
const PLUGINS = { security: fromTools('eslint-plugin-security'), 'no-unsanitized': fromTools('eslint-plugin-no-unsanitized') };
const FILES = ['**/*.{js,jsx,mjs,cjs,ts,tsx}'];
const BASE = {
  files: FILES,
  plugins: PLUGINS,
  languageOptions: { ecmaVersion: 'latest', sourceType: 'module', parserOptions: { ecmaFeatures: { jsx: true } } },
};
const rulesOf = (ref) => {
  const m = /^plugin:([a-z-]+)\\/([a-z-]+)$/.exec(String(ref));
  const plugin = m && PLUGINS[m[1]];
  const name = m && (m[2] === 'recommended-legacy' ? 'recommended' : m[2]);
  const cfg = plugin && plugin.configs && plugin.configs[name];
  if (!cfg || !cfg.rules) throw new Error('unsupported extends in the operator config: ' + ref);
  return cfg.rules;
};
function fromOperator(j) {
  for (const p of [].concat(j.plugins || [])) if (!PLUGINS[p]) throw new Error('unsupported plugin in the operator config: ' + p);
  const rules = {};
  for (const e of [].concat(j.extends || [])) Object.assign(rules, rulesOf(e));
  Object.assign(rules, j.rules || {});
  const out = [{ ...BASE, rules }];
  for (const o of [].concat(j.overrides || [])) out.push({ files: [].concat(o.files || []), rules: o.rules || {} });
  return out;
}
const DEFAULT = [{ ...BASE, rules: { ...rulesOf('plugin:security/recommended'), 'no-unsanitized/method': 'error', 'no-unsanitized/property': 'error' } }];
const IGNORES = { ignores: ['**/node_modules/**', '**/dist/**'] };
const isOff = (v) => v === 0 || v === 'off' || (Array.isArray(v) && (v[0] === 0 || v[0] === 'off'));
(async () => {
  const target = process.argv[3];
  const operator = process.argv[4];
  const config = operator ? fromOperator(JSON.parse(fs.readFileSync(operator, 'utf8'))) : DEFAULT;
  // Lint without the overrides' "off" entries, so what they switch off is still reported; then ask the
  // full config, per file, which of those rules it switches off, and mark them (offByOverride).
  const lintConfig = config.map((c, i) => (i === 0 ? c : { ...c, rules: Object.fromEntries(Object.entries(c.rules).filter(([, v]) => !isOff(v))) }));
  const OPTIONS = { cwd: target, overrideConfigFile: true, errorOnUnmatchedPattern: false };
  const eslint = new ESLint({ ...OPTIONS, overrideConfig: [IGNORES, ...lintConfig] });
  const full = config.length > 1 ? new ESLint({ ...OPTIONS, overrideConfig: [IGNORES, ...config] }) : null;
  const results = await eslint.lintFiles(['.']);
  for (const r of results) {
    if (!full || !r.messages.some((m) => m.ruleId)) continue;
    const rules = ((await full.calculateConfigForFile(r.filePath)) || {}).rules || {};
    for (const m of r.messages) if (m.ruleId && isOff(rules[m.ruleId])) m.offByOverride = true;
  }
  process.stdout.write(JSON.stringify({ results: results.map((r) => ({
    filePath: r.filePath, messages: r.messages, suppressedMessages: r.suppressedMessages || [],
    errorCount: r.errorCount, warningCount: r.warningCount, fatalErrorCount: r.fatalErrorCount,
  })) }));
})().catch((e) => { process.stderr.write(String((e && e.stack) || e)); process.exit(2); });
`;

/** The runner's output: `{ results: ESLintResult[] }`, or null when it is not that. */
export function parseRunnerOutput(stdout: string): ESLintResult[] | null {
  try {
    const parsed = JSON.parse(stdout) as { results?: unknown };
    return parsed && typeof parsed === 'object' && Array.isArray(parsed.results) ? (parsed.results as ESLintResult[]) : null;
  } catch {
    return null;
  }
}

const firstLine = (s: string) => s.trim().split('\n').find((l) => l.trim()) ?? '';

export async function runESLintSecurity(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  // The runner's private directory for this run (removed at the end).
  let runDir: string | null = null;

  try {
    // Gate: are there JS/TS files ESLint would lint? From the one file walk, at any depth (the old
    // `find -maxdepth 4` missed deeper ones: a/b/c/d/e/a.js), leaving out the directories it ignores.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'eslint-security', success: false, findings: [], duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has JavaScript/TypeScript is unknown. ESLint was NOT run.',
      };
    }
    const sources = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, '')).filter((f) => LINTED.test(f));
    const ignored = (f: string) => hasDirSegmentIn(f, ESLINT_IGNORED_DIRS);
    // A truncated walk that shows no JS/TS file proves nothing: ESLint then decides.
    if (!sources.some((f) => !ignored(f)) && listing.status === 'ok') {
      return {
        scanner: 'eslint-security',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: sources.length
          ? `The only JS/TS files (${sources.length}) are under node_modules/ or dist/, which ESLint is told to ignore — there is no JavaScript/TypeScript of this project to lint`
          : 'No JS/TS files found — ESLint Security requires a JavaScript/TypeScript project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No JavaScript/TypeScript files found in project',
      };
    }

    // The runner goes in a private directory of this run's own: not a fixed
    // /tmp name, which repository code (opt-in) running as this same user
    // could plant.
    runDir = scanTempDir('eslint-security');
    const runner = join(runDir, 'run-eslint.cjs');
    writeFileSync(runner, ESLINT_RUNNER, { flag: 'wx', mode: 0o600 });
    const operatorConfig = existsSync(MOUNTED_CONFIG) ? MOUNTED_CONFIG : null;

    let stdout = '';
    let stderr = '';
    try {
      ({ stdout, stderr } = await execArgv('eslint-security', 'node', [runner, SCANNER_NODE_TOOLS, SCAN_TARGET, ...(operatorConfig ? [operatorConfig] : [])], {
        cwd: runDir, maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS,
      }));
    } catch (error) {
      const e = error as ArgvExecError;
      const said = firstLine(e.stderr ?? '') || (error instanceof Error ? error.message : 'unknown error');
      return {
        scanner: 'eslint-security', success: false, findings: [], duration: Date.now() - startTime,
        error: `ESLint did not run (exit ${String(e.code ?? e.signal ?? 'unknown')}), so the JavaScript/TypeScript files were NOT analysed: ${scrubDiagnostic(said, 400)}`,
        rawOutput: (e.stderr ?? '').slice(0, 2000),
      };
    }

    const results = parseRunnerOutput(stdout);
    if (!results) {
      return {
        scanner: 'eslint-security', success: false, findings: [], duration: Date.now() - startTime,
        error: `ESLint printed no results, so the JavaScript/TypeScript files were NOT analysed: ${scrubDiagnostic(firstLine(stderr), 400) || 'no output'}`,
        rawOutput: `${stdout}\n${stderr}`.slice(0, 2000),
      };
    }

    const toFinding = (file: ESLintResult, msg: ESLintMessage & { ruleId: string }): NormalizedFinding => {
    const cweId = getSecurityCWE(msg.ruleId);
    return {
      ruleId: msg.ruleId,
      severity: mapSeverity(msg.severity),
      title: `ESLint Security: ${msg.ruleId}`,
      description: msg.message,
      filePath: file.filePath.replace('/scan-target/', ''),
      lineNumber: msg.line,
      columnNumber: msg.column,
      codeSnippet: null,
      cweId,
      owaspCategory: cweToOwasp(cweId) || 'A03:2021-Injection',
      fixAvailable: true,
      fixDescription: `Review and fix the security issue flagged by ${msg.ruleId}`,
      metadata: {
        endLine: msg.endLine,
        endColumn: msg.endColumn,
      },
    };
    };
    const overridden: string[] = [];
    const disabled: string[] = [];
    for (const file of results) {
      const rel = file.filePath.replace('/scan-target/', '');
      for (const msg of file.messages ?? []) {
        if (!msg.ruleId) continue;
        const f = toFinding(file, msg as ESLintMessage & { ruleId: string });
        if (msg.offByOverride) { findings.push(withDefaultExclusion(f, CONFIG_OVERRIDE)); overridden.push(rel); } else findings.push(f);
      }
      for (const msg of file.suppressedMessages ?? []) {
        if (!msg.ruleId) continue;
        const f = toFinding(file, msg as ESLintMessage & { ruleId: string });
        const why = (msg.suppressions ?? []).map((x) => x.justification).filter(Boolean).join('; ');
        findings.push(withDefaultExclusion({ ...f, metadata: { ...f.metadata, ...(why ? { suppressionJustification: why } : {}) } }, DISABLE_DIRECTIVE));
        disabled.push(rel);
      }
    }

    // Extract audit evidence from ESLint results
    const totalFilesChecked = results.length;
    const filesWithIssues = results.filter(r => (r.messages ?? []).some((m) => !m.offByOverride)).length;
    // A fatal message is a file ESLint could not parse: its rules never ran on it.
    const fatalFiles = results.filter((r) => (r.fatalErrorCount ?? 0) > 0 || (r.messages ?? []).some((m) => m.fatal));
    const firstFatal = fatalFiles.length
      ? `${fatalFiles[0].filePath.replace('/scan-target/', '')}: ${(fatalFiles[0].messages ?? []).find((m) => m.fatal)?.message ?? 'parse error'}`
      : null;
    const incomplete = totalFilesChecked === 0
      ? {
          skipped: true,
          skipReason: 'analysis_incomplete' as const,
          skipHint: 'ESLint linted 0 files although the project has JavaScript/TypeScript files, so they were NOT analysed.',
        }
      : analysisIncomplete('ESLint', fatalFiles.length, 'file(s) it could not parse', firstFatal);

    logger.info({ findingsCount: findings.length, totalFilesChecked, fatalFiles: fatalFiles.length }, 'ESLint Security scan completed');

    return {
      scanner: 'eslint-security',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      ...incomplete,
      evidence: {
        filesAnalyzed: totalFilesChecked,
        rulesEvaluated: 10, // security/detect-* + no-unsanitized rules
        checksPerformed: [
          'Eval with expression detection', 'Non-literal filesystem access',
          'Non-literal require/import', 'Object injection detection',
          'Timing attack detection', 'Unsafe regex detection',
          'DOM-based XSS (unsanitized methods)', 'DOM-based XSS (unsanitized properties)',
        ],
        scanScope: `JavaScript/TypeScript SAST — ${totalFilesChecked} files checked, ${filesWithIssues} with issues`
          + (fatalFiles.length ? `, ${fatalFiles.length} not parsed (no TypeScript parser in this image; TypeScript-only syntax is not analysed)` : ''),
        configuration: operatorConfig ? 'Custom eslint-security.json' : 'Default security plugin + no-unsanitized',
        leftOut: leftOutList(
          leftOutFiles({
            rule: 'eslint-security.ignored-dirs',
            what: 'JavaScript/TypeScript files under node_modules/ and dist/ at any depth are not linted. The count is of the files under dist/ in the scan\'s file listing, which shows only the ones git tracks, so it is a lower bound; files under node_modules/ are NOT counted: the listing never enters dependency directories, tracked or not'
              + (listing.status === 'truncated' ? '; the listing was also cut at its limit' : ''),
            countKind: 'partial',
            why: 'installed dependencies and build output are not the project\'s own source',
            source: 'the adapter\'s ESLint runner: ignores **/node_modules/** and **/dist/**',
          }, sources, ignored),
          operatorConfig ? leftOutCounted({ ...CONFIG_OVERRIDE, what: 'messages of rules the config\'s overrides switch off for the file: reported in this scan\'s dismissed findings, marked with this rule' }, overridden.length, 'findings', overridden) : null,
          leftOutCounted({ ...DISABLE_DIRECTIVE, what: 'messages an `eslint-disable` comment switched off: reported in this scan\'s dismissed findings, marked with this rule' }, disabled.length, 'findings', disabled),
        ),
      },
    };
  } catch (error) {
    logger.error({ error }, 'ESLint Security scan failed');
    return {
      scanner: 'eslint-security',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  } finally {
    removeScanTempDir(runDir);
  }
}

function getSecurityCWE(ruleId: string): string | null {
  const cweMap: Record<string, string> = {
    'security/detect-eval-with-expression': 'CWE-95',
    'security/detect-non-literal-fs-filename': 'CWE-22',
    'security/detect-non-literal-require': 'CWE-94',
    'security/detect-object-injection': 'CWE-94',
    'security/detect-possible-timing-attacks': 'CWE-208',
    'security/detect-unsafe-regex': 'CWE-1333',
    'no-unsanitized/method': 'CWE-79',
    'no-unsanitized/property': 'CWE-79',
  };
  return cweMap[ruleId] || null;
}
