import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { reported as reportedRun, noReport, toolDidNotRun } from './tool-did-not-run.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutByCap, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

const logger = createLogger('scanner-ruff');

const SCAN_TARGET = '/scan-target';
/** The most diagnostics that become findings. */
export const RUFF_MAX_FINDINGS = 200;
/** The extensions ruff lints by default (`file_resolver.include`, ruff 0.16.6). */
const RUFF_EXTENSIONS = ['.py', '.pyi', '.ipynb'];
/**
 * ruff's own default `exclude` (`ruff check --show-settings`, ruff 0.16.6): it
 * lints no file under a directory of these names. `build/` is NOT on it
 * (measured: `build/x/b.py` is linted).
 */
export const RUFF_DEFAULT_EXCLUDED: ReadonlySet<string> = new Set([
  '.bzr', '.direnv', '.eggs', '.git', '.git-rewrite', '.hg', '.ipynb_checkpoints', '.mypy_cache', '.nox',
  '.pants.d', '.pyenv', '.pytest_cache', '.pytype', '.ruff_cache', '.svn', '.tox', '.venv', '.vscode',
  '__pypackages__', '_build', 'buck-out', 'dist', 'node_modules', 'site-packages', 'venv',
]);

interface RuffDiagnostic {
  code: string;
  message: string;
  filename: string;
  location: { row: number; column: number };
  end_location: { row: number; column: number };
  url: string | null;
  fix: { message: string; applicability: string } | null;
  noqa_row: number | null;
}

function mapSeverity(code: string): Severity {
  if (!code) return 'info';
  const prefix = code.charAt(0).toUpperCase();
  // S (flake8-bandit) and SEC rules are security-related
  if (prefix === 'S' || code.startsWith('SEC')) return 'high';
  // E (errors) and F (pyflakes) are correctness issues
  if (prefix === 'E' || prefix === 'F') return 'medium';
  // W (warnings) are style/minor issues
  if (prefix === 'W') return 'low';
  // Everything else (C, I, N, D, UP, B, etc.) is informational
  return 'info';
}

export async function runRuff(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there Python source ruff would lint? From the one file walk, at
    // any depth (the old `find -maxdepth 4` missed a project whose Python sits
    // deeper: measured, a lone a/b/c/d/deep.py gave `no_matching_files` while
    // `ruff check .` lints it), leaving out what ruff itself leaves out.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'ruff',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Python source is unknown. ruff was NOT run.',
      };
    }
    const rel = (p: string) => p.replace(`${SCAN_TARGET}/`, '');
    const pyListed = listing.paths.map(rel).filter((p) => RUFF_EXTENSIONS.some((e) => p.toLowerCase().endsWith(e)));
    const pyFiles = pyListed.filter((p) => !hasDirSegmentIn(p, RUFF_DEFAULT_EXCLUDED));
    // A truncated walk that shows no Python file proves nothing: ruff then decides.
    if (pyFiles.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'ruff',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Python files found in project',
        skipReason: 'no_matching_files',
        skipHint: pyListed.length > 0
          ? `The only Python files (${pyListed.length}) are under directories ruff does not lint by default (${[...new Set(pyListed.map((p) => p.split('/').find((d) => RUFF_DEFAULT_EXCLUDED.has(d))))].slice(0, 3).join(', ')}) — there is no Python source of this project to lint`
          : 'No .py/.pyi/.ipynb files found — Ruff requires a Python project',
      };
    }

    // Run ruff with JSON output
    const configArgs = existsSync('/configs/ruff.toml') ? ['--config', '/configs/ruff.toml'] : [];
    // --no-cache: ruff otherwise writes .ruff_cache/ into the scanned tree (seen
    // in the scanner image) and would read a cache committed in the repository.
    // ruff always prints its JSON array, `[]` when the code is clean (measured 2026-11-15, ruff in the
    // scanner image: a clean file -> exit 0, `[]`). No output means ruff did not run; it was reported
    // as a clean scan.
    const run = await reportedRun(execArgv('ruff', 'ruff', ['check', '--no-cache', '--output-format', 'json', ...configArgs, '.'],
      { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS }));
    if (noReport(run)) {
      return toolDidNotRun('ruff', startTime, run, { tool: 'ruff', notChecked: 'the Python files were', printsWhenClean: '`[]`' });
    }
    const { stdout } = run;

    let reported = 0;
    if (stdout.trim()) {
      const diagnostics: RuffDiagnostic[] = JSON.parse(stdout);
      reported = diagnostics.length;

      for (const diag of diagnostics.slice(0, RUFF_MAX_FINDINGS)) {
        const ruleId = `RUFF-${diag.code}`;
        const severity = mapSeverity(diag.code);

        findings.push({
          ruleId,
          severity,
          title: `Ruff ${diag.code}: ${diag.message.slice(0, 80)}`,
          description: diag.message,
          filePath: diag.filename.replace(`${SCAN_TARGET}/`, ''),
          lineNumber: diag.location?.row ?? null,
          columnNumber: diag.location?.column ?? null,
          codeSnippet: null,
          cweId: severity === 'high' ? 'CWE-710' : null,
          owaspCategory: null,
          fixAvailable: !!diag.fix,
          fixDescription: diag.fix
            ? `Auto-fix available: ${diag.fix.message} (applicability: ${diag.fix.applicability})`
            : diag.url
              ? `See: ${diag.url}`
              : null,
          metadata: {
            code: diag.code,
            url: diag.url,
            fixApplicability: diag.fix?.applicability ?? null,
            endLocation: diag.end_location ?? null,
          },
        });
      }
    }

    // What ruff left out of the files it walked, measured: the files it lints
    // (`--show-files`, the same walk without linting) against the Python files
    // of the file listing. Measured (ruff 0.16.6): it leaves out its default
    // `exclude` directories, and, when the target has a `.git`, the paths
    // `.gitignore` names (without `.git`, a gitignored file is linted).
    const { stdout: shown } = await execArgvTolerant('ruff', 'ruff', ['check', '--no-cache', '--show-files', ...configArgs, '.'],
      { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS });
    const linted = new Set(shown.split('\n').map((l) => l.trim()).filter((l) => l.startsWith(`${SCAN_TARGET}/`)).map(rel));
    const listingCut = listing.status === 'truncated' ? ' The file listing was cut at its limit, so this is a lower bound.' : '';
    const ofListing = 'Counted in the scan\'s file listing, which itself leaves out untracked node_modules/, .venv/, venv/, dist/, build/, vendor/ and .tox/ directories.';
    // `--show-files` printed no file: what it left out is not measured here.
    const notListed = linted.size === 0 ? ' Not counted: ruff --show-files listed no file in this scan.' : '';
    const byFiles = (rule: Parameters<typeof leftOutFiles>[0], files: readonly string[], out: (p: string) => boolean) =>
      linted.size > 0 ? leftOutFiles(rule, files, out) : leftOutUncounted({ ...rule, what: rule.what + notListed }, 'files');
    const leftOut = leftOutList(
      leftOutByCap({
        rule: 'ruff.result-cap',
        what: `Ruff diagnostics past the first ${RUFF_MAX_FINDINGS}: ruff reported ${reported}, the first ${RUFF_MAX_FINDINGS} became findings.`,
        why: 'Bounds the findings one linter adds to a scan.',
        source: `the adapter: RUFF_MAX_FINDINGS (${RUFF_MAX_FINDINGS}) in backend/src/services/scanners/ruff.ts`,
      }, reported, findings.length),
      byFiles({
        rule: 'ruff.default-exclude',
        what: `Python files under a directory ruff does not lint by default (${[...RUFF_DEFAULT_EXCLUDED].join(', ')}). ${ofListing}${listingCut}`,
        countKind: 'partial',
        why: 'Virtual environments, caches and installed packages are not the project\'s own source.',
        source: 'the tool\'s own default: ruff `exclude` (ruff check --show-settings)',
      }, pyListed, (p) => hasDirSegmentIn(p, RUFF_DEFAULT_EXCLUDED) && !linted.has(p)),
      byFiles({
        rule: 'ruff.respect-gitignore',
        what: `Python files ruff did not lint because .gitignore names them (ruff \`respect-gitignore\`, applied when the target has a .git) or the repository's own ruff configuration excludes them. ${ofListing}${listingCut}`,
        countKind: 'partial',
        why: 'Ignored files are not part of the repository\'s source.',
        source: 'the tool\'s own default: ruff `respect-gitignore = true`, and the repository\'s `exclude`/`extend-exclude`',
      }, pyFiles, (p) => !linted.has(p)),
    );

    logger.info({ findingsCount: findings.length }, 'Ruff scan completed');

    return {
      scanner: 'ruff',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        checksPerformed: [
          'Pyflakes error detection', 'pycodestyle enforcement',
          'flake8-bandit security checks', 'isort import ordering',
          'pep8-naming conventions', 'pyupgrade modernization',
          'flake8-bugbear bug detection', 'flake8-comprehensions optimization',
        ],
        leftOut,
        scanScope: `Python linting and security analysis via Ruff`,
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: existsSync('/configs/ruff.toml')
          ? 'Custom ruff.toml'
          : 'Default Ruff rules',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Ruff scan failed');
    return {
      scanner: 'ruff',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
