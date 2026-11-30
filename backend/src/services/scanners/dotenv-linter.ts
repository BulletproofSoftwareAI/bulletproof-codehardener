import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgv, execArgvTolerant, type ArgvExecError } from './argv-exec.js';
import { leftOutFiles, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
const logger = createLogger('scanner-dotenv-linter');

const SCAN_TARGET = '/scan-target';

function checkToSeverity(checkName: string): Severity {
  if (checkName === 'DuplicatedKey' || checkName === 'ExtraBlankLine') return 'low';
  if (checkName === 'UnorderedKey') return 'info';
  return 'medium';
}

function checkToRuleId(checkName: string): string {
  return `DOTENV-${checkName.replace(/([a-z])([A-Z])/g, '$1-$2').toUpperCase()}`;
}

/** The checks `dotenv-linter check` runs by default (4.0.0's list; SchemaViolation needs --schema). */
const DOTENV_CHECKS = [
  'Duplicated key detection',
  'Ending blank line detection',
  'Extra blank line detection',
  'Incorrect delimiter usage',
  'Key without value detection',
  'Leading character checks',
  'Lowercase key detection',
  'Quote character checks',
  'Space character validation',
  'Substitution key checks',
  'Trailing whitespace detection',
  'Key ordering validation',
  'Value without quotes checks',
];

/**
 * The problem count in dotenv-linter 4's closing summary line: `Found N
 * problem(s)` gives N, `No problems found` gives 0, no summary gives null.
 * Exported for the adapter test.
 */
export function dotenvSummary(stdout: string): number | null {
  if (/^No problems found\s*$/m.test(stdout)) return 0;
  const m = stdout.match(/^Found (\d+) problems?\s*$/m);
  return m ? Number(m[1]) : null;
}

const inNodeModules = (rel: string) => rel.split('/').slice(0, -1).includes('node_modules');
const isExample = (rel: string) => rel.split('/').pop() === '.env.example';

/**
 * Every entry named `.env*` in the target, at any depth, relative to it and in
 * path order: `all`, and `lint`, the ones dotenv-linter is run on (not
 * `.env.example`, not under node_modules/). Directories are listed too, as
 * the old search listed them. `-print0`: a name is never split (output with
 * no NUL is read by line). A find stopped by its time or output bound throws
 * (execArgvTolerant), so a failed search is never "no .env file".
 */
async function findEnvFiles(): Promise<{ all: string[]; lint: string[] }> {
  const { stdout } = await execArgvTolerant('dotenv-linter', 'find',
    [SCAN_TARGET, '-name', '.env*', '-print0'],
    { timeout: 30000, maxBuffer: 20 * 1024 * 1024 },
  );
  const prefix = `${SCAN_TARGET}/`;
  const all = stdout.split(stdout.includes('\0') ? '\0' : '\n')
    .filter((p) => p.startsWith(prefix))
    .map((p) => p.slice(prefix.length))
    .filter((p) => p !== '' && !p.split('/').includes('..'))
    .sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  return { all, lint: all.filter((p) => !isExample(p) && !inNodeModules(p)) };
}

export async function runDotenvLinter(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Every .env file at any depth. The old `find -maxdepth 3` missed deeper
    // ones (measured 2026-11-15: a lone a/b/c/d/.env.local was not found, and
    // the scanner skipped as `no_matching_files`). The files are the list
    // dotenv-linter is run on, so this is a walk of its own: the scan's file
    // listing leaves out build/, dist/, vendor/ and more, which this never did.
    const found = await findEnvFiles();
    const envFiles = found.lint.map((r) => `${SCAN_TARGET}/${r}`);
    const leftOut = leftOutList(
      leftOutFiles({
        rule: 'dotenv-linter.env-example',
        what: 'Files named .env.example are not linted (.env.sample, .env.template and the like are).',
        why: 'A .env.example is a template that documents the variables, often with placeholder values the checks would flag.',
        source: 'the adapter: `.env.example` is left out of the .env search in backend/src/services/scanners/dotenv-linter.ts',
      }, found.all, (p) => isExample(p) && !inNodeModules(p)),
      leftOutFiles({
        rule: 'dotenv-linter.node-modules',
        what: '.env files under a node_modules/ directory (at any depth) are not linted.',
        why: 'They belong to installed dependencies, not to this project.',
        source: 'the adapter: node_modules/ is left out of the .env search in backend/src/services/scanners/dotenv-linter.ts',
      }, found.all, inNodeModules),
    );

    if (envFiles.length === 0) {
      return {
        scanner: 'dotenv-linter',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: found.all.length > 0
          ? `No .env file to lint: the ${found.all.length} found are .env.example templates or under node_modules/, which dotenv-linter is not run on`
          : 'No .env files found — dotenv-linter checks .env files for formatting and security issues',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No .env files found',
      };
    }

    // No shell: every entry is a NAME from the untrusted repo — one argv element
    // each (the shell form also split names containing spaces into several), all
    // absolute under /scan-target, after `--`, so none is read as an option.
    // dotenv-linter 4 takes the files after its `check` subcommand; the bare
    // `dotenv-linter <files>` of 3.x is a usage error in 4.x (exit 2).
    // Exit 1 means problems were found and keeps its output. A binary that is
    // not there is an error: the install step in Dockerfile.scanner is best-effort, and in the image
    // built on 2026-11-15 (linux/arm64) it failed ("dotenv-linter unavailable on this architecture",
    // `command -v dotenv-linter` finds nothing). The tolerant runner turned that into empty output,
    // which this adapter reported as a successful run with no findings and nine checks performed.
    let stdout = '';
    try {
      // cwd is `/`: dotenv-linter 4 prints each path relative to its working directory,
      // so the paths come out as `scan-target/sub/.env:3 ...` (cleanPath strips the
      // prefix). `/` always exists; a missing cwd would fail the spawn with ENOENT and
      // read as "not installed".
      ({ stdout } = await execArgv('dotenv-linter', 'dotenv-linter', ['check', '--plain', '--', ...envFiles], { cwd: '/', maxBuffer: 10 * 1024 * 1024, timeout: 30000 }));
    } catch (error) {
      const e = error as ArgvExecError;
      if (e.code === 'ENOENT') {
        return {
          scanner: 'dotenv-linter',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: `dotenv-linter is not installed in this scanner image, so the ${envFiles.length} .env file(s) found were NOT linted`,
        };
      }
      // A kill, a refused start or any other failure to run (a string code) is an error; an exit status is not.
      if (e.killed === true || (e.signal !== undefined && e.signal !== null) || typeof e.code === 'string') throw e;
      // Exit 1 is "problems found"; anything else (2 is a usage error) means the files were not linted.
      if (e.code !== 1) {
        return {
          scanner: 'dotenv-linter',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: `dotenv-linter exited ${String(e.code)}, so the ${envFiles.length} .env file(s) found were NOT linted: ${scrubDiagnostic((e.stderr ?? '').trim().split('\n')[0] ?? '', 200) || '(no message)'}`,
        };
      }
      stdout = e.stdout ?? '';
    }

    // dotenv-linter 4 ends every completed run with its own summary: "Found N
    // problem(s)" or "No problems found". Without one the output is not a lint
    // result, and its count must match the problem lines read.
    const summary = dotenvSummary(stdout);
    if (summary === null) {
      return {
        scanner: 'dotenv-linter',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `dotenv-linter printed no "Found N problems" / "No problems found" summary, so the ${envFiles.length} .env file(s) were NOT shown to be linted. Last output: ${scrubDiagnostic(stdout.trim().split('\n').slice(-2).join(' | '), 200) || '(none)'}`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    if (stdout.trim()) {
      const lineRegex = /^(.+?):(\d+)\s+(\w+):\s+(.+)$/;

      for (const line of stdout.trim().split('\n').filter(Boolean)) {
        const match = line.match(lineRegex);
        if (!match) continue;

        const [, filePath, lineNum, checkName, message] = match;
        const cleanPath = filePath.replace(/^\//, '').replace(/^scan-target\//, '');

        findings.push({
          ruleId: checkToRuleId(checkName),
          severity: checkToSeverity(checkName),
          title: `dotenv-linter: ${checkName}`,
          description: message,
          filePath: cleanPath,
          lineNumber: parseInt(lineNum, 10),
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Fix the ${checkName} issue in your .env file. Run \`dotenv-linter fix ${cleanPath}\` to auto-fix supported issues.`,
          metadata: { checkName },
        });
      }
    }

    logger.info({ findingsCount: findings.length, envFilesChecked: envFiles.length }, 'dotenv-linter scan completed');

    const evidence = {
      leftOut,
      filesAnalyzed: envFiles.length,
      checksPerformed: DOTENV_CHECKS,
      scanScope: `.env files (${envFiles.length} files checked)`,
    };
    if (findings.length !== summary) {
      return {
        scanner: 'dotenv-linter',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        findings,
        duration: Date.now() - startTime,
        skipHint: `dotenv-linter reported ${summary} problem(s) but ${findings.length} could be read from its output, so the result is incomplete.`,
        rawOutput: stdout.slice(0, 5000),
        evidence,
      };
    }

    return {
      scanner: 'dotenv-linter',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence,
    };
  } catch (error) {
    logger.error({ error }, 'dotenv-linter scan failed');
    return {
      scanner: 'dotenv-linter',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
