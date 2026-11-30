import { readFile } from 'fs/promises';
import { existsSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { isFreshReport, moveAsidePlanted } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execShell, type ArgvExecError, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { runNpmInstall } from './npm-install.js';
import { toolErrorSummary } from './no-report-reason.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutByCap, leftOutCounted, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('stryker', command, options);
const logger = createLogger('scanner-stryker');

const SCAN_TARGET = '/scan-target';

interface StrykerMutant {
  id: string;
  mutatorName: string;
  replacement: string;
  fileName: string;
  location: {
    start: { line: number; column: number };
    end: { line: number; column: number };
  };
  status: 'Killed' | 'Survived' | 'NoCoverage' | 'Timeout' | 'CompileError' | 'RuntimeError';
}

interface StrykerReport {
  schemaVersion: string;
  thresholds: { high: number; low: number; break: number };
  files: Record<string, {
    language: string;
    source: string;
    mutants: StrykerMutant[];
  }>;
}

function mutationScoreToSeverity(score: number): Severity {
  if (score < 30) return 'high';
  if (score < 70) return 'medium';
  return 'low';
}

const NODE_MODULES: ReadonlySet<string> = new Set(['node_modules']);
const TEST_FILE = /\.(test|spec)\.(ts|js)$/;
const VITEST_CONFIG = /^vitest\.config\./;

/** The most survived mutants of one file that become findings. */
export const STRYKER_MAX_PER_FILE = 5;
/** Survived mutants are reported only for a file whose mutation score is below this. */
export const STRYKER_FILE_SCORE_FLOOR = 70;

/**
 * The project's test files and vitest configs, from the one file walk at any
 * depth, outside node_modules/. The old probes were `find -maxdepth 4` (tests)
 * and `-maxdepth 3` (vitest config): measured 2026-11-15, a lone
 * src/app/components/foo/Bar.test.ts (depth 5) was not found, and the scanner
 * reported the HIGH finding "No test files found". null when the walk failed:
 * a failed walk is not evidence that the project has no tests.
 */
async function projectTestFiles(): Promise<{ tests: string[]; vitestConfigs: string[]; truncated: boolean } | null> {
  const listing = await enumerateScanTargetFiles(SCAN_TARGET);
  if (listing.status === 'failed') return null;
  const rel = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, '')).filter((p) => !hasDirSegmentIn(p, NODE_MODULES));
  const name = (p: string) => p.split('/').pop() as string;
  return {
    tests: rel.filter((p) => TEST_FILE.test(name(p))),
    vitestConfigs: rel.filter((p) => VITEST_CONFIG.test(name(p))),
    truncated: listing.status === 'truncated',
  };
}

/**
 * Mutants that were actually tested. Stryker's own score leaves out the ones
 * that never ran (CompileError, RuntimeError, Ignored, Pending): they say
 * nothing about the tests.
 */
const TESTED_STATUSES = new Set(['Killed', 'Timeout', 'Survived', 'NoCoverage']);

const STRYKER_REPORT = '/scan-target/reports/mutation/mutation.json';

/** One Stryker run is stopped after this long. */
export const STRYKER_STEP_TIMEOUT_MS = 300_000;

/**
 * The install for this step is allowed longer than the shared 120 s: it carries Stryker and its
 * dependencies on top of the project's own packages. Measured 2026-11-16 on
 * bulletproof-agentic-data-plane: the project's install alone finished well inside jest's step
 * (55.7 s for install and tests), the same install with Stryker added took 123 s in a test
 * container and was stopped at 120.0 s in the real scan (14483d47), so no mutant was tested.
 * Install and run together (300 s + 300 s) stay under the per-scanner SCANNER_TIMEOUT_MS (720 s).
 */
export const STRYKER_INSTALL_TIMEOUT_MS = 300_000;

const STRYKER_PACKAGE = '@stryker-mutator/core';

/** True when the project's own package.json names Stryker as a dependency (it then installs its own version). */
function projectDeclaresStryker(): boolean {
  try {
    const pkg = JSON.parse(readFileSync(`${SCAN_TARGET}/package.json`, 'utf-8'));
    return [pkg?.dependencies, pkg?.devDependencies].some((d) => d !== null && typeof d === 'object' && typeof d[STRYKER_PACKAGE] === 'string');
  } catch {
    return false;
  }
}

/**
 * The run reached {@link STRYKER_STEP_TIMEOUT_MS} and was stopped. Measured 2026-11-16 on
 * bulletproof-agentic-data-plane in the scanner image: Stryker instrumented 59 files with 3869
 * mutants, its initial test run took 3 s, and it was still testing mutants when the step was
 * stopped at 300 s; it writes its report only at the end, so there was none. `stdout` is what
 * Stryker had logged (`__fixtures__/tool-errors/stryker-stopped-at-limit.stdout`).
 */
export function strykerStoppedAtLimit(stdout: string, startTime: number): ScannerResult {
  const m = /Instrumented (\d+) source file\(s\) with (\d+) mutant\(s\)/.exec(stdout);
  const had = m
    ? `It had ${m[2]} mutant(s) in ${m[1]} source file(s) to test, and it runs the project's tests again for each one`
    : 'Stryker had not reported how many mutants it generated';
  return {
    scanner: 'stryker',
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    error: `Stryker did not finish within the ${STRYKER_STEP_TIMEOUT_MS / 1000} s this step allows and was stopped. ${had}. `
      + 'Mutation testing did NOT complete, so there is no mutation score: the result is unknown.',
  };
}

/** Re-exported for the adapter test; lives in report-files.ts. */
export { isFreshReport };

export async function runStryker(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const mutationScoreThreshold = jobData.options?.mutationScoreThreshold ?? 20;

  try {
    // Check prerequisites
    if (!existsSync(`${SCAN_TARGET}/package.json`)) {
      return {
        scanner: 'stryker',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No package.json found — Stryker requires a JavaScript/TypeScript project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json found — not a JS/TS project',
      };
    }

    const project = await projectTestFiles();
    if (project === null) {
      return {
        scanner: 'stryker',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The search for test files failed or timed out (the file walk of the scan target did not complete), so whether this project has tests is unknown. Stryker was NOT run.',
      };
    }

    // Stryker requires Jest/Mocha/Karma — detect and skip Vitest projects
    if (project.vitestConfigs.length > 0) {
      return {
        scanner: 'stryker',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: `Project uses Vitest (${project.vitestConfigs.slice(0, 3).join(', ')}) — Stryker requires Jest, Mocha, or Karma as test runner`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Project uses Vitest (vitest.config found). Stryker supports Jest/Mocha/Karma only.',
      };
    }

    // A walk cut at its limit that shows no test file proves nothing: Stryker then decides.
    const testFiles = project.tests.length > 0 || project.truncated;
    if (!testFiles) {
      findings.push({
        ruleId: 'MUTATION-001',
        severity: 'high',
        title: 'No test files found for mutation testing',
        description: 'No test files (*.test.ts, *.test.js, *.spec.ts, *.spec.js) were found in the project. ' +
          'Without tests, mutation testing cannot validate code quality. ' +
          'AI-generated code without tests has a high risk of undetected logic bugs.',
        filePath: 'package.json',
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Add unit tests for your code. Use a testing framework like Jest, Vitest, or Mocha.',
        metadata: { mutationScore: 0, reason: 'no-tests' },
      });

      return {
        scanner: 'stryker',
        success: true,
        findings,
        duration: Date.now() - startTime,
        rawOutput: 'No test files found',
        evidence: {
          checksPerformed: ['Test file existence check'],
          scanScope: 'JS/TS project — no test files detected',
        },
      };
    }

    // npm install runs the repository's lifecycle scripts, and stryker its tests.
    const notOptedIn = repoCodeGate('stryker', startTime);
    if (notOptedIn) return notOptedIn;

    // Install stryker and run mutation testing
    // (npm-install.ts: node-gyp gets the image's own Node headers, and a failure quotes npm.)
    //
    // Stryker is installed INTO the project's copy (`--no-save`: package.json and the lockfile stay
    // as they are) unless the project declares its own. Run from npx's cache instead, Stryker
    // cannot import the project's `typescript`, which it needs as soon as a tsconfig.json exists.
    // Measured 2026-11-16 on bulletproof-agentic-data-plane, in the scanner image: "Error
    // [ERR_MODULE_NOT_FOUND]: Cannot find package 'typescript' imported from
    // /tmp/.../.npm/_npx/.../@stryker-mutator/core/dist/src/sandbox/ts-config-preprocessor.js",
    // before any mutant was tested. Installed in the project, the same command resolves the
    // project's typescript 5.9.3 and Stryker's initial test run succeeds. `--include=dev` stays on
    // this one install: under the image's NODE_ENV=production a second, separate install without
    // it removed the project's devDependencies (jest and typescript among them).
    const npmCommand = projectDeclaresStryker()
      ? 'npm install --include=dev'
      : `npm install --include=dev --no-save ${STRYKER_PACKAGE}`;
    const installFailed = await runNpmInstall('stryker', execAsync, SCAN_TARGET, npmCommand, 'mutation testing did NOT run', startTime, STRYKER_INSTALL_TIMEOUT_MS);
    if (installFailed) return installFailed;

    // Run stryker with JSON reporter
    // The report lives inside the SCANNED repo (Stryker's json reporter writes
    // reports/mutation/mutation.json there), so a repo could commit one. Move any
    // existing report out of the way first, and accept only a regular file this
    // run created (mtime >= run start).
    const runStart = Date.now();
    moveAsidePlanted(STRYKER_REPORT);
    // `--jsonReporter.fileName` is not a CLI option (current Stryker rejects it:
    // "unknown option '--jsonReporter.fileName'"), so every run died before
    // mutating and reported "no report". The json reporter's default output is
    // reports/mutation/mutation.json in the project directory.
    const cmd = `cd ${SCAN_TARGET} && npx --yes @stryker-mutator/core run ` +
      `--reporters json ` +
      `--concurrency 2 --tempDirName ${claimRepoCodeScratch('stryker', join(tmpdir(), 'stryker-tmp'))} ` +
      `|| true`;

    // Stryker's output is kept (stderr was `2>/dev/null`): when no report appears, it is the only
    // place that says why.
    let run: { stdout?: unknown; stderr?: unknown } | undefined;
    try {
      run = await execAsync(cmd, { maxBuffer: 100 * 1024 * 1024, timeout: STRYKER_STEP_TIMEOUT_MS });
    } catch (error) {
      const e = error as ArgvExecError;
      // Stopped by the step's own time limit (not an output overflow, not a refused start): said in plain words.
      if (e.killed === true && e.code !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        logger.warn({ timeoutMs: STRYKER_STEP_TIMEOUT_MS }, 'stryker: the run was stopped at its time limit');
        return strykerStoppedAtLimit(typeof e.stdout === 'string' ? e.stdout : '', startTime);
      }
      throw error;
    }

    // Parse report
    const reportPath = STRYKER_REPORT;
    if (!isFreshReport(reportPath, runStart)) {
      logger.warn('Stryker wrote no report');
      const text = (v: unknown) => (typeof v === 'string' ? v : '');
      const said = toolErrorSummary(`${text(run?.stdout)}\n${text(run?.stderr)}`);
      return {
        scanner: 'stryker',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'Stryker wrote no report, so there is no mutation score: the result is unknown. '
          + (said ? `Stryker reported: ${said}` : 'Stryker printed no error.'),
      };
    }

    const reportRaw = await readFile(reportPath, 'utf-8');
    const report: StrykerReport = JSON.parse(reportRaw);

    // Calculate overall stats
    let totalMutants = 0;
    let testedMutants = 0;
    let killed = 0;
    let survived = 0;
    let noCoverage = 0;
    let timeout = 0;

    for (const [filePath, fileData] of Object.entries(report.files || {})) {
      const fileMutants = fileData.mutants || [];
      const fileKilled = fileMutants.filter(m => m.status === 'Killed' || m.status === 'Timeout').length;
      const fileSurvived = fileMutants.filter(m => m.status === 'Survived').length;
      const fileNoCoverage = fileMutants.filter(m => m.status === 'NoCoverage').length;
      // Per-file and overall scores are over TESTED mutants only.
      const fileTotal = fileMutants.filter(m => TESTED_STATUSES.has(m.status)).length;

      totalMutants += fileMutants.length;
      testedMutants += fileTotal;
      killed += fileKilled;
      survived += fileSurvived;
      noCoverage += fileNoCoverage;
      timeout += fileMutants.filter(m => m.status === 'Timeout').length;

      if (fileTotal === 0) continue;

      const fileScore = Math.round((fileKilled / fileTotal) * 100);
      const cleanPath = filePath.replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');

      // Only report files with poor mutation scores
      if (fileScore < STRYKER_FILE_SCORE_FLOOR) {
        // Report up to 5 survived mutants per file as specific findings
        const survivedMutants = fileMutants.filter(m => m.status === 'Survived').slice(0, STRYKER_MAX_PER_FILE);

        for (const mutant of survivedMutants) {
          findings.push({
            ruleId: 'MUTATION-001',
            severity: mutationScoreToSeverity(fileScore),
            title: `Survived mutant: ${mutant.mutatorName} in ${cleanPath}:${mutant.location.start.line}`,
            description: `A mutation (${mutant.mutatorName}) at line ${mutant.location.start.line} was not caught by any test. ` +
              `This means changing the code logic at this location does not cause any test to fail. ` +
              `Mutation score for this file: ${fileScore}% (${fileKilled}/${fileTotal} mutants killed). ` +
              `AI-generated code often produces tests that achieve high coverage but low mutation scores.`,
            filePath: cleanPath,
            lineNumber: mutant.location.start.line,
            columnNumber: mutant.location.start.column,
            codeSnippet: mutant.replacement ? `Mutator: ${mutant.mutatorName}\nReplacement: ${mutant.replacement}` : null,
            cweId: null,
            owaspCategory: null,
            fixAvailable: true,
            fixDescription: `Add a test that validates the logic at line ${mutant.location.start.line}. ` +
              `The ${mutant.mutatorName} mutator changed the code and no test detected the change.`,
            metadata: {
              mutantId: mutant.id,
              mutatorName: mutant.mutatorName,
              mutantStatus: mutant.status,
              fileMutationScore: fileScore,
              fileKilled: fileKilled,
              fileTotal: fileTotal,
            },
          });
        }
      }
    }

    // Survived mutants that became no finding: in a file at or above the score
    // floor, or past the cap of one file. Counted from the report.
    let survivedAboveFloor = 0;
    let survivedInLowFiles = 0;
    for (const fileMutants of Object.values(report.files || {}).map((f) => f.mutants || [])) {
      const tested = fileMutants.filter((m) => TESTED_STATUSES.has(m.status)).length;
      if (tested === 0) continue;
      const fileScore = Math.round((fileMutants.filter((m) => m.status === 'Killed' || m.status === 'Timeout').length / tested) * 100);
      const s = fileMutants.filter((m) => m.status === 'Survived').length;
      if (fileScore < STRYKER_FILE_SCORE_FLOOR) survivedInLowFiles += s; else survivedAboveFloor += s;
    }
    const survivedFindings = findings.length;

    // No mutant was tested: an empty report (`{"files":{}}`), or every mutant a
    // CompileError/RuntimeError. There is no score, so this is neither a
    // 0% finding nor a clean pass.
    if (testedMutants === 0) {
      return {
        scanner: 'stryker',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: totalMutants === 0
          ? 'Stryker\'s report has no mutants, so mutation testing measured nothing. The result is unknown, not clean.'
          : `Stryker generated ${totalMutants} mutant(s) and none was tested (all CompileError/RuntimeError/Ignored), so the mutation score is unknown.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify({ totalMutants, testedMutants }),
      };
    }

    const overallScore = Math.round((killed / testedMutants) * 100);

    // Emit a warning finding when overall mutation score is below the configurable threshold
    if (overallScore < mutationScoreThreshold) {
      findings.push({
        ruleId: 'MUTATION-THRESHOLD',
        severity: mutationScoreToSeverity(overallScore),
        title: `Mutation score ${overallScore}% is below ${mutationScoreThreshold}% threshold`,
        description: `Overall mutation score is ${overallScore}% (${killed}/${testedMutants} tested mutants killed). ` +
          `The configured threshold is ${mutationScoreThreshold}%. ` +
          `A low mutation score means tests do not effectively validate code logic — ` +
          `mutations (deliberate code changes) survive without causing test failures. ` +
          `This is common with AI-generated tests that achieve high line coverage but low assertion quality.`,
        filePath: 'package.json',
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: `Improve test assertions to kill more mutants. Target: ${mutationScoreThreshold}%+ mutation score.`,
        metadata: {
          mutationScore: overallScore,
          threshold: mutationScoreThreshold,
          killed,
          survived,
          noCoverage,
          totalMutants,
          testedMutants,
        },
      });
    }

    logger.info({
      overallScore,
      mutationScoreThreshold,
      totalMutants,
      killed,
      survived,
      noCoverage,
      findingsCount: findings.length,
    }, 'Stryker mutation testing completed');

    return {
      scanner: 'stryker',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify({
        mutationScore: overallScore,
        totalMutants,
        killed,
        survived,
        noCoverage,
        timeout,
      }),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'stryker.result-cap',
            what: `Survived mutants past the first ${STRYKER_MAX_PER_FILE} of a file: the files below the score floor have ${survivedInLowFiles}, ${survivedFindings} became findings. The mutation score counts every mutant.`,
            why: 'Bounds the findings one file adds; the score already says how many survived.',
            source: `the adapter: STRYKER_MAX_PER_FILE (${STRYKER_MAX_PER_FILE}) in backend/src/services/scanners/stryker.ts`,
          }, survivedInLowFiles, survivedFindings, 'mutants'),
          leftOutCounted({
            rule: 'stryker.file-score-floor',
            what: `Survived mutants in files whose mutation score is ${STRYKER_FILE_SCORE_FLOOR}% or more: none becomes a finding. The mutation score counts them.`,
            why: 'A file most of whose mutants are killed is reported through the overall score, not mutant by mutant.',
            source: `the adapter: STRYKER_FILE_SCORE_FLOOR (${STRYKER_FILE_SCORE_FLOOR}) in backend/src/services/scanners/stryker.ts`,
          }, survivedAboveFloor, 'mutants'),
        ),
        checksPerformed: [
          'JavaScript/TypeScript mutation testing',
          'Test quality validation via mutation score',
          'Survived mutant identification',
          'Code coverage gap detection',
          `Mutation score threshold check (${mutationScoreThreshold}%)`,
        ],
        scanScope: `Mutation analysis of ${Object.keys(report.files || {}).length} source files, ${totalMutants} mutants generated`,
        filesAnalyzed: Object.keys(report.files || {}).length,
        rulesEvaluated: totalMutants,
        configuration: `Concurrency: 2, Mutation score: ${overallScore}%, Threshold: ${mutationScoreThreshold}%`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Stryker scan failed');
    return {
      scanner: 'stryker',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
