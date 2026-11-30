import { readFile } from 'fs/promises';
import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { moveAsidePlanted } from './report-files.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('pitest', command, options);
const logger = createLogger('scanner-pitest');

const SCAN_TARGET = '/scan-target';
/** The most survived mutants that become findings, and the most of one class. */
export const PITEST_MAX_FINDINGS = 20;
export const PITEST_MAX_PER_CLASS = 3;

/**
 * A Java test file as the old probe matched it (`find -path '*\/test*\/*.java'
 * -not -path '*\/build/*' -not -path '*\/target/*'`): a `.java` file below a
 * directory whose name starts with `test`, outside build/ and target/.
 * Exported for the adapter test.
 */
export function isJavaTestFile(abs: string): boolean {
  return /\/test[^/]*\/(.*\/)?[^/]*\.java$/.test(abs) && !/\/(build|target)\//.test(abs);
}

function mutationScoreToSeverity(score: number): Severity {
  if (score < 30) return 'high';
  if (score < 70) return 'medium';
  return 'low';
}

interface PitestMutation {
  detected: boolean;
  status: 'KILLED' | 'SURVIVED' | 'NO_COVERAGE' | 'TIMED_OUT' | 'NON_VIABLE' | 'MEMORY_ERROR' | 'RUN_ERROR';
  numberOfTestsRun: number;
  sourceFile: string;
  mutatedClass: string;
  mutatedMethod: string;
  methodDescription: string;
  lineNumber: number;
  mutator: string;
  indexes: number[];
  block: number;
  killingTest?: string;
  description: string;
}

export async function runPitest(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    const hasMaven = existsSync(`${SCAN_TARGET}/pom.xml`);
    const hasGradle = existsSync(`${SCAN_TARGET}/build.gradle`) || existsSync(`${SCAN_TARGET}/build.gradle.kts`);

    if (!hasMaven && !hasGradle) {
      return {
        scanner: 'pitest',
        success: true,
        skipped: true,
        skipReason: 'no_java_project',
        skipHint: 'No pom.xml or build.gradle found — Pitest requires a Maven or Gradle Java project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Not a Java/JVM project (no pom.xml or build.gradle)',
      };
    }

    // Check for test files, from the one file walk at any depth. The old probe
    // was `find -maxdepth 5`, and Maven's own layout puts a test of package
    // com.example.foo at src/test/java/com/example/foo/BarTest.java, depth 7
    // (measured 2026-11-15: the probe found nothing there), so a project with
    // tests got the HIGH finding "No Java test files found". A walk that failed
    // is not evidence that the project has no tests: a loud error, never a
    // finding. A walk cut at its limit that shows none proves nothing either:
    // pitest then decides.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'pitest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Java tests is unknown. pitest was NOT run.',
      };
    }
    const hasTests = listing.paths.some(isJavaTestFile) || listing.status === 'truncated';

    if (!hasTests) {
      findings.push({
        ruleId: 'MUTATION-003',
        severity: 'high',
        title: 'No Java test files found for mutation testing',
        description: 'No Java test files were found in the project. ' +
          'Without tests, mutation testing cannot validate code quality.',
        filePath: hasMaven ? 'pom.xml' : 'build.gradle',
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Add unit tests using JUnit 5 or TestNG.',
        metadata: { mutationScore: 0, reason: 'no-tests' },
      });

      return {
        scanner: 'pitest',
        success: true,
        findings,
        duration: Date.now() - startTime,
        rawOutput: 'No Java test files found',
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('pitest', startTime);
    if (notOptedIn) return notOptedIn;

    // Run pitest via Maven or Gradle
    let cmd: string;
    let reportPath: string;

    if (hasMaven) {
      cmd = `cd ${SCAN_TARGET} && mvn -q org.pitest:pitest-maven:mutationCoverage ` +
        `-DoutputFormats=XML -DtimestampedReports=false ` +
        `-Dthreads=2 -DmutationThreshold=0 ` +
        `2>/dev/null || true`;
      reportPath = `${SCAN_TARGET}/target/pit-reports/mutations.xml`;
    } else {
      cmd = `cd ${SCAN_TARGET} && ./gradlew pitest --no-daemon -q 2>/dev/null || true`;
      reportPath = `${SCAN_TARGET}/build/reports/pitest/mutations.xml`;
    }

    // mutations.xml lands inside the repo, which could commit one: move any
    // existing report aside so a pitest that never ran cannot be answered by it.
    moveAsidePlanted(reportPath);
    await execAsync(cmd, { maxBuffer: 100 * 1024 * 1024, timeout: 300000 });

    // Parse XML mutations report
    if (!existsSync(reportPath)) {
      logger.warn('pitest produced no report — pitest plugin may not be configured');
      return {
        scanner: 'pitest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'pitest produced no mutations.xml report. Add pitest-maven plugin to pom.xml or gradle-pitest-plugin to build.gradle.',
      };
    }

    const xmlContent = await readFile(reportPath, 'utf-8');

    // Simple XML parser for pitest mutations
    const mutations: PitestMutation[] = [];
    const mutationRegex = /<mutation detected="(true|false)" status="(\w+)" numberOfTestsRun="(\d+)">([\s\S]*?)<\/mutation>/g;
    let match;

    while ((match = mutationRegex.exec(xmlContent)) !== null) {
      const body = match[4];
      const getValue = (tag: string) => {
        const m = body.match(new RegExp(`<${tag}>([^<]*)</${tag}>`));
        return m ? m[1] : '';
      };

      // A mutant is identified by its class and line; an entry without them
      // (`<mutation ...></mutation>`) names nothing and is neither counted nor reported.
      const mutatedClass = getValue('mutatedClass').trim();
      const lineNumber = parseInt(getValue('lineNumber')) || 0;
      if (!mutatedClass || lineNumber <= 0) continue;

      mutations.push({
        detected: match[1] === 'true',
        status: match[2] as PitestMutation['status'],
        numberOfTestsRun: parseInt(match[3]),
        sourceFile: getValue('sourceFile'),
        mutatedClass,
        mutatedMethod: getValue('mutatedMethod'),
        methodDescription: getValue('methodDescription'),
        lineNumber,
        mutator: getValue('mutator').replace(/^org\.pitest\.mutationtest\.engine\.gregor\.mutators\./, ''),
        indexes: [],
        block: 0,
        killingTest: getValue('killingTest') || undefined,
        description: getValue('description'),
      });
    }

    const totalMutants = mutations.length;
    const killed = mutations.filter(m => m.status === 'KILLED' || m.status === 'TIMED_OUT').length;
    const survived = mutations.filter(m => m.status === 'SURVIVED').length;
    const noCoverage = mutations.filter(m => m.status === 'NO_COVERAGE').length;
    // A report with no identifiable mutant is not a mutation test result.
    if (totalMutants === 0) {
      return {
        scanner: 'pitest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'pitest wrote a mutations.xml with no identifiable mutant, so mutation testing did NOT produce a result.',
        rawOutput: xmlContent.slice(0, 2000),
      };
    }

    const overallScore = Math.round((killed / totalMutants) * 100);

    // Group survived mutants by class
    const survivedByClass = new Map<string, PitestMutation[]>();
    for (const m of mutations.filter(m => m.status === 'SURVIVED')) {
      const key = m.mutatedClass;
      if (!survivedByClass.has(key)) survivedByClass.set(key, []);
      survivedByClass.get(key)!.push(m);
    }

    // Create findings for survived mutants (up to 20 total, 3 per class)
    let findingCount = 0;
    for (const [className, classMutants] of survivedByClass) {
      if (findingCount >= PITEST_MAX_FINDINGS) break;

      for (const mutant of classMutants.slice(0, PITEST_MAX_PER_CLASS)) {
        if (findingCount >= PITEST_MAX_FINDINGS) break;
        findingCount++;

        const filePath = mutant.sourceFile || className.replace(/\./g, '/') + '.java';

        findings.push({
          ruleId: 'MUTATION-003',
          severity: mutationScoreToSeverity(overallScore),
          title: `Survived mutant: ${mutant.mutator} in ${className}:${mutant.lineNumber}`,
          description: `A ${mutant.mutator} mutation in method ${mutant.mutatedMethod}() at line ${mutant.lineNumber} ` +
            `was not detected by any test. ${mutant.description ? `Mutation: ${mutant.description}. ` : ''}` +
            `Overall mutation score: ${overallScore}% (${killed}/${totalMutants} killed).`,
          filePath,
          lineNumber: mutant.lineNumber,
          columnNumber: null,
          codeSnippet: `Class: ${className}\nMethod: ${mutant.mutatedMethod}\nMutator: ${mutant.mutator}`,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Add a test for ${className}.${mutant.mutatedMethod}() that validates the logic at line ${mutant.lineNumber}.`,
          metadata: {
            mutator: mutant.mutator,
            mutatedClass: className,
            mutatedMethod: mutant.mutatedMethod,
            overallMutationScore: overallScore,
          },
        });
      }
    }

    logger.info({ overallScore, totalMutants, killed, survived, noCoverage, findingsCount: findings.length }, 'pitest scan completed');

    return {
      scanner: 'pitest',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify({ mutationScore: overallScore, totalMutants, killed, survived, noCoverage }),
      evidence: {
        leftOut: leftOutList(leftOutByCap({
          rule: 'pitest.result-cap',
          what: `Survived mutants past the caps (${PITEST_MAX_PER_CLASS} per class, ${PITEST_MAX_FINDINGS} in all): pitest reported ${survived} survived, ${findings.length} became findings. The mutation score counts every mutant.`,
          why: 'Bounds the findings one mutation run adds to a scan; the score already says how many survived.',
          source: `the adapter: PITEST_MAX_PER_CLASS (${PITEST_MAX_PER_CLASS}) and PITEST_MAX_FINDINGS (${PITEST_MAX_FINDINGS}) in backend/src/services/scanners/pitest.ts`,
        }, survived, findings.length, 'mutants')),
        checksPerformed: [
          'Java mutation testing',
          'Test quality validation via mutation score',
          'Survived mutant identification per class/method',
        ],
        scanScope: `Mutation analysis of Java source, ${totalMutants} mutants generated across ${survivedByClass.size} classes`,
        // C1 (CISO review 2026-08-15). `filesAnalyzed: survivedByClass.size` was
        // here, and it is NOT a count of files analyzed — it is a count of classes
        // with SURVIVING mutants. A perfect mutation score makes it 0,
        // `applyFileInventoryCounts` marks that 0 as a scanner-provenanced
        // measurement, and REQ-SB-061 reads it as an analyzer that read NOTHING —
        // so the better the test suite, the louder the coverage failure.
        //
        // pitest reports mutants and classes, not files read, so the honest evidence
        // is NO COUNT: absent is not measured, which is a different fact from zero.
        // The real quantities are already in `rulesEvaluated` and `scanScope`.
        rulesEvaluated: totalMutants,
        configuration: `Threads: 2, Build: ${hasMaven ? 'Maven' : 'Gradle'}, Mutation score: ${overallScore}%`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'pitest scan failed');
    return {
      scanner: 'pitest',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
