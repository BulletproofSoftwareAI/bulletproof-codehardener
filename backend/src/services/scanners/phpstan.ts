import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutByCap, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('phpstan', command, options);
const logger = createLogger('scanner-phpstan');

const SCAN_TARGET = '/scan-target';
/** The most messages that become findings. */
export const PHPSTAN_MAX_FINDINGS = 200;
/** The rule level the adapter runs PHPStan at (`--level`; PHPStan's levels run 0 to 10). */
const PHPSTAN_LEVEL = 5;
/** A .php file under one of these is not the project's own PHP for the gate. */
const PHPSTAN_GATE_EXCLUDED: ReadonlySet<string> = new Set(['vendor', 'node_modules']);

interface PhpstanMessage {
  message: string;
  line: number;
  ignorable: boolean;
}

interface PhpstanFileEntry {
  errors: number;
  messages: PhpstanMessage[];
}

interface PhpstanResult {
  totals: {
    errors: number;
    file_errors: number;
  };
  files: Record<string, PhpstanFileEntry>;
  /** Errors not tied to a file (internal errors, configuration errors). */
  errors?: unknown[];
}

export async function runPhpstan(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there PHP of the project's own? From the one file walk, at any
    // depth (the old `find -maxdepth 4` missed a project whose PHP sits deeper:
    // measured 2026-11-15, a lone a/b/c/d/x.php was not found), leaving out
    // vendor/ and node_modules/ as the old gate did.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'phpstan',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has PHP source is unknown. PHPStan was NOT run.',
      };
    }
    const phpFiles = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, ''))
      .filter((p) => p.endsWith('.php') && !hasDirSegmentIn(p, PHPSTAN_GATE_EXCLUDED));
    // A truncated walk that shows no PHP file proves nothing: PHPStan then decides.
    if (phpFiles.length === 0 && listing.status === 'ok') {
      return {
        scanner: 'phpstan',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No .php files found (outside vendor/ and node_modules/) — PHPStan requires a PHP project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No PHP files found',
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('phpstan', startTime);
    if (notOptedIn) return notOptedIn;

    const { stdout } = await execAsync(
      `cd ${SCAN_TARGET} && phpstan analyse --error-format json --no-progress --level ${PHPSTAN_LEVEL} . 2>/dev/null || true`,
      { maxBuffer: 50 * 1024 * 1024, timeout: 300000 }
    );

    // `--error-format json` prints a report on every completed run, so no
    // output means PHPStan did not analyse anything (binary missing, crash).
    if (!stdout.trim()) {
      return {
        scanner: 'phpstan',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'PHPStan printed no report, so the PHP code was NOT analysed',
      };
    }

    let result: PhpstanResult;
    try {
      result = JSON.parse(stdout.trim());
    } catch {
      // e.g. a PHP fatal error printed instead of the report: not a clean run.
      logger.warn('Failed to parse PHPStan JSON output');
      return {
        scanner: 'phpstan',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `PHPStan output is not a JSON report, so the PHP code is not shown to be analysed: ${scrubDiagnostic(stdout.trim().split('\n')[0] ?? '', 300)}`,
        rawOutput: stdout.slice(0, 5000),
      };
    }
    if (!result || typeof result !== 'object' || Array.isArray(result)) {
      return {
        scanner: 'phpstan',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'PHPStan output is not a report object, so the result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    // Errors not tied to a file (e.g. "Internal error: ...") mean part of the
    // analysis did not complete; they used to be ignored.
    const generalErrors = Array.isArray(result.errors) ? result.errors.filter((e) => typeof e === 'string' && e.trim() !== '') as string[] : [];

    let count = 0;
    let reported = 0;
    for (const fileEntry of Object.values(result.files || {})) reported += Array.isArray(fileEntry?.messages) ? fileEntry.messages.length : 0;
    for (const [filePath, fileEntry] of Object.entries(result.files || {})) {
      for (const msg of fileEntry.messages || []) {
        if (count >= PHPSTAN_MAX_FINDINGS) break;

        const cleanPath = filePath.replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
        findings.push({
          ruleId: 'PHPSTAN-ERROR',
          severity: 'medium',
          title: `PHPStan: ${msg.message.slice(0, 100)}`,
          description: msg.message,
          filePath: cleanPath || null,
          lineNumber: msg.line || null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: null,
          fixAvailable: true,
          fixDescription: `Fix the PHP type/logic error reported by PHPStan at level ${PHPSTAN_LEVEL}.`,
          metadata: {
            ignorable: msg.ignorable,
          },
        });
        count++;
      }
      if (count >= PHPSTAN_MAX_FINDINGS) break;
    }

    const filesAnalyzed = Object.keys(result.files || {}).length;

    logger.info({ findingsCount: findings.length }, 'PHPStan scan completed');

    return {
      scanner: 'phpstan',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      ...analysisIncomplete('PHPStan', generalErrors.length, 'error(s) not tied to a file', generalErrors[0] ?? null),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'phpstan.result-cap',
            what: `PHPStan messages past the first ${PHPSTAN_MAX_FINDINGS}: PHPStan reported ${reported}, the first ${PHPSTAN_MAX_FINDINGS} became findings.`,
            why: 'Bounds the findings one analyser adds to a scan.',
            source: `the adapter: PHPSTAN_MAX_FINDINGS (${PHPSTAN_MAX_FINDINGS}) in backend/src/services/scanners/phpstan.ts`,
          }, reported, findings.length),
          leftOutUncounted({
            rule: 'phpstan.level-5',
            what: `The checks PHPStan adds above level ${PHPSTAN_LEVEL} (levels ${PHPSTAN_LEVEL + 1} to 10) did not run. Not counted: PHPStan does not report what a higher level would find.`,
            why: 'A middle level keeps the findings to type errors a project not written for PHPStan can act on.',
            source: `the adapter: \`phpstan analyse --level ${PHPSTAN_LEVEL}\``,
          }, 'levels'),
        ),
        filesAnalyzed: filesAnalyzed || undefined,
        checksPerformed: [
          'Type inference and checking',
          'Dead code detection',
          'Undefined variable detection',
          'Method call validation',
          'Return type verification',
          'Missing property type detection',
        ],
        scanScope: `PHP static analysis of ${filesAnalyzed} file(s) at level ${PHPSTAN_LEVEL}`,
        configuration: existsSync(`${SCAN_TARGET}/phpstan.neon`)
          ? 'Project phpstan.neon configuration'
          : `Default configuration at level ${PHPSTAN_LEVEL}`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'PHPStan scan failed');
    return {
      scanner: 'phpstan',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
