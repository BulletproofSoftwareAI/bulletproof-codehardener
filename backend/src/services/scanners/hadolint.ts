import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { leftOutFiles, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-hadolint');

const SCAN_TARGET = '/scan-target';

interface HadolintResult {
  line: number;
  code: string;
  message: string;
  column: number;
  file: string;
  level: string;
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/** A hadolint result is a finding only with a rule code and a message. */
const isRealHadolintResult = (r: unknown): r is HadolintResult =>
  !!r && typeof r === 'object' && nonEmpty((r as HadolintResult).code) && nonEmpty((r as HadolintResult).message);

function mapSeverity(level: string): Severity {
  const map: Record<string, Severity> = {
    error: 'high',
    warning: 'medium',
    info: 'info',
    style: 'info',
  };
  return map[level.toLowerCase()] || 'info';
}

const inNodeModules = (rel: string) => rel.split('/').slice(0, -1).includes('node_modules');

/**
 * Every regular file named `Dockerfile*` in the target, at any depth, relative
 * to it and in path order: `all`, and `lint`, the ones hadolint is run on (not
 * under node_modules/). `.git` is never entered. `-print0`: a name is never
 * split, whatever characters it holds. A find stopped by its time or output
 * bound throws (execArgvTolerant), so a failed search is never "no Dockerfile";
 * an unreadable directory is skipped, as find does, with the rest listed.
 */
async function findDockerfiles(): Promise<{ all: string[]; lint: string[] }> {
  const { stdout } = await execArgvTolerant('hadolint', 'find',
    [SCAN_TARGET, '-name', '.git', '-prune', '-o', '-type', 'f', '-name', 'Dockerfile*', '-print0'],
    { timeout: 30000, maxBuffer: 20 * 1024 * 1024 },
  );
  const prefix = `${SCAN_TARGET}/`;
  // Output with no NUL is read by line, as vale's listDocs does.
  const all = stdout.split(stdout.includes('\0') ? '\0' : '\n')
    .filter((p) => p.startsWith(prefix))
    .map((p) => p.slice(prefix.length))
    .filter((p) => p !== '' && !p.split('/').includes('..'))
    .sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  return { all, lint: all.filter((p) => !inNodeModules(p)) };
}

export async function runHadolint(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Every Dockerfile at any depth. The old `find -maxdepth 4` missed deeper
    // ones (measured, hadolint 2.14.0: a lone a/b/c/d/Dockerfile gave
    // `no_matching_files`, and `hadolint` on it reports DL3007, DL3008,
    // DL3015), and a failed find read as "no Dockerfile". The files are the
    // list hadolint is run on, so this is a walk of its own: the scan's file
    // listing leaves out build/, dist/, vendor/ and more, which this never did.
    const found = await findDockerfiles();
    const dockerfileList = found.lint.map((r) => `${SCAN_TARGET}/${r}`);
    const leftOut = leftOutList(
      leftOutFiles({
        rule: 'hadolint.node-modules',
        what: 'Dockerfiles under a node_modules/ directory (at any depth) are not linted.',
        why: 'They belong to installed dependencies, not to this project.',
        source: 'the adapter: `-not -path */node_modules/*` on the Dockerfile search in backend/src/services/scanners/hadolint.ts',
      }, found.all, inNodeModules),
    );

    if (dockerfileList.length === 0) {
      return {
        scanner: 'hadolint',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: found.all.length > 0
          ? `The only Dockerfiles (${found.all.length}) are under node_modules/, which hadolint is not run on — there is no Dockerfile of this project to lint`
          : 'No Dockerfile found — Hadolint lints Dockerfiles for best practices',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Dockerfiles found',
      };
    }

    let rawOutput = '';
    let linted = 0;
    const notLinted: string[] = [];

    for (const dockerfile of dockerfileList) {
      const relPath = dockerfile.replace(`${SCAN_TARGET}/`, '');
      try {
        // No shell: dockerfile is a NAME from the untrusted repo — one argv element.
        const { stdout, stderr } = await execArgvTolerant('hadolint',
          'hadolint',
          ['--format', 'json', dockerfile],
          { maxBuffer: 10 * 1024 * 1024, timeout: 30000 }
        );

        rawOutput += `--- ${relPath} ---\n${stdout}\n`;

        // hadolint 2.14 prints `[]` for a clean Dockerfile and a JSON array of
        // results otherwise, even for one it cannot parse (DL1000). No output
        // means it did not lint the file (missing binary, unreadable file).
        if (!stdout.trim()) {
          notLinted.push(`${relPath}: ${scrubDiagnostic((stderr || '').trim().split('\n')[0] ?? '', 300) || 'hadolint printed nothing'}`);
          continue;
        }
        const results: unknown = JSON.parse(stdout);
        if (!Array.isArray(results)) {
          notLinted.push(`${relPath}: hadolint output is not a JSON array`);
          continue;
        }
        linted++;
        for (const result of results.filter(isRealHadolintResult)) {
          findings.push({
            ruleId: result.code,
            severity: mapSeverity(result.level),
            title: `${result.code}: ${result.message.slice(0, 100)}`,
            description: result.message,
            filePath: relPath,
            lineNumber: result.line,
            columnNumber: result.column || null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A05:2021-Security Misconfiguration',
            fixAvailable: true,
            fixDescription: `Address Hadolint rule ${result.code}. See https://github.com/hadolint/hadolint/wiki/${result.code}`,
            metadata: { level: result.level, rule: result.code },
          });
        }
      } catch (err) {
        logger.warn({ error: err, file: relPath }, 'Hadolint failed on file');
        notLinted.push(`${relPath}: ${err instanceof Error ? scrubDiagnostic(err.message, 300) : 'hadolint output could not be read'}`);
      }
    }

    logger.info({ findingsCount: findings.length, dockerfiles: dockerfileList.length, linted, notLinted: notLinted.length }, 'Hadolint scan completed');

    if (linted === 0) {
      return {
        scanner: 'hadolint',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput,
        error: `hadolint linted none of the ${dockerfileList.length} Dockerfile(s), so none was checked. First: ${notLinted[0] ?? '(none)'}`,
      };
    }

    return {
      scanner: 'hadolint',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput,
      ...analysisIncomplete('hadolint', notLinted.length, 'Dockerfile(s) it did not lint', notLinted[0] ?? null),
      evidence: {
        leftOut,
        checksPerformed: [
          'Dockerfile instruction ordering',
          'Base image pinning',
          'Package manager best practices',
          'Shell best practices (ShellCheck integration)',
          'Layer optimization',
          'Security anti-pattern detection',
        ],
        scanScope: `Dockerfile best-practice linting of ${dockerfileList.length} file(s)`,
        filesAnalyzed: linted,
        configuration: 'Default Hadolint rules',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Hadolint scan failed');
    return {
      scanner: 'hadolint',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
