import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, type ArgvExecError } from './argv-exec.js';
import { isToolRefused } from './spawn/chokepoint.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
const logger = createLogger('scanner-typos');

const SCAN_TARGET = '/scan-target';
/** The most typos that become findings. */
export const TYPOS_MAX_FINDINGS = 100;

interface TyposResult {
  type?: string;
  path: string;
  line_num: number;
  byte_offset: number;
  typo: string;
  corrections: string[];
  context?: {
    kind: string;
    data: string;
  };
}

/**
 * The exit status line the command appends: typos prints NOTHING when the tree
 * is clean, so without the status a crash or a missing binary read exactly
 * like a clean run. typos 1.44 exits 0 when clean and 2 when it found typos
 * (measured in the scanner image); the shell gives 127 for a missing binary.
 */
const EXIT_LINE = /^typos-exit:(\d+)$/m;

export async function runTypos(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // `typos ...; echo "typos-exit:$?"`, without the shell: the exit status
    // (127 when the binary is missing, as the shell reported it) is appended.
    let raw: string;
    try {
      raw = `${(await execArgv('typos', 'typos', ['--format', 'json', '.'], { cwd: SCAN_TARGET, maxBuffer: 10 * 1024 * 1024, timeout: 60000 })).stdout}\ntypos-exit:0`;
    } catch (error) {
      const e = error as ArgvExecError;
      if (isToolRefused(e) || e.killed || e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw e;
      const status = e.code === 'ENOENT' ? 127 : typeof e.code === 'number' ? e.code : null;
      raw = `${e.stdout ?? ''}${status === null ? '' : `\ntypos-exit:${status}`}`;
    }
    const exit = raw.match(EXIT_LINE);
    const exitCode = exit ? Number(exit[1]) : null;
    const stdout = raw.replace(EXIT_LINE, '');

    if (!stdout.trim()) {
      if (exitCode === 0) {
        return { scanner: 'typos', success: true, findings: [], duration: Date.now() - startTime, rawOutput: 'No typos found (typos exited 0)' };
      }
      if (exitCode === 127) {
        return {
          scanner: 'typos', success: true, skipped: true, skipReason: 'tool_not_installed',
          skipHint: 'the typos binary was not found, so no spelling check ran',
          findings: [], duration: Date.now() - startTime,
        };
      }
      return {
        scanner: 'typos', success: false, findings: [], duration: Date.now() - startTime,
        error: exitCode === null
          ? 'typos printed nothing and no exit status, so the run cannot be shown to have checked anything'
          : `typos exited ${exitCode} without reporting anything, so no spelling check is shown to have run`,
      };
    }

    const parsed = stdout.trim().split('\n').filter(Boolean).map(line => {
      try { return JSON.parse(line); } catch { return null; }
    }).filter(Boolean) as Array<Partial<TyposResult>>;

    // Output that is not one JSON record per line is not a typos report.
    if (parsed.length === 0) {
      return {
        scanner: 'typos', success: false, findings: [], duration: Date.now() - startTime,
        error: 'typos output has no JSON records, so the result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    // REQ-SB-SEC-073: `typos --format json` emits one object per line across
    // SEVERAL record types — `typo`, `binary_file`, `file_type`, `parse_error`.
    // Only `typo` records carry `corrections`. The previous code read
    // `entry.corrections.length` on every record, so a repo containing a single
    // binary file threw a TypeError that the outer catch reported as
    // `success: false` — the scanner failed on a data shape rather than on
    // config, and coverage assessment then counted a healthy run as an errored
    // analyzer. Guard the exact access that threw, keyed on the SHAPE rather
    // than on the `type` token so a future record type cannot resurrect this.
    const results: TyposResult[] = parsed.filter(
      (entry): entry is TyposResult =>
        typeof entry.typo === 'string' && Array.isArray(entry.corrections)
    );

    const droppedRecords = parsed.length - results.length;
    if (droppedRecords > 0) {
      // Not silent: a non-typo record is expected and benign, but the count is
      // the only evidence that parsing saw them at all.
      logger.debug({ droppedRecords }, 'ignored non-typo records in typos output');
    }

    for (const entry of results.slice(0, TYPOS_MAX_FINDINGS)) {
      const cleanPath = (entry.path || '').replace(`${SCAN_TARGET}/`, '').replace(/^\.\//, '');
      const corrections = entry.corrections.length > 0 ? entry.corrections.join(', ') : 'unknown';

      findings.push({
        ruleId: 'TYPOS-SPELLING',
        severity: 'info',
        title: `Typo: "${entry.typo}" should be "${corrections}"`,
        description: `Found typo "${entry.typo}" in ${entry.context?.kind || entry.type || 'source'}. Suggested correction${entry.corrections.length > 1 ? 's' : ''}: ${corrections}.`,
        filePath: cleanPath || null,
        lineNumber: entry.line_num || null,
        columnNumber: null,
        codeSnippet: entry.context?.data || null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: `Replace "${entry.typo}" with "${corrections}".`,
        metadata: {
          typo: entry.typo,
          corrections: entry.corrections,
          contextKind: entry.context?.kind || entry.type,
          byteOffset: entry.byte_offset,
        },
      });
    }

    // What typos left out. Measured (typos-cli 1.44.0): it prints a
    // `binary_file` record for each file it does not check as binary; it does
    // not enter hidden files and directories; and when the target has a .git
    // it leaves out what .gitignore names (without .git, those are checked).
    const binaries = parsed.filter((r) => (r as { type?: unknown }).type === 'binary_file' && typeof r.path === 'string')
      .map((r) => (r.path as string).replace(`${SCAN_TARGET}/`, '').replace(/^\.\//, ''));
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    const listed = listing.paths.map((p) => p.replace(`${SCAN_TARGET}/`, ''));
    const leftOut = leftOutList(
      leftOutByCap({
        rule: 'typos.result-cap',
        what: `Typos past the first ${TYPOS_MAX_FINDINGS}: typos reported ${results.length}, the first ${TYPOS_MAX_FINDINGS} became findings.`,
        why: 'Bounds the findings one spelling check adds to a scan.',
        source: `the adapter: TYPOS_MAX_FINDINGS (${TYPOS_MAX_FINDINGS}) in backend/src/services/scanners/typos.ts`,
      }, results.length, findings.length),
      leftOutCounted({
        rule: 'typos.binary-files',
        what: 'Files typos found to be binary are not checked (its `binary_file` records).',
        why: 'Spelling applies to text.',
        source: 'the tool\'s own default: typos skips binary files unless `--binary` is given',
      }, binaries.length, 'files', binaries),
      listing.status === 'failed'
        ? leftOutUncounted({
            rule: 'typos.hidden-files',
            what: 'Hidden files and the files under hidden directories (.github/, .vscode/, ...) are not checked. Not counted: the file walk of the scan target failed.',
            why: 'typos\'s default: hidden files are mostly tool configuration.',
            source: 'the tool\'s own default: typos leaves out hidden files unless `--hidden` is given',
          }, 'files')
        : leftOutFiles({
            rule: 'typos.hidden-files',
            what: `Hidden files and the files under hidden directories (.github/, .vscode/, ...) are not checked. Counted in the scan's file listing (which itself leaves out .git/).${listing.status === 'truncated' ? ' The file listing was cut at its limit, so this is a lower bound.' : ''}`,
            countKind: listing.status === 'truncated' ? 'lower-bound' : undefined,
            why: 'typos\'s default: hidden files are mostly tool configuration.',
            source: 'the tool\'s own default: typos leaves out hidden files unless `--hidden` is given',
          }, listed, (p) => p.split('/').some((seg) => seg.startsWith('.'))),
      leftOutUncounted({
        rule: 'typos.gitignore',
        what: 'Files named by .gitignore are not checked when the target has a .git (measured: checked when it has none). Not counted: typos does not report the files it left out.',
        why: 'Ignored files are not part of the repository.',
        source: 'the tool\'s own default: typos respects .gitignore',
      }, 'files'),
    );

    logger.info({ findingsCount: findings.length }, 'typos scan completed');
    return {
      scanner: 'typos', success: true, findings, duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut,
        checksPerformed: ['Source code spelling analysis', 'Identifier typo detection', 'Comment typo detection', 'String literal typo detection'],
        scanScope: 'All files in project directory',
      },
    };
  } catch (error) {
    logger.error({ error }, 'typos scan failed');
    return { scanner: 'typos', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
