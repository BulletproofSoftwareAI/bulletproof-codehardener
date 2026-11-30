import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// No shell: actionlint runs with a fixed argv in the scan target.
const logger = createLogger('scanner-actionlint');

const SCAN_TARGET = '/scan-target';
/** The most errors that become findings. */
export const ACTIONLINT_MAX_FINDINGS = 100;

interface ActionlintError {
  message: string;
  filepath: string;
  line: number;
  column: number;
  kind: string;
  snippet: string;
}

const nonEmpty = (v: unknown): boolean => typeof v === 'string' && v.trim() !== '';

/**
 * An entry is a finding only when actionlint said WHAT is wrong (`message`) and
 * WHERE (`filepath`); actionlint 1.7 sets both on every error it reports. A `{}`
 * used to become "GitHub Actions: undefined". Exported for the adapter test.
 */
export function isRealActionlintEntry(entry: unknown): entry is ActionlintError {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  const e = entry as Partial<ActionlintError>;
  return nonEmpty(e.message) && nonEmpty(e.filepath);
}

function kindToSeverity(kind: string): Severity {
  if (kind === 'security' || kind === 'permissions') return 'high';
  if (kind === 'syntax' || kind === 'type') return 'medium';
  return 'low';
}

export async function runActionlint(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    if (!existsSync(`${SCAN_TARGET}/.github/workflows`)) {
      return { scanner: 'actionlint', success: true, skipped: true, skipReason: 'no_matching_files', skipHint: 'No .github/workflows directory found — actionlint requires GitHub Actions workflow files', findings: [], duration: Date.now() - startTime, rawOutput: 'No .github/workflows directory found' };
    }

    // stderr is kept: it is the only explanation when actionlint does not run
    // (e.g. "no project was found in any parent directories", exit 3, when the
    // checkout has no .git directory).
    const { stdout, stderr } = await execArgvTolerant('actionlint',
      'actionlint', ['-format', '{{json .}}'],
      { cwd: SCAN_TARGET, maxBuffer: 10 * 1024 * 1024, timeout: 30000 }
    );

    // actionlint 1.7.12 prints `[]` for clean workflows (measured in the scanner
    // image), so empty output means it did not check them.
    if (!stdout.trim() || stdout.trim() === 'null') {
      const said = scrubDiagnostic((stderr || '').trim().split('\n').filter(Boolean).slice(0, 3).join(' | '), 400);
      return {
        scanner: 'actionlint', success: false, findings: [], duration: Date.now() - startTime,
        error: `actionlint printed no report, so the workflows were NOT checked (it prints [] when they are clean). actionlint said: ${said || '(nothing)'}`,
      };
    }
    if (stdout.trim() === '[]') {
      return { scanner: 'actionlint', success: true, findings: [], duration: Date.now() - startTime, rawOutput: 'No issues found (actionlint printed [])' };
    }

    let errors: ActionlintError[];
    try {
      const parsed = JSON.parse(stdout.trim());
      errors = Array.isArray(parsed) ? parsed : [parsed];
    } catch {
      errors = stdout.trim().split('\n').filter(Boolean).map(line => {
        try { return JSON.parse(line); } catch { return null; }
      }).filter(Boolean) as ActionlintError[];
    }

    const parsedCount = errors.length;
    errors = errors.filter(isRealActionlintEntry);
    if (parsedCount > errors.length) {
      logger.warn({ dropped: parsedCount - errors.length }, 'actionlint entries without a message and file were dropped');
    }

    if (stdout.trim() && errors.length === 0) {
      logger.warn('actionlint produced output but no findings could be parsed');
      return {
        scanner: 'actionlint',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'actionlint produced non-empty output but JSON parsing yielded no findings',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    for (const err of errors.slice(0, ACTIONLINT_MAX_FINDINGS)) {
      const cleanPath = (err.filepath || '').replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
      findings.push({
        ruleId: `ACTIONLINT-${(err.kind || 'UNKNOWN').toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
        severity: kindToSeverity(err.kind),
        title: `GitHub Actions: ${err.message}`,
        description: `${err.message}${err.snippet ? `\n\nCode:\n${err.snippet}` : ''}`,
        filePath: cleanPath || null, lineNumber: err.line || null, columnNumber: err.column || null,
        codeSnippet: err.snippet || null, cweId: null, owaspCategory: null,
        fixAvailable: true, fixDescription: `Fix the ${err.kind || 'workflow'} issue in the GitHub Actions workflow file.`,
        metadata: { kind: err.kind },
      });
    }

    logger.info({ findingsCount: findings.length }, 'actionlint scan completed');
    return {
      scanner: 'actionlint', success: true, findings, duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut: leftOutList(leftOutByCap({
          rule: 'actionlint.result-cap',
          what: `actionlint errors past the first ${ACTIONLINT_MAX_FINDINGS}: actionlint reported ${errors.length}, the first ${ACTIONLINT_MAX_FINDINGS} became findings.`,
          why: 'Bounds the findings one linter adds to a scan.',
          source: `the adapter: ACTIONLINT_MAX_FINDINGS (${ACTIONLINT_MAX_FINDINGS}) in backend/src/services/scanners/actionlint.ts`,
        }, errors.length, findings.length)),
        checksPerformed: ['GitHub Actions workflow syntax validation', 'Action version pinning checks', 'Shell script validation', 'Expression type checking', 'Permissions analysis'],
        scanScope: '.github/workflows/*.yml files',
      },
    };
  } catch (error) {
    logger.error({ error }, 'actionlint scan failed');
    return { scanner: 'actionlint', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
