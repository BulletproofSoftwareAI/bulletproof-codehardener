import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant, execShell, testDir, type ShellExecOptions } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('conftest', command, options);
const logger = createLogger('scanner-conftest');

interface ConftestResult {
  filename: string;
  namespace: string;
  successes: number;
  failures: ConftestFailure[];
  warnings: ConftestWarning[];
  exceptions: ConftestException[];
}

interface ConftestFailure {
  msg: string;
  metadata?: Record<string, any>;
}

interface ConftestWarning {
  msg: string;
  metadata?: Record<string, any>;
}

interface ConftestException {
  msg: string;
}

/** An entry is a finding only when conftest gave its message; `{}` is not one. */
function hasMsg<T extends { msg?: unknown }>(e: T): e is T & { msg: string } {
  return !!e && typeof e === 'object' && typeof e.msg === 'string' && e.msg.trim() !== '';
}

/**
 * How many policy rules conftest evaluated against one file: its `successes`
 * plus every failure, warning and exception it listed. 0 means no rule applied
 * (e.g. the policies' package is not the namespace conftest evaluated).
 */
function rulesEvaluated(r: Partial<ConftestResult>): number {
  const n = (v: unknown) => (Array.isArray(v) ? v.length : 0);
  return (typeof r.successes === 'number' ? r.successes : 0) + n(r.failures) + n(r.warnings) + n(r.exceptions);
}

export async function runConftest(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for policy directory
    const policyCheck = testDir('/scan-target/policy') ? 'exists' : 'missing';

    if (policyCheck.trim() !== 'exists') {
      logger.info('No Conftest policy directory found');
      return {
        scanner: 'conftest',
        success: true,
        skipped: true,
        skipReason: 'no_policy_dir',
        skipHint: 'No policy/ directory found — Conftest requires Rego policies in a policy/ directory',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Conftest policy directory found',
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('conftest', startTime);
    if (notOptedIn) return notOptedIn;

    // Find configuration files to test
    const configPatterns = [
      'Dockerfile*',
      '*.yaml',
      '*.yml',
      '*.json',
      'terraform/*.tf',
      'k8s/*.yaml',
      'kubernetes/*.yaml',
    ];

    const rawOutputParts: string[] = [];
    let filesTested = 0;
    let rules = 0;
    const untested: string[] = [];

    for (const pattern of configPatterns) {
      const { stdout: filesFound } = await execAsync(
        `find /scan-target -name "${pattern}" -type f 2>/dev/null | grep -v node_modules | grep -v .git | head -20`
      );

      const files = filesFound.trim().split('\n').filter(Boolean);

      for (const file of files) {
        try {
          // No shell: file is a NAME from the untrusted repo — one argv element.
          const run = await execArgvTolerant('conftest',
            'conftest',
            ['test', file, '--policy', '/scan-target/policy', '--output', 'json'],
            { timeout: 30000 }
          );
          // `2>&1` merged stderr into stdout; kept merged so parsing is unchanged.
          const stdout = run.stdout + run.stderr;
          const stderr = '';

          const output = stdout || stderr;
          rawOutputParts.push(output);
          // conftest 0.71 prints a JSON array per tested file and `Error: ...`
          // (exit 1) when it cannot test it: unparsable input, or policies that
          // fail to load. That is a file NOT tested, never a clean one.
          if (!output.trim().startsWith('[')) {
            untested.push(`${file.replace('/scan-target/', '')}: ${scrubDiagnostic(output.trim().split('\n')[0] ?? '', 300) || '(no output)'}`);
            continue;
          }
          const results: ConftestResult[] = JSON.parse(output);
          filesTested++;

          for (const result of results) {
            rules += rulesEvaluated(result);
            // Process failures
            for (const failure of (result.failures || []).filter(hasMsg)) {
              findings.push({
                ruleId: 'CONFTEST-FAIL',
                severity: getSeverityFromMessage(failure.msg),
                title: `Conftest: Policy Violation`,
                description: failure.msg,
                filePath: result.filename.replace('/scan-target/', ''),
                lineNumber: null,
                columnNumber: null,
                codeSnippet: null,
                cweId: getCWEFromMessage(failure.msg),
                owaspCategory: getOWASPFromMessage(failure.msg),
                fixAvailable: true,
                fixDescription: 'Update configuration to comply with policy',
                metadata: {
                  namespace: result.namespace,
                  ...failure.metadata,
                },
              });
            }

            // Process warnings
            for (const warning of (result.warnings || []).filter(hasMsg)) {
              findings.push({
                ruleId: 'CONFTEST-WARN',
                severity: 'low',
                title: `Conftest: Policy Warning`,
                description: warning.msg,
                filePath: result.filename.replace('/scan-target/', ''),
                lineNumber: null,
                columnNumber: null,
                codeSnippet: null,
                cweId: null,
                owaspCategory: null,
                fixAvailable: true,
                fixDescription: 'Consider updating configuration based on policy recommendation',
                metadata: {
                  namespace: result.namespace,
                  ...warning.metadata,
                },
              });
            }

            // Process exceptions (policy errors)
            for (const exception of (result.exceptions || []).filter(hasMsg)) {
              findings.push({
                ruleId: 'CONFTEST-EXCEPTION',
                severity: 'medium',
                title: `Conftest: Policy Exception`,
                description: exception.msg,
                filePath: result.filename.replace('/scan-target/', ''),
                lineNumber: null,
                columnNumber: null,
                codeSnippet: null,
                cweId: null,
                owaspCategory: 'A04:2021-Insecure Design',
                fixAvailable: false,
                fixDescription: 'Review and fix the policy or configuration',
                metadata: {
                  namespace: result.namespace,
                },
              });
            }
          }
        } catch (err) {
          untested.push(`${file.replace('/scan-target/', '')}: ${err instanceof Error ? scrubDiagnostic(err.message, 300) : 'unreadable conftest output'}`);
        }
      }
    }

    logger.info({ findingsCount: findings.length, filesTested, untested: untested.length, rules }, 'Conftest policy testing completed');

    // No file matched any pattern: conftest tested nothing, so this is a skip, never a clean pass.
    if (filesTested === 0 && untested.length === 0) {
      return {
        scanner: 'conftest',
        success: true,
        skipped: true,
        skipReason: 'no_config_files',
        skipHint: `No file matched the patterns conftest searches for (${configPatterns.join(', ')}), so conftest checked nothing.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No configuration files found for Conftest to test',
      };
    }
    if (untested.length > 0 && filesTested === 0) {
      return {
        scanner: 'conftest',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `conftest could not test any of the ${untested.length} file(s) it was given, so no configuration was checked. First error: ${untested[0]}`,
        rawOutput: rawOutputParts.join('\n'),
      };
    }
    if (filesTested > 0 && rules === 0) {
      return {
        scanner: 'conftest',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `conftest tested ${filesTested} file(s) but evaluated 0 policy rules against them (no successes, failures, warnings or exceptions), `
          + 'so nothing was checked. Usually the policies are not in the namespace conftest evaluates (default: main).',
        findings,
        duration: Date.now() - startTime,
        rawOutput: rawOutputParts.join('\n'),
      };
    }

    return {
      scanner: 'conftest',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutputParts.join('\n'),
      ...analysisIncomplete('conftest', untested.length, 'file(s) it could not test', untested[0] ?? null),
    };
  } catch (error) {
    logger.error({ error }, 'Conftest policy testing failed');
    return {
      scanner: 'conftest',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

function getSeverityFromMessage(msg: string): Severity {
  const lower = msg.toLowerCase();
  if (lower.includes('critical') || lower.includes('root') || lower.includes('privileged')) {
    return 'critical';
  }
  if (lower.includes('secret') || lower.includes('password') || lower.includes('credential')) {
    return 'high';
  }
  if (lower.includes('warning') || lower.includes('recommend')) {
    return 'low';
  }
  return 'medium';
}

function getCWEFromMessage(msg: string): string | null {
  const lower = msg.toLowerCase();
  if (lower.includes('privileged') || lower.includes('root')) return 'CWE-250';
  if (lower.includes('secret') || lower.includes('password')) return 'CWE-798';
  if (lower.includes('resource limit')) return 'CWE-770';
  return null;
}

function getOWASPFromMessage(msg: string): string | null {
  const lower = msg.toLowerCase();
  if (lower.includes('secret') || lower.includes('password')) return 'A07:2021-Identification and Authentication Failures';
  if (lower.includes('privileged') || lower.includes('root')) return 'A01:2021-Broken Access Control';
  return 'A05:2021-Security Misconfiguration';
}
