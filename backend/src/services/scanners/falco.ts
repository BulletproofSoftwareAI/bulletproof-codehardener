/** @deprecated Removed from active scanner rotation in v2. Static Falco rule analysis too niche (<0.1% of repos use Falco). */
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-falco');

/**
 * Falco Rules Analyzer
 *
 * Analyzes Falco YAML rule files for:
 * - Missing output fields
 * - Overly broad conditions
 * - Disabled rules for critical syscalls
 * - Missing priority assignments
 *
 * NOTE: This runs as static analysis of rule files, not a live Falco daemon.
 * Full runtime monitoring requires Falco running with kernel module/eBPF.
 */
/**
 * The `- rule:` items of a Falco rules file, each cut at the next top-level
 * item. Text before the first `- rule:` (a `- macro:` / `- list:` preamble, a
 * `required_engine_version`) is not a rule; it used to be analysed as one and
 * reported as FALCO-MISSING-PRIORITY because macros have a condition and no
 * priority. A macro or list AFTER a rule is likewise cut off, so its condition
 * is never attributed to that rule. Exported for the adapter test.
 */
export function falcoRuleBlocks(content: string): string[] {
  return content
    .split(/^- rule:/m)
    .slice(1)
    .map((block) => block.split(/^- /m)[0])
    .filter((block) => block.trim() !== '');
}

export async function runFalco(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for Falco rule files
    const { stdout: ruleSearch } = await execArgvTolerant('falco', 'find',
      ['/scan-target', '-name', '*falco*', '-name', '*.yaml', '-o', '-name', '*falco*', '-name', '*.yml']);

    const ruleFiles = ruleSearch.trim().split('\n').filter(Boolean);
    if (ruleFiles.length === 0) {
      logger.info('No Falco rule files found');
      return {
        scanner: 'falco',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        skipReason: 'no_matching_files',
        skipHint: 'No Falco YAML rule files found',
      };
    }

    let rulesAnalysed = 0;
    const unreadable: string[] = [];

    for (const ruleFile of ruleFiles) {
      try {
        const { stdout: content } = await execArgv('falco', 'cat', [ruleFile], { maxBuffer: 5 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS });
        const relativePath = ruleFile.replace('/scan-target/', '');

        // Simple YAML rule analysis (no full YAML parser needed for pattern matching)
        const ruleBlocks = falcoRuleBlocks(content);
        rulesAnalysed += ruleBlocks.length;

        for (const block of ruleBlocks) {

          const ruleName = block.split('\n')[0]?.trim();

          // Check for disabled critical rules
          if (/enabled:\s*false/i.test(block)) {
            const criticalPatterns = [
              'write below binary dir',
              'read sensitive file',
              'container_drift',
              'reverse shell',
              'crypto mining',
              'privilege escalation',
            ];

            const isCritical = criticalPatterns.some(p =>
              (ruleName || '').toLowerCase().includes(p) || block.toLowerCase().includes(p)
            );

            if (isCritical) {
              findings.push({
                ruleId: 'FALCO-CRITICAL-DISABLED',
                severity: 'high',
                title: `Falco: Critical Rule Disabled - ${ruleName || 'Unknown'}`,
                description: 'A security-critical Falco rule is disabled. This may leave blind spots in runtime monitoring.',
                filePath: relativePath,
                lineNumber: null,
                columnNumber: null,
                codeSnippet: null,
                cweId: 'CWE-778',
                owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
                fixAvailable: true,
                fixDescription: 'Enable this rule or document why it is intentionally disabled',
                metadata: { ruleName },
              });
            }
          }

          // Check for overly broad conditions
          if (/condition:\s*(?:evt\.type\s*=\s*\*|always_true|true)/m.test(block)) {
            findings.push({
              ruleId: 'FALCO-BROAD-CONDITION',
              severity: 'medium',
              title: `Falco: Overly Broad Rule Condition - ${ruleName || 'Unknown'}`,
              description: 'Rule condition matches too broadly. This can generate excessive alerts and alert fatigue.',
              filePath: relativePath,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
              fixAvailable: true,
              fixDescription: 'Narrow the condition to specific syscalls, containers, or processes',
              metadata: { ruleName },
            });
          }

          // Check for missing priority
          if (!/priority:/m.test(block) && /condition:/m.test(block)) {
            findings.push({
              ruleId: 'FALCO-MISSING-PRIORITY',
              severity: 'low',
              title: `Falco: Missing Priority - ${ruleName || 'Unknown'}`,
              description: 'Rule does not specify a priority level. Defaults may not match the intended severity.',
              filePath: relativePath,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A09:2021-Security Logging and Monitoring Failures',
              fixAvailable: true,
              fixDescription: 'Add explicit priority: WARNING, ERROR, CRITICAL, etc.',
              metadata: { ruleName },
            });
          }
        }
      } catch {
        logger.warn({ ruleFile }, 'Failed to parse Falco rule file');
        unreadable.push(ruleFile.replace('/scan-target/', ''));
      }
    }

    logger.info({ findingsCount: findings.length, files: ruleFiles.length, rulesAnalysed, unreadable: unreadable.length }, 'Falco rule analysis completed');

    if (unreadable.length === ruleFiles.length) {
      return {
        scanner: 'falco',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `none of the ${ruleFiles.length} Falco rule file(s) could be read, so no rule was analysed (first: ${unreadable[0]})`,
      };
    }
    if (rulesAnalysed === 0) {
      return {
        scanner: 'falco',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `${ruleFiles.length} file(s) matched *falco*.yaml but none contained a \`- rule:\` item, so no Falco rule was analysed.`,
        findings,
        duration: Date.now() - startTime,
      };
    }

    return {
      scanner: 'falco',
      success: true,
      findings,
      duration: Date.now() - startTime,
      evidence: { rulesEvaluated: rulesAnalysed, scanScope: `Static analysis of ${rulesAnalysed} Falco rule(s)` },
      ...analysisIncomplete('falco', unreadable.length, 'rule file(s) it could not read', unreadable[0] ?? null),
    };
  } catch (error) {
    logger.error({ error }, 'Falco analysis failed');
    return {
      scanner: 'falco',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
