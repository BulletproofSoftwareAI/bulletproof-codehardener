/**
 * Shared loud-degrade for analyzers that RAN but reported that part of their
 * input could not be analysed (parse errors, load errors). The findings the
 * tool did produce are kept; the result becomes a coverage GAP
 * (`skipReason: 'analysis_incomplete'`), because "these findings" is not
 * "everything the tool checks". Before this, bandit, PMD and checkov ignored
 * their tools' error channels and a run whose only file failed to parse read
 * as a clean, covered scan with 0 findings.
 */
import type { ScannerResult } from '../../types/index.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** Fields to spread into a successful ScannerResult; empty when nothing failed. */
export function analysisIncomplete(
  tool: string,
  errorCount: number,
  what: string,
  firstError: string | null,
): Partial<ScannerResult> {
  if (!Number.isFinite(errorCount) || errorCount <= 0) return {};
  return {
    skipped: true,
    skipReason: 'analysis_incomplete',
    skipHint:
      `${tool} reported ${errorCount} ${what}, so that input was NOT analysed; the findings shown are incomplete.`
      + (firstError ? ` First error: ${scrubDiagnostic(firstError, 300)}` : ''),
  };
}
