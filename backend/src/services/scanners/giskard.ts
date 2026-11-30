import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { filesMatchingAll, walkFiles } from './file-walk.js';
import { loadTrackedFiles } from './tracked-files.js';
import { execArgvTolerant } from './argv-exec.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

const logger = createLogger('scanner-giskard');

const SCAN_TARGET = '/scan-target';
/** The most issues that become findings. */
export const GISKARD_MAX_FINDINGS = 200;

interface GiskardVulnerability {
  name: string;
  description: string;
  severity: string;
  category: string;
  details: string;
  metric?: string;
  score?: number;
}

interface GiskardOutput {
  vulnerabilities: GiskardVulnerability[];
  model_info?: Record<string, unknown>;
  scan_summary?: Record<string, unknown>;
}

function mapGiskardSeverity(severity: string): Severity {
  const sev = (severity || '').toLowerCase();
  if (sev === 'critical') return 'critical';
  if (sev === 'high' || sev === 'major') return 'high';
  if (sev === 'medium' || sev === 'moderate') return 'medium';
  if (sev === 'low' || sev === 'minor') return 'low';
  return 'medium'; // Default to medium for LLM vulnerabilities
}

/** An import of an LLM SDK (Python `import`/`from`, JS `require`), as the old grep -E. */
export const LLM_IMPORT = /(import\s+(openai|anthropic|langchain|transformers|llama_index|cohere|google\.generativeai))|from\s+(openai|anthropic|langchain|transformers|llama_index|cohere|google\.generativeai)|require\(['"](openai|@anthropic-ai|langchain)/;

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/**
 * An entry is a finding only when giskard named the issue AND described it.
 * The scan script fills `"Unknown"` for a missing name, so that is not a name;
 * a `{}` entry used to become a medium "LLM vulnerability: prompt-injection".
 * Exported for the adapter test.
 */
export function isRealGiskardIssue(v: unknown): v is GiskardVulnerability {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const e = v as Partial<GiskardVulnerability>;
  return nonEmpty(e.name) && e.name.trim() !== 'Unknown' && nonEmpty(e.description);
}

export async function runGiskard(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for LLM-related imports in source files, from Node (see file-walk.ts:
    // busybox grep in the image rejected the old `grep -rl --include` pipeline,
    // so no LLM integration was ever detected).
    const llmMatches = filesMatchingAll(
      walkFiles(SCAN_TARGET, { exts: ['.py', '.ts', '.js'], tracked: await loadTrackedFiles(SCAN_TARGET) }),
      [LLM_IMPORT],
      5,
    );
    const llmCheck = llmMatches.join('\n');

    if (!llmCheck.trim()) {
      return {
        scanner: 'giskard',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No LLM integration detected in source files',
        skipReason: 'no_llm_integration',
        skipHint: 'Giskard requires LLM integrations (openai, anthropic, langchain, etc.) to test for prompt injection vulnerabilities',
      };
    }

    const llmFiles = llmCheck.trim().split('\n').map((f) => f.replace(`${SCAN_TARGET}/`, ''));

    // Run giskard scan via Python subprocess
    // The Python script is a constant literal — no user input is interpolated
    const pythonScript = [
      'import json, sys, os',
      'try:',
      '    import giskard',
      'except ImportError:',
      '    print(json.dumps({"error": "giskard not installed"}))',
      '    sys.exit(0)',
      `os.chdir("${SCAN_TARGET}")`,
      'results = {"vulnerabilities": []}',
      'try:',
      '    report = giskard.scan(',
      '        model=None, dataset=None, features=None,',
      '        only=["llm_prompt_injection", "llm_output_formatting", "llm_information_disclosure", "llm_harmful_content", "llm_stereotypes"],',
      '        raise_exceptions=False,',
      '    )',
      '    if hasattr(report, "issues"):',
      '        for issue in report.issues:',
      '            results["vulnerabilities"].append({',
      '                "name": getattr(issue, "name", "Unknown"),',
      '                "description": getattr(issue, "description", ""),',
      '                "severity": getattr(issue, "severity", "medium"),',
      '                "category": getattr(issue, "category", "prompt-injection"),',
      '                "details": getattr(issue, "details", ""),',
      '                "metric": getattr(issue, "metric", None),',
      '                "score": getattr(issue, "score", None),',
      '            })',
      'except Exception as e:',
      '    results["vulnerabilities"] = []',
      '    results["scan_error"] = str(e)',
      'print(json.dumps(results))',
    ].join('\n');

    // `-I`: the script chdirs into the repository, and `python3 -c` puts the
    // current directory first on sys.path, so a module giskard imports later
    // would be loaded from the repository (its code, run). Isolated mode leaves
    // the current directory and the PYTHON* variables out.
    const { stdout } = await execArgvTolerant('giskard', 'python3', ['-I', '-c', pythonScript], {
      maxBuffer: 50 * 1024 * 1024,
      timeout: 300000,
    });

    // The script always prints one JSON object when python ran it, so no output
    // means it did not run.
    if (!stdout.trim()) {
      return {
        scanner: 'giskard',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'the giskard scan script printed nothing, so no LLM vulnerability test ran',
      };
    }
    let output: GiskardOutput & { scan_error?: unknown };
    try {
      output = JSON.parse(stdout);
    } catch {
      logger.warn('Failed to parse giskard output as JSON');
      return {
        scanner: 'giskard',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'giskard output is not JSON, so the scan result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    if ('error' in output && (output as Record<string, unknown>).error === 'giskard not installed') {
      return {
        scanner: 'giskard',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'giskard Python package not installed',
        skipReason: 'tool_not_installed',
        skipHint: 'Install the giskard Python package to enable LLM vulnerability scanning',
      };
    }

    // giskard.scan raised: nothing was tested. In the extended image this is
    // `module 'giskard' has no attribute 'scan'` on every run (measured).
    if (output.scan_error !== undefined && output.scan_error !== null) {
      return {
        scanner: 'giskard',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `giskard scan failed, so no LLM vulnerability test ran: ${scrubDiagnostic(String(output.scan_error), 400)}`,
        rawOutput: stdout.slice(0, 5000),
      };
    }
    if (!Array.isArray(output.vulnerabilities)) {
      return {
        scanner: 'giskard',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'giskard output has no vulnerabilities list, so the scan result cannot be read',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    const realIssues = output.vulnerabilities.filter(isRealGiskardIssue);
    if (output.vulnerabilities.length > 0 && realIssues.length === 0) {
      return {
        scanner: 'giskard',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `giskard output had ${output.vulnerabilities.length} entr(ies) but none named and described an issue, so the result cannot be read`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    for (const vuln of realIssues.slice(0, GISKARD_MAX_FINDINGS)) {
      const severity = mapGiskardSeverity(vuln.severity);
      const category = (vuln.category || 'prompt-injection').toLowerCase();

      let cweId: string | null = 'CWE-1336';
      let ruleId = 'GISKARD-PROMPT-INJECTION';

      if (category.includes('disclosure') || category.includes('information')) {
        cweId = 'CWE-200';
        ruleId = 'GISKARD-INFO-DISCLOSURE';
      } else if (category.includes('harmful') || category.includes('toxic')) {
        cweId = 'CWE-1336';
        ruleId = 'GISKARD-HARMFUL-CONTENT';
      } else if (category.includes('stereotype') || category.includes('bias')) {
        cweId = null;
        ruleId = 'GISKARD-BIAS';
      } else if (category.includes('format') || category.includes('output')) {
        cweId = null;
        ruleId = 'GISKARD-OUTPUT-FORMAT';
      }

      findings.push({
        ruleId,
        severity,
        title: `${vuln.name || 'LLM vulnerability'}: ${vuln.description?.slice(0, 60) || category}`,
        description: `Giskard detected an LLM vulnerability: ${vuln.description || vuln.name}. ${vuln.details || ''}`.trim(),
        filePath: llmFiles[0] || null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: vuln.details?.slice(0, 2000) ?? null,
        cweId,
        owaspCategory: category.includes('injection') ? 'A03:2021-Injection' : null,
        fixAvailable: false,
        fixDescription: category.includes('injection')
          ? 'Implement input sanitization for LLM prompts. Use system prompts to define strict behavior boundaries. Add output validation to detect and filter injection attempts.'
          : `Address the ${category} vulnerability by adding appropriate guardrails and validation to your LLM pipeline.`,
        metadata: {
          category,
          giskardSeverity: vuln.severity,
          metric: vuln.metric ?? null,
          score: vuln.score ?? null,
          llmFiles,
        },
      });
    }

    logger.info({ findingsCount: findings.length }, 'Giskard scan completed');

    return {
      scanner: 'giskard',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        leftOut: leftOutList(leftOutByCap({
          rule: 'giskard.result-cap',
          what: `giskard issues past the first ${GISKARD_MAX_FINDINGS}: giskard reported ${realIssues.length}, the first ${GISKARD_MAX_FINDINGS} became findings.`,
          why: 'Bounds the findings one scanner adds to a scan.',
          source: `the adapter: GISKARD_MAX_FINDINGS (${GISKARD_MAX_FINDINGS}) in backend/src/services/scanners/giskard.ts`,
        }, realIssues.length, findings.length)),
        checksPerformed: [
          'Prompt injection testing',
          'Output formatting validation',
          'Information disclosure detection',
          'Harmful content generation testing',
          'Stereotype and bias detection',
        ],
        scanScope: 'LLM vulnerability scanning via Giskard',
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: 'Giskard default LLM security test suite',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Giskard scan failed');
    return {
      scanner: 'giskard',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
