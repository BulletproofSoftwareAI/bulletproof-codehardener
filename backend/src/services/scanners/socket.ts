import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgv, type ArgvExecError } from './argv-exec.js';
import { reported, noReport, toolDidNotRun } from './tool-did-not-run.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.

const logger = createLogger('scanner-socket');

const SCAN_TARGET = '/scan-target';
/** How long the CLI may run. */
export const SOCKET_TIMEOUT_MS = 120_000;
/** The most issues that become findings. */
export const SOCKET_MAX_FINDINGS = 200;

interface SocketIssue {
  type: string;
  severity: string;
  category: string;
  title: string;
  description: string;
  package: string;
  version: string;
  url?: string;
}

interface SocketOutput {
  issues: SocketIssue[];
  score?: number;
  packages?: number;
}

function mapCategoryToSeverity(category: string, severity: string): Severity {
  const cat = (category || '').toLowerCase();
  const sev = (severity || '').toLowerCase();

  if (cat === 'supply-chain' || cat === 'supplychain' || sev === 'critical') return 'critical';
  if (cat === 'vulnerability' || sev === 'high') return 'high';
  if (cat === 'quality' || cat === 'maintenance' || sev === 'medium') return 'medium';
  if (cat === 'license' || sev === 'low') return 'low';
  return 'info';
}

const nonEmpty = (v: unknown): boolean => typeof v === 'string' && v.trim() !== '';

/**
 * An issue is reportable only when it names the package it is about and what
 * kind of issue it is. One without a package used to become a finding titled
 * "<type>: undefined@undefined". Exported for the adapter test.
 */
export function isIdentifiedSocketIssue(i: unknown): i is SocketIssue {
  if (!i || typeof i !== 'object' || Array.isArray(i)) return false;
  const e = i as Partial<SocketIssue>;
  return nonEmpty(e.package) && (nonEmpty(e.type) || nonEmpty(e.title) || nonEmpty(e.category));
}

/** The CLI ran but printed no issue report: errored, never a clean scan. */
function socketNoReport(stdout: string, startTime: number): ScannerResult {
  // eslint-disable-next-line no-control-regex
  const text = stdout.replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '').trim();
  return {
    scanner: 'socket',
    success: false,
    findings: [],
    duration: Date.now() - startTime,
    rawOutput: text.slice(0, 2000),
    error: `Socket printed no issue report, so the dependencies were NOT analysed. Output began: ${scrubDiagnostic(text, 200)}`,
  };
}

export async function runSocket(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for package manifest files
    const hasPackageJson = existsSync(`${SCAN_TARGET}/package.json`);
    const hasRequirements = existsSync(`${SCAN_TARGET}/requirements.txt`);
    const hasPyproject = existsSync(`${SCAN_TARGET}/pyproject.toml`);
    const hasGoMod = existsSync(`${SCAN_TARGET}/go.mod`);

    if (!hasPackageJson && !hasRequirements && !hasPyproject && !hasGoMod) {
      return {
        scanner: 'socket',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package manifest found (package.json, requirements.txt, pyproject.toml, go.mod)',
        skipReason: 'no_package_manifest',
        skipHint: 'Socket.dev requires a package manifest file to analyze dependencies',
      };
    }

    // Check for API key
    const apiKey = process.env.SOCKET_API_KEY;
    if (!apiKey) {
      return {
        scanner: 'socket',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'SOCKET_API_KEY environment variable not set',
        skipReason: 'no_config_files',
        skipHint: 'Set the SOCKET_API_KEY environment variable to enable Socket.dev supply chain analysis',
      };
    }

    // Run Socket scan. The scan target is the TARGET (a positional argument; `--repo` is the
    // repository name on socket.dev, and the CLI's own default for it is used). `--no-interactive`:
    // without it the CLI asks questions on stdout and waits for an answer on stdin until the
    // timeout kills it. `--json`: CLI 1.14.0 has no `--format` option.
    const started = execArgv('socket', 'socket', ['scan', 'create', SCAN_TARGET, '--no-interactive', '--json'], {
      maxBuffer: 50 * 1024 * 1024,
      timeout: SOCKET_TIMEOUT_MS,
      env: { SOCKET_API_KEY: apiKey },
    });
    // Nothing is ever typed: a question the CLI asks all the same meets the end of its input.
    started.child?.stdin?.end();
    const run = await reported(started);
    // A CLI that did not start, or printed nothing, produced no issue report: it was reported as a
    // clean scan of the dependencies.
    if (noReport(run)) {
      return toolDidNotRun('socket', startTime, run, { tool: 'The Socket CLI', notChecked: 'the dependencies were' });
    }
    const { stdout } = run;

    /** Issues the output listed that name no package: not findings, and not clean. */
    let unidentified = 0;
    /** Issues the output listed that name a package: the ones that can become findings. */
    let identifiedCount = 0;
    if (stdout.trim()) {
      // Try to parse as JSON
      let output: SocketOutput;
      try {
        output = JSON.parse(stdout);
      } catch {
        // Some versions output newline-delimited JSON
        const lines = stdout.trim().split('\n');
        const issues: SocketIssue[] = [];
        let jsonLines = 0;
        for (const line of lines) {
          try {
            const parsed = JSON.parse(line);
            if (parsed && typeof parsed === 'object' && Array.isArray(parsed.issues)) {
              jsonLines++;
              issues.push(...parsed.issues);
            } else if (parsed && typeof parsed === 'object' && parsed.type) {
              jsonLines++;
              issues.push(parsed as SocketIssue);
            }
          } catch {
            // Skip unparseable lines
          }
        }
        // Not one line was a report: the CLI printed something else. Measured in the
        // scanner image (CLI 1.1.158 and 1.14.0): the old argv, `--repo <dir> --format json`
        // with no TARGET, printed an interactive "No TARGET given" prompt and waited. This
        // argv, run offline with CLI 1.14.0, printed no prompt but a JSON input error
        // (`{"ok": false, "message": "Input error", ...}`, exit 2 after 6 s), which parses
        // and fails the issues check below. socket.argv.test.ts covers both.
        if (jsonLines === 0) return socketNoReport(stdout, startTime);
        output = { issues };
      }

      if (!output || typeof output !== 'object' || !Array.isArray(output.issues)) {
        return socketNoReport(stdout, startTime);
      }

      const identified = output.issues.filter(isIdentifiedSocketIssue);
      unidentified = output.issues.length - identified.length;
      identifiedCount = identified.length;

      for (const issue of identified.slice(0, SOCKET_MAX_FINDINGS)) {
        const severity = mapCategoryToSeverity(issue.category, issue.severity);
        const category = (issue.category || 'unknown').toUpperCase().replace(/[^A-Z0-9]/g, '-');
        const ruleId = `SOCKET-${category}`;

        const pkg = nonEmpty(issue.version) ? `${issue.package}@${issue.version}` : issue.package;

        findings.push({
          ruleId,
          severity,
          title: `${issue.title || issue.type || issue.category}: ${pkg}`,
          description: issue.description || `Socket.dev detected a ${issue.category} issue in ${pkg}.`,
          filePath: hasPackageJson ? 'package.json' : (hasRequirements ? 'requirements.txt' : (hasPyproject ? 'pyproject.toml' : 'go.mod')),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: issue.category === 'supply-chain' ? 'CWE-1357' : null,
          owaspCategory: issue.category === 'supply-chain' ? 'A06:2021-Vulnerable and Outdated Components' : null,
          fixAvailable: false,
          fixDescription: issue.url
            ? `See: ${issue.url}`
            : `Review the ${issue.category} risk for ${pkg} and consider alternatives.`,
          metadata: {
            package: issue.package,
            version: issue.version,
            category: issue.category,
            issueType: issue.type,
            socketSeverity: issue.severity,
            url: issue.url ?? null,
            overallScore: output.score ?? null,
            totalPackages: output.packages ?? null,
          },
        });
      }
    }

    logger.info({ findingsCount: findings.length, unidentified }, 'Socket scan completed');

    return {
      scanner: 'socket',
      success: true,
      ...(unidentified > 0
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint: `Socket listed ${unidentified} issue(s) that name no package; they could not be reported, so the findings shown are incomplete.`,
          }
        : {}),
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        leftOut: leftOutList(leftOutByCap({
          rule: 'socket.result-cap',
          what: `Socket issues past the first ${SOCKET_MAX_FINDINGS}: Socket listed ${identifiedCount} issue(s) that name a package, the first ${SOCKET_MAX_FINDINGS} became findings.`,
          why: 'Bounds the findings one scanner adds to a scan.',
          source: `the adapter: SOCKET_MAX_FINDINGS (${SOCKET_MAX_FINDINGS}) in backend/src/services/scanners/socket.ts`,
        }, identifiedCount, findings.length)),
        checksPerformed: [
          'Supply chain risk analysis',
          'Dependency quality assessment',
          'Maintenance status check',
          'License compatibility analysis',
          'Known vulnerability matching',
          'Typosquatting detection',
        ],
        scanScope: 'Dependency supply chain analysis via Socket.dev',
        filesAnalyzed: undefined,
        rulesEvaluated: undefined,
        configuration: 'Socket.dev API with default risk thresholds',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Socket scan failed');
    // execArgv's message for a run stopped at its time limit can be "Command failed: ..." alone.
    const stopped = error as Partial<ArgvExecError> | null;
    const timedOut = stopped?.killed === true && stopped.code !== 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
    return {
      scanner: 'socket',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: timedOut
        ? `The Socket CLI was stopped at its time limit of ${SOCKET_TIMEOUT_MS / 1000} s, so the dependencies were NOT analysed.`
        : scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
