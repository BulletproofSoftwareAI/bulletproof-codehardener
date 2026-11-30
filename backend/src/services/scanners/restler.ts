import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import type { Severity } from '../../types/index.js';
import { execArgv, execArgvTolerant, execShell, rejectedInputResult, validateHttpUrl, type ShellExecOptions } from './argv-exec.js';
import { reported, toolDidNotRun } from './tool-did-not-run.js';
import { confineToScanTarget, detectedSpecPath } from './scan-target-path.js';
import { tmpdir } from 'os';
import { join } from 'path';
import { repoCodeGate } from './repo-code.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('restler', command, options);
const logger = createLogger('scanner-restler');

function mapBugSeverity(bugType: string): Severity {
  const severityMap: Record<string, Severity> = {
    '500': 'high',
    'UseAfterFree': 'critical',
    'InvalidDynamicObject': 'medium',
    'PayloadBodyChecker': 'high',
    'ResourceHierarchy': 'medium',
  };
  return severityMap[bugType] || 'medium';
}

export async function runRESTler(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  // RESTler quick fuzz — use targetUrl if provided, otherwise default to localhost:8080.
  // A targetUrl that is present but not an http(s) URL is refused loudly rather
  // than silently fuzzing the default.
  let targetIp = 'localhost';
  let targetPort = '8080';
  if (jobData.targetUrl) {
    const urlCheck = validateHttpUrl(jobData.targetUrl);
    if (!urlCheck.ok) return rejectedInputResult('restler', urlCheck.error, startTime);
    targetIp = urlCheck.url.hostname;
    targetPort = urlCheck.url.port || (urlCheck.url.protocol === 'https:' ? '443' : '80');
  }

  try {
    // Use explicit spec path, pre-detected OpenAPI spec, or fall back to filesystem search
    // A configured path stays raw; confineToScanTarget below resolves it.
    let specFile = jobData.openapiSpecPath
      ? jobData.openapiSpecPath
      : jobData.detectedSpecs?.openapi?.[0]
        ? detectedSpecPath(jobData.detectedSpecs.openapi[0])
        : '';

    if (!specFile) {
      const { stdout: specSearch } = await execArgvTolerant('restler', 'find',
        ['/scan-target', '-name', 'openapi.json', '-o', '-name', 'openapi.yaml', '-o', '-name', 'swagger.json', '-o', '-name', 'swagger.yaml'], { maxLines: 1 });
      specFile = specSearch.trim();
    }

    if (!specFile) {
      logger.info('No OpenAPI/Swagger spec found for RESTler');
      return {
        scanner: 'restler',
        success: true,
        skipped: true,
        skipReason: 'no_api_spec',
        skipHint: 'Add an openapi.json/yaml or swagger.json/yaml to your project, or set openapiSpecPath on the project.',
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    // The spec must resolve inside the scan target (configured paths are free
    // text; a detected spec can be a committed symlink): refused loudly if not.
    const confined = confineToScanTarget(specFile, '/scan-target', 'API spec path');
    if (!confined.ok) return rejectedInputResult('restler', confined.error, startTime);
    specFile = confined.path;

    // RESTler compiles the repository's API spec into a Python grammar and its
    // fuzzer then imports and runs that generated module: code derived from
    // repository input, so only with the operator opt-in.
    const notOptedIn = repoCodeGate('restler', startTime);
    if (notOptedIn) return notOptedIn;

    const outputDir = claimRepoCodeScratch('restler', join(tmpdir(), `restler-output-${Date.now()}`));
    let bugsOutput = '';

    // Compile spec for RESTler
    await execAsync(`mkdir -p ${outputDir}`);

    try {
      // RESTler compile step. No shell: specFile comes from project config or
      // the untrusted repo; it is one argv element.
      const compile = await reported(execArgv('restler',
        'python3',
        ['-m', 'restler', 'compile', '--api_spec', specFile, '--output_dir', `${outputDir}/Compile`],
        { timeout: 60000 }
      ));
      // Neither scanner image ships RESTler (see Dockerfile.scanner, step 18):
      // python3 says `No module named restler` and exits 1. That is a tool
      // that is not installed, not a fuzz run that found nothing.
      if (/No module named '?restler'?/.test(compile.stderr)) {
        return {
          scanner: 'restler',
          success: true,
          skipped: true,
          skipReason: 'tool_not_installed',
          skipHint: `RESTler is not installed in this scanner image, so the API was not fuzzed. python3 said: ${scrubDiagnostic(compile.stderr.trim().split('\n')[0], 200)}`,
          findings: [],
          duration: Date.now() - startTime,
        };
      }

      // The tolerant runner turned a python3 that cannot start, or a compile that failed, into
      // empty output, and an empty bugs directory then read as a fuzz run that found nothing.
      const notChecked = `the API described by ${specFile.replace('/scan-target/', '')} was`;
      if (compile.notStarted !== null || compile.status !== 0) {
        return toolDidNotRun('restler', startTime, compile, { tool: 'RESTler compile', notChecked });
      }

      const fuzz = await reported(execArgv('restler',
        'python3',
        ['-m', 'restler', 'fuzz-lean',
          '--grammar_file', `${outputDir}/Compile/grammar.py`,
          '--dictionary_file', `${outputDir}/Compile/dict.json`,
          '--target_ip', targetIp, '--target_port', targetPort,
          '--time_budget', '60', '--output_dir', `${outputDir}/Fuzz`],
        { maxBuffer: 50 * 1024 * 1024, timeout: 120000 }
      ));
      // A fuzz run that did not start or did not exit 0 is not a run that found nothing. (Not measured
      // against RESTler itself: neither scanner image ships it.)
      if (fuzz.notStarted !== null || fuzz.status !== 0) {
        return toolDidNotRun('restler', startTime, fuzz, { tool: 'RESTler fuzz-lean', notChecked });
      }

      // Check for bugs found
      const { stdout: bugsStdout } = await execAsync(`cat ${outputDir}/Fuzz/RestlerResults/bugs/* 2>/dev/null || echo ""`);
      bugsOutput = bugsStdout;

      if (bugsOutput.trim()) {
        // Parse bug files
        const bugFiles = bugsOutput.split('---').filter(Boolean);
        for (const bugContent of bugFiles) {
          const lines = bugContent.split('\n');
          const typeLine = lines.find(l => l.includes('Bug Type:'));
          const endpointLine = lines.find(l => l.includes('Endpoint:'));
          const statusLine = lines.find(l => l.includes('Status:'));

          if (typeLine) {
            const bugType = typeLine.replace('Bug Type:', '').trim();
            const endpoint = endpointLine?.replace('Endpoint:', '').trim() || 'Unknown';
            const status = statusLine?.replace('Status:', '').trim() || '';

            findings.push({
              ruleId: `RESTLER-${bugType.toUpperCase().replace(/\s+/g, '-')}`,
              severity: mapBugSeverity(bugType),
              title: `RESTler: ${bugType}`,
              description: `API fuzzing detected ${bugType} vulnerability at ${endpoint}`,
              filePath: specFile.replace('/scan-target/', ''),
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: getCWEForBug(bugType),
              owaspCategory: 'A03:2021-Injection',
              fixAvailable: false,
              fixDescription: 'Review and fix the API endpoint to handle malformed inputs',
              metadata: {
                endpoint,
                status,
                bugType,
              },
            });
          }
        }
      }
    } catch (innerError) {
      logger.warn('RESTler fuzzing did not complete (requires running target)');
      return {
        scanner: 'restler',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `RESTler compile/fuzz failed: ${scrubDiagnostic(innerError instanceof Error ? innerError.message : 'Unknown error')}`,
      };
    }

    logger.info({ findingsCount: findings.length }, 'RESTler API fuzzing completed');

    return {
      scanner: 'restler',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: bugsOutput,
    };
  } catch (error) {
    logger.error({ error }, 'RESTler API fuzzing failed');
    return {
      scanner: 'restler',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

function getCWEForBug(bugType: string): string | null {
  const cweMap: Record<string, string> = {
    '500': 'CWE-754',
    'UseAfterFree': 'CWE-416',
    'InvalidDynamicObject': 'CWE-20',
    'PayloadBodyChecker': 'CWE-20',
  };
  return cweMap[bugType] || null;
}
