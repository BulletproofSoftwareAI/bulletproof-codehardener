import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { statSync, writeFileSync } from 'fs';
import { join } from 'path';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-opa');

/**
 * One error from `opa check`: `<file>:<line>: <rego_..._error>: <message>`.
 * opa 1.21 prints a summary first, either on its own line (`2 errors occurred:`)
 * or as a prefix of the only error (`1 error occurred: <file>:5: ...`); the
 * summary is not an error in the policy. Exported for the adapter test.
 */
export const OPA_CHECK_ERROR = /(?:^|\s)(\S+?):(\d+)(?::(\d+))?: (rego_[a-z_]+_error): (.+)$/;

/** A test file by opa's naming convention (`x_test.rego`); it is not a policy that needs its own test. */
const isRegoTestFile = (path: string): boolean => /_test\.rego$/.test(path);

/**
 * OPA runs the repository's own Rego: `opa test` evaluates it. Rego is pure
 * except for its network builtins, and an independent check measured one of
 * them: a repository policy's `http.send` reached a host of its choosing from
 * the default scanner. So both `opa check` and `opa test` run with a
 * capabilities file that is OPA's own current one with `allow_net: []`: OPA
 * then refuses every host for `http.send` and `net.lookup_ip_addr` at
 * evaluation ("disallowed host", measured with OPA 1.21 before any DNS
 * query), while a policy that mocks `http.send` with `with` still tests.
 * When the file cannot be built, no policy is evaluated.
 */
export function opaOfflineCapabilities(currentCapabilitiesJson: string): string {
  const caps = JSON.parse(currentCapabilitiesJson) as Record<string, unknown>;
  if (!caps || typeof caps !== 'object' || Array.isArray(caps) || !Array.isArray(caps.builtins)) {
    throw new Error('`opa capabilities --current` did not print a capabilities object');
  }
  return JSON.stringify({ ...caps, allow_net: [] });
}

/** Write the offline capabilities file into `dir`; its path. */
async function writeOfflineCapabilities(dir: string): Promise<string> {
  const { stdout } = await execArgv('opa', 'opa', ['capabilities', '--current'], { maxBuffer: 10 * 1024 * 1024, timeout: 30000 });
  const file = join(dir, 'capabilities.json');
  writeFileSync(file, opaOfflineCapabilities(stdout), { flag: 'wx', mode: 0o600 });
  return file;
}

export async function runOPA(jobData: ScanJobData): Promise<ScannerResult> {
  return withScanTempDir('opa', (dir) => runOPAIn(jobData, dir));
}

async function runOPAIn(_jobData: ScanJobData, capsDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for Rego policy files
    const { stdout: policySearch } = await execArgvTolerant('opa', 'find', ['/scan-target', '-name', '*.rego']);

    const policyFiles = policySearch.trim().split('\n').filter(Boolean);
    const rawOutputParts: string[] = [];

    if (policyFiles.length === 0) {
      logger.info('No OPA/Rego policy files found');
      return {
        scanner: 'opa',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No .rego policy files found — OPA requires Rego policies to evaluate',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No OPA/Rego policy files found',
      };
    }

    // No network for the repository's Rego (see opaOfflineCapabilities).
    let capabilities: string;
    try {
      capabilities = await writeOfflineCapabilities(capsDir);
    } catch (e) {
      return {
        scanner: 'opa',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `opa could not build its offline capabilities file, so the policies were NOT checked (they are never evaluated with network access): ${e instanceof Error ? scrubDiagnostic(e.message, 300) : 'unknown error'}`,
      };
    }

    // Check each policy file for issues
    for (const policyFile of policyFiles) {
      // Check policy syntax and best practices
      // No shell: policyFile is a NAME from the untrusted repo — one argv element.
      const { stdout: checkOutput, stderr: checkError } = await execArgvTolerant('opa',
        'opa', ['check', '--strict', '--capabilities', capabilities, policyFile]
      );

      const checkResult = checkOutput + checkError;
      rawOutputParts.push(checkResult);

      if (checkResult.includes('error') || checkResult.includes('Error')) {
        const lines = checkResult.split('\n');
        let policyErrors = 0;
        for (const line of lines) {
          const m = line.match(OPA_CHECK_ERROR);
          if (m) {
            policyErrors++;
            findings.push({
              ruleId: 'OPA-POLICY-ERROR',
              severity: 'high',
              title: 'OPA: Policy Syntax Error',
              description: `${m[4]}: ${m[5].trim()}`,
              filePath: policyFile.replace('/scan-target/', ''),
              lineNumber: parseInt(m[2], 10),
              columnNumber: m[3] ? parseInt(m[3], 10) : null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A04:2021-Insecure Design',
              fixAvailable: true,
              fixDescription: 'Fix the Rego policy syntax error',
              metadata: { opaErrorCode: m[4] },
            });
          }
        }
        // Error text with no `<file>:<line>: rego_..._error:` line is opa failing
        // (a bad flag, an unreadable file), not an error in the policy.
        if (policyErrors === 0) {
          return {
            scanner: 'opa',
            success: false,
            findings: [],
            duration: Date.now() - startTime,
            error: `opa check failed on ${policyFile.replace('/scan-target/', '')} without reporting a policy error, so the policies were NOT checked: ${scrubDiagnostic(checkResult.trim().split('\n').slice(0, 3).join(' | '), 400)}`,
            rawOutput: rawOutputParts.join('\n'),
          };
        }
      }

      // Check for security-related policy patterns
      const { stdout: policyContent } = await execArgv('opa', 'cat', [policyFile]);

      // Check for deny rules without default
      if (policyContent.includes('deny[') && !policyContent.includes('default deny')) {
        findings.push({
          ruleId: 'OPA-NO-DEFAULT-DENY',
          severity: 'medium',
          title: 'OPA: Missing Default Deny',
          description: 'Policy has deny rules but no default deny value (fail-open possible)',
          filePath: policyFile.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: true,
          fixDescription: 'Add "default deny = false" or "default deny = set()" to make policy explicit',
          metadata: {},
        });
      }

      // Check for allow rules without proper constraints
      const allowMatches = policyContent.match(/allow\s*{[^}]*}/g);
      if (allowMatches) {
        for (const allowBlock of allowMatches) {
          if (allowBlock.includes('allow { true }') || allowBlock.match(/allow\s*{\s*}/)) {
            findings.push({
              ruleId: 'OPA-UNCONDITIONAL-ALLOW',
              severity: 'critical',
              title: 'OPA: Unconditional Allow Rule',
              description: 'Policy contains an unconditional allow rule that bypasses security',
              filePath: policyFile.replace('/scan-target/', ''),
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: 'CWE-862',
              owaspCategory: 'A01:2021-Broken Access Control',
              fixAvailable: true,
              fixDescription: 'Add proper conditions to allow rules',
              metadata: {
                ruleSnippet: allowBlock.substring(0, 100),
              },
            });
          }
        }
      }

      // A test file is not a policy that needs its own `_test_test.rego`.
      if (isRegoTestFile(policyFile)) continue;

      // Run policy tests if test files exist
      const testFile = policyFile.replace('.rego', '_test.rego');
      // `test -f` (regular file, symlinks followed), without the shell.
      const testExists = statSync(testFile, { throwIfNoEntry: false })?.isFile() === true;

      if (testExists) {
        const testRun = await execArgvTolerant('opa',
          'opa', ['test', '--capabilities', capabilities, policyFile, testFile, '--format', 'json']
        );
        // `2>&1` merged stderr into stdout; kept merged so parsing is unchanged.
        const testOutput = testRun.stdout + testRun.stderr;
        const testError = '';

        try {
          const testResults = JSON.parse(testOutput);
          for (const result of testResults || []) {
            if (result.fail) {
              findings.push({
                ruleId: 'OPA-TEST-FAIL',
                severity: 'high',
                title: `OPA: Policy Test Failed - ${result.name}`,
                description: `Policy test "${result.name}" failed`,
                filePath: testFile.replace('/scan-target/', ''),
                lineNumber: result.location?.row || null,
                columnNumber: result.location?.col || null,
                codeSnippet: null,
                cweId: null,
                owaspCategory: 'A04:2021-Insecure Design',
                fixAvailable: false,
                fixDescription: 'Review and fix the failing policy test',
                metadata: {
                  testName: result.name,
                  package: result.package,
                },
              });
            }
          }
        } catch {
          // Test output wasn't JSON, check for error patterns
          if (testOutput.includes('FAIL') || testError.includes('FAIL')) {
            findings.push({
              ruleId: 'OPA-TESTS-FAILED',
              severity: 'high',
              title: 'OPA: Policy Tests Failed',
              description: 'One or more OPA policy tests failed',
              filePath: policyFile.replace('/scan-target/', ''),
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A04:2021-Insecure Design',
              fixAvailable: false,
              fixDescription: 'Review and fix failing policy tests',
              metadata: {},
            });
          }
        }
      } else {
        // No tests for policy
        findings.push({
          ruleId: 'OPA-NO-TESTS',
          severity: 'low',
          title: 'OPA: Policy Missing Tests',
          description: `Policy file "${policyFile}" has no corresponding test file`,
          filePath: policyFile.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A04:2021-Insecure Design',
          fixAvailable: true,
          fixDescription: 'Add tests for the policy to ensure correctness',
          metadata: {},
        });
      }
    }

    logger.info({ findingsCount: findings.length, policiesChecked: policyFiles.length }, 'OPA policy analysis completed');

    return {
      scanner: 'opa',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutputParts.join('\n'),
    };
  } catch (error) {
    logger.error({ error }, 'OPA policy analysis failed');
    return {
      scanner: 'opa',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
