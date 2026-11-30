import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, rejectedInputResult, validateImageRef } from './argv-exec.js';
import type { ArgvExecError } from './argv-exec.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-cosign');

/** One `cosign verify` run: exit status and everything it printed. */
interface VerifyRun {
  exitOk: boolean;
  /** The spawn/exit error code (`'ENOENT'` when the binary is missing). */
  code: number | string | null;
  output: string;
}

async function runVerify(args: string[]): Promise<VerifyRun> {
  try {
    const r = await execArgv('cosign', 'cosign', args, { timeout: 30000 });
    return { exitOk: true, code: 0, output: `${r.stdout}${r.stderr}` };
  } catch (error) {
    const e = error as ArgvExecError;
    // A timeout kill is not a verification result either; it lands in 'error'.
    return { exitOk: false, code: e.code ?? null, output: `${e.stdout ?? ''}${e.stderr ?? ''}` || e.message || '' };
  }
}

/** cosign's block after a signature verified (measured, cosign v3.1.3). */
const VERIFIED_BLOCK = 'The following checks were performed on each of these signatures';
/** cosign's error for an image with no signature at all (v3.1.3). */
const NO_SIGNATURES = /\bno signatures found\b/;
/**
 * Signatures exist but none verified. With a wildcard identity AND issuer this is
 * a failed verification (bad signature, certificate or transparency-log entry),
 * not an unsigned image: the strict leg shows the same prefix as "no matching
 * signatures: none of the expected identities matched ..." for a signed image.
 */
const NO_MATCHING = /\bno matching signatures\b/;
/** Network failures: the Sigstore TUF root or the registry was unreachable. */
const NETWORK = /network is unreachable|dial tcp|no such host|i\/o timeout|TLS handshake timeout|connection refused|lookup \S+ on /;
/** Registry answered but would not serve the image (cosign prints `Error: GET https://...`). */
const REGISTRY = /Error: GET https?:\/\/|MANIFEST_UNKNOWN|NAME_UNKNOWN|UNAUTHORIZED|DENIED/;

export type CosignOutcome =
  | { kind: 'verified' }
  | { kind: 'unsigned'; line: string }
  | { kind: 'invalid'; line: string }
  | { kind: 'not_installed' | 'offline' | 'unreachable' | 'error'; line: string };

function firstErrorLine(output: string): string {
  const lines = output.split('\n').map((l) => l.trim()).filter(Boolean);
  return lines.find((l) => l.startsWith('Error:')) ?? lines[0] ?? '';
}

/**
 * What a `cosign verify` run showed. Wording measured with cosign v3.1.3 in the
 * scanner image: a verified signature (exit 0 + VERIFIED_BLOCK), an unsigned image
 * ("Error: no signatures found", exit 10), an issuer mismatch ("no matching
 * signatures: ...", exit 12), a missing image ("Error: GET https://... UNAUTHORIZED",
 * exit 1) and no network ("dial tcp: lookup ... network is unreachable", exit 1).
 * Anything else is an error: an unrecognised output is never read as a verified
 * signature. Exported for the adapter test.
 */
export function classifyCosignVerify(run: VerifyRun): CosignOutcome {
  if (run.exitOk && run.output.includes(VERIFIED_BLOCK)) return { kind: 'verified' };
  const line = firstErrorLine(run.output);
  if (run.code === 'ENOENT') return { kind: 'not_installed', line };
  if (run.exitOk) return { kind: 'error', line };
  if (NO_SIGNATURES.test(run.output)) return { kind: 'unsigned', line };
  if (NO_MATCHING.test(run.output)) return { kind: 'invalid', line };
  if (NETWORK.test(run.output)) return { kind: 'offline', line };
  if (REGISTRY.test(run.output)) return { kind: 'unreachable', line };
  return { kind: 'error', line };
}

function checkedResult(
  imageRef: string,
  startTime: number,
  output: string,
  findings: NormalizedFinding[],
  mode: 'strict' | 'wildcard' | 'checked',
): ScannerResult {
  logger.info({ findingsCount: findings.length, image: imageRef, mode }, 'Cosign signature verification completed');
  return {
    scanner: 'cosign',
    success: true,
    findings,
    duration: Date.now() - startTime,
    rawOutput: output,
    evidence: {
      checksPerformed: [
        'Sigstore signature verification',
        'OIDC issuer validation (strict + wildcard fallback)',
      ],
      scanScope: `Cosign signature verification for ${imageRef}`,
      configuration: `Image: ${imageRef}`,
    },
  };
}

export async function runCosign(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  // Require an explicit container image reference from project settings
  if (!jobData.containerImage) {
    logger.info('No containerImage set — skipping cosign signature verification');
    return {
      scanner: 'cosign',
      success: true,
      skipped: true,
      skipReason: 'no_container_image',
      skipHint: 'Add Container Image in Project Settings to verify signatures',
      findings: [],
      duration: Date.now() - startTime,
    };
  }

  // containerImage is attacker-influenced: one argv element, never a shell word.
  const imageCheck = validateImageRef(jobData.containerImage);
  if (!imageCheck.ok) return rejectedInputResult('cosign', imageCheck.error, startTime);
  const imageRef = imageCheck.ref;

  try {
    const strictArgs = ['verify', imageRef, '--certificate-oidc-issuer=https://token.actions.githubusercontent.com', '--certificate-identity-regexp=.*'];
    const wildcardArgs = ['verify', imageRef, '--certificate-identity-regexp=.*', '--certificate-oidc-issuer-regexp=.*'];

    // 1. Strict: pinned to the GitHub Actions issuer. Exit 0 AND cosign's "checks were
    //    performed" block is its statement that a signature verified. Exit 0 alone was read
    //    as verified: a cosign that printed nothing (measured 2026-11-15 in the scanner image
    //    with a script that prints nothing and exits 0 in the binary's place) returned a
    //    covered, clean signature check.
    const strict = await runVerify(strictArgs);
    if (classifyCosignVerify(strict).kind === 'verified') {
      logger.info({ image: imageRef }, 'Cosign: signature verified with the GitHub Actions issuer');
      return checkedResult(imageRef, startTime, strict.output, findings, 'strict');
    }

    // 2. Wildcard issuer, for images signed by another OIDC provider.
    const wildcard = await runVerify(wildcardArgs);
    const output = `${strict.output}\n${wildcard.output}`.trim();
    const outcome = classifyCosignVerify(wildcard);

    if (outcome.kind === 'verified') {
      // Positive evidence only: exit 0 AND cosign's "checks were performed" block.
      findings.push({
        ruleId: 'COSIGN-WILDCARD-ISSUER',
        severity: 'low',
        title: `Cosign: Wildcard OIDC Issuer Used for Verification`,
        description: `Container image "${imageRef}" was verified using a wildcard OIDC issuer. Strict issuer verification (GitHub Actions) failed. The signature is valid but the issuer could not be pinned to a known provider.`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: 'CWE-295',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixAvailable: true,
        fixDescription: 'Sign images using a well-known OIDC issuer (e.g., GitHub Actions, Google Cloud Build) for stricter verification',
        metadata: {
          image: imageRef,
          verificationMode: 'wildcard',
        },
      });
      return checkedResult(imageRef, startTime, output, findings, 'wildcard');
    }

    if (outcome.kind === 'unsigned') {
      findings.push({
        ruleId: 'COSIGN-UNSIGNED',
        severity: 'medium',
        title: `Cosign: Unsigned Container Image`,
        description: `Container image "${imageRef}" has no Sigstore signature`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: 'CWE-494',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixAvailable: true,
        fixDescription: 'Use signed container images or sign images with cosign',
        metadata: {
          image: imageRef,
        },
      });
      return checkedResult(imageRef, startTime, output, findings, 'checked');
    }

    if (outcome.kind === 'invalid') {
      findings.push({
        ruleId: 'COSIGN-VERIFY-FAIL',
        severity: 'high',
        title: `Cosign: Signature Verification Failed`,
        description: `Container image "${imageRef}" signature verification failed`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: 'CWE-347',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixAvailable: false,
        fixDescription: 'Investigate signature verification failure',
        metadata: {
          image: imageRef,
          error: outcome.line.substring(0, 300),
        },
      });
      return checkedResult(imageRef, startTime, output, findings, 'checked');
    }

    // cosign could not check the image at all. That says nothing about the
    // image's signature, so it is a gap or an error, never a finding.
    logger.warn({ image: imageRef, outcome }, 'Cosign could not verify the image');
    if (outcome.kind === 'not_installed') {
      return {
        scanner: 'cosign', success: true, skipped: true, skipReason: 'tool_not_installed',
        skipHint: 'The cosign binary could not be started in this scanner image, so the image signature was NOT checked.',
        findings: [], duration: Date.now() - startTime, rawOutput: output,
      };
    }
    if (outcome.kind === 'offline' || outcome.kind === 'unreachable') {
      return {
        scanner: 'cosign', success: true, skipped: true,
        skipReason: outcome.kind === 'offline' ? 'tool_unavailable_offline' : 'target_unreachable',
        skipHint: `cosign could not ${outcome.kind === 'offline' ? 'reach the network (Sigstore trust root or registry)' : 'fetch the image from its registry'}, so the signature of "${imageRef}" was NOT checked. cosign said: ${scrubDiagnostic(outcome.line, 300)}`,
        findings: [], duration: Date.now() - startTime, rawOutput: output,
      };
    }
    return {
      scanner: 'cosign', success: false, findings: [], duration: Date.now() - startTime, rawOutput: output,
      error: `cosign did not report a verification result for "${imageRef}", so its signature was NOT checked. `
        + `cosign said: ${scrubDiagnostic(outcome.line, 300) || '(nothing)'}`,
    };
  } catch (error) {
    logger.error({ error }, 'Cosign signature verification failed');
    return {
      scanner: 'cosign',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
