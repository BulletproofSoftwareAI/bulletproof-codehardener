/** @deprecated Removed from active scanner rotation in v2. Virtually no projects use .layout/.link files. Cosign + Sigstore cover attestation. */
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-in-toto');

interface InTotoLink {
  _type: string;
  name: string;
  materials: Record<string, { sha256: string }>;
  products: Record<string, { sha256: string }>;
  byproducts: {
    return_value?: number;
    stdout?: string;
    stderr?: string;
  };
  environment: Record<string, string>;
}

export async function runInToto(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for in-toto layout and link files
    const rawOutputParts: string[] = [];

    const { stdout: layoutSearch } = await execArgvTolerant('in-toto', 'find',
      ['/scan-target', '-name', '*.layout', '-o', '-name', 'root.layout'], { maxLines: 1 });

    const { stdout: linkSearch } = await execArgvTolerant('in-toto', 'find', ['/scan-target', '-name', '*.link']);

    const layoutFile = layoutSearch.trim();
    const linkFiles = linkSearch.trim().split('\n').filter(Boolean);

    if (!layoutFile && linkFiles.length === 0) {
      logger.info('No in-toto attestation files found');
      return {
        scanner: 'in-toto',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        skipReason: 'no_matching_files',
        skipHint: 'No in-toto layout or link metadata files found',
      };
    }

    // Analyze link files for supply chain issues
    for (const linkFile of linkFiles) {
      try {
        const { stdout: linkContent } = await execArgv('in-toto', 'cat', [linkFile]);
        rawOutputParts.push(linkContent);
        const link: { signed: InTotoLink } = JSON.parse(linkContent);

        // Check for failed build steps
        if (link.signed.byproducts?.return_value && link.signed.byproducts.return_value !== 0) {
          findings.push({
            ruleId: 'INTOTO-STEP-FAILED',
            severity: 'high',
            title: `in-toto: Build Step Failed - ${link.signed.name}`,
            description: `Build step "${link.signed.name}" returned non-zero exit code: ${link.signed.byproducts.return_value}`,
            filePath: linkFile.replace('/scan-target/', ''),
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: 'CWE-693',
            owaspCategory: 'A08:2021-Software and Data Integrity Failures',
            fixAvailable: false,
            fixDescription: 'Investigate and fix the failed build step',
            metadata: {
              stepName: link.signed.name,
              returnValue: link.signed.byproducts.return_value,
              stderr: link.signed.byproducts.stderr?.substring(0, 500),
            },
          });
        }

        // Check for missing materials or products
        const materials = Object.keys(link.signed.materials || {});
        const products = Object.keys(link.signed.products || {});

        if (materials.length === 0 && products.length > 0) {
          findings.push({
            ruleId: 'INTOTO-NO-MATERIALS',
            severity: 'medium',
            title: `in-toto: Missing Materials - ${link.signed.name}`,
            description: `Build step "${link.signed.name}" has no recorded input materials`,
            filePath: linkFile.replace('/scan-target/', ''),
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: 'CWE-1127',
            owaspCategory: 'A08:2021-Software and Data Integrity Failures',
            fixAvailable: false,
            fixDescription: 'Ensure build step properly records input materials',
            metadata: {
              stepName: link.signed.name,
              productsCount: products.length,
            },
          });
        }
      } catch {
        findings.push({
          ruleId: 'INTOTO-INVALID-LINK',
          severity: 'medium',
          title: 'in-toto: Invalid Link File',
          description: `Could not parse link file: ${linkFile}`,
          filePath: linkFile.replace('/scan-target/', ''),
          lineNumber: null,
          columnNumber: null,
          codeSnippet: null,
          cweId: null,
          owaspCategory: 'A08:2021-Software and Data Integrity Failures',
          fixAvailable: false,
          fixDescription: 'Ensure link file is valid JSON',
          metadata: {},
        });
      }
    }

    // A layout is the thing in-toto verifies, and this adapter cannot verify
    // it: the step it ran, `python3 -m in_toto.verifylib`, is a library module
    // with no command line. It exits 0 and prints nothing (in-toto 3.1 in the
    // scanner image), and its result was discarded anyway, so a layout whose
    // verification would fail read as a clean supply chain. Say so instead.
    const layoutNotVerified: Partial<ScannerResult> = layoutFile
      ? {
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `in-toto layout ${layoutFile.replace('/scan-target/', '')} was found but NOT verified: this analyzer only reads `
          + 'link files and has no working layout verification step, so the supply chain is not shown to match the layout.',
      }
      : {};

    logger.info({ findingsCount: findings.length }, 'in-toto supply chain analysis completed');

    return {
      scanner: 'in-toto',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutputParts.join('\n'),
      ...layoutNotVerified,
    };
  } catch (error) {
    logger.error({ error }, 'in-toto supply chain analysis failed');
    return {
      scanner: 'in-toto',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
