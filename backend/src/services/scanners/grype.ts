import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_HEAVY_MS } from './exec-timeouts.js';
import { extendedImageGate } from './extended-image.js';
import { execArgvTolerant, rejectedInputResult, validateImageRef } from './argv-exec.js';
import { BAKED, dockerCliVars } from './tool-env.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-grype');

/**
 * grype reads the read-only DB baked into the image and never updates it at
 * scan time, so nothing a scanned repository runs can change the DB a later
 * scan reads. grype's own age check stays on: a DB older than grype allows
 * (5 days) fails the scan loudly; rebuild the image to refresh it.
 */
export const GRYPE_ENV: Record<string, string> = {
  GRYPE_DB_CACHE_DIR: BAKED.grypeDb,
  GRYPE_DB_AUTO_UPDATE: 'false',
  GRYPE_CHECK_FOR_APP_UPDATE: 'false',
};

/**
 * Wall-clock bound for the filesystem scan, in ms.
 *
 * Deliberately below the pipeline's SCANNER_TIMEOUT_MS (300_000) so that when
 * grype overruns, GRYPE reports the failure rather than the pipeline's generic
 * killer — an attributable error beats an anonymous one.
 */
const GRYPE_FS_TIMEOUT_MS = SCANNER_EXEC_TIMEOUT_HEAVY_MS;

interface GrypeResult {
  matches: Array<{
    vulnerability: {
      id: string;
      dataSource: string;
      namespace: string;
      severity: string;
      urls: string[];
      description: string;
      cvss: Array<{
        version: string;
        vector: string;
        metrics: { baseScore: number };
        source: string;
      }>;
      fix: { versions: string[]; state: string };
      advisories: Array<{ id: string; link: string }>;
    };
    relatedVulnerabilities: Array<{ id: string; severity: string }>;
    matchDetails: Array<{ type: string; matcher: string; searchedBy: object }>;
    artifact: {
      id: string;
      name: string;
      version: string;
      type: string;
      foundBy: string;
      locations: Array<{ path: string }>;
      language: string;
      licenses: string[];
      cpes: string[];
      purl: string;
    };
  }>;
  source: { type: string; target: string };
  distro: { name: string; version: string };
}

function mapSeverity(grypeSeverity: string): Severity {
  const map: Record<string, Severity> = {
    Critical: 'critical',
    High: 'high',
    Medium: 'medium',
    Low: 'low',
    Negligible: 'info',
  };
  return map[grypeSeverity] || 'info';
}

function parseGrypeResults(result: GrypeResult, source: 'filesystem' | 'image'): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  for (const match of result.matches || []) {
    const vuln = match.vulnerability;
    const artifact = match.artifact;
    const location = artifact.locations?.[0]?.path || 'unknown';

    // Get CVSS score if available
    const cvssScore = vuln.cvss?.[0]?.metrics?.baseScore;

    findings.push({
      ruleId: vuln.id,
      severity: mapSeverity(vuln.severity),
      title: `${vuln.id}: Vulnerability in ${artifact.name}@${artifact.version}`,
      description: vuln.description || `Vulnerable package ${artifact.name} version ${artifact.version}`,
      filePath: source === 'filesystem' ? location.replace('/scan-target/', '') : location,
      lineNumber: null,
      columnNumber: null,
      codeSnippet: `Package: ${artifact.name}\nVersion: ${artifact.version}\nType: ${artifact.type}\nLanguage: ${artifact.language || 'N/A'}`,
      cweId: null,
      owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
      fixAvailable: vuln.fix?.versions?.length > 0,
      fixDescription: vuln.fix?.versions?.length
        ? `Update ${artifact.name} to version ${vuln.fix.versions.join(' or ')}`
        : null,
      metadata: {
        dataSource: vuln.dataSource,
        cvssScore,
        cvssVector: vuln.cvss?.[0]?.vector,
        purl: artifact.purl,
        advisories: vuln.advisories,
        urls: vuln.urls,
        scanSource: source,
      },
    });
  }

  return findings;
}

export async function runGrype(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const rawOutputParts: string[] = [];

  try {
    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('grype', startTime);
    if (notInImage) return notInImage;

    // containerImage is attacker-influenced. It goes to grype as ONE argv element
    // (no shell); a value no image reference can take is refused loudly here.
    let imageRef: string | null = null;
    if (jobData.containerImage) {
      const imageCheck = validateImageRef(jobData.containerImage);
      if (!imageCheck.ok) return rejectedInputResult('grype', imageCheck.error, startTime);
      imageRef = imageCheck.ref;
    }

    // 1. Always run filesystem scan
    //
    // BOUNDED. This exec previously carried `maxBuffer` but NO `timeout`, while
    // its sibling image scan below sets one — so a slow filesystem scan ran
    // unbounded until the pipeline's own SCANNER_TIMEOUT_MS killed the whole
    // scanner and reported a bare "Scanner timeout" with nothing naming grype or
    // saying what it was doing. Measured 21s warm on a real target; the cost that
    // actually blows past the cap is grype UPDATING ITS VULNERABILITY DB on a cold
    // container, which is network-bound and unbounded by nature. The limit sits
    // under the pipeline cap on purpose: grype's own timeout fires first, so the
    // failure is attributable to grype instead of to the generic killer.
    const { stdout: fsStdout } = await execArgvTolerant('grype', 'grype',
      ['dir:/scan-target', '-o', 'json', '--quiet', '--by-cve', '--add-cpes-if-none'],
      { maxBuffer: 50 * 1024 * 1024, timeout: GRYPE_FS_TIMEOUT_MS, env: GRYPE_ENV },
    );

    // grype prints its JSON report on every run that started, an empty directory
    // included (measured, grype 0.120.1: `{"matches":[],"source":...}`). Nothing
    // on stdout means the filesystem scan did not run.
    const fsScanned = fsStdout.trim() !== '';
    if (fsScanned) {
      rawOutputParts.push(fsStdout);
      const fsResult: GrypeResult = JSON.parse(fsStdout);
      findings.push(...parseGrypeResults(fsResult, 'filesystem'));
    }

    /** Why the configured image scan produced no report, when it did not. */
    let imageScanFailure: string | null = null;

    // 2. If containerImage is set, ALSO run image scan and merge findings
    if (imageRef) {
      logger.info({ image: jobData.containerImage }, 'Running additional Grype image scan');
      try {
        const { stdout: imgStdout, stderr: imgStderr } = await execArgvTolerant('grype',
          'grype',
          [imageRef, '-o', 'json', '--quiet', '--by-cve', '--add-cpes-if-none'],
          // DOCKER_HOST etc.: a local image is read from the daemon the worker is configured for.
          { maxBuffer: 50 * 1024 * 1024, timeout: 120000, env: { ...dockerCliVars(), ...GRYPE_ENV } }
        );

        if (imgStdout.trim()) {
          const imgResult: GrypeResult = JSON.parse(imgStdout);
          rawOutputParts.push(imgStdout);
          const imageFindings = parseGrypeResults(imgResult, 'image');
          findings.push(...imageFindings);
          logger.info({ imageFindingsCount: imageFindings.length, image: jobData.containerImage }, 'Grype image scan completed');
        } else {
          // Measured: an image grype cannot pull exits 1 with nothing on stdout.
          imageScanFailure = scrubDiagnostic(imgStderr.trim().split('\n')[0]) || 'grype printed no report for the image';
        }
      } catch (imgError) {
        imageScanFailure = imgError instanceof Error ? scrubDiagnostic(imgError.message) : 'grype image scan failed';
      }
      if (imageScanFailure) {
        logger.warn({ error: imageScanFailure, image: jobData.containerImage }, 'Grype image scan failed (filesystem scan results preserved)');
      }
    }
    const imageScanned = !!imageRef && !imageScanFailure;

    if (!fsScanned && !imageScanned) {
      return {
        scanner: 'grype',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'grype printed no report for the filesystem scan, so the dependencies were NOT checked'
          + (imageScanFailure ? `; the image scan failed too: ${imageScanFailure.slice(0, 300)}` : ''),
      };
    }
    /** What the configured scan did NOT cover, when one leg failed. */
    const notScanned = !fsScanned
      ? 'The filesystem was NOT scanned by grype (it printed no report); only the container image was.'
      : imageScanFailure
        ? `The container image ${jobData.containerImage} was NOT scanned by grype (only the filesystem was). grype said: ${imageScanFailure.slice(0, 300)}`
        : null;

    // Extract audit evidence
    const allMatches = findings;
    const uniquePackages = new Set(allMatches.map(f => `${f.metadata?.purl || f.ruleId}`));
    const uniqueCVEs = new Set(allMatches.map(f => f.ruleId));

    logger.info({ findingsCount: findings.length }, 'Grype scan completed');

    return {
      scanner: 'grype',
      success: true,
      // One leg was NOT scanned: the other leg's findings stand, but the result
      // must not read as covering both.
      ...(notScanned
        ? { skipped: true, skipReason: 'analysis_incomplete' as const, skipHint: notScanned }
        : {}),
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutputParts.join('\n---\n'),
      evidence: {
        checksPerformed: [
          'CVE vulnerability matching', 'Dependency version analysis', 'CPE-based matching',
          'Advisory cross-referencing', 'Fix availability detection',
          ...(imageScanned ? [`Container image scan: ${jobData.containerImage}`] : []),
        ],
        scanScope: `SCA analysis: ${uniqueCVEs.size} unique CVEs across ${uniquePackages.size} vulnerable packages${imageScanned ? ` (filesystem + image ${jobData.containerImage})` : imageScanFailure ? ` (filesystem only; image ${jobData.containerImage} NOT scanned)` : ' (filesystem)'}`,
        filesAnalyzed: uniquePackages.size || undefined,
        rulesEvaluated: uniqueCVEs.size || undefined,
        configuration: `Grype with --by-cve deduplication and --add-cpes-if-none${imageScanned ? ` + image scan of ${jobData.containerImage}` : ''}`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Grype scan failed');
    return {
      scanner: 'grype',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
