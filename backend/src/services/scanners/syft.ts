import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { writeFile } from 'fs/promises';
import { constants } from 'fs';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { reported, noReport, toolDidNotRun } from './tool-did-not-run.js';
import { findDependencyManifests, nameManifests } from './dependency-manifests.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-syft');

/** Create or truncate, never through a symlink at the final path component. */
const SBOM_WRITE_FLAGS = constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW;

interface SyftResult {
  artifacts: Array<{
    id: string;
    name: string;
    version: string;
    type: string;
    foundBy: string;
    locations: Array<{ path: string }>;
    language: string;
    licenses: Array<{ value: string; spdxExpression: string; type: string }>;
    cpes: Array<{ cpe: string }>;
    purl: string;
    metadataType: string;
    metadata: Record<string, unknown>;
  }>;
  source: {
    id: string;
    name: string;
    version: string;
    type: string;
    metadata: { path: string };
  };
  distro: { name: string; version: string; idLike: string[] };
  descriptor: { name: string; version: string };
  schema: { version: string; url: string };
}

// License risk mapping
// Order matters: check LGPL before GPL to avoid substring false matches
const HIGH_RISK_LICENSES = ['AGPL-3.0', 'SSPL-1.0'];
const MEDIUM_RISK_LICENSES = ['MPL-2.0', 'EPL-2.0'];
const RESTRICTED_LICENSES = ['GPL-2.0', 'GPL-3.0']; // copyleft (not weak copyleft)
const WEAK_COPYLEFT_LICENSES = ['LGPL-2.1', 'LGPL-3.0']; // dynamically linked = OK

function classifyLicense(license: string): 'high' | 'medium' | 'low' | null {
  // LGPL check must come before GPL to avoid substring match (LGPL contains GPL)
  if (WEAK_COPYLEFT_LICENSES.some(rl => license.includes(rl))) return 'low';
  if (HIGH_RISK_LICENSES.some(rl => license.includes(rl))) return 'high';
  if (RESTRICTED_LICENSES.some(rl => license.includes(rl))) return 'medium';
  if (MEDIUM_RISK_LICENSES.some(rl => license.includes(rl))) return 'medium';
  return null;
}

type SyftArtifact = SyftResult['artifacts'][number];

/**
 * A syft artifact is a package only when it carries a name. An empty `{}` used to
 * become the finding "Unknown License: undefined@undefined". Exported for the
 * adapter test.
 */
export function isRealSyftArtifact(a: unknown): a is SyftArtifact {
  if (!a || typeof a !== 'object' || Array.isArray(a)) return false;
  const name = (a as Partial<SyftArtifact>).name;
  return typeof name === 'string' && name.trim() !== '';
}

/** `name@version`, or the name alone when syft reported no version. */
function pkgLabel(a: SyftArtifact): string {
  return typeof a.version === 'string' && a.version.trim() !== '' ? `${a.name}@${a.version}` : a.name;
}

export async function runSyft(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Run Syft for SBOM generation (JSON for analysis + CycloneDX for standards compliance)
    // syft always prints its JSON document, `"artifacts":[]` for a directory with no package
    // (measured 2026-11-15, syft in the scanner image: an empty directory -> exit 0, 5238 bytes). No
    // output means syft did not run; it was reported as a successful SBOM of 0 packages.
    const run = await reported(execArgv('syft', 'syft', ['dir:/scan-target', '-o', 'json', '--quiet'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS }));
    if (noReport(run)) {
      return toolDidNotRun('syft', startTime, run, {
        tool: 'syft', notChecked: 'no SBOM was generated, and the dependency licenses were', printsWhenClean: 'a JSON document with an empty `artifacts` list',
      });
    }
    const { stdout } = run;

    // Also generate CycloneDX SBOM for attestation and standards compliance
    // `> /tmp/sbom-cyclonedx.json`, without the shell. The name is fixed, so the
    // write refuses a symlink planted there (O_NOFOLLOW) rather than following
    // it to another file, and a file it creates is readable by its owner only
    // (CodeQL js/insecure-temporary-file).
    await execArgvTolerant('syft', 'syft', ['dir:/scan-target', '-o', 'cyclonedx-json', '--quiet'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS })
      .then(({ stdout: sbom }) => writeFile('/tmp/sbom-cyclonedx.json', sbom, { mode: 0o600, flag: SBOM_WRITE_FLAGS }))
      .catch(() => {});

    if (stdout.trim()) {
      const result: SyftResult = JSON.parse(stdout);

      // Analyze dependencies for license compliance issues
      for (const artifact of (result.artifacts || []).filter(isRealSyftArtifact)) {
        const licenses = artifact.licenses || [];
        const licenseNames = licenses.map(l => l.spdxExpression || l.value).filter(Boolean);

        // Check for problematic licenses
        for (const license of licenseNames) {
          const risk = classifyLicense(license);
          if (risk === 'high') {
            findings.push({
              ruleId: 'SBOM-LICENSE-HIGH',
              severity: 'high',
              title: `High-Risk License: ${license} in ${artifact.name}`,
              description: `Package ${artifact.name}@${artifact.version} uses ${license} license which may have copyleft requirements incompatible with proprietary software.`,
              filePath: artifact.locations?.[0]?.path?.replace('/scan-target/', '') || null,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: `Package: ${artifact.name}\nVersion: ${artifact.version}\nLicense: ${license}\nPURL: ${artifact.purl}`,
              cweId: null,
              owaspCategory: 'A08:2021-Software and Data Integrity Failures',
              fixAvailable: true,
              fixDescription: `Review license compliance. Consider replacing ${artifact.name} with an alternative that uses a permissive license (MIT, Apache-2.0, BSD).`,
              metadata: {
                packageType: artifact.type,
                language: artifact.language,
                allLicenses: licenseNames,
                purl: artifact.purl,
                cpes: artifact.cpes,
              },
            });
          } else if (risk === 'medium') {
            findings.push({
              ruleId: 'SBOM-LICENSE-MEDIUM',
              severity: 'medium',
              title: `Copyleft License: ${license} in ${artifact.name}`,
              description: `Package ${artifact.name}@${artifact.version} uses ${license} which has copyleft provisions. Ensure compliance with license terms.`,
              filePath: artifact.locations?.[0]?.path?.replace('/scan-target/', '') || null,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: `Package: ${artifact.name}\nVersion: ${artifact.version}\nLicense: ${license}`,
              cweId: null,
              owaspCategory: 'A08:2021-Software and Data Integrity Failures',
              fixAvailable: false,
              fixDescription: `Review ${license} license requirements to ensure your use case is compliant.`,
              metadata: {
                packageType: artifact.type,
                language: artifact.language,
                allLicenses: licenseNames,
                purl: artifact.purl,
              },
            });
          }
        }

        // Flag packages with no license information
        if (licenseNames.length === 0) {
          findings.push({
            ruleId: 'SBOM-LICENSE-UNKNOWN',
            severity: 'low',
            title: `Unknown License: ${pkgLabel(artifact)}`,
            description: `Package ${artifact.name} has no license information. This may indicate a compliance risk.`,
            filePath: artifact.locations?.[0]?.path?.replace('/scan-target/', '') || null,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: `Package: ${artifact.name}\nVersion: ${artifact.version}\nType: ${artifact.type}`,
            cweId: null,
            owaspCategory: 'A08:2021-Software and Data Integrity Failures',
            fixAvailable: false,
            fixDescription: 'Verify the license for this package before using in production.',
            metadata: {
              packageType: artifact.type,
              language: artifact.language,
              purl: artifact.purl,
            },
          });
        }
      }

      // Store SBOM metadata for attestation
      logger.info(
        {
          totalPackages: result.artifacts?.length || 0,
          source: result.source?.name,
        },
        'SBOM generated'
      );
    }

    const parsedResult = stdout.trim() ? JSON.parse(stdout) as SyftResult : null;
    const artifacts = (parsedResult?.artifacts || []).filter(isRealSyftArtifact);
    const totalPackages = artifacts.length;
    const uniqueLanguages = new Set(
      artifacts.map(a => a.language).filter(Boolean)
    );

    // syft's own count of what it catalogued is the only measure of what the
    // license checks covered. 0 packages (measured: an empty directory, and a
    // package.json with no lockfile, both give `"artifacts":[]`) means no license
    // was checked, so it must not read as a clean license scan. Empty stdout
    // is a failed result (above).
    if (parsedResult && totalPackages === 0) {
      // What the reader can do about it depends on what the project has
      // (dependency-manifests.ts): dependency files syft got no package from
      // are named, and a project with none is told so instead of being told
      // to commit a lockfile. The result stays a gap either way: 0 packages
      // is never a clean license scan.
      const manifests = await findDependencyManifests();
      return {
        scanner: 'syft',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: manifests.files.length > 0
          ? `syft catalogued 0 packages although the project has dependency files (${nameManifests(manifests.files)}), so no dependency license was checked. `
            + 'syft reads exact versions: commit a lockfile (package-lock.json, yarn.lock, poetry.lock, uv.lock, go.sum) or pin versions (name==1.2.3 in requirements.txt).'
          : manifests.status === 'ok'
            ? 'syft catalogued 0 packages in the scan target, so no dependency license was checked. '
              + 'No dependency manifest or lockfile (package.json, requirements*.txt, pyproject.toml, go.mod, Cargo.toml, Gemfile, pom.xml, ...) was found anywhere in the project: '
              + 'if the project has dependencies, declare them in one and commit a lockfile so they can be catalogued.'
            : 'syft catalogued 0 packages in the scan target, and the file listing of the project was incomplete, so whether it has dependency files is unknown. No dependency license was checked.',
        findings,
        duration: Date.now() - startTime,
        rawOutput: stdout,
        evidence: {
          checksPerformed: ['SBOM generation (Syft JSON + CycloneDX)'],
          scanScope: 'SBOM of 0 packages; no license compliance check ran',
          filesAnalyzed: totalPackages,
          configuration: 'Syft with JSON + CycloneDX output for SBOM standards compliance',
        },
      };
    }

    // Build summarized SBOM package list for report rendering
    const sbomPackages = artifacts.map(a => ({
      name: a.name,
      version: a.version,
      type: a.type,
      language: a.language || '',
      license: (a.licenses || []).map(l => l.spdxExpression || l.value).filter(Boolean).join(', ') || 'Unknown',
    }));

    logger.info({ findingsCount: findings.length, totalPackages }, 'Syft scan completed');

    return {
      scanner: 'syft',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        checksPerformed: [
          'SBOM generation (Syft JSON + CycloneDX)', 'License compliance analysis',
          'Copyleft license detection (AGPL, GPL, MPL)', 'Weak copyleft classification (LGPL)',
          'Unknown license flagging', 'Package URL (PURL) generation', 'CPE generation',
        ],
        scanScope: `SBOM of ${totalPackages} packages across ${uniqueLanguages.size} language(s): ${[...uniqueLanguages].join(', ') || 'N/A'}`,
        filesAnalyzed: totalPackages,
        rulesEvaluated: 4, // high-risk, restricted, medium-risk, unknown license checks
        configuration: 'Syft with JSON + CycloneDX output for SBOM standards compliance',
        sbomPackages,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Syft scan failed');
    return {
      scanner: 'syft',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
