import { existsSync } from 'fs';
import { readFile } from 'fs/promises';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { extendedImageGate } from './extended-image.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('cdxgen', command, options);
const logger = createLogger('scanner-cdxgen');

const SCAN_TARGET = '/scan-target';

const PACKAGE_MANIFESTS = [
  'package.json',
  'requirements.txt',
  'go.mod',
  'Cargo.toml',
  'pom.xml',
  'build.gradle',
  'Gemfile',
  'composer.json',
];

interface CdxgenVulnerability {
  id: string;
  source?: { name: string; url: string };
  ratings?: Array<{ severity: string; score?: number; method?: string }>;
  cwes?: Array<number>;
  description?: string;
  recommendation?: string;
  advisories?: Array<{ title: string; url: string }>;
  affects?: Array<{ ref: string }>;
}

interface CdxgenComponent {
  type: string;
  name: string;
  version: string;
  purl?: string;
  'bom-ref'?: string;
  licenses?: Array<{ license?: { id?: string; name?: string } }>;
  scope?: string;
  group?: string;
}

interface CdxgenBom {
  bomFormat: string;
  specVersion: string;
  components?: CdxgenComponent[];
  vulnerabilities?: CdxgenVulnerability[];
  metadata?: {
    timestamp?: string;
    tools?: Array<{ name: string; version: string }>;
    component?: { name: string; type: string; version?: string };
  };
  dependencies?: Array<{ ref: string; dependsOn?: string[] }>;
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/**
 * A CycloneDX vulnerability is a finding only when it names WHAT was found (`id`)
 * and WHERE (an `affects[].ref` naming the component). An entry without both used
 * to become "undefined: Vulnerability in unknown@unknown". Exported for the
 * adapter test.
 */
export function isRealCdxgenVulnerability(v: unknown): v is CdxgenVulnerability {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const e = v as Partial<CdxgenVulnerability>;
  return nonEmpty(e.id) && Array.isArray(e.affects) && e.affects.some((a) => nonEmpty(a?.ref));
}

function mapSeverity(cdxgenSeverity: string): Severity {
  const map: Record<string, Severity> = {
    critical: 'critical',
    high: 'high',
    medium: 'medium',
    low: 'low',
    info: 'info',
    informational: 'info',
    none: 'info',
    unknown: 'info',
  };
  return map[cdxgenSeverity?.toLowerCase()] || 'info';
}

export async function runCdxgen(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('cdxgen', (reportDir) => runCdxgenIn(_jobData, claimRepoCodeScratch('cdxgen', reportDir)));
}

async function runCdxgenIn(_jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check for any package manifest
    const hasManifest = PACKAGE_MANIFESTS.some(m => existsSync(`${SCAN_TARGET}/${m}`));
    if (!hasManifest) {
      logger.info('No package manifests found, skipping cdxgen');
      return {
        scanner: 'cdxgen',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        skipReason: 'no_matching_files',
        skipHint: 'No package manifest found for SBOM generation',
        evidence: {
          checksPerformed: ['Package manifest detection'],
          scanScope: 'Skipped — no supported package manifests found',
          configuration: 'cdxgen CycloneDX SBOM generator',
        },
      };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('cdxgen', startTime);
    if (notInImage) return notInImage;

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('cdxgen', startTime);
    if (notOptedIn) return notOptedIn;

    // Run cdxgen to produce a CycloneDX SBOM
    await execAsync(
      `cd ${SCAN_TARGET} && cdxgen -o ${reportDir}/sbom.json . 2>/dev/null || true`,
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS }
    );

    if (!existsSync(`${reportDir}/sbom.json`)) {
      logger.warn('cdxgen did not produce output file');
      return {
        scanner: 'cdxgen',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'cdxgen did not produce an SBOM output file',
      };
    }

    const raw = await readFile(`${reportDir}/sbom.json`, 'utf-8');
    const bom: CdxgenBom = JSON.parse(raw);

    const components = bom.components || [];
    const vulnerabilities = bom.vulnerabilities || [];

    // Build a lookup from bom-ref to component for enriching vulnerability findings
    const refToComponent = new Map<string, CdxgenComponent>();
    for (const comp of components) {
      if (comp['bom-ref']) {
        refToComponent.set(comp['bom-ref'], comp);
      }
    }

    // Create findings from vulnerabilities discovered by cdxgen
    for (const vuln of vulnerabilities.filter(isRealCdxgenVulnerability)) {
      const severity = vuln.ratings?.[0]?.severity || 'unknown';
      const cvssScore = vuln.ratings?.[0]?.score;
      const cweIds = vuln.cwes || [];

      // Resolve affected component. When the ref names no component in this BOM,
      // the ref itself (normally a purl) is what the tool said was affected.
      const affectedRef = vuln.affects!.find((a) => nonEmpty(a?.ref))!.ref;
      const affectedComponent = refToComponent.get(affectedRef);
      const affected = affectedComponent
        ? `${affectedComponent.group ? affectedComponent.group + '/' : ''}${affectedComponent.name}${affectedComponent.version ? `@${affectedComponent.version}` : ''}`
        : affectedRef;
      const packageName = affectedComponent
        ? `${affectedComponent.group ? affectedComponent.group + '/' : ''}${affectedComponent.name}`
        : affectedRef;
      const packageVersion = affectedComponent?.version || 'not reported';

      findings.push({
        ruleId: vuln.id,
        severity: mapSeverity(severity),
        title: `${vuln.id}: Vulnerability in ${affected}`,
        description: vuln.description || `Vulnerability ${vuln.id} found in ${affected}`,
        filePath: null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: `Package: ${packageName}\nVersion: ${packageVersion}\nPURL: ${affectedComponent?.purl || 'N/A'}`,
        cweId: cweIds.length > 0 ? `CWE-${cweIds[0]}` : null,
        owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
        fixAvailable: !!vuln.recommendation,
        fixDescription: vuln.recommendation || null,
        metadata: {
          source: vuln.source,
          cvssScore,
          advisories: vuln.advisories,
          purl: affectedComponent?.purl,
          allCwes: cweIds.map(c => `CWE-${c}`),
        },
      });
    }

    // Gather SBOM stats
    const componentTypes = new Map<string, number>();
    for (const comp of components) {
      const t = comp.type || 'unknown';
      componentTypes.set(t, (componentTypes.get(t) || 0) + 1);
    }

    const sbomPackages = components.map(c => ({
      name: `${c.group ? c.group + '/' : ''}${c.name}`,
      version: c.version,
      type: c.type,
      language: c.type || 'unknown',
      license: c.licenses
        ?.map(l => l.license?.id || l.license?.name)
        .filter(Boolean)
        .join(', ') || 'Unknown',
    }));

    logger.info(
      { findingsCount: findings.length, componentCount: components.length, vulnerabilityCount: vulnerabilities.length },
      'cdxgen scan completed'
    );

    // A manifest exists (checked above), so an SBOM with no components means
    // cdxgen resolved nothing: measured offline in the scanner-extended image, a
    // package.json whose `npm install` failed gives `"components":[]` and the
    // annotation "BOM file is empty without components". That is not a clean
    // inventory, so it must not read as one.
    if (components.length === 0) {
      return {
        scanner: 'cdxgen',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint:
          'cdxgen found a package manifest but its SBOM lists 0 components, so no dependency was inventoried '
          + 'or checked. Typical cause: the dependencies could not be resolved (no lockfile and no registry access).',
        findings,
        duration: Date.now() - startTime,
        rawOutput: raw,
        evidence: {
          checksPerformed: ['CycloneDX SBOM generation (cdxgen)'],
          scanScope: 'SBOM: 0 components resolved; dependencies NOT inventoried',
          filesAnalyzed: components.length,
          configuration: 'cdxgen with CycloneDX JSON output',
        },
      };
    }

    return {
      scanner: 'cdxgen',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: raw,
      evidence: {
        checksPerformed: [
          'CycloneDX SBOM generation (cdxgen)',
          'Dependency enumeration',
          'Vulnerability detection from advisory databases',
          'Component license extraction',
        ],
        scanScope: `SBOM: ${components.length} components, ${vulnerabilities.length} vulnerabilities detected`,
        filesAnalyzed: components.length,
        rulesEvaluated: vulnerabilities.length,
        configuration: 'cdxgen with CycloneDX JSON output',
        sbomPackages,
        targetsAnalyzed: Array.from(componentTypes.entries()).map(([t, c]) => `${t}: ${c}`),
      },
    };
  } catch (error) {
    logger.error({ error }, 'cdxgen scan failed');
    return {
      scanner: 'cdxgen',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
