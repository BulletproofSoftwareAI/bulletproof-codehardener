import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { execArgvTolerant } from './argv-exec.js';
import { findK8sManifests } from './file-walk.js';
import { loadTrackedFiles } from './tracked-files.js';
import { leftOutByCap, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-kubeconform');

const SCAN_TARGET = '/scan-target';

interface KubeconformResource {
  filename: string;
  kind: string;
  name: string;
  version: string;
  /** kubeconform 0.8 writes `statusValid` / `statusInvalid` / `statusError` / `statusSkipped`. */
  status: string;
  msg: string;
  validationErrors: Array<{ path: string; msg: string }>;
}

interface KubeconformOutput {
  resources: KubeconformResource[];
  summary: {
    valid: number;
    invalid: number;
    errors: number;
    skipped: number;
  };
}

/** `statusInvalid` -> `Invalid`; older spellings pass through. */
export function normalizeKubeconformStatus(status: string | undefined): string {
  return (status || '').replace(/^status/, '');
}

/**
 * kubeconform fetches its JSON schemas from GitHub at run time; the image ships
 * none. When the download fails (always, offline) the resource comes back as
 * `statusError` "failed downloading schema at ...": nothing was validated. That
 * is a gap in the scan, not a defect in the user's manifest, so it must never
 * become a finding (it used to become a low "Kubernetes statusError: Pod/web").
 */
const SCHEMA_UNAVAILABLE = /failed downloading schema|could not find schema/i;
const NETWORK_ERROR = /dial tcp|no such host|lookup |giving up after|network is unreachable|connection refused|i\/o timeout|TLS handshake/i;

/** The most manifests handed to kubeconform in one scan (each is one argv element). */
export const KUBECONFORM_MAX_MANIFESTS = 500;

function statusToSeverity(status: string): Severity {
  if (status === 'Invalid') return 'high';
  if (status === 'Error') return 'medium';
  return 'low';
}

export async function runKubeconform(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Find Kubernetes manifests from Node (see file-walk.ts: busybox grep in the
    // image rejected the old `grep --include` pipeline, so nothing was found).
    // At any depth: the walk stopped at depth 5, so deploy/k8s/overlays/prod/apps/deployment.yaml (6)
    // was never seen and a repository whose only manifests were that deep was `no_k8s_manifests`
    // (measured 2026-11-15 on the reviewer's fixture). Every manifest is found and counted; the first
    // KUBECONFORM_MAX_MANIFESTS are validated and the rest are counted in the result.
    const { yaml: yamlFiles, manifests: found } = findK8sManifests(SCAN_TARGET, { tracked: await loadTrackedFiles(SCAN_TARGET) });
    const manifests = found.slice(0, KUBECONFORM_MAX_MANIFESTS);

    if (yamlFiles.length === 0) {
      return {
        scanner: 'kubeconform',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: 'No YAML files found — Kubeconform requires Kubernetes manifest YAML files',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No YAML files found',
      };
    }

    if (manifests.length === 0) {
      logger.info('No Kubernetes manifests found');
      return {
        scanner: 'kubeconform',
        success: true,
        skipped: true,
        skipReason: 'no_k8s_manifests',
        skipHint: 'YAML files exist but none contain Kubernetes markers (kind: + apiVersion:)',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Kubernetes manifests found (no files with kind: and apiVersion:)',
      };
    }

    // Only the manifests, each one argv element (no `find | xargs`, so a file
    // name with a newline or a leading `-` stays one path). Non-manifest YAML
    // (compose files, CI config) is not handed to a Kubernetes validator.
    const { stdout } = await execArgvTolerant('kubeconform',
      'kubeconform',
      ['-output', 'json', '-summary', '--', ...manifests],
      { maxBuffer: 50 * 1024 * 1024, timeout: 60000 },
    );

    if (!stdout.trim()) {
      // kubeconform prints a JSON summary on every run that started; nothing
      // means it did not run, which used to read as a clean pass.
      return {
        scanner: 'kubeconform',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `kubeconform produced no output for ${manifests.length} manifest(s), so they were NOT validated`,
      };
    }

    let output: KubeconformOutput;
    try {
      output = JSON.parse(stdout.trim());
    } catch {
      // kubeconform may output one JSON object per line (NDJSON)
      const lines = stdout.trim().split('\n').filter(Boolean);
      const resources: KubeconformResource[] = [];
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line);
          if (parsed.resources) {
            resources.push(...parsed.resources);
          } else if (parsed.filename) {
            resources.push(parsed);
          }
        } catch {
          // skip unparseable lines
        }
      }
      output = {
        resources,
        summary: {
          valid: resources.filter(r => normalizeKubeconformStatus(r.status) === 'Valid').length,
          invalid: resources.filter(r => normalizeKubeconformStatus(r.status) === 'Invalid').length,
          errors: resources.filter(r => normalizeKubeconformStatus(r.status) === 'Error').length,
          skipped: resources.filter(r => normalizeKubeconformStatus(r.status) === 'Skipped').length,
        },
      };
    }

    const resources = (output.resources || []).map((r) => ({ ...r, status: normalizeKubeconformStatus(r.status) }));
    const schemaUnavailable = resources.filter((r) => r.status === 'Error' && SCHEMA_UNAVAILABLE.test(r.msg || ''));

    for (const resource of resources) {
      // Skip valid and skipped resources, and resources whose schema could not
      // be fetched (not validated: reported as a gap below, never a finding).
      if (resource.status === 'Valid' || resource.status === 'Skipped') continue;
      if (schemaUnavailable.includes(resource)) continue;

      const cleanPath = (resource.filename || '').replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
      const ruleId = resource.status === 'Invalid' ? 'KUBECONFORM-INVALID' : 'KUBECONFORM-ERROR';
      const severity = statusToSeverity(resource.status);

      if (resource.validationErrors && resource.validationErrors.length > 0) {
        for (const valError of resource.validationErrors) {
          findings.push({
            ruleId,
            severity,
            title: `Kubernetes ${resource.status}: ${resource.kind || 'Unknown'}/${resource.name || 'unnamed'} — ${valError.path || 'schema'}`,
            description: `${valError.msg}${resource.msg ? `\n\nResource message: ${resource.msg}` : ''}`,
            filePath: cleanPath || null,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: `Kind: ${resource.kind || 'Unknown'}, Name: ${resource.name || 'unnamed'}, Version: ${resource.version || 'unknown'}, Path: ${valError.path || '/'}`,
            cweId: null,
            owaspCategory: 'A05:2021-Security Misconfiguration',
            fixAvailable: true,
            fixDescription: `Fix the validation error at path "${valError.path || '/'}" in ${resource.kind || 'resource'} "${resource.name || 'unnamed'}". ${valError.msg}`,
            metadata: {
              kind: resource.kind,
              name: resource.name,
              version: resource.version,
              status: resource.status,
              validationPath: valError.path,
            },
          });
        }
      } else {
        // Resource-level error with no specific validation errors
        findings.push({
          ruleId,
          severity,
          title: `Kubernetes ${resource.status}: ${resource.kind || 'Unknown'}/${resource.name || 'unnamed'}`,
          description: resource.msg || `${resource.status} Kubernetes resource detected`,
          filePath: cleanPath || null,
          lineNumber: null,
          columnNumber: null,
          codeSnippet: `Kind: ${resource.kind || 'Unknown'}, Name: ${resource.name || 'unnamed'}, Version: ${resource.version || 'unknown'}`,
          cweId: null,
          owaspCategory: 'A05:2021-Security Misconfiguration',
          fixAvailable: true,
          fixDescription: `Fix the ${resource.status.toLowerCase()} Kubernetes manifest for ${resource.kind || 'resource'} "${resource.name || 'unnamed'}". ${resource.msg || ''}`.trim(),
          metadata: {
            kind: resource.kind,
            name: resource.name,
            version: resource.version,
            status: resource.status,
          },
        });
      }
    }

    const summary = output.summary || {
      valid: resources.filter(r => r.status === 'Valid').length,
      invalid: resources.filter(r => r.status === 'Invalid').length,
      errors: resources.filter(r => r.status === 'Error').length,
      skipped: resources.filter(r => r.status === 'Skipped').length,
    };
    const totalResources = summary.valid + summary.invalid + summary.errors + summary.skipped;
    // kubeconform lists only non-valid resources; every manifest it was given was read.
    const uniqueFiles = new Set(manifests);

    if (totalResources === 0) {
      return {
        scanner: 'kubeconform',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `kubeconform reported no resources for ${manifests.length} manifest(s), so nothing was validated`,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    // Some or all schemas could not be fetched: those resources were NOT
    // validated. A gap (offline, or a schema missing upstream), with any real
    // Invalid findings from the resources that were validated kept.
    let gap: Pick<ScannerResult, 'skipped' | 'skipReason' | 'skipHint'> = {};
    if (schemaUnavailable.length > 0) {
      const offline = schemaUnavailable.some((r) => NETWORK_ERROR.test(r.msg || ''));
      gap = {
        skipped: true,
        skipReason: offline ? 'tool_unavailable_offline' : 'analysis_incomplete',
        skipHint: `kubeconform could not load the schema for ${schemaUnavailable.length} of ${totalResources} resource(s), `
          + `so ${schemaUnavailable.length === totalResources ? 'NOTHING' : 'those resources'} was validated`
          + `${offline ? ' (it downloads schemas at scan time and the network was unreachable)' : ''}. `
          + `kubeconform said: ${scrubDiagnostic(schemaUnavailable[0].msg || '', 200)}`,
      };
    }

    logger.info({ findingsCount: findings.length, totalResources, valid: summary.valid, invalid: summary.invalid, errors: summary.errors }, 'kubeconform scan completed');

    return {
      scanner: 'kubeconform',
      success: true,
      ...gap,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        filesAnalyzed: uniqueFiles.size,
        rulesEvaluated: totalResources,
        checksPerformed: [
          'Kubernetes manifest schema validation',
          'API version compatibility checks',
          'Resource spec conformance',
          'Required field validation',
        ],
        scanScope: `Kubernetes manifest validation — ${uniqueFiles.size} files, ${totalResources} resources (${summary.valid} valid, ${summary.invalid} invalid, ${summary.errors} errors, ${summary.skipped} skipped)`,
        configuration: 'Default Kubernetes JSON schemas',
        leftOut: leftOutList(leftOutByCap({
          rule: 'kubeconform.manifest-cap',
          what: `Kubernetes manifests past the first ${KUBECONFORM_MAX_MANIFESTS} (in path order) are not validated: the target has ${found.length}, ${manifests.length} were handed to kubeconform`,
          why: 'Bounds the files one validator run is given.',
          source: `the adapter: KUBECONFORM_MAX_MANIFESTS (${KUBECONFORM_MAX_MANIFESTS}) in backend/src/services/scanners/kubeconform.ts`,
        }, found.length, manifests.length, 'files')),
      },
    };
  } catch (error) {
    logger.error({ error }, 'kubeconform scan failed');
    return {
      scanner: 'kubeconform',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
