import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { loadAll } from 'js-yaml';
import { scanK8sManifests, MANIFEST_FILE_CAP, MANIFEST_TOTAL_BUDGET, MANIFEST_DOC_LIMIT } from './file-walk.js';
import { loadTrackedFiles } from './tracked-files.js';
import path from 'path';
import { execArgvTolerant } from './argv-exec.js';
import { leftOutByCap, leftOutCounted, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-kube-linter');

const SCAN_TARGET = '/scan-target';
/** The most reports that become findings. */
export const KUBE_LINTER_MAX_FINDINGS = 200;

/**
 * How many checks kube-linter has (`kube-linter checks list --format json`, an
 * array), or null when it does not say. Measured (kube-linter 0.8.3): 63, of
 * which a lint run with no configuration enables 31 (its `Checks`).
 */
async function kubeLinterCheckCount(): Promise<number | null> {
  const { stdout } = await execArgvTolerant('kube-linter', 'kube-linter', ['checks', 'list', '--format', 'json'],
    { cwd: SCAN_TARGET, maxBuffer: 10 * 1024 * 1024, timeout: 30000 });
  try {
    const list: unknown = JSON.parse(stdout);
    return Array.isArray(list) ? list.length : null;
  } catch {
    return null;
  }
}

/**
 * What kube-linter is handed: each Helm chart directory (a directory holding
 * Chart.yaml) and every other YAML file, never a directory that holds a
 * kustomization. kube-linter BUILDS a kustomization it finds while walking a
 * directory, and kustomize fetches the remote resources and bases a
 * kustomization names: `kube-linter lint .` contacted the host a repository's
 * kustomization.yaml chose (measured in the egress catcher: a TLS connection
 * to it). Handed files, kube-linter parses each one as YAML; a kustomization's
 * own file is left out, and its local resources are linted as they are on disk
 * (overlay patches are not applied). Paths are relative to the target, each
 * prefixed `./` so that a file name cannot read as an option.
 */
export function kubeLinterTargets(yamlFiles: readonly string[], root: string = SCAN_TARGET): string[] {
  const charts = yamlFiles.filter((f) => path.basename(f) === 'Chart.yaml').map((f) => path.dirname(f)).sort();
  const inChart = (f: string) => charts.some((c) => f === c || f.startsWith(`${c}/`));
  const isKustomization = (f: string) => /^kustomization\.ya?ml$/i.test(path.basename(f));
  const files = yamlFiles.filter((f) => !inChart(f) && !isKustomization(f));
  return [...charts, ...files].map((f) => `./${path.relative(root, f)}`);
}

/**
 * The object kinds kube-linter 0.8.3's built-in checks apply to, from the
 * `scope.objectKinds` of every check in its own JSON report: DeploymentLike
 * (Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController,
 * CronJob, Job, OpenShift DeploymentConfig), JobLike, Service and
 * PodDisruptionBudget. The only `Any`-scoped check is `no-extensions-v1beta`
 * (a deprecated API group), which is not linting of the object. Each kind here
 * was checked against raw kube-linter 0.8.3 with a minimal manifest: every one
 * gets reports. An Argo Rollout is not here: kube-linter's DeploymentLike
 * scope names it, but 0.8.3 reports nothing for one (the pod template that
 * gives 4 reports as a Deployment gives 0 as a Rollout). A repository whose
 * manifests are only other kinds (custom resources, an Argo Rollout or
 * Application, a Kustomization) has nothing kube-linter checks.
 */
export const KUBE_LINTER_KINDS: ReadonlySet<string> = new Set([
  'Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'ReplicationController',
  'Job', 'CronJob', 'DeploymentConfig', 'Service', 'PodDisruptionBudget',
]);

/**
 * The kind of each YAML document in a manifest file: the TOP-LEVEL `kind` only,
 * plus the items of a `kind: List`. A kind nested in the body is not the
 * object's kind: a KEDA ScaledObject's `scaleTargetRef.kind: Deployment`, a
 * VPA's `targetRef`, a Crossplane Composition's embedded manifest. Matching
 * every indented `kind:` line made those CRs "lintable", and kube-linter, which
 * has no check for them, returned `Reports: null` that read as covered.
 * Each document is parsed (js-yaml, the default safe schema); one that does
 * not parse (a Helm template) falls back to a `kind:` key at column 0.
 */
export function manifestKinds(text: string): string[] {
  const kinds: string[] = [];
  const fromObject = (doc: unknown) => {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return;
    const d = doc as { kind?: unknown; items?: unknown };
    if (typeof d.kind !== 'string') return;
    kinds.push(d.kind);
    if (d.kind === 'List' && Array.isArray(d.items)) {
      for (const item of d.items) {
        const k = (item as { kind?: unknown } | null)?.kind;
        if (typeof k === 'string') kinds.push(k);
      }
    }
  };
  for (const chunk of text.split(/^---[^\n]*$/m)) {
    if (!chunk.trim()) continue;
    let docs: unknown[] | null = null;
    try { docs = loadAll(chunk); } catch { docs = null; }
    if (docs) { docs.forEach(fromObject); continue; }
    const m = /^kind:[ \t]*["']?([A-Za-z][A-Za-z0-9]*)/m.exec(chunk);
    if (m) kinds.push(m[1]);
  }
  return kinds;
}

interface KubeLinterReport {
  Check: string;
  Description: string;
  Diagnostic: {
    Message: string;
  };
  Object: {
    K8sObject: {
      GroupVersionKind: {
        Kind: string;
      };
      Namespace: string;
      Name: string;
    };
    Metadata: {
      FilePath: string;
    };
  };
  Remediation: string;
}

interface KubeLinterOutput {
  Reports: KubeLinterReport[];
  /** kube-linter 0.8 writes `{ ChecksStatus: 'Passed' | 'Failed', CheckEndTime, KubeLinterVersion }`: no counts. */
  Summary?: {
    ChecksStatus?: string;
  };
}

function mapSeverityByCheck(check: string): Severity {
  const lower = check.toLowerCase();
  // Privilege and security-related checks → high
  if (
    lower.includes('privilege') ||
    lower.includes('run-as') ||
    lower.includes('root') ||
    lower.includes('security') ||
    lower.includes('secret') ||
    lower.includes('host-') ||
    lower.includes('unsafe') ||
    lower.includes('writable') ||
    lower.includes('ssh') ||
    lower.includes('capability') ||
    lower.includes('read-only') ||
    lower.includes('service-account')
  ) {
    return 'high';
  }
  // Configuration and resource checks → medium
  if (
    lower.includes('resource') ||
    lower.includes('limit') ||
    lower.includes('request') ||
    lower.includes('config') ||
    lower.includes('liveness') ||
    lower.includes('readiness') ||
    lower.includes('probe') ||
    lower.includes('replica') ||
    lower.includes('image') ||
    lower.includes('tag') ||
    lower.includes('port') ||
    lower.includes('env')
  ) {
    return 'medium';
  }
  return 'low';
}

/**
 * What kube-linter could not load, from its stderr with `--verbose`:
 * `Warning: failed to load object from <path>: <reason>`, one per file or chart.
 *
 * Measured 2026-11-16, kube-linter 0.8.3 in the scanner image, on bulletproof-codehardener's
 * helm/codehardener (Chart.yaml names the bitnami postgresql and redis charts; charts/ is not
 * committed, and the scanner downloads nothing):
 *   without --verbose: exit 0, stdout empty, stderr "Warning: no valid objects found."
 *   with --verbose:    the same, plus "Warning: failed to load object from
 *     /scan-target/helm/codehardener: failed to render: ... error calling include: template: no
 *     template "common.names.fullname" associated with template"
 * The 0.2.2 full scan recorded "kube-linter produced no report for 6 manifest(s)" and no reason.
 * Next to a file it can lint, the chart is dropped the same way and the report (stdout, still
 * JSON with --verbose) covers the other file only: without --verbose nothing said so.
 */
export function kubeLinterLoadFailures(stderr: string): Array<{ path: string; reason: string }> {
  const out: Array<{ path: string; reason: string }> = [];
  for (const line of stderr.split('\n')) {
    const m = /^Warning: failed to load object from (.+?): (.+)$/.exec(line.trim());
    if (m) out.push({ path: m[1].replace(`${SCAN_TARGET}/`, ''), reason: m[2] });
  }
  return out;
}

/** The sentence for a result: how many could not be loaded, the first one and kube-linter's reason, and what a chart needs. */
function notLoadedText(failures: ReadonlyArray<{ path: string; reason: string }>): string {
  const first = failures[0];
  const chart = /failed to render/.test(first.reason)
    ? ' A Helm chart is rendered before it is linted; one whose dependencies (Chart.yaml `dependencies`) are not in its charts/ directory cannot be, and the scanner does not download them.'
    : '';
  return `kube-linter could not load ${failures.length} of the file(s) or chart(s) it was given (${first.path}: ${scrubDiagnostic(first.reason, 300)}).${chart}`;
}

export async function runKubeLinter(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Find Kubernetes manifests and their kinds from Node (see file-walk.ts:
    // busybox grep in the image rejected the old `grep -rlZ --include` pipeline,
    // so nothing matched). Each file is streamed whole, up to its cap, so the
    // markers that make it a manifest are looked for in the same text its kinds
    // are read from; a Pod after a large comment header or settings document is
    // found. Only one document is held at a time, the bytes read and the
    // documents parsed across all files are capped (each cap is named in an
    // analysis_incomplete when reached), and the scan yields to the event loop
    // every 20 ms. There is no cap on the number of manifests: a Pod after 60
    // CRDs (the kubebuilder layout) used to be cut off silently at 50.
    const scan = await scanK8sManifests(SCAN_TARGET, manifestKinds, { tracked: await loadTrackedFiles(SCAN_TARGET) });
    const { manifests } = scan;
    const rel = (f: string) => f.replace(`${SCAN_TARGET}/`, '');
    const list = (fs: string[]) => fs.slice(0, 5).map(rel).join(', ');
    const unparsed = manifests.filter((m) => m.unparsed).map((m) => m.file);
    const notChecked: string[] = [];
    if (scan.truncated.length > 0) notChecked.push(`${scan.truncated.length} YAML file(s) are larger than the ${MANIFEST_FILE_CAP / 1048576} MiB the scanner reads (${list(scan.truncated)})`);
    if (scan.unread.length > 0) notChecked.push(`${scan.unread.length} YAML file(s) were not read because the scanner's ${MANIFEST_TOTAL_BUDGET / 1048576} MiB total read budget was used up (${list(scan.unread)})`);
    if (scan.docCapped.length > 0) notChecked.push(`${scan.docCapped.length} YAML file(s) were not fully parsed because the scanner parses at most ${MANIFEST_DOC_LIMIT.toLocaleString('en-US')} YAML documents per scan (${list(scan.docCapped)})`);
    if (unparsed.length > 0) notChecked.push(`${unparsed.length} manifest(s) hold a document too large to parse whose kinds are unknown (${list(unparsed)})`);
    const incomplete = notChecked.join('; ');

    if (manifests.length === 0 && incomplete) {
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `No Kubernetes manifest was found in what the scanner read, but ${incomplete}, so they were NOT checked.`,
        findings: [],
        duration: Date.now() - startTime,
      };
    }

    if (manifests.length === 0) {
      logger.info('No Kubernetes manifests found');
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'no_k8s_manifests',
        skipHint: 'No Kubernetes manifests found (no files with kind: + apiVersion:)',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Kubernetes manifests found (no files with kind: and apiVersion:)',
      };
    }

    // Only manifests of a kind kube-linter checks can be linted. A run over
    // custom resources alone returns `Reports: null` ("passed") having checked
    // nothing, which used to read as a covered, clean file.
    // A file larger than the cap, a file past the total budget, or a document
    // too large to parse makes the result incomplete instead.
    const lintable = manifests.filter((m) => m.kinds.some((k) => KUBE_LINTER_KINDS.has(k)));
    if (lintable.length === 0 && incomplete) {
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `No lintable kind was found in what the scanner read, but ${incomplete}, so they were NOT checked.`,
        findings: [],
        duration: Date.now() - startTime,
      };
    }
    if (lintable.length === 0) {
      const seen = [...new Set(manifests.flatMap((m) => m.kinds))].slice(0, 10);
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'no_k8s_manifests',
        skipHint: `The ${manifests.length} Kubernetes manifest(s) found are only kinds kube-linter has no checks for (${seen.join(', ') || 'none readable'}), so there was nothing for it to lint.`,
        findings: [],
        duration: Date.now() - startTime,
      };
    }
    const manifestCount = lintable.length;

    // Files and chart directories, never `.` (kubeLinterTargets: no kustomize build, no remote fetch).
    // `--verbose`: kube-linter then names, on stderr, each file or chart it could not load (kubeLinterLoadFailures).
    const { stdout, stderr } = await execArgvTolerant('kube-linter',
      'kube-linter', ['lint', '--format', 'json', '--verbose', ...kubeLinterTargets(scan.yaml)],
      { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: 60000 },
    );
    const notLoaded = kubeLinterLoadFailures(stderr);

    // kube-linter prints a JSON document with `Checks` and `Summary` on every run
    // (with or without lint errors). Empty output, `{}` or unparsable output
    // means it did not lint anything; each used to read as "No issues found".
    if ((!stdout.trim() || stdout.trim() === '{}') && notLoaded.length > 0) {
      // kube-linter ran and said why it has nothing to report: the target cannot be loaded as it is.
      logger.warn({ notLoaded: notLoaded.length }, 'kube-linter could not load any object');
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `${notLoadedText(notLoaded)} Nothing else was left to lint, so the ${manifestCount} manifest(s) were NOT linted. The result is unknown, not clean.`,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stderr.slice(0, 5000),
      };
    }
    if (!stdout.trim() || stdout.trim() === '{}') {
      logger.warn('kube-linter produced no output');
      return {
        scanner: 'kube-linter',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `kube-linter produced no report for ${manifestCount} manifest(s), so they were NOT linted`,
      };
    }

    let parsed: KubeLinterOutput;
    try {
      parsed = JSON.parse(stdout.trim());
    } catch {
      logger.warn('Failed to parse kube-linter JSON output');
      return {
        scanner: 'kube-linter',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'kube-linter output is not valid JSON, so the lint result is unknown',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    if (!parsed.Summary || !Array.isArray((parsed as unknown as { Checks?: unknown }).Checks)) {
      return {
        scanner: 'kube-linter',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'kube-linter output has no Checks/Summary, so it is not a completed lint run',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    const reports = parsed.Reports || [];

    for (const report of reports.slice(0, KUBE_LINTER_MAX_FINDINGS)) {
      const cleanPath = (report.Object?.Metadata?.FilePath || '')
        .replace(`${SCAN_TARGET}/`, '')
        .replace(/^\//, '');

      const kind = report.Object?.K8sObject?.GroupVersionKind?.Kind || 'Unknown';
      const name = report.Object?.K8sObject?.Name || 'unknown';
      const namespace = report.Object?.K8sObject?.Namespace || 'default';

      findings.push({
        ruleId: `KUBELINTER-${report.Check.toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
        severity: mapSeverityByCheck(report.Check),
        title: `KubeLinter: ${report.Description || report.Check}`,
        description: `${report.Diagnostic?.Message || report.Description}\n\nObject: ${kind}/${name} (namespace: ${namespace})`,
        filePath: cleanPath || null,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: `${kind}: ${name}`,
        cweId: null,
        owaspCategory: 'A05:2021-Security Misconfiguration',
        fixAvailable: !!report.Remediation,
        fixDescription: report.Remediation || null,
        metadata: {
          check: report.Check,
          kind,
          name,
          namespace,
        },
      });
    }

    // kube-linter's Summary has no run/file counts; the enabled checks are listed in `Checks`.
    const checksEnabled = ((parsed as unknown as { Checks: unknown[] }).Checks).length;
    const checksTotal = await kubeLinterCheckCount();
    const checkRule = {
      rule: 'kube-linter.default-checks',
      what: checksTotal !== null
        ? `kube-linter checks that did not run: ${checksEnabled} of its ${checksTotal} checks ran (its default set, or the set a repository .kube-linter.yaml chooses).`
        : 'kube-linter checks outside the set that ran (its default set, or the one a repository .kube-linter.yaml chooses). Not counted: `kube-linter checks list` did not say how many it has.',
      why: 'kube-linter enables a default set of checks; the others are opt-in.',
      source: 'the tool\'s own default: kube-linter default checks (`kube-linter checks list`), and the repository\'s .kube-linter.yaml',
    };

    logger.info({ findingsCount: findings.length, checksEnabled, manifestCount }, 'kube-linter scan completed');

    if (incomplete || notLoaded.length > 0) {
      const parts = [
        ...(incomplete ? [`${incomplete}, so the lintable manifests in them are not known.`] : []),
        ...(notLoaded.length > 0 ? [`${notLoadedText(notLoaded)} They were NOT linted; the findings shown are from the rest.`] : []),
      ];
      return {
        scanner: 'kube-linter',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: parts.join(' '),
        findings,
        duration: Date.now() - startTime,
        rawOutput: stdout.slice(0, 5000),
      };
    }

    return {
      scanner: 'kube-linter',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'kube-linter.result-cap',
            what: `kube-linter reports past the first ${KUBE_LINTER_MAX_FINDINGS}: kube-linter reported ${reports.length}, the first ${KUBE_LINTER_MAX_FINDINGS} became findings.`,
            why: 'Bounds the findings one linter adds to a scan.',
            source: `the adapter: KUBE_LINTER_MAX_FINDINGS (${KUBE_LINTER_MAX_FINDINGS}) in backend/src/services/scanners/kube-linter.ts`,
          }, reports.length, findings.length),
          checksTotal !== null
            ? leftOutCounted(checkRule, Math.max(0, checksTotal - checksEnabled), 'checks')
            : leftOutUncounted(checkRule, 'checks'),
        ),
        filesAnalyzed: manifestCount,
        rulesEvaluated: checksEnabled,
        checksPerformed: [
          'Container privilege escalation',
          'Resource limits and requests',
          'Security context validation',
          'Image tag pinning',
          'Liveness and readiness probes',
          'Service account configuration',
          'Host namespace sharing',
          'Read-only root filesystem',
        ],
        scanScope: `kube-linter analysis of ${manifestCount} manifest(s) of kinds it checks, ${checksEnabled} built-in checks enabled, ${findings.length} issue(s) found`,
        // Measured (kube-linter 0.8.3): the default set is 31 of its 63 checks, not all of them.
        configuration: checksTotal !== null ? `kube-linter checks: ${checksEnabled} of ${checksTotal} enabled` : `kube-linter checks: ${checksEnabled} enabled`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'kube-linter scan failed');
    return {
      scanner: 'kube-linter',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
