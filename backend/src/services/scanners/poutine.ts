// Intentional use of exec(): All command strings are constant literals with no user input.
import { existsSync, writeFileSync } from 'fs';
import { join } from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { execArgvTolerant } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { leftOutByCap, leftOutCounted, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-poutine');

const SCAN_TARGET = '/scan-target';

/**
 * The config poutine runs with: empty, private to the run. poutine reads
 * `.poutine.yml` (or `.github/poutine.yml`) from its current directory, and
 * that file's `include` names directories of Rego rules that poutine compiles
 * and evaluates: repository-written policy code (measured with poutine 1.1.6:
 * a repository rule was compiled; its `http.send` was refused only because
 * poutine's own capabilities lack it). The repository's file could also skip
 * any rule. So poutine runs from a private directory with `--config` naming
 * this file, on /scan-target as a path argument, and without its
 * once-a-day release check (a request to GitHub).
 */
export const POUTINE_PRIVATE_CONFIG = '{}\n';
/** The repository config files poutine would read from the target (see above). */
const POUTINE_REPO_CONFIGS = ['.poutine.yml', '.github/poutine.yml'];
/** The most results that become findings. */
export const POUTINE_MAX_FINDINGS = 100;

interface PoutineRule {
  id: string;
  title: string;
  severity: string;
  pipelineFile: string;
  line: number;
  details: string;
}

/** One poutine 1.x finding: `{"rule_id":"injection","meta":{"path":...,"line":10,"details":...}}`. */
interface PoutineFinding {
  rule_id: string;
  purl?: string;
  meta?: { path?: string; line?: number; details?: string; job?: string; step?: string };
}

/** A rule in poutine 1.x's catalogue (`rules` is an object keyed by rule id). */
interface PoutineRuleInfo {
  id?: string;
  title?: string;
  level?: string;
  description?: string;
}

/**
 * poutine 1.1.6 `analyze_local --format json` (measured in the extended image)
 * prints `{"findings":[...], "packages":{...}, "rules":{<id>:{id,title,level,...}}}`
 * on EVERY run, clean or not: `rules` is the catalogue, not the findings. The
 * old reader took findings from `rules` when it was an array, so on real output
 * it reported 0 findings forever. The array-under-`rules` shape is still read.
 */
interface PoutineOutput {
  findings?: PoutineFinding[];
  rules?: PoutineRule[] | Record<string, PoutineRuleInfo>;
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

function mapSeverity(severity: string): Severity {
  switch ((severity || '').toLowerCase()) {
    case 'error': return 'high';
    case 'warning': return 'medium';
    case 'note': return 'low';
    default: return 'medium';
  }
}

export async function runPoutine(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    const hasGitHub = existsSync(`${SCAN_TARGET}/.github/workflows`);
    const hasGitLab = existsSync(`${SCAN_TARGET}/.gitlab-ci.yml`);

    if (!hasGitHub && !hasGitLab) {
      return {
        scanner: 'poutine',
        success: true,
        skipped: true,
        skipReason: 'no_ci_config',
        skipHint: 'No .github/workflows or .gitlab-ci.yml found — Poutine requires CI/CD pipeline definitions',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No .github/workflows directory or .gitlab-ci.yml found',
      };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('poutine', startTime);
    if (notInImage) return notInImage;

    const repoConfigs = POUTINE_REPO_CONFIGS.filter((c) => existsSync(join(SCAN_TARGET, c)));
    const { stdout } = await withScanTempDir('poutine', async (dir) => {
      const config = join(dir, 'poutine.yml');
      writeFileSync(config, POUTINE_PRIVATE_CONFIG, { flag: 'wx', mode: 0o600 });
      return execArgvTolerant('poutine',
        'poutine',
        ['analyze_local', SCAN_TARGET, '--format', 'json', '--config', config, '--disable-version-check'],
        { cwd: dir, maxBuffer: 10 * 1024 * 1024, timeout: 120000 },
      );
    });

    // poutine always prints its report (with the rule catalogue), so empty,
    // `null` or `{}` output means it did not analyse the pipelines.
    if (!stdout.trim() || stdout.trim() === 'null' || stdout.trim() === '{}') {
      return {
        scanner: 'poutine',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'poutine printed no report, so the CI/CD pipelines were NOT analysed (it prints its rule catalogue even when clean)',
      };
    }

    let rules: PoutineRule[] = [];
    let catalogueSize = 0;
    try {
      const parsed: PoutineOutput = JSON.parse(stdout.trim());
      if (Array.isArray(parsed.rules)) {
        rules = parsed.rules.filter((r) => !!r && nonEmpty(r.id) && (nonEmpty(r.title) || nonEmpty(r.pipelineFile)));
        if (parsed.rules.length > 0 && rules.length === 0) {
          return {
            scanner: 'poutine',
            success: false,
            findings: [],
            duration: Date.now() - startTime,
            error: `poutine output had ${parsed.rules.length} rule entr(ies) but none named a rule and a title or file, so the result cannot be read`,
            rawOutput: stdout.slice(0, 5000),
          };
        }
      } else if (Array.isArray(parsed.findings) && parsed.rules && typeof parsed.rules === 'object') {
        const catalogue = parsed.rules as Record<string, PoutineRuleInfo>;
        catalogueSize = Object.keys(catalogue).length;
        for (const f of parsed.findings) {
          if (!f || !nonEmpty(f.rule_id)) continue;
          const info = catalogue[f.rule_id] || {};
          rules.push({
            id: f.rule_id,
            title: info.title || f.rule_id,
            severity: info.level || '',
            pipelineFile: f.meta?.path || '',
            line: typeof f.meta?.line === 'number' ? f.meta.line : 0,
            details: [f.meta?.details, info.description].filter(nonEmpty).join('\n\n'),
          });
        }
      } else {
        return {
          scanner: 'poutine',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: 'poutine output has neither a findings list nor a rules list, so the result cannot be read',
          rawOutput: stdout.slice(0, 5000),
        };
      }
    } catch {
      logger.warn('Failed to parse poutine JSON output');
      return {
        scanner: 'poutine',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'Failed to parse poutine JSON output — binary may have produced non-JSON error output',
        rawOutput: stdout.slice(0, 5000),
      };
    }

    for (const rule of rules.slice(0, POUTINE_MAX_FINDINGS)) {
      const cleanPath = (rule.pipelineFile || '').replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');

      findings.push({
        ruleId: `POUTINE-${rule.id.toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
        severity: mapSeverity(rule.severity),
        title: rule.title || `CI/CD Security Issue: ${rule.id}`,
        description: rule.details || rule.title || 'CI/CD pipeline security issue detected by poutine.',
        filePath: cleanPath || null,
        lineNumber: rule.line || null,
        columnNumber: null,
        codeSnippet: null,
        cweId: null,
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: `Review and fix the CI/CD pipeline security issue "${rule.title}" in ${cleanPath || 'the pipeline configuration'}.`,
        metadata: {
          ruleId: rule.id,
          severity: rule.severity,
        },
      });
    }

    logger.info({ findingsCount: findings.length, catalogueSize }, 'poutine scan completed');

    return {
      scanner: 'poutine',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'poutine.result-cap',
            what: `poutine results past the first ${POUTINE_MAX_FINDINGS}: poutine reported ${rules.length}, the first ${POUTINE_MAX_FINDINGS} became findings.`,
            why: 'Bounds the findings one scanner adds to a scan.',
            source: `the adapter: POUTINE_MAX_FINDINGS (${POUTINE_MAX_FINDINGS}) in backend/src/services/scanners/poutine.ts`,
          }, rules.length, findings.length),
          leftOutCounted({
            rule: 'poutine.repo-config-not-loaded',
            what: `The repository's own poutine configuration (${POUTINE_REPO_CONFIGS.join(', ')}) is not loaded: the Rego rules it includes do not run, and the rules it skips are not skipped.`,
            why: 'Its `include` names Rego policy that poutine compiles and evaluates, which is code the repository wrote.',
            source: 'the adapter: poutine runs from a private directory with `--config` naming an empty file of its own',
          }, repoConfigs.length, 'files', repoConfigs),
        ),
        checksPerformed: [
          'CI/CD pipeline injection detection',
          'Untrusted code checkout analysis',
          'Secrets exposure in workflows',
          'Insecure artifact handling',
          'Pull request target branch manipulation',
          'Workflow run privilege escalation',
          'Third-party action pinning validation',
        ],
        scanScope: `CI/CD pipeline security analysis — ${hasGitHub ? 'GitHub Actions' : ''}${hasGitHub && hasGitLab ? ', ' : ''}${hasGitLab ? 'GitLab CI' : ''} pipelines`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'poutine scan failed');
    return {
      scanner: 'poutine',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
