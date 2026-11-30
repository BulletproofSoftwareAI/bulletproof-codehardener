import { readFile } from 'fs/promises';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { extendedImageGate } from './extended-image.js';
import { execArgv, execArgvTolerant, rejectedInputResult, validateImageRef } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { leftOutFiles, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-dockle');

interface DockleResult {
  summary: {
    fatal: number;
    warn: number;
    info: number;
    skip: number;
    pass: number;
  };
  details: Array<{
    code: string;
    title: string;
    level: string;
    alerts: string[];
  }>;
}

function mapSeverity(level: string): Severity {
  const map: Record<string, Severity> = {
    FATAL: 'critical',
    WARN: 'medium',
    INFO: 'info',
  };
  return map[level.toUpperCase()] || 'info';
}

// CIS Docker Benchmark checks applied to Dockerfile content (static analysis fallback)
const DOCKERFILE_CHECKS: Array<{
  code: string;
  title: string;
  level: string;
  pattern: RegExp;
  description: string;
  fix: string;
}> = [
  {
    code: 'CIS-DI-0001',
    title: 'Create a user for the container',
    level: 'WARN',
    pattern: /^(?!.*\bUSER\b)/s,
    description: 'Dockerfile does not contain a USER instruction. The container will run as root by default.',
    fix: 'Add a USER instruction to run the container as a non-root user',
  },
  {
    code: 'CIS-DI-0005',
    title: 'Do not use apt-get upgrade',
    level: 'WARN',
    pattern: /apt-get\s+(upgrade|dist-upgrade)/i,
    description: 'Using apt-get upgrade can introduce unpredictable package versions into the image.',
    fix: 'Remove apt-get upgrade and pin specific package versions instead',
  },
  {
    code: 'CIS-DI-0006',
    title: 'Add HEALTHCHECK instruction',
    level: 'WARN',
    pattern: /^(?!.*\bHEALTHCHECK\b)/s,
    description: 'Dockerfile does not contain a HEALTHCHECK instruction.',
    fix: 'Add HEALTHCHECK instruction to enable container health monitoring',
  },
  {
    code: 'DKL-DI-0001',
    title: 'Avoid latest tag',
    level: 'WARN',
    pattern: /FROM\s+\S+:latest\b/i,
    description: 'Using :latest tag makes builds non-reproducible.',
    fix: 'Pin the base image to a specific version tag or digest',
  },
  {
    code: 'DKL-DI-0003',
    title: 'Avoid ADD instruction',
    level: 'INFO',
    pattern: /^ADD\s/m,
    description: 'ADD has extra features (auto-extraction, remote URLs) that can be surprising. COPY is more predictable.',
    fix: 'Use COPY instead of ADD unless you specifically need tar extraction or remote URLs',
  },
  {
    code: 'DKL-DI-0004',
    title: 'Avoid curl/wget in RUN for fetching packages',
    level: 'INFO',
    pattern: /RUN\s.*(?:curl|wget)\s.*\|\s*(?:sh|bash)/i,
    description: 'Piping curl/wget to shell is a security risk — the remote script could be compromised.',
    fix: 'Download files explicitly, verify checksums, then execute',
  },
  {
    code: 'DKL-DI-0005',
    title: 'Clear apt-get cache',
    level: 'WARN',
    pattern: /apt-get\s+install(?!.*rm\s+-rf\s+\/var\/lib\/apt)/s,
    description: 'apt-get install without clearing the cache increases image size unnecessarily.',
    fix: 'Add && rm -rf /var/lib/apt/lists/* after apt-get install',
  },
  {
    code: 'DKL-LI-0001',
    title: 'Avoid empty password in /etc/shadow',
    level: 'FATAL',
    pattern: /RUN\s.*(?:useradd|adduser)\s.*(?:--password\s*["']?["']?\s|--disabled-password)/i,
    description: 'Creating users with empty passwords is a security risk.',
    fix: 'Set proper passwords or use --disabled-login for non-interactive users',
  },
  {
    code: 'DKL-DI-0006',
    title: 'Avoid sudo in Dockerfile',
    level: 'WARN',
    pattern: /RUN\s.*\bsudo\b/i,
    description: 'Using sudo in Dockerfile is unnecessary and can cause unexpected behavior.',
    fix: 'Use USER instruction to switch users instead of sudo',
  },
];

const inNodeModules = (rel: string) => rel.split('/').slice(0, -1).includes('node_modules');

/**
 * Every regular file named `Dockerfile*` in the target, at any depth, relative
 * to it and in path order: `all`, and `read`, the ones the checks read (not
 * under node_modules/). `-print0`: a name is never split, whatever characters
 * it holds (output with no NUL is read by line). A find stopped by its time or
 * output bound throws (execArgvTolerant), so a failed search is never "no
 * Dockerfile"; an unreadable directory is skipped, as find does.
 */
async function findDockerfiles(): Promise<{ all: string[]; read: string[] }> {
  const { stdout } = await execArgvTolerant('dockle', 'find',
    ['/scan-target', '-type', 'f', '-name', 'Dockerfile*', '-print0'],
    { timeout: 30000, maxBuffer: 20 * 1024 * 1024 },
  );
  const prefix = '/scan-target/';
  const all = stdout.split(stdout.includes('\0') ? '\0' : '\n')
    .filter((p) => p.startsWith(prefix))
    .map((p) => p.slice(prefix.length))
    .filter((p) => p !== '' && !p.split('/').includes('..'))
    .sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
  return { all, read: all.filter((p) => !inNodeModules(p)) };
}

export async function runDockle(jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  // Why a requested image scan did not happen; null when none was requested.
  let imageScanFailure: string | null = null;

  try {
    // If containerImage is provided, scan it directly with dockle binary
    if (jobData.containerImage) {
      // The dockle binary ships only in the opt-in scanner-extended image. A
      // requested IMAGE scan that cannot run is a loud skip, not a silent fall-
      // through to the Dockerfile regex checks below (which never scan the image).
      // Without a containerImage this scanner never needed the binary, so the
      // regex path below runs on the default image unchanged.
      const notInImage = extendedImageGate('dockle', startTime);
      if (notInImage) return notInImage;
      // containerImage is attacker-influenced: one argv element, never a shell word.
      const imageCheck = validateImageRef(jobData.containerImage);
      if (!imageCheck.ok) return rejectedInputResult('dockle', imageCheck.error, startTime);
      try {
        const { stdout } = await execArgv('dockle',
          'dockle',
          ['--format', 'json', '--exit-code', '0', imageCheck.ref],
          { maxBuffer: 50 * 1024 * 1024, timeout: 60000 }
        );

        const result: DockleResult = JSON.parse(stdout.trim());
        for (const detail of result.details || []) {
          if (detail.level === 'PASS' || detail.level === 'SKIP') continue;
          for (const alert of detail.alerts || []) {
            findings.push({
              ruleId: detail.code,
              severity: mapSeverity(detail.level),
              title: `${detail.code}: ${detail.title}`,
              description: alert,
              filePath: null,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A05:2021-Security Misconfiguration',
              fixAvailable: true,
              fixDescription: `Address CIS Docker Benchmark check ${detail.code}: ${detail.title}`,
              metadata: { cisCheckCode: detail.code, level: detail.level, image: jobData.containerImage },
            });
          }
        }

        logger.info({ findingsCount: findings.length, image: jobData.containerImage }, 'Dockle scan completed (container image)');
        return {
          scanner: 'dockle',
          success: true,
          findings,
          duration: Date.now() - startTime,
          rawOutput: stdout,
          evidence: {
            checksPerformed: [
              'CIS Docker Benchmark compliance (50+ checks)', 'SUID/SGID binary detection',
              'Sensitive file detection', 'Content trust verification', 'User namespace check',
              'Network mode restriction check', 'STOPSIGNAL verification',
            ],
            scanScope: `Full CIS Docker Benchmark analysis of image ${jobData.containerImage}`,
            configuration: `Dockle binary scan of ${jobData.containerImage}`,
          },
        };
      } catch (dockleErr) {
        logger.warn({ error: dockleErr, image: jobData.containerImage }, 'Dockle image scan failed, falling back to Dockerfile analysis');
        const e = dockleErr as { message?: string; stderr?: string };
        imageScanFailure = scrubDiagnostic((e.stderr || '').trim().split('\n').filter(Boolean).slice(-1)[0] || e.message || 'unknown error', 300);
        // Fall through to Dockerfile static analysis
      }
    }

    // Fallback: Dockerfile static analysis (regex-based CIS checks)
    // This runs when no containerImage is set, or when dockle binary scan fails

    // Every Dockerfile at any depth. The old `find -maxdepth 3` missed deeper
    // ones (measured 2026-11-15: a lone a/b/c/d/Dockerfile was not found, and
    // the scanner skipped as if the repository had none). The files are the
    // list the checks read, so this is a walk of its own: the scan's file
    // listing leaves out build/, dist/, vendor/ and more, which this never did.
    const found = await findDockerfiles();
    const dockerfileList = found.read.map((r) => `/scan-target/${r}`);
    const leftOut = leftOutList(
      leftOutFiles({
        rule: 'dockle.node-modules',
        what: 'Dockerfiles under a node_modules/ directory (at any depth) are not checked.',
        why: 'They belong to installed dependencies, not to this project.',
        source: 'the adapter: Dockerfiles under node_modules/ are left out of the Dockerfile search in backend/src/services/scanners/dockle.ts',
      }, found.all, inNodeModules),
    );

    if (dockerfileList.length === 0) {
      // No container image AND no Dockerfiles
      if (!jobData.containerImage) {
        logger.info('No containerImage set and no Dockerfiles found, skipping Dockle');
        return {
          scanner: 'dockle',
          success: true,
          skipped: true,
          skipReason: 'no_container_image',
          skipHint: found.all.length > 0
            ? `The only Dockerfiles (${found.all.length}) are under node_modules/, which are not checked. Add Container Image in Project Settings or include a Dockerfile of this project`
            : 'Add Container Image in Project Settings or include a Dockerfile in your repo',
          findings: [],
          duration: Date.now() - startTime,
        };
      }
      // containerImage was set but dockle failed and no Dockerfiles to fall back to
      return {
        scanner: 'dockle',
        success: false,
        findings,
        duration: Date.now() - startTime,
        error: `Dockle could not scan ${jobData.containerImage} (${imageScanFailure ?? 'unknown error'}) and there is no Dockerfile to analyse instead, so nothing was checked`,
      };
    }

    // Regex-based Dockerfile analysis (9 CIS checks)
    let rawOutput = '';
    let filesRead = 0;
    const unreadable: string[] = [];

    for (const dockerfilePath of dockerfileList) {
      let content: string;
      try {
        content = await readFile(dockerfilePath, 'utf-8');
      } catch {
        unreadable.push(dockerfilePath.replace('/scan-target/', ''));
        continue;
      }
      filesRead++;

      const relPath = dockerfilePath.replace('/scan-target/', '');
      rawOutput += `--- ${relPath} ---\n`;

      for (const check of DOCKERFILE_CHECKS) {
        const matches = check.pattern.test(content);
        if (matches) {
          findings.push({
            ruleId: check.code,
            severity: mapSeverity(check.level),
            title: `${check.code}: ${check.title}`,
            description: check.description,
            filePath: relPath,
            lineNumber: null,
            columnNumber: null,
            codeSnippet: null,
            cweId: null,
            owaspCategory: 'A05:2021-Security Misconfiguration',
            fixAvailable: true,
            fixDescription: check.fix,
            metadata: {
              cisCheckCode: check.code,
              level: check.level,
              mode: 'dockerfile-analysis',
            },
          });
          rawOutput += `  [${check.level}] ${check.code}: ${check.title}\n`;
        }
      }
    }

    logger.info({ findingsCount: findings.length, dockerfiles: dockerfileList.length, filesRead }, 'Dockle scan completed (regex fallback)');

    if (filesRead === 0) {
      return {
        scanner: 'dockle',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `none of the ${dockerfileList.length} Dockerfile(s) could be read, so nothing was checked (first: ${unreadable[0]})`
          + (imageScanFailure ? `; the image scan of ${jobData.containerImage} also failed: ${imageScanFailure}` : ''),
      };
    }

    // A requested image scan that failed is a gap even when the Dockerfile
    // checks ran: they read the Dockerfile, not the image.
    const incomplete: Partial<ScannerResult> = imageScanFailure
      ? {
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `Dockle could not scan the requested image ${jobData.containerImage} (${imageScanFailure}); only the Dockerfile regex checks ran, so the image was NOT checked.`,
      }
      : analysisIncomplete('dockle', unreadable.length, 'Dockerfile(s) it could not read', unreadable[0] ?? null);

    return {
      scanner: 'dockle',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: rawOutput || 'No issues found',
      ...incomplete,
      evidence: {
        leftOut,
        checksPerformed: [
          'USER instruction check', 'HEALTHCHECK instruction check', 'Base image tag pinning',
          'ADD vs COPY usage', 'Curl-pipe-shell detection', 'Apt cache cleanup',
          'Empty password detection', 'Sudo usage detection', 'Apt-get upgrade detection',
        ],
        scanScope: `Dockerfile regex analysis of ${dockerfileList.length} file(s) (9 CIS checks)`,
        filesAnalyzed: filesRead,
        rulesEvaluated: DOCKERFILE_CHECKS.length,
        configuration: 'Regex-based Dockerfile analysis (no container image provided for full dockle scan)',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Dockle scan failed');
    return {
      scanner: 'dockle',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
