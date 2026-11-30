/**
 * Container Isolation Layer for Scan Execution
 *
 * Spawns ephemeral Docker containers per scan with:
 *   - Read-only root filesystem
 *   - No network for SAST (network allowed for DAST)
 *   - Resource limits (CPU, memory, PIDs)
 *   - Dropped capabilities
 *   - Optional gVisor runtime (runsc) for additional isolation
 *   - Auto-cleanup on completion or timeout
 */

import crypto from 'crypto';
import { createLogger } from '../../utils/logger.js';
// REQ-SB-SEC-028. A leaf module (imports nothing), so this cannot form a cycle.
import { redactSecrets } from './redact-secrets.js';
import { execArgv } from './argv-exec.js';
import { startTool } from './spawn/chokepoint.js';
import { SCANNER_IMAGES } from './repo-code-classes.js';
import { createRunHome, dockerCliVars, toolEnv } from './tool-env.js';

/** The allow-listed environment plus the docker CLI's own settings (DOCKER_HOST etc.), with `home`. */
function dockerCliEnv(home: Record<string, string>): Record<string, string> {
  return toolEnv(dockerCliVars(), home);
}

/** A docker CLI command (argv), with the docker CLI's own settings. */
const docker = (args: string[]) => execArgv('container-isolation', 'docker', args, { env: dockerCliVars() });
const logger = createLogger('container-isolation');

export type ScanCategory = 'sast' | 'dast' | 'sca' | 'secrets' | 'iac' | 'load' | 'api' | 'browser' | 'supply-chain' | 'policy';

export interface ContainerConfig {
  /** Scanner name (e.g., 'trivy', 'bandit') */
  scanner: string;
  /** Docker image with the scanner installed */
  image: string;
  /** Category determines network/isolation profile */
  category: ScanCategory;
  /** Command to run inside the container */
  command: string[];
  /** Path to the code being scanned (mounted read-only) */
  sourcePath: string;
  /** Optional output directory (mounted read-write) */
  outputPath?: string;
  /** Timeout in milliseconds */
  timeoutMs?: number;
  /** Environment variables */
  env?: Record<string, string>;
  /** Additional volume mounts */
  extraMounts?: Array<{ host: string; container: string; readOnly?: boolean }>;
}

export interface ContainerResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  containerId: string;
  durationMs: number;
  killed: boolean;
}

/** Scanner image registry (scanner name -> image): repo-code-classes.ts, where the chokepoint's docker rule reads it. */

/** Category-based isolation profiles */
const ISOLATION_PROFILES: Record<ScanCategory, {
  network: boolean;
  memoryLimit: string;
  cpuLimit: string;
  pidLimit: number;
  readOnlyRoot: boolean;
  noNewPrivileges: boolean;
}> = {
  sast: {
    network: false,       // SAST never needs network
    memoryLimit: '2g',
    cpuLimit: '1.0',
    pidLimit: 256,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  secrets: {
    network: false,
    memoryLimit: '1g',
    cpuLimit: '0.5',
    pidLimit: 128,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  sca: {
    network: true,        // SCA may need to fetch vulnerability DBs
    memoryLimit: '2g',
    cpuLimit: '1.0',
    pidLimit: 256,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  iac: {
    network: false,
    memoryLimit: '1g',
    cpuLimit: '0.5',
    pidLimit: 128,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  dast: {
    network: true,        // DAST requires network access to target
    memoryLimit: '4g',
    cpuLimit: '2.0',
    pidLimit: 512,
    readOnlyRoot: false,  // ZAP needs writable dirs
    noNewPrivileges: true,
  },
  load: {
    network: true,
    memoryLimit: '2g',
    cpuLimit: '1.0',
    pidLimit: 512,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  api: {
    network: true,
    memoryLimit: '2g',
    cpuLimit: '1.0',
    pidLimit: 256,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  browser: {
    network: true,
    memoryLimit: '4g',
    cpuLimit: '2.0',
    pidLimit: 1024,
    readOnlyRoot: false,  // Browser needs writable dirs
    noNewPrivileges: false, // Chrome sandbox needs capabilities
  },
  'supply-chain': {
    network: true,
    memoryLimit: '1g',
    cpuLimit: '0.5',
    pidLimit: 128,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
  policy: {
    network: false,
    memoryLimit: '512m',
    cpuLimit: '0.5',
    pidLimit: 64,
    readOnlyRoot: true,
    noNewPrivileges: true,
  },
};

/**
 * Check if Docker is available and gVisor runtime is installed
 */
export async function checkContainerRuntime(): Promise<{
  dockerAvailable: boolean;
  gvisorAvailable: boolean;
}> {
  let dockerAvailable = false;
  let gvisorAvailable = false;

  try {
    await docker(['info', '--format', '{{.ServerVersion}}']);
    dockerAvailable = true;
  } catch {
    logger.warn('Docker not available — container isolation disabled');
  }

  if (dockerAvailable) {
    try {
      const { stdout } = await docker(['info', '--format', '{{.Runtimes}}']);
      gvisorAvailable = stdout.includes('runsc');
    } catch {
      // gVisor not required
    }
  }

  return { dockerAvailable, gvisorAvailable };
}

/**
 * Get the Docker image for a scanner
 */
export function getScannerImage(scanner: string): string | undefined {
  // Own keys only: an Object.prototype key is not a scanner image.
  return Object.hasOwn(SCANNER_IMAGES, scanner) ? SCANNER_IMAGES[scanner] : undefined;
}

/**
 * NFR-SB-S001 — the product's own credentials never enter a scan container.
 *
 * The scan target is untrusted code; a container that runs it must not also
 * hold the operator's Anthropic key or the bridge's auth material, whatever a
 * caller put in `config.env`. The list is EXACT NAMES, not a pattern: scanner
 * configs legitimately carry key-shaped names (`GITLEAKS_LICENSE_KEY_PATH`
 * style), and a pattern that guessed would either strip those or miss a
 * rename of ours. Renaming one of these envs must update this list — the
 * test's negative control fails otherwise.
 */
export const FORBIDDEN_CONTAINER_ENV = [
  'ANTHROPIC_API_KEY',
  'CLAUDE_BRIDGE_TOKEN',
  'CLAUDE_BRIDGE_TOKEN_FILE',
  'CLAUDE_BRIDGE_HMAC_KEY',
  'CLAUDE_BRIDGE_HMAC_KEY_FILE',
] as const;

export function sanitizeContainerEnv(
  env: Record<string, string>,
): { env: Record<string, string>; dropped: string[] } {
  const dropped: string[] = [];
  const safe: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if ((FORBIDDEN_CONTAINER_ENV as readonly string[]).includes(key)) {
      dropped.push(key);
    } else {
      safe[key] = value;
    }
  }
  return { env: safe, dropped };
}

/**
 * Run a scanner in an isolated container
 */
export async function runInContainer(config: ContainerConfig): Promise<ContainerResult> {
  const containerId = `ch-scan-${config.scanner}-${crypto.randomBytes(4).toString('hex')}`;
  const profile = ISOLATION_PROFILES[config.category];
  const timeoutMs = config.timeoutMs || 300_000;
  const startTime = Date.now();

  // Build docker run arguments
  const args: string[] = [
    'run',
    '--rm',
    '--name', containerId,
    // An init process as PID 1, so a scanner's killed or orphaned children are
    // reaped instead of staying behind as zombies until the container exits.
    '--init',

    // Resource limits
    '--memory', profile.memoryLimit,
    '--cpus', profile.cpuLimit,
    '--pids-limit', profile.pidLimit.toString(),

    // Security
    '--security-opt', 'no-new-privileges:true',
    '--cap-drop', 'ALL',
  ];

  // Read-only root filesystem
  if (profile.readOnlyRoot) {
    args.push('--read-only');
    // Scanners need /tmp for temp files
    args.push('--tmpfs', '/tmp:rw,noexec,nosuid,size=512m');
  }

  // Network isolation
  if (!profile.network) {
    args.push('--network', 'none');
  }

  // gVisor runtime for SAST (strongest isolation)
  const useGvisor = config.category === 'sast' && process.env.GVISOR_ENABLED === 'true';
  if (useGvisor) {
    args.push('--runtime', 'runsc');
  }

  // Mount source code read-only
  args.push('-v', `${config.sourcePath}:/scan/source:ro`);

  // Mount output directory if specified
  if (config.outputPath) {
    args.push('-v', `${config.outputPath}:/scan/output:rw`);
  }

  // Extra mounts
  if (config.extraMounts) {
    for (const mount of config.extraMounts) {
      args.push('-v', `${mount.host}:${mount.container}:${mount.readOnly ? 'ro' : 'rw'}`);
    }
  }

  // Environment variables — filtered through the NFR-SB-S001 guard first.
  // `config.env` is caller-supplied, but callers assemble it from scanner
  // configs that can (and did, for registry auth) carry credentials; the
  // product's OWN credentials must never cross into a container that runs
  // untrusted scan-target code, whatever the caller passed.
  if (config.env) {
    const { env: safeEnv, dropped } = sanitizeContainerEnv(config.env);
    if (dropped.length > 0) {
      // Names only — the values are exactly what must not be logged (SEC-028).
      logger.warn({ containerId, dropped }, 'Refused credential-bearing env for scan container (NFR-SB-S001)');
    }
    for (const [key, value] of Object.entries(safeEnv)) {
      args.push('-e', `${key}=${value}`);
    }
  }

  // Image and command
  args.push(config.image, ...config.command);

  logger.info({
    containerId,
    scanner: config.scanner,
    category: config.category,
    image: config.image,
    network: profile.network,
    gvisor: useGvisor,
  }, 'Starting isolated scanner container');

  return new Promise<ContainerResult>((resolve) => {
    let stdout = '';
    let stderr = '';
    let killed = false;

    // The docker CLI gets the allow-listed environment and a home of its own
    // (deleted when it exits). What the CONTAINER gets is `-e` above.
    const cliHome = createRunHome();
    const cliEnv = dockerCliEnv(cliHome.env);
    const proc = startTool('container-isolation', 'docker', args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: cliEnv,
    });
    proc.on('close', () => cliHome.cleanup());
    proc.on('error', () => cliHome.cleanup());

    proc.stdout?.on('data', (data: Buffer) => {
      stdout += data.toString();
      // Cap output at 10MB to prevent memory issues
      if (stdout.length > 10_000_000) {
        stdout = stdout.slice(0, 10_000_000) + '\n...output truncated...';
        proc.kill('SIGTERM');
        killed = true;
      }
    });

    proc.stderr?.on('data', (data: Buffer) => {
      stderr += data.toString();
      if (stderr.length > 5_000_000) {
        stderr = stderr.slice(0, 5_000_000) + '\n...stderr truncated...';
      }
    });

    // Timeout handler
    const timer = setTimeout(() => {
      killed = true;
      logger.warn({ containerId, timeoutMs }, 'Scanner container timed out, killing');
      // Kill the container directly (more reliable than process.kill)
      execArgv('container-isolation', 'docker', ['kill', containerId], { env: dockerCliVars() }).catch(() => {});
      proc.kill('SIGTERM');
    }, timeoutMs);

    proc.on('close', (exitCode) => {
      clearTimeout(timer);
      const durationMs = Date.now() - startTime;

      logger.info({
        containerId,
        scanner: config.scanner,
        exitCode,
        durationMs,
        killed,
        stdoutLen: stdout.length,
        stderrLen: stderr.length,
      }, 'Scanner container completed');

      resolve({
        exitCode: exitCode ?? 1,
        stdout,
        stderr,
        containerId,
        durationMs,
        killed,
      });
    });

    proc.on('error', (error) => {
      clearTimeout(timer);
      const durationMs = Date.now() - startTime;
      // REQ-SB-SEC-028 (log limb). NOT `{ error }`: a spawn error carries own
      // ENUMERABLE `spawnargs`, so pino renders the FULL docker argv — including
      // every `-e KEY=VALUE` pair pushed at :272, which is where registry
      // credentials and scanner API keys travel. Measured:
      //   {"error":{"code":"ENOENT",…,"spawnargs":["run","-e","REGISTRY_PASSWORD=…"]}}
      // `message` ("spawn docker ENOENT") is the actual diagnostic for a start
      // failure and names the binary; the argv is reconstructible from config.
      logger.error(
        { error: redactSecrets(error.message), containerId },
        'Failed to start scanner container',
      );

      resolve({
        exitCode: -1,
        stdout: '',
        stderr: `Failed to start container: ${error.message}`,
        containerId,
        durationMs,
        killed: false,
      });
    });
  });
}

/**
 * Clean up any dangling scan containers (called periodically)
 */
export async function cleanupScanContainers(): Promise<number> {
  try {
    const { stdout } = await docker(['ps', '-q', '--filter', 'name=ch-scan-', '--filter', 'status=running']);

    const containers = stdout.trim().split('\n').filter(Boolean);
    if (containers.length === 0) return 0;

    // Kill containers running longer than 10 minutes
    for (const containerId of containers) {
      try {
        // argv, no shell, so a container id cannot be read as shell syntax.
        const { stdout: inspectOut } = await execArgv('container-isolation',
          'docker',
          ['inspect', '--format', '{{.State.StartedAt}}', containerId],
          { env: dockerCliVars() },
        );
        const startedAt = new Date(inspectOut.trim());
        const runningMs = Date.now() - startedAt.getTime();

        if (runningMs > 600_000) { // 10 minutes
          await execArgv('container-isolation', 'docker', ['kill', containerId], { env: dockerCliVars() });
          logger.warn({ containerId, runningMs }, 'Killed stale scan container');
        }
      } catch {
        // Container may have already exited
      }
    }

    return containers.length;
  } catch {
    return 0;
  }
}

/**
 * Map scanner name to its category for isolation profile selection
 */
export function getScannerCategory(scanner: string): ScanCategory {
  const categoryMap: Record<string, ScanCategory> = {
    // SAST
    opengrep: 'sast', semgrep: 'sast', bandit: 'sast',
    gosec: 'sast', 'eslint-security': 'sast', eslint: 'sast', pmd: 'sast',

    // DAST
    nuclei: 'dast', zap: 'dast',

    // SCA
    trivy: 'sca', grype: 'sca', dockle: 'sca',

    // Secrets
    gitleaks: 'secrets',

    // IaC
    checkov: 'iac',

    // Load
    locust: 'load', artillery: 'load', gatling: 'load',

    // API
    newman: 'api', pact: 'api', restler: 'api', wiremock: 'api',

    // Browser
    playwright: 'browser', backstop: 'browser', pa11y: 'browser',

    // Supply Chain
    syft: 'supply-chain', 'in-toto': 'supply-chain', cosign: 'supply-chain',

    // Policy
    opa: 'policy', conftest: 'policy', allure: 'policy',

    // Other
    falco: 'policy', toxiproxy: 'api', flyway: 'sast',
  };

  return categoryMap[scanner] || 'sast';
}
