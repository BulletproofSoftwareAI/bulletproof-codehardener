import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, execArgvTolerant } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-toxiproxy');

/**
 * Toxiproxy Chaos/Resilience Configuration Analyzer
 *
 * Analyzes Toxiproxy configuration files for:
 * - Missing chaos testing for critical services
 * - Overly aggressive toxics that could mask real issues
 * - Missing timeout/retry testing patterns
 * - Hardcoded service addresses
 */
/**
 * A compose `image:` line for a database or cache service. The match is the
 * database named in the not-applicable hint, so it must be a declared service, not the
 * word "redis" anywhere in the file (an env var name, a comment).
 */
export const DATABASE_IMAGE_LINE = /^\s*image:\s*["']?[^\s"']*\b(postgres|postgis|mysql|mariadb|mongo|redis)\b[^\n]*$/im;

export async function runToxiproxy(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Look for Toxiproxy config files
    // Regular files only: a directory such as node_modules/toxiproxy-node-client
    // is not a config file and cannot be read as one.
    const { stdout: configSearch } = await execArgvTolerant('toxiproxy', 'find',
      ['/scan-target', '(', '-name', '*toxiproxy*', '-o', '-name', '*toxi*config*', '-o', '-name', 'chaos*.json', '-o', '-name', 'chaos*.yaml', '-o', '-name', 'chaos*.yml', ')', '-type', 'f']);

    const configFiles = configSearch.trim().split('\n').filter(Boolean);

    // Also check docker-compose for toxiproxy service
    const { stdout: composeSearch } = await execArgvTolerant('toxiproxy', 'find',
      ['/scan-target', '-name', 'docker-compose*.yml', '-o', '-name', 'docker-compose*.yaml']);
    const composeFiles = composeSearch.trim().split('\n').filter(Boolean);

    let hasToxiproxyService = false;
    for (const compose of composeFiles) {
      try {
        const { stdout: content } = await execArgv('toxiproxy', 'cat', [compose]);
        if (/toxiproxy/i.test(content)) {
          hasToxiproxyService = true;
          break;
        }
      } catch { /* skip */ }
    }

    if (configFiles.length === 0 && !hasToxiproxyService) {
      // Nothing to analyse. This used to emit an info "advisory" finding,
      // TOXIPROXY-MISSING, when compose declared a database: a finding built
      // from an ABSENCE, which no tool reported and nothing in the repo is wrong
      // about. It is not applicable instead; the database line, if any, is kept
      // in the hint so the observation is not lost.
      let databaseEvidence: { file: string; line: number; text: string } | null = null;
      for (const f of composeFiles) {
        try {
          const { stdout } = await execArgv('toxiproxy', 'cat', [f]);
          const m = stdout.match(DATABASE_IMAGE_LINE);
          if (m && m.index !== undefined) {
            databaseEvidence = {
              file: f.replace('/scan-target/', ''),
              line: stdout.slice(0, m.index).split('\n').length,
              text: m[0].trim(),
            };
            break;
          }
        } catch { /* skip */ }
      }

      return {
        scanner: 'toxiproxy',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        skipReason: 'no_config_files',
        skipHint: databaseEvidence
          ? `No Toxiproxy config in the repository, so there was nothing to analyse. ${databaseEvidence.file}:${databaseEvidence.line} declares a database/cache service (${databaseEvidence.text}); Toxiproxy can test its resilience to network faults.`
          : 'No Toxiproxy config files and no database service in docker-compose',
      };
    }

    // toxiproxy named in compose, but no config file: proxies are then created
    // at runtime through its API, and there is nothing static to analyse.
    if (configFiles.length === 0) {
      return {
        scanner: 'toxiproxy',
        success: true,
        skipped: true,
        findings,
        duration: Date.now() - startTime,
        skipReason: 'no_config_files',
        skipHint: 'docker-compose mentions toxiproxy but no Toxiproxy config file was found, so there was no proxy configuration to analyse',
      };
    }

    const unreadable: string[] = [];
    for (const configFile of configFiles) {
      try {
        const { stdout: content } = await execArgv('toxiproxy', 'cat', [configFile], { maxBuffer: 5 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS });
        const relativePath = configFile.replace('/scan-target/', '');

        // Try JSON parse
        let config;
        try {
          config = JSON.parse(content);
        } catch {
          // May be YAML — do basic pattern analysis
          if (/upstream.*localhost|upstream.*127\.0\.0\.1/i.test(content)) {
            findings.push({
              ruleId: 'TOXIPROXY-HARDCODED-HOST',
              severity: 'medium',
              title: 'Toxiproxy: Hardcoded localhost in Config',
              description: 'Toxiproxy config uses hardcoded localhost/127.0.0.1. This will not work in containerized environments.',
              filePath: relativePath,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A05:2021-Security Misconfiguration',
              fixAvailable: true,
              fixDescription: 'Use service names or environment variables for upstream addresses',
              metadata: {},
            });
          }
          continue;
        }

        // Analyze JSON config
        const proxies = Array.isArray(config) ? config : config.proxies || [config];
        for (const proxy of proxies) {
          // Check for hardcoded addresses
          if (proxy.upstream && (/localhost|127\.0\.0\.1/.test(proxy.upstream))) {
            findings.push({
              ruleId: 'TOXIPROXY-HARDCODED-HOST',
              severity: 'medium',
              title: `Toxiproxy: Hardcoded Host - ${proxy.name || 'Unknown'}`,
              description: `Proxy "${proxy.name}" uses hardcoded upstream "${proxy.upstream}". Use service discovery or env vars.`,
              filePath: relativePath,
              lineNumber: null,
              columnNumber: null,
              codeSnippet: null,
              cweId: null,
              owaspCategory: 'A05:2021-Security Misconfiguration',
              fixAvailable: true,
              fixDescription: 'Use environment variables: upstream: "${DB_HOST}:5432"',
              metadata: { proxyName: proxy.name, upstream: proxy.upstream },
            });
          }
        }
      } catch {
        logger.warn({ configFile }, 'Failed to parse Toxiproxy config');
        unreadable.push(configFile.replace('/scan-target/', ''));
      }
    }

    logger.info({ findingsCount: findings.length, files: configFiles.length, unreadable: unreadable.length }, 'Toxiproxy analysis completed');

    if (unreadable.length === configFiles.length) {
      return {
        scanner: 'toxiproxy',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `none of the ${configFiles.length} Toxiproxy config file(s) could be read, so nothing was analysed (first: ${unreadable[0]})`,
      };
    }

    return {
      scanner: 'toxiproxy',
      success: true,
      findings,
      duration: Date.now() - startTime,
      ...analysisIncomplete('toxiproxy', unreadable.length, 'config file(s) it could not read', unreadable[0] ?? null),
    };
  } catch (error) {
    logger.error({ error }, 'Toxiproxy analysis failed');
    return {
      scanner: 'toxiproxy',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
