import { existsSync, writeFileSync } from 'fs';
import path from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgv, rejectedInputResult, type ArgvExecError } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { confineToScanTarget, detectedSpecPath } from './scan-target-path.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// No shell: spec paths come from project config and from the untrusted repo;
// each is one argv element.
const logger = createLogger('scanner-spectral');

const SCAN_TARGET = '/scan-target';

interface SpectralIssue {
  code: string;
  message: string;
  path: string[];
  severity: number; // 0=error, 1=warn, 2=info, 3=hint
  range: {
    start: { line: number; character: number };
    end: { line: number; character: number };
  };
  source: string;
}

/**
 * The ruleset spectral runs with. spectral ships no default: without
 * `--ruleset` it exits 2 ("No ruleset has been found") and lints nothing, which
 * is what every scan did before. A ruleset committed in the scanned repository
 * is deliberately NOT used: spectral rulesets can load custom JavaScript
 * functions, so a repository ruleset would be code execution in the scanner.
 */
export const SPECTRAL_RULESET = 'extends: [["spectral:oas", "recommended"]]\n';
const RULESET_DESCRIPTION = "Spectral's built-in OpenAPI ruleset (spectral:oas, recommended), shipped by the scanner; repository rulesets are not loaded; $ref is followed only to files inside the scan target (remote refs are not fetched)";

/**
 * The `$ref` resolver spectral runs with (`--resolver`). spectral's default
 * resolver follows every reference the scanned spec names: it fetched remote
 * `$ref: http://…` URLs from inside the scanner (a request chosen by the
 * scanned repository) and read relative refs that climb out of the target
 * (`../../../../etc/os-release`). This one refuses http(s) refs outright and
 * reads a file ref only when its real path (symlinks followed) is inside the
 * scan target, named by CODEHARDENER_SPECTRAL_REF_ROOT; with no root it reads
 * nothing. It loads spectral's own Resolver class through `require.main`
 * (spectral's CLI), so it needs no install path. A refusal reaches the
 * adapter as an `invalid-ref` diagnostic carrying SPECTRAL_REF_REFUSED.
 */
export const SPECTRAL_REF_REFUSED = 'codehardener refused $ref';
export const SPECTRAL_REF_RESOLVER = `'use strict';
const fs = require('fs');
const path = require('path');
const { Resolver } = require.main.require('@stoplight/spectral-ref-resolver');
const MARK = ${JSON.stringify(SPECTRAL_REF_REFUSED)};
const rootEnv = process.env.CODEHARDENER_SPECTRAL_REF_ROOT;
let root = null;
try { root = rootEnv ? fs.realpathSync(rootEnv) : null; } catch { root = null; }
const inside = (p) => { const rel = path.relative(root, p); return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel); };
const refuseRemote = (ref) => Promise.reject(new Error(MARK + ': remote reference ' + String(ref) + ' is not fetched'));
module.exports = new Resolver({
  resolvers: {
    http: { resolve: refuseRemote },
    https: { resolve: refuseRemote },
    file: {
      resolve(ref) {
        const raw = ref.href();
        if (!root) return Promise.reject(new Error(MARK + ': no scan root is set, so ' + raw + ' was not read'));
        let real;
        try { real = fs.realpathSync(path.resolve(raw)); } catch (e) { return Promise.reject(e); }
        if (!inside(real)) return Promise.reject(new Error(MARK + ': ' + raw + ' resolves outside the scan target'));
        return fs.promises.readFile(real, 'utf8');
      },
    },
  },
});
`;

/** spectral appends this sentence to stdout after the JSON when nothing reaches error severity. */
const NO_RESULTS_TRAILER = /No results with a severity of '[a-z]+' found!\s*$/;

/** Parse `spectral lint --format json` stdout: a JSON array, possibly followed by the trailer. */
export function parseSpectralStdout(stdout: string): SpectralIssue[] | null {
  const body = stdout.trim().replace(NO_RESULTS_TRAILER, '').trim();
  if (!body) return null;
  try {
    const parsed = JSON.parse(body);
    return Array.isArray(parsed) ? parsed as SpectralIssue[] : null;
  } catch {
    return null;
  }
}

/** spectral's verdict that a file is not an OpenAPI/Swagger document: nothing in it was linted. */
const NOT_LINTED_CODES = new Set(['unrecognized-format']);

function mapSeverity(spectralSeverity: number): Severity {
  const map: Record<number, Severity> = {
    0: 'high',
    1: 'medium',
    2: 'low',
    3: 'info',
  };
  return map[spectralSeverity] ?? 'info';
}

function findSpecFiles(): string[] {
  const specFileNames = [
    'openapi.yaml', 'openapi.yml', 'openapi.json',
    'swagger.yaml', 'swagger.yml', 'swagger.json',
    'api-spec.yaml', 'api-spec.json',
  ];
  const subdirs = ['', 'docs/', 'api/'];
  const found: string[] = [];

  for (const subdir of subdirs) {
    for (const fileName of specFileNames) {
      const fullPath = `${SCAN_TARGET}/${subdir}${fileName}`;
      if (existsSync(fullPath)) {
        found.push(fullPath);
      }
    }
  }

  return found;
}

export async function runSpectral(jobData: ScanJobData): Promise<ScannerResult> {
  return withScanTempDir('spectral', (dir) => runSpectralIn(jobData, dir));
}

async function runSpectralIn(jobData: ScanJobData, rulesetDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Build spec file list from: explicit path, pre-detected specs, then filesystem search
    let specFiles: string[] = [];

    // Add explicit spec path if set
    // Raw, not pre-joined onto SCAN_TARGET: confineToScanTarget below resolves
    // it, so an absolute path outside the root is refused rather than reread
    // as a path inside it.
    if (jobData.openapiSpecPath) {
      specFiles.push(jobData.openapiSpecPath);
    }

    // Add all pre-detected OpenAPI specs
    if (jobData.detectedSpecs?.openapi?.length) {
      for (const spec of jobData.detectedSpecs.openapi) {
        const fullPath = detectedSpecPath(spec, SCAN_TARGET);
        if (!specFiles.includes(fullPath)) {
          specFiles.push(fullPath);
        }
      }
    }

    // Fall back to filesystem search if nothing detected
    if (specFiles.length === 0) {
      specFiles = findSpecFiles();
    }

    if (specFiles.length === 0) {
      logger.info('No OpenAPI/Swagger spec files found, skipping Spectral scan');
      return {
        scanner: 'spectral',
        success: true,
        skipped: true,
        skipReason: 'no_api_spec',
        skipHint: 'Add an openapi.json/yaml or swagger.json/yaml to your project, or set openapiSpecPath on the project.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: '',
        evidence: {
          filesAnalyzed: 0,
          rulesEvaluated: 0,
          checksPerformed: ['OpenAPI/Swagger spec file detection'],
          scanScope: 'No OpenAPI/Swagger spec files found — scan skipped',
        },
      };
    }

    // Every spec must resolve inside the scan target (configured paths are free
    // text; a detected spec can be a committed symlink). One that escapes is
    // refused loudly rather than linted as if it were the project's API.
    const confinedSpecs: string[] = [];
    for (const candidate of specFiles) {
      const confined = confineToScanTarget(candidate, SCAN_TARGET, 'API spec path');
      if (!confined.ok) return rejectedInputResult('spectral', confined.error, startTime);
      confinedSpecs.push(confined.path);
    }
    specFiles = confinedSpecs;

    // The ruleset is written to this run's private directory, never into the repo.
    const rulesetPath = path.join(rulesetDir, 'ruleset.yaml');
    writeFileSync(rulesetPath, SPECTRAL_RULESET, { flag: 'wx', mode: 0o600 });
    const resolverPath = path.join(rulesetDir, 'resolver.cjs');
    writeFileSync(resolverPath, SPECTRAL_REF_RESOLVER, { flag: 'wx', mode: 0o600 });
    const refused: string[] = [];

    const notLinted: string[] = [];
    let issuesTotal = 0;
    for (const specFile of specFiles) {
      const rel = specFile.replace(`${SCAN_TARGET}/`, '');
      let out: { stdout: string; stderr: string };
      let exitCode = 0;
      try {
        out = await execArgv('spectral', 'spectral', ['lint', '--ruleset', rulesetPath, '--resolver', resolverPath, '--format', 'json', specFile], {
          maxBuffer: 50 * 1024 * 1024,
          timeout: SCANNER_EXEC_TIMEOUT_MS,
          env: { CODEHARDENER_SPECTRAL_REF_ROOT: SCAN_TARGET },
        });
      } catch (error) {
        const e = error as ArgvExecError;
        if (e.killed === true || (e.signal !== undefined && e.signal !== null) || e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw e;
        if (e.code === 'ENOENT') {
          return {
            scanner: 'spectral', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: Date.now() - startTime,
            skipHint: 'spectral is not on PATH in this scanner image, so no API spec was linted.',
          };
        }
        out = { stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
        exitCode = typeof e.code === 'number' ? e.code : -1;
      }
      // Exit 0 = nothing at error severity, 1 = results at error severity; both
      // print the JSON array. Anything else (2: no ruleset, bad arguments) or
      // output that is not that array means the spec was NOT linted.
      const issues = parseSpectralStdout(out.stdout);
      if (issues === null || (exitCode !== 0 && exitCode !== 1)) {
        const why = scrubDiagnostic((out.stderr.trim() || out.stdout.trim()).split('\n')[0] ?? '', 300) || '(no output)';
        return {
          scanner: 'spectral', success: false, findings: [], duration: Date.now() - startTime,
          error: `spectral did not lint ${rel} (exit ${exitCode}): ${why}`,
        };
      }
      if (issues.some((i) => NOT_LINTED_CODES.has(i?.code))) { notLinted.push(rel); continue; }
      issuesTotal += issues.length;

      for (const issue of issues) {
        if (!issue || typeof issue.code !== 'string' || typeof issue.message !== 'string') continue;
        // A reference the resolver refused is not a defect in the spec: it is
        // a part of the spec that was NOT linted.
        if (issue.code === 'invalid-ref' && issue.message.includes(SPECTRAL_REF_REFUSED)) {
          refused.push(`${rel}: ${scrubDiagnostic(issue.message, 200)}`);
          continue;
        }
        const relativePath = (issue.source || specFile).replace(`${SCAN_TARGET}/`, '');
        findings.push({
          ruleId: `SPECTRAL-${issue.code}`,
          severity: mapSeverity(issue.severity),
          title: `${issue.code}: ${issue.message.slice(0, 100)}`,
          description: issue.message,
          filePath: relativePath,
          lineNumber: issue.range?.start?.line != null ? issue.range.start.line + 1 : null,
          columnNumber: issue.range?.start?.character != null ? issue.range.start.character + 1 : null,
          codeSnippet: issue.path?.length ? `JSON Path: ${issue.path.join('.')}` : null,
          cweId: null,
          owaspCategory: 'A05:2021-Security Misconfiguration',
          fixAvailable: false,
          fixDescription: null,
          metadata: {
            spectralCode: issue.code,
            spectralSeverity: issue.severity,
            jsonPath: issue.path,
            range: issue.range,
            source: issue.source,
          },
        });
      }
    }

    const linted = specFiles.length - notLinted.length;
    const uniqueRules = new Set(findings.map(f => f.ruleId));
    logger.info({ findingsCount: findings.length, specFilesLinted: linted, notLinted: notLinted.length }, 'Spectral scan completed');
    const rawOutput = JSON.stringify({ specFilesLinted: linted, notLinted, issues: issuesTotal, ruleset: 'spectral:oas recommended' });
    const evidence = {
      filesAnalyzed: linted,
      rulesEvaluated: uniqueRules.size,
      checksPerformed: ['OpenAPI specification linting (spectral:oas recommended rules)'],
      scanScope: `OpenAPI/Swagger linting of ${linted} spec file(s): ${specFiles.map(f => f.replace(`${SCAN_TARGET}/`, '')).filter((f) => !notLinted.includes(f)).join(', ')}`,
      configuration: RULESET_DESCRIPTION,
    };

    if (linted === 0) {
      return {
        scanner: 'spectral', success: false, findings: [], duration: Date.now() - startTime,
        error: `spectral could not read any spec as OpenAPI/Swagger (unrecognized format): ${notLinted.join(', ')}`,
      };
    }
    if (refused.length > 0) {
      return {
        scanner: 'spectral', success: true, skipped: true, skipReason: 'analysis_incomplete', findings, duration: Date.now() - startTime,
        skipHint: `spectral did not follow ${refused.length} $ref(s): remote references are not fetched and files outside the scan target are not read, so what they point to was NOT linted. First: ${refused[0]}`
          + (notLinted.length > 0 ? ` Also not read as OpenAPI/Swagger: ${notLinted.join(', ')}.` : ''),
        rawOutput, evidence,
      };
    }
    if (notLinted.length > 0) {
      return {
        scanner: 'spectral', success: true, skipped: true, skipReason: 'analysis_incomplete', findings, duration: Date.now() - startTime,
        skipHint: `spectral could not read ${notLinted.length} of ${specFiles.length} spec file(s) as OpenAPI/Swagger (${notLinted.join(', ')}), so they were NOT linted.`,
        rawOutput, evidence,
      };
    }
    return { scanner: 'spectral', success: true, findings, duration: Date.now() - startTime, rawOutput, evidence };
  } catch (error) {
    logger.error({ error }, 'Spectral scan failed');
    return {
      scanner: 'spectral',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
