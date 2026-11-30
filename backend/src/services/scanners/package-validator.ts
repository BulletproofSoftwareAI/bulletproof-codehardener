import { readFile, lstat } from 'fs/promises';
import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { findDependencyManifests, nameManifests, type ManifestFormat } from './dependency-manifests.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-package-validator');

const SCAN_TARGET = '/scan-target';
const CONCURRENCY = 10;
const REQUEST_TIMEOUT = 5000;
/** Dependency files read per scan; a project with more has the rest named as not read. */
const MAX_MANIFESTS = 200;
/** A dependency file larger than this is not read (a manifest is a few kilobytes). */
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

interface PackageInfo {
  name: string;
  version: string;
  ecosystem: 'npm' | 'pypi' | 'go';
  source: string; // lockfile path
}

interface ValidationResult {
  pkg: PackageInfo;
  exists: boolean;
  statusCode: number;
  error?: string;
}

// ─── Lockfile Parsers ────────────────────────────────────────────

function parsePackageJson(content: string, filePath: string): PackageInfo[] {
  const packages: PackageInfo[] = [];
  // Invalid JSON throws: the caller records the file as unreadable. (It used to be
  // swallowed here, and a broken package.json read as "declares no dependency".)
  const pkg = JSON.parse(content) as { dependencies?: unknown; devDependencies?: unknown } | null;
  if (pkg === null || typeof pkg !== 'object' || Array.isArray(pkg)) throw new Error('package.json is not a JSON object');
  for (const section of [pkg.dependencies, pkg.devDependencies]) {
    if (!section || typeof section !== 'object') continue;
    for (const [name, version] of Object.entries(section)) {
      packages.push({ name, version: String(version), ecosystem: 'npm', source: filePath });
    }
  }
  return packages;
}

function parseRequirementsTxt(content: string, filePath: string): PackageInfo[] {
  const packages: PackageInfo[] = [];
  for (const rawLine of content.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('-') || line.startsWith('--')) continue;
    // A URL or a local path is not a registry package name (`https://host/x.whl`
    // would otherwise be read as a package called "https").
    if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(line) || /^(\.{0,2}\/|~)/.test(line)) continue;
    const cleaned = line.split('#')[0].trim().replace(/\[.*?\]/g, '');
    // `name @ https://host/x.whl`: installed from that URL, not from the registry.
    if (/^[a-zA-Z0-9_.-]+\s*@/.test(cleaned)) continue;
    const match = cleaned.match(/^([a-zA-Z0-9_.-]+)\s*(?:[><=~!]+\s*([a-zA-Z0-9_.*-]+))?/);
    if (match?.[1]) {
      packages.push({
        name: match[1],
        version: match[2] || '',
        ecosystem: 'pypi',
        source: filePath,
      });
    }
  }
  return packages;
}

/**
 * Pipfile is TOML. Only the `[packages]` and `[dev-packages]` tables name
 * dependencies; every other table (`[[source]]` with `url`, `verify_ssl`, `name`;
 * `[requires]` with `python_version`) is configuration. The requirements.txt
 * parser used to read those keys as package names and report them as
 * hallucinated packages. Exported for the adapter test.
 */
export function parsePipfile(content: string, filePath: string): PackageInfo[] {
  const packages: PackageInfo[] = [];
  let inDeps = false;
  for (const rawLine of content.split('\n')) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    const header = line.match(/^\[\[?\s*([^\]]+?)\s*\]\]?$/);
    if (header) {
      inDeps = header[1] === 'packages' || header[1] === 'dev-packages';
      continue;
    }
    if (!inDeps) continue;
    const entry = line.match(/^("?)([A-Za-z0-9_.-]+)\1\s*=\s*(.*)$/);
    if (!entry) continue;
    const value = entry[3].trim();
    // `name = "==1.2"`, `name = "*"`, or an inline table `{version = ">=1.0", ...}`.
    const version = value.startsWith('{')
      ? (value.match(/\bversion\s*=\s*"([^"]*)"/)?.[1] ?? '')
      : (value.match(/^"([^"]*)"$/)?.[1] ?? '');
    packages.push({ name: entry[2], version: version === '*' ? '' : version, ecosystem: 'pypi', source: filePath });
  }
  return packages;
}

/** The strings of the TOML array that starts at `from` (the index of its `[`), and where it ends. */
function tomlStringArray(text: string, from: number): { items: string[]; end: number } {
  const items: string[] = [];
  let depth = 0;
  let i = from;
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === '#') { while (i < text.length && text[i] !== '\n') i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < text.length && text[j] !== c && text[j] !== '\n') j += text[j] === '\\' && c === '"' ? 2 : 1;
      if (depth === 1) items.push(text.slice(i + 1, j));
      i = j;
      continue;
    }
    if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') { depth--; if (depth === 0) break; }
  }
  return { items, end: i };
}

/** `requests[socks]>=2.31; python_version < "3.13"` -> name `requests`, version `2.31`. Null for a URL or a path. */
function pep508(spec: string): { name: string; version: string } | null {
  const s = spec.trim();
  if (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(s) || /^(\.{0,2}\/|~)/.test(s)) return null;
  const m = s.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[><=~!]+\s*([A-Za-z0-9_.*+!-]+))?/);
  if (!m) return null;
  // `name @ https://host/x.whl`: a direct reference is installed from that URL, not from the registry.
  if (/^\s*@/.test(s.slice(m[1].length).replace(/^\s*\[[^\]]*\]/, ''))) return null;
  return { name: m[1], version: m[2] ?? '' };
}

/**
 * pyproject.toml: the dependency lists of PEP 621 (`[project] dependencies`,
 * `[project.optional-dependencies]`), PEP 735 (`[dependency-groups]`), PEP 518
 * (`[build-system] requires`), uv (`[tool.uv] dev-dependencies`) and Poetry
 * (`[tool.poetry.dependencies]`, `.dev-dependencies`, `.group.<name>.dependencies`).
 * Every other table is configuration and names no package. Exported for the adapter test.
 */
export function parsePyproject(content: string, filePath: string): PackageInfo[] {
  const packages: PackageInfo[] = [];
  walkPyproject(content, (spec) => {
    const dep = pep508(spec);
    if (dep) packages.push({ ...dep, ecosystem: 'pypi', source: filePath });
  }, (name, version) => {
    packages.push({ name, version: version === '*' ? '' : version, ecosystem: 'pypi', source: filePath });
  });
  return packages;
}

/**
 * Every dependency a pyproject.toml declares, as written: `onRequirement` gets each PEP 508 string of
 * the list tables, `onPoetry` each `name = <version constraint>` of the Poetry tables (a dependency
 * given by path, git or url is left out: it is not installed from the index). Used by
 * {@link parsePyproject} and by the dependency freshness check (python-freshness.ts).
 */
export function walkPyproject(content: string, onRequirement: (spec: string) => void, onPoetry: (name: string, version: string) => void): void {
  const add = onRequirement;
  /** Tables whose every key is a list of requirement strings. */
  const listTables = new Set(['project.optional-dependencies', 'dependency-groups']);
  /** table -> the one key in it that is a list of requirement strings. */
  const listKeys: Record<string, string> = { project: 'dependencies', 'build-system': 'requires', 'tool.uv': 'dev-dependencies' };
  const poetryTable = /^tool\.poetry\.(dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/;
  let table = '';
  let offset = 0;
  const lines = content.split('\n');
  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n];
    const lineStart = offset;
    offset += raw.length + 1;
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const header = line.match(/^\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/);
    if (header) { table = header[1].replace(/\s*\.\s*/g, '.').replace(/["']/g, ''); continue; }
    const kv = raw.match(/^\s*("?)([A-Za-z0-9_.-]+)\1\s*=\s*/);
    if (!kv) continue;
    const key = kv[2];
    const valueAt = lineStart + kv[0].length;
    if (poetryTable.test(table)) {
      // `name = "^1.2"` or `name = { version = "^1.2", ... }`; `python` is the interpreter.
      if (key.toLowerCase() === 'python') continue;
      const value = content.slice(valueAt, lineStart + raw.length).trim();
      if (/\b(path|git|url)\s*=/.test(value)) continue;
      const version = value.startsWith('{') ? (value.match(/\bversion\s*=\s*"([^"]*)"/)?.[1] ?? '') : (value.match(/^["']([^"']*)["']/)?.[1] ?? '');
      onPoetry(key, version);
      continue;
    }
    if (content[valueAt] !== '[') continue;
    if (!listTables.has(table) && listKeys[table] !== key) continue;
    const { items, end } = tomlStringArray(content, valueAt);
    items.forEach(add);
    // Skip the lines the array spans.
    while (n + 1 < lines.length && offset <= end) { n++; offset += lines[n].length + 1; }
  }
}

type Parser = (content: string, filePath: string) => PackageInfo[];
/** The dependency files this check reads, by their format (dependency-manifests.ts). */
const PARSERS: Partial<Record<ManifestFormat, Parser>> = {
  'package.json': parsePackageJson,
  requirements: parseRequirementsTxt,
  pipfile: parsePipfile,
  pyproject: parsePyproject,
  'go.mod': parseGoMod,
};

function parseGoMod(content: string, filePath: string): PackageInfo[] {
  const packages: PackageInfo[] = [];
  const requireBlock = content.match(/require\s*\(([\s\S]*?)\)/g);
  const lines = requireBlock
    ? requireBlock.flatMap(b => b.replace(/require\s*\(/, '').replace(/\)/, '').split('\n'))
    : content.split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//') || line.startsWith('module ') || line.startsWith('go ')) continue;
    const match = line.match(/^([a-zA-Z0-9_./-]+)\s+(v[a-zA-Z0-9_.-]+)/);
    if (match) {
      packages.push({
        name: match[1],
        version: match[2],
        ecosystem: 'go',
        source: filePath,
      });
    }
  }
  return packages;
}

// ─── Registry Validators ─────────────────────────────────────────

function getRegistryUrl(pkg: PackageInfo): string {
  switch (pkg.ecosystem) {
    case 'npm':
      return `https://registry.npmjs.org/${encodeURIComponent(pkg.name)}`;
    case 'pypi':
      return `https://pypi.org/pypi/${encodeURIComponent(pkg.name)}/json`;
    case 'go':
      return `https://proxy.golang.org/${pkg.name}/@latest`;
  }
}

async function validatePackage(pkg: PackageInfo): Promise<ValidationResult> {
  const url = getRegistryUrl(pkg);
  try {
    const response = await fetch(url, {
      method: 'HEAD',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT),
      headers: { 'Accept': 'application/json' },
    });
    return {
      pkg,
      exists: response.ok,
      statusCode: response.status,
    };
  } catch (error) {
    // Network error or timeout: the registry did not answer, so whether the
    // package exists is UNKNOWN. Never a hallucination finding, and never counted
    // as validated either (this used to fail open with `exists: true`, so a scan
    // with no registry access reported every package as real).
    return {
      pkg,
      exists: false,
      statusCode: 0,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}

async function validateBatch(packages: PackageInfo[]): Promise<ValidationResult[]> {
  const results: ValidationResult[] = [];
  for (let i = 0; i < packages.length; i += CONCURRENCY) {
    const batch = packages.slice(i, i + CONCURRENCY);
    const batchResults = await Promise.allSettled(batch.map(validatePackage));
    for (const result of batchResults) {
      if (result.status === 'fulfilled') {
        results.push(result.value);
      }
    }
  }
  return results;
}

// ─── Scanner Entry Point ─────────────────────────────────────────

export async function runPackageValidator(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const allPackages: PackageInfo[] = [];

  try {
    // Discover lockfiles: the names at the top of the project (as before), and
    // every dependency file anywhere in it from the scan's file inventory
    // (dependency-manifests.ts). A project whose dependencies are declared in
    // `home/requirements.txt`, `requirements-dev.txt` or `build/caddy/go.mod`
    // was reported as having none.
    const lockfiles: Array<{ path: string; parser: Parser; listed?: boolean }> = [];

    // npm
    for (const name of ['package.json']) {
      const fullPath = `${SCAN_TARGET}/${name}`;
      if (existsSync(fullPath)) {
        lockfiles.push({ path: fullPath, parser: parsePackageJson });
      }
    }

    // PyPI
    for (const name of ['requirements.txt', 'requirements/base.txt', 'requirements/prod.txt']) {
      const fullPath = `${SCAN_TARGET}/${name}`;
      if (existsSync(fullPath)) {
        lockfiles.push({ path: fullPath, parser: parseRequirementsTxt });
      }
    }
    // Also try Pipfile (just the [packages] section)
    if (existsSync(`${SCAN_TARGET}/Pipfile`)) {
      lockfiles.push({ path: `${SCAN_TARGET}/Pipfile`, parser: parsePipfile });
    }

    // Go
    if (existsSync(`${SCAN_TARGET}/go.mod`)) {
      lockfiles.push({ path: `${SCAN_TARGET}/go.mod`, parser: parseGoMod });
    }

    const manifests = await findDependencyManifests(SCAN_TARGET);
    const readable = manifests.files.filter((f) => PARSERS[f.format] !== undefined);
    /** Dependency files past the per-scan bound: named, never silently left out. */
    const notRead = readable.slice(MAX_MANIFESTS);
    const alreadyListed = new Set(lockfiles.map((l) => l.path));
    for (const f of readable.slice(0, MAX_MANIFESTS)) {
      const fullPath = `${SCAN_TARGET}/${f.rel}`;
      if (alreadyListed.has(fullPath)) continue;
      lockfiles.push({ path: fullPath, parser: PARSERS[f.format]!, listed: true });
    }
    /** Dependency files in formats this check has no parser for (lockfiles, Cargo.toml, pom.xml, ...). */
    const otherFormats = manifests.files.filter((f) => PARSERS[f.format] === undefined && !f.lockfile);

    if (lockfiles.length === 0) {
      logger.info('No dependency files found, skipping package validation');
      if (manifests.status !== 'ok' || otherFormats.length > 0) {
        return {
          scanner: 'package-validator',
          success: true,
          skipped: true,
          skipReason: 'analysis_incomplete',
          skipHint: otherFormats.length > 0
            ? `Package names were NOT checked against a registry: the project's dependency files (${nameManifests(otherFormats)}) are in formats this check does not read `
              + '(it reads package.json, requirements*.txt, pyproject.toml, Pipfile and go.mod).'
            : 'Package names were NOT checked against a registry: the file listing of the project was incomplete, so whether it has a dependency file is unknown.',
          findings: [],
          duration: Date.now() - startTime,
          rawOutput: 'No readable dependency file found',
        };
      }
      return {
        scanner: 'package-validator',
        success: true,
        skipped: true,
        skipReason: 'no_package_manifest',
        skipHint: 'No package.json, requirements*.txt, pyproject.toml, Pipfile or go.mod was found anywhere in the project, so there is no package name to check against its registry. '
          + 'If the project has dependencies, declare them in one of those files and commit it.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No dependency files found (package.json, requirements.txt, go.mod)',
      };
    }

    // Parse all lockfiles
    /** Dependency files that could not be read or parsed: their packages were not checked. */
    const unreadable: string[] = [];
    for (const { path, parser, listed } of lockfiles) {
      try {
        if (listed) {
          // From the listing: a regular file inside the target, of a manifest's size.
          // (A symbolic link is not followed: it can point outside the project.)
          const st = await lstat(path);
          if (!st.isFile()) throw new Error('not a regular file');
          if (st.size > MAX_MANIFEST_BYTES) throw new Error(`larger than ${MAX_MANIFEST_BYTES} bytes`);
        }
        const content = await readFile(path, 'utf-8');
        const parsed = parser(content, path.replace(`${SCAN_TARGET}/`, ''));
        allPackages.push(...parsed);
      } catch (error) {
        unreadable.push(path.replace(`${SCAN_TARGET}/`, ''));
        logger.warn({ path, error }, 'Failed to parse lockfile');
      }
    }

    // Deduplicate by name+ecosystem
    const seen = new Set<string>();
    const uniquePackages = allPackages.filter(pkg => {
      const key = `${pkg.ecosystem}:${pkg.name}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    if (uniquePackages.length === 0) {
      logger.info('No packages found in dependency files');
      return {
        scanner: 'package-validator',
        success: true,
        skipped: true,
        // A file that could not be read is not "no dependencies": its packages are unknown.
        ...(unreadable.length > 0
          ? {
              skipReason: 'analysis_incomplete' as const,
              skipHint: `${unreadable.length} dependency file(s) could not be read or parsed (${unreadable.slice(0, 5).join(', ')}), so the packages they name were NOT checked against their registries. `
                + 'Check that each file is valid (package.json must be valid JSON).',
            }
          : {
              skipReason: 'no_package_manifest' as const,
              skipHint: `The dependency file(s) found (${lockfiles.map((l) => l.path.replace(`${SCAN_TARGET}/`, '')).slice(0, 5).join(', ')}) declare no dependency, so there is no package name to check against a registry.`,
            }),
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No packages found in dependency files',
      };
    }

    logger.info({ packageCount: uniquePackages.length }, 'Validating package existence');
    const notReadFiles = [...unreadable, ...notRead.map((f) => f.rel)];

    // Validate all packages against registries
    const results = await validateBatch(uniquePackages);

    const hallucinated = results.filter(r => !r.exists && r.statusCode === 404);
    const validated = results.filter(r => r.exists);
    const errors = results.filter(r => r.error);
    // Every package the registry did not answer for: a request error, or a status
    // that is neither "exists" nor 404 (429 rate limit, 5xx).
    const unverified = results.filter(r => !r.exists && r.statusCode !== 404);

    // Create findings for hallucinated packages
    for (const result of hallucinated) {
      findings.push({
        ruleId: 'HALLUCINATED-PKG-001',
        severity: 'critical',
        title: `Hallucinated package: ${result.pkg.name} does not exist in ${result.pkg.ecosystem}`,
        description: `The package "${result.pkg.name}" was declared as a dependency but does not exist in the ${result.pkg.ecosystem} registry. ` +
          `This is a common pattern in AI-generated code where the AI model invents plausible but non-existent package names. ` +
          `This poses a critical supply chain risk: attackers can register these hallucinated names with malicious code (slopsquatting attack).`,
        filePath: result.pkg.source,
        lineNumber: null,
        columnNumber: null,
        codeSnippet: `"${result.pkg.name}": "${result.pkg.version}"`,
        cweId: 'CWE-829',
        owaspCategory: 'A08:2021-Software and Data Integrity Failures',
        fixAvailable: true,
        fixDescription: `Remove "${result.pkg.name}" from your dependencies. If you need this functionality, search the ${result.pkg.ecosystem} registry for a real package that provides it.`,
        metadata: {
          ecosystem: result.pkg.ecosystem,
          registryUrl: getRegistryUrl(result.pkg),
          httpStatus: result.statusCode,
          packageVersion: result.pkg.version,
          attackVector: 'slopsquatting',
        },
      });
    }

    logger.info({
      total: uniquePackages.length,
      validated: validated.length,
      hallucinated: hallucinated.length,
      errors: errors.length,
      unverified: unverified.length,
    }, 'Package validation completed');

    const rawOutput = JSON.stringify({
      total: uniquePackages.length,
      validated: validated.length,
      hallucinated: hallucinated.map(r => ({ name: r.pkg.name, ecosystem: r.pkg.ecosystem })),
      errors: errors.length,
      unverified: unverified.length,
    }, null, 2);

    // Not one registry answer: nothing was validated. That is a loud gap, not
    // "all packages exist".
    if (unverified.length > 0 && unverified.length === results.length) {
      const first = unverified[0];
      return {
        scanner: 'package-validator',
        success: true,
        skipped: true,
        skipReason: 'tool_unavailable_offline',
        skipHint:
          `No package registry answered for any of the ${results.length} declared package(s), so NONE was checked `
          + scrubDiagnostic(`for existence. First failure: ${first.pkg.name} (${first.pkg.ecosystem}): ${first.error ?? `HTTP ${first.statusCode}`}`, 600),
        findings,
        duration: Date.now() - startTime,
        rawOutput,
      };
    }

    return {
      scanner: 'package-validator',
      success: true,
      // Some packages could not be checked: the findings stand, but the result is
      // incomplete for the rest.
      ...(unverified.length > 0
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint:
              `${unverified.length} of ${results.length} package(s) could not be checked against their registry, so `
              + `whether they exist is unknown; the findings shown are incomplete. First: ${unverified[0].pkg.name}: `
              + scrubDiagnostic(`${unverified[0].error ?? `HTTP ${unverified[0].statusCode}`}`, 600),
          }
        : notReadFiles.length > 0 || manifests.status !== 'ok'
          ? {
              // Packages were checked, but not every dependency file was read.
              skipped: true,
              skipReason: 'analysis_incomplete' as const,
              skipHint: (notReadFiles.length > 0
                ? `${notReadFiles.length} dependency file(s) were NOT read (unreadable, not valid, or past the ${MAX_MANIFESTS}-file bound), so the packages they name were not checked: ${notReadFiles.slice(0, 5).join(', ')}${notReadFiles.length > 5 ? ` and ${notReadFiles.length - 5} more` : ''}. `
                : 'The file listing of the project was incomplete, so dependency files may have been missed. ')
                + `The ${results.length} package(s) from the other ${lockfiles.length - unreadable.length} file(s) were checked.`,
            }
          : {}),
      findings,
      duration: Date.now() - startTime,
      rawOutput,
      evidence: {
        checksPerformed: [
          'npm registry existence validation',
          'PyPI registry existence validation',
          'Go module proxy existence validation',
          'Slopsquatting risk detection',
          'Hallucinated dependency identification',
        ],
        scanScope: `Validated ${uniquePackages.length} packages across ${lockfiles.length - unreadable.length} dependency file(s)`,
        filesAnalyzed: lockfiles.length - unreadable.length,
        rulesEvaluated: 1,
        configuration: `Concurrency: ${CONCURRENCY}, Timeout: ${REQUEST_TIMEOUT}ms per request`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Package validation failed');
    return {
      scanner: 'package-validator',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
