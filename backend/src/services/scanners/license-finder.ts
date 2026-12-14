import { existsSync, readFileSync } from 'fs';
import { readFile } from 'fs/promises';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import path from 'path';
import { extendedImageGate } from './extended-image.js';
import { execArgvTolerant, execShell, type ShellExecOptions } from './argv-exec.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { repoCodeGate } from './repo-code.js';
import { findDependencyManifests, nameManifests, type DependencyManifests, type ManifestFile } from './dependency-manifests.js';
import { isInstallableProject, pythonEnvCommand, readPythonEnvOutcome, requirementsCapLeftOut, requirementsFilesIn, type PythonInstallItem } from './python-env.js';
import { leftOutByCap, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('license-finder', command, options);
const logger = createLogger('scanner-license-finder');

const SCAN_TARGET = '/scan-target';
/** Python project directories whose dependencies are installed for the listing (the root first). */
export const MAX_PYTHON_PROJECT_DIRS = 20;
/** The Python step: the installs from the index, then license_finder's PyPI lookups. */
export const LICENSE_FINDER_PYTHON_TIMEOUT_MS = 600_000;
/** Root files that make the scan a license_finder scan (it runs at the root). */
const ROOT_MANIFESTS = ['package.json', 'Gemfile', 'requirements.txt', 'go.mod', 'pom.xml', 'build.gradle', 'composer.json', 'Cargo.toml', 'pyproject.toml', 'setup.py'];
/**
 * The scanned project's own npm package, as its root package.json names it. license_finder's NPM
 * manager lists the project itself among its packages (measured, license_finder 7.2.1: a project
 * whose package.json is `{"name":"root","version":"1.0.0"}` and names no license gave the row
 * `root,1.0.0,unknown`, which became a medium "unknown license" finding about the project's own
 * licence). That row is not a dependency, so it is not checked. Null when package.json is absent,
 * unreadable, over 1 MB, not JSON, or lacks a string name and version: then no row is dropped.
 */
export function ownNpmPackage(): { name: string; version: string } | null {
  try {
    const raw = readFileSync(path.join(SCAN_TARGET, 'package.json'), 'utf8');
    if (raw.length > 1024 * 1024) return null;
    const pkg = JSON.parse(raw) as { name?: unknown; version?: unknown } | null;
    return pkg && typeof pkg.name === 'string' && typeof pkg.version === 'string' ? { name: pkg.name, version: pkg.version } : null;
  } catch {
    return null;
  }
}

/** The lines of license_finder's report that are read; the rest are not parsed. */
export const LICENSE_FINDER_MAX_LINES = 500;

/**
 * A manifest of another ecosystem than Python below the target root, of a kind ROOT_MANIFESTS
 * names: license_finder never reads it. It runs once, at the root, without `--recursive`.
 * Measured 2026-11-15 (license_finder 7.2.1, `--network none`): with package.json and web/package.json,
 * each with its node_modules, the report listed only the root's dependency; `--recursive` listed
 * web/'s too, but also ran the NPM manager in every installed package under node_modules
 * ("is active for '/scan-target/node_modules/left-pad'"), so it is not a small change.
 */
export function isUnreadNestedManifest(m: ManifestFile): boolean {
  if (m.ecosystem === 'pypi' || m.lockfile || !m.rel.includes('/')) return false;
  return ROOT_MANIFESTS.includes(m.rel.slice(m.rel.lastIndexOf('/') + 1));
}

/**
 * What to install so that license_finder can list a Python project's packages
 * (license_finder 7.2.1 measured 2026-11-15 in the scanner-extended image):
 *  - its Pip manager is active only for a `requirements.txt` in the directory it runs in, so a
 *    project that declares its dependencies in pyproject.toml or setup.py, or keeps them in a
 *    subdirectory (`svc/requirements.txt`), was "No active and installed package managers";
 *  - it lists packages by running bin/license_finder_pip.py with `python3`, which resolves the
 *    requirements against what is INSTALLED for that python (pkg_resources); with nothing
 *    installed: DistributionNotFound and 0 packages; installing into the system Python is refused
 *    (PEP 668) and could not be seen by a later step anyway (python-env.ts).
 * So every Python project directory found (the root and the nested ones in the file inventory)
 * has its requirements files and, when installable, the project itself installed into ONE empty
 * virtual environment; `pip freeze --exclude-editable` of it is handed to license_finder as the
 * requirements file, with that environment first on PATH. The project itself (editable) is left
 * out of the listing: it is not a dependency.
 */
export async function pythonLicenseInstall(root: string, manifests?: DependencyManifests): Promise<{ items: PythonInstallItem[]; dirs: string[]; capped: string[] }> {
  const dirs = new Set<string>();
  const rootHasPython = requirementsFilesIn(root).length > 0 || isInstallableProject(root);
  if (rootHasPython) dirs.add('');
  try {
    const found = manifests ?? await findDependencyManifests(root);
    for (const f of found.files) {
      if (f.ecosystem !== 'pypi' || f.lockfile) continue;
      dirs.add(path.posix.dirname(f.rel) === '.' ? '' : path.posix.dirname(f.rel));
    }
  } catch { /* the inventory failed: the root alone */ }
  const items: PythonInstallItem[] = [];
  const used: string[] = [];
  // The cap counts the directories that have something to install: a directory with only a
  // setup.cfg or a lockfile does not take one of the places.
  const capped: string[] = [];
  for (const d of [...dirs].sort((a, b) => (a === '' ? -1 : b === '' ? 1 : a.localeCompare(b)))) {
    const abs = d === '' ? root : path.join(root, d);
    const reqs = requirementsFilesIn(abs);
    const project = isInstallableProject(abs);
    if (reqs.length === 0 && !project) continue;
    if (used.length >= MAX_PYTHON_PROJECT_DIRS) { capped.push(d === '' ? '.' : d); continue; }
    used.push(d === '' ? '.' : d);
    for (const r of reqs) items.push({ kind: 'requirements', path: d === '' ? `./${r}` : `./${d}/${r}` });
    if (project) items.push({ kind: 'project', path: d === '' ? '.' : `./${d}` });
  }
  return { items, dirs: used, capped };
}

/** One package row of license_finder's CSV report (`left-pad,1.3.0,WTFPL`, measured). */
const PACKAGE_ROW = /^"?([^",]+)"?\s*,\s*"?([^",]*)"?\s*,\s*"?([^"]*)"?$/;

const COPYLEFT_LICENSES = new Set([
  'GPL-2.0', 'GPL-3.0', 'AGPL-3.0', 'LGPL-2.1', 'LGPL-3.0',
  'GPL-2.0-only', 'GPL-3.0-only', 'AGPL-3.0-only', 'LGPL-2.1-only', 'LGPL-3.0-only',
  'GPL-2.0-or-later', 'GPL-3.0-or-later', 'AGPL-3.0-or-later',
  'SSPL-1.0', 'EUPL-1.2', 'CPAL-1.0', 'MPL-2.0',
]);

const RESTRICTIVE_LICENSES = new Set([
  'LGPL-2.1', 'LGPL-3.0', 'LGPL-2.1-only', 'LGPL-3.0-only', 'MPL-2.0', 'EPL-2.0',
]);

function licenseSeverity(license: string): Severity {
  const upper = license.toUpperCase();
  if (upper.includes('AGPL') || upper.includes('SSPL')) return 'critical';
  if (upper.includes('GPL') && !upper.includes('LGPL')) return 'high';
  if (RESTRICTIVE_LICENSES.has(license)) return 'medium';
  if (license === 'unknown' || license === 'other') return 'medium';
  return 'info';
}

function isConcerning(license: string): boolean {
  if (COPYLEFT_LICENSES.has(license)) return true;
  if (RESTRICTIVE_LICENSES.has(license)) return true;
  const upper = license.toUpperCase();
  if (upper.includes('GPL') || upper.includes('SSPL') || upper.includes('AGPL')) return true;
  if (license === 'unknown' || license === 'other') return true;
  return false;
}

export async function runLicenseFinder(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    const rootManifest = ROOT_MANIFESTS.some(f => existsSync(`${SCAN_TARGET}/${f}`));
    let manifests: DependencyManifests;
    try { manifests = await findDependencyManifests(SCAN_TARGET); } catch { manifests = { files: [], status: 'failed' }; }
    const python = await pythonLicenseInstall(SCAN_TARGET, manifests);
    const nested = manifests.files.filter(isUnreadNestedManifest);

    if (!rootManifest && python.items.length === 0) {
      // A manifest below the root that license_finder never reads is not "no manifest": those
      // dependencies are unchecked, which is a gap, not a target with nothing to check.
      if (nested.length > 0) {
        return {
          scanner: 'license-finder', success: true, skipped: true, findings: [], duration: Date.now() - startTime,
          rawOutput: `No package manifest at the target root; ${nested.length} below it`,
          skipReason: 'analysis_incomplete',
          skipHint: `license_finder runs at the target root only, which has no package manifest; the ${nested.length} below it `
            + `(${nameManifests(nested)}) were NOT checked.`,
        };
      }
      return { scanner: 'license-finder', success: true, skipped: true, findings: [], duration: Date.now() - startTime, rawOutput: 'No package manifests found', skipReason: 'no_matching_files', skipHint: 'No package manifest found (package.json, Gemfile, requirements.txt, etc.)' };
    }

    // Tool ships only in the opt-in scanner-extended image: skip LOUDLY when it is
    // absent instead of letting `2>/dev/null || true` report a clean scan.
    const notInImage = extendedImageGate('license-finder', startTime);
    if (notInImage) return notInImage;

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('license-finder', startTime);
    if (notOptedIn) return notOptedIn;

    // license_finder writes its package-manager logs to ./lf_logs by default:
    // into the scanned tree, and THROUGH a committed `lf_logs` symlink to a
    // directory outside it (measured, license_finder 7.2.1). They go to a
    // private temp dir instead, removed after the run.
    const pythonNote: string[] = [];
    const { stdout } = python.items.length === 0
      ? await withScanTempDir('license-finder-logs', (logDir) => execArgvTolerant('license-finder',
        'license_finder',
        ['report', '--format', 'csv', '--columns', 'name', 'version', 'licenses', `--log-directory=${claimRepoCodeScratch('license-finder', logDir)}`],
        { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: 120000 },
      ))
      // A Python project: ONE repo-runner step, so the environment the dependencies are installed
      // into is the one license_finder's helper runs in (python-env.ts; an empty environment, so
      // nothing of the scanner's is listed).
      : await withScanTempDir('license-finder', async (dir) => {
        const outDir = claimRepoCodeScratch('license-finder', dir);
        const out = await execAsync(pythonEnvCommand({ systemSite: false }, outDir, python.items, [
          'if [ -x "$HOME/pyenv/bin/python3" ]; then python3 -m pip freeze --exclude-editable > "$ch_out/python-deps.txt" 2>> "$ch_out/pyenv.log"; fi',
          'touch "$ch_out/python-deps.txt"',
          'license_finder report --format csv --columns name version licenses --log-directory="$ch_out/logs" --pip-requirements-path="$ch_out/python-deps.txt" 2>&1',
          'echo "$?" > "$ch_out/lf.status"',
          'exit 0',
        ].join('\n')), { cwd: SCAN_TARGET, maxBuffer: 50 * 1024 * 1024, timeout: LICENSE_FINDER_PYTHON_TIMEOUT_MS });
        const env = await readPythonEnvOutcome(outDir);
        if (env.failed.length > 0) {
          pythonNote.push(`pip could not install some of the Python dependencies (${env.failed.join('; ').slice(0, 300)}), so they were NOT checked. pip reported: ${env.pipErrors}`);
        }
        const status = (await readFile(path.join(outDir, 'lf.status'), 'utf-8').catch(() => '')).trim();
        if (status !== '' && status !== '0') pythonNote.push(`license_finder exited ${status}.`);
        return out;
      });

    // license_finder always prints which package managers it found
    // ("LicenseFinder::NPM: is active for ..."), so empty stdout means it did not run.
    if (!stdout.trim()) {
      return { scanner: 'license-finder', success: false, findings: [], duration: Date.now() - startTime, error: 'license_finder printed nothing, so no dependency license was checked' };
    }

    // eslint-disable-next-line no-control-regex
    const text = stdout.replace(/\u001b\[[0-9;]*m/g, '');
    // Its own failure lines for a package-manager step, measured with
    // license_finder 7.2.1 offline: "pip3 install: did not succeed." followed by
    // "LicenseFinder command '...' failed:" and a traceback, still exit 0.
    // A PyPI lookup that cannot connect ends the whole run (measured, an unreachable proxy):
    // "Unable to read package from pypi.org <name> <version>: Failed to open TCP connection ...".
    const ownFailures = text.split('\n').map((l) => l.trim()).filter((l) => /did not succeed\.?$|^LicenseFinder command .* failed:|Unable to read package from pypi\.org/.test(l));
    const failures = [...ownFailures, ...pythonNote];
    // license_finder's own lines are capped; the Python notes are already bounded (pipErrorSummary)
    // and are kept whole, so pip's error is not cut off.
    const reported = [scrubDiagnostic(ownFailures.join(' '), 300), ...pythonNote].filter(Boolean).join(' ');

    // The project's own row (license_finder lists the project among its packages) is dropped once,
    // wherever it is in the report, before the line cap is applied.
    const own = ownNpmPackage();
    const allLines = text.trim().split('\n');
    const ownIndex = own ? allLines.findIndex((l) => {
      const m = l.match(PACKAGE_ROW);
      return !!m && m[1] === own.name && m[2] === own.version;
    }) : -1;
    const lines = ownIndex >= 0 ? allLines.filter((_, i) => i !== ownIndex) : allLines;
    let totalPackages = 0;
    let concerningCount = 0;

    for (const line of lines.slice(0, LICENSE_FINDER_MAX_LINES)) {
      const match = line.match(PACKAGE_ROW);
      if (!match) continue;
      const [, name, version, licenseStr] = match;
      const licenses = licenseStr.split(/,\s*/);
      totalPackages++;

      for (const license of licenses) {
        const trimmed = license.trim();
        if (!isConcerning(trimmed)) continue;
        concerningCount++;

        findings.push({
          ruleId: `LICENSE-${trimmed === 'unknown' ? 'UNKNOWN' : 'COPYLEFT'}`,
          severity: licenseSeverity(trimmed),
          title: `${trimmed === 'unknown' ? 'Unknown' : 'Copyleft'} license: ${name}@${version} (${trimmed})`,
          description: `Package "${name}" version ${version} uses the ${trimmed} license. ` +
            (trimmed === 'unknown' ? 'Unknown licenses pose legal risk — verify before distribution.' :
            'Copyleft licenses may require you to release your source code under the same license.'),
          filePath: null, lineNumber: null, columnNumber: null, codeSnippet: null,
          cweId: null, owaspCategory: null, fixAvailable: true,
          fixDescription: trimmed === 'unknown' ? `Verify the license of "${name}" and ensure compliance.` :
            `Replace "${name}" with a permissively-licensed alternative (MIT, Apache-2.0, BSD).`,
          metadata: { package: name, version, license: trimmed, allLicenses: licenses },
        });
      }
    }

    logger.info({ totalPackages, concerningCount, findingsCount: findings.length, failures: failures.length }, 'LicenseFinder scan completed');

    // The rows past the line cap, counted (measured: 600 npm packages gave a 602-line report, and
    // the two GPL-3.0 packages at lines 501 and 601 were never parsed).
    const pastCap = lines.slice(LICENSE_FINDER_MAX_LINES).map((l) => l.match(PACKAGE_ROW)).filter((m): m is RegExpMatchArray => !!m);
    const pastCapConcerning = pastCap.filter((m) => m[3].split(/,\s*/).some((l) => isConcerning(l.trim()))).length;
    const lowerBound = manifests.status === 'truncated' ? ' The file inventory was cut at its limit, so the count is a lower bound.' : '';
    const nestedRule = {
      rule: 'license-finder.root-only',
      what: 'Dependency manifests of another ecosystem than Python below the target root (package.json, Gemfile, go.mod, pom.xml, build.gradle, '
        + 'composer.json, Cargo.toml): license_finder runs once, at the root, so their packages were not listed or checked. '
        + `Python projects below the root are installed and listed.${lowerBound}`,
      countKind: manifests.status === 'truncated' ? 'lower-bound' as const : undefined,
      why: 'license_finder\'s --recursive is off by default, and turning it on also runs a package manager in every installed package under node_modules.',
      source: 'the adapter: license_finder report runs in /scan-target without --recursive (backend/src/services/scanners/license-finder.ts)',
    };
    const leftOut: LeftOutByDefault[] = leftOutList(
      manifests.status === 'failed'
        ? leftOutUncounted({ ...nestedRule, what: `${nestedRule.what} Not counted: the scan's file inventory failed.` }, 'files')
        : leftOutFiles(nestedRule, manifests.files.map((m) => m.rel), (rel) => nested.some((m) => m.rel === rel)),
      leftOutByCap({
        rule: 'license-finder.output-line-cap',
        what: `Packages listed after the first ${LICENSE_FINDER_MAX_LINES} lines of license_finder's report: not parsed, so not checked; `
          + `${pastCapConcerning} of them have a license this scanner flags (copyleft, restrictive or unknown).`,
        why: 'Bounds how much of one report is parsed.',
        source: `the adapter: LICENSE_FINDER_MAX_LINES (${LICENSE_FINDER_MAX_LINES}) in backend/src/services/scanners/license-finder.ts`,
      }, totalPackages + pastCap.length, totalPackages, 'packages'),
      leftOutByCap({
        rule: 'license-finder.python-project-dir-cap',
        what: `Python project directories past the first ${MAX_PYTHON_PROJECT_DIRS} with something to install (the root first, then by path): `
          + `their dependencies were not installed, so not listed or checked${python.capped.length ? ` (${python.capped.slice(0, 5).join(', ')}${python.capped.length > 5 ? ', ...' : ''})` : ''}.`,
        why: 'Bounds the installs one scan step makes.',
        source: `the adapter: MAX_PYTHON_PROJECT_DIRS (${MAX_PYTHON_PROJECT_DIRS}) in backend/src/services/scanners/license-finder.ts`,
      }, python.dirs.length + python.capped.length, python.dirs.length, 'directories'),
      requirementsCapLeftOut('license-finder', SCAN_TARGET, python.dirs.map((d) => (d === '.' ? '' : d)), 'their packages were not listed or checked'),
    ) ?? [];

    // No package listed (measured: a go.mod offline, and the pip failure above,
    // both list none): nothing was checked, so this is not a clean result.
    if (totalPackages === 0) {
      return {
        scanner: 'license-finder', success: true, skipped: true, skipReason: 'analysis_incomplete',
        skipHint: `license_finder listed 0 packages, so no dependency license was checked.${failures.length ? ` It reported: ${reported}` : ''}`,
        findings, duration: Date.now() - startTime, rawOutput: text.slice(0, 2000),
      };
    }

    return {
      scanner: 'license-finder', success: true, findings, duration: Date.now() - startTime,
      ...(failures.length
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint: `license_finder reported that a package-manager step failed, so those dependencies were NOT checked; the findings shown are incomplete. It reported: ${reported}`,
          }
        : {}),
      rawOutput: `${totalPackages} packages scanned, ${concerningCount} concerning licenses`,
      evidence: {
        leftOut,
        checksPerformed: ['Dependency license identification', 'Copyleft license detection (GPL, AGPL, SSPL)', 'Unknown license flagging', 'License compliance assessment'],
        scanScope: `${totalPackages} packages analyzed for license compliance`,
        rulesEvaluated: totalPackages,
      },
    };
  } catch (error) {
    logger.error({ error }, 'LicenseFinder scan failed');
    return { scanner: 'license-finder', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
