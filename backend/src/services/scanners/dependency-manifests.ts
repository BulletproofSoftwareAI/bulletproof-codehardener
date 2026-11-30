/**
 * Where a project declares its dependencies: every manifest and lockfile in
 * the scan target, wherever it is.
 *
 * libyear, package-validator and the "0 packages" reading of syft each looked
 * for a few file names at the top of the target only (`package.json`,
 * `requirements.txt`, `go.mod`). Measured 2026-11-14 on a repository whose
 * dependency files are `requirements-dev.txt`, `home/requirements.txt`,
 * `build/components/event-router.requirements.txt` and `build/caddy/go.mod`:
 * both scanners reported that the project has no dependency file.
 *
 * One list, from the scan's one file inventory (scan-target-files.ts): so it
 * has that walk's limit, leaves out installed dependencies (`node_modules`,
 * `.venv`, `vendor`, ...) and untracked build output, and keeps what git
 * tracks under a build name. Files are classified by NAME only here; nothing
 * is read, parsed or run.
 */
import path from 'path';
import { enumerateScanTargetFiles, type ScanTargetFileList } from './scan-target-files.js';

export type Ecosystem = 'npm' | 'pypi' | 'go' | 'rust' | 'ruby' | 'php' | 'java' | 'dotnet';

export type ManifestFormat =
  | 'package.json' | 'npm-lock' | 'yarn-lock' | 'pnpm-lock' | 'bun-lock'
  | 'requirements' | 'pyproject' | 'setup.py' | 'setup.cfg' | 'pipfile' | 'pipfile-lock' | 'poetry-lock' | 'uv-lock' | 'pdm-lock'
  | 'go.mod' | 'go.sum' | 'go.work'
  | 'cargo' | 'cargo-lock' | 'gemfile' | 'gemfile-lock' | 'composer' | 'composer-lock' | 'maven' | 'gradle' | 'dotnet-project' | 'nuget-lock';

export interface ManifestFile {
  /** Path relative to the scan target, `/`-separated. */
  rel: string;
  ecosystem: Ecosystem;
  format: ManifestFormat;
  /** A lockfile pins what is installed; a manifest declares what is wanted. */
  lockfile: boolean;
}

const EXACT: Readonly<Record<string, [Ecosystem, ManifestFormat, boolean]>> = {
  'package.json': ['npm', 'package.json', false],
  'package-lock.json': ['npm', 'npm-lock', true],
  'npm-shrinkwrap.json': ['npm', 'npm-lock', true],
  'yarn.lock': ['npm', 'yarn-lock', true],
  'pnpm-lock.yaml': ['npm', 'pnpm-lock', true],
  'bun.lock': ['npm', 'bun-lock', true],
  'bun.lockb': ['npm', 'bun-lock', true],
  'pyproject.toml': ['pypi', 'pyproject', false],
  'setup.py': ['pypi', 'setup.py', false],
  'setup.cfg': ['pypi', 'setup.cfg', false],
  'Pipfile': ['pypi', 'pipfile', false],
  'Pipfile.lock': ['pypi', 'pipfile-lock', true],
  'poetry.lock': ['pypi', 'poetry-lock', true],
  'uv.lock': ['pypi', 'uv-lock', true],
  'pdm.lock': ['pypi', 'pdm-lock', true],
  'go.mod': ['go', 'go.mod', false],
  'go.sum': ['go', 'go.sum', true],
  'go.work': ['go', 'go.work', false],
  'Cargo.toml': ['rust', 'cargo', false],
  'Cargo.lock': ['rust', 'cargo-lock', true],
  'Gemfile': ['ruby', 'gemfile', false],
  'Gemfile.lock': ['ruby', 'gemfile-lock', true],
  'composer.json': ['php', 'composer', false],
  'composer.lock': ['php', 'composer-lock', true],
  'pom.xml': ['java', 'maven', false],
  'build.gradle': ['java', 'gradle', false],
  'build.gradle.kts': ['java', 'gradle', false],
  'packages.lock.json': ['dotnet', 'nuget-lock', true],
};

/**
 * A pip requirements file by its name: `requirements.txt`,
 * `requirements-dev.txt`, `dev-requirements.txt`, `requirements_test.txt`,
 * `event-router.requirements.txt`, `requirements.in`, and any `.txt`/`.in`
 * directly inside a directory named `requirements` (`requirements/base.txt`).
 * `constraints*.txt` is not one: it limits versions, it declares nothing.
 */
export function isRequirementsFile(rel: string): boolean {
  const name = path.posix.basename(rel);
  if (!/\.(txt|in)$/i.test(name)) return false;
  if (/(^|[-_.])requirements?([-_.]|$)/i.test(name.replace(/\.(txt|in)$/i, ''))) return true;
  return path.posix.basename(path.posix.dirname(rel)) === 'requirements' && !/^constraints?/i.test(name);
}

/** What kind of dependency file `rel` is, by its name; null when it is not one. */
export function classifyManifest(rel: string): ManifestFile | null {
  const name = path.posix.basename(rel);
  const exact = Object.prototype.hasOwnProperty.call(EXACT, name) ? EXACT[name] : undefined;
  if (exact) return { rel, ecosystem: exact[0], format: exact[1], lockfile: exact[2] };
  if (isRequirementsFile(rel)) return { rel, ecosystem: 'pypi', format: 'requirements', lockfile: false };
  if (/\.(cs|fs|vb)proj$/i.test(name)) return { rel, ecosystem: 'dotnet', format: 'dotnet-project', lockfile: false };
  return null;
}

export interface DependencyManifests {
  /** In path order. */
  files: ManifestFile[];
  /** The file inventory's own status: `truncated` and `failed` mean the list may be missing files. */
  status: ScanTargetFileList['status'];
}

/** Every dependency manifest and lockfile in the target, from the scan's file inventory. */
export async function findDependencyManifests(root: string = '/scan-target'): Promise<DependencyManifests> {
  const listing = await enumerateScanTargetFiles(root);
  const prefix = `${root}/`;
  const files: ManifestFile[] = [];
  for (const p of listing.paths) {
    if (!p.startsWith(prefix)) continue;
    const found = classifyManifest(p.slice(prefix.length));
    if (found) files.push(found);
  }
  return { files, status: listing.status };
}

/** "a/package.json, b/requirements.txt and 3 more" for a hint. */
export function nameManifests(files: readonly ManifestFile[], max = 5): string {
  const names = files.slice(0, max).map((f) => f.rel).join(', ');
  return files.length > max ? `${names} and ${files.length - max} more` : names;
}
