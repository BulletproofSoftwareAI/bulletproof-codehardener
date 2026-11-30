/**
 * OpenSSF Scorecard.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * WHY THIS DOES NOT SCAN `/scan-target` DIRECTLY — measured, not theorised.
 * ─────────────────────────────────────────────────────────────────────────────
 * Scorecard's Binary-Artifacts check walks EVERY file on disk under the folder it
 * is given. `--local` uses the localdir client, which has no git awareness and no
 * `--exclude` (checked against `scorecard --help`, v5.1.0): `.gitignore` buys
 * nothing, and the score is `10 - binaryCount` floored at 0.
 *
 * `/scan-target` is not the repository by the time this scanner runs. Four sibling
 * scanners — stryker, jest, knip, libyear — run `npm install` INSIDE it, and all
 * four are ordered before `scorecard` in the `full`/`security` profiles. That
 * installs prebuilt native modules, and Scorecard counts every one of them as a
 * binary the project committed.
 *
 * Reproduced on this repository with the scanner image's own scorecard v5.1.0:
 *
 *   committed tree only (`git archive HEAD`)      -> Binary-Artifacts 10/10
 *                                                    "no binaries found in the repo"
 *   same tree + node_modules/.next/__pycache__    -> Binary-Artifacts  0/10
 *                                                    "binaries present in source code"
 *                                                    (43 files: .node, .dylib, .exe, .pyc)
 *
 * Zero committed binaries, a 0/10 high-severity finding, and a fix description
 * telling the operator to delete files that are not in their repository.
 *
 * Exporting the committed tree does NOT move Binary-Artifacts alone. Re-measured
 * 2026-09-08 with scorecard v5.1.0, `--local` over the working copy vs. over
 * `git archive HEAD`, five other checks moved as well:
 *
 *   Dependency-Update-Tool  10 -> 0    node_modules/pino/.github/dependabot.yml
 *                                      (this repo commits no dependabot/renovate config)
 *   Fuzzing                 10 -> 0    node_modules/fast-check/lib/fast-check.d.ts
 *                                      matches the check's `fc.assert(` pattern; no
 *                                      committed .ts file does
 *   Packaging               10 -> -1   node_modules/<dep>/.github/workflows/publish*.yml
 *                                      (committed workflows: ci, codeql, scanner-image)
 *   Vulnerabilities         10 -> 0    12 detected against the committed lockfiles
 *   Pinned-Dependencies      4 -> 2
 *
 * The first three were traced to the exact dependency files above: node_modules did
 * not only manufacture the false Binary-Artifacts finding, it also SUPPRESSED true
 * findings by letting a dependency's config satisfy a check about this project. The
 * mechanism behind the Vulnerabilities and Pinned-Dependencies deltas was not
 * established — note only that the working copy carried MORE lockfiles (9 vs 6) yet
 * reported zero vulnerabilities, so its 10/10 is not evidence of a cleaner tree.
 * Dangerous-Workflow, License, SAST, Security-Policy and Token-Permissions were
 * identical across both runs.
 *
 * The point is not that the score goes up. It is that every one of these numbers
 * starts describing the repository being scanned instead of its installed
 * dependencies.
 *
 * Hence: export `HEAD` with `git archive` into a private directory outside the
 * scan tree and point scorecard at that. `git archive` emits the committed tree
 * and nothing else — no `.git`, no untracked scanner output. Verified that the
 * absence of `.git` changes no check: a `--local` run over a git-backed copy and
 * over the bare exported tree produced byte-identical scores and reasons.
 */

import { existsSync } from 'fs';
import { mkdir, mkdtemp, rm, unlink } from 'fs/promises';
import { tmpdir } from 'os';
import { isAbsolute, join, relative } from 'path';
import { createLogger } from '../../utils/logger.js';
import { execFileNoThrow } from '../../utils/execFileNoThrow.js';
import { GIT_SAFE_ARGS } from './scan-target.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-scorecard');

const SCAN_TARGET = '/scan-target';

/** Wall clock for each child process: the export, the extraction, and scorecard itself. */
const STEP_TIMEOUT_MS = 120_000;

/** Scorecard's JSON report is small; the export/extract steps produce almost no stdout. */
const SCORECARD_MAX_BUFFER = 50 * 1024 * 1024;
const GIT_MAX_BUFFER = 1024 * 1024;

/** A private export of the committed tree, and the directory that owns it. */
interface CommittedTree {
  /** Temp root created by `mkdtemp` — the ONLY path the cleanup removes. */
  root: string;
  /** The exported working tree scorecard is run against. */
  source: string;
}

/**
 * Export `/scan-target`'s HEAD commit into a fresh temp directory.
 *
 * Every argument is argv (no shell), and the only non-constant values are paths
 * this function itself created via `mkdtemp`. Throws on failure: a scorecard run
 * over the wrong contents is the bug being fixed, so there is deliberately no
 * fallback to scanning `/scan-target` in place.
 */
/** More filter names than any real checkout defines; past it the export is refused, not started with a partial list. */
const MAX_CONTENT_FILTERS = 50;

/**
 * `-c` arguments that switch off every content filter the checkout's git configuration defines.
 *
 * `git archive` passes each file through the smudge (or process) filter its attributes name, and the
 * filter is a command in the checkout's .git/config (`filter.<name>.smudge`). On a scan target that
 * carries its own .git/config that is a program of the repository's choosing. Measured 2026-11-14,
 * git 2.52.1 (the scanner image) and 2.54.0, with this adapter's arguments, on a checkout whose filter
 * only creates a marker file: smudge ran, process ran (clean does not run on archive). The filter's
 * NAME is the repository's, so the chokepoint's fixed configuration cannot name it. Here the names are
 * read (`git config --get-regexp`, which runs nothing and follows the file's includes), and each is
 * given an empty command and `required=false`: git then exports the committed bytes as they are
 * (measured: no program, exit 0, the same file list). With `required` left true git refuses the export.
 *
 * Throws, so that nothing is exported, when the configuration cannot be read, or defines a filter whose
 * name is not a plain word (it could not be told apart from `key=value` on a command line).
 */
export async function contentFiltersOff(root: string): Promise<string[]> {
  const listed = await execFileNoThrow('scorecard', 'git',
    [...GIT_SAFE_ARGS, '-C', root, 'config', '--null', '--name-only', '--get-regexp', '^filter\\.'],
    { timeout: STEP_TIMEOUT_MS, maxBuffer: GIT_MAX_BUFFER },
  );
  if (listed.status !== 'success') {
    // Exit 1 is git's "no such key": the checkout defines no filter.
    if (listed.code === 1 && !listed.killed) return [];
    throw new Error(`reading the content filters of ${root} failed: ${listed.error || listed.stderr.trim() || 'unknown error'}`);
  }
  const names = new Set<string>();
  for (const key of listed.stdout.split('\0')) {
    const m = /^filter\.([\s\S]+)\.[^.]+$/.exec(key.trim());
    if (!m) continue;
    if (!/^[A-Za-z0-9_.-]+$/.test(m[1])) throw new Error('the checkout\'s git configuration defines a content filter whose name is not a plain word; it cannot be switched off, so the tree was not exported');
    names.add(m[1]);
  }
  if (names.size > MAX_CONTENT_FILTERS) throw new Error(`the checkout's git configuration defines ${names.size} content filters (more than ${MAX_CONTENT_FILTERS}); the tree was not exported`);
  return [...names].flatMap((name) => ['-c', `filter.${name}.smudge=`, '-c', `filter.${name}.clean=`, '-c', `filter.${name}.process=`, '-c', `filter.${name}.required=false`]);
}

/**
 * The git directory (or the shared one of a worktree) the target's `.git` leads to, when that is OUTSIDE
 * the target; null when it is inside, or when git cannot say (the export then fails on its own).
 *
 * A `.git` FILE holds `gitdir: <path>`, and a `.git` directory can hold a `commondir` file. Either can
 * name any repository the worker can read, and `git archive HEAD` then exports THAT repository's
 * commit: scorecard's result would be about another repository (measured 2026-11-14, git 2.54.0: the
 * export of a target whose `.git` file names a second repository holds the second repository's files).
 * A linked worktree or a submodule scanned on its own has such a pointer legitimately; its history is
 * not in the target either, so it is reported as a target without a repository of its own.
 */
export async function gitDirOutside(root: string): Promise<string | null> {
  const said = await execFileNoThrow('scorecard', 'git',
    [...GIT_SAFE_ARGS, '-C', root, 'rev-parse', '--path-format=absolute', '--git-dir', '--git-common-dir'],
    { timeout: STEP_TIMEOUT_MS, maxBuffer: GIT_MAX_BUFFER },
  );
  if (said.status !== 'success') return null;
  for (const dir of said.stdout.split('\n').map((l) => l.trim()).filter(Boolean)) {
    const rel = relative(root, dir);
    if (rel.startsWith('..') || isAbsolute(rel)) return dir;
  }
  return null;
}

/** The arguments of the export: `git archive` of HEAD, with every content filter of the checkout switched off. */
export async function archiveArgs(root: string, archive: string): Promise<string[]> {
  return [...GIT_SAFE_ARGS, '-C', root, ...await contentFiltersOff(root), 'archive', '--format=tar', '--output', archive, 'HEAD'];
}

async function exportCommittedTree(): Promise<CommittedTree> {
  const root = await mkdtemp(join(tmpdir(), 'scorecard-committed-'));
  const source = join(root, 'source');
  const archive = join(root, 'committed-tree.tar');
  await mkdir(source);

  const exported = await execFileNoThrow('scorecard',
    'git',
    await archiveArgs(SCAN_TARGET, archive),
    { timeout: STEP_TIMEOUT_MS, maxBuffer: GIT_MAX_BUFFER },
  );
  if (exported.status !== 'success') {
    throw new Error(
      `git archive of ${SCAN_TARGET} HEAD failed: ${exported.error || exported.stderr.trim() || 'unknown error'}`,
    );
  }

  const extracted = await execFileNoThrow('scorecard', 'tar', ['-xf', archive, '-C', source], {
    timeout: STEP_TIMEOUT_MS,
    maxBuffer: GIT_MAX_BUFFER,
  });
  if (extracted.status !== 'success') {
    throw new Error(
      `extracting the exported tree failed: ${extracted.error || extracted.stderr.trim() || 'unknown error'}`,
    );
  }

  // Drop the tarball before scorecard walks the tree. It is a second full copy of
  // the repository sitting one directory above the scan root — cheap to remove,
  // and removing it keeps peak disk at one copy rather than two.
  await unlink(archive);

  return { root, source };
}

interface ScorecardCheck {
  name: string;
  score: number;
  reason: string;
  details?: string[];
  documentation: { url: string };
}

interface ScorecardReport {
  score: number;
  checks: ScorecardCheck[];
}

/**
 * A check is scored when it has a name and a score in 0..10. Exported for the
 * adapter test.
 */
export function isScoredCheck(c: unknown): boolean {
  if (!c || typeof c !== 'object') return false;
  const { name, score } = c as Partial<ScorecardCheck>;
  return typeof name === 'string' && name.trim() !== '' && typeof score === 'number' && score >= 0 && score <= 10;
}

function scoreToSeverity(score: number): Severity {
  if (score <= 2) return 'high';
  if (score <= 5) return 'medium';
  if (score <= 7) return 'low';
  return 'info';
}

export async function runScorecard(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  let tree: CommittedTree | null = null;

  try {
    if (!existsSync(`${SCAN_TARGET}/.git`)) {
      return { scanner: 'scorecard', success: true, skipped: true, findings: [], duration: Date.now() - startTime, rawOutput: 'No .git directory — scorecard requires a git repository', skipReason: 'no_git_repo', skipHint: 'Scorecard requires a git repository with a remote origin' };
    }

    if (await gitDirOutside(SCAN_TARGET)) {
      return {
        scanner: 'scorecard', success: true, skipped: true, findings: [], duration: Date.now() - startTime,
        rawOutput: 'The .git of the scan target points to a git directory outside the scan target; scorecard was not run on it',
        skipReason: 'no_git_repo',
        skipHint: 'The scan target\'s .git names a git directory outside the scan target (a linked worktree, a submodule, or a `gitdir:` pointer). Scorecard measures a repository\'s own committed tree: scan the repository itself, by URL or from its main checkout.',
      };
    }

    tree = await exportCommittedTree();

    // `execFileNoThrow` reproduces the old `|| true`: scorecard exits non-zero when
    // an individual check errors, and its JSON report is still on stdout. stderr is
    // carried separately, so it can no longer contaminate the JSON the way the old
    // `2>/dev/null` guarded against.
    const { stdout, killed } = await execFileNoThrow('scorecard', 'scorecard', ['--local', '.', '--format', 'json'], {
      cwd: tree.source,
      maxBuffer: SCORECARD_MAX_BUFFER,
      timeout: STEP_TIMEOUT_MS,
    });

    // A run stopped at its timeout or output cap is cut short, whatever its exit
    // code and however well-formed what it printed so far.
    if (killed) {
      return { scanner: 'scorecard', success: false, findings: [], duration: Date.now() - startTime, error: `scorecard was killed (its ${STEP_TIMEOUT_MS}ms timeout or ${SCORECARD_MAX_BUFFER}-byte output cap), so the repository was NOT assessed: a run cut short is not a completed run` };
    }

    // scorecard prints its JSON report whenever it runs, even when a check
    // errors (measured, v5.1.0 offline: exit 1, report on stdout). No report, or
    // one that is not JSON, means the scan did not happen.
    if (!stdout.trim()) {
      return { scanner: 'scorecard', success: false, findings: [], duration: Date.now() - startTime, error: 'scorecard printed no report, so the repository was NOT assessed' };
    }

    let report: ScorecardReport;
    try { report = JSON.parse(stdout.trim()); } catch {
      return { scanner: 'scorecard', success: false, findings: [], duration: Date.now() - startTime, rawOutput: stdout.slice(0, 2000), error: `scorecard's output is not a JSON report, so the repository was NOT assessed: ${scrubDiagnostic(stdout.trim(), 200)}` };
    }

    const checks = Array.isArray(report.checks) ? report.checks : [];
    // A score of -1 is scorecard's "inconclusive": the check had nothing to
    // measure ("no workflows found", "no dependencies found") or could not run.
    // It is not a failing score, so it is never a finding.
    const scored = checks.filter(isScoredCheck);
    // "internal error" is scorecard's wording for a check that did not execute
    // (measured offline: `Fuzzing -1 "internal error: ... http.Get ..."`).
    const notRun = checks.filter((c) => c && c.score === -1 && /^internal error\b/i.test(c.reason || ''));

    for (const check of scored) {
      if (check.score >= 8) continue;

      findings.push({
        ruleId: `SCORECARD-${check.name.toUpperCase().replace(/[^A-Z0-9]/g, '-')}`,
        severity: scoreToSeverity(check.score),
        title: `OpenSSF Scorecard: ${check.name} (${check.score}/10)`,
        description: `${check.reason}${check.details?.length ? '\n\nDetails:\n' + check.details.slice(0, 5).join('\n') : ''}`,
        filePath: null, lineNumber: null, columnNumber: null, codeSnippet: null,
        cweId: null, owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
        fixAvailable: true,
        fixDescription: `Improve the ${check.name} score. See: ${check.documentation?.url || 'https://scorecard.dev'}`,
        metadata: { checkName: check.name, score: check.score, maxScore: 10 },
      });
    }

    logger.info({ overallScore: report.score, findingsCount: findings.length, scored: scored.length, notRun: notRun.length }, 'Scorecard scan completed');

    const rawOutput = JSON.stringify({ overallScore: report.score, checksRun: checks.length, checksScored: scored.length });
    // Not one check produced a score: nothing about the repository was measured.
    if (scored.length === 0) {
      return {
        scanner: 'scorecard', success: true, skipped: true, skipReason: 'analysis_incomplete',
        skipHint: `scorecard reported ${checks.length} check(s) and none produced a score, so the repository was NOT assessed.`,
        findings, duration: Date.now() - startTime, rawOutput,
      };
    }

    return {
      scanner: 'scorecard', success: true, findings, duration: Date.now() - startTime,
      ...(notRun.length > 0
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint:
              `scorecard could not run ${notRun.length} check(s) (${notRun.map((c) => c.name).join(', ')}), so those were NOT assessed; `
              + `the findings shown are incomplete. First error: ${scrubDiagnostic(notRun[0].reason || '', 300)}`,
          }
        : {}),
      rawOutput,
      evidence: {
        checksPerformed: checks.filter(Boolean).map((c: ScorecardCheck) => (isScoredCheck(c) ? `${c.name}: ${c.score}/10` : `${c.name}: not scored (${c.score})`)),
        scanScope: 'Repository-level supply chain security assessment. Measures the committed tree at HEAD, exported with `git archive`, so files produced inside /scan-target by other scanners (node_modules, build output) are not attributed to the repository.',
        configuration: `Overall score: ${report.score}/10`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'Scorecard scan failed');
    return { scanner: 'scorecard', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  } finally {
    if (tree) {
      // Bounded by construction: `tree.root` is the `mkdtemp` path created above and
      // never a caller-supplied or scan-derived value. A cleanup failure must not
      // turn a successful scan into a failed one, so it is logged, not thrown.
      await rm(tree.root, { recursive: true, force: true }).catch((error) => {
        logger.warn({ error, path: tree?.root }, 'Failed to remove scorecard export directory');
      });
    }
  }
}
