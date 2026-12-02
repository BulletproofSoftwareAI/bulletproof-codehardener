import { readFile } from 'fs/promises';
import { existsSync, mkdtempSync, statSync, writeFileSync } from 'fs';
import { readRegularFileSync } from '../../utils/read-regular-file.js';
import { isAbsolute, join, resolve } from 'path';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { withScanTempDir } from './report-files.js';
import { execArgv, type ArgvExecError, type ArgvExecOutput } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutByCap, leftOutCounted, leftOutFiles, leftOutList, leftOutUncounted } from './left-out.js';
import { scrubDiagnostic, scrubDiagnosticTail } from './scrub-diagnostic.js';

const logger = createLogger('scanner-jscpd');

const SCAN_TARGET = '/scan-target';
const MIN_LINES = 10;
/** The directories the adapter's --ignore leaves out, at any depth. */
const IGNORE_DIRS = ['node_modules', 'dist', '.next', 'vendor'];
const IGNORE = IGNORE_DIRS.map((d) => `**/${d}/**`).join(',');
/** How many clones become findings; the rest are counted in the result. */
export const JSCPD_MAX_FINDINGS = 100;

interface JscpdLocation { name?: string; start?: number; end?: number; startLoc?: { line?: number; column?: number } }

interface JscpdDuplicate {
  format?: string;
  lines?: number;
  tokens?: number;
  firstFile?: JscpdLocation;
  secondFile?: JscpdLocation;
  fragment?: string;
}

interface JscpdReport {
  duplicates?: JscpdDuplicate[];
  statistics?: { total?: { percentage?: number | string; lines?: number; sources?: number; clones?: number } };
}

function percentToSeverity(pct: number): Severity {
  if (pct > 30) return 'high';
  if (pct > 15) return 'medium';
  if (pct > 5) return 'low';
  return 'info';
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/**
 * A duplicate becomes a finding only when it names both files and a positive
 * line count. A placeholder entry (`{}`, missing file names, `lines: 0`) used to
 * become "Code duplication: undefined lines between  and ".
 */
export function isRealDuplicate(d: unknown): d is JscpdDuplicate & { lines: number; firstFile: { name: string }; secondFile: { name: string } } {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  const e = d as JscpdDuplicate;
  return typeof e.lines === 'number' && e.lines > 0 && nonEmpty(e.firstFile?.name) && nonEmpty(e.secondFile?.name);
}

/** jscpd's console output without its ANSI colours (jscpd 5.4.2 colours its stdout lines). */
const plainOutput = (out: ArgvExecOutput): string => `${out.stdout}\n${out.stderr}`.replace(/\x1b\[[0-9;]*m/g, '');

/**
 * jscpd 5.4.2 writes its report on every run; a run that found no file it could compare says so
 * (measured 2026-11-20 on an empty directory): `Warning: jscpd analyzed no files: check the paths
 * and the --format, --ignore and --pattern filters`, with sources 0, clones 0 and exit 0.
 */
const ANALYZED_NO_FILES = /analyzed no files/;

/** jscpd's own default --max-size (jscpd 5.4.2 `--help`: "Default: 1mb"; `--debug` prints max_size 1048576). */
const JSCPD_MAX_SIZE_BYTES = 1024 * 1024;

/** `jscpd:ignore-start` markers in the files jscpd compares: the code up to `jscpd:ignore-end` is not compared. */
export function countIgnoreMarkers(files: readonly string[]): { count: number; files: string[]; unread: number } {
  let count = 0;
  let unread = 0;
  const hit: string[] = [];
  for (const abs of files) {
    try {
      const read = readRegularFileSync(abs, { maxBytes: 1024 * 1024, followSymlinks: true });
      if (!read.ok) { unread++; continue; }
      const n = read.content.split('jscpd:ignore-start').length - 1;
      if (n) { count += n; hit.push(targetRel(abs)); }
    } catch {
      unread++;
    }
  }
  return { count, files: hit, unread };
}

const targetRel = (abs: string): string => (abs.startsWith(`${SCAN_TARGET}/`) ? abs.slice(SCAN_TARGET.length + 1) : abs.replace(/^\//, ''));

/**
 * A report file name, target-relative. jscpd names files relative to its current directory unless
 * --absolute is given; the current directory is this run's private directory, so with 4.3.0 the
 * names came out as `../../../scan-target/src/a.js` and the adapter turned them into
 * `../../..src/a.js` (measured 2026-11-15 in the scanner image). The run passes --absolute, and with
 * jscpd 5.4.2 the names are absolute (`/scan-target/a/dup.js`, measured 2026-11-20); a relative name
 * is still resolved against the directory jscpd ran in.
 */
export function reportFileName(name: string, cwd: string): string {
  return targetRel(isAbsolute(name) ? name : resolve(cwd, name));
}

/**
 * jscpd 5.x ships per-platform Rust binaries and fails with "Unsupported platform ..." where it has
 * none. linux/arm64 musl has one since 5.1.2 (5.4.2 runs in node:22.23.4-alpine3.23 on linux/arm64,
 * measured 2026-11-20); the guard stays for any platform without a binary.
 */
const UNSUPPORTED_PLATFORM = /Unsupported platform [^\n]*/;

type Run = { out: ArgvExecOutput; missing: boolean };

/**
 * The configuration jscpd runs with: empty, in this run's private directory.
 *
 * jscpd 4.3 reads `.jscpd.json` and the `jscpd` key of `package.json` from its
 * CURRENT directory, and three of their keys are module names it loads with
 * require(): `store` (`require("@jscpd/" + store + "-store")`), `reporters`
 * (`require("@jscpd/" + name + "-reporter")`, then `jscpd-<name>-reporter`) and
 * `listeners`. A `../` in a name loads any file of the scanned repository, so a
 * repository config was code execution in the default scanner (measured in an
 * independent check: `"store": "../../…/scan-target/pwn"` ran the repository's
 * `pwn-store.js`). So jscpd runs with its current directory in the private
 * directory (no `.jscpd.json`, no `package.json` there), `--config` naming this
 * empty file, the scan target as an absolute path argument, and only the
 * built-in `json` reporter: no option comes from the repository.
 *
 * Re-verified 2026-11-20 for jscpd 5.4.2, a Rust engine without the require()-based store and
 * reporter loading of 4.x: the run still must not read repository configuration. With this design,
 * a `.jscpd.json` at the target root and in `src/`, and a `jscpd` key in the target's package.json
 * (`ignore: ["**"]`, reporters html and badge, exitCode 7) were all ignored: 1 clone, 2 sources,
 * exit 0, only the json report written. Every jscpd run here, the --no-gitignore one included,
 * uses it.
 */
export const JSCPD_PRIVATE_CONFIG = '{}\n';

/** The private run directory jscpd runs in: its own empty config and nothing else. */
export function jscpdPrivateDir(reportDir: string): { cwd: string; config: string } {
  const cwd = mkdtempSync(join(reportDir, 'cwd-'));
  const config = join(cwd, 'jscpd.json');
  writeFileSync(config, JSCPD_PRIVATE_CONFIG, { flag: 'wx', mode: 0o600 });
  return { cwd, config };
}

/** Run jscpd without a shell. A non-zero exit keeps its output; a missing binary is reported as such; a kill rethrows. */
async function runJscpdCli(args: string[], cwd: string): Promise<Run> {
  try {
    return { out: await execArgv('jscpd', 'jscpd', args, { cwd, maxBuffer: 50 * 1024 * 1024, timeout: 120000 }), missing: false };
  } catch (error) {
    const e = error as ArgvExecError;
    if (e.killed === true || (e.signal !== undefined && e.signal !== null) || e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') throw e;
    return { out: { stdout: e.stdout ?? '', stderr: e.stderr ?? '' }, missing: e.code === 'ENOENT' };
  }
}

function notInstalled(startTime: number, why: string): ScannerResult {
  return {
    scanner: 'jscpd', success: true, skipped: true, skipReason: 'tool_not_installed', findings: [], duration: Date.now() - startTime,
    skipHint: `jscpd could not run in this scanner image (${why}), so duplication was NOT analysed.`,
  };
}

export async function runJscpd(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed /tmp path
  // survived across scans, so a run whose tool wrote nothing read the previous
  // scan's report.
  return withScanTempDir('jscpd', (reportDir) => runJscpdIn(reportDir));
}

async function runJscpdIn(reportDir: string): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    const priv = jscpdPrivateDir(reportDir);
    const common = ['--config', priv.config, '--absolute', '--ignore', IGNORE, '--min-lines', String(MIN_LINES)];
    const run = await runJscpdCli(['--reporters', 'json', '--output', reportDir, ...common, SCAN_TARGET], priv.cwd);
    const platform = UNSUPPORTED_PLATFORM.exec(`${run.out.stderr}\n${run.out.stdout}`);
    if (run.missing) return notInstalled(startTime, 'the jscpd binary is not on PATH');
    if (platform) return notInstalled(startTime, `jscpd: ${platform[0]}`);

    const reportPath = `${reportDir}/jscpd-report.json`;
    if (!existsSync(reportPath)) {
      // jscpd 5 writes a report on every run, an empty target included, so no
      // report means the run failed.
      const tail = plainOutput(run.out).split('\n').map((l) => l.trim()).filter(Boolean).slice(-5).join(' | ');
      return {
        scanner: 'jscpd', success: false, findings: [], duration: Date.now() - startTime,
        error: `jscpd wrote no report, so duplication was NOT analysed${tail ? ` (last output: ${scrubDiagnosticTail(tail, 500)})` : ''}`,
      };
    }

    const raw = await readFile(reportPath, 'utf-8');
    let report: JscpdReport;
    try { report = JSON.parse(raw); } catch {
      return { scanner: 'jscpd', success: false, findings: [], duration: Date.now() - startTime, error: 'jscpd report is not valid JSON', rawOutput: raw.slice(0, 2000) };
    }
    if (!report || typeof report !== 'object' || Array.isArray(report)) {
      return { scanner: 'jscpd', success: false, findings: [], duration: Date.now() - startTime, error: 'jscpd report is not a JSON object', rawOutput: raw.slice(0, 2000) };
    }

    const total = report.statistics?.total;
    const sources = typeof total?.sources === 'number' ? total.sources : 0;
    const totalPct = parseFloat(String(total?.percentage ?? '0')) || 0;
    const duplicates = Array.isArray(report.duplicates) ? report.duplicates.filter(isRealDuplicate) : [];

    // A report that names no source files and no real duplicate measured nothing:
    // not applicable when jscpd says it found no file it could compare, else a failure.
    if (sources === 0 && duplicates.length === 0) {
      if (ANALYZED_NO_FILES.test(plainOutput(run.out))) {
        return {
          scanner: 'jscpd', success: true, skipped: true, skipReason: 'no_matching_files', findings: [], duration: Date.now() - startTime,
          skipHint: `jscpd found no source file it could compare (a supported format with at least ${MIN_LINES} lines and 50 tokens), so there was nothing to compare.`,
        };
      }
      return {
        scanner: 'jscpd', success: false, findings: [], duration: Date.now() - startTime,
        error: 'jscpd report counts 0 source files, so duplication was NOT analysed', rawOutput: raw.slice(0, 2000),
      };
    }

    for (const dup of duplicates.slice(0, JSCPD_MAX_FINDINGS)) {
      const cleanFirst = reportFileName(dup.firstFile.name, priv.cwd);
      const cleanSecond = reportFileName(dup.secondFile.name, priv.cwd);
      const firstLine = dup.firstFile.startLoc?.line;
      const secondLine = dup.secondFile.startLoc?.line;
      const format = nonEmpty(dup.format) ? dup.format : 'source';
      const tokens = typeof dup.tokens === 'number' ? ` (${dup.tokens} tokens)` : '';
      findings.push({
        ruleId: 'JSCPD-DUPLICATE',
        severity: percentToSeverity(totalPct),
        title: `Code duplication: ${dup.lines} lines between ${cleanFirst} and ${cleanSecond}`,
        description: `${dup.lines} lines${tokens} of duplicated ${format} code.\n` +
          `- ${cleanFirst}${firstLine ? `:${firstLine}` : ''}\n- ${cleanSecond}${secondLine ? `:${secondLine}` : ''}\n` +
          `Overall duplication: ${totalPct}%`,
        filePath: cleanFirst, lineNumber: firstLine ?? null, columnNumber: null,
        codeSnippet: dup.fragment?.slice(0, 500) || null,
        cweId: null, owaspCategory: null, fixAvailable: true,
        fixDescription: 'Extract duplicated code into a shared function or module.',
        metadata: { lines: dup.lines, tokens: dup.tokens ?? null, format, secondFile: cleanSecond, duplicationPct: totalPct },
      });
    }

    const leftOut = await jscpdLeftOut(common, priv.cwd, reportDir, typeof total?.sources === 'number' ? total.sources : null, duplicates.length, findings.length);

    logger.info({ findingsCount: findings.length, duplicationPct: totalPct, sources }, 'jscpd scan completed');
    return {
      scanner: 'jscpd', success: true, findings, duration: Date.now() - startTime,
      rawOutput: JSON.stringify(report.statistics),
      evidence: {
        checksPerformed: ['Cross-file copy-paste detection', 'Code clone identification', 'Duplication percentage calculation'],
        scanScope: `All source files (${sources} files, ${totalPct}% duplication)`,
        configuration: `Min lines: ${MIN_LINES}, Total clones: ${total?.clones ?? duplicates.length}`,
        leftOut,
      },
    };
  } catch (error) {
    logger.error({ error }, 'jscpd scan failed');
    return { scanner: 'jscpd', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}

/** The `statistics.total.sources` of a jscpd report, or null when the report is missing or unreadable. */
async function reportSources(reportPath: string): Promise<number | null> {
  try {
    const r = JSON.parse(await readFile(reportPath, 'utf-8')) as JscpdReport | null;
    const n = r && typeof r === 'object' && !Array.isArray(r) ? r.statistics?.total?.sources : undefined;
    return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : null;
  } catch {
    return null;
  }
}

/**
 * What this run left out, measured. jscpd 5 lists no files (`--debug` prints the merged config and
 * exits without detection; `--list` lists formats), so the counts come from a second detection with
 * --no-gitignore and from the scan's file listing. Measured 2026-11-20, jscpd 5.4.2 in
 * node:22.23.4-alpine3.23 on linux/arm64, the same 27-line block in dup.js of 10 directories, `lib/`
 * in the target's .gitignore, 120 more clone pairs, two 1,201-line files, two 138 kB files, two files
 * whose block sits between jscpd:ignore-start/-end, and the block in node_modules/m,
 * sub/node_modules/m, dist, .next and vendor: 128 clones and 253 sources (9 dup.js without lib/, the
 * 240 pair files, both long and both big files: jscpd 5 has no per-file line limit, `--max-lines` is
 * per block, and its own --max-size is 1mb); the marked and the --ignore copies are not compared.
 * .gitignore is honoured by default (--no-gitignore switches it off) and symlinks are not followed
 * (--follow-symlinks).
 */
async function jscpdLeftOut(common: string[], cwd: string, reportDir: string, sourcesAsRun: number | null, clonesReported: number, kept: number): Promise<LeftOutByDefault[] | undefined> {
  const noGitignoreDir = mkdtempSync(join(reportDir, 'no-gitignore-'));
  const [noGitignore, listing] = await Promise.all([
    runJscpdCli(['--no-gitignore', '--silent', '--reporters', 'json', '--output', noGitignoreDir, ...common, SCAN_TARGET], cwd)
      .then((r) => (r.missing ? null : reportSources(join(noGitignoreDir, 'jscpd-report.json')))),
    enumerateScanTargetFiles(SCAN_TARGET),
  ]);
  const entries: Array<LeftOutByDefault | null> = [];
  const gitignore = {
    rule: 'jscpd.gitignore',
    why: 'files the repository tells git to ignore are mostly generated or local',
    source: 'jscpd\'s own default: it honours .gitignore files (switched off with --no-gitignore)',
  };
  if (sourcesAsRun !== null && noGitignore !== null) {
    entries.push(leftOutCounted({ ...gitignore, what: 'files a .gitignore pattern matches are not compared; counted as the difference in the files jscpd compared with and without --no-gitignore' }, Math.max(0, noGitignore - sourcesAsRun), 'files'));
  } else {
    entries.push(leftOutUncounted({ ...gitignore, what: 'files a .gitignore pattern matches are not compared; not counted: jscpd\'s run with --no-gitignore wrote no readable report' }, 'files'));
  }
  entries.push(leftOutFiles({
    rule: 'jscpd.ignore-dirs',
    what: 'files under node_modules/, dist/, .next/ and vendor/ at any depth are not compared. The count is of the files under dist/ and .next/ in the scan\'s file listing (files of every type; jscpd reads only the formats it knows), which shows only the ones git tracks, so it is a lower bound; files under node_modules/ and vendor/ are NOT counted: the listing never enters dependency directories, tracked or not (measured 2026-11-15)'
      + (listing.status !== 'ok' ? '; the listing was also incomplete' : ''),
    countKind: 'partial',
    why: 'dependencies and build output are not the project\'s own code',
    source: 'the adapter\'s argument --ignore "**/node_modules/**,**/dist/**,**/.next/**,**/vendor/**"',
  }, listing.paths.map(targetRel), (f) => hasDirSegmentIn(f, new Set(IGNORE_DIRS))));
  const ignoreDirs = new Set(IGNORE_DIRS);
  const candidates = listing.paths.filter((abs) => !hasDirSegmentIn(targetRel(abs), ignoreDirs));
  const incomplete = listing.status !== 'ok' ? '; the listing was also incomplete' : '';
  const tooBig: string[] = [];
  let unsized = 0;
  for (const abs of candidates) {
    try {
      if (statSync(abs).size > JSCPD_MAX_SIZE_BYTES) tooBig.push(targetRel(abs));
    } catch {
      unsized++;
    }
  }
  entries.push(leftOutCounted({
    rule: 'jscpd.max-size',
    what: 'files larger than 1 MB are not compared. The count is of the files over 1 MiB outside node_modules/, dist/, .next/ and vendor/ in the scan\'s file listing (files of every type; jscpd reads only the formats it knows), which shows only the ones git tracks, so it is partial'
      + (unsized ? `; ${unsized} file(s) could not be sized` : '') + incomplete,
    countKind: 'partial',
    why: 'very large files are mostly generated or minified',
    source: 'jscpd\'s own default: --max-size 1mb',
  }, tooBig.length, 'files', tooBig));
  const markers = countIgnoreMarkers(candidates);
  entries.push(leftOutCounted({
    rule: 'jscpd.ignore-markers',
    what: 'code between `jscpd:ignore-start` and `jscpd:ignore-end` comments is not compared; the count is of the start markers in the files of the scan\'s file listing outside node_modules/, dist/, .next/ and vendor/'
      + (markers.unread ? ` (${markers.unread} file(s) over 1 MB or unreadable were not searched, so it is a lower bound)` : '')
      + (listing.status !== 'ok' ? '; the listing was incomplete, so it is a lower bound' : ''),
    countKind: markers.unread || listing.status !== 'ok' ? 'lower-bound' : undefined,
    why: 'the repository\'s author marked the code as accepted duplication',
    source: 'jscpd\'s own default: jscpd:ignore-start/-end comments are honoured',
  }, markers.count, 'markers', markers.files));
  entries.push(leftOutUncounted({
    rule: 'jscpd.min-clone-size',
    what: `clones shorter than ${MIN_LINES} lines or 50 tokens are not reported; not counted: jscpd does not report them`,
    why: 'short repeated fragments (imports, boilerplate) are mostly noise',
    source: `the adapter's argument --min-lines ${MIN_LINES} and jscpd's own default min-tokens 50`,
  }, 'clones'));
  entries.push(leftOutByCap({
    rule: 'jscpd.max-findings',
    what: `only the first ${JSCPD_MAX_FINDINGS} clones jscpd reported became findings`,
    why: 'a bounded number of duplication findings per scan',
    source: 'the adapter (jscpd.ts, JSCPD_MAX_FINDINGS)',
  }, clonesReported, kept, 'clones'));
  return leftOutList(...entries);
}
