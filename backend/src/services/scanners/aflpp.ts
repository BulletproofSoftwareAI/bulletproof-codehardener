import { readFile, readdir } from 'fs/promises';
import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execArgv, execArgvTolerant, execShell, type ShellExecOptions } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { leftOutByCap, leftOutCounted, leftOutList, leftOutUncounted } from './left-out.js';
import { withScanTempDir } from './report-files.js';
import { claimRepoCodeScratch } from './repo-code-scratch.js';
import { repoCodeGate } from './repo-code.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('aflpp', command, options);
const logger = createLogger('scanner-aflpp');

const SCAN_TARGET = '/scan-target';
const FUZZ_TIMEOUT = 120; // seconds — short run for CI-style scanning

interface AFLStats {
  startTime: number;
  lastUpdate: number;
  cyclesDone: number;
  totalPaths: number;
  uniqueCrashes: number;
  uniqueHangs: number;
  execsPerSec: number;
  stabilityPct: number;
  /** afl-fuzz's own count of target executions; undefined when the file has no such line. */
  execsDone?: number;
}

function parseAFLStats(content: string): Partial<AFLStats> {
  const stats: Partial<AFLStats> = {};
  const getValue = (key: string): string | undefined => {
    const match = content.match(new RegExp(`${key}\\s*:\\s*(\\S+)`));
    return match?.[1];
  };

  stats.cyclesDone = parseInt(getValue('cycles_done') || '0');
  stats.totalPaths = parseInt(getValue('corpus_count') || getValue('paths_total') || '0');
  stats.uniqueCrashes = parseInt(getValue('saved_crashes') || getValue('unique_crashes') || '0');
  stats.uniqueHangs = parseInt(getValue('saved_hangs') || getValue('unique_hangs') || '0');
  stats.execsPerSec = parseFloat(getValue('execs_per_sec') || '0');
  const stability = getValue('stability');
  stats.stabilityPct = stability ? parseFloat(stability.replace('%', '')) : 0;
  const execsDone = getValue('execs_done');
  if (execsDone !== undefined) stats.execsDone = parseInt(execsDone);

  return stats;
}

function findFuzzTarget(): { type: 'makefile' | 'cmake' | 'binary'; path: string } | null {
  // Check for Makefile-based C/C++ projects
  if (existsSync(`${SCAN_TARGET}/Makefile`)) {
    return { type: 'makefile', path: `${SCAN_TARGET}/Makefile` };
  }
  if (existsSync(`${SCAN_TARGET}/CMakeLists.txt`)) {
    return { type: 'cmake', path: `${SCAN_TARGET}/CMakeLists.txt` };
  }
  return null;
}

/** The most crashes that become findings. */
export const AFLPP_MAX_CRASH_FINDINGS = 10;
/** How deep the search for the built binary of a Makefile project looks (`find -maxdepth`). */
export const AFLPP_BINARY_SEARCH_DEPTH = 2;

/**
 * Whether the target has C/C++ source, from the one file walk at any depth
 * (which leaves out untracked build/ and keeps what git tracks there, as the
 * old probe plus the tracked-file rule did). The old probe was
 * `find -maxdepth 3`, and a failed probe read as "no C source": measured
 * 2026-11-15, a lone src/lib/core/parse.c (depth 4) was not found and the
 * scanner skipped as `no_c_project`. null when the walk failed. A walk cut at
 * its limit counts as having source: it proves nothing either way.
 */
async function hasCSource(): Promise<boolean | null> {
  const listing = await enumerateScanTargetFiles(SCAN_TARGET);
  if (listing.status === 'failed') return null;
  return listing.status === 'truncated' || listing.paths.some((f) => /\.(c|cpp|cc)$/.test(f) && !f.includes('/.git/'));
}

/**
 * The command's output: the binary its first line names, and the
 * `deeper:<n>` line, how many executables the build left deeper than the
 * search looks. null for `deeper` when the line is missing.
 */
function binarySearchOutput(stdout: string): { binary: string; deeper: number | null } {
  const lines = stdout.split('\n');
  const m = lines.map((l) => l.match(/^deeper:(\d+)$/)).find(Boolean);
  return { binary: (lines.find((l) => !/^deeper:\d+$/.test(l)) ?? '').trim(), deeper: m ? Number(m[1]) : null };
}

export async function runAFLpp(_jobData: ScanJobData): Promise<ScannerResult> {
  // A private report directory per run, removed afterwards: a fixed
  // /tmp path survived across scans, so a run whose tool wrote nothing read the
  // previous scan's report.
  return withScanTempDir('aflpp', (reportDir) => runAFLppIn(_jobData, claimRepoCodeScratch('aflpp', reportDir)));
}

async function runAFLppIn(_jobData: ScanJobData, reportDir: string): Promise<ScannerResult> {
  const AFL_OUTPUT = `${reportDir}/out`;
  const AFL_SEEDS = `${reportDir}/seeds`;
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Check prerequisites
    const target = findFuzzTarget();
    // A directory name excludes only untracked files: C/C++ the repository
    // commits under `build/` counts (tracked-files.ts).
    const hasSource = target ? await hasCSource() : false;
    if (hasSource === null) {
      return {
        scanner: 'aflpp',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has C/C++ source is unknown. AFL++ was NOT run.',
      };
    }
    if (!target || !hasSource) {
      return {
        scanner: 'aflpp',
        success: true,
        skipped: true,
        skipReason: 'no_c_project',
        skipHint: 'No C/C++ project detected — AFL++ requires a Makefile or CMakeLists.txt with .c/.cpp source files',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Not a C/C++ project (no Makefile/CMakeLists.txt with C/C++ source)',
      };
    }

    // Check if afl-fuzz is available
    try {
      await execArgv('aflpp', 'which', ['afl-fuzz'], { timeout: 5000 });
    } catch {
      return {
        scanner: 'aflpp',
        success: true,
        skipped: true,
        skipReason: 'tool_not_installed',
        skipHint: 'AFL++ binary not available in the scanner image (Alpine package missing)',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'AFL++ not installed in scanner image',
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('aflpp', startTime);
    if (notOptedIn) return notOptedIn;

    // Create seed corpus
    await execAsync(`mkdir -p ${AFL_SEEDS} ${AFL_OUTPUT}`, { timeout: 5000 });
    await execAsync(`echo "AAAA" > ${AFL_SEEDS}/seed1`, { timeout: 5000 });
    await execAsync(`echo "" > ${AFL_SEEDS}/seed2`, { timeout: 5000 });
    // Add a seed with some structure
    await execAsync(`printf '\\x00\\x01\\x02\\x03\\xff\\xfe\\xfd' > ${AFL_SEEDS}/seed3`, { timeout: 5000 });

    // Try to build with AFL instrumentation
    let binaryPath: string | null = null;
    /** Executables deeper than the binary search looks (its `deeper:` line); null when not reported. */
    let deeperExecutables: number | null = null;

    if (target.type === 'cmake') {
      try {
        await execAsync(
          `cd ${SCAN_TARGET} && mkdir -p build-afl && cd build-afl && ` +
          `CC=afl-cc CXX=afl-c++ cmake .. -DCMAKE_BUILD_TYPE=Debug 2>/dev/null && ` +
          `make -j2 2>/dev/null`,
          { timeout: 60000, maxBuffer: 50 * 1024 * 1024 }
        );
        // Find the built binary
        const { stdout } = await execAsync(
          `find ${SCAN_TARGET}/build-afl -type f -executable -not -name "*.so" -not -name "*.a" 2>/dev/null | head -1`,
          { timeout: 5000 }
        );
        binaryPath = stdout.trim() || null;
      } catch {
        logger.warn('AFL++ instrumented build failed for cmake project');
      }
    } else if (target.type === 'makefile') {
      try {
        await execAsync(
          `cd ${SCAN_TARGET} && make clean 2>/dev/null; CC=afl-cc CXX=afl-c++ make -j2 2>/dev/null`,
          { timeout: 60000, maxBuffer: 50 * 1024 * 1024 }
        );
        // Find the built binary
        const { stdout } = await execAsync(
          `find ${SCAN_TARGET} -maxdepth ${AFLPP_BINARY_SEARCH_DEPTH} -type f -executable -not -name "*.so" -not -name "*.o" -not -name "Makefile" -not -path "*/.git/*" 2>/dev/null | head -1; `
          + `echo "deeper:$(find ${SCAN_TARGET} -mindepth ${AFLPP_BINARY_SEARCH_DEPTH + 1} -type f -executable -not -name "*.so" -not -name "*.o" -not -name "Makefile" -not -path "*/.git/*" 2>/dev/null | wc -l)"`,
          { timeout: 5000 }
        );
        const out = binarySearchOutput(stdout);
        binaryPath = out.binary || null;
        deeperExecutables = out.deeper;
      } catch {
        logger.warn('AFL++ instrumented build failed for makefile project');
      }
    }

    if (!binaryPath) {
      // Fall back to QEMU mode (no instrumentation needed) if we can find any binary
      try {
        const { stdout } = await execAsync(
          `cd ${SCAN_TARGET} && make -j2 2>/dev/null; find . -maxdepth ${AFLPP_BINARY_SEARCH_DEPTH} -type f -executable -not -name "*.so" -not -name "*.o" -not -name "Makefile" -not -path "*/.git/*" 2>/dev/null | head -1; `
          + `echo "deeper:$(find . -mindepth ${AFLPP_BINARY_SEARCH_DEPTH + 1} -type f -executable -not -name "*.so" -not -name "*.o" -not -name "Makefile" -not -path "*/.git/*" 2>/dev/null | wc -l)"`,
          { timeout: 60000, maxBuffer: 50 * 1024 * 1024 }
        );
        const out = binarySearchOutput(stdout);
        const fallbackBinary = out.binary;
        deeperExecutables = out.deeper;
        if (fallbackBinary) {
          binaryPath = `${SCAN_TARGET}/${fallbackBinary.replace('./', '')}`;
        }
      } catch {
        // Can't build at all
      }
    }

    if (!binaryPath) {
      // The scanner could not build a binary (missing toolchain or headers,
      // a build that needs configuration we do not supply). That is a gap in
      // this scan, not a defect in the code: nothing was fuzzed.
      return {
        scanner: 'aflpp',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: `The ${target.type} project could not be built into a binary in the scanner, so it was NOT fuzzed. ` +
          (deeperExecutables
            ? `No executable was found within ${AFLPP_BINARY_SEARCH_DEPTH} directory levels of the project; ${deeperExecutables} executable file(s) lie deeper and were not considered. `
            : '') +
          'Ensure it builds with plain make/cmake, or add a fuzz harness.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'Build failed — cannot fuzz without a binary',
      };
    }

    // Run AFL++ with timeout
    const useQemu = !binaryPath.includes('build-afl');
    // No shell: binaryPath is a file NAME discovered in the untrusted repo — one
    // argv element after `--`. `; true` is execArgvTolerant.
    await execArgvTolerant('aflpp', 'timeout', [
      String(FUZZ_TIMEOUT), 'afl-fuzz',
      ...(useQemu ? ['-Q'] : []),
      '-i', AFL_SEEDS, '-o', AFL_OUTPUT,
      '-m', '512', '-t', '1000',
      '--', binaryPath,
    ], {
      maxBuffer: 50 * 1024 * 1024,
      timeout: (FUZZ_TIMEOUT + 30) * 1000,
      env: { AFL_SKIP_CPUFREQ: '1', AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES: '1' },
    });

    // Parse results
    let stats: Partial<AFLStats> = {};
    const statsPath = `${AFL_OUTPUT}/default/fuzzer_stats`;
    if (!existsSync(statsPath)) {
      // afl-fuzz wrote no fuzzer_stats: it never started fuzzing. Before, the
      // output dir was a fixed /tmp path, so this read the previous scan's run.
      return {
        scanner: 'aflpp',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'afl-fuzz wrote no fuzzer_stats, so the target was NOT fuzzed',
      };
    }
    stats = parseAFLStats(await readFile(statsPath, 'utf-8'));

    // fuzzer_stats records how many times the target was executed. Zero means
    // no input reached it, so the absence of crashes says nothing.
    if (stats.execsDone === 0) {
      return {
        scanner: 'aflpp',
        success: true,
        skipped: true,
        skipReason: 'analysis_incomplete',
        skipHint: 'afl-fuzz wrote fuzzer_stats with execs_done 0: the target was never executed, so it was NOT fuzzed.',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: JSON.stringify({ execsDone: 0, cyclesDone: stats.cyclesDone }),
      };
    }

    // Check for crashes
    const crashDir = `${AFL_OUTPUT}/default/crashes`;
    let crashFiles: string[] = [];
    if (existsSync(crashDir)) {
      crashFiles = (await readdir(crashDir)).filter(f => f !== 'README.txt' && !f.startsWith('.'));
    }

    // Check for hangs
    const hangDir = `${AFL_OUTPUT}/default/hangs`;
    let hangFiles: string[] = [];
    if (existsSync(hangDir)) {
      hangFiles = (await readdir(hangDir)).filter(f => !f.startsWith('.'));
    }

    // Report crashes
    for (const crash of crashFiles.slice(0, AFLPP_MAX_CRASH_FINDINGS)) {
      let crashInput: string | null = null;
      try {
        const buf = await readFile(`${crashDir}/${crash}`);
        crashInput = buf.toString('hex').slice(0, 200);
      } catch { /* can't read crash file */ }

      findings.push({
        ruleId: 'FUZZ-001',
        severity: 'critical',
        title: `Crash found by fuzzer: ${crash}`,
        description: `AFL++ found a crash-inducing input after ${stats.cyclesDone || 0} cycles ` +
          `(${stats.execsPerSec || 0} execs/sec). ` +
          'Crashes in C/C++ code typically indicate memory safety vulnerabilities ' +
          '(buffer overflow, use-after-free, null pointer dereference). ' +
          'AI-generated C/C++ code is particularly prone to these issues.',
        filePath: target.path.replace(`${SCAN_TARGET}/`, ''),
        lineNumber: null,
        columnNumber: null,
        codeSnippet: crashInput ? `Crash input (hex): ${crashInput}` : null,
        cweId: 'CWE-120',
        owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
        fixAvailable: true,
        fixDescription: 'Reproduce the crash with the provided input and fix the memory safety issue. ' +
          'Consider using AddressSanitizer (ASAN) to get detailed crash information.',
        metadata: {
          crashFile: crash,
          cyclesDone: stats.cyclesDone,
          execsPerSec: stats.execsPerSec,
          mode: useQemu ? 'QEMU' : 'instrumented',
        },
      });
    }

    // Report hangs
    if (hangFiles.length > 0) {
      findings.push({
        ruleId: 'FUZZ-001',
        severity: 'high',
        title: `${hangFiles.length} hang(s) found by fuzzer`,
        description: `AFL++ found ${hangFiles.length} input(s) that cause the program to hang. ` +
          'Hangs can indicate infinite loops, deadlocks, or algorithmic complexity attacks (ReDoS-style). ' +
          `Fuzzing ran for ${FUZZ_TIMEOUT}s with ${stats.totalPaths || 0} unique paths discovered.`,
        filePath: target.path.replace(`${SCAN_TARGET}/`, ''),
        lineNumber: null,
        columnNumber: null,
        codeSnippet: null,
        cweId: 'CWE-835',
        owaspCategory: null,
        fixAvailable: true,
        fixDescription: 'Reproduce the hang with the provided input files and fix the infinite loop or excessive computation.',
        metadata: { hangCount: hangFiles.length, totalPaths: stats.totalPaths },
      });
    }

    // If no crashes/hangs, report summary
    if (crashFiles.length === 0 && hangFiles.length === 0 && (stats.cyclesDone || 0) > 0) {
      logger.info('AFL++ completed with no crashes or hangs');
    }

    logger.info({
      crashes: crashFiles.length,
      hangs: hangFiles.length,
      cyclesDone: stats.cyclesDone,
      totalPaths: stats.totalPaths,
      execsPerSec: stats.execsPerSec,
      findingsCount: findings.length,
    }, 'AFL++ scan completed');

    return {
      scanner: 'aflpp',
      success: true,
      findings,
      duration: Date.now() - startTime,
      rawOutput: JSON.stringify({
        crashes: crashFiles.length,
        hangs: hangFiles.length,
        cyclesDone: stats.cyclesDone,
        totalPaths: stats.totalPaths,
        execsPerSec: stats.execsPerSec,
        stabilityPct: stats.stabilityPct,
        mode: useQemu ? 'QEMU' : 'instrumented',
      }),
      evidence: {
        leftOut: leftOutList(
          leftOutByCap({
            rule: 'aflpp.result-cap',
            what: `Crashes past the first ${AFLPP_MAX_CRASH_FINDINGS}: afl-fuzz saved ${crashFiles.length} crashing input(s), the first ${AFLPP_MAX_CRASH_FINDINGS} became findings.`,
            why: 'Bounds the findings one fuzz run adds to a scan.',
            source: `the adapter: AFLPP_MAX_CRASH_FINDINGS (${AFLPP_MAX_CRASH_FINDINGS}) in backend/src/services/scanners/aflpp.ts`,
          }, crashFiles.length, Math.min(crashFiles.length, AFLPP_MAX_CRASH_FINDINGS), 'crashes'),
          target.type === 'makefile' || !binaryPath.includes('build-afl')
            ? (deeperExecutables === null
              ? leftOutUncounted({
                  rule: 'aflpp.binary-search-depth',
                  what: `Executables the build left deeper than ${AFLPP_BINARY_SEARCH_DEPTH} directory levels are not considered as the fuzz target. Not counted: the binary search did not report them.`,
                  why: 'The binary to fuzz is looked for where a Makefile usually puts it.',
                  source: `the adapter: \`find -maxdepth ${AFLPP_BINARY_SEARCH_DEPTH}\` for the built binary`,
                }, 'files')
              : leftOutCounted({
                  rule: 'aflpp.binary-search-depth',
                  what: `Executables the build left deeper than ${AFLPP_BINARY_SEARCH_DEPTH} directory levels are not considered as the fuzz target; one binary is fuzzed per scan.`,
                  why: 'The binary to fuzz is looked for where a Makefile usually puts it.',
                  source: `the adapter: \`find -maxdepth ${AFLPP_BINARY_SEARCH_DEPTH}\` for the built binary`,
                }, deeperExecutables, 'files'))
            : null,
        ),
        checksPerformed: [
          'Coverage-guided fuzz testing (AFL++)',
          'Crash detection (memory safety violations)',
          'Hang detection (infinite loops, deadlocks)',
          'Input corpus generation',
        ],
        scanScope: `Fuzz testing of ${binaryPath.replace(`${SCAN_TARGET}/`, '')}, ${stats.totalPaths || 0} unique paths, ${FUZZ_TIMEOUT}s runtime`,
        filesAnalyzed: 1,
        rulesEvaluated: stats.totalPaths || 0,
        configuration: `Mode: ${useQemu ? 'QEMU' : 'instrumented'}, Timeout: ${FUZZ_TIMEOUT}s, Memory limit: 512MB`,
      },
    };
  } catch (error) {
    logger.error({ error }, 'AFL++ scan failed');
    return {
      scanner: 'aflpp',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
