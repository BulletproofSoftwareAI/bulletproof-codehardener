import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import { cweToOwasp } from './cwe-owasp-map.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity } from '../../types/index.js';
import { SCANNER_EXEC_TIMEOUT_HEAVY_MS } from './exec-timeouts.js';
import { execArgvTolerant, type ArgvExecError } from './argv-exec.js';
import { enumerateScanTargetFiles } from './scan-target-files.js';
import { hasDirSegmentIn } from './tracked-files.js';
import { leftOutCounted, leftOutFiles, leftOutList, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

const logger = createLogger('scanner-gosec');

const SCAN_TARGET = '/scan-target';
/** The directories gosec is told to leave out (`-exclude-dir`): Go files there are not analysed. */
const GOSEC_EXCLUDED_DIRS: ReadonlySet<string> = new Set(['vendor', 'testdata']);
/**
 * An issue a `#nosec` comment suppresses. gosec reports it with `nosec: true` (the shipped config's
 * `show-ignored`), and the adapter stores it as a dismissed finding, marked with this rule, instead of
 * dropping it (`if (issue.nosec) continue;`, until 0.2.2) or leaving it open.
 *
 * Measured 2026-11-15, gosec 2.29.0 in the scanner image, with the adapter's arguments, on a file with
 * five `os.Chmod(..., 0777)` lines (G302 and the audit rule G104 on each):
 *  - shipped config until 0.2.2 (`nosec: false`, `nosec-tag: gosec:ignore`): 10 issues, all `nosec: false`,
 *    no suppressions, for `// #nosec G302 -- reviewed`, for `// gosec:ignore G302` and for a bare
 *    `// #nosec` on the line above alike. The same with only the `nosec: false` key.
 *  - shipped config now (`audit`, `show-ignored`): the G302 of the `// #nosec G302 -- reviewed` line is
 *    `nosec: true` with `suppressions: [{kind: "inSource", justification: "reviewed"}]`, the G104 of the
 *    same line stays open (the comment names G302 only), and a bare `// #nosec` on the line above marks
 *    both issues of its line. `// gosec:ignore` and `//nolint:gosec` suppress nothing.
 */
const NOSEC_ISSUE = {
  rule: 'gosec.nosec',
  why: 'a `#nosec` comment in the source suppresses this issue',
  source: 'gosec\'s own default: `#nosec` comments are honoured; the shipped scanner-configs/gosec-config.json (`show-ignored`) makes gosec report such an issue with `nosec: true`',
};

/** The comment's own justification (`// #nosec G302 -- reviewed`), for the dismissal reason: one line, bounded. */
function nosecWhy(suppressions: unknown): string {
  const said = Array.isArray(suppressions)
    ? suppressions.map((s) => (s && typeof s === 'object' && typeof (s as { justification?: unknown }).justification === 'string' ? (s as { justification: string }).justification : ''))
      .map((t) => t.replace(/\s+/g, ' ').trim()).filter(Boolean)
    : [];
  return said.length > 0 ? `${NOSEC_ISSUE.why}; the comment says: "${said.join('; ').slice(0, 200)}"` : `${NOSEC_ISSUE.why}; the comment gives no justification`;
}

/** gosec's report on stdout is bounded. */
const GOSEC_MAX_BUFFER = 50 * 1024 * 1024;

interface GosecResult {
  Issues: Array<{
    severity: string;
    confidence: string;
    cwe: { id: string; url: string };
    rule_id: string;
    details: string;
    file: string;
    code: string;
    line: string;
    column: string;
    nosec: boolean;
    suppressions?: Array<{ kind: string; justification: string }>;
  }>;
  Stats: {
    files: number;
    lines: number;
    nosec: number;
    found: number;
  };
  /**
   * Package-load and type-check errors, keyed by file. gosec still runs its AST
   * rules on such a package, but it cannot build SSA for it, so every SSA-based
   * rule (the G7xx taint rules) is silently skipped there. The JSON key really
   * does contain a space.
   */
  'Golang errors'?: Record<string, Array<{ line: number; column: number; error: string }>>;
}

/**
 * Summarise gosec's "Golang errors": how many files and errors it reported.
 * Exported for the adapter test.
 */
export function gosecLoadErrors(result: Partial<GosecResult>): { files: number; errors: number; first: string | null } {
  const byFile = result['Golang errors'];
  if (!byFile || typeof byFile !== 'object') return { files: 0, errors: 0, first: null };
  let files = 0;
  let errors = 0;
  let first: string | null = null;
  for (const [file, list] of Object.entries(byFile)) {
    const n = Array.isArray(list) ? list.length : 0;
    if (n === 0) continue;
    files++;
    errors += n;
    if (first === null) first = `${file.replace('/scan-target/', '')}: ${String(list[0]?.error ?? '').slice(0, 300)}`;
  }
  return { files, errors, first };
}

function mapSeverity(gosecSeverity: string): Severity {
  const map: Record<string, Severity> = {
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
  };
  return map[gosecSeverity.toUpperCase()] || 'info';
}

export async function runGosec(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    // Gate: is there Go source gosec would analyse? From the one file walk, at
    // any depth (the old `find -maxdepth 4` missed deeper packages), leaving out
    // what gosec itself leaves out.
    const listing = await enumerateScanTargetFiles(SCAN_TARGET);
    if (listing.status === 'failed') {
      return {
        scanner: 'gosec',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: 'The file walk of the scan target failed, so whether this project has Go source is unknown. gosec was NOT run.',
      };
    }
    const rel = (p: string) => p.replace(`${SCAN_TARGET}/`, '');
    const goFiles = listing.paths.filter((p) => p.endsWith('.go') && !hasDirSegmentIn(rel(p), GOSEC_EXCLUDED_DIRS));
    const goMods = listing.paths.filter((p) => p.endsWith('/go.mod')).map(rel);
    // A truncated walk that shows no Go file proves nothing: gosec then decides.
    if (goFiles.length === 0 && listing.status === 'ok') {
      const excludedGo = listing.paths.filter((p) => p.endsWith('.go')).length;
      return {
        scanner: 'gosec',
        success: true,
        skipped: true,
        skipReason: 'no_matching_files',
        skipHint: excludedGo > 0
          ? `The only .go files (${excludedGo}) are under vendor/ and testdata/, which gosec does not analyse — there is no Go source of this project to scan`
          : goMods.length > 0
            ? `Found ${goMods.slice(0, 3).join(', ')} but no .go source file — gosec analyses Go source, and a module file alone has none`
            : 'No .go files found — Gosec requires a Go project',
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No Go files found in project',
      };
    }

    // Run Gosec on Go files. No `-quiet`: with it gosec prints NOTHING when it
    // finds no issue (measured, gosec 2.29.0: exit 0, 0 bytes), so a clean Go
    // project was an empty frame and a `vacuous_success` gap on every scan.
    // Without it the JSON report always carries `Stats` (files and lines read).
    //
    // The heavy bound: gosec type-checks every package together with its
    // dependencies, which `go` downloads into a cache that is empty at the
    // start of every scan (measured: 296 s and 1.6 GB for a 15-line main.go
    // whose go.mod requires Caddy; under 1 s once cached).
    const configArgs = existsSync('/configs/gosec-config.json') ? ['-conf=/configs/gosec-config.json'] : [];
    let stdout: string;
    let stderr: string;
    try {
      ({ stdout, stderr } = await execArgvTolerant('gosec', 'gosec',
        ['-fmt=json', ...configArgs, '-severity=low', '-confidence=low', '-tests', '-track-suppressions', '-exclude-dir=vendor', '-exclude-dir=testdata', `${SCAN_TARGET}/...`],
        { maxBuffer: GOSEC_MAX_BUFFER, timeout: SCANNER_EXEC_TIMEOUT_HEAVY_MS },
      ));
    } catch (error) {
      const e = error as ArgvExecError;
      if (e.killed !== true && !e.signal) throw error;
      // Three different stops, each named for what it was. Only the runner's
      // own time bound sets `killed` without the buffer code; a signal with
      // `killed` unset came from somewhere else (a crash, the kernel).
      if (e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
        return {
          scanner: 'gosec',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: `gosec printed more than ${GOSEC_MAX_BUFFER / (1024 * 1024)} MB and was stopped, so its report is cut short and the Go code was NOT analysed.`,
        };
      }
      if (e.killed !== true) {
        return {
          scanner: 'gosec',
          success: false,
          findings: [],
          duration: Date.now() - startTime,
          error: `gosec was killed by signal ${e.signal} before it finished (not by the scanner's time bound), so the Go code was NOT analysed.`
            + (e.signal === 'SIGKILL' ? ' SIGKILL from outside usually means the scanner ran out of memory: gosec type-checks every package together with its dependencies.' : ' That is a crash of gosec itself.'),
        };
      }
      return {
        scanner: 'gosec',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `gosec did not finish within ${SCANNER_EXEC_TIMEOUT_HEAVY_MS / 1000} s and was stopped, so the Go code was NOT analysed. `
          + 'gosec type-checks each package with its dependencies and downloads those dependencies first, into a cache that is empty at the start of every scan'
          + (goMods.length ? ` (module file(s): ${goMods.slice(0, 3).join(', ')})` : '')
          + '. A module with many or large dependencies, or a slow connection to the Go module proxy, can exceed the bound.',
      };
    }

    // gosec always prints its report in JSON mode. Nothing on stdout means it
    // did not analyse anything: failed, with what it said on stderr.
    if (!stdout.trim()) {
      const said = scrubDiagnostic((stderr || '').trim().split('\n').filter(Boolean).slice(-3).join(' | '), 400);
      return {
        scanner: 'gosec',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        error: `gosec printed no report, so the Go code was NOT analysed. gosec said: ${said || '(nothing)'}`,
      };
    }

    // The report must be gosec's JSON object. Anything else (a panic trace, a
    // report cut short) is a failed scanner that quotes what gosec printed.
    let gosecResult: Partial<GosecResult>;
    try {
      const parsed: unknown = JSON.parse(stdout);
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
      gosecResult = parsed as Partial<GosecResult>;
    } catch {
      const said = scrubDiagnostic((stderr || '').trim().split('\n').filter(Boolean).slice(-2).join(' | '), 300);
      return {
        scanner: 'gosec',
        success: false,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: stdout.slice(0, 2000),
        error: `gosec's output is not a JSON report, so the Go code was NOT analysed. It begins: ${scrubDiagnostic(stdout.trim(), 200)}`
          + (said ? ` | gosec said: ${said}` : ''),
      };
    }

    const nosecFiles: string[] = [];
    {
      const result = gosecResult;

      for (const issue of Array.isArray(result.Issues) ? result.Issues : []) {
        const cweId = issue.cwe ? `CWE-${issue.cwe.id}` : null;
        const finding: NormalizedFinding = {
          ruleId: issue.rule_id,
          severity: mapSeverity(issue.severity),
          title: `Go Security Issue: ${issue.details.slice(0, 80)}`,
          description: issue.details,
          filePath: issue.file.replace('/scan-target/', ''),
          lineNumber: parseInt(issue.line) || null,
          columnNumber: parseInt(issue.column) || null,
          codeSnippet: issue.code,
          cweId,
          owaspCategory: cweToOwasp(cweId) || 'A03:2021-Injection',
          fixAvailable: true,
          fixDescription: issue.cwe
            ? `Address the security issue. Reference: ${issue.cwe.url}`
            : 'Review and fix the security concern in this Go code.',
          metadata: {
            confidence: issue.confidence,
            ruleId: issue.rule_id,
            suppressions: issue.suppressions,
          },
        };
        if (issue.nosec) {
          findings.push(withDefaultExclusion(finding, { ...NOSEC_ISSUE, why: nosecWhy(issue.suppressions) }));
          nosecFiles.push(finding.filePath ?? '');
        } else {
          findings.push(finding);
        }
      }
    }

    // Extract audit evidence
    const stats: Partial<GosecResult['Stats']> = gosecResult.Stats && typeof gosecResult.Stats === 'object' ? gosecResult.Stats : {};
    const filesRead = Number(stats.files) > 0 ? Number(stats.files) : 0;
    const listingCut = listing.status !== 'ok';

    // Loud degrade: gosec ran, but could not load or type-check part of the
    // target, so the SSA/taint rules did not run there. Findings it did produce
    // are kept, but the run must never read as complete -- a toolchain/x/tools
    // mismatch (2026-10-29) produced exactly this with no other symptom.
    const loadErrors = gosecLoadErrors(gosecResult);
    const degraded = loadErrors.errors > 0;
    // The report covers no file: never clean, whatever the file listing showed
    // (a listing cut at its limit can show no .go file and gosec still runs).
    const nothingRead = !degraded && filesRead === 0;
    // The report covers fewer than half of the .go files found. Build
    // constraints (another OS, cgo) leave some files out of every run; most of
    // the source left out is not a complete analysis.
    const mostlyUnread = !degraded && !nothingRead && filesRead * 2 < goFiles.length;
    const ofFound = goFiles.length > 0
      ? `${filesRead} of the ${goFiles.length} .go files found${listingCut ? ' (the file listing was cut at its limit, so there may be more)' : ''}`
      : `${filesRead} .go file(s); the file listing was cut at its limit and showed none`;

    if (degraded) {
      logger.warn({ ...loadErrors, findingsCount: findings.length }, 'Gosec could not type-check part of the target');
    } else {
      logger.info({ findingsCount: findings.length }, 'Gosec scan completed');
    }

    return {
      scanner: 'gosec',
      success: true,
      ...(degraded
        ? {
            skipped: true,
            skipReason: 'analysis_incomplete' as const,
            skipHint:
              `gosec reported ${loadErrors.errors} package-load/type-check error(s) in ${loadErrors.files} file(s), `
              + 'so its SSA-based (taint) rules did not run there; the findings shown are incomplete. '
              + `First error: ${loadErrors.first}`,
          }
        : nothingRead
          ? {
              skipped: true,
              skipReason: 'analysis_incomplete' as const,
              skipHint: (goFiles.length > 0
                ? `gosec analysed 0 Go files although ${goFiles.length} .go file(s) are in the project, so the Go code was NOT checked `
                : 'gosec analysed 0 Go files, and the file listing of the project was cut at its limit and showed no .go file, so whether there is Go code is unknown and none was checked ')
                + '(build constraints that leave every file out, or packages gosec could not load).',
            }
          : mostlyUnread
            ? {
                skipped: true,
                skipReason: 'analysis_incomplete' as const,
                skipHint: `gosec analysed ${ofFound}, so most of the Go code was NOT checked; the findings shown are incomplete `
                  + '(build constraints that leave files out, a nested module, or packages gosec could not load).',
              }
            : {}),
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        checksPerformed: [
          'SQL injection detection', 'Command injection detection', 'Hardcoded credentials',
          'Insecure crypto usage', 'Unsafe file permissions', 'Race conditions',
          'Error handling issues', 'Test file security scanning',
        ],
        scanScope: `Go SAST analysis of ${ofFound} (${stats.lines || 0} lines), including test files`,
        filesAnalyzed: filesRead || undefined,
        rulesEvaluated: stats.found || undefined,
        leftOut: leftOutList(
          leftOutFiles({
            rule: 'gosec.exclude-dirs',
            what: 'Go files under vendor/ and testdata/ at any depth are not analysed. The count is of the files under testdata/ in the scan\'s file listing; files under vendor/ are NOT counted: the listing never enters dependency directories, tracked or not'
              + (listingCut ? '; the listing was also cut at its limit' : ''),
            countKind: 'partial',
            why: 'vendored dependencies are third-party code, and testdata/ holds inputs for tests, not program source',
            source: 'the adapter\'s arguments -exclude-dir=vendor -exclude-dir=testdata',
          }, listing.paths.filter((p) => p.endsWith('.go')).map(rel), (f) => hasDirSegmentIn(f, GOSEC_EXCLUDED_DIRS)),
          leftOutCounted({ ...NOSEC_ISSUE, what: 'issues gosec reports with `nosec: true`: reported in this scan\'s dismissed findings, marked with this rule' }, nosecFiles.length, 'findings', nosecFiles),
        ),
        configuration: existsSync('/configs/gosec-config.json')
          ? 'Custom gosec-config.json with suppression tracking'
          : 'Default rules, all severities/confidence, test files included, suppression tracking enabled',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Gosec scan failed');
    return {
      scanner: 'gosec',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
