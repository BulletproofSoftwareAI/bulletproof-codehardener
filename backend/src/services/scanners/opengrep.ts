import { existsSync } from 'fs';
import { readRegularFileSync } from '../../utils/read-regular-file.js';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding, Severity, LeftOutByDefault } from '../../types/index.js';
import { semgrepExcludeArgs, findExcludeArgv } from './scan-exclusions.js';
import { SCANNER_EXEC_TIMEOUT_MS } from './exec-timeouts.js';
import { execArgvTolerant } from './argv-exec.js';
import { analysisIncomplete } from './analysis-incomplete.js';
import { leftOutCounted, leftOutList, withDefaultExclusion } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';
import { BAKED } from './tool-env.js';
import { checkBakedRules, loadedRules, ruleDir } from './sast-rules.js';

const logger = createLogger('scanner-opengrep');

interface SemgrepResult {
  results: Array<{
    check_id: string;
    path: string;
    start: { line: number; col: number };
    end: { line: number; col: number };
    extra: {
      message: string;
      severity: string;
      metadata?: {
        cwe?: string | string[];
        owasp?: string | string[];
        fix?: string;
        references?: string[];
      };
      lines: string;
    };
  }>;
  errors: Array<{ message: string; level?: string; type?: unknown; path?: string }>;
  /**
   * The files semgrep read, and (with `-v`) the ones it skipped and why. Measured 2026-11-15, semgrep
   * 1.183.0 in the scanner image, the same `eval(x)` in a.py of 17 directories, no .semgrepignore in the
   * target: skipped `.venv/a.py`, `build/a.py`, `dist/a.py`, `node_modules/m` (a directory, once),
   * `sub/node_modules/a.py`, `test/a.py`, `tests/a.py`, `vendor/a.py` (reason
   * `semgrepignore_patterns_match`: semgrep's own default ignore list), `reports`
   * (`cli_exclude_flags_match`: the adapter's --exclude=./reports) and a 6 MB src/big.py
   * (`exceeded_size_limit`: --max-target-bytes). Without `-v` the report has `scanned` only.
   */
  paths?: { scanned?: string[]; skipped?: Array<{ path: string; reason: string }> };
}

/** What each skip reason semgrep reports means, and where its rule lives. */
const SKIP_REASONS: Record<string, { rule: string; what: string; why: string; source: (repoIgnore: boolean) => string }> = {
  semgrepignore_patterns_match: {
    rule: 'opengrep.semgrepignore',
    what: 'paths a .semgrepignore pattern matches are not scanned (without a .semgrepignore in the target, semgrep\'s own default list: node_modules/, build/, dist/, vendor/, .venv/, .tox/, test/, tests/, *_test.go, *.min.js, ...); a directory semgrep prunes counts once',
    why: 'dependencies, build output and tests are not the project\'s own production source',
    source: (repoIgnore) => (repoIgnore ? 'the scan target\'s own .semgrepignore' : 'semgrep\'s own default: its built-in .semgrepignore, used when the target has none'),
  },
  cli_exclude_flags_match: {
    rule: 'opengrep.exclude-reports',
    what: 'the top-level reports/ directory is not scanned',
    why: 'it holds reports this product writes into the target, not source',
    source: () => 'the adapter\'s argument --exclude=./reports (scan-exclusions.ts)',
  },
  exceeded_size_limit: {
    rule: 'opengrep.max-target-bytes',
    what: 'files larger than 5,000,000 bytes are not scanned',
    why: 'very large files are mostly generated or minified and slow the scan down',
    source: () => 'the adapter\'s argument --max-target-bytes=5000000',
  },
};

/** `nosemgrep` comments in the files semgrep read: the finding on that line is not reported. */
export function countNosemComments(scanned: readonly string[]): { count: number; files: string[]; unread: number } {
  let count = 0;
  let unread = 0;
  const files: string[] = [];
  for (const abs of scanned) {
    try {
      const read = readRegularFileSync(abs, { maxBytes: 1024 * 1024, followSymlinks: true });
      if (!read.ok) { unread++; continue; }
      const n = (read.content.match(/\bnosem(?:grep)?\b/g) ?? []).length;
      if (n) { count += n; files.push(abs.replace('/scan-target/', '')); }
    } catch {
      unread++;
    }
  }
  return { count, files, unread };
}

/**
 * The files a JavaScript/TypeScript rule's finding can be in: JS/TS source and the templates that embed
 * JavaScript, which are what semgrep's registry's own path-scoped javascript.* rules name.
 *
 * 0.2.2 closure triage (CLOSURE.md, product defect 6): `javascript.lang.security.detect-insecure-websocket`
 * was reported in Markdown. Read from the rule packs this adapter ran then (semgrep.dev /c/p/default, which
 * `--config=auto` resolves to, and p/security-audit, p/owasp-top-ten, p/cwe-top-25, p/r2c-security-audit,
 * p/secrets; fetched 2026-11-29): of the javascript.* and typescript.* rules, that one is
 * `languages: [regex]` with no `paths`, so semgrep runs it on every file; the other nine regex/generic ones
 * carry `paths.include` (`*.ejs`, `*.html`, `*.mustache`, `*.hbs`, `*.pug`, `*.vue`), and every other one is
 * parsed as javascript/typescript, so semgrep runs it on JS/TS files only. A finding of such a rule in any
 * other file is set aside as a default exclusion (stored dismissed, marked, counted).
 */
export const JS_TS_RULE_FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts', 'ejs', 'html', 'htm', 'mustache', 'hbs', 'pug', 'vue', 'svelte',
]);

/** Whether a finding of rule `checkId` in `filePath` is outside the files its language covers. */
export function outsideRuleLanguage(checkId: string, filePath: string): boolean {
  const lang = checkId.split('.')[0];
  if (lang !== 'javascript' && lang !== 'typescript') return false;
  const base = filePath.split('/').pop() ?? '';
  const dot = base.lastIndexOf('.');
  return !(dot > 0 && JS_TS_RULE_FILE_EXTENSIONS.has(base.slice(dot + 1).toLowerCase()));
}

const OUTSIDE_RULE_LANGUAGE = {
  rule: 'opengrep.language-scope',
  why: 'a JavaScript/TypeScript rule matched a file that is not JavaScript, TypeScript or a template embedding it (the rule is a regex that is not scoped to file types)',
  source: 'the adapter (opengrep.ts, JS_TS_RULE_FILE_EXTENSIONS)',
};

/**
 * A Python version-compatibility note, not a security finding: `python.lang.compatibility.python3x.*`
 * says an API is missing before Python 3.x. The registry marks them ERROR, which this adapter maps to
 * high (0.2.2 closure triage, product defect 9: `python37-compatibility-importlib2` reported high in a
 * project that declares `requires-python >=3.12`). Stored at `info`, the tool's severity kept in metadata.
 * Reclassifying is the smaller correct change: it is right whatever the project declares, where dropping the
 * rules by `requires-python` needs that declaration found and parsed for each finding's package.
 */
export function isPythonCompatibilityNote(checkId: string): boolean {
  return checkId.startsWith('python.lang.compatibility.');
}

/** semgrep names a rule read from a directory by its path; without the image's own part it is stable. */
const BAKED_RULE_PREFIX = `${ruleDir(BAKED.sastRules).slice(1).replace(/\//g, '.')}.`;
export function ruleIdOf(checkId: string): string {
  return checkId.startsWith(BAKED_RULE_PREFIX) ? checkId.slice(BAKED_RULE_PREFIX.length) : checkId;
}

/** Rule sets write `cwe` and `owasp` as one string or as a list of them. */
function firstOf(value: string | string[] | undefined): string | null {
  return (Array.isArray(value) ? value[0] : value) || null;
}

function mapSeverity(semgrepSeverity: string): Severity {
  const map: Record<string, Severity> = {
    ERROR: 'high',
    WARNING: 'medium',
    INFO: 'low',
  };
  return map[semgrepSeverity.toUpperCase()] || 'info';
}

export async function runOpengrep(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];
  const outsideLanguage: string[] = [];

  try {
    // Run Opengrep (Semgrep-compatible) with the rules baked into the image: a scan needs no network.
    const baked = checkBakedRules(BAKED.sastRules);
    const configs = [`--config=${ruleDir(BAKED.sastRules)}`];
    const customConfig = existsSync('/configs/semgrep-rules.yml') ? ['--config=/configs/semgrep-rules.yml'] : [];
    // Root-anchored `./reports` — NOT a bare `reports`, which semgrep matches by
    // basename and which would silently drop backend/src/services/reports/ and
    // dashboard/src/app/reports/ from SAST coverage. See scan-exclusions.ts.
    const excludes = semgrepExcludeArgs();
    // Every run gets a fresh home (tool-env.ts), so semgrep never has a cached
    // version-check result and would ask semgrep.dev on every scan (measured: a
    // 117 s wait when that host is unreachable). Metrics are off as well.
    // `-v` (not `--quiet`): the report then lists the paths semgrep skipped and why (`paths.skipped`), and
    // stderr the rules it loaded; by default it leaves out a list of more than 100 entries.
    const { stdout, stderr } = await execArgvTolerant('opengrep', 'semgrep',
      ['scan', ...configs, ...customConfig, ...excludes, '--metrics=off', '--json', '-v', '--max-log-list-entries=10000', '--max-target-bytes=5000000', '--timeout', '300', '--max-memory', '4096', '/scan-target'],
      { maxBuffer: 50 * 1024 * 1024, timeout: SCANNER_EXEC_TIMEOUT_MS, env: { SEMGREP_ENABLE_VERSION_CHECK: '0' } },
    );
    // No report: semgrep stopped before scanning. Measured 2026-11-15, semgrep 1.183.0 with rule packs it
    // could not fetch: exit 2 and nothing on stdout, which this adapter read as a clean scan of every
    // source file.
    if (!stdout.trim()) {
      const said = stderr.split('\n').map((l) => l.trim()).filter(Boolean).slice(-2).join(' | ').slice(0, 300);
      throw new Error(`semgrep wrote no report, so the source was NOT scanned${said ? `: ${said}` : ''}`);
    }
    const loaded = loadedRules(stderr, BAKED_RULE_PREFIX);
    if (!loaded) throw new Error('semgrep did not list the rules it loaded, so it is not known whether the source was scanned with all of them');
    if (loaded.baked < baked.rules) {
      throw new Error(`semgrep loaded ${loaded.baked} of the ${baked.rules} rules in the image, so the source was NOT scanned with all of them`);
    }

    if (stdout.trim()) {
      const result: SemgrepResult = JSON.parse(stdout);

      for (const finding of result.results) {
        const ruleId = ruleIdOf(finding.check_id);
        const toolSeverity = mapSeverity(finding.extra.severity);
        const compatibilityNote = isPythonCompatibilityNote(ruleId);

        const normalized: NormalizedFinding = {
          ruleId,
          severity: compatibilityNote ? 'info' : toolSeverity,
          title: ruleId.split('.').pop() || ruleId,
          description: finding.extra.message,
          filePath: finding.path,
          lineNumber: finding.start.line,
          columnNumber: finding.start.col,
          codeSnippet: finding.extra.lines,
          cweId: firstOf(finding.extra.metadata?.cwe),
          owaspCategory: firstOf(finding.extra.metadata?.owasp),
          fixAvailable: !!finding.extra.metadata?.fix,
          fixDescription: finding.extra.metadata?.fix || null,
          metadata: {
            endLine: finding.end.line,
            endCol: finding.end.col,
            references: finding.extra.metadata?.references,
            ...(compatibilityNote ? { originalSeverity: toolSeverity, severityReason: 'a Python version-compatibility note, not a security finding' } : {}),
          },
        };
        if (outsideRuleLanguage(ruleId, finding.path)) {
          findings.push(withDefaultExclusion(normalized, OUTSIDE_RULE_LANGUAGE));
          outsideLanguage.push(String(finding.path).replace('/scan-target/', ''));
        } else {
          findings.push(normalized);
        }
      }
    }

    // Extract audit evidence
    const parsedResult: SemgrepResult | null = stdout.trim() ? JSON.parse(stdout) : null;
    const skippedPaths = Array.isArray(parsedResult?.paths?.skipped) ? parsedResult!.paths!.skipped! : [];
    const scannedPaths = Array.isArray(parsedResult?.paths?.scanned) ? parsedResult!.paths!.scanned! : null;
    const repoIgnore = existsSync('/scan-target/.semgrepignore');
    const byReason = new Map<string, string[]>();
    for (const sk of skippedPaths) {
      if (!sk || typeof sk.reason !== 'string') continue;
      byReason.set(sk.reason, [...(byReason.get(sk.reason) ?? []), String(sk.path ?? '').replace('/scan-target/', '')]);
    }
    const leftOut: Array<LeftOutByDefault | null> = Object.entries(SKIP_REASONS).map(([reason, r]) => leftOutCounted({
      rule: r.rule, what: r.what, why: r.why, source: r.source(repoIgnore),
    }, byReason.get(reason)?.length ?? 0, 'paths', byReason.get(reason) ?? []));
    leftOut.push(leftOutCounted({
      ...OUTSIDE_RULE_LANGUAGE,
      what: 'findings of javascript.* and typescript.* rules in files that are not JavaScript, TypeScript or a template embedding it: reported in this scan\'s dismissed findings, marked with this rule',
    }, outsideLanguage.length, 'findings', outsideLanguage));
    for (const [reason, paths] of byReason) {
      if (SKIP_REASONS[reason]) continue;
      leftOut.push(leftOutCounted({
        rule: `opengrep.skipped-${reason.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`,
        what: `paths semgrep skipped with the reason "${reason.slice(0, 80)}"`,
        why: 'semgrep\'s own reason, as it reported it',
        source: 'semgrep\'s own default',
      }, paths.length, 'paths', paths));
    }
    if (scannedPaths) {
      const nosem = countNosemComments(scannedPaths);
      leftOut.push(leftOutCounted({
        rule: 'opengrep.nosemgrep',
        what: 'findings on lines with a `nosemgrep` comment are not reported; the count is of the comments in the files semgrep read'
          + (nosem.unread ? ` (${nosem.unread} file(s) over 1 MB or unreadable were not searched, so it is a lower bound)` : ''),
        countKind: nosem.unread ? 'lower-bound' : undefined,
        why: 'the repository\'s author marked the line as accepted',
        source: 'semgrep\'s own default: `nosemgrep` comments are honoured (switched off only with --disable-nosem)',
      }, nosem.count, 'comments', nosem.files));
    }
    // semgrep's own errors: an error-level one (a rule that failed, a file it could not parse) means
    // part of the input was not analysed.
    const errorLevel = (parsedResult?.errors ?? []).filter((e) => e && e.level === 'error');
    const incomplete = analysisIncomplete('semgrep', errorLevel.length, 'error(s)',
      errorLevel[0] ? `${errorLevel[0].path ? `${String(errorLevel[0].path).replace('/scan-target/', '')}: ` : ''}${String(errorLevel[0].message ?? '').split('\n')[0]}` : null);
    const filesWithFindings = new Set(parsedResult?.results?.map(r => r.path) || []);

    // Count total source files that semgrep would have scanned (not just files with findings)
    let totalFilesScanned = filesWithFindings.size;
    try {
      const exts = ['py', 'js', 'jsx', 'ts', 'tsx', 'go', 'java', 'rb', 'php', 'rs', 'c', 'cpp', 'cs', 'kt', 'scala', 'sh'];
      const { stdout: fileList } = await execArgvTolerant('opengrep', 'find',
        ['/scan-target', '-type', 'f', '(', ...exts.flatMap((e, i) => (i ? ['-o', '-name', `*.${e}`] : ['-name', `*.${e}`])), ')',
          '-not', '-path', '*/node_modules/*', '-not', '-path', '*/.git/*', '-not', '-path', '*/.venv/*', '-not', '-path', '*/vendor/*', ...findExcludeArgv()],
        { timeout: 10000, maxBuffer: 64 * 1024 * 1024 },
      );
      // `| wc -l`: the number of lines find printed.
      const count = fileList.split('\n').length - 1;
      if (count > totalFilesScanned) totalFilesScanned = count;
    } catch { /* use findings-based count as fallback */ }

    logger.info({ findingsCount: findings.length, totalFilesScanned }, 'Opengrep scan completed');

    return {
      scanner: 'opengrep',
      success: true,
      ...incomplete,
      findings,
      duration: Date.now() - startTime,
      rawOutput: stdout,
      evidence: {
        // The files semgrep reported it read; the file-count estimate only when it did not say.
        filesAnalyzed: (scannedPaths ? scannedPaths.length : totalFilesScanned) || undefined,
        // The rules semgrep says it loaded, custom ones included, never a count from the findings.
        rulesEvaluated: loaded.total,
        checksPerformed: [
          'OWASP Top 10 patterns', 'Injection patterns', 'XSS patterns', 'Insecure crypto usage',
        ],
        scanScope: 'Multi-language SAST (C#, Go, Java, JavaScript/TypeScript, Kotlin, Objective-C, Python, Scala, Swift) with the rules baked into the image',
        configuration: `${existsSync('/configs/semgrep-rules.yml') ? 'Custom semgrep-rules.yml + ' : ''}GitLab sast-rules ${baked.version}, ${baked.rules} rules shipped in the image, not updated at scan time`,
        leftOut: leftOutList(...leftOut),
      },
    };
  } catch (error) {
    logger.error({ error }, 'Opengrep scan failed');
    return {
      scanner: 'opengrep',
      success: false,
      findings: [],
      duration: Date.now() - startTime,
      error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error'),
    };
  }
}
