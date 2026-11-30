import { existsSync } from 'fs';
import { createLogger } from '../../utils/logger.js';
import type { ScanJobData } from '../queue/scan.queue.js';
import type { ScannerResult, NormalizedFinding } from '../../types/index.js';
import { execShell, type ShellExecOptions } from './argv-exec.js';
import { repoCodeGate } from './repo-code.js';
import { leftOutByCap, leftOutCounted, leftOutList } from './left-out.js';
import { scrubDiagnostic } from './scrub-diagnostic.js';

// Intentional use of exec(): All command strings are constant literals with no user input.
// This is the standard pattern used by all 48 existing scanners in this codebase.
/** The shell, for this GATED adapter's repository-code steps (the chokepoint refuses it without the opt-in). */
const execAsync = (command: string, options?: ShellExecOptions) => execShell('knip', command, options);
const logger = createLogger('scanner-knip');

const SCAN_TARGET = '/scan-target';

/** One named item in a knip 5/6 issue row (`{"name":"left-pad"}`, plus line/col for code). */
interface KnipItem {
  name?: string;
  line?: number;
  col?: number;
}

/**
 * knip 5/6 `--reporter json` writes one row PER FILE, with a list per issue
 * type (`files`, `dependencies`, `exports`, ...), and no `symbol`/`type` fields
 * (checked against knip 6.16.0's own JSON reporter and its output). The flat
 * `{file, symbol, type}` shape is kept for older output.
 */
interface KnipIssue {
  file: string;
  symbol?: string;
  type?: string;
  files?: KnipItem[];
  dependencies?: KnipItem[];
  devDependencies?: KnipItem[];
  unlisted?: KnipItem[];
  exports?: KnipItem[];
  types?: KnipItem[];
}

interface KnipReport {
  files: string[];
  issues: KnipIssue[];
  dependencies?: string[];
  devDependencies?: string[];
  unlisted?: string[];
  unresolved?: string[];
}

/** npx could not reach the registry to fetch knip (the image does not ship it). */
export const NPX_OFFLINE = /EAI_AGAIN|ENOTFOUND|ECONNREFUSED|ETIMEDOUT|ENETUNREACH|getaddrinfo/;

/**
 * The result for a knip run that produced no JSON report: a loud gap when npx
 * could not fetch knip offline, an error otherwise. Never a clean result.
 * Exported for the adapter test.
 */
export function knipDidNotRun(stdout: string, stderr: string, duration: number): ScannerResult {
  const tail = scrubDiagnostic((stderr || stdout).trim().split('\n').filter(Boolean).slice(-3).join(' | '), 400);
  if (NPX_OFFLINE.test(stderr) || NPX_OFFLINE.test(stdout)) {
    return {
      scanner: 'knip', success: true, skipped: true, skipReason: 'tool_unavailable_offline',
      skipHint: 'knip is fetched with `npx --yes` at scan time and the registry was unreachable, '
        + `so dead-code analysis did NOT run. npx said: ${tail}`,
      findings: [], duration, rawOutput: stdout.slice(0, 2000),
    };
  }
  return {
    scanner: 'knip', success: false, findings: [], duration, rawOutput: stdout.slice(0, 2000),
    error: `knip produced no JSON report, so it did not run. Output: ${tail || '(none)'}`,
  };
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== '';

/**
 * The caps on what becomes a finding: the top-level lists of the older report
 * (unused files, unused and unlisted dependencies), the issue rows read (a row
 * is read while fewer than `issueItems` findings came from rows), and the items
 * of one type in one row.
 */
export const KNIP_CAPS = { files: 50, dependencies: 30, unlisted: 30, issueItems: 50, perRowList: 50 } as const;

/** The named items of one issue type in a knip row; entries without a name are not issues. */
function namedItems(list: unknown, cap: number = KNIP_CAPS.perRowList): Array<KnipItem & { name: string }> {
  if (!Array.isArray(list)) return [];
  return list
    .filter((i): i is KnipItem & { name: string } => !!i && typeof i === 'object' && nonEmpty((i as KnipItem).name))
    .slice(0, cap);
}

/**
 * The issue types a knip 6.16 row lists that no finding is made from (measured:
 * every row of `knip --reporter json` carries these lists, most often empty).
 */
export const KNIP_UNREPORTED_TYPES = ['unresolved', 'binaries', 'duplicates', 'enumMembers', 'namespaceMembers', 'optionalPeerDependencies', 'catalog'] as const;

/** How many entries the report's rows list under KNIP_UNREPORTED_TYPES, and of which types. Exported for the adapter test. */
export function knipUnreported(report: KnipReport): { count: number; types: string[] } {
  let count = 0;
  const types = new Set<string>();
  for (const issue of (report.issues || [])) {
    if (!issue || typeof issue !== 'object' || !nonEmpty(issue.file)) continue;
    for (const t of KNIP_UNREPORTED_TYPES) {
      const list = (issue as unknown as Record<string, unknown>)[t];
      if (Array.isArray(list) && list.length > 0) { count += list.length; types.add(t); }
    }
  }
  return { count, types: [...types] };
}

/** Every issue the report lists that the loops below turn into a finding, with no cap. Exported for the adapter test. */
export function knipReportedCount(report: KnipReport): number {
  let n = (report.files || []).length + (report.dependencies || []).length + (report.unlisted || []).length;
  for (const issue of (report.issues || [])) {
    if (!issue || typeof issue !== 'object' || !nonEmpty(issue.file)) continue;
    if (nonEmpty(issue.symbol) && nonEmpty(issue.type)) { n++; continue; }
    for (const list of [issue.files, issue.dependencies, issue.devDependencies, issue.unlisted, issue.exports, issue.types]) {
      n += namedItems(list, Infinity).length;
    }
  }
  return n;
}

export async function runKnip(_jobData: ScanJobData): Promise<ScannerResult> {
  const startTime = Date.now();
  const findings: NormalizedFinding[] = [];

  try {
    if (!existsSync(`${SCAN_TARGET}/package.json`)) {
      return {
        scanner: 'knip',
        success: true,
        skipped: true,
        findings: [],
        duration: Date.now() - startTime,
        rawOutput: 'No package.json found — not a JS/TS project',
        skipReason: 'no_matching_files',
        skipHint: 'No package.json found — Knip requires a Node.js project',
      };
    }

    // This step runs code from the scanned repository: only with the operator opt-in.
    const notOptedIn = repoCodeGate('knip', startTime);
    if (notOptedIn) return notOptedIn;

    await execAsync(`cd ${SCAN_TARGET} && npm install 2>/dev/null`, {
      maxBuffer: 100 * 1024 * 1024, timeout: 120000,
    }).catch(() => {});

    const { stdout, stderr } = await execAsync(
      `cd ${SCAN_TARGET} && npx --yes knip --reporter json || true`,
      { maxBuffer: 50 * 1024 * 1024, timeout: 120000 }
    );

    // knip did not produce a report, so it did not run. That used to return
    // success with 0 findings and `rawOutput: 'No output'` (which also hid it
    // from the non-vacuity gate): a silent clean.
    let report: KnipReport | null = null;
    try { report = stdout.trim() ? JSON.parse(stdout.trim()) : null; } catch { report = null; }
    if (!report) {
      return knipDidNotRun(stdout, stderr ?? '', Date.now() - startTime);
    }

    for (const file of (report.files || []).slice(0, KNIP_CAPS.files)) {
      const cleanPath = file.replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
      findings.push({
        ruleId: 'KNIP-UNUSED-FILE', severity: 'medium',
        title: `Unused file: ${cleanPath}`,
        description: `This file is not imported or referenced by any other file. Dead code increases maintenance burden and attack surface.`,
        filePath: cleanPath, lineNumber: null, columnNumber: null, codeSnippet: null,
        cweId: null, owaspCategory: null, fixAvailable: true,
        fixDescription: 'Remove the unused file or add an import/reference to it.',
        metadata: { type: 'unused-file' },
      });
    }

    for (const dep of (report.dependencies || []).slice(0, KNIP_CAPS.dependencies)) {
      findings.push({
        ruleId: 'KNIP-UNUSED-DEP', severity: 'medium',
        title: `Unused dependency: ${dep}`,
        description: `"${dep}" is listed in dependencies but not imported. Unused dependencies bloat the bundle and increase supply chain risk.`,
        filePath: 'package.json', lineNumber: null, columnNumber: null, codeSnippet: null,
        cweId: 'CWE-1104', owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
        fixAvailable: true, fixDescription: `Remove "${dep}" from package.json dependencies.`,
        metadata: { type: 'unused-dependency', package: dep },
      });
    }

    for (const dep of (report.unlisted || []).slice(0, KNIP_CAPS.unlisted)) {
      findings.push({
        ruleId: 'KNIP-UNLISTED-DEP', severity: 'high',
        title: `Unlisted dependency: ${dep}`,
        description: `"${dep}" is imported in code but not listed in package.json. This causes install failures and indicates phantom dependencies.`,
        filePath: 'package.json', lineNumber: null, columnNumber: null, codeSnippet: null,
        cweId: 'CWE-1104', owaspCategory: null, fixAvailable: true,
        fixDescription: `Add "${dep}" to package.json dependencies.`,
        metadata: { type: 'unlisted-dependency', package: dep },
      });
    }

    // A row is a finding only for an issue knip actually listed in it. Every
    // knip 5/6 row used to become "Unused export in <file>. Type: undefined",
    // whatever the row held (an unused file, an unused dependency, ...).
    let issueFindings = 0;
    for (const issue of (report.issues || [])) {
      if (issueFindings >= KNIP_CAPS.issueItems) break;
      if (!issue || typeof issue !== 'object' || !nonEmpty(issue.file)) continue;
      const cleanPath = issue.file.replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');

      if (nonEmpty(issue.symbol) && nonEmpty(issue.type)) {
        findings.push({
          ruleId: 'KNIP-UNUSED-EXPORT', severity: 'low',
          title: `Unused export: ${issue.symbol} in ${cleanPath}`,
          description: `The export "${issue.symbol}" in ${cleanPath} is not imported anywhere. Type: ${issue.type}.`,
          filePath: cleanPath, lineNumber: null, columnNumber: null, codeSnippet: null,
          cweId: null, owaspCategory: null, fixAvailable: true,
          fixDescription: 'Remove the unused export or add a consumer.',
          metadata: { type: issue.type, symbol: issue.symbol },
        });
        issueFindings++;
        continue;
      }

      for (const item of namedItems(issue.files)) {
        const p = item.name.replace(`${SCAN_TARGET}/`, '').replace(/^\//, '');
        findings.push({
          ruleId: 'KNIP-UNUSED-FILE', severity: 'medium',
          title: `Unused file: ${p}`,
          description: `This file is not imported or referenced by any other file. Dead code increases maintenance burden and attack surface.`,
          filePath: p, lineNumber: null, columnNumber: null, codeSnippet: null,
          cweId: null, owaspCategory: null, fixAvailable: true,
          fixDescription: 'Remove the unused file or add an import/reference to it.',
          metadata: { type: 'unused-file' },
        });
        issueFindings++;
      }
      for (const kind of ['dependencies', 'devDependencies'] as const) {
        for (const item of namedItems(issue[kind])) {
          findings.push({
            ruleId: 'KNIP-UNUSED-DEP', severity: 'medium',
            title: `Unused dependency: ${item.name}`,
            description: `"${item.name}" is listed in ${kind} but not imported. Unused dependencies bloat the bundle and increase supply chain risk.`,
            filePath: cleanPath, lineNumber: item.line ?? null, columnNumber: item.col ?? null, codeSnippet: null,
            cweId: 'CWE-1104', owaspCategory: 'A06:2021-Vulnerable and Outdated Components',
            fixAvailable: true, fixDescription: `Remove "${item.name}" from ${cleanPath} ${kind}.`,
            metadata: { type: 'unused-dependency', package: item.name, list: kind },
          });
          issueFindings++;
        }
      }
      for (const item of namedItems(issue.unlisted)) {
        findings.push({
          ruleId: 'KNIP-UNLISTED-DEP', severity: 'high',
          title: `Unlisted dependency: ${item.name}`,
          description: `"${item.name}" is imported in ${cleanPath} but not listed in package.json. This causes install failures and indicates phantom dependencies.`,
          filePath: cleanPath, lineNumber: item.line ?? null, columnNumber: item.col ?? null, codeSnippet: null,
          cweId: 'CWE-1104', owaspCategory: null, fixAvailable: true,
          fixDescription: `Add "${item.name}" to package.json dependencies.`,
          metadata: { type: 'unlisted-dependency', package: item.name },
        });
        issueFindings++;
      }
      for (const kind of ['exports', 'types'] as const) {
        for (const item of namedItems(issue[kind])) {
          findings.push({
            ruleId: 'KNIP-UNUSED-EXPORT', severity: 'low',
            title: `Unused export: ${item.name} in ${cleanPath}`,
            description: `The export "${item.name}" in ${cleanPath} is not imported anywhere. Type: ${kind}.`,
            filePath: cleanPath, lineNumber: item.line ?? null, columnNumber: item.col ?? null, codeSnippet: null,
            cweId: null, owaspCategory: null, fixAvailable: true,
            fixDescription: 'Remove the unused export or add a consumer.',
            metadata: { type: kind, symbol: item.name },
          });
          issueFindings++;
        }
      }
    }

    const reported = knipReportedCount(report);
    const unreported = knipUnreported(report);
    logger.info({ findingsCount: findings.length }, 'Knip scan completed');
    return {
      scanner: 'knip', success: true, findings, duration: Date.now() - startTime,
      rawOutput: stdout.slice(0, 5000),
      evidence: {
        leftOut: leftOutList(leftOutByCap({
          rule: 'knip.result-cap',
          what: `knip issues past the caps: knip listed ${reported}, ${findings.length} became findings (at most ${KNIP_CAPS.files} unused files, ${KNIP_CAPS.dependencies} unused and ${KNIP_CAPS.unlisted} unlisted dependencies from the top-level lists, issue rows read until ${KNIP_CAPS.issueItems} findings came from them, and ${KNIP_CAPS.perRowList} items of one type per row).`,
          why: 'Bounds the findings one dead-code check adds to a scan.',
          source: 'the adapter: KNIP_CAPS in backend/src/services/scanners/knip.ts',
        }, reported, findings.length), leftOutCounted({
          rule: 'knip.issue-types-not-reported',
          what: `knip issues of the types no finding is made from (${KNIP_UNREPORTED_TYPES.join(', ')}): knip listed ${unreported.count}${unreported.types.length ? ` (${unreported.types.join(', ')})` : ''}.`,
          why: 'The adapter reports unused files, exports and types, and unused and unlisted dependencies; it has no finding for the other types.',
          source: 'the adapter: the issue types read in backend/src/services/scanners/knip.ts',
        }, unreported.count, 'issues', unreported.types)),
        checksPerformed: ['Unused file detection', 'Unused dependency detection', 'Unlisted dependency detection', 'Unused export detection'],
        scanScope: 'JavaScript/TypeScript project files and dependencies',
      },
    };
  } catch (error) {
    logger.error({ error }, 'Knip scan failed');
    return { scanner: 'knip', success: false, findings: [], duration: Date.now() - startTime, error: scrubDiagnostic(error instanceof Error ? error.message : 'Unknown error') };
  }
}
