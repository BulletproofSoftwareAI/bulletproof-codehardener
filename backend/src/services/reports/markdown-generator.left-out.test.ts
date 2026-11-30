/**
 * The report shows what was left out ("nothing hidden", 2026-11-15).
 *
 * Measured by reading markdown-generator.ts at c23d735: the report had no place
 * for `evidence.leftOut`; info findings were dropped from the listing (`:141`,
 * `:245`) with no line saying so; a dismissed finding without a user rule read
 * "Source: Manually dismissed" whatever had dismissed it; and its title, reason
 * and comment went into the markdown unescaped.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { generateMarkdownReport } from './markdown-generator.js';

const mockExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...args: unknown[]) => mockExecute(...args) },
}));
vi.mock('drizzle-orm', () => {
  const sqlFn: any = (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' });
  sqlFn.raw = (s: string) => ({ strings: [s] as unknown as TemplateStringsArray, values: [], _tag: 'sql-raw' });
  return { sql: sqlFn };
});

interface MockOpts {
  scan?: Record<string, unknown> | null;
  openFindings?: Record<string, unknown>[];
  scannersExecuted?: unknown;
  dismissedRows?: Record<string, unknown>[];
  projectId?: string;
  suppressionRules?: Record<string, unknown>[];
  candidatePatches?: Record<string, unknown>[];
  threatsJson?: string | null;
}

function setupMock(opts: MockOpts = {}) {
  mockExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const sql = q.strings.join(' ');
    if (sql.includes('FROM candidate_patches cp')) {
      return Promise.resolve({ rows: opts.candidatePatches ?? [] });
    }
    if (sql.includes('JOIN threat_models tm')) {
      return Promise.resolve({ rows: opts.threatsJson != null ? [{ threats_json: opts.threatsJson }] : [] });
    }
    if (sql.includes('FROM scans s\n    JOIN projects p')) {
      // Top-level scan metadata fetch
      return Promise.resolve({
        rows: opts.scan ? [opts.scan] : [],
      });
    }
    if (sql.includes('SELECT * FROM findings')) {
      return Promise.resolve({ rows: opts.openFindings ?? [] });
    }
    if (sql.includes('SELECT scanners_executed FROM scans')) {
      return Promise.resolve({ rows: [{ scanners_executed: opts.scannersExecuted ?? null }] });
    }
    if (sql.includes('AND f.status IN')) {
      return Promise.resolve({ rows: opts.dismissedRows ?? [] });
    }
    if (sql.includes('SELECT project_id FROM scans')) {
      return Promise.resolve({ rows: [{ project_id: opts.projectId ?? 'p1' }] });
    }
    if (sql.includes('FROM finding_suppressions')) {
      return Promise.resolve({ rows: opts.suppressionRules ?? [] });
    }
    return Promise.resolve({ rows: [] });
  });
}

/**
 * The shared scan row for the rendering arms.
 *
 * ── `profile: null`, deliberately (REQ-SB-031 AC-003, B5) ───────────────────
 * `assessScanCoverage` now passes `scan.profile` into `toCoverageEntries`, which
 * synthesizes one `not_in_profile` coverage gap per FLEET analyzer the row does
 * not account for. The fixtures below are one- to four-row blobs built to
 * exercise MARKDOWN RENDERING — escaping, table structure, the gap/not-applicable
 * partition — so under any named profile every one of them would drag 57-68
 * synthesized gap rows into the very tables those arms count.
 *
 * `scans.profile` is `VARCHAR(50) DEFAULT 'standard'` and NULLABLE, so this is a
 * real row shape, and gate 3 of `synthesizeProfileExclusions` states the reading
 * it gets: a row with no profile evidence MUST NOT have profile exclusions
 * attributed to it. These arms therefore assert exactly the coverage their own
 * fixture states, which is what each of them was written to check.
 *
 * The rendered header is unaffected — `markdown-generator.ts` prints
 * `scan.profile || 'standard'`.
 *
 * The synthesis is NOT untested here as a result: the B5 end-to-end arm in
 * `coverage-read-paths.test.ts` supplies `profile: 'standard'` on purpose and
 * asserts the markdown report serves 899 with the excluded analyzers named.
 */
const scanRow = {
  id: 'scan-1', project_name: 'demo', branch: 'main', commit_sha: 'abc1234', profile: null, score: 850,
  quality_level: 'good', completed_at: new Date('2026-05-01T10:00:00Z'), created_at: new Date('2026-05-01T09:55:00Z'),
  findings_count: { critical: 0, high: 1, medium: 0, low: 2, info: 7, total: 10 },
  scanners_executed: null,
};

const INJECTED = 'evil | cell\n## Forged heading <img src=x onerror=alert(1)> [link](http://x)';
const EXECUTED = [
  { scanner: '_file_inventory', success: true, findings: 0, duration: 1, evidence: { leftOut: [
    { rule: 'file-inventory.skip-dir-node-modules', what: 'Every file under node_modules.', why: 'dependencies', source: 'file-walk.ts DEFAULT_EXCLUDED_DIRS', count: 1200, unit: 'files', examples: ['node_modules', 'web/node_modules'] },
  ] } },
  { scanner: 'gosec', success: true, findings: 0, duration: 1, evidence: { leftOut: [
    { rule: 'gosec.exclude-dir-vendor', what: INJECTED, why: 'third | party', source: '`--exclude-dir=vendor`', count: null, unit: 'files' },
  ] } },
  // A skipped run reports nothing as left out, even if a row carries entries.
  { scanner: 'trivy', success: true, skipped: true, skipReason: 'tool_not_installed', findings: 0, duration: 0, evidence: { leftOut: [
    { rule: 'trivy.should-not-show', what: 'w', why: 'y', source: 's', count: 1, unit: 'files' },
  ] } },
];

const section = (md: string, heading: string) => {
  const start = md.indexOf(heading);
  if (start < 0) return '';
  const next = md.indexOf('\n## ', start + heading.length);
  return md.slice(start, next < 0 ? undefined : next);
};

beforeEach(() => vi.clearAllMocks());

describe('Left out by default', () => {
  it('comes right after Scanners Executed, one escaped row per entry', async () => {
    setupMock({ scan: { ...scanRow, scanners_executed: EXECUTED }, scannersExecuted: EXECUTED });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    const exec = md.indexOf('## Scanners Executed');
    const left = md.indexOf('## Left out by default (2)');
    expect(exec).toBeGreaterThan(0);
    expect(left).toBeGreaterThan(exec);
    expect(md.slice(exec, left)).not.toContain('\n## ');
    const s = section(md, '## Left out by default');
    expect(s).toContain('| _file_inventory | file-inventory.skip-dir-node-modules |');
    expect(s).toContain('| file-inventory.skip-dir-node-modules | Every file under node_modules. Examples: node_modules, web/node_modules | 1200 files | dependencies | file-walk.ts DEFAULT_EXCLUDED_DIRS |');
    expect(s).toContain('| not counted |');
    expect(s).not.toContain('trivy.should-not-show');
    // Injection: no raw pipe, no new line, no heading, no tag, no link.
    const row = s.split('\n').find((l) => l.includes('gosec.exclude-dir-vendor'))!;
    expect(row).toContain('evil \\| cell');
    expect(row).toContain('third \\| party');
    expect(row).toContain('\\`--exclude-dir=vendor\\`');
    expect(row).toContain('&lt;img');
    expect(row).toContain('\\[link\\]');
    expect(row.split(/(?<!\\)\|/).length).toBe(8); // 6 cells, 7 unescaped pipes
    expect(s).not.toMatch(/^## Forged heading/m);
  });

  it('says so when nothing was recorded', async () => {
    setupMock({ scan: scanRow });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Left out by default (0)');
    expect(md).toContain('No scanner and no pipeline stage recorded a default exclusion for this scan.');
  });
});

describe('hidden info findings are announced where the severity sections start', () => {
  it('default report: the number hidden and how to include them', async () => {
    setupMock({ scan: scanRow });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('> **Not listed below:** info-severity findings are hidden in this report by default — 7 open finding(s) hidden (7 info). They are counted in the Summary above. Set `includeInfo=true` on GET /scans/{id}/report to list them.');
    expect(md.indexOf('Not listed below')).toBeGreaterThan(md.indexOf('## Left out by default'));
  });

  it('includeInfo: nothing hidden, no note', async () => {
    setupMock({ scan: scanRow });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1', includeInfo: true });
    expect(md).not.toContain('Not listed below');
  });

  it('minSeverity: every severity below it is named with its count', async () => {
    setupMock({ scan: scanRow });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1', minSeverity: 'high' });
    expect(md).toContain('medium, low, info-severity findings are hidden in this report by default — 9 open finding(s) hidden (0 medium, 2 low, 7 info).');
    expect(md).toContain('Lower `minSeverity`');
  });
});

describe('dismissed findings say who dismissed them, escaped', () => {
  const row = (over: Record<string, unknown>) => ({
    id: 'f-1', scanner: 'trivy', rule_id: 'R', severity: 'high', title: 'T', file_path: 'a', line_number: 1,
    cwe_id: null, owasp_category: null, status: 'ignored', dismissed_reason: null, dismissed_comment: null,
    dismissed_at: '2026-05-01T12:00:00Z', dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null, ...over,
  });
  it('an automatic dismissal is labelled by its class, not "Manually dismissed"', async () => {
    setupMock({ scan: scanRow, dismissedRows: [
      row({ id: 'a', dismissed_reason: '[Auto] Default exclusion trivy.secret-allow-tests: tests hold fake secrets (trivy built-in allow rule "tests")' }),
      row({ id: 'b', dismissed_reason: '[Auto] Carried forward from scan s-1 (2026-11-01): ...' }),
      row({ id: 'c', dismissed_reason: 'Accepted risk' }),
    ] });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('- **Source:** Default exclusion (a scanner default set it aside)');
    expect(md).toContain('- **Source:** Carried forward from an earlier scan');
    expect(md.match(/- \*\*Source:\*\* Dismissed by a person/g)?.length).toBe(1);
    expect(md).toContain('| Default exclusion (a scanner default set it aside) | 1 |');
    expect(md).toContain('| Dismissed by a person | 1 |');
  });
  it('title, reason and comment are escaped', async () => {
    setupMock({ scan: scanRow, dismissedRows: [row({ title: INJECTED, dismissed_reason: `[Auto] LLM triage: ${INJECTED}`, dismissed_comment: INJECTED })] });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toMatch(/^## Forged heading/m);
    expect(md).not.toContain('<img');
  });
});
