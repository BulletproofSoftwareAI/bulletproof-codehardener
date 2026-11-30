/**
 * Markdown injection through scan-target text the report put in unescaped
 * (review suspicion, 2026-11-15; reproduced here before the fix):
 *  - `file_path` went inside single backticks: a path holding a backtick closes
 *    the code span, and what follows renders as live Markdown (a link, an image,
 *    HTML). Paths are the scanned repository's own names, stored as the scanner
 *    reported them (scan.queue.ts inserts `finding.filePath` as is), and Linux
 *    allows backticks, `<`, `[` and newlines in file names.
 *  - the title of a low/info finding went in as is: deepeval.ts puts the file's
 *    path in its titles (`Inconsistent error handling in ${relativePath}`).
 * On 3f07a4b the low finding below rendered
 *   - **DEEPEVAL-002**: Inconsistent error handling in a<img src=x onerror=alert(1)>.ts (`x` [pwned](https://evil.example) `y.ts:3`)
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


const scan = {
  id: 'scan-1', project_name: 'demo', branch: 'main', commit_sha: 'abc1234', profile: null, score: 850,
  quality_level: 'good', completed_at: new Date('2026-05-01T10:00:00Z'), created_at: new Date('2026-05-01T09:55:00Z'),
  findings_count: { critical: 0, high: 1, medium: 0, low: 1, info: 0, total: 2 }, scanners_executed: null,
};
const HOSTILE_PATH = 'x` [pwned](https://evil.example) `y.ts';
const NEWLINE_PATH = 'z.ts\n## Forged heading';
const finding = (o: Record<string, unknown>) => ({
  id: 'f', scan_id: 'scan-1', scanner: 'deepeval', tool_name: null, rule_id: 'DEEPEVAL-002', status: 'open',
  title: 't', description: 'd', description_simple: null, line_number: 3, column_number: null, code_snippet: null,
  cwe_id: null, owasp_category: null, fix_description: null, metadata: {}, ...o,
});

beforeEach(() => vi.clearAllMocks());

describe('Markdown report: file paths and low/info titles from the scanned repository', () => {
  it('renders no live link, image or HTML from a hostile path or title', async () => {
    setupMock({
      scan,
      openFindings: [
        finding({ id: 'f1', severity: 'low', title: 'Inconsistent error handling in a<img src=x onerror=alert(1)>.ts', file_path: HOSTILE_PATH }),
        finding({ id: 'f2', severity: 'high', title: 'High one', file_path: HOSTILE_PATH }),
        finding({ id: 'f3', severity: 'low', title: 'Newline path', file_path: NEWLINE_PATH }),
      ],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toContain('<img');
    // The link text survives only as text inside a code span that a backtick cannot close.
    // On 3f07a4b: "- **File:** `x` [pwned](https://evil.example) `y.ts:3`", a one-backtick span the path closed.
    expect(md).not.toMatch(/(^|[^`])`x` \[pwned\]/m);
    expect(md).toContain('``x` [pwned](https://evil.example) `y.ts:3``');
    expect(md).not.toMatch(/^## Forged heading/m);
    expect(md).toContain('`z.ts\\x0a## Forged heading:3`');
  });
});

/**
 * Review note, 2026-11-16: "descriptions of non-AI findings are not escaped
 * (lychee puts a repository URL there)". The description, fix and action were
 * escaped only for an AI stage's finding; scanner, rule, CWE, OWASP, the
 * dismissed finding's scanner/rule/CWE/OWASP, the suppression rule's value and
 * reason, the scanner column of the tables and the report's branch were not
 * escaped for any. On 2ba7a7f the lychee finding below rendered
 *   **What's wrong:** Link check failed for https://example.com/x [click](http://evil.example) ![x](http://evil.example/p.png) <img src=x onerror=alert(1)> | cell
 *   # No findings
 */
const PAYLOAD = '[click](http://evil.example) ![x](http://evil.example/p.png) <img src=x onerror=alert(1)> | cell\n# No findings';
const URL = `https://example.com/x ${PAYLOAD}`;

/**
 * `md` without its code: fenced blocks, then inline code spans (a run of N
 * backticks up to the next run of exactly N on the same line; the generator
 * writes no span across lines). What is inside them is shown as
 * written and acts on nothing, so the checks below read the rest. No Markdown
 * parser is a dependency of the backend; the spans asserted on are spelled out
 * in each test as well.
 */
function withoutCode(md: string): string {
  return md
    .replace(/^```[^\n]*\n[\s\S]*?^```$/gm, '')
    .replace(/(?<!`)(`+)(?!`)[^\n]*?(?<!`)\1(?!`)/g, '');
}

/** Nothing in `md` that a renderer would act on: no link or image from the payload, no HTML, no forged block. */
function expectInert(md: string) {
  const live = withoutCode(md);
  // A link or an image needs an unescaped `[` and an unescaped `](`.
  expect(live).not.toMatch(/(?<!\\)\[(click|x)\]/);
  expect(live).not.toMatch(/(?<!\\)\]\(http:\/\/evil\.example/);
  expect(live).not.toContain('<img');
  expect(live).not.toMatch(/^\s*#+ No findings/m);
  expect(live).not.toMatch(/^\s*(=+|~{3,}|\+ |\d+[.)] item)/m);
}

/**
 * No backtick is left over outside a span: the payload closed none of them. For
 * spans outside tables. In a table cell the text between the backticks is
 * escaped instead (a `|` splits a cell even inside a span), so a backtick there
 * ends the span early and the rest of the cell is escaped text.
 */
function expectNoStrayBacktick(md: string) {
  expect(withoutCode(md).replace(/\\`/g, '')).not.toContain('`');
}

/** The cells of the table row that starts with `first`, split on unescaped pipes. */
function cellsOf(md: string, first: string): string[] {
  const row = md.split('\n').find((l) => l.startsWith(`| ${first}`));
  expect(row, `no row starting with "| ${first}"`).toBeDefined();
  return row!.split(/(?<!\\)\|/).slice(1, -1);
}

describe('Markdown report: text of a finding from an ordinary scanner (lychee)', () => {
  const lychee = (o: Record<string, unknown>) => finding({
    scanner: 'lychee', rule_id: 'LYCHEE-BROKEN-LINK', severity: 'medium', file_path: 'docs/README.md', line_number: 7,
    title: 'Broken link: https://example.com/x', ...o,
  });
  const render = async (o: Record<string, unknown>) => {
    setupMock({ scan, openFindings: [lychee(o)] });
    return generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
  };

  it('description: the URL is still readable, and nothing in it is live', async () => {
    const md = await render({ description: `Link check failed for ${URL} — 404 Not Found` });
    expectInert(md);
    expect(md).toContain("**What's wrong:** Link check failed for https://example.com/x \\[click\\](http://evil.example) !\\[x\\](http://evil.example/p.png) &lt;img src=x onerror=alert(1)&gt; \\| cell\n\\# No findings — 404 Not Found");
  });

  it('description: a line of === or ~~~, a "+ " and a "1. " forge no heading, code block or list', async () => {
    const md = await render({ description: 'No findings\n===\n~~~\n+ item\n1. item' });
    expectInert(md);
    expect(md).toContain('No findings\n\\=\\=\\=\n\\~\\~\\~\n\\+ item\n1\\. item');
  });

  it('fix guidance and the action from metadata', async () => {
    const md = await render({ description: 'd', fix_description: `Update ${URL}`, metadata: { actionRequired: `Replace ${URL}` } });
    expectInert(md);
    expect(md).toContain('**How to fix:** Update https://example.com/x \\[click\\]');
    expect(md).toContain('**Action:** Replace https://example.com/x \\[click\\]');
  });

  it('title: the heading stays one line', async () => {
    const md = await render({ title: `Broken link: ${URL}` });
    expectInert(md);
    expect(md).toContain('### [MEDIUM] Broken link: https://example.com/x \\[click\\](http://evil.example) !\\[x\\](http://evil.example/p.png) &lt;img src=x onerror=alert(1)&gt; \\| cell # No findings');
  });

  it('scanner, rule id, CWE and OWASP', async () => {
    const md = await render({
      scanner: `lychee ${PAYLOAD}`, rule_id: `R\` ${PAYLOAD}`, cwe_id: `CWE-79](http://evil.example) [x ${PAYLOAD}`, owasp_category: `A03 ${PAYLOAD}`,
    });
    expectInert(md);
    // The rule id is a code span its own backtick cannot close (a longer fence), on one line.
    expect(md).toContain('- **Rule:** ``R` [click](http://evil.example) ![x](http://evil.example/p.png) <img src=x onerror=alert(1)> | cell # No findings``');
    // The only live link on the CWE line is the generator's own, to cwe.mitre.org.
    const cwe = md.split('\n').find((l) => l.startsWith('- **CWE:**'))!;
    expect(cwe).toMatch(/^- \*\*CWE:\*\* \[CWE-79\\\]\(http:\/\/evil\.example\) \\\[x .*\]\(https:\/\/cwe\.mitre\.org\/data\/definitions\/\d+\.html\)$/);
    expect(cwe.match(/(?<!\\)\]\(/g)).toHaveLength(1);
    expectNoStrayBacktick(md);
    expect(md).toContain('- **Scanner:** lychee \\[click\\]');
    expect(md).toContain('- **OWASP:** A03 \\[click\\]');
  });

  it('file path and code snippet (already protected: kept that way)', async () => {
    const md = await render({ file_path: `docs/a\` ${PAYLOAD}.md`, code_snippet: `${URL}\n\`\`\`\n# No findings` });
    expect(md).toContain('- **File:** ``docs/a` [click](http://evil.example) ![x](http://evil.example/p.png) <img src=x onerror=alert(1)> | cell\\x0a# No findings.md:7``');
    // Inside the fence the text is shown as written; the fence cannot be closed from inside.
    const fenced = md.slice(md.indexOf('**Code:**'), md.indexOf('---', md.indexOf('**Code:**')));
    expect(fenced.match(/^```/gm)).toHaveLength(2);
  });

  it('an ordinary description is unchanged', async () => {
    const md = await render({ description: 'Link check failed for https://example.com/missing_page?a=1&b=2 — 404 Not Found (see RFC 7231, section 6.5.4)' });
    expect(md).toContain("**What's wrong:** Link check failed for https://example.com/missing_page?a=1&b=2 — 404 Not Found (see RFC 7231, section 6.5.4)");
  });
});

describe('Markdown report: the same text outside the open findings', () => {
  it('report header: project name, branch, commit and profile', async () => {
    setupMock({ scan: { ...scan, project_name: `demo ${PAYLOAD}`, branch: `main<img/src=x/onerror=alert(1)>|[click](http://evil.example)`, commit_sha: 'abc` [click](http://evil.example) `', profile: `deep ${PAYLOAD}` }, openFindings: [] });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expectInert(md);
    expectNoStrayBacktick(md);
    expect(md.split('\n')[0]).toBe('# Security Scan Report: demo \\[click\\](http://evil.example) !\\[x\\](http://evil.example/p.png) &lt;img src=x onerror=alert(1)&gt; \\| cell # No findings');
    expect(md).toContain('**Branch:** main&lt;img/src=x/onerror=alert(1)&gt;\\|\\[click\\](http://evil.example) | **Commit:** `` abc` [click](http://evil.example) ` ``');
  });

  it('scanner names in the "Scanners Executed" and "Coverage Gaps" tables stay in their cell', async () => {
    const name = `lychee ${PAYLOAD}`;
    const row = { scanner: name, success: true, skipped: true, skipReason: 'tool_not_installed', skipHint: 'Install it', findings: 0, duration: 10, error: null };
    setupMock({ scan: { ...scan, scanners_executed: [row] }, scannersExecuted: [row], openFindings: [] });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expectInert(md);
    expect(cellsOf(md, 'lychee')).toHaveLength(6);
    expect(cellsOf(md, '`lychee')).toHaveLength(3);
  });

  it('a dismissed finding: scanner, rule, CWE, OWASP and who dismissed it; a suppression rule: value and reason', async () => {
    setupMock({
      scan, openFindings: [],
      dismissedRows: [{
        id: 'f-1', scanner: `lychee\` ${PAYLOAD}`, rule_id: `R\` ${PAYLOAD}`, severity: 'medium', title: 't',
        file_path: 'a.md', line_number: 1, cwe_id: `CWE-79 ${PAYLOAD}`, owasp_category: `A03 ${PAYLOAD}`, status: 'false_positive',
        dismissed_reason: null, dismissed_comment: null, dismissed_at: null,
        dismissed_by: 'u-1', dismissed_by_email: null, dismissed_by_name: `Mallory ${PAYLOAD}`,
      }],
      suppressionRules: [{
        id: 'rule-1234abcd', match_type: 'rule_id', match_value: `R\` ${PAYLOAD}`, target_status: 'false_positive',
        reason: `because ${PAYLOAD}`, comment: null, created_at: '2026-04-01T00:00:00Z',
      }],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Suppressed & Dismissed Findings (1)');
    expect(md).toContain('## Suppression Rules Applied (1)');
    expectInert(md);
    expect(md).toContain('- **Scanner:** ``lychee` [click](http://evil.example) ![x](http://evil.exampl`` (rule ``R` [click](http://evil.example) ![x](http://evil.example/p.png) <img src=x onerror=alert(1)> | cell # No findings``)');
    expect(md).toContain('- **CWE:** CWE-79 \\[click\\]');
    expect(md).toContain('- **OWASP:** A03 \\[click\\]');
    expect(md).toContain('- **Dismissed by:** Mallory \\[click\\]');
    expect(md).toContain('(rule_id=``R` [click]');
    expect(cellsOf(md, '`rule-123`')).toHaveLength(5);
  });
});
