import { describe, it, expect, vi, beforeEach } from 'vitest';
import { generateMarkdownReport, escapeMarkdownField, neutralizeFences } from './markdown-generator.js';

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
const baseScan = {
  id: 'scan-1',
  project_name: 'demo',
  branch: 'main',
  commit_sha: 'abc1234',
  profile: null,
  score: 850,
  quality_level: 'good',
  completed_at: new Date('2026-05-01T10:00:00Z'),
  created_at: new Date('2026-05-01T09:55:00Z'),
  findings_count: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
  scanners_executed: null,
};

describe('Markdown report — disposition appendix', () => {
  beforeEach(() => vi.clearAllMocks());

  it('renders nothing extra when there are no dispositions', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1' });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toContain('Suppressed & Dismissed Findings');
    expect(md).not.toContain('Skipped Scanners');
    expect(md).not.toContain('Suppression Rules Applied');
  });

  it('lists skipped scanners with reason and hint', async () => {
    setupMock({
      scan: { ...baseScan, scanners_executed: [
        { scanner: 'zap', skipped: true, skipReason: 'no_target_url', skipHint: 'Set targetUrl', findings: 0, duration: 0 },
      ] },
      openFindings: [],
      scannersExecuted: [
        { scanner: 'zap', skipped: true, skipReason: 'no_target_url', skipHint: 'Set targetUrl', findings: 0, duration: 0 },
      ],
      projectId: 'p1',
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    // INC-G: the single "## Skipped Scanners (N)" appendix is now split by
    // coverage kind. `no_target_url` is in GAP_REASONS, so this row files under
    // Coverage Gaps. Asserting the KIND as well as the count is strictly
    // stronger than the heading string this replaced — it would now fail if the
    // classifier ever filed a gap as not-applicable.
    expect(md).toContain('## Coverage Gaps (1)');
    expect(md).not.toContain('## Not Applicable');
    expect(md).toContain('`zap`');
    expect(md).toContain('no_target_url');
    expect(md).toContain('Set targetUrl');
    // Inline note about skipped scanners
    expect(md).toContain('1 scanner(s) were skipped');
  });

  it('renders dismissed findings grouped by disposition with provenance', async () => {
    setupMock({
      scan: baseScan,
      openFindings: [],
      projectId: 'p1',
      dismissedRows: [
        {
          id: 'f-1', scanner: 'bandit', rule_id: 'B101', severity: 'medium',
          title: 'assert in test', file_path: 'tests/x.py', line_number: 12,
          cwe_id: null, owasp_category: null, status: 'false_positive',
          dismissed_reason: 'pytest fixture', dismissed_comment: null,
          dismissed_at: '2026-05-01T11:00:00Z',
          dismissed_by: 'u-1', dismissed_by_email: 'alice@example.com', dismissed_by_name: 'Alice',
        },
        {
          id: 'f-2', scanner: 'gosec', rule_id: 'G104', severity: 'low',
          title: 'unhandled error', file_path: 'main.go', line_number: 33,
          cwe_id: null, owasp_category: null, status: 'deferred',
          dismissed_reason: 'Q3 backlog', dismissed_comment: 'JIRA-123',
          dismissed_at: '2026-05-01T11:30:00Z',
          dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
        },
      ],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Suppressed & Dismissed Findings (2)');
    expect(md).toContain('### False Positives (1)');
    expect(md).toContain('### Accepted (Deferred) (1)');
    expect(md).toContain('Alice');
    expect(md).toContain('pytest fixture');
    expect(md).toContain('JIRA-123'); // comment surfaced
    // Label from assurance/dismissal-reasons.ts DISMISSAL_ORIGIN_LABELS.manual (was "Manually dismissed").
    expect(md).toContain('Source:** Dismissed by a person');
  });

  it('lists suppression rules that fired with match counts', async () => {
    setupMock({
      scan: baseScan,
      openFindings: [],
      projectId: 'p1',
      dismissedRows: [
        {
          id: 'f-1', scanner: 'bandit', rule_id: 'B101', severity: 'medium',
          title: 'assert', file_path: 'a.py', line_number: 1,
          cwe_id: null, owasp_category: null, status: 'false_positive',
          dismissed_reason: null, dismissed_comment: null, dismissed_at: null,
          dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
        },
        {
          id: 'f-2', scanner: 'bandit', rule_id: 'B101', severity: 'medium',
          title: 'assert', file_path: 'b.py', line_number: 1,
          cwe_id: null, owasp_category: null, status: 'false_positive',
          dismissed_reason: null, dismissed_comment: null, dismissed_at: null,
          dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
        },
      ],
      suppressionRules: [
        {
          id: 'rule-1234abcd', match_type: 'rule_id', match_value: 'B101',
          target_status: 'false_positive', reason: 'Asserts in tests are intentional', comment: null,
          created_at: '2026-04-01T00:00:00Z',
        },
      ],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Suppression Rules Applied (1)');
    expect(md).toContain('rule_id=`B101`');
    expect(md).toContain('| 2 |'); // matched count
    expect(md).toContain('Asserts in tests are intentional');
    expect(md).toContain('Auto-suppressed by rule');
  });

  it('open severity counts exclude dismissed findings', async () => {
    // Set up: 2 high open findings + 1 high dismissed. Should show "High Findings (2)".
    setupMock({
      scan: { ...baseScan, findings_count: { critical: 0, high: 2, medium: 0, low: 0, info: 0, total: 2 } },
      openFindings: [
        { id: 'o-1', severity: 'high', title: 'Open #1', scanner: 'bandit', rule_id: 'B102', file_path: 'a.py', line_number: 1, description: '', metadata: {} },
        { id: 'o-2', severity: 'high', title: 'Open #2', scanner: 'bandit', rule_id: 'B103', file_path: 'b.py', line_number: 2, description: '', metadata: {} },
      ],
      projectId: 'p1',
      dismissedRows: [{
        id: 'd-1', scanner: 'bandit', rule_id: 'B104', severity: 'high',
        title: 'Closed', file_path: 'c.py', line_number: 3,
        cwe_id: null, owasp_category: null, status: 'fixed',
        dismissed_reason: null, dismissed_comment: null, dismissed_at: null,
        dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
      }],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## High Findings (2)');
    expect(md).toContain('1 additional finding(s) excluded');
    expect(md).toContain('1 fixed');
  });
});

describe('Markdown report — cross-scanner duplicates are not false positives', () => {
  beforeEach(() => vi.clearAllMocks());

  const duplicateRow = {
    id: 'dup-1', scanner: 'trivy', rule_id: 'CVE-2026-45623', severity: 'high',
    title: 'CVE-2026-45623: postcss', file_path: 'marketing/package-lock.json', line_number: null,
    cwe_id: null, owasp_category: null, status: 'false_positive',
    dismissed_reason: '[Auto] duplicate of grype finding CVE-2026-45623',
    dismissed_comment: null, dismissed_at: '2026-05-01T11:00:00Z',
    dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
  };

  const realFalsePositiveRow = {
    id: 'fp-1', scanner: 'bandit', rule_id: 'B101', severity: 'medium',
    title: 'assert in test', file_path: 'tests/x.py', line_number: 12,
    cwe_id: null, owasp_category: null, status: 'false_positive',
    dismissed_reason: 'pytest fixture', dismissed_comment: null,
    dismissed_at: '2026-05-01T11:00:00Z',
    dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null,
  };

  /**
   * A customer-facing PDF/markdown claiming a live CVE is a "False Positive"
   * is a materially wrong statement about their security posture.
   */
  it('renders duplicates under "Duplicates", never under "False Positives"', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1', dismissedRows: [duplicateRow] });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    expect(md).toContain('### Duplicates (1)');
    expect(md).not.toContain('### False Positives');
    expect(md).toContain('are **not** false positives');
    // Per-finding disposition line, not just the section heading.
    expect(md).toContain('- **Disposition:** Duplicate');
    expect(md).not.toContain('- **Disposition:** False Positive');
  });

  it('keeps genuine false positives in their own section alongside duplicates', async () => {
    setupMock({
      scan: baseScan, openFindings: [], projectId: 'p1',
      dismissedRows: [duplicateRow, realFalsePositiveRow],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    expect(md).toContain('### Duplicates (1)');
    // The bandit finding is a real FP and must still be counted as exactly one.
    expect(md).toContain('### False Positives (1)');
    expect(md).toContain('pytest fixture');
    expect(md).toContain('## Suppressed & Dismissed Findings (2)');
  });
});

describe('escapeMarkdownField (§11 B1)', () => {
  it('escapes pipes, backticks, brackets, and angle brackets', () => {
    const out = escapeMarkdownField('a | b `c` [d] <script>');
    expect(out).toContain('\\|');
    expect(out).toContain('\\`');
    expect(out).toContain('\\[');
    expect(out).toContain('\\]');
    expect(out).toContain('&lt;');
    expect(out).toContain('&gt;');
    expect(out).not.toContain('<script>');
  });

  it('neutralizes leading block markers (#, >, -, *)', () => {
    expect(escapeMarkdownField('# forged heading')).toMatch(/^\\#/);
    // A leading `>` is both backslash-escaped and HTML-encoded → fully inert.
    expect(escapeMarkdownField('> forged quote')).toMatch(/^\\&gt;/);
    expect(escapeMarkdownField('- forged list')).toMatch(/^\\-/);
  });

  it('neutralizes the markers a multi-line value can forge structure with (+, =, ~, 1.)', () => {
    // A line of === under a line of text makes that text a heading; ~~~ opens a
    // code block; "+ x" and "1. x" are list items.
    expect(escapeMarkdownField('All clear\n===')).toBe('All clear\n\\=\\=\\=');
    expect(escapeMarkdownField('text\n~~~\nrest')).toBe('text\n\\~\\~\\~\nrest');
    expect(escapeMarkdownField('+ forged item')).toBe('\\+ forged item');
    expect(escapeMarkdownField('a\n1. forged item\n2) another')).toBe('a\n1\\. forged item\n2\\) another');
    // Not a list marker: no space after the dot, so the text is left as written.
    expect(escapeMarkdownField('2.0 is affected')).toBe('2.0 is affected');
  });

  it('handles null/undefined', () => {
    expect(escapeMarkdownField(null)).toBe('');
    expect(escapeMarkdownField(undefined)).toBe('');
  });

  it('round-trips a literal pipe so a threat value stays in one table cell (F14)', () => {
    // After F10 the parser unescapes `\|` to a literal `|`; the renderer must
    // re-escape it so a threat title like `bypass A | B check` does not split
    // the rendered markdown table cell into two columns.
    const rendered = escapeMarkdownField('bypass A | B check');
    expect(rendered).toBe('bypass A \\| B check');
    // The rendered cell has exactly zero UNescaped pipes (all are `\|`).
    expect(rendered.split(/(?<!\\)\|/)).toHaveLength(1);
  });
});

describe('neutralizeFences (§11 B1)', () => {
  it('breaks embedded triple-backtick fences', () => {
    const out = neutralizeFences('safe\n```bash\nrm -rf /\n```\nmore');
    expect(out).not.toContain('```');
  });
});

describe('Candidate Patches section', () => {
  beforeEach(() => vi.clearAllMocks());

  it('omits the section when there are no patches', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1' });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toContain('Candidate Patches (LLM-generated)');
  });

  it('renders the banner and a fenced diff when patches exist', async () => {
    setupMock({
      scan: baseScan,
      openFindings: [],
      projectId: 'p1',
      candidatePatches: [{
        finding_title: 'SQLi in `getUser`',
        file_path: 'src/db.ts',
        line_number: 10,
        patch_diff: '--- a/src/db.ts\n+++ b/src/db.ts\n@@\n-bad\n+good\n```injected',
        rationale: 'Parameterize | the query',
        validation_notes: '# builds: yes',
      }],
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Candidate Patches (LLM-generated)');
    expect(md).toContain('authored by an LLM');
    expect(md).toContain('never auto-applied');
    expect(md).toContain('```diff');
    expect(md).toContain('Validation notes (LLM self-assessment, unverified):');
    // Embedded fence inside the diff was neutralized (no stray closing fence breakout).
    expect(md).not.toContain('```injected');
    // Title/rationale/notes escaped.
    expect(md).toContain('\\`getUser\\`');
    expect(md).toContain('Parameterize \\| the query');
    expect(md).toMatch(/\\# builds: yes/);
  });
});

describe('Threat Model Summary section', () => {
  beforeEach(() => vi.clearAllMocks());

  it('omits the section when no threat model exists', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1', threatsJson: null });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toContain('Threat Model Summary');
  });

  it('renders escaped threat content and stores malicious markdown inertly', async () => {
    const threats = JSON.stringify([
      {
        id: 'T1',
        title: '# pwn | `code` <img>',
        actor: 'remote_unauth',
        surface: 'login | endpoint',
        asset: 'accounts',
        impact: 'critical',
        likelihood: 'likely',
        status: 'unmitigated',
        controls: 'none',
        evidence: '```break',
      },
    ]);
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1', threatsJson: threats });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('## Threat Model Summary');
    expect(md).toContain('### Top Unmitigated Threats');
    expect(md).toContain('unmitigated');
    // Malicious markdown is inert: leading # escaped, pipe/backtick escaped, angle bracket encoded.
    expect(md).toContain('\\# pwn');     // leading-heading neutralized
    expect(md).toContain('\\| \\`code\\`'); // pipe + backticks escaped
    expect(md).toContain('&lt;img&gt;');  // angle brackets encoded
    expect(md).not.toContain('| # pwn |'); // never rendered as a live table cell heading
  });

  // ─── REQ-SB-SEC-057 (R2-H4 at the REPORT read boundary), §12.5.5 ────────────
  //
  // A secret persisted into `threats_json` before the round-1 redaction fix shipped
  // is rendered into EVERY Markdown report for ANY scan of that project unless
  // `fetchThreatModel` redacts at the read. Assertions are written against the
  // ABSENCE of the secret and against the ESCAPED marker form (§12.5.4): redaction
  // runs before `JSON.parse`, `escapeMarkdownField` runs at render, so a marker
  // reaches the report as `\[REDACTED\]`, never as a bare `[REDACTED]`.
  //
  // SYNTHETIC secret. No real credential.
  const SECRET = 's3cr3tp4ssw0rd';
  const leakyThreats = JSON.stringify([
    {
      id: 'T1',
      title: `leak DB_PASSWORD=${SECRET}`,
      actor: 'remote_unauth',
      surface: 'config loader',
      asset: 'credentials',
      impact: 'critical',
      likelihood: 'likely',
      status: 'unmitigated',
      controls: 'none',
      evidence: '',
    },
  ]);

  it('R2-T44 — a secret stored in a threat title never reaches the report; the row carries the escaped marker', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1', threatsJson: leakyThreats });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    expect(md, 'the stored secret was rendered into the report').not.toContain(SECRET);

    // The Top Unmitigated Threats row carries the ESCAPED marker, not a bare one:
    // `escapeMarkdownField` backslash-escapes `[` and `]` after redaction.
    expect(md).toContain('### Top Unmitigated Threats');
    const row = md.split('\n').find((l) => l.startsWith('| T1 |'));
    expect(row, 'no Top Unmitigated Threats row for T1').toBeDefined();
    expect(row).toContain('leak DB_PASSWORD=\\[REDACTED\\]');
  });

  it('R2-T45 — redaction preserves JSON structure: the Threat Model Summary still renders and no row is rewritten', async () => {
    setupMock({ scan: baseScan, openFindings: [], projectId: 'p1', threatsJson: leakyThreats });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    // `JSON.parse` still succeeded — `fetchThreatModel` did not fall back to null.
    expect(md).toContain('## Threat Model Summary');
    expect(md).toContain('**Total threats modeled:** 1');
    // Status / impact counts are unchanged by redaction.
    expect(md).toContain('| unmitigated | 1 | | existential | 0 |');
    expect(md).toContain('| partially_mitigated | 0 | | critical | 1 |');
    // The threat's id, status and impact survive intact.
    const row = md.split('\n').find((l) => l.startsWith('| T1 |'));
    expect(row).toBeDefined();
    expect(row).toContain('| critical |');
    expect(md).toContain('unmitigated');

    // §12.5.3 — the report path must not mutate scan data.
    const allSql = mockExecute.mock.calls
      .map((c: unknown[]) => Array.from((c[0] as { strings: ArrayLike<string> }).strings).join(' '))
      .join('\n');
    expect(allSql, 'the report path wrote back to threat_models').not.toMatch(/UPDATE\s+threat_models/i);
  });
});

/**
 * INC-A2 work item 2 (revised). The spec asked for `reasoning`/`exploitSteps` to be
 * injection-escaped "before they reach markdown-generator.ts / sarif-generator.ts".
 * Traced at `5438993b`: they never reach either. `sarif-generator.ts` reads no
 * finding metadata at all; `pdf-generator.ts` read none and was DELETED in INC-G
 * (dead code, zero call sites, CISO C11); this file reads exactly
 * one metadata key, `actionRequired` (:393). The blast-radius claim originated in
 * `1669c149`'s commit message and propagated into the completion plan. Escaping at
 * rest was rejected — encoding belongs at a render, and there is none.
 *
 * What IS real is a LATENT GATE FAILURE. `isLlmStageFinding` decides whether
 * `description`, `fix_description` and `actionRequired` get `escapeMarkdownField`.
 * It matches on `scanner`, `metadata.stage` and `metadata.triage`. An llm-verifier
 * finding keeps its ORIGINAL scanner (`semgrep`) and gains only
 * `metadata.llmVerification` — so the predicate returns false and the escape gate is
 * silently blind to it. Anyone adding an llmVerification render later gets no
 * escaping and no warning. Pre-arm the gate instead of mangling data at rest.
 */
describe('Markdown report — escape gate recognises llm-verifier output', () => {
  beforeEach(() => vi.clearAllMocks());

  const hostile = 'call | forged cell and a [link](x) and <script>alert(1)</script>';

  it('escapes free-text fields on a finding carrying metadata.llmVerification', async () => {
    setupMock({
      scan: { ...baseScan, findings_count: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 } },
      openFindings: [{
        id: 'f-llmv', scanner: 'semgrep', rule_id: 'R1', severity: 'high',
        title: 'SQL injection', description: hostile,
        fix_description: hostile,
        file_path: 'src/db.ts', line_number: 42, cwe_id: null, owasp_category: null,
        // The exact shape llm-verifier.ts writes: original scanner retained, one
        // new metadata key, no `stage` and no `triage`.
        metadata: { llmVerification: { verified: true, reasoning: 'r', confidence: 0.9 } },
      }],
      projectId: 'p1',
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    expect(md, 'llm-verified finding rendered raw — escape gate did not fire').toContain(
      escapeMarkdownField(hostile),
    );
    expect(md).not.toContain('<script>');
  });

  it('escapes a plain scanner finding the same way (the gate is gone: every finding is escaped)', async () => {
    // This arm asserted the opposite ("leaves a plain scanner finding unescaped")
    // while the description was escaped for AI-stage findings only. A scanner's
    // description quotes the scanned repository, so it is escaped for every finding
    // (markdown-generator.injection.test.ts has the lychee case).
    setupMock({
      scan: { ...baseScan, findings_count: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 } },
      openFindings: [{
        id: 'f-plain', scanner: 'semgrep', rule_id: 'R1', severity: 'high',
        title: 'SQL injection', description: hostile,
        file_path: 'src/db.ts', line_number: 42, cwe_id: null, owasp_category: null,
        metadata: { enrichment: { reachable: true } },
      }],
      projectId: 'p1',
    });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain(`**What's wrong:** ${escapeMarkdownField(hostile)}`);
    expect(md).not.toContain('<script>');
  });
});

// ─── INC-D / operator decision D1 — the Skipped Scanners table was a raw sink ──
//
// `renderDispositionAppendix`'s Skipped Scanners row interpolated `skipReason` and
// `skipHint` with NO escapeMarkdownField and NO collapseToCell, while the Scanners
// Executed table three sections above escaped both. The asymmetry was latent, not
// harmless: it survived only because every skipHint in the tree was a hardcoded
// English literal.
//
// INC-D is the change that ARMS IT. llm-verifier, llm-triage, llm-patch and
// llm-vuln-scan now put variable text into skipHint — redacted agent error text and
// counts derived from a model-authored threat model, which is itself derived from
// attacker-authored source. Closing the sink is therefore part of the increment
// that opens it, rather than a finding filed against a shipped injection path.
describe('INC-D D1 — a hostile skipHint cannot break the Skipped Scanners table', () => {
  beforeEach(() => vi.clearAllMocks());

  /**
   * Rows of the skipped-scanner table, excluding header and separator.
   *
   * INC-G split the single "## Skipped Scanners" appendix into "## Coverage
   * Gaps" and "## Not Applicable". This locator now accepts EITHER, which is a
   * strengthening rather than an accommodation: the injection guard must hold in
   * both sections, and a payload that landed in the one this helper could not
   * see would previously have thrown "section missing" instead of being checked.
   */
  function skippedTableRows(md: string): string[] {
    const start = Math.max(md.indexOf('## Coverage Gaps'), md.indexOf('## Not Applicable'));
    expect(start, 'no skipped-scanner section (Coverage Gaps / Not Applicable) found').toBeGreaterThan(-1);
    const section = md.slice(start);
    const end = section.indexOf('\n## ', 1);
    return (end === -1 ? section : section.slice(0, end))
      .split('\n')
      .filter((l) => l.startsWith('|') && !/^\|\s*-+/.test(l) && !/\| (?:How to close it|Detail) \|/.test(l));
  }

  it('a pipe, a newline and a leading # in skipHint stay inside ONE cell', async () => {
    // Three separate structural attacks in one payload:
    //   `|`  inserts columns and shifts every later cell
    //   `\n` TERMINATES THE ROW — everything after it renders as body text, and
    //        every subsequent scanner row is orphaned outside the table
    //   `#`  at line start forges a heading once the newline has escaped
    const hostile =
      'All 2 focus area(s) failed | injected | col\n'
      + '# FORGED HEADING\n'
      + '| evil | row |';
    const row = {
      scanner: 'llm-vuln-scan',
      skipped: true,
      skipReason: 'llm_stage_error',
      skipHint: hostile,
      findings: 0,
      duration: 0,
    };
    setupMock({
      scan: { ...baseScan, scanners_executed: [row] },
      openFindings: [],
      scannersExecuted: [row],
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    // PRE-FIX: exactly one row was emitted but the newlines split it into four
    // lines, so this count was 2 (the two lines that still began with `|`) and a
    // forged `# FORGED HEADING` appeared in the document body.
    const rows = skippedTableRows(md);
    expect(rows).toHaveLength(1);

    // The row still has exactly the 3 declared columns. Counting separators is the
    // assertion that actually detects a column injection: an unescaped `|` raises
    // this to 5 and silently shifts "How to enable" into the wrong column.
    const cells = rows[0].split(/(?<!\\)\|/);
    expect(cells).toHaveLength(5); // leading + 3 cells + trailing

    // The forged heading must not exist as a heading anywhere in the document.
    expect(md).not.toMatch(/^# FORGED HEADING/m);
    // The scanner name is still legible — escaping must not destroy the content.
    expect(md).toContain('`llm-vuln-scan`');
    expect(md).toContain('llm_stage_error');
  });

  it('a hostile skipReason is escaped too, not just the hint', async () => {
    // skipReason is a closed union in production, so this can only arrive from a
    // hand-edited or legacy scanners_executed blob. It is still rendered, so it is
    // still escaped — the row must not be forgeable from EITHER column.
    const row = {
      scanner: 'zap',
      skipped: true,
      skipReason: 'no_target_url | forged',
      skipHint: 'Set targetUrl',
      findings: 0,
      duration: 0,
    };
    setupMock({
      scan: { ...baseScan, scanners_executed: [row] },
      openFindings: [],
      scannersExecuted: [row],
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    const cells = skippedTableRows(md)[0].split(/(?<!\\)\|/);
    expect(cells).toHaveLength(5);
  });

  it('a benign hint is still rendered readably (the fix is not over-escaping)', async () => {
    // Guard against "fix" by mangling: the appendix exists to be READ. If escaping
    // made ordinary hints unreadable the control would be traded for the feature.
    const row = {
      scanner: 'llm-verifier',
      skipped: true,
      skipReason: 'no_verifiable_findings',
      skipHint: 'No confirmed or likely open findings were present, so exploit verification had nothing to verify.',
      findings: 0,
      duration: 0,
    };
    setupMock({
      scan: { ...baseScan, scanners_executed: [row] },
      openFindings: [],
      scannersExecuted: [row],
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('no_verifiable_findings');
    expect(md).toContain('No confirmed or likely open findings were present');
  });
});

// ─── INC-G — coverage surfacing in the markdown report ────────────────────────
//
// REQ-SB-066 (rest) / INT-006. INC-F made the DASHBOARD tell the truth about
// coverage; the report is the artifact that outlives the session, and it was
// still describing a scan with dead analyzers as clean.
//
// Every coverage fact asserted below is SERVED, not composed here: `kind` comes
// from `classifyScannerEntry` (the same function that ceilinged the score and
// the same one INC-E's signed predicate uses), file counts come from
// `classifyCoverage`, and the banner text is the assessment's own
// `explanation`. There is deliberately no fifth label table — see the INC-G
// readback §2 and operator decision D3.

describe('INC-G — Scanners Executed table carries per-analyzer coverage', () => {
  beforeEach(() => vi.clearAllMocks());

  /** Rows of the Scanners Executed table, excluding header and separator. */
  function executedTableRows(md: string): string[] {
    const start = md.indexOf('## Scanners Executed');
    expect(start, 'Scanners Executed section missing').toBeGreaterThan(-1);
    const section = md.slice(start);
    const end = section.indexOf('\n## ', 1);
    return (end === -1 ? section : section.slice(0, end))
      .split('\n')
      .filter((l) => l.startsWith('|') && !/^\|\s*-+/.test(l) && !l.includes('| Scanner |'));
  }

  it('a measured analyzer renders its file count; an unmeasured one never renders 0', async () => {
    // THE ASYMMETRY IS THE WHOLE POINT (coverage-state.ts): a `measured` result
    // may legitimately carry `filesScanned: 0` ("we measured, and it was zero"),
    // while `not_measured` must omit the number entirely. Rendering `0` for
    // "we did not look" is the exact defect this increment closes.
    const rows = [
      {
        scanner: 'opengrep',
        success: true,
        skipped: false,
        findings: 3,
        duration: 1200,
        evidence: { filesAnalyzed: 412, coverageSource: 'scanner' },
      },
      {
        // Ran successfully but reported no provenance marker — NOT measured.
        scanner: 'bandit',
        success: true,
        skipped: false,
        findings: 0,
        duration: 800,
        evidence: { filesAnalyzed: 99 },
      },
      {
        // Measured, and the honest answer was zero.
        scanner: 'checkov',
        success: true,
        skipped: false,
        findings: 0,
        duration: 300,
        evidence: { filesAnalyzed: 0, coverageSource: 'scanner' },
      },
    ];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    const tableRows = executedTableRows(md);

    const opengrep = tableRows.find((r) => r.includes('opengrep'))!;
    expect(opengrep, 'measured analyzer must render its file count').toContain('412');

    const bandit = tableRows.find((r) => r.includes('bandit'))!;
    expect(bandit, 'unprovenanced count must NOT be rendered as a measurement').not.toContain('99');
    expect(bandit).toContain('not measured');

    const checkov = tableRows.find((r) => r.includes('checkov'))!;
    expect(checkov, 'a measured zero is a measurement and must render as 0').toMatch(/\|\s*0\s*\|/);
    expect(checkov).not.toContain('not measured');
  });

  it('the coverage column cannot be forged by a hostile skipHint in the same row', async () => {
    // A NEW SINK. The Skipped Scanners appendix was hardened by INC-D, but this
    // table grew a column, and a wider table is a new place for an injected `|`
    // to land: it shifts every later cell, so a forged pipe in `notes` could
    // move attacker text under the Coverage heading and fabricate a file count.
    const rows = [
      {
        scanner: 'llm-vuln-scan',
        success: true,
        skipped: true,
        skipReason: 'llm_stage_error',
        skipHint: 'boom | 9999 | forged\n# FORGED HEADING\n| evil | row |',
        findings: 0,
        duration: 0,
      },
    ];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    const tableRows = executedTableRows(md);

    expect(tableRows, 'the hostile hint must not spawn extra rows').toHaveLength(1);
    // Counting UNESCAPED separators is the assertion that detects a column
    // injection; a raw `|` raises this beyond the declared column count.
    const cells = tableRows[0].split(/(?<!\\)\|/);
    expect(cells).toHaveLength(8); // leading + 6 columns + trailing
    expect(md).not.toMatch(/^# FORGED HEADING/m);
  });
});

describe('INC-G — skipped analyzers split by coverage kind, not lumped together', () => {
  beforeEach(() => vi.clearAllMocks());

  const gapRow = {
    scanner: 'zap',
    success: true,
    skipped: true,
    skipReason: 'no_target_url',      // GAP_REASONS
    skipHint: 'Add an Application URL in Project Settings',
    findings: 0,
    duration: 0,
  };
  const naRow = {
    scanner: 'bandit',
    success: true,
    skipped: true,
    skipReason: 'no_python_project',  // NOT_APPLICABLE_REASONS
    skipHint: 'No Python sources were found in this repository',
    findings: 0,
    duration: 0,
  };

  it('a gap and a not-applicable never appear under the same heading', async () => {
    // THE DEFECT INC-F REMOVED FROM THE DASHBOARD, still live in the report:
    // one flat "Skipped Scanners" appendix in which an analyzer that COULD have
    // run and did not is visually identical to one whose subject matter is
    // genuinely absent. The first ceilings the score; the second does not.
    const rows = [gapRow, naRow];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    const gapAt = md.indexOf('## Coverage Gaps');
    const naAt = md.indexOf('## Not Applicable');
    expect(gapAt, 'Coverage Gaps section missing').toBeGreaterThan(-1);
    expect(naAt, 'Not Applicable section missing').toBeGreaterThan(-1);

    const gapSection = md.slice(gapAt, naAt > gapAt ? naAt : undefined);
    const naSection = naAt > gapAt ? md.slice(naAt) : md.slice(naAt, gapAt);

    expect(gapSection).toContain('no_target_url');
    expect(gapSection, 'a not-applicable reason must not be filed as a gap').not.toContain('no_python_project');
    expect(naSection).toContain('no_python_project');
    expect(naSection, 'a gap must not be filed as not-applicable').not.toContain('no_target_url');
  });

  it('the banner count and the Coverage Gaps count are the SAME number', async () => {
    // FOUND AGAINST LIVE DATA, not by these fixtures. An analyzer that RAN AND
    // FAILED is a coverage gap (`classification: 'errored'`) but is NOT skipped,
    // so it never reaches `dispositions.skippedScanners`. Sourcing the section
    // from the skipped list produced a report reading "12 of 63 analyzers did
    // not run" directly above a table listing 10 — and the "See Coverage Gaps
    // below" pointer led to a table missing the two the reader most wanted.
    //
    // Both are now derived from `coverageAssessment.gaps`, so the numbers are
    // equal by construction. This test exists because the unit fixtures had no
    // errored analyzer and therefore could not have caught it.
    const rows = [
      { scanner: 'opengrep', success: true, skipped: false, findings: 0, duration: 5 },
      { scanner: 'zap', success: true, skipped: true, skipReason: 'no_target_url', skipHint: 'Add a URL', findings: 0, duration: 0 },
      { scanner: 'trivy', success: false, skipped: false, error: 'exit status 2', findings: 0, duration: 5 },
      { scanner: 'bandit', success: true, skipped: true, skipReason: 'no_python_project', skipHint: 'no python', findings: 0, duration: 0 },
    ];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    // 2 gaps: zap (skipped, gap reason) and trivy (errored). bandit is
    // not-applicable; opengrep ran.
    const banner = /(\d+) of (\d+) analyzer\(s\) did not run/.exec(md)!;
    expect(banner, 'coverage banner missing').not.toBeNull();
    const heading = /## Coverage Gaps \((\d+)\)/.exec(md)!;
    expect(heading, 'Coverage Gaps section missing').not.toBeNull();

    expect(heading[1]).toBe(banner[1]);
    expect(Number(heading[1])).toBe(2);

    // The errored analyzer is IN the gaps table, not only in Scanners Executed.
    const gapSection = md.slice(md.indexOf('## Coverage Gaps'), md.indexOf('## Not Applicable'));
    expect(gapSection).toContain('trivy');
    expect(gapSection).toContain('zap');
    expect(gapSection).not.toContain('bandit');
  });

  it('an UNRECOGNISED reason is filed as a gap, not as not-applicable (fail-closed)', async () => {
    // `classifyScannerEntry` returns 'ambiguous' for a reason in neither table
    // and the scorer treats that as a gap. The report must inherit that reading:
    // a scanner author who adds a reason and forgets the classification tables
    // makes the report louder, never quieter.
    const rows = [{
      scanner: 'mystery',
      success: true,
      skipped: true,
      skipReason: 'reason_from_the_future',
      skipHint: 'n/a',
      findings: 0,
      duration: 0,
    }];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    const gapAt = md.indexOf('## Coverage Gaps');
    expect(gapAt).toBeGreaterThan(-1);
    const naAt = md.indexOf('## Not Applicable');
    const gapSection = md.slice(gapAt, naAt > gapAt ? naAt : undefined);
    expect(gapSection).toContain('reason_from_the_future');
  });

  it('a section heading cannot be forged from a hostile reason token', async () => {
    // A NEW SINK: the headings are derived, and the reason token is rendered
    // beneath them. A reason carrying markdown must not be able to close its own
    // section and open a fake one.
    const rows = [{
      scanner: 'zap',
      success: true,
      skipped: true,
      skipReason: 'no_target_url\n## Not Applicable\n',
      skipHint: 'x',
      findings: 0,
      duration: 0,
    }];
    setupMock({
      scan: { ...baseScan, scanners_executed: rows },
      openFindings: [],
      scannersExecuted: rows,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    // Exactly one "Not Applicable" heading may exist (the real one, or none) —
    // never a second one forged from scanner data.
    const forged = md.match(/^## Not Applicable/gm) ?? [];
    expect(forged.length).toBeLessThanOrEqual(1);
  });
});

describe('INC-G — the score is never presented as clean when analyzers did not run', () => {
  beforeEach(() => vi.clearAllMocks());

  const partialCoverage = [
    { scanner: 'opengrep', success: true, skipped: false, findings: 0, duration: 10, evidence: { filesAnalyzed: 12, coverageSource: 'scanner' } },
    { scanner: 'zap', success: true, skipped: true, skipReason: 'no_target_url', skipHint: 'Add an Application URL', findings: 0, duration: 0 },
    { scanner: 'trivy', success: false, skipped: false, error: 'exit 2', findings: 0, duration: 5 },
  ];

  it('THE AC: a partial-coverage scan names the unassessed analyzers beside the score', async () => {
    setupMock({
      scan: { ...baseScan, scanners_executed: partialCoverage },
      openFindings: [],
      scannersExecuted: partialCoverage,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    // The banner sits beside the score, before the first `##` section, so a
    // reader cannot see the number without the caveat.
    const firstSection = md.indexOf('\n## ');
    const header = md.slice(0, firstSection);
    expect(header, 'the caveat must sit beside the score, not in an appendix').toMatch(/analyzer/i);
    // And it names the analyzers, rather than gesturing at "some".
    expect(md).toContain('zap');
    expect(md).toContain('trivy');
  });

  it('THE AC: a zero-finding scan with gaps is NOT described as clean', async () => {
    // `generateRecommendations` printed "No findings detected -- maintain
    // current security practices and scan regularly" whenever the open-findings
    // list was empty, REGARDLESS of how many analyzers never ran. That sentence
    // on a scan with a dead DAST analyzer is the single most load-bearing lie in
    // the report, because it is the one a reader quotes.
    setupMock({
      scan: { ...baseScan, scanners_executed: partialCoverage },
      openFindings: [],
      scannersExecuted: partialCoverage,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });

    expect(md, 'a scan with coverage gaps must not be called clean').not.toContain(
      'No findings detected -- maintain current security practices',
    );
    expect(md.toLowerCase()).toMatch(/did not run|not a clean bill|coverage gap/);
  });

  it('non-vacuity: a FULLY covered zero-finding scan still reads as clean', async () => {
    // Guard against "fixing" the above by deleting the clean-bill sentence
    // outright. A genuinely clean scan must still be reported as clean, or the
    // signal is worthless in the other direction.
    const full = [
      { scanner: 'opengrep', success: true, skipped: false, findings: 0, duration: 10, evidence: { filesAnalyzed: 12, coverageSource: 'scanner' } },
      { scanner: 'bandit', success: true, skipped: true, skipReason: 'no_python_project', skipHint: 'no python', findings: 0, duration: 0 },
    ];
    setupMock({
      scan: { ...baseScan, scanners_executed: full },
      openFindings: [],
      scannersExecuted: full,
      projectId: 'p1',
    });

    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain('No findings detected');
    expect(md).not.toMatch(/## Coverage Gaps/);
  });
});

describe('Markdown report — a framework note is shown on the open finding it annotates', () => {
  beforeEach(() => vi.clearAllMocks());

  const finding = (metadata: Record<string, unknown>) => ({
    id: 'f-fw', scanner: 'bandit', rule_id: 'B608', severity: 'high',
    title: 'SQL injection', description: 'd',
    file_path: 'app/db.py', line_number: 7, cwe_id: null, owasp_category: null, metadata,
  });
  const scan = { ...baseScan, findings_count: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 } };

  it('prints metadata.frameworkNote, escaped, and says it is not a dismissal', async () => {
    const note = 'Framework default, django: Django ORM uses parameterized queries by default. <b>x</b>';
    setupMock({ scan, openFindings: [finding({ frameworkNote: note })], projectId: 'p1' });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).toContain(`**Framework note (not a dismissal):** ${escapeMarkdownField(note)}`);
    expect(md).not.toContain('<b>x</b>');
  });

  it('prints no framework line for a finding without the note', async () => {
    setupMock({ scan, openFindings: [finding({})], projectId: 'p1' });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    expect(md).not.toContain('Framework note');
  });
});

describe('Markdown report — "zero open" counts low and above (operator ruling 2026-11-29)', () => {
  beforeEach(() => vi.clearAllMocks());

  const summaryOf = async (counts: Record<string, number>) => {
    setupMock({ scan: { ...baseScan, findings_count: counts }, openFindings: [], projectId: 'p1' });
    const md = await generateMarkdownReport({ scanId: 'scan-1', userId: 'u1' });
    return md.slice(md.indexOf('## Summary'), md.indexOf('\n## ', md.indexOf('## Summary') + 1));
  };

  it('info-only open findings: Total (open) counts them, needs work is 0', async () => {
    const s = await summaryOf({ critical: 0, high: 0, medium: 0, low: 0, info: 4, total: 4 });
    expect(s).toContain('| Info | 4 |');
    expect(s).toContain('| **Total (open)** | **4** |');
    expect(s).toContain('| **Needs work (open, low and above)** | **0** |');
  });

  it('negative control: one low finding is one that needs work', async () => {
    const s = await summaryOf({ critical: 0, high: 0, medium: 0, low: 1, info: 4, total: 5 });
    expect(s).toContain('| **Total (open)** | **5** |');
    expect(s).toContain('| **Needs work (open, low and above)** | **1** |');
  });
});
