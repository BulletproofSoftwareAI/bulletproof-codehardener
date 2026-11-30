import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  generateSarifReport,
  NOT_ASSESSED_RULE_ID,
  NOT_ASSESSED_NOTIFICATION_ID,
} from './sarif-generator.js';
// Q34 DEFECT 1. The REAL narrower for the persisted coverage assessment, so the
// zero-coverage fixture below is validated against the production reader rather
// than assumed to satisfy it.
import { toPersistedCoverageAssessment } from '../assurance/scan-coverage.js';
// REQ-SB-SEC-028 (below). The PRODUCERS whose redaction this file's planted-secret
// arms depend on, imported so the arms run the real ones rather than a local copy.
import { parseFindings, toNormalizedFindings } from '../scanners/llm-vuln-scan.js';
import { redactSecrets } from '../scanners/llm-agent.js';

/**
 * The SARIF generator now makes multiple DB calls (findings + getScanDispositions
 * which queries scan, dismissed findings, project, and active suppression rules).
 * To keep the test setup ergonomic we route by inspecting the assembled SQL
 * template strings and returning the right rows for each query.
 */
function makeMockExecute(opts: {
  findings?: Record<string, unknown>[];
  // Operator ruling Q34 widened the generator's scan SELECT from
  // `scanners_executed` alone to `scanners_executed, quality_level,
  // coverage_assessment`, so this row is no longer single-keyed.
  scanRow?: Record<string, unknown> | null;
  dismissedRows?: Record<string, unknown>[];
  scanProjectRow?: { project_id: string } | null;
  suppressionRules?: Record<string, unknown>[];
}) {
  return vi.fn((q: { strings: TemplateStringsArray }) => {
    const sql = q.strings.join(' ');
    if (sql.includes('FROM findings f') && sql.includes('JOIN scans')) {
      return Promise.resolve({ rows: opts.findings ?? [] });
    }
    // Matched on the FROM clause, not on the full projection list, so widening
    // the SELECT again does not silently route the scan row to the `[]` default
    // below — which is how a fixture stops exercising the code it names.
    if (sql.includes('scanners_executed') && sql.includes('FROM scans WHERE id')) {
      return Promise.resolve({ rows: opts.scanRow !== undefined ? (opts.scanRow ? [opts.scanRow] : []) : [{ scanners_executed: null }] });
    }
    if (sql.includes('SELECT project_id FROM scans')) {
      return Promise.resolve({ rows: opts.scanProjectRow !== undefined ? (opts.scanProjectRow ? [opts.scanProjectRow] : []) : [] });
    }
    if (sql.includes('AND f.status IN')) {
      return Promise.resolve({ rows: opts.dismissedRows ?? [] });
    }
    if (sql.includes('FROM finding_suppressions')) {
      return Promise.resolve({ rows: opts.suppressionRules ?? [] });
    }
    return Promise.resolve({ rows: [] });
  });
}

const mockExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: {
    execute: (...args: unknown[]) => mockExecute(...args),
  },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({
    strings,
    values,
    _tag: 'sql',
  }),
}));

// ─── Helpers ─────────────────────────────────────────────────────────────────

function setupMock(findings: Record<string, unknown>[], extra: {
  dismissedRows?: Record<string, unknown>[];
  scanners_executed?: unknown;
  suppressionRules?: Record<string, unknown>[];
  // Q34 DEFECT 1. Absent means absent — the column is simply not on the row, the
  // shape of a scan that was never scored, and NOT `quality_level: null`, which
  // would be a persisted null. The two are different facts and the arms below
  // rely on being able to express each.
  quality_level?: unknown;
  coverage_assessment?: unknown;
} = {}) {
  mockExecute.mockImplementation(makeMockExecute({
    findings,
    scanRow: {
      scanners_executed: extra.scanners_executed ?? null,
      ...('quality_level' in extra ? { quality_level: extra.quality_level } : {}),
      ...('coverage_assessment' in extra ? { coverage_assessment: extra.coverage_assessment } : {}),
    },
    scanProjectRow: { project_id: 'proj-1' },
    dismissedRows: extra.dismissedRows,
    suppressionRules: extra.suppressionRules,
  }));
}

function makeFindingRow(overrides: Record<string, unknown> = {}) {
  return {
    id: 'f-1',
    scan_id: 'scan-1',
    scanner: 'semgrep',
    tool_name: null,
    rule_id: 'security/sql-injection',
    severity: 'high',
    title: 'SQL Injection detected',
    description: 'User input concatenated into SQL query',
    description_simple: 'Attackers can manipulate your database',
    file_path: 'src/controllers/user.ts',
    line_number: 42,
    column_number: 10,
    cwe_id: 'CWE-89',
    owasp_category: 'A03:2021-Injection',
    fix_description: 'Use parameterized queries',
    project_name: 'test-project',
    ...overrides,
  };
}

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('SARIF Generator', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Default: scan exists with no skipped scanners and no dismissed findings.
    mockExecute.mockImplementation(makeMockExecute({
      findings: [makeFindingRow()],
      scanRow: { scanners_executed: null },
      scanProjectRow: { project_id: 'proj-1' },
    }));
  });

  it('generates valid SARIF 2.1.0 structure', async () => {
    mockExecute.mockImplementation(makeMockExecute({
      findings: [makeFindingRow()],
      scanRow: { scanners_executed: null },
      scanProjectRow: { project_id: 'proj-1' },
    }));

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.$schema).toContain('sarif-schema-2.1.0');
    expect(result.version).toBe('2.1.0');
    expect(result.runs).toBeDefined();
    expect(Array.isArray(result.runs)).toBe(true);
  });

  it('includes all findings as results', async () => {
    setupMock([
        makeFindingRow({ id: 'f-1', rule_id: 'rule-a', title: 'Finding A' }),
        makeFindingRow({ id: 'f-2', rule_id: 'rule-b', title: 'Finding B' }),
        makeFindingRow({ id: 'f-3', rule_id: 'rule-c', title: 'Finding C' }),
      ]);

    const result = await generateSarifReport('scan-1', 'user-1');

    const allResults = result.runs.flatMap(r => r.results);
    expect(allResults).toHaveLength(3);
  });

  it('maps severity to SARIF level correctly', async () => {
    setupMock([
        makeFindingRow({ id: 'f-1', severity: 'critical', rule_id: 'r1' }),
        makeFindingRow({ id: 'f-2', severity: 'high', rule_id: 'r2' }),
        makeFindingRow({ id: 'f-3', severity: 'medium', rule_id: 'r3' }),
        makeFindingRow({ id: 'f-4', severity: 'low', rule_id: 'r4' }),
        makeFindingRow({ id: 'f-5', severity: 'info', rule_id: 'r5' }),
      ]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const results = result.runs[0].results;

    expect(results[0].level).toBe('error');     // critical
    expect(results[1].level).toBe('error');     // high
    expect(results[2].level).toBe('warning');   // medium
    expect(results[3].level).toBe('note');      // low
    expect(results[4].level).toBe('none');      // info
  });

  it('includes tool information with scanner name', async () => {
    setupMock([makeFindingRow({ scanner: 'trivy' })]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs[0].tool.driver.name).toBe('codehardener-trivy');
    // The release version from backend/package.json, not a literal (it said 0.1.0 in 0.2.0).
    expect(result.runs[0].tool.driver.version).toBe(JSON.parse(readFileSync(path.resolve(__dirname, '../../../package.json'), 'utf8')).version);
  });

  it('handles empty findings array', async () => {
    setupMock([]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs).toEqual([]);
    expect(result.version).toBe('2.1.0');
  });

  it('includes file path and line number in locations', async () => {
    setupMock([makeFindingRow({
        file_path: 'src/auth/login.ts',
        line_number: 55,
        column_number: 8,
      })]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const location = result.runs[0].results[0].locations![0];

    expect(location.physicalLocation.artifactLocation.uri).toBe('src/auth/login.ts');
    expect(location.physicalLocation.region!.startLine).toBe(55);
    expect(location.physicalLocation.region!.startColumn).toBe(8);
  });

  it('omits locations when file_path is null', async () => {
    setupMock([makeFindingRow({ file_path: null, line_number: null })]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs[0].results[0].locations).toBeUndefined();
  });

  it('omits region when line_number is null', async () => {
    setupMock([makeFindingRow({ file_path: 'src/index.ts', line_number: null })]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const location = result.runs[0].results[0].locations![0];

    expect(location.physicalLocation.artifactLocation.uri).toBe('src/index.ts');
    expect(location.physicalLocation.region).toBeUndefined();
  });

  it('groups findings by scanner into separate runs', async () => {
    setupMock([
        makeFindingRow({ id: 'f-1', scanner: 'semgrep', rule_id: 'r1' }),
        makeFindingRow({ id: 'f-2', scanner: 'semgrep', rule_id: 'r2' }),
        makeFindingRow({ id: 'f-3', scanner: 'trivy', rule_id: 'r3' }),
      ]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs).toHaveLength(2);

    const semgrepRun = result.runs.find(r => r.tool.driver.name === 'codehardener-semgrep');
    const trivyRun = result.runs.find(r => r.tool.driver.name === 'codehardener-trivy');

    expect(semgrepRun!.results).toHaveLength(2);
    expect(trivyRun!.results).toHaveLength(1);
  });

  it('builds unique rules from findings per scanner', async () => {
    setupMock([
        makeFindingRow({ id: 'f-1', rule_id: 'sql-injection', title: 'SQL Injection' }),
        makeFindingRow({ id: 'f-2', rule_id: 'sql-injection', title: 'SQL Injection' }), // duplicate rule
        makeFindingRow({ id: 'f-3', rule_id: 'xss', title: 'Cross-Site Scripting' }),
      ]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const rules = result.runs[0].tool.driver.rules;

    expect(rules).toHaveLength(2); // sql-injection and xss, not 3
    expect(rules.map(r => r.id)).toContain('sql-injection');
    expect(rules.map(r => r.id)).toContain('xss');
  });

  it('includes CWE helpUri when cwe_id is present', async () => {
    setupMock([makeFindingRow({ cwe_id: 'CWE-89' })]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const rule = result.runs[0].tool.driver.rules[0];

    expect(rule.helpUri).toBe('https://cwe.mitre.org/data/definitions/89.html');
  });

  it('includes fix descriptions when available', async () => {
    setupMock([makeFindingRow({ fix_description: 'Use parameterized queries instead of string concatenation' })]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs[0].results[0].fixes).toBeDefined();
    expect(result.runs[0].results[0].fixes![0].description.text).toContain('parameterized queries');
  });

  it('falls back to tool_name when scanner is null', async () => {
    setupMock([makeFindingRow({ scanner: null, tool_name: 'custom-scanner' })]);

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(result.runs[0].tool.driver.name).toBe('codehardener-custom-scanner');
  });

  it('REQ-SB-052: the analyzer\'s own text leads and the canned CWE prose is labelled, not dropped', async () => {
    // THIS ARM REPLACES `uses description_simple for message text when available`,
    // which asserted `message.text` was EXACTLY `description_simple` — i.e. it
    // pinned the defect. `description_simple` is not a summary of the finding; it
    // is the canned per-CWE paragraph `translator/plain-language.ts:148-150`
    // substitutes for the analyzer's text whenever the CWE is mapped. That arm
    // therefore required the model's reasoning to be absent from the export.
    setupMock([makeFindingRow({
        description: 'Technical jargon here',
        description_simple: 'Plain language explanation',
      })]);

    const result = await generateSarifReport('scan-1', 'user-1');
    const text = result.runs[0].results[0].message.text;

    // Model text first...
    expect(text.startsWith('Technical jargon here')).toBe(true);
    // ...canned prose still present, so this is a REORDERING not a deletion...
    expect(text).toContain('Plain language explanation');
    // ...and explicitly marked as boilerplate.
    expect(text).toContain('Generic CWE description (boilerplate');
    expect(text.indexOf('Technical jargon here'))
      .toBeLessThan(text.indexOf('Plain language explanation'));
  });
});

/**
 * REQ-SB-052 — "A multi-file citation chain MUST survive parsing and persistence:
 * every `file:line` in the chain and each link's stated contribution MUST reach
 * the `Finding` record and be rendered in the reports."
 *
 * The row's stated negative is the target: "A single-file report at `auth.ts:31`
 * is the shipped-prompt failure mode and MUST NOT pass."
 *
 * FIXTURE: one stored finding carrying ALL FOUR model anchors and THREE physical
 * locations (its own, plus two chain links).
 *
 *   A1 narrative          — `description`
 *   A2 additional locs    — `metadata.citationChain[].file/.line`
 *   A3 dataflow steps     — `metadata.citationChain[].contribution` + `.dataflowSteps`
 *   A4 evidence           — `metadata.exploitScenario` / `.confidenceReason`
 *
 * SARIF CONSTRUCT, and why. Chain links go in `relatedLocations` (SARIF 2.1.0
 * §3.27.22, "each of which represents a location relevant to understanding the
 * result"), NOT in `locations`: §3.27.12 states "The `locations` array SHALL NOT
 * contain more than one element unless the condition indicated by the result, if
 * any, can only be corrected by making a change at every location specified in
 * the array." A compose file that publishes the listener is context for the
 * finding, not a second site that must be edited to close it. The spec's own
 * taint example (§3.11.6 EXAMPLE 2) renders exactly this shape — sink in
 * `locations`, source in `relatedLocations` with an `id`, linked from the message
 * as `[here](3)` — without reaching for `codeFlows` (§3.27.18, "execution path
 * details").
 */
describe('SARIF Generator — REQ-SB-052 multi-location citation chain', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  /** A finding whose evidence spans three files, as the cross-artifact directive elicits. */
  function chainFindingRow() {
    return makeFindingRow({
      scanner: 'llm-vuln-scan',
      rule_id: 'LLM-VS-auth-bypass',
      title: 'Unauthenticated caller reaches admin routes in the image as built',
      description:
        'AUTH_REQUIRED defaults to false, so requireAuth() is a no-op in the shipped image.',
      description_simple: 'Attackers can manipulate your database',
      file_path: 'src/api/middleware/auth.ts',
      line_number: 31,
      metadata: {
        stage: 'vuln-scan',
        exploitScenario:
          'An unauthenticated GET to /admin/export returns every user record.',
        confidenceReason: 'Confirmed by reading the compose file and the entrypoint.',
        citationChain: [
          {
            file: 'docker-compose.yml',
            line: 14,
            contribution: 'publishes 8080 without setting AUTH_REQUIRED',
          },
          {
            file: 'docker/entrypoint.sh',
            line: 7,
            contribution: 'starts the server with no auth env var supplied',
          },
        ],
        dataflowSteps: ['unauthenticated request', 'requireAuth()', 'adminRouter'],
      },
    });
  }

  it('emits EVERY cited location, not just the primary one', async () => {
    setupMock([chainFindingRow()]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const result = sarif.runs[0].results[0];

    // §3.27.12 — the one site that must be changed to fix it.
    expect(result.locations).toHaveLength(1);
    expect(result.locations![0].physicalLocation.artifactLocation.uri)
      .toBe('src/api/middleware/auth.ts');
    expect(result.locations![0].physicalLocation.region!.startLine).toBe(31);

    // §3.27.22 — the rest of the chain. THIS is the assertion the pre-fix
    // generator could not satisfy: it emitted one physicalLocation, full stop.
    expect(result.relatedLocations).toHaveLength(2);
    const uris = result.relatedLocations!.map(
      (l) => l.physicalLocation.artifactLocation.uri,
    );
    expect(uris).toEqual(['docker-compose.yml', 'docker/entrypoint.sh']);
    expect(result.relatedLocations![0].physicalLocation.region!.startLine).toBe(14);
    expect(result.relatedLocations![1].physicalLocation.region!.startLine).toBe(7);

    // Three physical locations in total. The row's negative — a single-file
    // report — is now unreachable for a finding that cited three files.
    const allPhysical = [...result.locations!, ...result.relatedLocations!];
    expect(allPhysical).toHaveLength(3);
  });

  it('carries each link\'s STATED CONTRIBUTION, not just its path', async () => {
    setupMock([chainFindingRow()]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const related = sarif.runs[0].results[0].relatedLocations!;

    // §3.28.5 `location.message`. Without this a reader gets
    // `docker-compose.yml:14` and no reason to care — and "state what each
    // contributes" is half of what the directive asks the model for.
    expect(related[0].message!.text).toBe('publishes 8080 without setting AUTH_REQUIRED');
    expect(related[1].message!.text).toBe('starts the server with no auth env var supplied');
  });

  it('ids each related location and links it from the message (§3.28.2 / §3.11.6)', async () => {
    setupMock([chainFindingRow()]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const result = sarif.runs[0].results[0];

    // §3.28.2: unique among all location objects belonging to this result.
    const ids = result.relatedLocations!.map((l) => l.id);
    expect(ids).toEqual([0, 1]);
    expect(new Set(ids).size).toBe(ids.length);

    // §3.11.6: "if link destination is a non-negative integer, it SHALL refer to
    // a location object whose id property equals the value of link destination.
    // In this case, theResult SHALL contain exactly one location object with
    // that id."
    expect(result.message.text).toContain('[docker-compose.yml:14](0)');
    expect(result.message.text).toContain('[docker/entrypoint.sh:7](1)');
    for (const id of ids) {
      const targets = result.relatedLocations!.filter((l) => l.id === id);
      expect(targets).toHaveLength(1);
    }
  });

  it('all FOUR model anchors survive into the SARIF result', async () => {
    setupMock([chainFindingRow()]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const result = sarif.runs[0].results[0];
    const text = result.message.text;
    const props = result.properties!;

    // A1 — narrative, and FIRST.
    expect(text.startsWith(
      'AUTH_REQUIRED defaults to false, so requireAuth() is a no-op in the shipped image.',
    )).toBe(true);
    expect(props.modelNarrative).toBe(
      'AUTH_REQUIRED defaults to false, so requireAuth() is a no-op in the shipped image.',
    );

    // A2 — additional locations, machine-readable as well as in prose.
    expect(props.citationChain).toEqual([
      { file: 'docker-compose.yml', line: 14, contribution: 'publishes 8080 without setting AUTH_REQUIRED' },
      { file: 'docker/entrypoint.sh', line: 7, contribution: 'starts the server with no auth env var supplied' },
    ]);

    // A3 — dataflow steps.
    expect(props.dataflowSteps).toEqual([
      'unauthenticated request', 'requireAuth()', 'adminRouter',
    ]);
    expect(text).toContain('unauthenticated request -> requireAuth() -> adminRouter');

    // A4 — evidence.
    expect(props.evidence).toEqual([
      'An unauthenticated GET to /admin/export returns every user record.',
      'Confirmed by reading the compose file and the entrypoint.',
    ]);
    expect(text).toContain('An unauthenticated GET to /admin/export returns every user record.');

    // And the canned paragraph is last and labelled — kept, demoted.
    expect(props.genericCweProse).toBe('Attackers can manipulate your database');
    expect(text.indexOf('Attackers can manipulate your database'))
      .toBeGreaterThan(text.indexOf('AUTH_REQUIRED defaults to false'));
  });

  it('a finding with no chain is unchanged: no relatedLocations key at all', async () => {
    // Guards against the fix leaking an empty array onto every finding from all
    // ~70 scanners, which would tell a consumer "we looked for related locations
    // and there are none" for tools that never look.
    setupMock([makeFindingRow({ metadata: null })]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const result = sarif.runs[0].results[0];

    expect(result.locations).toHaveLength(1);
    expect(result.relatedLocations).toBeUndefined();
    expect('relatedLocations' in result).toBe(false);
  });

  it('rejects a hostile chain link rather than pointing a reader at the repo root', async () => {
    // Chain links are model-authored text on their way into an artifactLocation
    // URI. A link with no usable `file` must be DROPPED, not emitted with an
    // empty uri that a consumer resolves against the run base.
    setupMock([makeFindingRow({
      scanner: 'llm-vuln-scan',
      metadata: {
        citationChain: [
          { file: '', line: 3, contribution: 'no path at all' },
          { file: 'src/real.ts', line: 9, contribution: 'kept' },
          { file: 'src/real.ts', line: 9, contribution: 'duplicate of the above' },
        ],
      },
    })]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const related = sarif.runs[0].results[0].relatedLocations!;

    expect(related).toHaveLength(1);
    expect(related[0].physicalLocation.artifactLocation.uri).toBe('src/real.ts');
  });
});

describe('SARIF Generator — cross-scanner duplicates', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  function dismissedRow(overrides: Record<string, unknown> = {}) {
    return {
      id: 'f-1',
      scanner: 'trivy',
      rule_id: 'CVE-2026-45623',
      severity: 'high',
      title: 'CVE-2026-45623: postcss',
      file_path: 'marketing/package-lock.json',
      line_number: null,
      cwe_id: null,
      owasp_category: null,
      status: 'false_positive',
      dismissed_reason: '[Auto] duplicate of grype finding CVE-2026-45623',
      dismissed_comment: null,
      dismissed_at: '2026-05-01T11:00:00Z',
      dismissed_by: null,
      dismissed_by_email: null,
      dismissed_by_name: null,
      ...overrides,
    };
  }

  /**
   * GitHub Code Scanning reads suppression.status. `accepted` means "a human
   * reviewed this and it is not a real problem". A duplicate of a live CVE is a
   * real problem that happens to be listed elsewhere — exporting it as accepted
   * would launder an unfixed vulnerability into a dismissed alert.
   */
  it('exports a duplicate as underReview, not accepted', async () => {
    setupMock([makeFindingRow({ id: 'f-1', scanner: 'trivy', rule_id: 'CVE-2026-45623' })], {
      dismissedRows: [dismissedRow()],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const suppression = result.runs[0].results[0].suppressions![0];

    expect(suppression.status).toBe('underReview');
    expect(suppression.status).not.toBe('accepted');
    expect(JSON.parse(suppression.justification!).disposition).toBe('duplicate');
    expect(suppression.properties!.disposition).toBe('duplicate');
  });

  it('still exports a genuine false positive as accepted', async () => {
    setupMock([makeFindingRow({ id: 'f-1', scanner: 'bandit', rule_id: 'B101' })], {
      dismissedRows: [dismissedRow({
        id: 'f-1',
        scanner: 'bandit',
        rule_id: 'B101',
        dismissed_reason: 'pytest fixture — assert is intentional',
      })],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const suppression = result.runs[0].results[0].suppressions![0];

    expect(suppression.status).toBe('accepted');
    expect(JSON.parse(suppression.justification!).disposition).toBe('false_positive');
  });
});

// ─── INC-G — invocation records for EXECUTED analyzers ────────────────────────
//
// INT-007. Before this, `invocations` was populated ONLY for a scanner found in
// `skippedScanners`. An analyzer that RAN got no invocation at all, so a run
// with `results: []` was indistinguishable from a run whose tool crashed at
// startup — "bandit scanned 412 files and found nothing" and "bandit never
// started" serialized identically. That is scanner blindness in the
// machine-readable artifact, where a human cannot apply judgement to correct it.

describe('INC-G — SARIF invocations distinguish executed, errored and skipped', () => {
  beforeEach(() => vi.clearAllMocks());

  const runFor = (result: Awaited<ReturnType<typeof generateSarifReport>>, scanner: string) =>
    result.runs.find((r) => r.tool.driver.name === `codehardener-${scanner}`)!;

  it('an executed analyzer asserts executionSuccessful and carries its file count', async () => {
    setupMock([makeFindingRow({ scanner: 'semgrep' })], {
      scanners_executed: [
        { scanner: 'semgrep', success: true, skipped: false, findings: 1, duration: 900,
          evidence: { filesAnalyzed: 412, coverageSource: 'scanner' } },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const inv = runFor(result, 'semgrep').invocations;

    expect(inv, 'an executed analyzer must record an invocation').toBeDefined();
    expect(inv![0].executionSuccessful).toBe(true);
    expect(inv![0].properties!.filesScanned).toBe(412);
    expect(inv![0].properties!.coverageState).toBe('measured');
  });

  it('an executed analyzer with no provenance reports not_measured, never 0', async () => {
    // The same asymmetry `coverage-state.ts` enforces everywhere else: absence is
    // STRUCTURAL. A consumer must see the key missing, not a zero it would read
    // as "scanned nothing".
    setupMock([makeFindingRow({ scanner: 'semgrep' })], {
      scanners_executed: [
        { scanner: 'semgrep', success: true, skipped: false, findings: 1, duration: 900,
          evidence: { filesAnalyzed: 77 } },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const props = runFor(result, 'semgrep').invocations![0].properties!;

    expect(props.coverageState).toBe('not_measured');
    expect(props).not.toHaveProperty('filesScanned');
  });

  it('an ERRORED analyzer reports executionSuccessful:false', async () => {
    // The sharper half of the same bug: a scanner that RAN AND FAILED is not in
    // `skippedScanners` either, so it got no invocation and no error
    // notification. A consumer read it as fine.
    setupMock([makeFindingRow({ scanner: 'trivy' })], {
      scanners_executed: [
        { scanner: 'trivy', success: false, skipped: false, error: 'exit status 2', findings: 0, duration: 40 },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const inv = runFor(result, 'trivy').invocations!;

    expect(inv[0].executionSuccessful).toBe(false);
    const notif = inv[0].toolExecutionNotifications!;
    expect(notif[0].level).toBe('error');
    expect(notif[0].message.text).toContain('exit status 2');
  });

  it('a skipped analyzer carries its coverage KIND so a gate can act on it', async () => {
    // `no_target_url` is a GAP; `no_python_project` is NOT_APPLICABLE. A CI gate
    // should be able to fail on the former while tolerating the latter, and that
    // requires the classification on the wire — not a reason string every
    // consumer has to re-classify for itself.
    setupMock([], {
      scanners_executed: [
        { scanner: 'zap', success: true, skipped: true, skipReason: 'no_target_url', skipHint: 'Add a URL', findings: 0, duration: 0 },
        { scanner: 'bandit', success: true, skipped: true, skipReason: 'no_python_project', skipHint: 'no python', findings: 0, duration: 0 },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');

    expect(runFor(result, 'zap').invocations![0].properties!.coverageKind).toBe('gap');
    expect(runFor(result, 'bandit').invocations![0].properties!.coverageKind).toBe('not_applicable');
  });

  it('a hostile skipHint round-trips as JSON without structural change', async () => {
    // A NEW SINK, and the control is NOT the markdown escaper. SARIF is JSON:
    // applying `escapeMarkdownField` here would be cargo-cult — it would corrupt
    // legitimate content while defending nothing, because `JSON.stringify` is
    // what makes a quote or a backslash inert. The correct assertion is that the
    // payload survives serialization as a STRING VALUE and cannot become
    // structure.
    const hostile = 'boom" , "injected": "yes\\\n</script><script>alert(1)</script> x';
    setupMock([], {
      scanners_executed: [
        { scanner: 'zap', success: true, skipped: true, skipReason: 'no_target_url', skipHint: hostile, findings: 0, duration: 0 },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const reparsed = JSON.parse(JSON.stringify(result));
    const invocation = reparsed.runs.find((r: { tool: { driver: { name: string } } }) =>
      r.tool.driver.name === 'codehardener-zap').invocations[0];
    // `skipHint` rides in the NOTIFICATION's property bag (where it already was
    // pre-INC-G), not the invocation's — the invocation bag carries the coverage
    // classification. Both are checked: the payload must not forge a sibling in
    // either.
    const props = invocation.toolExecutionNotifications[0].properties;

    // Byte-for-byte identical after a serialize/parse round trip, and no
    // sibling key was forged by the embedded quote.
    expect(props.skipHint).toBe(hostile);
    expect(props).not.toHaveProperty('injected');
    expect(invocation.properties).not.toHaveProperty('injected');
    expect(invocation.properties.coverageKind).toBe('gap');
    // And it was NOT markdown-escaped: over-escaping would silently corrupt the
    // operator-facing hint in every consumer that renders it.
    expect(props.skipHint).not.toContain('\\|');
    expect(props.skipHint).not.toContain('&lt;');
  });

  it('an analyzer that ran and found NOTHING still appears in the report', async () => {
    // Found while implementing, and larger than the missing invocation the spec
    // named. `byScanner` is built from FINDINGS, and the trailing loop used to
    // iterate skipped scanners only — so an analyzer that ran successfully and
    // found nothing was in neither, and vanished from the SARIF completely. The
    // clean-scan case, the one a consumer most needs to trust, was the one where
    // the evidence of having looked disappeared.
    setupMock([makeFindingRow({ scanner: 'semgrep' })], {
      scanners_executed: [
        { scanner: 'semgrep', success: true, skipped: false, findings: 1, duration: 900,
          evidence: { filesAnalyzed: 412, coverageSource: 'scanner' } },
        { scanner: 'bandit', success: true, skipped: false, findings: 0, duration: 300,
          evidence: { filesAnalyzed: 88, coverageSource: 'scanner' } },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const bandit = runFor(result, 'bandit');

    expect(bandit, 'a clean analyzer must not vanish from the report').toBeDefined();
    expect(bandit.results).toEqual([]);
    expect(bandit.invocations![0].executionSuccessful).toBe(true);
    expect(bandit.invocations![0].properties!.filesScanned).toBe(88);
  });

  it('pseudo-scanner audit rows are not emitted as analyzers', async () => {
    // The pipeline injects `_`-prefixed rows (`_file_inventory` and friends) for
    // audit evidence. They are not analyzers; emitting runs for them would
    // inflate the tool count a consumer sees. Same exclusion as
    // `toCoverageEntries` and `toAttestedAnalyzers`.
    setupMock([], {
      scanners_executed: [
        { scanner: '_file_inventory', success: true, skipped: false, findings: 0, duration: 1 },
        { scanner: 'bandit', success: true, skipped: false, findings: 0, duration: 300,
          evidence: { filesAnalyzed: 88, coverageSource: 'scanner' } },
      ],
    });

    const result = await generateSarifReport('scan-1', 'user-1');
    const names = result.runs.map((r) => r.tool.driver.name);

    expect(names).toContain('codehardener-bandit');
    expect(names).not.toContain('codehardener-_file_inventory');
  });

  it('non-vacuity: a scan with no recorded coverage emits no invented invocations', async () => {
    // `scanners_executed: null` is a real state (older rows). The generator must
    // not manufacture an `executionSuccessful: true` it has no evidence for.
    setupMock([makeFindingRow({ scanner: 'semgrep' })], { scanners_executed: null });

    const result = await generateSarifReport('scan-1', 'user-1');
    expect(runFor(result, 'semgrep').invocations).toBeUndefined();
  });
});

/**
 * ─── REQ-SB-SEC-028 / control C-35 — THE SARIF ARM OF THE PLANTED-SECRET CONJUNCTION
 *
 * `docs/BRD-scanner-blindness.md:614`: "`redactSecrets` MUST be applied to stdout,
 * stderr and retained raw output before persistence, reporting or logging".
 * Acceptance: "the secret appears in no finding, raw output, report, PDF, SARIF, API
 * response, or log line."
 *
 * The `finding` conjunct is closed at llm-vuln-scan.test.ts:728 and the `report`
 * conjunct at markdown-generator.test.ts:399. The 2026-08-14 adversarial pass found
 * NO arm for SARIF — which matters more here than at either of those, because:
 *
 *   `sarif-generator.ts` DOES NOT REDACT AT THE RENDER BOUNDARY. It has no
 *   `redactSecrets` import at all. `markdown-generator.ts:826` does redact at its
 *   read of `threat_models`; SARIF has no equivalent anywhere. Every SARIF field is
 *   emitted exactly as persisted.
 *
 * So the SARIF guarantee is entirely a PRODUCER guarantee, and these arms are
 * written to prove the producer, not to prove a render-time net that does not exist.
 * Each arm plants the secret upstream of the real redacting producer, runs that
 * producer for real, hands the result over in the EXACT persisted shape (column
 * names from `scan.queue.ts:516`, coverage-row keys from `toExecutedEntry`,
 * `scan.queue.ts:736`), and asserts on `JSON.stringify` of the whole SARIF log —
 * a per-field assertion could pass while a sibling field leaked.
 *
 * SEAM, STATED: `db.execute` is mocked in this suite, so "persisted" here means the
 * exact value the DB layer is handed. The producers below are real.
 *
 * SYNTHETIC secret: the canonical AWS documentation example key. No real credential.
 */
describe('REQ-SB-SEC-028 — a planted secret never reaches generated SARIF', () => {
  const SECRET = 'AKIAIOSFODNN7EXAMPLE';

  beforeEach(() => vi.clearAllMocks());

  const runFor = (result: Awaited<ReturnType<typeof generateSarifReport>>, scanner: string) =>
    result.runs.find((r) => r.tool.driver.name === `codehardener-${scanner}`)!;

  /** Model output that quotes the secret back in every free-text `<finding>` field. */
  const LEAKY_MODEL_OUTPUT = `<finding>
<id>F-01</id>
<file>src/config/aws.ts</file>
<line>12</line>
<category>hardcoded-secret</category>
<severity>CRITICAL</severity>
<confidence>0.9</confidence>
<title>Hardcoded AWS key ${SECRET} in source</title>
<description>The access key id ${SECRET} is committed at src/config/aws.ts line 12.</description>
<exploit_scenario>Anyone with repo read access authenticates with ${SECRET}.</exploit_scenario>
<recommendation>Revoke ${SECRET} and load it from a secret manager.</recommendation>
</finding>`;

  it('finding path: model-quoted secret is redacted by the producer and absent from the SARIF', async () => {
    // REAL producer path: parse the model's `<finding>` blocks, then normalize —
    // `toNormalizedFindings` is where `capRedacted` (REQ-SB-SEC-046) runs.
    const raw = parseFindings(LEAKY_MODEL_OUTPUT);
    expect(raw, 'fixture did not parse — the arm would be vacuous').toHaveLength(1);
    const [n] = toNormalizedFindings(
      raw.map((f) => ({ ...f, confidence: 0.9, confidenceReason: `Quoted ${SECRET} verbatim.` })),
      ['aws config'],
    );

    // Hand it over in the shape `INSERT INTO findings` (scan.queue.ts:516) persists.
    // `description_simple` is the translator's derivative of `description`; the
    // worst case for this arm is that it re-echoes it, so that is what is used.
    setupMock([{
      id: 'f-1',
      scan_id: 'scan-1',
      scanner: 'llm-vuln-scan',
      tool_name: null,
      rule_id: n.ruleId,
      severity: n.severity,
      title: n.title,
      description: n.description,
      description_simple: n.description,
      file_path: n.filePath,
      line_number: n.lineNumber,
      column_number: n.columnNumber,
      code_snippet: n.codeSnippet,
      cwe_id: n.cweId,
      owasp_category: n.owaspCategory,
      fix_description: n.fixDescription,
      metadata: n.metadata,
      project_name: 'test-project',
    }]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const serialized = JSON.stringify(sarif);

    expect(serialized, 'the planted secret was exported in the SARIF').not.toContain(SECRET);

    // Redacted, not dropped: the finding must still be actionable in the export,
    // and the marker must be present so the arm cannot pass by the field vanishing.
    expect(serialized).toContain('[REDACTED]');
    const run = runFor(sarif, 'llm-vuln-scan');
    expect(run.results).toHaveLength(1);
    expect(run.results[0]!.message.text).toContain('src/config/aws.ts line 12');
    expect(run.results[0]!.message.text).toContain('[REDACTED]');
    expect(run.tool.driver.rules[0]!.shortDescription.text).toContain('[REDACTED]');
    expect(run.results[0]!.fixes![0]!.description.text).toContain('secret manager');
    expect(run.results[0]!.locations![0]!.physicalLocation.artifactLocation.uri)
      .toBe('src/config/aws.ts');
  });

  it('coverage path: a secret in an analyzer error is redacted before it reaches the invocation', async () => {
    // `buildInvocation` (sarif-generator.ts:138) copies `row.error` into BOTH the
    // notification message text and its property bag, verbatim. The only control is
    // that the stage redacted before the row was written — every LLM stage does
    // exactly `redactSecrets(message).slice(0, 500)` (llm-vuln-scan.ts:1106,
    // llm-triage.ts:851, llm-patch.ts:437, scan.queue.ts:645/683), which is the
    // producer expression run here.
    const stderrText =
      `claude bridge error 500: spawn failed: AWS_ACCESS_KEY_ID=${SECRET} not authorized`;
    const persistedError = redactSecrets(stderrText).slice(0, 500);

    setupMock([], {
      scanners_executed: [{
        scanner: 'llm-vuln-scan',
        success: false,
        skipped: false,
        skipReason: null,
        skipHint: null,
        findings: 0,
        duration: 12,
        error: persistedError,
        evidence: null,
      }],
    });

    const sarif = await generateSarifReport('scan-1', 'user-1');
    const serialized = JSON.stringify(sarif);

    expect(serialized, 'the planted secret was exported in the SARIF').not.toContain(SECRET);

    // The failure is still legible — a redaction that ate the diagnostic would be
    // a different defect, not a fix.
    const invocation = runFor(sarif, 'llm-vuln-scan').invocations![0]!;
    expect(invocation.executionSuccessful).toBe(false);
    const notification = invocation.toolExecutionNotifications![0]!;
    expect(notification.message.text).toContain('Scanner failed:');
    expect(notification.message.text).toContain('claude bridge error 500');
    expect(notification.message.text).toContain('[REDACTED]');
    expect(String(notification.properties!.error)).toContain('[REDACTED]');
  });

  it('non-vacuity: the same secret DOES survive when it is not run through the producer', async () => {
    // Pins that the two arms above are testing redaction and not, say, a SARIF
    // field that happens to be dropped. An unredacted value in the same column
    // reaches the export intact — which is also the precise statement of the
    // render-boundary gap: SARIF adds no net of its own.
    setupMock([makeFindingRow({
      scanner: 'gitleaks',
      description: `Hardcoded key ${SECRET}`,
      description_simple: `Hardcoded key ${SECRET}`,
    })]);

    const sarif = await generateSarifReport('scan-1', 'user-1');
    expect(JSON.stringify(sarif)).toContain(SECRET);
  });
});

/**
 * ── Operator ruling Q34, DEFECT 1 ────────────────────────────────────────────
 * "SARIF positively asserts clean for a scan that assessed nothing."
 *
 * The defect was not a missing failure signal. A not-assessed scan has zero
 * findings BY CONSTRUCTION, so it serialized as a SARIF document with zero
 * `result` objects — and zero results is what GitHub's Security tab and GitLab's
 * SAST widget RENDER AS CLEAN. The export therefore made a positive assertion of
 * safety on behalf of a scan that read nothing.
 *
 * Every arm below is written against what a CONSUMER would do with the document
 * (count error-level results, read `executionSuccessful`), not against internal
 * bookkeeping, because the consumer's reading is the thing that was wrong.
 */
describe('Q34 DEFECT 1 — a not-assessed scan does not export as clean', () => {
  /** What a consumer counts. Zero of these is what renders as a green tick. */
  function errorResults(sarif: Awaited<ReturnType<typeof generateSarifReport>>) {
    return sarif.runs.flatMap(r => r.results).filter(r => r.level === 'error');
  }

  function notAssessedRun(sarif: Awaited<ReturnType<typeof generateSarifReport>>) {
    return sarif.runs.find(r => r.results.some(res => res.ruleId === NOT_ASSESSED_RULE_ID));
  }

  /**
   * A REQ-SB-061 zero-coverage assessment as migration 026 persists it.
   *
   * Asserted against the REAL narrower in the arm that uses it rather than
   * trusted as a literal: if `toPersistedCoverageAssessment` tightens, this
   * fixture must fail loudly, not degrade to "no coverage assessment" and quietly
   * stop exercising the branch it exists for. That is the `sso_sessions.updated_at`
   * lesson — the mock must not become the thing under test.
   */
  const ZERO_COVERAGE_ASSESSMENT = {
    evaluated: true,
    totalScanners: 12,
    executedCount: 12,
    notApplicableCount: 0,
    gapCount: 0,
    gaps: [],
    ceiling: 0,
    ceilingApplied: true,
    scoreBeforeCeiling: 1000,
    explanation: 'REQ-SB-061 hard FAIL: 12 analyzers reported, 0 files read.',
    zeroCoverage: true,
  };

  it('Q34-1a: verdict `unknown` — the document carries an error-level result, so it cannot render as zero-results-clean', async () => {
    setupMock([], { quality_level: 'unknown' });

    const sarif = await generateSarifReport('scan-1', 'user-1');

    // The state before the fix, spelled out: no findings anywhere.
    expect(sarif.runs.flatMap(r => r.results).filter(r => r.ruleId !== NOT_ASSESSED_RULE_ID)).toEqual([]);
    // And yet the document is NOT empty of error-level results.
    expect(errorResults(sarif).length).toBeGreaterThan(0);
    expect(errorResults(sarif).map(r => r.ruleId)).toContain(NOT_ASSESSED_RULE_ID);
  });

  it('Q34-1b: the marker says, in the message a human reads, that this is not a clean result', async () => {
    setupMock([], { quality_level: 'unknown' });

    const result = errorResults(await generateSarifReport('scan-1', 'user-1'))
      .find(r => r.ruleId === NOT_ASSESSED_RULE_ID)!;

    expect(result.message.text).toContain('NOT A CLEAN RESULT');
    expect(result.message.text).toContain('not assessed');
    expect(result.message.text).toContain('REQ-SB-061');
  });

  it('Q34-1c: the run also asserts `executionSuccessful: false` with an error-level toolExecutionNotification', async () => {
    // The spec-correct machine assertion, for a consumer that reads run metadata
    // instead of counting alerts. Emitted BESIDE the synthetic result, never
    // instead of it: this file has emitted `executionSuccessful: false` per
    // skipped/errored analyzer since INC-G — the exact population a zero-coverage
    // scan consists of — and the document still rendered clean. The insufficiency
    // of this mechanism on its own is measured here, not assumed.
    setupMock([], { quality_level: 'unknown' });

    const run = notAssessedRun(await generateSarifReport('scan-1', 'user-1'))!;
    const invocation = run.invocations![0]!;

    expect(invocation.executionSuccessful).toBe(false);
    const notification = invocation.toolExecutionNotifications![0]!;
    expect(notification.descriptor.id).toBe(NOT_ASSESSED_NOTIFICATION_ID);
    expect(notification.level).toBe('error');
  });

  it('Q34-1d: the result is placeable — it carries a location, so a consumer that needs one to render an alert has it', async () => {
    setupMock([], { quality_level: 'unknown' });

    const result = errorResults(await generateSarifReport('scan-1', 'user-1'))
      .find(r => r.ruleId === NOT_ASSESSED_RULE_ID)!;

    expect(result.locations).toBeDefined();
    expect(result.locations![0]!.physicalLocation.artifactLocation.uri).toBe('.');
  });

  it('Q34-1e: the verdict is machine-readable — a policy engine never has to parse the English', async () => {
    setupMock([], { quality_level: 'unknown' });

    const run = notAssessedRun(await generateSarifReport('scan-1', 'user-1'))!;
    const props = run.results[0]!.properties!;

    expect(props.scanAssessed).toBe(false);
    expect(props.qualityLevel).toBe('unknown');
    // Same facts on the invocation, because a consumer may read either one.
    expect(run.invocations![0]!.properties!.scanAssessed).toBe(false);
  });

  it('Q34-1f: REQ-SB-061 `zeroCoverage` alone triggers it, even with no quality_level on the row', async () => {
    // The belt to `quality_level`'s braces: a row whose verdict column was
    // written by an older path, or later overwritten, still cannot present as
    // clean while carrying the assessment that ceilinged its score to 0.
    expect(
      toPersistedCoverageAssessment(ZERO_COVERAGE_ASSESSMENT)?.zeroCoverage,
      'fixture no longer parses as a zero-coverage assessment — the narrower moved',
    ).toBe(true);

    setupMock([], { coverage_assessment: ZERO_COVERAGE_ASSESSMENT });

    const sarif = await generateSarifReport('scan-1', 'user-1');
    expect(errorResults(sarif).map(r => r.ruleId)).toContain(NOT_ASSESSED_RULE_ID);
    // The persisted explanation reaches the consumer rather than being replaced
    // by our own prose about it.
    expect(notAssessedRun(sarif)!.results[0]!.message.text).toContain('0 files read');
  });

  it('Q34-1g: NEGATIVE CONTROL — a graded scan with real findings emits no marker', async () => {
    // A gate that fires on every document discriminates nothing, and would train
    // a consumer to ignore the one signal this whole arm exists to create.
    setupMock([makeFindingRow()], { quality_level: 'good' });

    const sarif = await generateSarifReport('scan-1', 'user-1');
    expect(notAssessedRun(sarif)).toBeUndefined();
    expect(JSON.stringify(sarif)).not.toContain(NOT_ASSESSED_RULE_ID);
    // The real finding is still exported exactly as before.
    expect(errorResults(sarif).map(r => r.ruleId)).toEqual(['security/sql-injection']);
  });

  it('Q34-1h: NEGATIVE CONTROL — a clean graded scan is still allowed to look clean', async () => {
    setupMock([], { quality_level: 'excellent' });

    const sarif = await generateSarifReport('scan-1', 'user-1');
    expect(errorResults(sarif)).toEqual([]);
  });

  it('Q34-1i: the marker is emitted IN ADDITION to the per-analyzer coverage runs, and comes first', async () => {
    // The per-analyzer rows are the EXPLANATION of why nothing was assessed.
    // Dropping them to make room for the verdict would leave the verdict
    // unsubstantiated — "do not silently drop the run", in both directions.
    setupMock([], {
      quality_level: 'unknown',
      scanners_executed: [
        { scanner: 'semgrep', success: false, skipped: false, error: 'container exited 137', evidence: null },
        { scanner: 'gitleaks', success: true, skipped: true, skipReason: 'no_files_matched', skipHint: 'nothing to scan', evidence: null },
      ],
    });

    const sarif = await generateSarifReport('scan-1', 'user-1');

    expect(sarif.runs[0]!.tool.driver.name).toBe('codehardener');
    expect(sarif.runs[0]!.results[0]!.ruleId).toBe(NOT_ASSESSED_RULE_ID);
    expect(sarif.runs.map(r => r.tool.driver.name)).toContain('codehardener-semgrep');
    expect(sarif.runs.map(r => r.tool.driver.name)).toContain('codehardener-gitleaks');
  });

  it('Q34-1j: the rule is ranked at the top of GitHub\'s severity band so a threshold cannot filter it away', async () => {
    setupMock([], { quality_level: 'unknown' });

    const run = notAssessedRun(await generateSarifReport('scan-1', 'user-1'))!;
    const rule = run.tool.driver.rules.find(r => r.id === NOT_ASSESSED_RULE_ID)!;

    expect((rule.properties as Record<string, unknown>)['security-severity']).toBe('10.0');
  });
});
