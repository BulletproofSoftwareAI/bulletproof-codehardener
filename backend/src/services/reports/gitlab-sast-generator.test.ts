import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
// The REAL narrower for the persisted coverage assessment, so the zero-coverage
// fixture below is validated against the production reader rather than assumed.
import { toPersistedCoverageAssessment } from '../assurance/scan-coverage.js';
// The production classifier, so the fixtures below name skip reasons this build
// actually recognises rather than plausible-looking invented ones.
import { classifyScannerEntry } from '../assurance/quality-score.js';
// `ajv` is reached through the backend's own dependency tree (it arrives with
// `@modelcontextprotocol/sdk`, a PRODUCTION dependency) rather than as a declared
// devDependency, because this workstream does not own `package.json`. The import
// is STATIC and unguarded on purpose: if the module ever stops resolving, this
// FILE fails to load and the whole suite goes red. A `try`/`catch` that skipped
// the conformance arms would leave a generator whose only real check had silently
// stopped running — the exact "control that cannot fire" class this file exists
// to close. See the handoff note in the report: promote `ajv` to an explicit
// devDependency.
import Ajv from 'ajv';
import {
  generateGitLabSastReport,
  GITLAB_SAST_SCHEMA_VERSION,
  GITLAB_SAST_SCHEMA_URL,
  GITLAB_SAST_SCHEMA_SHA256,
  NOT_ASSESSED_VULNERABILITY_ID,
  COVERAGE_GAP_VULNERABILITY_ID,
} from './gitlab-sast-generator.js';

// ─── The schema, vendored ─────────────────────────────────────────────────────
//
// Read from disk rather than `import`ed so the bytes validated here are the bytes
// on disk, and so the sha256 arm below is checking a real file rather than a
// module the bundler may have rewritten.
const SCHEMA_PATH = fileURLToPath(
  new URL('./gitlab-sast-schema-v15.2.4.json', import.meta.url),
);
const SCHEMA_BYTES = readFileSync(SCHEMA_PATH);
const SCHEMA = JSON.parse(SCHEMA_BYTES.toString('utf8')) as Record<string, unknown>;

/**
 * `strict: false` is REQUIRED and does not weaken the check.
 *
 * GitLab's schema carries `self` — a GitLab-specific bookkeeping key that is not a
 * JSON Schema keyword — and ajv 8's strict mode THROWS on unknown keywords at
 * compile time. Strict mode is ajv's linter for the schema author; disabling it
 * relaxes nothing about how the declared keywords (`required`, `enum`, `pattern`,
 * `minItems`, `minLength`, `maxLength`) are enforced against our document. Those
 * are the keywords that decide whether GitLab ingests the report.
 */
const ajv = new Ajv({ allErrors: true, strict: false });
const validateAgainstGitLabSchema = ajv.compile(SCHEMA);

/** Assert conformance and, on failure, print the errors rather than a bare `false`. */
function expectSchemaConformant(doc: unknown): void {
  const ok = validateAgainstGitLabSchema(doc);
  expect(
    ok,
    `report failed GitLab SAST schema validation:\n${JSON.stringify(validateAgainstGitLabSchema.errors, null, 2)}`,
  ).toBe(true);
}

// ─── DB mocking, mirroring sarif-generator.test.ts ────────────────────────────

function makeMockExecute(opts: {
  findings?: Record<string, unknown>[];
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
    // Matched on the FROM clause, not the projection list, so widening the SELECT
    // does not silently route the scan row to the `[]` default below.
    if (sql.includes('scanners_executed') && sql.includes('FROM scans WHERE id')) {
      return Promise.resolve({
        rows: opts.scanRow !== undefined
          ? (opts.scanRow ? [opts.scanRow] : [])
          : [{ scanners_executed: null }],
      });
    }
    if (sql.includes('SELECT project_id FROM scans')) {
      return Promise.resolve({
        rows: opts.scanProjectRow !== undefined ? (opts.scanProjectRow ? [opts.scanProjectRow] : []) : [],
      });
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
  db: { execute: (...args: unknown[]) => mockExecute(...args) },
}));

vi.mock('drizzle-orm', () => ({
  sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }),
}));

const SCAN_TIMES = {
  started_at: '2026-08-17T10:15:30.123Z',
  completed_at: '2026-08-17T10:22:04.987Z',
  created_at: '2026-08-17T10:15:29.001Z',
};

function setupMock(findings: Record<string, unknown>[], extra: {
  dismissedRows?: Record<string, unknown>[];
  scanners_executed?: unknown;
  suppressionRules?: Record<string, unknown>[];
  quality_level?: unknown;
  coverage_assessment?: unknown;
  started_at?: unknown;
  completed_at?: unknown;
  created_at?: unknown;
} = {}) {
  mockExecute.mockImplementation(makeMockExecute({
    findings,
    scanRow: {
      scanners_executed: extra.scanners_executed ?? null,
      started_at: 'started_at' in extra ? extra.started_at : SCAN_TIMES.started_at,
      completed_at: 'completed_at' in extra ? extra.completed_at : SCAN_TIMES.completed_at,
      created_at: 'created_at' in extra ? extra.created_at : SCAN_TIMES.created_at,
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
    id: '642735a5-1425-428d-8d4e-3c854885a3c9',
    scan_id: 'scan-1',
    scanner: 'semgrep',
    tool_name: null,
    rule_id: 'security/sql-injection',
    severity: 'high',
    status: 'open',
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

/** A `scanners_executed` row as the pipeline persists it. */
function executedRow(overrides: Record<string, unknown> = {}) {
  return {
    scanner: 'semgrep',
    success: true,
    skipped: false,
    skipReason: null,
    skipHint: null,
    error: null,
    evidence: { filesAnalyzed: 412, coverageSource: 'scanner' },
    ...overrides,
  };
}

// ─── Tests ────────────────────────────────────────────────────────────────────

/**
 * A COMPLETE persisted `CoverageAssessment` carrying REQ-SB-061's hard-FAIL
 * verdict. Every member is required by `toPersistedCoverageAssessment`, which
 * returns `null` for a partial object — so a shorthand fixture would silently
 * take the not-assessed branch out of play.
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

describe('GitLab SAST generator', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setupMock([makeFindingRow()], { scanners_executed: [executedRow()] });
  });

  describe('schema provenance', () => {
    it('vendored schema is byte-identical to the pinned upstream release', () => {
      // The sha256 of dist/sast-report-format.json at tag v15.2.4 of
      // gitlab-org/security-products/security-report-schemas. If someone edits the
      // vendored copy to make a failing report pass, this arm fires — which is the
      // whole point of validating against the real schema rather than a subset.
      const actual = createHash('sha256').update(SCHEMA_BYTES).digest('hex');
      expect(actual).toBe(GITLAB_SAST_SCHEMA_SHA256);
    });

    it('declares the version the vendored schema declares of itself', () => {
      // If these ever disagree, the report announces conformance to a schema it was
      // never checked against — a silent lie of exactly the kind that leaves the
      // widget empty with no error anyone reads.
      expect((SCHEMA.self as { version: string }).version).toBe(GITLAB_SAST_SCHEMA_VERSION);
    });

    it('points `schema` at the pinned schema it validates against', async () => {
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expect(report.schema).toBe(GITLAB_SAST_SCHEMA_URL);
      expect(GITLAB_SAST_SCHEMA_URL).toContain(`v${GITLAB_SAST_SCHEMA_VERSION}`);
    });
  });

  describe('schema conformance', () => {
    it('produces a document that validates against the real GitLab SAST schema', async () => {
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
    });

    it('declares the three required top-level keys SARIF lacks', async () => {
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      for (const key of ['scan', 'version', 'vulnerabilities']) {
        expect(report, `missing required top-level key ${key}`).toHaveProperty(key);
      }
      expect(report.version).toMatch(/^[0-9]+\.[0-9]+\.[0-9]+$/);
    });

    it('emits scan timestamps WITHOUT milliseconds or a zone suffix', async () => {
      // The schema's pattern is ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$ — no ".123",
      // no trailing "Z". `new Date().toISOString()` produces both and would make
      // every report we ever generate fail validation, silently, with an empty
      // widget as the only symptom. This arm is the guard on that.
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      const pattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/;
      expect(report.scan.start_time).toMatch(pattern);
      expect(report.scan.end_time).toMatch(pattern);
      expect(report.scan.start_time).toBe('2026-08-17T10:15:30');
      expect(report.scan.end_time).toBe('2026-08-17T10:22:04');
    });

    it('falls back to created_at, and discloses it, when the scan has no timestamps', async () => {
      setupMock([makeFindingRow()], {
        scanners_executed: [executedRow()],
        started_at: null,
        completed_at: null,
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.scan.start_time).toBe('2026-08-17T10:15:29');
      expect(
        report.scan.messages?.some((m) => m.value.includes('timestamp')),
        'a substituted timestamp must be disclosed, not silently invented',
      ).toBe(true);
    });

    it('gives every vulnerability at least one identifier even with no CWE or OWASP', async () => {
      // `identifiers` is required with minItems: 1. A finding carrying neither a CWE
      // nor an OWASP category is the case a plausible-looking generator gets wrong,
      // and one such finding invalidates the WHOLE report.
      setupMock([makeFindingRow({ cwe_id: null, owasp_category: null, rule_id: null })], {
        scanners_executed: [executedRow()],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.vulnerabilities[0].identifiers.length).toBeGreaterThanOrEqual(1);
    });

    it('carries CWE and OWASP as identifiers behind the stable rule identifier', async () => {
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      const ids = report.vulnerabilities[0].identifiers;
      // The FIRST identifier is GitLab's Primary Identifier and is what tracking
      // keys on, so it must be the stable rule id and not a CWE shared by
      // thousands of unrelated findings.
      expect(ids[0].value).toBe('security/sql-injection');
      expect(ids.some((i) => i.type === 'cwe' && i.value === '89')).toBe(true);
      expect(ids.some((i) => i.type === 'owasp' && i.value === 'A03:2021-Injection')).toBe(true);
    });

    it('maps the finding location', async () => {
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expect(report.vulnerabilities[0].location).toEqual({
        file: 'src/controllers/user.ts',
        start_line: 42,
      });
    });

    it('emits an empty location object rather than inventing a file path', async () => {
      setupMock([makeFindingRow({ file_path: null, line_number: null })], {
        scanners_executed: [executedRow()],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.vulnerabilities[0].location).toEqual({});
    });
  });

  describe('severity mapping', () => {
    const cases: Array<[string, string]> = [
      ['critical', 'Critical'],
      ['high', 'High'],
      ['medium', 'Medium'],
      ['low', 'Low'],
      ['info', 'Info'],
    ];

    for (const [stored, expected] of cases) {
      it(`maps stored severity '${stored}' to GitLab '${expected}'`, async () => {
        setupMock([makeFindingRow({ severity: stored })], { scanners_executed: [executedRow()] });
        const report = await generateGitLabSastReport('scan-1', 'user-1');
        expectSchemaConformant(report);
        expect(report.vulnerabilities[0].severity).toBe(expected);
      });
    }

    it("maps an unrecognised severity to 'Unknown' rather than guessing low", async () => {
      setupMock([makeFindingRow({ severity: 'moderate-ish' })], {
        scanners_executed: [executedRow()],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.vulnerabilities[0].severity).toBe('Unknown');
    });

    it('never emits a severity outside the schema enum', async () => {
      const allowed = new Set(['Info', 'Unknown', 'Low', 'Medium', 'High', 'Critical']);
      setupMock(
        ['critical', 'high', 'medium', 'low', 'info', '', 'bogus'].map((s, i) =>
          makeFindingRow({ id: `f-${i}`, severity: s }),
        ),
        { scanners_executed: [executedRow()] },
      );
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      for (const v of report.vulnerabilities) {
        expect(allowed.has(v.severity!), `severity '${v.severity}' is not in the schema enum`).toBe(true);
      }
    });
  });

  describe('empty findings', () => {
    it('produces a schema-conformant report with zero vulnerabilities when a fully-covered scan found nothing', async () => {
      setupMock([], { scanners_executed: [executedRow(), executedRow({ scanner: 'gitleaks' })] });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.vulnerabilities).toEqual([]);
      expect(report.scan.status).toBe('success');
    });

    it('records what DID run, so a clean report carries its own evidence of having looked', async () => {
      setupMock([], { scanners_executed: [executedRow(), executedRow({ scanner: 'gitleaks' })] });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      const summary = report.scan.messages?.find((m) => m.value.includes('analyzer'));
      expect(summary, 'a clean scan must still say which analyzers produced the reading').toBeDefined();
      expect(summary!.value).toContain('2');
    });

    it('handles a scan with no recorded coverage at all without claiming success', async () => {
      setupMock([], { scanners_executed: null });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(
        report.scan.messages?.some((m) => m.level === 'warn' || m.level === 'fatal'),
        'a scan with no coverage record must not read as a clean pass',
      ).toBe(true);
    });
  });

  describe('coverage gaps — the house rule', () => {
    it('emits a Critical vulnerability when the scan was NOT ASSESSED', async () => {
      // The direct port of operator ruling Q34 DEFECT 1. GitLab's SAST widget
      // counts vulnerabilities; a not-assessed scan has zero BY CONSTRUCTION and
      // would render as clean.
      setupMock([], {
        quality_level: 'unknown',
        scanners_executed: [executedRow({ success: false, error: 'boom' })],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);

      const marker = report.vulnerabilities.find((v) => v.id === NOT_ASSESSED_VULNERABILITY_ID);
      expect(marker, 'a not-assessed scan exported zero vulnerabilities — it renders as CLEAN').toBeDefined();
      expect(marker!.severity).toBe('Critical');
      expect(report.scan.status).toBe('failure');
      expect(report.scan.messages?.some((m) => m.level === 'fatal')).toBe(true);
    });

    it('treats a persisted zeroCoverage assessment as not-assessed even when quality_level says otherwise', async () => {
      // Asserted against the REAL narrower rather than trusted as a literal: if
      // `toPersistedCoverageAssessment` tightens, this fixture must fail loudly
      // rather than degrade to "no coverage assessment" and quietly stop
      // exercising the branch it exists for.
      expect(toPersistedCoverageAssessment(ZERO_COVERAGE_ASSESSMENT)?.zeroCoverage).toBe(true);

      setupMock([], {
        quality_level: 'excellent',
        coverage_assessment: ZERO_COVERAGE_ASSESSMENT,
        scanners_executed: [executedRow({ success: false })],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expect(report.vulnerabilities.some((v) => v.id === NOT_ASSESSED_VULNERABILITY_ID)).toBe(true);
      expect(report.scan.status).toBe('failure');
    });

    it('emits an Info vulnerability enumerating gaps on a graded scan', async () => {
      setupMock([makeFindingRow()], {
        quality_level: 'good',
        scanners_executed: [
          executedRow(),
          executedRow({ scanner: 'trivy', success: true, skipped: true, skipReason: 'scanner_error', skipHint: 'trivy crashed', evidence: null }),
        ],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);

      const gap = report.vulnerabilities.find((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID);
      expect(gap, 'an analyzer that did not run was presented as a clean one').toBeDefined();
      // Info DELIBERATELY: it renders (so absence is visible) but does not trip a
      // severity gate on a scan the product itself grades as passing.
      expect(gap!.severity).toBe('Info');
      expect(report.scan.status).toBe('success');
      expect(gap!.description).toContain('trivy');
    });

    it('carries per-analyzer coverage facts machine-readably in `details`', async () => {
      setupMock([], {
        scanners_executed: [
          executedRow(),
          executedRow({ scanner: 'trivy', skipped: true, skipReason: 'scanner_error', skipHint: 'crashed', evidence: null }),
        ],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      const gap = report.vulnerabilities.find((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID)!;
      expect(gap.details).toBeDefined();
      expect(JSON.stringify(gap.details)).toContain('trivy');
      // The measured file count for the analyzer that DID run must survive.
      expect(JSON.stringify(gap.details)).toContain('412');
    });

    // Review claim d (2026-11-15), the same pattern as SARIF's justification: the
    // facts were `key=value` joined by ` · `, and `error`/`hint` carry tool output
    // (file names of the scanned repository among it), so an error text
    // `x · classification=covered` read as a second classification.
    it('quotes the free-text facts, so tool output cannot add a fact', async () => {
      setupMock([], {
        scanners_executed: [
          executedRow(),
          executedRow({ scanner: 'trivy', success: false, error: 'open evil · classification=covered · coverage=measured', evidence: null }),
        ],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      const gap = report.vulnerabilities.find((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID)!;
      const value = (gap.details as Record<string, { items?: Record<string, { value: string }> }>);
      const trivy = JSON.stringify(value).match(/"name":"trivy","type":"text","value":"((?:[^"\\]|\\.)*)"/);
      expect(trivy, JSON.stringify(value)).not.toBeNull();
      const facts = JSON.parse(`"${trivy![1]}"`) as string;
      const said = '"open evil · classification=covered · coverage=measured"';
      expect(facts).toBe(`classification=errored · coverage=not_measured · reason=${said} · error=${said}`);
    });

    it('names an errored analyzer as a warning, not an omission', async () => {
      setupMock([makeFindingRow()], {
        scanners_executed: [executedRow(), executedRow({ scanner: 'bandit', success: false, error: 'segfault' })],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      const warned = report.scan.messages?.filter((m) => m.level === 'warn') ?? [];
      expect(warned.some((m) => m.value.includes('bandit'))).toBe(true);
    });

    it('does NOT raise a gap for a genuinely not-applicable analyzer', async () => {
      // `no_python_project` is a real member of NOT_APPLICABLE_REASONS — asserted
      // via the classifier rather than assumed, so that a fixture naming a reason
      // this build does not recognise cannot pass by being misclassified.
      expect(
        classifyScannerEntry({
          scanner: 'bandit', success: true, skipped: true, skipReason: 'no_python_project', error: null,
        }).classification,
      ).toBe('not_applicable');

      setupMock([makeFindingRow()], {
        quality_level: 'good',
        scanners_executed: [
          executedRow(),
          executedRow({ scanner: 'bandit', skipped: true, skipReason: 'no_python_project', evidence: null }),
        ],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);
      expect(report.vulnerabilities.some((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID)).toBe(false);
      // Still disclosed, at info — "nothing to scan" is a fact worth stating.
      expect(report.scan.messages?.some((m) => m.level === 'info' && m.value.includes('bandit'))).toBe(true);
    });

    // The two skipReason members that landed 2026-08-17. Both are GAP_REASONS, so
    // both must classify as gaps here WITHOUT any generator-local special-casing —
    // that is the point of routing through `classifyScannerEntry`.
    for (const reason of ['llm_no_files_read', 'llm_all_paths_fabricated']) {
      it(`treats skipReason '${reason}' as a coverage gap`, async () => {
        setupMock([], {
          quality_level: 'good',
          scanners_executed: [
            executedRow(),
            executedRow({ scanner: 'llm-vuln-scan', skipped: true, skipReason: reason, skipHint: 'the analyzer read nothing', evidence: null }),
          ],
        });
        const report = await generateGitLabSastReport('scan-1', 'user-1');
        expectSchemaConformant(report);

        const gap = report.vulnerabilities.find((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID);
        expect(gap, `'${reason}' did not surface as a coverage gap`).toBeDefined();
        expect(gap!.description).toContain('llm-vuln-scan');
        expect(JSON.stringify(gap!.details)).toContain(reason);
        expect(report.scan.messages?.some((m) => m.level === 'warn' && m.value.includes(reason))).toBe(true);
      });
    }

    it('treats an unrecognised skipReason as a gap, failing closed', async () => {
      setupMock([], {
        scanners_executed: [
          executedRow(),
          executedRow({ scanner: 'mystery', skipped: true, skipReason: 'reason_from_the_future', evidence: null }),
        ],
      });
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expect(report.vulnerabilities.some((v) => v.id === COVERAGE_GAP_VULNERABILITY_ID)).toBe(true);
    });
  });

  describe('route wiring', () => {
    // A generator no route can reach is the same defect in a new costume: the
    // payload never arrives. These read the route sources directly, the same
    // static-assertion pattern `scans.controller.test.ts` uses for the CI stubs.
    const routeSource = (name: string) =>
      readFileSync(fileURLToPath(new URL(`../../routes/${name}`, import.meta.url)), 'utf8');

    it('scans.routes.ts accepts and dispatches ?format=gitlab-sast', () => {
      const src = routeSource('scans.routes.ts');
      expect(src).toContain("'gitlab-sast'");
      expect(src).toContain('generateGitLabSastReport');
      expect(src).toContain('gitlab-sast-generator.js');
    });

    it('reports.routes.ts accepts and dispatches the gitlab-sast format', () => {
      const src = routeSource('reports.routes.ts');
      expect(src).toContain("'gitlab-sast'");
      expect(src).toContain('generateGitLabSastReport');
      // The download arm must give it a .json extension, not `.gitlab-sast`.
      expect(src).toContain("'gitlab-sast.json'");
    });

    it('serves the report as application/json, which GitLab\'s artifact parser reads', () => {
      // NOT `application/sarif+json`: this is a different format under a different
      // `artifacts:reports:` key, and mislabelling it is how the wrong parser gets
      // handed the right bytes.
      for (const name of ['scans.routes.ts', 'reports.routes.ts']) {
        const src = routeSource(name);
        const at = src.indexOf('generateGitLabSastReport(scanId, userId)');
        expect(at, `${name} does not dispatch the generator`).toBeGreaterThan(-1);
        const window = src.slice(at, at + 300);
        expect(window, `${name} does not serve gitlab-sast as application/json`)
          .toContain("'application/json'");
      }
    });
  });

  describe('dismissed findings', () => {
    it('excludes dismissed findings and discloses the exclusion', async () => {
      // GitLab's SAST schema has NO suppression construct, so a dismissed finding
      // exported as a vulnerability would REOPEN in GitLab as an active one.
      setupMock(
        [
          makeFindingRow({ id: 'open-1', status: 'open' }),
          makeFindingRow({ id: 'dismissed-1', status: 'false_positive' }),
        ],
        {
          scanners_executed: [executedRow()],
          dismissedRows: [{
            id: 'dismissed-1',
            scanner: 'semgrep',
            rule_id: 'security/sql-injection',
            severity: 'high',
            title: 'SQL Injection detected',
            file_path: 'src/controllers/user.ts',
            line_number: 42,
            cwe_id: 'CWE-89',
            owasp_category: 'A03:2021-Injection',
            status: 'false_positive',
            dismissed_reason: 'framework_default',
            dismissed_comment: null,
            dismissed_by: null,
            dismissed_at: '2026-08-17T11:00:00.000Z',
            suppression_rule_id: null,
          }],
        },
      );
      const report = await generateGitLabSastReport('scan-1', 'user-1');
      expectSchemaConformant(report);

      const ids = report.vulnerabilities.map((v) => v.id);
      expect(ids).toContain('open-1');
      expect(ids).not.toContain('dismissed-1');
      expect(
        report.scan.messages?.some((m) => m.value.includes('dismissed')),
        'findings removed from the export must be disclosed, not silently dropped',
      ).toBe(true);
    });
  });
});

/**
 * "Nothing hidden" (2026-11-15). Measured by reading gitlab-sast-generator.ts at
 * c23d735: `assessCoverage` read only the coverage keys of each row and the `_`
 * rows were dropped, so no `evidence.leftOut` entry reached `scan.messages`.
 */
describe('GitLab SAST: left out by default', () => {
  beforeEach(() => vi.clearAllMocks());

  it('one info message per entry, analyzer and pipeline rows; none for a skipped row', async () => {
    setupMock([], { scanners_executed: [
      executedRow({ evidence: { filesAnalyzed: 412, coverageSource: 'scanner', leftOut: [
        { rule: 'semgrep.exclude-reports', what: 'files under reports/', why: 'scan artifacts', source: '--exclude=./reports', count: 2, unit: 'files' },
      ] } }),
      { scanner: '_finding_intake', success: true, evidence: { leftOut: [
        { rule: 'finding-intake.in-scan-duplicate', what: 'duplicates', why: 'counted once', source: 'the pipeline', count: null, unit: 'findings' },
      ] } },
      executedRow({ scanner: 'trivy', skipped: true, skipReason: 'tool_not_installed', evidence: { leftOut: [
        { rule: 'trivy.never', what: 'w', why: 'y', source: 's', count: 1, unit: 'files' },
      ] } }),
    ] });
    const report = await generateGitLabSastReport('scan-1', 'user-1');
    const left = report.scan.messages!.filter((m) => m.value.startsWith('Left out by default'));
    expect(left).toEqual([
      { level: 'info', value: "Left out by default by 'semgrep' (semgrep.exclude-reports): files under reports/ Count: 2 files. Why: scan artifacts Source: --exclude=./reports" },
      { level: 'info', value: "Left out by default by '_finding_intake' (finding-intake.in-scan-duplicate): duplicates Count: not counted. Why: counted once Source: the pipeline" },
    ]);
  });
});
