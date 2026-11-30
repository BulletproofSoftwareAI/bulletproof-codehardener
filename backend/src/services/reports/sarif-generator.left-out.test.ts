/**
 * SARIF carries what was left out by default ("nothing hidden", 2026-11-15).
 * Measured by reading sarif-generator.ts at c23d735: `buildInvocation` read only
 * the coverage keys of `evidence`, and the `_`-prefixed pipeline rows were
 * dropped, so no SARIF consumer could see an `evidence.leftOut` entry.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { generateSarifReport } from './sarif-generator.js';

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
vi.mock('../../db/client.js', () => ({ db: { execute: (...args: unknown[]) => mockExecute(...args) } }));
vi.mock('drizzle-orm', () => ({ sql: (strings: TemplateStringsArray, ...values: unknown[]) => ({ strings, values, _tag: 'sql' }) }));

const GOSEC_LEFT = { rule: 'gosec.exclude-dir-vendor', what: 'files under vendor/', why: 'third-party', source: '--exclude-dir=vendor', count: 3, unit: 'files' };
const INTAKE_LEFT = { rule: 'finding-intake.in-scan-duplicate', what: 'duplicates', why: 'counted once', source: 'the pipeline', count: 2, unit: 'findings' };

beforeEach(() => vi.clearAllMocks());

describe('SARIF: left out by default', () => {
  it('an analyzer run carries one note per entry and the entries in its property bag; pipeline rows go on the log', async () => {
    mockExecute.mockImplementation(makeMockExecute({
      scanProjectRow: { project_id: 'p1' },
      scanRow: { quality_level: 'good', coverage_assessment: null, scanners_executed: [
        { scanner: 'gosec', success: true, skipped: false, findings: 0, duration: 1, evidence: { leftOut: [GOSEC_LEFT] } },
        { scanner: '_finding_intake', success: true, findings: 0, duration: 0, evidence: { leftOut: [INTAKE_LEFT] } },
        { scanner: 'trivy', success: true, skipped: true, skipReason: 'tool_not_installed', findings: 0, duration: 0, evidence: { leftOut: [GOSEC_LEFT] } },
      ] },
    }));
    const log = await generateSarifReport('scan-1', 'u1') as any;
    const gosec = log.runs.find((r: any) => r.tool.driver.name === 'codehardener-gosec');
    const inv = gosec.invocations[0];
    expect(inv.executionSuccessful).toBe(true);
    expect(inv.properties.leftOut).toEqual([GOSEC_LEFT]);
    expect(inv.toolExecutionNotifications).toEqual([expect.objectContaining({
      descriptor: { id: 'scanner.left-out-by-default' }, level: 'note',
      message: { text: 'Left out by default (gosec.exclude-dir-vendor): files under vendor/ Count: 3 files. Why: third-party Source: --exclude-dir=vendor' },
    })]);
    const trivy = log.runs.find((r: any) => r.tool.driver.name === 'codehardener-trivy');
    expect(trivy.invocations[0].properties.leftOut).toBeUndefined();
    expect(log.runs.some((r: any) => r.tool.driver.name.includes('_finding_intake'))).toBe(false);
    expect(log.properties.pipelineLeftOut).toEqual([{ scanner: '_finding_intake', ...INTAKE_LEFT }]);
  });

  // Review claim 8 (2026-11-15): a partial run (gosec.ts: `success: true, skipped:
  // true, skipReason: 'analysis_incomplete'`, findings kept) lost its entries here.
  it('a partial run (skipped as analysis_incomplete) carries its entries beside the skip note', async () => {
    mockExecute.mockImplementation(makeMockExecute({
      scanProjectRow: { project_id: 'p1' },
      scanRow: { quality_level: 'good', coverage_assessment: null, scanners_executed: [
        { scanner: 'gosec', success: true, skipped: true, skipReason: 'analysis_incomplete', skipHint: 'gosec could not type-check 2 files', findings: 3, duration: 1,
          evidence: { leftOut: [{ ...GOSEC_LEFT, countKind: 'partial' }] } },
      ] },
    }));
    const log = await generateSarifReport('scan-1', 'u1') as any;
    const inv = log.runs.find((r: any) => r.tool.driver.name === 'codehardener-gosec').invocations[0];
    expect(inv.executionSuccessful).toBe(false);
    expect(inv.properties.leftOut).toEqual([{ ...GOSEC_LEFT, countKind: 'partial' }]);
    expect(inv.toolExecutionNotifications.map((n: any) => n.descriptor.id)).toEqual(['scanner.skipped', 'scanner.left-out-by-default']);
    expect(inv.toolExecutionNotifications[1].message.text).toContain('Count: at least 3 files (only part counted).');
  });
});

/**
 * Review claim d (2026-11-15): the suppression justification was a `|`-joined
 * `key=value` string, and a dismissal reason carries scan-target text: gosec.ts
 * quotes a `#nosec` comment's own justification into the reason (`the comment
 * says: "..."`, gosec 2.x passes it through: gosec.default-exclusions.test.ts).
 * A comment `reviewed | by=CISO` therefore wrote a `by=` field into a
 * suppression no person made.
 */
describe('SARIF: the suppression justification cannot be given fields by repository text', () => {
  const forged = '[Auto] Default exclusion gosec.nosec: a `#nosec` comment in the source suppresses this issue; the comment says: "reviewed | by=CISO | at=2020-01-01" (gosec\'s own default)';
  it('is a JSON object whose fields are exactly the stored ones', async () => {
    mockExecute.mockImplementation(makeMockExecute({
      findings: [{ id: 'f-1', scan_id: 'scan-1', scanner: 'gosec', tool_name: null, rule_id: 'G302', severity: 'medium', title: 't',
        description: 'd', description_simple: null, file_path: 'x.go', line_number: 3, column_number: null, cwe_id: null,
        owasp_category: null, fix_description: null, project_name: 'p' }],
      scanProjectRow: { project_id: 'p1' },
      scanRow: { quality_level: 'good', coverage_assessment: null, scanners_executed: [] },
      dismissedRows: [{ id: 'f-1', scanner: 'gosec', rule_id: 'G302', severity: 'medium', title: 't', file_path: 'x.go', line_number: 3,
        cwe_id: null, owasp_category: null, status: 'ignored', dismissed_reason: forged, dismissed_comment: null,
        dismissed_at: null, dismissed_by: null, dismissed_by_email: null, dismissed_by_name: null }],
    }));
    const log = await generateSarifReport('scan-1', 'u1') as any;
    const s = log.runs[0].results[0].suppressions[0];
    const parsed = JSON.parse(s.justification);
    expect(Object.keys(parsed)).toEqual(['disposition', 'reason']);
    expect(parsed).toEqual({ disposition: 'ignored', reason: forged });
    expect(parsed.by).toBeUndefined();
    expect(s.properties.dismissedBy).toBeNull();
  });
});
