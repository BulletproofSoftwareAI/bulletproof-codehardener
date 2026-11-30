import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * INC-E — the two attestation WRITE paths outside the scan queue.
 *
 * U9 / REQ-SB-028: `attestations.controller.ts` signed a hardcoded five-scanner
 * list regardless of what ran, and `n8n-hooks.routes.ts` accepted an entirely
 * caller-authored, unsigned predicate. Both are statements inside a record whose
 * only purpose is to be trustworthy.
 *
 * `attestation.js` is deliberately NOT mocked for `createScanAttestation`'s
 * behaviour — it is spied so the exact object handed to the signer can be
 * inspected. That object is the thing that gets signed, so it is the thing worth
 * asserting on.
 */

vi.mock('../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));

vi.mock('drizzle-orm', async () => ({
  // INC-H: models drizzle's real splicing of nested SQL fragments. See the
  // helper's header for why the previous flat mock became wrong.
  sql: (await import('../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

const mockCreateScanAttestation = vi.fn();
vi.mock('../services/assurance/attestation.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../services/assurance/attestation.js')>()),
  createScanAttestation: (...args: unknown[]) => mockCreateScanAttestation(...args),
  // Signing shells out to cosign with a 10s timeout before falling back; the
  // predicate contents are what this suite is about, not the crypto.
  signAttestation: vi.fn().mockResolvedValue(null),
}));

import { createAttestationFromScan } from './attestations.controller.js';
// REQ-SB-031 AC-003 (B5). The fleet, from the pipeline's own definition, so the
// expected gap count below is DERIVED rather than a literal that rots as the
// fleet grows.
import { PROFILE_SCANNERS } from '../services/scanners/pipeline.js';

const sqlText = (q: { strings: TemplateStringsArray }) => q.strings.join(' ');

const PROJECT = '44444444-4444-4444-4444-444444444444';
const SCAN = '33333333-3333-3333-3333-333333333333';
const OWNER = '11111111-1111-1111-1111-111111111111';

function mockRes() {
  const res: Record<string, unknown> = {};
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn().mockReturnValue(res);
  return res as { status: ReturnType<typeof vi.fn>; json: ReturnType<typeof vi.fn> };
}

/** `scanners_executed` as the pipeline persists it: one ran, one gapped. */
const REAL_COVERAGE = [
  {
    scanner: 'bandit', success: true, skipped: false, skipReason: null,
    findings: 4, duration: 1500, error: null,
    evidence: { filesAnalyzed: 12, coverageSource: 'scanner' },
  },
  {
    scanner: 'opengrep', success: true, skipped: true, skipReason: 'tool_not_installed',
    findings: 0, duration: 3, error: null, evidence: null,
  },
  // Pseudo-scanner audit row. Not an analyzer; must not be attested as coverage.
  { scanner: '_file_inventory', success: true, skipped: false, findings: 0, duration: 1 },
];

function mockScanRow(overrides: Record<string, unknown> = {}) {
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
    const t = sqlText(q);
    if (t.includes('FROM scans s') && t.includes('as project_name')) {
      return Promise.resolve({
        rows: [{
          id: SCAN, project_id: PROJECT, project_name: 'demo', status: 'completed',
          profile: 'standard', score: 800, quality_level: 'good',
          started_at: '2026-08-01T00:00:00Z', completed_at: '2026-08-01T00:01:00Z',
          duration: 60000,
          findings_count: { critical: 0, high: 1, medium: 2, low: 0, info: 0, total: 3 },
          scanners_executed: REAL_COVERAGE,
          llm_analysis_enabled: false,
          ...overrides,
        }],
      });
    }
    if (t.includes('FROM attestations WHERE scan_id')) return Promise.resolve({ rows: [] });
    return Promise.resolve({ rows: [] });
  });
}

async function callController() {
  const res = mockRes();
  await createAttestationFromScan(
    { body: { scanId: SCAN }, user: { id: OWNER } } as never,
    res as never,
  );
  expect(mockCreateScanAttestation, 'createScanAttestation was never called').toHaveBeenCalled();
  return mockCreateScanAttestation.mock.calls[0][3] as Record<string, any>;
}

beforeEach(() => {
  vi.clearAllMocks();
  mockCreateScanAttestation.mockResolvedValue({
    id: 'att-1', scanId: SCAN, projectId: PROJECT, timestamp: 'now',
    subject: { name: 'demo', digest: { sha256: 'd' } },
    predicate: { type: 'https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2' },
  });
});

describe('attestations.controller — the hardcoded five-scanner list is gone (U9)', () => {
  it('never signs the hardcoded list again', async () => {
    mockScanRow();
    const input = await callController();

    // The exact literal that used to be signed regardless of what ran.
    const scanners = (input.analyzers as Array<{ scanner: string }>).map((a) => a.scanner);
    expect(scanners).not.toEqual(['trivy', 'gitleaks', 'opengrep', 'checkov', 'nuclei']);
    expect(scanners).not.toContain('trivy');
    expect(scanners).not.toContain('nuclei');
    expect('scannersUsed' in input).toBe(false);
  });

  it('attests what the scan actually recorded, discriminated (REQ-SB-028)', async () => {
    mockScanRow();
    const input = await callController();

    const executed = input.analyzers.filter((a: any) => a.outcome === 'executed');
    const notExecuted = input.analyzers.filter((a: any) => a.outcome !== 'executed');

    expect(executed.map((a: any) => a.scanner)).toEqual(['bandit']);
    expect(notExecuted.map((a: any) => a.scanner)).toEqual(['opengrep']);
    expect(executed[0].filesAnalyzed).toBe(12);
    expect(notExecuted[0].classification).toBe('gap');
  });

  it('excludes pseudo-scanner audit rows from the attested analyzer set', async () => {
    mockScanRow();
    const input = await callController();
    expect(input.analyzers.map((a: any) => a.scanner)).not.toContain('_file_inventory');
  });

  it('carries the coverage assessment derived from that same record', async () => {
    mockScanRow();
    const input = await callController();
    expect(input.coverage.evaluated).toBe(true);

    // ── opengrep's deep gap, which is what this arm has always been about ──
    // opengrep is a DEEP scanner and `tool_not_installed` is an explicit gap, so
    // it must appear in the SIGNED gap list and it must be the one that sets the
    // ceiling. Asserting the ceiling as well as the membership is what proves the
    // profile exclusions below did not MASK it: `supporting` (899) never outranks
    // `deep` (600), and if it ever did, this line goes red rather than the fact
    // being lost in a longer list.
    expect(
      (input.coverage.gaps as Array<{ scanner: string; kind: string; tier: string }>),
    ).toContainEqual(expect.objectContaining({ scanner: 'opengrep', kind: 'gap', tier: 'deep' }));
    expect(input.coverage.ceiling).toBe(600);

    // ── REQ-SB-031 AC-003 (B5) — why the count is no longer 1 ──────────────
    // `attestations.controller.ts` now passes `scan.profile` into
    // `toCoverageEntries`, so this row's 67 unaccounted-for fleet analyzers are
    // synthesized as `not_in_profile` gaps. That is the correct reading and it is
    // asserted rather than tolerated: a `standard` scan that recorded 2 of 69
    // analyzers really did leave 67 unexamined, and this is the SIGNED record —
    // the one place where attesting "1 gap" for that scan would be a
    // cryptographically endorsed understatement of what went unassessed.
    //
    // Derived, never hardcoded: the fleet grows, and a literal here would rot
    // into a number nobody could re-derive.
    const assessed = REAL_COVERAGE.filter((r) => !r.scanner.startsWith('_')).length;
    expect(input.coverage.gapCount).toBe(PROFILE_SCANNERS.full!.length - assessed + 1);
    expect(
      (input.coverage.gaps as Array<{ reason: string }>).some((g) => g.reason === 'not_in_profile'),
    ).toBe(true);
  });

  it('B5 non-vacuity: a row with NO stored profile attests exactly the gaps it recorded', async () => {
    // The inverse of the arm above, and the reason it is not merely "the number
    // got bigger". `scans.profile` is nullable, and gate 3 of
    // `synthesizeProfileExclusions` says a row with no profile evidence MUST NOT
    // have profile exclusions attributed to it. Without this arm, a change that
    // synthesized exclusions unconditionally — inventing 67 signed gaps for an
    // n8n-imported scan no profile of ours ever scoped — would pass.
    mockScanRow({ profile: null });
    const input = await callController();

    expect(input.coverage.gapCount).toBe(1);
    expect(input.coverage.gaps[0]).toMatchObject({ scanner: 'opengrep', kind: 'gap' });
  });

  it('records consent read from the project join (REQ-SB-SEC-033)', async () => {
    mockScanRow({ llm_analysis_enabled: true });
    const input = await callController();
    expect(input.consent).toMatchObject({
      llmAnalysis: 'granted',
      source: 'projects.llm_analysis_enabled',
      mechanics: 'pre-consent-record',
    });
  });

  it('critic-gate rider: a scan with NO coverage record attests nothing executed', async () => {
    // Every scan row written before REQ-SB-SEC-072 has scanners_executed = NULL.
    // The old code answered that with a confident list of five scanners.
    mockScanRow({ scanners_executed: null });
    const input = await callController();

    expect(input.analyzers).toEqual([]);
    expect(input.coverage.evaluated).toBe(true);
    expect(input.coverage.executedCount).toBe(0);
    // Fail-closed: an empty coverage set is "no analyzer ran at all", not "clean".
    expect(input.coverage.ceiling).toBe(600);
  });
});

describe('attestations.controller — v3 left-out section', () => {
  const STORED_WITH_LEFT_OUT = [
    ...REAL_COVERAGE.map((r) => (r.scanner === 'bandit'
      ? { ...r, evidence: { ...r.evidence, leftOut: [
        { rule: 'bandit.nosec', what: 'w', why: 'y', source: 'the tool default: # nosec', count: 2, unit: 'findings' },
        { rule: 'bandit.broken' },
      ] } }
      : r)),
    { scanner: '_finding_intake', success: true, skipped: false, findings: 0, duration: 0,
      evidence: { leftOut: [{ rule: 'finding-intake.in-scan-duplicate', what: 'w', why: 'y', source: 'the pipeline', count: 1, unit: 'findings' }] } },
  ];

  it('attests the stored left-out list, the drops and the dismissals read from findings', async () => {
    mockScanRow({ scanners_executed: STORED_WITH_LEFT_OUT });
    const base = dbExecute.getMockImplementation()!;
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => (sqlText(q).includes('f.dismissed_reason LIKE')
      ? Promise.resolve({ rows: [{ scanner: 'bandit', rule: 'bandit.nosec', findings: 2 }] })
      : base(q)));
    const input = await callController();
    expect(input.leftOut).toEqual({
      recorded: true,
      entries: [
        { scanner: '_finding_intake', rule: 'finding-intake.in-scan-duplicate', count: 1, countKind: 'exact', unit: 'findings', source: 'the pipeline' },
        { scanner: 'bandit', rule: 'bandit.nosec', count: 2, countKind: 'exact', unit: 'findings', source: 'the tool default: # nosec' },
      ],
      malformedDropped: [{ scanner: 'bandit', entries: 1 }],
      dismissedByDefaultRule: [{ scanner: 'bandit', rule: 'bandit.nosec', findings: 2 }],
    });
  });

  it('a scan stored before the left-out record existed attests `recorded: false`, not "nothing left out"', async () => {
    mockScanRow();
    const input = await callController();
    expect(input.leftOut).toMatchObject({ recorded: false, entries: [] });
  });
});

describe('n8n /internal/attestations/create is withdrawn (operator decision D2)', () => {
  async function handler() {
    const { n8nHooksRoutes } = await import('../routes/n8n-hooks.routes.js');
    const layer = (n8nHooksRoutes as any).stack.find(
      (l: any) => l.route?.path === '/attestations/create' && l.route.methods.post,
    );
    return layer.route.stack[layer.route.stack.length - 1].handle;
  }

  it('refuses to mint an unsigned, caller-authored attestation', async () => {
    const h = await handler();
    const res = mockRes();

    await h(
      {
        body: {
          scanId: SCAN,
          projectId: PROJECT,
          // The whole point: the caller used to author the signed statement.
          predicate: { score: 1000, scannersUsed: ['everything'] },
        },
      } as never,
      res as never,
    );

    expect(res.status).toHaveBeenCalledWith(410);
    expect(res.json.mock.calls[0][0].error).toBe('Endpoint withdrawn');
  });

  it('writes NOTHING to the database when called', async () => {
    const h = await handler();
    dbExecute.mockClear();

    await h({ body: { scanId: SCAN, projectId: PROJECT, predicate: {} } } as never, mockRes() as never);

    // The old handler ran an INSERT INTO attestations here.
    expect(dbExecute).not.toHaveBeenCalled();
  });
});
