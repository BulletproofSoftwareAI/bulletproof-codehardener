/**
 * How a finding is stored at insert time ("nothing hidden", 2026-11-15).
 *
 * Measured by reading scan.queue.ts at c23d735 before this change:
 *  - `batchGetPriorDismissedStatuses` returned only the status; the worker did
 *    `effectiveStatus = priorStatus || 'open'` and inserted the row with a NULL
 *    `dismissed_reason` and NULL `dismissed_at`. A finding dismissed in an earlier
 *    scan arrived dismissed with no word of why or since when.
 *  - `fixed` was in the carried set, so a finding the scanner reported AGAIN was
 *    stored `fixed`.
 *  - `metadata.defaultExclusion` (left-out.ts) was stored but did not change the
 *    status: the finding was open.
 *  - In-scan duplicates were counted only into a log line.
 *
 * These tests drive the real worker body (the BullMQ processor) with a mocked
 * database and read the INSERT and the completion UPDATE it issues.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../../config/env.js', () => ({
  env: { N8N_ENABLED: false, N8N_WEBHOOK_BASE: 'http://n8n:5678/webhook', N8N_API_KEY: '', PORT: 4000 },
  redisUrl: 'redis://localhost:6379',
  llmVerifyEnabled: false,
}));
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));
const mockDbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => mockDbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));
vi.mock('bullmq', () => {
  class MockQueue { add = vi.fn(); }
  class MockWorker {
    processor: (job: unknown) => Promise<unknown>;
    constructor(_n: string, p: (job: unknown) => Promise<unknown>) { this.processor = p; }
    on = vi.fn();
  }
  class UnrecoverableError extends Error {}
  return { Queue: MockQueue, Worker: MockWorker, Job: class {}, UnrecoverableError };
});
const mockRunScanPipeline = vi.fn();
vi.mock('../scanners/pipeline.js', () => ({ runScanPipeline: (...a: unknown[]) => mockRunScanPipeline(...a) }));
vi.mock('../assurance/quality-score.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../assurance/quality-score.js')>()),
  calculateQualityScore: () => ({
    score: 900, qualityLevel: 'good',
    coverage: {
      evaluated: true, totalScanners: 1, executedCount: 1, notApplicableCount: 0, gapCount: 0, gaps: [],
      ceiling: null, ceilingApplied: false, scoreBeforeCeiling: 900, explanation: 'fixture',
    },
  }),
}));
vi.mock('../assurance/attestation.js', () => ({
  createScanAttestation: vi.fn().mockResolvedValue({ id: 'att-1' }),
  signAttestation: vi.fn().mockResolvedValue(null),
  storeAttestation: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('../defectdojo/index.js', () => ({ importScanToDefectDojo: vi.fn().mockResolvedValue(null) }));
vi.mock('../translator/plain-language.js', () => ({
  translateFinding: () => ({ descriptionSimple: 's', actionRequired: 'a', riskExplanation: 'r' }),
}));
vi.mock('../scanners/remediation.js', () => ({ generateFixDescription: () => null }));
vi.mock('../../controllers/suppressions.controller.js', () => ({ applySuppressions: vi.fn().mockResolvedValue(0) }));
vi.mock('../scanners/framework-suppressions.js', () => ({
  getFrameworkSuppressions: vi.fn().mockReturnValue([]),
  readTargetNpmDependencies: vi.fn().mockResolvedValue(null),
  applyFrameworkSuppressions: vi.fn().mockResolvedValue(0),
}));
vi.mock('../scanners/reachability.js', () => ({ buildReachabilityMap: vi.fn() }));
vi.mock('../scanners/finding-enrichment.js', () => ({
  enrichFinding: vi.fn(), shouldAutoSuppress: vi.fn(), hasNoConfirmedExploits: vi.fn().mockReturnValue(false),
}));
vi.mock('../scanners/llm-verifier.js', () => ({ verifyTopFindingsForScan: vi.fn() }));
vi.mock('../scanners/cross-scanner-dedup.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../scanners/cross-scanner-dedup.js')>()),
  applyCrossScannerDedup: vi.fn().mockResolvedValue({ groups: 0, duplicates: 0 }),
}));

import {
  batchGetPriorDismissedStatuses,
  carriedForwardReason,
  comparableSnippet,
  createScanWorker,
  dispositionAtInsert,
  inScanDedupKey,
  isAiTriageReason,
  matchPriorDismissals,
  toExecutedEntry,
  IN_SCAN_DUPLICATE_RULE,
} from './scan.queue.js';
import { defaultExclusionReason, withDefaultExclusion } from '../scanners/left-out.js';
import type { NormalizedFinding, ScannerResult } from '../../types/index.js';

type Q = { strings: string[]; values: unknown[] };
const text = (q: Q) => q.strings.join('?');

function finding(over: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return {
    ruleId: 'B101', title: 'Use of assert', description: 'assert used', severity: 'medium',
    filePath: 'app.py', lineNumber: 10, columnNumber: null, codeSnippet: null, cweId: 'CWE-703',
    owaspCategory: null, fixAvailable: false, fixDescription: null, metadata: {}, ...over,
  } as NormalizedFinding;
}

const EXCLUSION = { rule: 'trivy.secret-allow-tests', why: 'test files hold fake secrets', source: 'trivy built-in allow rule "tests"' };

/** Prior rows returned by the carry-forward SELECT; `unique` makes those INSERTs fail with 23505. */
function setupDb(priorRows: Array<Record<string, unknown>>, unique: (values: unknown[]) => boolean = () => false) {
  let n = 0;
  mockDbExecute.mockImplementation(async (q: Q) => {
    const t = text(q);
    if (t.includes('DISTINCT ON (f.scanner, f.rule_id, f.file_path, f.line_number)')) return { rows: priorRows };
    if (t.includes('INSERT INTO findings')) {
      if (unique(q.values)) throw Object.assign(new Error('duplicate key'), { code: '23505' });
      return { rows: [{ id: `f-${++n}` }] };
    }
    return { rows: [{}] };
  });
}

async function runJob(results: ScannerResult[]) {
  mockRunScanPipeline.mockResolvedValue({ scannerResults: results, codeAnalysis: null, llmBudget: null });
  const worker = createScanWorker() as unknown as { processor: (job: unknown) => Promise<unknown> };
  await worker.processor({ id: 'job-1', data: { scanId: 'scan-2', projectId: 'proj-1', branch: 'main' } });
}

/** status, reason, metadata and dismissed_at of each INSERT, in order. */
function inserts() {
  return mockDbExecute.mock.calls
    .map((c) => c[0] as Q)
    .filter((q) => text(q).includes('INSERT INTO findings'))
    .map((q) => ({
      line: q.values[10],
      status: q.values[5] as string,
      metadata: JSON.parse(q.values[20] as string) as Record<string, unknown>,
      reason: q.values[21] as string | null,
      // NOW() is spliced into the text; a null dismissed_at is the 23rd bound value.
      dismissedAtSet: q.values.length === 22 && text(q).includes('NOW()'),
    }));
}

function storedExecuted(): Array<Record<string, any>> {
  const upd = mockDbExecute.mock.calls.map((c) => c[0] as Q)
    .find((q) => text(q).includes('UPDATE scans') && text(q).includes("status = 'completed'"));
  const json = upd!.values.find((v) => typeof v === 'string' && v.includes('"scanner"') && v.includes('_finding_intake'));
  return JSON.parse(json as string);
}

const bandit = (findings: NormalizedFinding[]): ScannerResult =>
  ({ scanner: 'bandit', success: true, findings, duration: 5 }) as ScannerResult;

const PRIOR_IGNORED = {
  scanner: 'bandit', rule_id: 'B101', file_path: 'app.py', status: 'ignored',
  dismissed_reason: 'accepted risk: internal tool', scan_id: 'scan-1', scan_created_at: '2026-11-01T09:00:00.000Z',
  carried_forward: null, line_number: 10, code_snippet: null,
};

beforeEach(() => { vi.clearAllMocks(); });

describe('carried-forward dismissals record why', () => {
  it('names the earlier scan, its date and the earlier reason, and sets dismissed_at', async () => {
    setupDb([PRIOR_IGNORED]);
    await runJob([bandit([finding()])]);
    const [row] = inserts();
    expect(row.status).toBe('ignored');
    expect(row.reason).toBe(
      '[Auto] Carried forward from scan scan-1 (2026-11-01): the same scanner, rule and file '
      + 'was marked ignored there, matched at the same line (line 10); reason given there: accepted risk: internal tool',
    );
    expect(row.dismissedAtSet).toBe(true);
    expect(row.metadata.carriedForward).toEqual({
      fromScanId: 'scan-1', fromScanDate: '2026-11-01T09:00:00.000Z', status: 'ignored', reason: 'accepted risk: internal tool',
      matchedBy: 'same_line', viaScanId: 'scan-1', fromLine: 10, toLine: 10,
    });
  });

  it('says so when the earlier decision had no reason', () => {
    const prior = { status: 'false_positive', reason: null, scanId: 's-9', scanDate: null, rowScanId: 's-9', lineNumber: 4, codeSnippet: null };
    expect(carriedForwardReason({ prior, matchedBy: 'same_line', toLine: 4 }))
      .toBe('[Auto] Carried forward from scan s-9 (date not recorded): the same scanner, rule and file '
        + 'was marked false_positive there, matched at the same line (line 4); no reason was recorded there');
  });

  it('a decision matched through a carried row names the row\'s scan as well as the decision\'s', () => {
    const prior = { status: 'ignored', reason: 'r', scanId: 's-1', scanDate: null, rowScanId: 's-2', lineNumber: 13, codeSnippet: 'x' };
    expect(carriedForwardReason({ prior, matchedBy: 'same_line', toLine: 13 }))
      .toContain('matched at the same line (line 13, as in scan s-2)');
    expect(carriedForwardReason({ prior, matchedBy: 'same_code', toLine: 20 }))
      .toContain('matched by the same code at a different line (line 13 in scan s-2 → line 20)');
  });

  it('a decision carried through several scans names the scan it was made in', async () => {
    const carriedRow = {
      ...PRIOR_IGNORED,
      scan_id: 'scan-1b',
      scan_created_at: '2026-11-08T00:00:00.000Z',
      dismissed_reason: '[Auto] Carried forward from scan scan-1 (2026-11-01): ...',
      carried_forward: { fromScanId: 'scan-1', fromScanDate: '2026-11-01T09:00:00.000Z', status: 'ignored', reason: 'accepted risk: internal tool' },
    };
    mockDbExecute.mockResolvedValueOnce({ rows: [carriedRow] });
    const map = await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    expect(map.get('bandit:B101:app.py')).toEqual([{
      status: 'ignored', reason: 'accepted risk: internal tool', scanId: 'scan-1', scanDate: '2026-11-01T09:00:00.000Z',
      rowScanId: 'scan-1b', lineNumber: 10, codeSnippet: null,
    }]);
    // Someone changed the carried row's status afterwards: that row is now its own origin.
    mockDbExecute.mockResolvedValueOnce({ rows: [{ ...carriedRow, status: 'false_positive' }] });
    const changed = await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    expect(changed.get('bandit:B101:app.py')?.[0]?.scanId).toBe('scan-1b');
  });

  it('does not carry dedup or default-exclusion dismissals (re-decided every scan)', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });
    await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    const q = mockDbExecute.mock.calls[0][0] as Q;
    expect(q.values).toContain('[Auto] duplicate of %');
    expect(q.values).toContain('[Auto] Default exclusion %');
  });

  it('does not carry AI triage dismissals, direct or already carried, unless a user dismissed again', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [] });
    await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    const q = mockDbExecute.mock.calls[0][0] as Q;
    // Each prefix twice: on the row's own reason and on carriedForward.reason.
    expect(q.values.filter((v) => v === '[Auto] LLM triage: %')).toHaveLength(2);
    expect(q.values.filter((v) => v === '[Auto] test/fixture code%')).toHaveLength(2);
    expect(q.values).toContain('[Auto] Carried forward %');
    const t = text(q);
    expect(t).toContain('f.dismissed_by IS NULL');
    expect(t).toContain("COALESCE(f.metadata->'carriedForward'->>'confirmedByUser', '') <> 'true'");
  });

  it('isAiTriageReason: the vote and the test/fixture rule, nothing else', () => {
    expect(isAiTriageReason('[Auto] LLM triage: input is validated upstream')).toBe(true);
    expect(isAiTriageReason('[Auto] test/fixture code')).toBe(true);
    expect(isAiTriageReason('[Auto] Carried forward from scan s-1 (2026-11-01): ...')).toBe(false);
    expect(isAiTriageReason('LLM triage said so, and I agree')).toBe(false);
    expect(isAiTriageReason(null)).toBe(false);
  });

  it('a triage reason a user confirmed is carried as the user\'s, and stays so one carry later', async () => {
    const TRIAGE = '[Auto] LLM triage: input is validated upstream';
    const confirmedRow = {
      ...PRIOR_IGNORED, status: 'false_positive', dismissed_reason: TRIAGE, dismissed_by_set: true,
    };
    setupDb([confirmedRow]);
    await runJob([bandit([finding()])]);
    const [row] = inserts();
    expect(row.status).toBe('false_positive');
    expect(row.reason).toContain(`reason given there: ${TRIAGE} (AI triage wrote that reason; a user then dismissed the finding without one of their own)`);
    expect(row.metadata.carriedForward).toMatchObject({ reason: TRIAGE, confirmedByUser: true });

    // The row that carry wrote: no dismissed_by of its own, the mark speaks for it.
    mockDbExecute.mockReset();
    mockDbExecute.mockResolvedValueOnce({ rows: [{
      ...confirmedRow, scan_id: 'scan-1b', dismissed_reason: row.reason, dismissed_by_set: false,
      carried_forward: row.metadata.carriedForward,
    }] });
    const next = await batchGetPriorDismissedStatuses('proj-1', 'scan-3');
    expect(next.get('bandit:B101:app.py')?.[0]).toMatchObject({ scanId: 'scan-1', reason: TRIAGE, confirmedByUser: true });

    // A user's own reason needs no mark: nothing is added to it.
    mockDbExecute.mockResolvedValueOnce({ rows: [{ ...PRIOR_IGNORED, dismissed_by_set: true }] });
    const own = await batchGetPriorDismissedStatuses('proj-1', 'scan-3');
    expect(own.get('bandit:B101:app.py')?.[0]).not.toHaveProperty('confirmedByUser');
    expect(dispositionAtInsert(finding(), { prior: own.get('bandit:B101:app.py')![0], matchedBy: 'same_line', toLine: 10 })
      .metadata.carriedForward).not.toHaveProperty('confirmedByUser');
  });
});

describe('fixed is not carried forward', () => {
  it('a finding reported again is stored open, with the earlier fixed mark in metadata', async () => {
    setupDb([{ ...PRIOR_IGNORED, status: 'fixed', dismissed_reason: null }]);
    await runJob([bandit([finding()])]);
    const [row] = inserts();
    expect(row.status).toBe('open');
    expect(row.reason).toBeNull();
    expect(row.metadata.carriedForward).toBeUndefined();
    expect(row.metadata.earlierFixed).toEqual({ scanId: 'scan-1', scanDate: '2026-11-01T09:00:00.000Z', reason: null });
  });
});

describe('default exclusions are stored dismissed', () => {
  it('a finding marked metadata.defaultExclusion is inserted ignored with the rule as reason', async () => {
    setupDb([]);
    await runJob([bandit([withDefaultExclusion(finding(), EXCLUSION)])]);
    const [row] = inserts();
    expect(row.status).toBe('ignored');
    expect(row.reason).toBe(defaultExclusionReason(EXCLUSION));
    expect(row.reason).toBe('[Auto] Default exclusion trivy.secret-allow-tests: test files hold fake secrets (trivy built-in allow rule "tests")');
    expect(row.dismissedAtSet).toBe(true);
  });

  it('a malformed mark is not an exclusion: the finding stays open', () => {
    const f = finding({ metadata: { defaultExclusion: { rule: 'x' } } });
    expect(dispositionAtInsert(f, null)).toEqual({ status: 'open', dismissedReason: null, metadata: {} });
  });

  it('carried forward AND default-excluded: the carried status stands and the reason names both', async () => {
    setupDb([{ ...PRIOR_IGNORED, status: 'false_positive' }]);
    await runJob([bandit([withDefaultExclusion(finding(), EXCLUSION)])]);
    const [row] = inserts();
    expect(row.status).toBe('false_positive');
    expect(row.reason!.startsWith('[Auto] Carried forward from scan scan-1')).toBe(true);
    expect(row.reason).toContain(`. Also set aside by this scan: ${defaultExclusionReason(EXCLUSION)}`);
  });

  it('a default exclusion over an earlier fixed: ignored, with earlierFixed recorded', () => {
    const prior = { status: 'fixed', reason: 'patched', scanId: 's-1', scanDate: null, rowScanId: 's-1', lineNumber: 10, codeSnippet: null };
    const d = dispositionAtInsert(withDefaultExclusion(finding(), EXCLUSION), { prior, matchedBy: 'same_line', toLine: 10 });
    expect(d.status).toBe('ignored');
    expect(d.metadata.earlierFixed).toEqual({ scanId: 's-1', scanDate: null, reason: 'patched' });
  });
});

/**
 * The match by line (owner's ruling 2026-11-15). Until this change, measured at
 * fa8eb3d with the five-findings fixture below: one `ignored` decision on
 * `bandit B101 app.py:10` set all five later findings (lines 10-50) to `ignored`.
 *
 * Snippets below are in bandit 1.9.2's measured `code` form: every line starts
 * with its own line number ('2     assert x'), so a copy at a new line differs in
 * those numbers only.
 */
const banditCode = (first: number, lines: string[]) => lines.map((l, i) => `${first + i} ${l}`).join('\n') + '\n';
const ASSERT_BLOCK = ['def f(x):', '    assert x', '    return x'];

describe('carry-forward matches by line, with the snippet as the tiebreak when lines shift', () => {
  it('same line carries; the reason says so', async () => {
    setupDb([{ ...PRIOR_IGNORED, line_number: 30 }]);
    await runJob([bandit([finding({ lineNumber: 30 })])]);
    const [row] = inserts();
    expect(row.status).toBe('ignored');
    expect(row.reason).toContain('matched at the same line (line 30)');
  });

  it('five findings of one rule in one file, one of them dismissed: only that one carries', async () => {
    // All five carry the same code, so the dismissed line's decision is used up by
    // its own line and cannot reach the other four by the snippet either.
    setupDb([{ ...PRIOR_IGNORED, line_number: 30, code_snippet: banditCode(29, ASSERT_BLOCK) }]);
    const lines = [10, 20, 30, 40, 50];
    await runJob([bandit(lines.map((l) => finding({
      lineNumber: l, title: `assert at ${l}`, codeSnippet: banditCode(l - 1, ASSERT_BLOCK),
    })))]);
    const rows = inserts();
    expect(rows.map((r) => r.line)).toEqual(lines);
    expect(rows.map((r) => r.status)).toEqual(['open', 'open', 'ignored', 'open', 'open']);
    expect(rows.filter((r) => r.reason !== null)).toHaveLength(1);
  });

  it('shifted line with an equal snippet carries, once, to the nearest copy', async () => {
    setupDb([{ ...PRIOR_IGNORED, line_number: 10, code_snippet: banditCode(9, ASSERT_BLOCK) }]);
    // Three lines were added above the code (10 -> 13); a copy of it sits at 40.
    // The copy is listed FIRST: the tie is decided by distance, not arrival order.
    await runJob([bandit([
      finding({ lineNumber: 40, title: 'copy', codeSnippet: banditCode(39, ASSERT_BLOCK) }),
      finding({ lineNumber: 13, title: 'moved', codeSnippet: banditCode(12, ASSERT_BLOCK) }),
    ])]);
    const [copy, moved] = inserts();
    expect(copy.status).toBe('open');
    expect(copy.metadata.carriedForward).toBeUndefined();
    expect(moved.status).toBe('ignored');
    expect(moved.reason).toBe(
      '[Auto] Carried forward from scan scan-1 (2026-11-01): the same scanner, rule and file was marked ignored there, '
      + 'matched by the same code at a different line (line 10 → line 13); reason given there: accepted risk: internal tool',
    );
    expect(moved.metadata.carriedForward).toMatchObject({ matchedBy: 'same_code', viaScanId: 'scan-1', fromLine: 10, toLine: 13 });
  });

  it('shifted line with a different snippet, or an empty one on either side, arrives open', async () => {
    setupDb([
      { ...PRIOR_IGNORED, line_number: 10, code_snippet: banditCode(9, ASSERT_BLOCK) },
      { ...PRIOR_IGNORED, line_number: 60, code_snippet: null },
      { ...PRIOR_IGNORED, line_number: 70, code_snippet: '  \n ' },
    ]);
    await runJob([bandit([
      finding({ lineNumber: 13, title: 'changed', codeSnippet: banditCode(12, ['def f(x):', '    assert x > 0', '    return x']) }),
      finding({ lineNumber: 14, title: 'no snippet', codeSnippet: null }),
      finding({ lineNumber: 15, title: 'blank snippet', codeSnippet: ' \n\t' }),
      // Equal to nothing stored: the priors at 60 and 70 have no code to compare.
      finding({ lineNumber: 63, title: 'vs empty prior', codeSnippet: 'assert y' }),
    ])]);
    expect(inserts().map((r) => r.status)).toEqual(['open', 'open', 'open', 'open']);
  });

  it('the exact-line match uses a decision up even when the shifted finding comes first', async () => {
    setupDb([{ ...PRIOR_IGNORED, line_number: 10, code_snippet: banditCode(9, ASSERT_BLOCK) }]);
    await runJob([bandit([
      finding({ lineNumber: 13, title: 'moved copy', codeSnippet: banditCode(12, ASSERT_BLOCK) }),
      finding({ lineNumber: 10, title: 'still here', codeSnippet: banditCode(9, ASSERT_BLOCK) }),
    ])]);
    expect(inserts().map((r) => r.status)).toEqual(['open', 'ignored']);
  });

  it('two decisions, two moved copies: each goes to its nearest, whatever the order', async () => {
    const priors = [
      { ...PRIOR_IGNORED, line_number: 10, code_snippet: 'assert x', dismissed_reason: 'first' },
      { ...PRIOR_IGNORED, line_number: 20, code_snippet: 'assert x', dismissed_reason: 'second' },
    ];
    for (const order of [[12, 22], [22, 12]]) {
      vi.clearAllMocks();
      setupDb(priors);
      await runJob([bandit(order.map((l) => finding({ lineNumber: l, title: `t${l}`, codeSnippet: 'assert x' })))]);
      const byLine = Object.fromEntries(inserts().map((r) => [r.line, r.reason]));
      expect(byLine[12]).toContain('(line 10 → line 12); reason given there: first');
      expect(byLine[22]).toContain('(line 20 → line 22); reason given there: second');
    }
  });

  it('a finding with no line still carries by file, to every such finding, and only from a no-line decision', async () => {
    const trivy = (findings: NormalizedFinding[]) => ({ scanner: 'trivy', success: true, findings, duration: 1 }) as ScannerResult;
    const dep = { scanner: 'trivy', rule_id: 'CVE-2024-0001', file_path: 'package-lock.json', status: 'deferred',
      dismissed_reason: 'no fix yet', scan_id: 'scan-1', scan_created_at: '2026-11-01T09:00:00.000Z', carried_forward: null };
    setupDb([
      { ...dep, line_number: null, code_snippet: 'Package: a\nInstalled: 1.0.0\nFixed: N/A' },
      // A decision at a line does not reach a finding without one, nor the reverse.
      { ...dep, rule_id: 'CVE-2024-0002', line_number: 5, code_snippet: null },
    ]);
    const cve = (over: Partial<NormalizedFinding>) => finding({ ruleId: 'CVE-2024-0001', filePath: 'package-lock.json', lineNumber: null, ...over });
    await runJob([trivy([
      cve({ title: 'CVE in a' }),
      cve({ title: 'CVE in b', codeSnippet: 'Package: b\nInstalled: 2.0.0\nFixed: N/A' }),
      cve({ title: 'same CVE at a line', lineNumber: 7 }),
      cve({ ruleId: 'CVE-2024-0002', title: 'no line vs a line' }),
    ])]);
    const rows = inserts();
    expect(rows.map((r) => r.status)).toEqual(['deferred', 'deferred', 'open', 'open']);
    expect(rows[0].reason).toContain('matched by file alone, as the finding has no line number');
    expect(rows[0].metadata.carriedForward).toMatchObject({ matchedBy: 'no_line', fromLine: null, toLine: null });
  });

  it('fixed is still not carried when matched by the snippet: open, with earlierFixed', async () => {
    setupDb([{ ...PRIOR_IGNORED, status: 'fixed', dismissed_reason: null, line_number: 10, code_snippet: 'assert x' }]);
    await runJob([bandit([finding({ lineNumber: 13, codeSnippet: 'assert x' })])]);
    const [row] = inserts();
    expect(row.status).toBe('open');
    expect(row.reason).toBeNull();
    expect(row.metadata.earlierFixed).toMatchObject({ scanId: 'scan-1' });
  });

  // Until the 0.2.2 review this test pinned the opposite: "an exact-line match carries
  // even when the code at that line changed". The owner's ruling was "match the line
  // too", and that rule gave a decision about one piece of code to NEW code that came to
  // sit at the old line, while the reviewed code, moved a few lines down, reopened (the
  // reviewer's probe: ['10:same_line', '15:OPEN']). When both snippets are comparable
  // and differ, the line no longer names the same finding, so the exact match is skipped
  // and the finding goes to the shifted-line pass like any other. Listed for the owner
  // as a decision to confirm or overrule.
  it('an exact-line match does NOT carry when both snippets are comparable and differ: the line holds other code now', async () => {
    setupDb([{ ...PRIOR_IGNORED, line_number: 10, code_snippet: 'assert x' }]);
    await runJob([bandit([finding({ lineNumber: 10, codeSnippet: 'assert something_else' })])]);
    expect(inserts()[0].status).toBe('open');
  });

  it('new code at the old line arrives open; the reviewed code that moved keeps its decision (review probe P1)', () => {
    const prior = { status: 'ignored', reason: 'reviewed', scanId: 'S1', scanDate: null, rowScanId: 'S1',
      lineNumber: 10, codeSnippet: '10 assert user.is_admin\n' };
    const found = [
      finding({ title: 'assert-new', lineNumber: 10, codeSnippet: '10 assert request.token == secret\n' }),
      finding({ title: 'assert', lineNumber: 15, codeSnippet: '15 assert user.is_admin\n' }),
    ];
    const m = matchPriorDismissals(new Map([['bandit:B101:app.py', [prior]]]), [bandit(found)]);
    expect(found.map((f) => `${f.lineNumber}:${m.get(inScanDedupKey('bandit', f))?.matchedBy ?? 'OPEN'}`))
      .toEqual(['10:OPEN', '15:same_code']);
  });

  it('the exact-line match still carries when either snippet is not comparable (none, blank, masked)', () => {
    const at10 = (codeSnippet: string | null) => ({ status: 'ignored', reason: null, scanId: 'S1', scanDate: null,
      rowScanId: 'S1', lineNumber: 10, codeSnippet });
    const cases: Array<[string | null, string | null]> = [
      [null, 'assert x'], ['assert x', null], ['  \n', 'assert x'],
      ['Line 10: ****', 'Line 10: ****'], ['Line 10: api_key = "****"', 'Line 10: token = "****"'],
    ];
    for (const [old, now] of cases) {
      const f = finding({ ruleId: 'r', lineNumber: 10, codeSnippet: now });
      const m = matchPriorDismissals(new Map([['gitleaks:r:app.py', [at10(old)]]]), [{ scanner: 'gitleaks', findings: [f] }]);
      expect(m.get(inScanDedupKey('gitleaks', f))?.matchedBy, `${old} -> ${now}`).toBe('same_line');
    }
  });
});

/**
 * Masked secrets are not comparable code (0.2.2 review, defect 5).
 *
 * Measured 2026-11-15 in chiso-scanner-extended:0.2.2 on one settings.py holding two
 * different fake AWS key ids (lines 3, 16), two generic api keys (4, 17) and two GitHub
 * tokens (5, 18), all built at run time:
 *  - gitleaks 8.30.1 with the adapter's `--redact`: `Secret` = 'REDACTED' for every
 *    result; `Match` = 'REDACTED' for aws-access-token, aws-access-key-id and github-pat,
 *    'api_key = "REDACTED"' for generic-api-key. gitleaks.ts writes the Secret as '****'
 *    ('REDACTED' is 8 characters, not more), so the stored snippets are 'Line 3: ****' and
 *    'Line 16: ****', 'Line 4: api_key = "****"' and 'Line 17: api_key = "****"': two
 *    different keys, one snippet.
 *  - trivy 0.76.0 `--scanners secret`: `Match` is the whole line with the secret replaced
 *    by one '*' per character ("first = '********************'"); two keys of one length
 *    assigned to one name give one snippet.
 * Before this change those snippets compared equal, so a dismissed example key whose line
 * was removed gave its decision to a different, real key elsewhere in the file.
 */
describe('a masked snippet is never "the same code"', () => {
  it('gitleaks: a dismissed example key gone from line 3, a real key at line 40: stored open', async () => {
    const example = { scanner: 'gitleaks', rule_id: 'aws-access-key-id', file_path: 'settings.py', status: 'false_positive',
      dismissed_reason: 'documented example key', scan_id: 'scan-1', scan_created_at: '2026-11-01T09:00:00.000Z',
      carried_forward: null, line_number: 3, code_snippet: 'Line 3: ****' };
    setupDb([example]);
    await runJob([{ scanner: 'gitleaks', success: true, duration: 1, findings: [
      finding({ ruleId: 'aws-access-key-id', filePath: 'settings.py', lineNumber: 40, codeSnippet: 'Line 40: ****' }),
    ] } as ScannerResult]);
    const [row] = inserts();
    expect(row.status).toBe('open');
    expect(row.reason).toBeNull();
  });

  it('gitleaks generic-api-key and trivy: the text around the mask is the same, the secret is not known to be', () => {
    const cases: Array<[string, string, string]> = [
      ['gitleaks', 'Line 4: api_key = "****"', 'Line 17: api_key = "****"'],
      ['trivy', "Line 3: AWS_KEY = '********************'", "Line 40: AWS_KEY = '********************'"],
    ];
    for (const [scanner, old, now] of cases) {
      const prior = { status: 'ignored', reason: 'x', scanId: 'S1', scanDate: null, rowScanId: 'S1',
        lineNumber: Number(/^Line (\d+)/.exec(old)![1]), codeSnippet: old };
      const f = finding({ ruleId: 'r', filePath: 'settings.py', lineNumber: Number(/^Line (\d+)/.exec(now)![1]), codeSnippet: now });
      const m = matchPriorDismissals(new Map([[`${scanner}:r:settings.py`, [prior]]]), [{ scanner, findings: [f] }]);
      expect(m.get(inScanDedupKey(scanner, f)), `${scanner} ${now}`).toBeUndefined();
    }
  });

  it('comparableSnippet is null for any snippet with masked text, whatever the scanner', () => {
    for (const [scanner, s] of [
      ['gitleaks', 'Line 3: ****'], ['gitleaks', 'Line 4: api_key = "****"'], ['gitleaks', 'Line 9: KEY=abcd****wxyz'],
      ['trivy', "Line 3: first = '********************'"], ['trivy', 'secret = "***"'],
      ['detect-secrets', 'password = REDACTED'], ['opengrep', 'token = "[REDACTED]"'],
    ] as const) {
      expect(comparableSnippet(scanner, s), `${scanner} ${s}`).toBeNull();
    }
    // Not a mask: '**' (exponent, kwargs) and the word inside an identifier.
    expect(comparableSnippet('bandit', '1 y = x ** 2')).toBe('y = x ** 2');
    expect(comparableSnippet('opengrep', 'f(**kwargs)')).toBe('f(**kwargs)');
    expect(comparableSnippet('opengrep', 'UNREDACTED_FIELDS = 1')).toBe('UNREDACTED_FIELDS = 1');
  });
});

describe('line numbers inside snippets neither defeat nor fake the tiebreak', () => {
  it('strips the line-number text each scanner was measured to emit, and nothing else', () => {
    expect(comparableSnippet('bandit', banditCode(9, ASSERT_BLOCK))).toBe('def f(x):\nassert x\nreturn x');
    expect(comparableSnippet('bandit', banditCode(9, ASSERT_BLOCK))).toBe(comparableSnippet('bandit', banditCode(12, ASSERT_BLOCK)));
    // gosec 2.29.0, measured: '8: func main() {\n9: \tfmt.Println(...)\n10: }\n'
    expect(comparableSnippet('gosec', '8: func main() {\n9: \tfmt.Println(md5.Sum(b))\n10: }\n'))
      .toBe(comparableSnippet('gosec', '11: func main() {\n12: \tfmt.Println(md5.Sum(b))\n13: }\n'));
    // The adapters' own 'Line <n>: ' label is stripped (their snippets are masked in
    // practice, and so not comparable: see 'a masked snippet is never "the same code"').
    expect(comparableSnippet('gitleaks', 'Line 10: TOKEN=abc')).toBe('TOKEN=abc');
    expect(comparableSnippet('trivy', 'Line 3: secret = x')).toBe('secret = x');
    // Not stripped for a scanner that was not measured to emit it: '10 items' and
    // '20 items' stay different.
    expect(comparableSnippet('opengrep', '10 items')).not.toBe(comparableSnippet('opengrep', '20 items'));
    expect(comparableSnippet('gosec', '10 items')).not.toBe(comparableSnippet('gosec', '20 items'));
    // semgrep's placeholder is not code.
    expect(comparableSnippet('opengrep', 'requires login')).toBeNull();
  });

  // Until the 0.2.2 review this test said the same secret moved to another line carries,
  // with a snippet 'KEY=abcd****wxyz' that gitleaks.ts cannot store: the adapter runs
  // gitleaks with --redact, so the Secret is always 'REDACTED' and the stored mask '****'
  // (measured, see 'a masked snippet is never "the same code"'). A masked snippet cannot
  // tell the same secret from another one, so a moved secret arrives open and is decided
  // again; at its old line the decision still carries.
  it('gitleaks: a secret at another line does not carry, the mask hides whether it is the same', async () => {
    const leak = { scanner: 'gitleaks', rule_id: 'generic-api-key', file_path: 'config.js', status: 'false_positive',
      dismissed_reason: 'test fixture', scan_id: 'scan-1', scan_created_at: '2026-11-01T09:00:00.000Z', carried_forward: null,
      line_number: 10, code_snippet: 'Line 10: api_key = "****"' };
    setupDb([leak]);
    await runJob([{ scanner: 'gitleaks', success: true, duration: 1, findings: [
      finding({ ruleId: 'generic-api-key', filePath: 'config.js', lineNumber: 14, codeSnippet: 'Line 14: api_key = "****"' }),
      finding({ ruleId: 'generic-api-key', filePath: 'config.js', lineNumber: 10, title: 'still at 10', codeSnippet: 'Line 10: api_key = "****"' }),
    ] } as ScannerResult]);
    expect(inserts().map((r) => r.status)).toEqual(['open', 'false_positive']);
  });

  it('opengrep: the "requires login" placeholder does not match a moved finding', async () => {
    const og = { scanner: 'opengrep', rule_id: 'py.assert', file_path: 'app.py', status: 'ignored', dismissed_reason: 'x',
      scan_id: 'scan-1', scan_created_at: null, carried_forward: null, line_number: 5, code_snippet: 'requires login' };
    setupDb([og]);
    await runJob([{ scanner: 'opengrep', success: true, duration: 1, findings: [
      finding({ ruleId: 'py.assert', lineNumber: 8, codeSnippet: 'requires login' }),
    ] } as ScannerResult]);
    expect(inserts()[0].status).toBe('open');
  });
});

describe('batchGetPriorDismissedStatuses returns one decision per line, in one query', () => {
  it('groups several lines of one file under one fingerprint', async () => {
    mockDbExecute.mockResolvedValueOnce({ rows: [
      { ...PRIOR_IGNORED, line_number: 10, code_snippet: 'a' },
      { ...PRIOR_IGNORED, line_number: 20, code_snippet: 'b' },
      { ...PRIOR_IGNORED, line_number: null, code_snippet: null },
    ] });
    const map = await batchGetPriorDismissedStatuses('proj-1', 'scan-2');
    expect(mockDbExecute).toHaveBeenCalledTimes(1);
    expect(map.get('bandit:B101:app.py')!.map((p) => [p.lineNumber, p.codeSnippet])).toEqual([[10, 'a'], [20, 'b'], [null, null]]);
    const q = text(mockDbExecute.mock.calls[0][0] as Q);
    expect(q).toContain('DISTINCT ON (f.scanner, f.rule_id, f.file_path, f.line_number)');
    expect(q).toContain('f.line_number, f.code_snippet');
  });

  it('the matcher used by both transports issues no query of its own', () => {
    const prior = { status: 'ignored', reason: null, scanId: 's', scanDate: null, rowScanId: 's', lineNumber: 1, codeSnippet: 'x' };
    const m = matchPriorDismissals(new Map([['bandit:B101:app.py', [prior]]]), [bandit([finding({ lineNumber: 1 })])]);
    expect(m.size).toBe(1);
    expect(mockDbExecute).not.toHaveBeenCalled();
  });
});

describe('in-scan duplicates are counted in the stored scan result', () => {
  it('writes a _finding_intake row whose leftOut counts both kinds of drop', async () => {
    // The third finding is unique in memory (line null vs undefined in the key) but the
    // unique index rejects it: counted too.
    setupDb([], (v) => v[10] === null && v[2] === 'gosec');
    await runJob([
      bandit([finding(), finding(), finding({ lineNumber: 11 })]),
      { scanner: 'gosec', success: true, duration: 1, findings: [finding({ ruleId: 'G101', lineNumber: null })] } as ScannerResult,
    ]);
    const intake = storedExecuted().find((r) => r.scanner === '_finding_intake')!;
    expect(intake.success).toBe(true);
    expect(intake.skipped).toBe(false);
    expect(intake.evidence.filesAnalyzed).toBeUndefined();
    const [entry] = intake.evidence.leftOut;
    expect(entry.rule).toBe(IN_SCAN_DUPLICATE_RULE);
    expect(entry.count).toBe(2);
    expect(entry.unit).toBe('findings');
    expect(entry.examples).toEqual(['bandit B101 app.py:10', 'gosec G101 app.py']);
  });

  // Measured 2026-11-15 against PostgreSQL in tests/integration/n8n-import-store.itest.ts:
  // drizzle-orm's db.execute rejects a unique violation with its own DrizzleQueryError
  // ('Failed query: ...'), which has no `code`; the pg error with code 23505 is its
  // `cause`. The stub above throws the driver's shape; this is the shape that arrives.
  it('a copy the unique index refuses arrives wrapped by drizzle (code on the cause): counted, the scan completes', async () => {
    let n = 0;
    mockDbExecute.mockImplementation(async (q: Q) => {
      if (text(q).includes('INSERT INTO findings') && ++n === 2) {
        throw Object.assign(new Error('Failed query: INSERT INTO findings ...'), {
          cause: Object.assign(new Error('duplicate key value violates unique constraint "idx_findings_unique_per_scan"'), { code: '23505' }),
        });
      }
      if (text(q).includes('INSERT INTO findings')) return { rows: [{ id: `f-${n}` }] };
      return { rows: [{}] };
    });
    await runJob([bandit([finding({ lineNumber: null }), finding({ lineNumber: 0 })])]);
    const intake = storedExecuted().find((r) => r.scanner === '_finding_intake')!;
    expect(intake.evidence.leftOut[0].count).toBe(1);
  });

  it('lists the rule with count 0 when nothing was dropped', async () => {
    setupDb([]);
    await runJob([bandit([finding()])]);
    const intake = storedExecuted().find((r) => r.scanner === '_finding_intake')!;
    expect(intake.evidence.leftOut[0].count).toBe(0);
    expect(intake.evidence.leftOut[0].examples).toBeUndefined();
  });
});

describe('evidence.leftOut survives toExecutedEntry unchanged (1a)', () => {
  const leftOut = [
    { rule: 'gosec.exclude-dir-vendor', what: 'files under vendor/ (https://user:pass@host is not touched)', why: 'third-party', source: '--exclude-dir=vendor', count: 3, unit: 'files', examples: ['vendor/a.go'] },
    { rule: 'gosec.nosec', what: 'not counted: #nosec comments', why: 'author opt-out', source: "the tool's own default", count: null, unit: 'findings' },
  ];
  it('without prose fields (the untouched branch)', () => {
    const e = toExecutedEntry({ scanner: 'gosec', success: true, findings: [], duration: 1, evidence: { leftOut } } as ScannerResult);
    expect(e.evidence?.leftOut).toEqual(leftOut);
  });
  it('with scanScope/configuration (the redaction branch rebuilds the object)', () => {
    const e = toExecutedEntry({
      scanner: 'gosec', success: true, findings: [], duration: 1,
      evidence: { leftOut, scanScope: 'https://user:pass@host/x', configuration: 'c' },
    } as ScannerResult);
    expect(e.evidence?.leftOut).toEqual(leftOut);
    expect(e.evidence?.scanScope).not.toContain('user:pass');
  });
});

describe('framework suppressions get the scan target\'s runtime dependencies (8b)', () => {
  // Measured at c23d735: the worker called getFrameworkSuppressions(frameworks)
  // with nothing else, so a rule whose reason names a package could not check it.
  it('passes what readTargetNpmDependencies read from /scan-target', async () => {
    const fw = await import('../scanners/framework-suppressions.js');
    const deps = new Set(['express', 'helmet']);
    vi.mocked(fw.readTargetNpmDependencies).mockResolvedValueOnce(deps);
    setupDb([]);
    const frameworks = [{ framework: 'express', type: 'api', confidence: 1, indicators: ['package: express'] }];
    mockRunScanPipeline.mockResolvedValue({
      scannerResults: [bandit([finding()])],
      codeAnalysis: {
        result: { frameworks, languages: [], endpoints: [], authPatterns: [], dataFlows: [] },
        metadata: { durationMs: 1 },
      },
      llmBudget: null,
    });
    const worker = createScanWorker() as unknown as { processor: (job: unknown) => Promise<unknown> };
    await worker.processor({ id: 'job-1', data: { scanId: 'scan-2', projectId: 'proj-1', branch: 'main' } });
    expect(fw.readTargetNpmDependencies).toHaveBeenCalledWith('/scan-target');
    expect(fw.getFrameworkSuppressions).toHaveBeenCalledWith(frameworks, deps);
  });
});
