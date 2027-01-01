import { describe, it, expect, vi, beforeEach } from 'vitest';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it; a key that is
  // merely present is not. This fixture models an operator who chose route A
  // whenever the key is configured, so every arm below keeps its meaning.
  get LLM_TRANSPORT(): string | undefined { return this.ANTHROPIC_API_KEY ? 'api-key' : undefined; },
  LLM_THREATMODEL_MODEL: 'claude-haiku-test',
  LLM_TRIAGE_MAX_FINDINGS: 20,
  LLM_TRIAGE_VOTES: 3,
  LLM_SCAN_MAX_TOTAL_TOKENS: 500000,
};

vi.mock('../../config/env.js', () => ({
  get env() { return mockEnv; },
  get llmVerifyEnabled() { return !!mockEnv.ANTHROPIC_API_KEY; },
}));

vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

const dbExecute = vi.fn();
vi.mock('../../db/client.js', () => ({ db: { execute: (...a: unknown[]) => dbExecute(...a) } }));
vi.mock('drizzle-orm', async () => ({
  // INC-H: models drizzle's real splicing of nested SQL fragments. See the
  // helper's header for why the previous flat mock became wrong.
  sql: (await import('../../../tests/helpers/drizzle-sql-mock.js')).makeSqlMock(),
}));

// Mock the agent loop. Each call shifts the next queued verdict text — or, when the
// queued entry is `{ error }`, an ERRORED agent result (G-5: the vote that never
// produced an answer).
const agentTexts: Array<string | { error: string }> = [];
// The rest parameter exists so the `vi.mock` wrapper below can forward the real
// call arguments through to this double for assertion purposes; the double
// itself ignores them.
const runBoundedAgent = vi.fn(async (..._args: unknown[]) => {
  const next = agentTexts.length ? agentTexts.shift()! : 'VERDICT: cannot_verify\nREASON: none';
  // REQ-SB-060: `filesRead` is REQUIRED on AgentResult. Since INC-B this double
  // IS type-checked — `tsconfig.test.json` includes `src/**/*.test.ts` — so the
  // shape below is a compile-time claim, not a vitest-only one.
  if (typeof next === 'object') {
    return { finalText: '', iterations: 1, stopReason: 'error', error: next.error, inputTokens: 1, outputTokens: 1, filesRead: [] };
  }
  return { finalText: next, iterations: 1, stopReason: 'end_turn', inputTokens: 1, outputTokens: 1, filesRead: [] };
});
let budgetExhausted = false;
// REQ-SB-SEC-046: `redactSecrets` is re-exported from the REAL module, not stubbed.
// A stub would make the output-redaction assertions vacuous — they have to exercise
// the shipped rule set.
vi.mock('./llm-agent.js', async () => {
  const actual = await vi.importActual<typeof import('./llm-agent.js')>('./llm-agent.js');
  return {
    runBoundedAgent: (...a: unknown[]) => runBoundedAgent(...a),
    redactSecrets: actual.redactSecrets,
    ScanTokenBudget: class {
      get exhausted() { return budgetExhausted; }
      consume() { return !budgetExhausted; }
      remaining() { return budgetExhausted ? 0 : 1000; }
    },
  };
});

import { runTriageStage } from './llm-triage.js';
import { ScanTokenBudget } from './llm-agent.js';

/** Capture every UPDATE so tests can assert what happened to each finding. */
interface Update { id: string; sql: string; status?: string; reason?: string; severity?: string; llmVerified?: boolean; metadata?: any }
let updates: Update[] = [];

function sqlText(q: { strings: TemplateStringsArray }): string {
  return q.strings.join(' ');
}

/**
 * Route db.execute. `candidates` are returned for the candidate query, `threats`
 * for the threat_models query. UPDATEs are recorded.
 */
function setupDb(candidates: any[], threatsJson: string | null = null) {
  updates = [];
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const t = sqlText(q);
    if (t.includes('llm_analysis_enabled')) {
      return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
    }
    if (t.includes('FROM findings') && t.includes('scanner = \'llm-vuln-scan\'')) {
      return Promise.resolve({ rows: candidates });
    }
    if (t.includes('threats_json AS threats_json')) {
      return Promise.resolve({ rows: threatsJson != null ? [{ threats_json: threatsJson }] : [] });
    }
    if (t.includes('UPDATE findings')) {
      // values[] ends with the id (last bound param in each UPDATE).
      const id = q.values[q.values.length - 1] as string;
      const u: Update = { id, sql: t };
      if (t.includes("status = 'false_positive'")) u.status = 'false_positive';
      // Find the metadata json (a stringified object among the values).
      for (const v of q.values) {
        if (typeof v === 'string' && v.startsWith('{')) { try { u.metadata = JSON.parse(v); } catch { /* */ } }
      }
      if (t.includes('llm_verified = true')) u.llmVerified = true;
      // severity bound param (when severity = $x present)
      if (t.includes('SET severity =')) u.severity = q.values[0] as string;
      updates.push(u);
      return Promise.resolve({ rows: [] });
    }
    return Promise.resolve({ rows: [] });
  });
}

function votes(...v: Array<'true_positive' | 'false_positive' | 'cannot_verify'>): string[] {
  return v.map((x) => `VERDICT: ${x}\nREASON: r`);
}

const baseFinding = (over: Partial<any> = {}) => ({
  id: 'f1', scanner: 'llm-vuln-scan', severity: 'high', status: 'open',
  title: 'SQLi', description: 'sql injection in query', file_path: 'src/db.ts',
  line_number: 10, cwe_id: 'CWE-89', rule_id: 'LLM-VS-sql-injection', metadata: {},
  ...over,
});

beforeEach(() => {
  vi.clearAllMocks();
  agentTexts.length = 0;
  budgetExhausted = false;
  mockEnv.ANTHROPIC_API_KEY = 'test-key';
  mockEnv.LLM_TRIAGE_VOTES = 3;
});

describe('llm-triage gating', () => {
  it('no-ops with zeros when no API key', async () => {
    mockEnv.ANTHROPIC_API_KEY = undefined;
    setupDb([baseFinding()]);
    const r = await runTriageStage('scan-1');
    expect(r).toMatchObject({
      triaged: 0, duplicates: 0, falsePositives: 0, recalibrated: 0,
      indeterminate: 0, failedVotes: 0, unattemptedVotes: 0, unvoted: 0,
    });
    // ── INC-D: THIS ASSERTION IS REVERSED, DELIBERATELY, UNDER OPERATOR DECISION D2.
    //
    // It previously asserted `skipped: false` with a comment claiming that not
    // opting in is not a triage coverage gap, on the grounds that llm-vuln-scan
    // already reports `llm_not_opted_in` and double-counting would inflate the skip
    // list. That reasoning does not survive contact with the rest of the codebase:
    //
    //   1. `llm_not_opted_in` is in GAP_REASONS (quality-score.ts) precisely because
    //      "a deliberate privacy opt-out is still an un-run analyzer".
    //   2. quality-score.test.ts asserts "treats a deliberate LLM opt-out as a
    //      coverage gap, not a free pass".
    //   3. llm-vuln-scan AND llm-threatmodel BOTH emit it — so the "don't
    //      double-count" argument was already violated by the two stages it cited.
    //
    // llm-triage was the sole outlier, and the consequence was that the stage
    // vanished from `scanners_executed` entirely rather than being counted once.
    // The coverage ceiling takes the WORST TIER, not a sum, so recording it on each
    // stage does not compound the penalty — it just stops the stage disappearing.
    expect(r.coverage).toMatchObject({
      scanner: 'llm-triage',
      success: true,
      skipped: true,
      skipReason: 'no_llm_api_key',
    });
    expect(runBoundedAgent).not.toHaveBeenCalled();
  });

  it('no-ops when project not opted in', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: false }] });
      return Promise.resolve({ rows: [] });
    });
    const r = await runTriageStage('scan-1');
    expect(r.triaged).toBe(0);
    expect(runBoundedAgent).not.toHaveBeenCalled();
  });
});

describe('llm-triage N-vote verification', () => {
  it('false_positive majority suppresses a non-deterministic finding', async () => {
    setupDb([baseFinding()]);
    agentTexts.push(...votes('false_positive', 'false_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(1);
    const u = updates.find((x) => x.id === 'f1');
    expect(u?.status).toBe('false_positive');
    expect(u?.metadata.triage.verdict).toBe('false_positive');
  });

  it('true_positive majority marks llm_verified and stays open', async () => {
    setupDb([baseFinding()]);
    agentTexts.push(...votes('true_positive', 'true_positive', 'false_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.triaged).toBe(1);
    expect(r.falsePositives).toBe(0);
    const u = updates.find((x) => x.id === 'f1');
    expect(u?.llmVerified).toBe(true);
    expect(u?.metadata.triage.verdict).toBe('true_positive');
  });

  it('a tie keeps the finding open (no suppression)', async () => {
    setupDb([baseFinding()]);
    agentTexts.push(...votes('true_positive', 'false_positive', 'cannot_verify'));
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(0);
    const u = updates.find((x) => x.id === 'f1');
    expect(u?.status).not.toBe('false_positive');
    expect(u?.metadata.triage.verdict).toBe('cannot_verify');
  });
});

// ─── G-5 — MISSION LAW: a failed vote is COUNTED and SURFACED ─────────────────
//
// Pre-fix behaviour (what these tests were written to catch, all confirmed RED
// against the pre-fix module): the vote loop recorded an errored vote as a
// `cannot_verify` ballot and `continue`d, then `tallyVotes` ran on the survivors as
// if nothing had happened. One surviving vote could therefore carry a "3-vote"
// verdict — and BOTH terminal verdicts remove work: `false_positive` suppresses the
// finding, `true_positive` sets `llm_verified` so verifyTopFindingsForScan skips it.
// The only trace was a partial count and a logger.warn.
//
// Fixed behaviour: a broken quorum is fail-closed. The verdict is WITHHELD (not
// recomputed from fewer votes and not silently downgraded to a lower-confidence
// verdict), the finding stays open and unverified, and the failure count reaches the
// scan result through a `skipped`/`skipReason`/`skipHint` coverage record.
describe('G-5 — llm-triage vote failures break the quorum and are surfaced', () => {
  const failedVote = (msg = 'bridge timeout') => ({ error: msg });

  it('does NOT let one surviving vote carry a 3-vote true_positive verdict', async () => {
    setupDb([baseFinding()]);
    agentTexts.push(...votes('true_positive'), failedVote(), failedVote());

    const r = await runTriageStage('scan-1');

    // PRE-FIX: decision === 'true_positive' (1 > 0), llm_verified set, triaged 1.
    expect(r.triaged).toBe(0);
    expect(r.indeterminate).toBe(1);
    expect(r.failedVotes).toBe(2);
    const u = updates.find((x) => x.id === 'f1');
    expect(u?.llmVerified, 'a 1-of-3 quorum marked the finding llm_verified').toBeUndefined();
    expect(u?.status).not.toBe('false_positive');
    expect(u?.metadata.triage.verdict).toBe('indeterminate');
    expect(u?.metadata.triage.degraded).toBe(true);
    expect(u?.metadata.triage.quorum).toEqual({ required: 3, obtained: 1, failed: 2, notAttempted: 0 });
  });

  it('does NOT suppress a finding on a false_positive majority built from a broken quorum', async () => {
    setupDb([baseFinding({ id: 'q1' })]);
    agentTexts.push(...votes('false_positive', 'false_positive'), failedVote());

    const r = await runTriageStage('scan-1');

    // PRE-FIX: falsePositives === 1 and the finding was dismissed on 2 of 3 votes
    // plus an error laundered into a third "cannot_verify" ballot.
    expect(r.falsePositives).toBe(0);
    expect(r.indeterminate).toBe(1);
    const u = updates.find((x) => x.id === 'q1');
    expect(u?.status, 'a broken quorum suppressed a finding').not.toBe('false_positive');
    expect(u?.metadata.triage.verdict).toBe('indeterminate');
  });

  it('reaches the scan result as a loud skip, not just a log line', async () => {
    setupDb([baseFinding({ id: 'c1' })]);
    agentTexts.push(...votes('true_positive'), failedVote('bridge timeout'), failedVote('bridge timeout'));

    const r = await runTriageStage('scan-1');

    // PRE-FIX: `coverage` did not exist — the count of failed votes reached nothing
    // but pino.
    expect(r.coverage.scanner).toBe('llm-triage');
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_vote_quorum_failed');
    expect(r.coverage.skipHint).toContain('1 finding(s) left INDETERMINATE');
    expect(r.coverage.skipHint).toContain('2 vote(s) failed');
    expect(r.coverage.skipHint).toContain('NOT suppressed');
  });

  it('records the failure reason on the finding so an untriaged finding never looks triaged', async () => {
    setupDb([baseFinding({ id: 'e1' })]);
    agentTexts.push(...votes('true_positive', 'true_positive'), failedVote('claude bridge exited 1'));

    await runTriageStage('scan-1');

    const u = updates.find((x) => x.id === 'e1');
    expect(u?.metadata.triage.errors).toEqual(['claude bridge exited 1']);
    expect(u?.metadata.triage.reason).toContain('2/3 votes obtained');
  });

  it('a full clean quorum reports NO skip (the signal must not cry wolf)', async () => {
    setupDb([baseFinding({ id: 'ok1' })]);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));

    const r = await runTriageStage('scan-1');

    expect(r.triaged).toBe(1);
    expect(r.indeterminate).toBe(0);
    expect(r.failedVotes).toBe(0);
    expect(r.coverage.skipped).toBe(false);
    expect(r.coverage.skipReason).toBeUndefined();
    expect(updates.find((x) => x.id === 'ok1')?.llmVerified).toBe(true);
  });

  it('a model that answers cannot_verify still counts toward the quorum (an abstention IS a vote)', async () => {
    // The line this fix draws: the model saying "I could not assess this" is a
    // verdict; a vote that never happened is a gap. Only the second breaks quorum.
    setupDb([baseFinding({ id: 'cv1' })]);
    agentTexts.push(...votes('cannot_verify', 'cannot_verify', 'cannot_verify'));

    const r = await runTriageStage('scan-1');

    expect(r.triaged).toBe(1);
    expect(r.indeterminate).toBe(0);
    expect(r.coverage.skipped).toBe(false);
    expect(updates.find((x) => x.id === 'cv1')?.metadata.triage.verdict).toBe('cannot_verify');
  });

  it('a stage-level throw is reported as an explicit llm_stage_error skip', async () => {
    setupDb([baseFinding()]);
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
      throw new Error('connection terminated');
    });

    const r = await runTriageStage('scan-1');

    // PRE-FIX: zeros were returned and the caller could not tell a thrown stage from
    // a scan with nothing to triage.
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.success).toBe(false);
    expect(r.coverage.skipReason).toBe('llm_stage_error');
    expect(r.coverage.error).toContain('connection terminated');
  });

  it('a MISSING API KEY is a clean no_llm_api_key skip, not a stage error', async () => {
    // llm-vuln-scan and llm-threatmodel already report this exact condition as a
    // clean skip. This stage reported it as a crash, so with no key configured —
    // the pinned default — one cause produced two "skipped" scanners and two
    // "errored" ones, and the errors named a transport fault that did not exist.
    setupDb([baseFinding()]);
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
      const err = new Error('ANTHROPIC_API_KEY not configured');
      err.name = 'NoApiKeyError';
      throw err;
    });

    const r = await runTriageStage('scan-1');

    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.success).toBe(true);          // config gap, NOT a failure
    expect(r.coverage.skipReason).toBe('no_llm_api_key');
    expect(r.coverage.skipHint).toBeTruthy();
    expect(r.coverage.error).toBeUndefined();       // nothing to blame on the transport
  });
});

describe('llm-triage R7 deterministic protection', () => {
  it('never auto-suppresses a deterministic critical on false_positive votes — downgrades + disputes', async () => {
    setupDb([baseFinding({ id: 'd1', scanner: 'bandit', severity: 'critical' })]);
    agentTexts.push(...votes('false_positive', 'false_positive', 'false_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(0); // not auto-suppressed
    const u = updates.find((x) => x.id === 'd1');
    expect(u?.status).not.toBe('false_positive');
    expect(u?.severity).toBe('high'); // downgraded one step from critical
    expect(u?.metadata.triage.disputed).toBe(true);
  });

  it('never auto-suppresses a deterministic HIGH on false_positive votes — downgrades to medium + disputes (R7)', async () => {
    // QA G-02: deterministic high through the N-vote path with false_positive majority.
    setupDb([baseFinding({ id: 'h1', scanner: 'gosec', severity: 'high' })]);
    agentTexts.push(...votes('false_positive', 'false_positive', 'false_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.triaged).toBe(1);     // it WAS voted on (deterministic high isn't pre-FP'd off a non-test path)
    expect(r.falsePositives).toBe(0); // not auto-suppressed
    const u = updates.find((x) => x.id === 'h1');
    expect(u?.status).not.toBe('false_positive');
    expect(u?.severity).toBe('medium'); // downgraded one step from high
    expect(u?.metadata.triage.disputed).toBe(true);
    // "Nothing hidden" (2026-11-15): at c23d735 the scanner's own severity was
    // overwritten and recorded nowhere. Kept in metadata and named in the reason.
    expect(u?.metadata.triage.originalSeverity).toBe('high');
    expect(u?.metadata.triage.downgradedTo).toBe('medium');
    expect(u?.metadata.triage.reason).toMatch(/\(severity lowered from high to medium by llm-triage rule R7: /);
  });
});

describe('llm-triage cross-scanner dedupe', () => {
  it('deterministic finding survives the cluster even if shorter (R7)', async () => {
    // llm finding has a longer description but the deterministic one must survive.
    setupDb([
      baseFinding({ id: 'llm1', scanner: 'llm-vuln-scan', severity: 'high', description: 'x'.repeat(200), line_number: 10 }),
      baseFinding({ id: 'det1', scanner: 'semgrep', severity: 'high', description: 'short', line_number: 12 }),
    ]);
    // Survivor gets voted on; make it true_positive so it stays open cleanly.
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.duplicates).toBe(1);
    // The llm one is the duplicate (suppressed), det1 survives.
    const dup = updates.find((x) => x.id === 'llm1' && x.status === 'false_positive');
    expect(dup?.metadata.triage.verdict).toBe('duplicate');
    expect(dup?.metadata.triage.duplicateOf).toBe('det1');
  });

  it('longest description survives when no deterministic critical/high present', async () => {
    setupDb([
      baseFinding({ id: 'a', scanner: 'llm-vuln-scan', severity: 'medium', description: 'short', line_number: 10 }),
      baseFinding({ id: 'b', scanner: 'llm-vuln-scan', severity: 'medium', description: 'x'.repeat(100), line_number: 11 }),
    ]);
    agentTexts.push(...votes('cannot_verify', 'cannot_verify', 'cannot_verify'));
    const r = await runTriageStage('scan-1');
    expect(r.duplicates).toBe(1);
    const dup = updates.find((x) => x.status === 'false_positive');
    expect(dup?.id).toBe('a'); // shorter one suppressed
    expect(dup?.metadata.triage.duplicateOf).toBe('b');
  });

  // 0.2.2 closure triage, product defect 3: bulletproof-memory docker-compose.yml, a literal default at
  // 6c4f843 line 42 was closed as a duplicate of a variable-only line of 7102a57 at line 48.
  const historyFinding = (id: string, commit: string, line: number) => baseFinding({
    id, scanner: 'gitleaks', severity: 'high', title: 'Secret Detected: Helm Values with Passwords/Secrets',
    description: 'A potential secret was found in your codebase.', file_path: 'docker-compose.yml',
    line_number: line, cwe_id: 'CWE-798', rule_id: 'helm-values-secret',
    metadata: { commit, fingerprint: `${commit}:docker-compose.yml:helm-values-secret:${line}` },
  });

  it('gitleaks findings from different commits are not collapsed into one', async () => {
    setupDb([historyFinding('lit', '6c4f843', 42), historyFinding('ref', '7102a57', 48)]);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'), ...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.duplicates).toBe(0);
    expect(updates.filter((u) => u.metadata?.triage?.verdict === 'duplicate')).toEqual([]);
  });

  it('two gitleaks findings of one commit with different fingerprints are not collapsed either', async () => {
    setupDb([historyFinding('a', '6c4f843', 42), historyFinding('b', '6c4f843', 45)]);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'), ...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.duplicates).toBe(0);
  });

  it('a gitleaks finding and another scanner\'s finding of the same secret are still collapsed', async () => {
    setupDb([
      historyFinding('gl', '6c4f843', 42),
      baseFinding({ id: 'th', scanner: 'trufflehog', severity: 'high', description: 'secret', file_path: 'docker-compose.yml',
        line_number: 42, cwe_id: 'CWE-798', rule_id: 'Generic', metadata: {} }),
    ]);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.duplicates).toBe(1);
    expect(updates.find((u) => u.id === 'th' && u.status === 'false_positive')?.metadata.triage.duplicateOf).toBe('gl');
  });
});

describe('llm-triage test/fixture FP exclusion', () => {
  it('auto-FPs a finding in a test path (non-deterministic)', async () => {
    setupDb([baseFinding({ id: 't1', file_path: 'src/__tests__/db.test.ts' })]);
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(1);
    const u = updates.find((x) => x.id === 't1');
    expect(u?.status).toBe('false_positive');
    expect(u?.sql).toContain('dismissed_reason');
    // Should not have voted on it (it was excluded before the API stage).
    expect(runBoundedAgent).not.toHaveBeenCalled();
  });

  it('exempts a deterministic critical in a test path — downgrade only', async () => {
    setupDb([baseFinding({ id: 'dc', scanner: 'gosec', severity: 'critical', file_path: 'tests/x_test.go' })]);
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(0);
    const u = updates.find((x) => x.id === 'dc');
    expect(u?.status).not.toBe('false_positive');
    expect(u?.severity).toBe('high');
  });

  it('exempts a deterministic high in a test path — downgrade + dispute, not suppressed', async () => {
    setupDb([baseFinding({ id: 'dh', scanner: 'gosec', severity: 'high', file_path: 'tests/x_test.go' })]);
    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(0);
    const u = updates.find((x) => x.id === 'dh');
    expect(u?.status).not.toBe('false_positive');
    expect(u?.severity).toBe('medium'); // downgraded one step from high
    expect(u?.metadata.triage.disputed).toBe(true);
    expect(u?.metadata.triage.originalSeverity).toBe('high');
    expect(u?.metadata.triage.downgradedTo).toBe('medium');
    expect(u?.metadata.triage.reason).toBe(
      'test/fixture path (severity lowered from high to medium by llm-triage rule R7: a deterministic high finding '
      + 'is never auto-dismissed, it is downgraded one step and disputed)',
    );
  });
});

describe('llm-triage threat-model recalibration', () => {
  const threats = JSON.stringify([
    { id: 'T1', title: 'auth bypass on login', actor: 'remote_unauth', surface: 'login endpoint', asset: 'accounts', impact: 'critical', likelihood: 'likely', status: 'unmitigated', controls: 'none', evidence: '' },
    { id: 'T2', title: 'minor', actor: 'local_user', surface: 'config parser', asset: 'config', impact: 'low', likelihood: 'rare', status: 'mitigated', controls: 'validated', evidence: '' },
  ]);

  it('ranks UP a finding matching an unmitigated critical threat surface', async () => {
    setupDb([baseFinding({ id: 'r1', severity: 'medium', file_path: 'src/login.ts', title: 'weak check', cwe_id: null })], threats);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.recalibrated).toBe(1);
    const u = updates.find((x) => x.id === 'r1' && x.severity);
    expect(u?.severity).toBe('high');
    expect(u?.metadata.triage.recalibrated.from).toBe('medium');
    expect(u?.metadata.triage.recalibrated.to).toBe('high');
  });

  it('ranks DOWN a finding matching only a mitigated threat surface', async () => {
    setupDb([baseFinding({ id: 'r2', severity: 'medium', file_path: 'src/config.ts', title: 'config parser issue', cwe_id: null })], threats);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const r = await runTriageStage('scan-1');
    expect(r.recalibrated).toBe(1);
    const u = updates.find((x) => x.id === 'r2' && x.severity);
    expect(u?.severity).toBe('low');
  });

  // ─── REQ-SB-SEC-059 (R2-H4 at the TRIAGE read boundary), §12.6.5 ────────────
  //
  // The one live sink at this site is `recordTriage`, which persists the matched
  // threat's `id` into `findings.metadata` as `triage.recalibrated.threatId` — an
  // identifier, not free threat text — from which it reaches markdown, PDF, SARIF,
  // REST and MCP. The realistic worst case is a secret embedded in a model-authored
  // `id` string of a pre-fix row, which is what this exercises.
  //
  // SYNTHETIC secret. No real credential.
  const SECRET = 's3cr3tp4ssw0rd';
  const leakyThreats = JSON.stringify([
    { id: `T1 DB_PASSWORD=${SECRET}`, title: 'auth bypass on login', actor: 'remote_unauth', surface: 'login endpoint', asset: 'accounts', impact: 'critical', likelihood: 'likely', status: 'unmitigated', controls: 'none', evidence: '' },
  ]);

  it('R2-T46 — a secret embedded in a matched threat id is redacted before it is persisted as triage.recalibrated.threatId', async () => {
    setupDb([baseFinding({ id: 'r3', severity: 'medium', file_path: 'src/login.ts', title: 'weak check', cwe_id: null })], leakyThreats);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));

    const r = await runTriageStage('scan-1');
    expect(r.recalibrated).toBe(1);

    const u = updates.find((x) => x.id === 'r3' && x.severity);
    expect(u?.metadata.triage.recalibrated.threatId).toContain('[REDACTED]');
    expect(u?.metadata.triage.recalibrated.threatId).not.toContain(SECRET);

    // The DB boundary itself: no bound parameter of any statement carries the secret.
    expect(JSON.stringify(dbExecute.mock.calls), 'the secret reached the findings table').not.toContain(SECRET);
  });

  it('R2-T47 — §12.6.4 disclosed trade-off (a redacted term stops matching, and `[REDACTED]` contributes the new term `redacted`; both bounded to ±1 severity step, once, never opening or closing a finding): with a clean threats_json, recalibration is byte-identical to pre-fix', async () => {
    // UP: unchanged from the pre-fix expectation above.
    setupDb([baseFinding({ id: 'c1', severity: 'medium', file_path: 'src/login.ts', title: 'weak check', cwe_id: null })], threats);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const up = await runTriageStage('scan-1');
    expect(up.recalibrated).toBe(1); // JSON.parse succeeded — structure preserved
    const uUp = updates.find((x) => x.id === 'c1' && x.severity);
    expect(uUp?.severity).toBe('high');
    expect(uUp?.metadata.triage.recalibrated.from).toBe('medium');
    expect(uUp?.metadata.triage.recalibrated.to).toBe('high');
    expect(uUp?.metadata.triage.recalibrated.threatId).toBe('T1');

    // DOWN: unchanged from the pre-fix expectation above.
    setupDb([baseFinding({ id: 'c2', severity: 'medium', file_path: 'src/config.ts', title: 'config parser issue', cwe_id: null })], threats);
    agentTexts.push(...votes('true_positive', 'true_positive', 'true_positive'));
    const down = await runTriageStage('scan-1');
    expect(down.recalibrated).toBe(1);
    const uDown = updates.find((x) => x.id === 'c2' && x.severity);
    expect(uDown?.severity).toBe('low');
    expect(uDown?.metadata.triage.recalibrated.threatId).toBe('T2');

    // §12.6.3 — triage must not rewrite the stored row.
    const allSql = dbExecute.mock.calls.map((c: unknown[]) => sqlText(c[0] as { strings: TemplateStringsArray })).join('\n');
    expect(allSql, 'triage wrote back to threat_models').not.toMatch(/UPDATE\s+threat_models/i);
  });
});

describe('llm-triage budget exhaustion', () => {
  it('returns partial counts and stops API voting when budget is exhausted', async () => {
    budgetExhausted = true;
    setupDb([baseFinding({ id: 'b1' }), baseFinding({ id: 'b2', file_path: 'src/other.ts', line_number: 99 })]);
    const r = await runTriageStage('scan-1');
    // No votes happened — triaged stays 0, no throw.
    expect(r.triaged).toBe(0);
    expect(runBoundedAgent).not.toHaveBeenCalled();

    // G-5: "no votes happened" is a COVERAGE GAP, not a clean stage. PRE-FIX these
    // findings vanished from the record entirely — zeros returned, nothing said.
    expect(r.unvoted).toBe(2);
    expect(r.unattemptedVotes).toBe(6); // 2 findings x LLM_TRIAGE_VOTES
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_budget_exhausted');
    expect(r.coverage.skipHint).toContain('2 finding(s) were never voted on at all');

    // REQ-SB-027 (adversarial pass, 2026-08-15): the aggregate counters above are
    // NOT the requirement. They live on the STAGE result; the requirement is a
    // durable, SURFACED record — and the FINDING itself was left unmarked, so a
    // finding nobody triaged and a finding triaged clean read identically on the
    // record an operator actually opens. Assert the per-finding write.
    const writes = dbExecute.mock.calls
      .map((c) => String((c[0] as { strings?: TemplateStringsArray }).strings?.join('?') ?? ''))
      .filter((t) => /UPDATE\s+findings/i.test(t));
    expect(writes.length, 'no per-finding record was written for un-voted findings').toBeGreaterThanOrEqual(2);
    const payloads = dbExecute.mock.calls
      .flatMap((c) => (c[0] as { values?: unknown[] }).values ?? [])
      .map(String)
      .join(' ');
    expect(payloads, 'the un-assessed verdict is not on the finding').toContain('not_assessed');
    expect(payloads).toContain('token budget was');
  });

  it('a budget exhausted by a PRIOR stage causes zero API calls and zeros (§11 R2 cross-stage)', async () => {
    // Simulate a shared scan-scoped budget already drained by llm-vuln-scan/threatmodel
    // before triage runs. Triage must do no API work and report zeros.
    budgetExhausted = true;
    const sharedBudget = new ScanTokenBudget(500000);
    expect(sharedBudget.exhausted).toBe(true);
    setupDb([baseFinding({ id: 'x1' }), baseFinding({ id: 'x2', file_path: 'src/other.ts', line_number: 99 })]);
    const r = await runTriageStage('scan-1', sharedBudget);
    expect(r.triaged).toBe(0);
    expect(r.falsePositives).toBe(0);
    expect(runBoundedAgent).not.toHaveBeenCalled();
  });
});

// ─── REQ-SB-SEC-046 / control C-35 — CISO finding I-02 ────────────────────────
//
// `reason` is the model-authored string this stage persists: it is written to
// `findings.dismissed_reason` (prefixed `[Auto] LLM triage: …`) and to
// `metadata.triage.reason`, both of which are rendered in reports and served over
// REST/MCP. The triage voter reads the target's source to check each finding, so it
// can quote a `.env` value into its justification.
//
// SYNTHETIC secret (CISO §A.1 probe value). No real credential.
describe('REQ-SB-SEC-046 / I-02 — the triage vote reason is redacted before persistence', () => {
  const SECRET = 'SuperSecret123!';

  /** The `dismissed_reason` bound parameter of the suppression UPDATE. */
  function dismissedReason(): string {
    const call = dbExecute.mock.calls.find(
      (c: any[]) => sqlText(c[0]).includes('UPDATE findings') && sqlText(c[0]).includes('dismissed_reason'),
    );
    expect(call, 'no suppression UPDATE was issued').toBeDefined();
    return String((call![0] as any).values[0]);
  }

  it('does not persist a secret quoted into a vote REASON, in any bound parameter', async () => {
    setupDb([baseFinding({ id: 'f1', file_path: 'src/db.ts' })]);
    const leaky = `VERDICT: false_positive\nREASON: Not exploitable — the value comes from .env where DB_PASSWORD=${SECRET} is set at deploy time.`;
    agentTexts.push(leaky, leaky, leaky);

    const r = await runTriageStage('scan-1');
    expect(r.falsePositives).toBe(1);

    // The DB boundary itself: every SQL template AND every bound parameter of every
    // db.execute call this stage made. That covers `dismissed_reason` and the
    // `metadata` JSON together, without depending on which one carries the reason.
    const everythingSentToTheDb = JSON.stringify(dbExecute.mock.calls);
    expect(everythingSentToTheDb, 'the secret reached the findings table').not.toContain(SECRET);

    // Redacted, not discarded — the reviewer must still see why it was dismissed.
    const reason = dismissedReason();
    expect(reason).toContain('[REDACTED]');
    expect(reason).toContain('DB_PASSWORD');
    expect(reason).toContain('Not exploitable');
  });

  it('leaves an ordinary vote reason untouched', async () => {
    setupDb([baseFinding({ id: 'f1', file_path: 'src/db.ts' })]);
    const clean = 'VERDICT: false_positive\nREASON: The query uses a parameterized statement.';
    agentTexts.push(clean, clean, clean);

    await runTriageStage('scan-1');
    expect(dismissedReason()).toBe('[Auto] LLM triage: The query uses a parameterized statement.');
  });
});

describe('NFR-SB-O001: the models that answered the votes', () => {
  const vote = (resolvedModel?: string) => ({ finalText: 'VERDICT: true_positive\nREASON: r', iterations: 1, stopReason: 'end_turn', inputTokens: 1, outputTokens: 1, filesRead: [], ...(resolvedModel ? { resolvedModel } : {}) });

  it('are all named in the stage evidence, sorted', async () => {
    setupDb([baseFinding()]);
    runBoundedAgent.mockResolvedValueOnce(vote('served-b')).mockResolvedValueOnce(vote('served-a')).mockResolvedValueOnce(vote('served-b'));
    expect((await runTriageStage('scan-1')).coverage.evidence?.modelUsed).toBe('served-a, served-b');
  });

  it('none is named when the transport named none', async () => {
    setupDb([baseFinding()]);
    expect((await runTriageStage('scan-1')).coverage.evidence).toBeUndefined();
  });
});
