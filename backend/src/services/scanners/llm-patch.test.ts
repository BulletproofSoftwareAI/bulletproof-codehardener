import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';

const mockEnv = {
  ANTHROPIC_API_KEY: 'test-key' as string | undefined,
  // 0.2.2 (F1): a transport is used only when LLM_TRANSPORT names it; a key that is
  // merely present is not. This fixture models an operator who chose route A
  // whenever the key is configured, so every arm below keeps its meaning.
  get LLM_TRANSPORT(): string | undefined { return this.ANTHROPIC_API_KEY ? 'api-key' : undefined; },
  LLM_SCAN_MODEL: 'claude-sonnet-test',
  LLM_PATCH_MAX_FINDINGS: 5,
  LLM_SCAN_MAX_TOKENS_PER_AREA: 8000,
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

// A queued `{ error }` entry produces an ERRORED agent result (G-5: the generation
// that never produced an answer), anything else produces normal model output.
const agentTexts: Array<string | { error: string }> = [];
// The rest parameter exists so the `vi.mock` wrapper below can forward the real
// call arguments through to this double for assertion purposes; the double
// itself ignores them.
const runBoundedAgent = vi.fn(async (..._args: unknown[]) => {
  const next = agentTexts.length ? agentTexts.shift()! : '<patch_diff>NONE</patch_diff>';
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
      consume() { return true; }
      remaining() { return 1000; }
    },
  };
});

import { generateCandidatePatches, parsePatch, unescapeEntities } from './llm-patch.js';

function sqlText(q: { strings: TemplateStringsArray }): string {
  return q.strings.join(' ');
}

interface Insert { findingId: string; patchDiff: string; rationale: string; validationNotes: string }
let inserts: Insert[] = [];

function setupDb(candidates: any[]) {
  inserts = [];
  dbExecute.mockImplementation((q: { strings: TemplateStringsArray; values: unknown[] }) => {
    const t = sqlText(q);
    if (t.includes('llm_analysis_enabled')) {
      return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
    }
    if (t.includes('FROM findings') && t.includes('exploitability IN')) {
      return Promise.resolve({ rows: candidates });
    }
    if (t.includes('INSERT INTO candidate_patches')) {
      inserts.push({
        findingId: q.values[0] as string,
        patchDiff: q.values[2] as string,
        rationale: q.values[3] as string,
        validationNotes: q.values[4] as string,
      });
      return Promise.resolve({ rows: [] });
    }
    return Promise.resolve({ rows: [] });
  });
}

const finding = (over: Partial<any> = {}) => ({
  id: 'f1', scanner: 'llm-vuln-scan', severity: 'high', title: 'SQLi',
  description: 'sql injection', file_path: 'src/db.ts', line_number: 10,
  cwe_id: 'CWE-89', fix_description: null, ...over,
});

const DIFF = `<patch_diff>
--- a/src/db.ts
+++ b/src/db.ts
@@ -8,3 +8,3 @@
-  db.query("SELECT * FROM u WHERE id=" + id)
+  db.query("SELECT * FROM u WHERE id=?", [id])
</patch_diff>
<rationale>Parameterize the query to close the injection class.</rationale>
<validation_notes>builds: yes; exploit path closed: yes; tests: unaffected; bypass: none</validation_notes>`;

beforeEach(() => {
  vi.clearAllMocks();
  agentTexts.length = 0;
  budgetExhausted = false;
  mockEnv.ANTHROPIC_API_KEY = 'test-key';
  mockEnv.LLM_PATCH_MAX_FINDINGS = 5;
});

describe('parsePatch', () => {
  it('parses a diff with rationale and validation notes', () => {
    const p = parsePatch(DIFF);
    expect(p).not.toBeNull();
    expect(p!.patchDiff).toContain('SELECT * FROM u WHERE id=?');
    expect(p!.rationale).toContain('Parameterize');
    expect(p!.validationNotes).toContain('bypass: none');
  });

  it('returns null for <patch_diff>NONE', () => {
    expect(parsePatch('<patch_diff>NONE</patch_diff><rationale>n/a</rationale>')).toBeNull();
  });

  it('unescapes HTML entities in the diff', () => {
    const text = '<patch_diff>if (a &lt; b &amp;&amp; c &gt; d) {}</patch_diff><rationale>r</rationale><validation_notes>v</validation_notes>';
    const p = parsePatch(text);
    expect(p!.patchDiff).toBe('if (a < b && c > d) {}');
  });
});

describe('unescapeEntities', () => {
  it('decodes the supported entity set', () => {
    expect(unescapeEntities('&lt;a&gt; &amp; &quot;x&quot; &#39;y&#39;')).toBe('<a> & "x" \'y\'');
  });
});

describe('generateCandidatePatches', () => {
  it('inserts a row when the LLM returns a diff', async () => {
    setupDb([finding()]);
    agentTexts.push(DIFF);
    const n = await generateCandidatePatches('scan-1');
    expect(n.generated).toBe(1);
    expect(inserts).toHaveLength(1);
    expect(inserts[0].findingId).toBe('f1');
    expect(inserts[0].patchDiff).toContain('id=?');
  });

  it('inserts no row when the LLM returns NONE', async () => {
    setupDb([finding()]);
    agentTexts.push('<patch_diff>NONE</patch_diff><rationale>no safe fix</rationale>');
    const n = await generateCandidatePatches('scan-1');
    expect(n.generated).toBe(0);
    expect(inserts).toHaveLength(0);
  });

  it('caps generation at LLM_PATCH_MAX_FINDINGS', async () => {
    // 5 candidates already returned by the query (LIMIT enforced in SQL); simulate
    // the query returning exactly the cap and assert we patch all of them.
    const five = Array.from({ length: 5 }, (_, i) => finding({ id: `f${i}` }));
    setupDb(five);
    for (let i = 0; i < 5; i++) agentTexts.push(DIFF);
    const n = await generateCandidatePatches('scan-1');
    expect(n.generated).toBe(5);
    expect(mockEnv.LLM_PATCH_MAX_FINDINGS).toBe(5);
    // The candidate query bound the LIMIT param to the cap.
    const limitCall = dbExecute.mock.calls.find(
      (c: any[]) => sqlText(c[0]).includes('FROM findings') && sqlText(c[0]).includes('exploitability IN'),
    );
    expect((limitCall![0] as any).values).toContain(5);
  });

  it('no-ops when not opted in', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: false }] });
      return Promise.resolve({ rows: [] });
    });
    const n = await generateCandidatePatches('scan-1');
    expect(n.generated).toBe(0);
    // INC-D: this test previously asserted ONLY `generated === 0`, and survived the
    // change purely by under-asserting — asymmetric with llm-triage's equivalent,
    // which pinned the whole object. Pin the coverage record here too, so the two
    // stages are held to the same contract and a future silent-return regression in
    // either one is caught.
    expect(n.coverage).toMatchObject({
      scanner: 'llm-patch',
      success: true,
      skipped: true,
      skipReason: 'llm_not_opted_in',
    });
    expect(runBoundedAgent).not.toHaveBeenCalled();
  });
});

// ─── G-5 — MISSION LAW: an absent patch row must say WHY ──────────────────────
//
// Pre-fix behaviour (confirmed RED against the pre-fix module): `llm-patch.ts:238`
// was `if (agent.stopReason === 'error') continue;`. The finding then had no
// candidate_patches row — byte-for-byte the same observable state as a model that
// read the code and answered `<patch_diff>NONE`, i.e. "no fix was needed". The stage
// returned a bare count, so nothing downstream could tell "we have no patch because
// none is needed" from "we have no patch because generation broke".
describe('G-5 — llm-patch failures are explicit skips, not absent rows', () => {
  const failedAgent = (msg = 'bridge timeout') => ({ error: msg });

  it('distinguishes a FAILED generation from a deliberate <patch_diff>NONE', async () => {
    setupDb([finding({ id: 'ok' }), finding({ id: 'none' }), finding({ id: 'boom' })]);
    agentTexts.push(DIFF, '<patch_diff>NONE</patch_diff><rationale>no safe fix</rationale>', failedAgent());

    const r = await generateCandidatePatches('scan-1');

    // All three produced "no new row" for two of the findings PRE-FIX, and the return
    // value was the single number 1 for all of it.
    expect(r.generated).toBe(1);
    expect(r.noPatchProposed).toBe(1);
    expect(r.failed).toBe(1);
    expect(r.failures).toEqual([{ findingId: 'boom', reason: 'bridge timeout' }]);
    expect(inserts.map((i) => i.findingId)).toEqual(['ok']);
  });

  it('reaches the scan result as a loud skip naming the finding', async () => {
    setupDb([finding({ id: 'boom' })]);
    agentTexts.push(failedAgent('claude bridge exited 1'));

    const r = await generateCandidatePatches('scan-1');

    // PRE-FIX: `coverage` did not exist; the only trace was a logger.warn that never
    // fired for this path at all (the bare `continue` did not even log).
    expect(r.coverage.scanner).toBe('llm-patch');
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_patch_generation_failed');
    expect(r.coverage.skipHint).toContain('1 patch generation(s) FAILED');
    expect(r.coverage.skipHint).toContain('boom');
    expect(r.coverage.skipHint).toContain('NOT because no fix was needed');
  });

  it('counts output with no parseable <patch_diff> block as a failure, not as NONE', async () => {
    setupDb([finding({ id: 'garbage' })]);
    agentTexts.push('I am sorry, I cannot help with that.');

    const r = await generateCandidatePatches('scan-1');

    expect(r.noPatchProposed).toBe(0);
    expect(r.failed).toBe(1);
    expect(r.failures[0].findingId).toBe('garbage');
    expect(r.coverage.skipReason).toBe('llm_patch_generation_failed');
  });

  it('a clean run reports NO skip (the signal must not cry wolf)', async () => {
    setupDb([finding({ id: 'a' }), finding({ id: 'b' })]);
    agentTexts.push(DIFF, '<patch_diff>NONE</patch_diff><rationale>no safe fix</rationale>');

    const r = await generateCandidatePatches('scan-1');

    expect(r.failed).toBe(0);
    expect(r.coverage.skipped).toBe(false);
    expect(r.coverage.skipReason).toBeUndefined();
  });

  it('counts candidates never attempted when the shared budget is exhausted', async () => {
    budgetExhausted = true;
    setupDb([finding({ id: 'a' }), finding({ id: 'b' }), finding({ id: 'c' })]);

    const r = await generateCandidatePatches('scan-1');

    expect(runBoundedAgent).not.toHaveBeenCalled();
    // PRE-FIX: a bare `break` and a return of 0 — indistinguishable from "no
    // candidates" and from "the model wanted no patches".
    expect(r.unattempted).toBe(3);
    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.skipReason).toBe('llm_budget_exhausted');
    expect(r.coverage.skipHint).toContain('3 finding(s) were never attempted');
  });

  it('a stage-level throw is reported as an explicit llm_stage_error skip', async () => {
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
      throw new Error('connection terminated');
    });

    const r = await generateCandidatePatches('scan-1');

    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.success).toBe(false);
    expect(r.coverage.skipReason).toBe('llm_stage_error');
    expect(r.coverage.error).toContain('connection terminated');
  });

  it('a MISSING API KEY is a clean no_llm_api_key skip, not a stage error', async () => {
    // Matches llm-vuln-scan / llm-threatmodel, which already report this
    // condition as a config skip rather than a crash.
    dbExecute.mockImplementation((q: { strings: TemplateStringsArray }) => {
      if (sqlText(q).includes('llm_analysis_enabled')) return Promise.resolve({ rows: [{ llm_analysis_enabled: true }] });
      const err = new Error('ANTHROPIC_API_KEY not configured');
      err.name = 'NoApiKeyError';
      throw err;
    });

    const r = await generateCandidatePatches('scan-1');

    expect(r.coverage.skipped).toBe(true);
    expect(r.coverage.success).toBe(true);
    expect(r.coverage.skipReason).toBe('no_llm_api_key');
    expect(r.coverage.skipHint).toBeTruthy();
    expect(r.coverage.error).toBeUndefined();
  });
});

describe('llm-patch never writes to disk (R4)', () => {
  it('the module source imports no fs write API', () => {
    const src = readFileSync(path.join(__dirname, 'llm-patch.ts'), 'utf8');
    // No fs import at all, and no write/apply syscalls anywhere in the module.
    expect(src).not.toMatch(/from 'node:fs'/);
    expect(src).not.toMatch(/writeFile|appendFile|writeFileSync|createWriteStream|fs\.write/);
  });
});

// ─── REQ-SB-SEC-046 / control C-35 — CISO finding I-02 ────────────────────────
//
// A candidate patch diff is the single most likely carrier of a secret on the output
// path: it is literally source lines the model copied out of the target, and a fix for
// "hardcoded credential" will quote the credential on its `-` line. All three fields
// are persisted to `candidate_patches` and rendered into reports (with the unverified
// disclaimer), so redaction has to happen at the parse boundary.
//
// SYNTHETIC secret (CISO §A.1 probe value). No real credential.
describe('REQ-SB-SEC-046 / I-02 — candidate patch fields are redacted before persistence', () => {
  const SECRET = 'SuperSecret123!';

  it('redacts the secret in patchDiff, rationale and validationNotes', () => {
    const text = `<patch_diff>
--- a/.env
+++ b/.env
@@ -1,2 +1,2 @@
-DB_PASSWORD=${SECRET}
+DB_PASSWORD=\${DB_PASSWORD}
</patch_diff>
<rationale>
The committed value DB_PASSWORD=${SECRET} must move to a secret manager.
</rationale>
<validation_notes>
Builds; the exploit path (reading DB_PASSWORD=${SECRET} from the repo) is closed.
</validation_notes>`;

    const patch = parsePatch(text);
    expect(patch).not.toBeNull();
    expect(JSON.stringify(patch), 'the secret survived into the candidate patch').not.toContain(SECRET);
    expect(patch!.patchDiff).not.toContain(SECRET);
    expect(patch!.rationale).not.toContain(SECRET);
    expect(patch!.validationNotes).not.toContain(SECRET);

    // The diff must remain a readable, reviewable diff.
    expect(patch!.patchDiff).toContain('--- a/.env');
    expect(patch!.patchDiff).toContain('-DB_PASSWORD=[REDACTED]');
    // TODO/INC1-07-round2-remediation.md §7 / REQ-SB-SEC-050 — UPDATED ASSERTION.
    // The old assertion was `toContain('+DB_PASSWORD=${DB_PASSWORD}')`. It encoded the
    // OLD behaviour, in which NON_CREDENTIAL_VALUE echoed an interpolation verbatim —
    // the smuggling channel §7.1 deletes. The new assertion encodes the SPECIFIED
    // behaviour of §7.4: because the referenced name normalizes EQUAL to the
    // assignment's own key, the signal echoes the name, so the proposed fix stays
    // legible while carrying nothing not already visible in the key. Not a weakening:
    // the value can no longer carry attacker-chosen content. (Beyond §16.2's tabulated
    // list — reported to the conductor.)
    expect(patch!.patchDiff).toContain('+DB_PASSWORD=[ENV_REF:DB_PASSWORD]'); // the FIX stays legible
    expect(patch!.rationale).toContain('secret manager');
  });

  it('redacts a secret hidden behind HTML entities, because unescaping happens first', () => {
    // Note what this asserts and what it does not: redaction is key- and shape-driven
    // (best-effort defence in depth, per §11 R3), so the secret has to be attached to a
    // secret-ish key — here `dbPassword`. A literal assigned to an innocuously-named
    // variable is not recognizable and is NOT claimed to be covered.
    const patch = parsePatch(
      `<patch_diff>-  const dbPassword = &quot;${SECRET}&quot;;\n+  const dbPassword = process.env.DB_PASSWORD;</patch_diff>` +
      `<rationale>password = &quot;${SECRET}&quot; was inline.</rationale>` +
      `<validation_notes>ok</validation_notes>`,
    );
    expect(patch).not.toBeNull();
    expect(JSON.stringify(patch)).not.toContain(SECRET);
    // TODO/INC1-07-round2-remediation.md §7 / REQ-SB-SEC-050 — UPDATED ASSERTION.
    // The old assertion was `toContain('process.env.DB_PASSWORD')`. It encoded the OLD
    // behaviour, in which NON_CREDENTIAL_VALUE's `(?:process\.env|…)\.[A-Za-z0-9_]{1,64}`
    // alternative echoed the value verbatim — the alternative whose literal prefix alone
    // sufficed to smuggle `process.env.NOT_REALLY_AN_ENV_REF` (measured). The new
    // assertion encodes §7.4's specified signal. The name is NOT echoed here because
    // §7.4's `normalize` (upper-case, `[-.]`→`_`) does not bridge camelCase to
    // SNAKE_CASE, so `dbPassword` → `DBPASSWORD` ≠ `DB_PASSWORD` → bare `[ENV_REF]`.
    // Not a weakening: the value can no longer carry attacker-chosen content. (Beyond
    // §16.2's tabulated list — reported to the conductor.)
    expect(patch!.patchDiff).toContain('const dbPassword = [ENV_REF];');
  });

  it('leaves an ordinary patch byte-identical', () => {
    const diff = '--- a/src/db.ts\n+++ b/src/db.ts\n@@ -1 +1 @@\n-query(raw)\n+query(sql, [id])';
    const patch = parsePatch(`<patch_diff>${diff}</patch_diff><rationale>Parameterize.</rationale><validation_notes>Tests pass.</validation_notes>`);
    expect(patch!.patchDiff).toBe(diff);
    expect(patch!.rationale).toBe('Parameterize.');
    expect(patch!.validationNotes).toBe('Tests pass.');
  });
});

describe('NFR-SB-O001: the models that wrote the patches', () => {
  const answer = (resolvedModel: string) => ({ finalText: DIFF, iterations: 1, stopReason: 'end_turn', inputTokens: 1, outputTokens: 1, filesRead: [], resolvedModel });

  it('are all named in the stage evidence, sorted', async () => {
    setupDb([finding(), finding({ id: 'f2' })]);
    runBoundedAgent.mockResolvedValueOnce(answer('served-b')).mockResolvedValueOnce(answer('served-a'));
    expect((await generateCandidatePatches('scan-1')).coverage.evidence?.modelUsed).toBe('served-a, served-b');
  });

  it('none is named when the transport named none', async () => {
    setupDb([finding()]);
    agentTexts.push(DIFF);
    expect((await generateCandidatePatches('scan-1')).coverage.evidence).toBeUndefined();
  });
});
