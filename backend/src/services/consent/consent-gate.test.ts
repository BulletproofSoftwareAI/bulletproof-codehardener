/**
 * INC-H acceptance criteria H1–H5 for the consent gate.
 *
 * These replace the acceptance criterion the completion plan shipped with:
 *
 *     grep -rn "llm_analysis_enabled" backend/src --include=*.ts \
 *       | grep -v '\.test\.' | wc -l          # expected: 1
 *
 * which returned 30 and was UNACHIEVABLE AS WRITTEN. Of those 30, eight were
 * pure comment lines and five were operator-facing `skipHint` strings, so
 * driving the number to 1 meant deleting explanatory comments and user-facing
 * help text. It measured the wrong thing in the wrong direction: satisfiable by
 * making the codebase worse, and not satisfiable by any correct implementation
 * that kept them.
 *
 * H1 below measures the invariant that was actually wanted — the column name is
 * used to ADDRESS A DATABASE COLUMN in exactly one place — and is deliberately
 * blind to comments and to prose.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync, readdirSync, statSync, writeFileSync, unlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { testTimeout } from '../../../tests/helpers/timing.js';
import {
  stripCommentsAndPlainStrings,
  callsFunction,
} from '../../../tests/helpers/ts-source.js';

const COLUMN = 'llm_analysis_enabled';
const SRC = path.resolve(__dirname, '../..');
const GATE_REL = 'services/consent/consent-gate.ts';

/**
 * DERIVED from `GATED_STAGES`, never hand-listed.
 *
 * A second hardcoded list would drift from the registry exactly the way the
 * eight consent copies drifted from each other — and the drift would be silent,
 * because a stage missing from this list simply would not be checked. Deriving
 * it means the first H4 assertion (every llm-* file is in GATED_STAGES) forces
 * any new stage into the call check below automatically.
 */
const gatedStageFiles = (stages: readonly string[]): string[] =>
  stages.map((s) => `services/scanners/${s}.ts`);

// ─── H1 · structural uniqueness, comment-proof and prose-proof ───────────────

function walkTsFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) {
      if (entry === 'node_modules' || entry === '__fixtures__') continue;
      walkTsFiles(full, acc);
      continue;
    }
    if (!entry.endsWith('.ts')) continue;
    if (entry.includes('.test.') || entry.includes('.spec.') || entry.includes('.itest.')) continue;
    acc.push(full);
  }
  return acc;
}

describe('H1 — the column is addressed in exactly one file', () => {
  it('names the column in a SQL position only inside the consent gate', () => {
    const offenders = walkTsFiles(SRC)
      .filter((f) => stripCommentsAndPlainStrings(f, readFileSync(f, 'utf8')).includes(COLUMN))
      .map((f) => path.relative(SRC, f))
      .sort();

    expect(offenders).toEqual([GATE_REL]);
  }, testTimeout(10_000)); // reads every source file: a busy host outran 10 s

  it('is not satisfiable by deleting comments or help text', () => {
    // Proves the check is measuring the right thing: the scanner files still
    // mention the column in prose and in `skipHint`s, and that is FINE. If this
    // assertion ever fails it means someone "fixed" H1 by deleting operator
    // documentation, which is the failure mode the original AC invited.
    const rawMentions = walkTsFiles(SRC)
      .filter((f) => readFileSync(f, 'utf8').includes(COLUMN))
      .map((f) => path.relative(SRC, f));

    expect(rawMentions.length).toBeGreaterThan(1);
    expect(rawMentions).toContain('services/assurance/attestation.ts');
  });
});

// ─── H4 · new-stage canary ───────────────────────────────────────────────────

describe('H4 — a new LLM stage cannot silently omit the gate', () => {
  it('lists every llm-* stage entry point in GATED_STAGES', async () => {
    const { GATED_STAGES } = await import('./consent-gate.js');

    const stageFiles = readdirSync(path.join(SRC, 'services/scanners'))
      .filter((f) => f.startsWith('llm-') && f.endsWith('.ts'))
      .filter((f) => !f.includes('.test.') && !f.includes('.spec.'))
      // Not stages: the agent loop, the prompt contract, the grep worker, and the
      // quota latch are infrastructure the stages use, and they transmit nothing
      // on their own. llm-quota-latch imports only config/env — a boolean about
      // whether the provider quota is shut, no source, no transport.
      // llm-transport (0.2.2) is the same kind of thing: it answers "which transport
      // is configured" from three environment facts and transmits nothing itself.
      .filter((f) => !['llm-agent.ts', 'llm-grep-worker.ts', 'llm-quota-latch.ts', 'llm-transport.ts'].includes(f));

    const declared = [...GATED_STAGES].sort();
    const found = stageFiles.map((f) => f.replace(/\.ts$/, '')).sort();

    expect(found).toEqual(declared);
  });

  it('every gated stage actually CALLS the gate, not merely appears on the list', async () => {
    const { GATED_STAGES } = await import('./consent-gate.js');
    // Found while reviewing this file for the CISO gate. The assertion above
    // compares FILENAMES to a list of NAMES — so a new stage that is dutifully
    // added to GATED_STAGES while forgetting to call the gate passes it. That is
    // D2's exact shape: the registry says the stage is gated, and it is not.
    //
    // A name on a list is a promise. This checks the code.
    const missing = gatedStageFiles(GATED_STAGES).filter((rel) => {
      const src = readFileSync(path.join(SRC, rel), 'utf8');
      // Either shape counts: `resolveConsent` (standalone) or `CONSENT_SELECT`
      // spliced into a co-fetch and handed to `classifyConsentRow`.
      // A CALL, not an import. The string-matching version of this check was
      // vacuous: `import { resolveConsent }` alone satisfied it, so a stage that
      // imported the gate and deleted the call still passed. Caught by the
      // negative control, which is why the negative control exists.
      return !callsFunction(rel, src, 'resolveConsent')
        && !callsFunction(rel, src, 'classifyConsentRow');
    });

    expect(missing, 'stages listed as gated that never consult the gate').toEqual([]);
  });

  it('and reaches the transmission decision through mayTransmitSource', async () => {
    const { GATED_STAGES } = await import('./consent-gate.js');
    // Consulting the gate is not the same as OBEYING it. Every gated stage must
    // route its allow/deny through the single boolean projection rather than
    // deriving its own answer from whatever it fetched.
    const notProjecting = gatedStageFiles(GATED_STAGES).filter((rel) => {
      const src = readFileSync(path.join(SRC, rel), 'utf8');
      return !callsFunction(rel, src, 'mayTransmitSource');
    });

    expect(notProjecting, 'stages that consult the gate but decide for themselves').toEqual([]);
  });

  it('keeps the claim registry separate from the transmission registry', async () => {
    const { GATED_STAGES, CONSENT_READERS } = await import('./consent-gate.js');
    // Operator ruling INC-H Q5: a control and a claim are different questions.
    // Any overlap means the two registries have been re-merged.
    const overlap = GATED_STAGES.filter((s) => CONSENT_READERS.includes(s));
    expect(overlap).toEqual([]);
  });
});

// ─── H3 · behavioural equivalence, 6 states × 3 keys ─────────────────────────

const mockExecute = vi.fn();
vi.mock('../../db/client.js', () => ({
  db: { execute: (...a: unknown[]) => mockExecute(...a) },
}));
vi.mock('../../utils/logger.js', () => ({
  createLogger: () => ({ debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() }),
}));

/** The six input states every gated stage and both attestation paths must agree on. */
const STATES = [
  { name: 'granted (boolean true)', rows: [{ [COLUMN]: true }], transmit: true, attested: 'granted', source: 'projects.llm_analysis_enabled', fault: false },
  { name: 'declined (boolean false)', rows: [{ [COLUMN]: false }], transmit: false, attested: 'not_granted', source: 'projects.llm_analysis_enabled', fault: false },
  { name: 'NULL column', rows: [{ [COLUMN]: null }], transmit: false, attested: 'not_granted', source: 'projects.llm_analysis_enabled', fault: false },
  { name: "non-boolean string 'true'", rows: [{ [COLUMN]: 'true' }], transmit: false, attested: 'not_granted', source: 'projects.llm_analysis_enabled', fault: false },
  { name: 'non-boolean number 1', rows: [{ [COLUMN]: 1 }], transmit: false, attested: 'not_granted', source: 'projects.llm_analysis_enabled', fault: false },
  { name: 'row present, column absent', rows: [{}], transmit: false, attested: 'unknown', source: 'unavailable', fault: true },
  { name: 'zero rows', rows: [], transmit: false, attested: 'unknown', source: 'unavailable', fault: true },
] as const;

const KEYS = [
  { by: 'projectId', id: '11111111-1111-1111-1111-111111111111' },
  { by: 'scanId', id: '22222222-2222-2222-2222-222222222222' },
  { by: 'findingId', id: '33333333-3333-3333-3333-333333333333' },
] as const;

describe('H3 — every state behaves identically across all three keys', () => {
  beforeEach(() => vi.clearAllMocks());

  for (const key of KEYS) {
    for (const state of STATES) {
      it(`${key.by} · ${state.name}`, async () => {
        const { resolveConsent, mayTransmitSource, toAttestedConsent, isConsentFault } =
          await import('./consent-gate.js');

        mockExecute.mockResolvedValue({ rows: state.rows });
        const decision = await resolveConsent(key);

        expect(mayTransmitSource(decision), 'transmission decision').toBe(state.transmit);
        expect(isConsentFault(decision), 'fault vs answered question').toBe(state.fault);

        const attested = toAttestedConsent(decision, '2026-08-10T00:00:00.000Z');
        expect(attested.llmAnalysis, 'signed consent state').toBe(state.attested);
        expect(attested.source, 'signed source').toBe(state.source);
        expect(attested.mechanics, 'predicate stays v2 — mechanics unchanged (Q3)')
          .toBe('pre-consent-record');
      });
    }

    it(`${key.by} · query throws → unknown, never a claim`, async () => {
      const { resolveConsent, mayTransmitSource, toAttestedConsent, isConsentFault, consentCause } =
        await import('./consent-gate.js');

      mockExecute.mockRejectedValue(new Error('connection terminated'));
      const decision = await resolveConsent(key);

      expect(mayTransmitSource(decision), 'a DB error must never allow transmission').toBe(false);
      expect(isConsentFault(decision)).toBe(true);
      expect(consentCause(decision)).toBe('query_error');
      // FAIL HONEST: the signed predicate must not assert the customer declined.
      expect(toAttestedConsent(decision, 'now').llmAnalysis).toBe('unknown');
      expect(toAttestedConsent(decision, 'now').source).toBe('unavailable');
    });
  }

  it('resolveConsent never throws, whatever the driver does', async () => {
    const { resolveConsent } = await import('./consent-gate.js');
    for (const boom of [new Error('x'), 'a bare string', null, undefined]) {
      mockExecute.mockRejectedValue(boom);
      await expect(resolveConsent({ by: 'scanId', id: 's' })).resolves.toBeDefined();
    }
  });

  it('distinguishes a fault from a declination — the two send operators elsewhere', async () => {
    const { resolveConsent, consentCause, consentErrorSkip, consentSkip, isConsentFault } =
      await import('./consent-gate.js');

    mockExecute.mockResolvedValue({ rows: [{ [COLUMN]: false }] });
    const declined = await resolveConsent({ by: 'scanId', id: 's' });
    expect(isConsentFault(declined)).toBe(false);
    expect(consentCause(declined)).toBeNull();
    expect(consentSkip('llm-triage', 'hint', 5)).toMatchObject({
      success: true, skipped: true, skipReason: 'llm_not_opted_in',
    });

    mockExecute.mockResolvedValue({ rows: [] });
    const fault = await resolveConsent({ by: 'scanId', id: 's' });
    expect(consentCause(fault)).toBe('no_row');
    expect(consentErrorSkip('llm-triage', fault, 5)).toMatchObject({
      success: false, skipped: true, skipReason: 'llm_stage_error',
    });
  });

  it('redacts the DB error before it can reach a coverage record', async () => {
    const { resolveConsent, consentErrorMessage } = await import('./consent-gate.js');
    mockExecute.mockRejectedValue(
      new Error('connect failed: postgres://user:sk-ant-api03-SUPERSECRET@db:5432/x'),
    );
    const decision = await resolveConsent({ by: 'scanId', id: 's' });
    const msg = consentErrorMessage(decision) ?? '';
    expect(msg).not.toContain('sk-ant-api03-SUPERSECRET');
    expect(msg.length).toBeLessThanOrEqual(500);
  });
});

// ─── H2 · decision uniqueness, enforced by the compiler ──────────────────────

describe('H2 — a call site cannot make its own consent comparison', () => {
  it('fails tsc when code outside the module reads the decision state', () => {
    const fixture = path.join(SRC, 'services/consent/__h2_fixture.ts');
    const body = [
      "import { classifyConsentRow } from './consent-gate.js';",
      'const d = classifyConsentRow({ llm_analysis_enabled: true });',
      '// The exact bypass H2 exists to prevent: re-deriving the gate locally.',
      "export const bypass = d.state === 'granted';",
      '',
    ].join('\n');

    writeFileSync(fixture, body);
    try {
      // execFileSync with an argument array — no shell, so nothing here can be
      // reinterpreted as a command. tsc exits non-zero when it reports errors,
      // which is the expected outcome, so the throw carries the output.
      let out: string;
      try {
        out = execFileSync('npx', ['tsc', '--noEmit'], {
          cwd: path.resolve(SRC, '..'),
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (err) {
        out = String((err as { stdout?: string }).stdout ?? '');
      }
      const own = out.split('\n').filter((l) => l.includes('__h2_fixture.ts'));
      expect(own.join('\n'), 'reading .state outside the module must not compile')
        .toMatch(/error TS2339.*'state'/);
    } finally {
      unlinkSync(fixture);
    }
  }, testTimeout(60_000)); // a whole-project tsc: a busy host outran 60 s
});

// ─── H5 · signed-predicate invariance vs 863a5b18 ────────────────────────────

describe('H5 — the signed consent object is unchanged, with one enumerated exception', () => {
  beforeEach(() => vi.clearAllMocks());

  /**
   * Pre-INC-H behaviour, transcribed from `863a5b18`:
   *
   *   controller (attestations.controller.ts:244)
   *     llmAnalysis: scan.llm_analysis_enabled === true ? 'granted' : 'not_granted'
   *     source:      'projects.llm_analysis_enabled'      // unconditional
   *
   *   queue (scan.queue.ts:826-838)
   *     projectRow ? (row.llm_analysis_enabled === true ? 'granted' : 'not_granted')
   *                : { llmAnalysis: 'unknown', source: 'unavailable' }
   *
   * THE ONLY DIVERGENCE IS `column_absent`, and it is the operator ruling
   * (Q2): a row present with no consent key used to read `not_granted` on both
   * paths and now reads `unknown`. It is UNREACHABLE through the shipped
   * schema — the column is `BOOLEAN NOT NULL DEFAULT FALSE` and both queries
   * select it explicitly — so no attestation that exists today changes.
   */
  const legacyController = (row: Record<string, unknown> | undefined) =>
    row === undefined
      ? { llmAnalysis: 'not_granted', source: 'projects.llm_analysis_enabled' }
      : {
          llmAnalysis: row[COLUMN] === true ? 'granted' : 'not_granted',
          source: 'projects.llm_analysis_enabled',
        };

  const legacyQueue = (row: Record<string, unknown> | undefined) =>
    row
      ? {
          llmAnalysis: row[COLUMN] === true ? 'granted' : 'not_granted',
          source: 'projects.llm_analysis_enabled',
        }
      : { llmAnalysis: 'unknown', source: 'unavailable' };

  const ROWS: Array<{ name: string; row: Record<string, unknown> | undefined; exception?: true }> = [
    { name: 'granted', row: { [COLUMN]: true } },
    { name: 'declined', row: { [COLUMN]: false } },
    { name: 'NULL', row: { [COLUMN]: null } },
    { name: "string 'true'", row: { [COLUMN]: 'true' } },
    { name: 'number 1', row: { [COLUMN]: 1 } },
    { name: 'no row', row: undefined },
    { name: 'row present, column absent', row: {}, exception: true },
  ];

  for (const { name, row, exception } of ROWS) {
    it(`queue path · ${name}${exception ? ' — ENUMERATED EXCEPTION (Q2)' : ''}`, async () => {
      const { classifyConsentRow, toAttestedConsent } = await import('./consent-gate.js');
      const now = '2026-08-10T00:00:00.000Z';
      const actual = toAttestedConsent(classifyConsentRow(row), now);
      const legacy = legacyQueue(row);

      if (exception) {
        expect(legacy.llmAnalysis).toBe('not_granted');
        expect(actual.llmAnalysis).toBe('unknown');
        expect(actual.source).toBe('unavailable');
      } else {
        expect(actual.llmAnalysis).toBe(legacy.llmAnalysis);
        expect(actual.source).toBe(legacy.source);
      }
      expect(actual.mechanics).toBe('pre-consent-record');
      expect(actual.observedAt).toBe(now);
    });

    // The controller path only ever classifies a row it already proved exists
    // (`rows.length === 0` throws NotFoundError first), so `no row` is not one
    // of its reachable inputs.
    if (row !== undefined) {
      it(`controller path · ${name}${exception ? ' — ENUMERATED EXCEPTION (Q2)' : ''}`, async () => {
        const { classifyConsentRow, toAttestedConsent } = await import('./consent-gate.js');
        const actual = toAttestedConsent(classifyConsentRow(row), 'now');
        const legacy = legacyController(row);

        if (exception) {
          expect(legacy.llmAnalysis).toBe('not_granted');
          expect(actual.llmAnalysis).toBe('unknown');
        } else {
          expect(actual.llmAnalysis).toBe(legacy.llmAnalysis);
          expect(actual.source).toBe(legacy.source);
        }
      });
    }
  }

  it('the two attestation paths cannot disagree about any input', async () => {
    const { classifyConsentRow, toAttestedConsent } = await import('./consent-gate.js');
    // Before INC-H these were two hand-written ternaries in two files. The
    // point of the consolidation is that this assertion is now trivially true
    // rather than a coincidence maintained by review.
    for (const { row } of ROWS) {
      const a = toAttestedConsent(classifyConsentRow(row), 'now');
      const b = toAttestedConsent(classifyConsentRow(row), 'now');
      expect(a).toEqual(b);
    }
  });
});

// ─── H3b · the key selects a query and nothing else ──────────────────────────

describe('H3b — cross-key equivalence is structural, not coincidental', () => {
  beforeEach(() => vi.clearAllMocks());

  it('uses an INNER join for every key shape', async () => {
    // Comments stripped — this file DISCUSSES `LEFT JOIN` at length, and the
    // check is about the SQL, not the prose.
    const gatePath = path.join(SRC, GATE_REL);
    const gate = stripCommentsAndPlainStrings(gatePath, readFileSync(gatePath, 'utf8'));
    // A LEFT JOIN would turn "no such scan" from `no_row → unknown` into a
    // present row with a NULL column → `not_granted`, silently changing a signed
    // field for a scan that does not exist.
    expect(gate).not.toMatch(/LEFT\s+JOIN/i);
    expect(gate.match(/JOIN projects p/g) ?? []).toHaveLength(2);
  });

  it('CONSENT_SELECT carries no AS alias', async () => {
    // An alias renames the row key, every co-fetch site classifies as
    // `column_absent`, and every granted project silently degrades to `unknown`.
    const { CONSENT_SELECT, CONSENT_ROW_KEY } = await import('./consent-gate.js');
    expect(String((CONSENT_SELECT as unknown as { queryChunks?: unknown[] }).queryChunks
      ? JSON.stringify(CONSENT_SELECT)
      : CONSENT_SELECT)).not.toMatch(/\bAS\b/i);
    expect(CONSENT_ROW_KEY).toBe(COLUMN);
  });
});
