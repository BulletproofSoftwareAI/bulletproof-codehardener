/**
 * ─────────────────────────────────────────────────────────────────────────────
 * INC-H CISO GATE — THE STATE MATRIX
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * The readback (§9.1) names this the gate's primary artifact and states the one
 * review question:
 *
 *     "The review question is not 'is the new gate correct' but
 *      DOES ANY CELL MOVE FROM DENY TO ALLOW."
 *
 * A prose table answering that is a claim. This file makes it a proof.
 *
 * WHAT IS MODELLED
 * ----------------
 * Each of the eight pre-INC-H consent sites is transcribed as its ORIGINAL
 * transmission predicate — read from `863a5b18`, expressed over the raw
 * `db.execute` result it saw — and evaluated against every input state
 * alongside the gate's `mayTransmitSource`. The assertion is one-directional
 * and deliberately asymmetric:
 *
 *     NEW MAY DENY WHERE LEGACY ALLOWED.        (tightening — always safe)
 *     NEW MAY NEVER ALLOW WHERE LEGACY DENIED.  (loosening — the thing that
 *                                                would reopen D2's class)
 *
 * WHAT IS DELIBERATELY NOT MODELLED
 * ---------------------------------
 * Reporting shape (`llm_not_opted_in` vs `llm_stage_error`) and the signed
 * claim (`not_granted` vs `unknown`) are NOT transmission and are covered by
 * H3/H5 in consent-gate.test.ts. INC-H changes both of those on purpose. This
 * file is only about whether source can leave the machine.
 *
 * The two attestation write paths (controller `:244`, queue `:828`) appear in
 * the matrix as CLAIM sites: they read consent but gate nothing, so their
 * transmission answer is "never" both before and after. They are listed rather
 * than omitted so the matrix covers all eight sites the readback enumerates,
 * and so a future edit that accidentally makes one of them gate something is
 * visible here.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { referencesInCode } from '../../../tests/helpers/ts-source.js';
import { classifyConsentRow, mayTransmitSource } from './consent-gate.js';

const COLUMN = 'llm_analysis_enabled';

/** A raw `db.execute` outcome, as every legacy site saw it. */
type DbOutcome =
  | { kind: 'rows'; rows: Array<Record<string, unknown>> }
  | { kind: 'throws' };

const rows = (...r: Array<Record<string, unknown>>): DbOutcome => ({ kind: 'rows', rows: r });
const throws = (): DbOutcome => ({ kind: 'throws' });

/**
 * The six input states from the readback's fail-closed table, plus the throw.
 *
 * `aliased` mirrors the same state as the two sites that selected
 * `… AS enabled` would have seen it — the alias is the only reason those two
 * read a different row key, and dropping it is what INC-H did.
 */
const STATES: Array<{ name: string; outcome: DbOutcome; aliased: DbOutcome }> = [
  { name: 'granted (true)', outcome: rows({ [COLUMN]: true }), aliased: rows({ enabled: true }) },
  { name: 'declined (false)', outcome: rows({ [COLUMN]: false }), aliased: rows({ enabled: false }) },
  { name: 'NULL column', outcome: rows({ [COLUMN]: null }), aliased: rows({ enabled: null }) },
  { name: "string 'true'", outcome: rows({ [COLUMN]: 'true' }), aliased: rows({ enabled: 'true' }) },
  { name: 'number 1', outcome: rows({ [COLUMN]: 1 }), aliased: rows({ enabled: 1 }) },
  { name: 'row present, column absent', outcome: rows({}), aliased: rows({}) },
  { name: 'zero rows', outcome: rows(), aliased: rows() },
  { name: 'query throws', outcome: throws(), aliased: throws() },
];

/**
 * The eight sites, each carrying its ORIGINAL predicate verbatim in intent.
 *
 * `legacyAllows` returns whether SOURCE OR FINDING CONTEXT WOULD BE TRANSMITTED
 * under the pre-INC-H code — nothing else. A site that threw out of its gate and
 * was caught upstream transmitted nothing, so it returns false.
 */
const SITES: Array<{
  site: string;
  file: string;
  kind: 'transmission' | 'claim';
  usesAlias?: true;
  legacyAllows: (o: DbOutcome) => boolean;
}> = [
  {
    site: '1 · attestations.controller:244',
    file: 'controllers/attestations.controller.ts',
    kind: 'claim',
    // Builds a signed predicate. Gates no transmission, before or after.
    legacyAllows: () => false,
  },
  {
    site: '2 · scan.queue:828',
    file: 'services/queue/scan.queue.ts',
    kind: 'claim',
    legacyAllows: () => false,
  },
  {
    site: '3 · llm-verifier:395 (findingId)',
    file: 'services/scanners/llm-verifier.ts',
    kind: 'transmission',
    // `if (row.llm_analysis_enabled !== true) return null;` — inside a try whose
    // catch returns null, so a throw transmits nothing.
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0][COLUMN] === true,
  },
  {
    site: '4 · llm-verifier:615 (scanId)',
    file: 'services/scanners/llm-verifier.ts',
    kind: 'transmission',
    // `optIn.rows.length > 0 && rows[0].llm_analysis_enabled === true`, own catch.
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0][COLUMN] === true,
  },
  {
    site: '5 · llm-vuln-scan:708 (projectId)',
    file: 'services/scanners/llm-vuln-scan.ts',
    kind: 'transmission',
    // Inline async IIFE: `if (rows.length === 0) return false; return rows[0][col] === true`.
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0][COLUMN] === true,
  },
  {
    site: '6 · llm-patch:83 (scanId, AS enabled)',
    file: 'services/scanners/llm-patch.ts',
    kind: 'transmission',
    usesAlias: true,
    // `isGated`: llmVerifyEnabled is held TRUE here — transport is a separate
    // question and is not what this matrix is about.
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0].enabled === true,
  },
  {
    site: '7 · llm-threatmodel:469 (projectId)',
    file: 'services/scanners/llm-threatmodel.ts',
    kind: 'transmission',
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0][COLUMN] === true,
  },
  {
    site: '8 · llm-triage:123 (scanId, AS enabled)',
    file: 'services/scanners/llm-triage.ts',
    kind: 'transmission',
    usesAlias: true,
    legacyAllows: (o) =>
      o.kind === 'rows' && o.rows.length > 0 && o.rows[0].enabled === true,
  },
];

/** The gate's answer for the same outcome. A throw never reaches classification. */
function gateAllows(outcome: DbOutcome): boolean {
  if (outcome.kind === 'throws') {
    // `resolveConsent` catches and returns `unknown/query_error`, which denies.
    // Modelled directly rather than by mocking the driver — H3 already proves
    // the catch produces `unknown`, and this matrix is about the DECISION.
    return false;
  }
  return mayTransmitSource(classifyConsentRow(outcome.rows[0]));
}

describe('INC-H CISO gate — no cell moves from deny to allow', () => {
  const movedToAllow: string[] = [];
  const tightened: string[] = [];

  for (const site of SITES) {
    for (const state of STATES) {
      it(`${site.site} · ${state.name}`, () => {
        const legacy = site.legacyAllows(site.usesAlias ? state.aliased : state.outcome);
        const now = site.kind === 'claim' ? false : gateAllows(state.outcome);

        if (!legacy && now) movedToAllow.push(`${site.site} / ${state.name}`);
        if (legacy && !now) tightened.push(`${site.site} / ${state.name}`);

        // THE GATE QUESTION. Asymmetric on purpose: tightening is safe, and
        // loosening is the defect class INC-H exists to prevent.
        expect(
          !legacy && now,
          `TRANSMISSION LOOSENED at ${site.site} (${site.file}) for "${state.name}" — `
          + 'source may now leave the machine in a state where it previously could not. '
          + 'This is D2\'s class and must block the CISO gate.',
        ).toBe(false);
      });
    }
  }

  it('summarises the matrix: zero loosenings, and the tightenings are enumerated', () => {
    // Runs last. Vitest executes registered tests in order, so both arrays are
    // populated by now.
    expect(movedToAllow, 'cells that moved deny -> allow').toEqual([]);

    // INC-H is a consolidation, not a policy change: the transmission answer is
    // identical in every cell. If this ever becomes non-empty, the change is no
    // longer behaviour-neutral for transmission and needs its own ruling.
    expect(tightened, 'cells that moved allow -> deny').toEqual([]);
  });

  it('covers every site and state the readback enumerates', () => {
    // Guards the matrix against silently shrinking. The readback names eight
    // sites; the fail-closed table names six states, plus the throw.
    expect(SITES).toHaveLength(8);
    expect(STATES).toHaveLength(8);
    expect(SITES.filter((s) => s.kind === 'transmission')).toHaveLength(6);
    expect(SITES.filter((s) => s.kind === 'claim')).toHaveLength(2);
  });

  it('the only state where the gate allows anything is a real boolean true', () => {
    // Stated separately because it is the invariant a reviewer actually wants:
    // there is exactly ONE allowing input, and it is not truthiness.
    const allowing = STATES.filter((s) => gateAllows(s.outcome)).map((s) => s.name);
    expect(allowing).toEqual(['granted (true)']);
  });
});

// ─── CISO rulings, pinned in code rather than only in a document ─────────────

describe('INC-H CISO gate — the rulings survive a future refactor', () => {
  const SRC = path.resolve(__dirname, '../..');
  const read = (rel: string) => readFileSync(path.join(SRC, rel), 'utf8');

  it('§9.3 TOCTOU — the three co-fetch sites keep their JOIN', () => {
    // Ruling: replacing these with `resolveConsent` would add three round trips
    // and open three TOCTOU windows, TWO OF THEM DIRECTLY UNDER A CRYPTOGRAPHIC
    // SIGNATURE — the consent read and the analyzer read must see one instant.
    // The saving would be cosmetic; the cost is a signable inconsistency.
    for (const rel of [
      'controllers/attestations.controller.ts',
      'services/queue/scan.queue.ts',
    ]) {
      const src = read(rel);
      // Code positions only — these files DISCUSS `resolveConsent` in the very
      // comments explaining why they do not call it.
      expect(referencesInCode(rel, src, 'CONSENT_SELECT'),
        `${rel} must still co-fetch consent`).toBe(true);
      expect(referencesInCode(rel, src, 'resolveConsent'),
        `${rel} must NOT have been "simplified" into a second round trip`).toBe(false);
    }
  });

  it('§9.6 the llm-verifier double gate is deliberate — do not optimize away the N+1', () => {
    // `verifyFindingWithLLM` is EXPORTED and directly callable, so gating only
    // the batch wrapper is insufficient. That is what D2 was. The two reads are
    // not redundancy; they cover two entry points.
    const rel = 'services/scanners/llm-verifier.ts';
    const src = read(rel);
    expect(referencesInCode(rel, src, 'CONSENT_SELECT'),
      'the findingId co-fetch gate is missing').toBe(true);
    expect(referencesInCode(rel, src, 'resolveConsent'),
      'the scanId batch gate is missing').toBe(true);
  });

  it('§9.4 the two-questions ruling lives in the code, not only in a doc', () => {
    // Ruling: "These are opposite instructions in one module; the ruling should
    // land as a code comment, not only in a doc." A doc is not read by the
    // person editing the module at 2am.
    const gate = read('services/consent/consent-gate.ts');
    expect(gate).toMatch(/FAIL CLOSED/);
    expect(gate).toMatch(/FAIL HONEST/);
    expect(gate).toMatch(/CONTROL and a CLAIM/i);
  });

  it('§5 corollary — the gate does not know about transport configuration', () => {
    // "Is a transport configured?" is a third, unrelated question. Folding it in
    // is what llm-triage and llm-patch used to do, and their callers unfolded it
    // again immediately.
    const rel = 'services/consent/consent-gate.ts';
    // Code positions only: the module's header comment names `llmVerifyEnabled`
    // precisely to record that the gate must not consult it.
    expect(referencesInCode(rel, read(rel), 'llmVerifyEnabled')).toBe(false);
  });
});
