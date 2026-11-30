/**
 * INC-D — THE CLASSIFICATION-TABLE COMPLETENESS GATE.
 *
 * ── Why this file exists ─────────────────────────────────────────────────────
 * `skipReason` is a CLOSED union in types/index.ts, so `tsc` catches a scanner
 * that invents a reason. It does NOT catch the other half of the contract.
 *
 * `NOT_APPLICABLE_REASONS` and `GAP_REASONS` in quality-score.ts are
 * `Set<string>`, not `Set<ScannerResult['skipReason']>`. To the compiler they
 * hold arbitrary strings, so a member added to the union and forgotten in both
 * tables type-checks cleanly. The INC-D readback flagged this as an unclosed
 * hole and the operator asked for it closed for EVERY future increment, not
 * just this one.
 *
 * What the hole costs, concretely, in BOTH directions:
 *
 *   - Forgotten from GAP_REASONS: `classifyCoverage` fails closed, so the score
 *     still degrades — but the gap is labelled `ambiguous` instead of `gap`, and
 *     the operator-facing explanation says "fail-closed" rather than naming the
 *     real reason. A muddled signal, not a wrong one.
 *
 *   - Forgotten from NOT_APPLICABLE_REASONS: fail-closed turns a legitimate
 *     non-applicability into a PENALTY. `no_verifiable_findings` is the live
 *     example — omit it and every spotless repo is capped at 899 forever for
 *     having no findings to verify, which is precisely the "trains people to
 *     ignore the score" failure mode the classification table exists to prevent.
 *
 * ── Mechanism, and its one honest limitation ─────────────────────────────────
 * TypeScript union members do not exist at runtime, so the union is read from
 * the DECLARATION TEXT of types/index.ts and cross-checked against the two
 * EXPORTED sets. Reading source as text is the weaker half of the pattern used
 * by inc1-negative-control.test.ts; it is the right tool here because the
 * subject genuinely IS a compile-time declaration. The assertions on the sets
 * themselves are real runtime assertions against the real exported values.
 *
 * No git, no network, no history. Runs on a depth-1 CI clone.
 */
import { describe, it, expect } from 'vitest';
import { GAP_REASONS, NOT_APPLICABLE_REASONS } from './quality-score.js';

// INC-F moved this parser to `backend/tests/helpers/skip-reason-union.ts`
// VERBATIM, so that the new cross-surface parity gate reads the union with the
// same code rather than a second, subtly different regex. The two bugs the
// parser already survived — comments-before-bounds, and `[a-z0-9_]` rather than
// `[a-z_]` — are documented at its new home. Behaviour here is unchanged.
import { skipReasonUnionMembers } from '../../../tests/helpers/skip-reason-union.js';

describe('INC-D — every skipReason is classified in exactly one table', () => {
  const members = skipReasonUnionMembers();

  it('the union parser actually found the union (non-vacuity guard)', () => {
    // Without this, a refactor that breaks the parser would make every assertion
    // below iterate an empty array and pass. Anchored on three long-standing
    // members from different eras of the vocabulary so a single rename cannot
    // silently defeat it.
    expect(members.length).toBeGreaterThanOrEqual(35);
    expect(members).toContain('no_target_url');
    expect(members).toContain('llm_stage_error');
    expect(members).toContain('file_inventory_truncated');
  });

  it('no skipReason is missing from BOTH classification tables', () => {
    const unclassified = members.filter(
      (m) => !GAP_REASONS.has(m) && !NOT_APPLICABLE_REASONS.has(m),
    );
    expect(
      unclassified,
      'These skipReason members are in the union but in neither GAP_REASONS nor '
      + 'NOT_APPLICABLE_REASONS. tsc cannot catch this because both tables are '
      + 'Set<string>. Add each to exactly one table in quality-score.ts, with a '
      + 'comment justifying the choice. Fail-closed means an omission from '
      + 'NOT_APPLICABLE_REASONS silently PENALISES a legitimate non-applicability.',
    ).toEqual([]);
  });

  it('no skipReason is in BOTH tables', () => {
    // A member in both is genuinely ambiguous: classifyCoverage checks
    // NOT_APPLICABLE first, so the GAP entry would be dead and the reader of
    // either table would draw the opposite conclusion from the reader of the other.
    const doubled = members.filter((m) => GAP_REASONS.has(m) && NOT_APPLICABLE_REASONS.has(m));
    expect(doubled, 'A skipReason must be classified exactly once.').toEqual([]);
  });

  it('neither table contains a reason that is not in the union', () => {
    // Catches the reverse drift: a member removed or renamed in types/index.ts
    // leaving a stale entry behind, which is dead vocabulary that reads as
    // supported behaviour.
    const known = new Set(members);
    const orphans = [...GAP_REASONS, ...NOT_APPLICABLE_REASONS].filter((r) => !known.has(r));
    expect(
      orphans,
      'These entries exist in a classification table but not in the skipReason '
      + 'union. Either the union member was removed/renamed, or the table entry '
      + 'was a typo that has never matched anything.',
    ).toEqual([]);
  });

  it("INC-D's three new members are classified as the increment decided", () => {
    // Pinned explicitly, not left to the generic checks above, because getting
    // these two classifications backwards is the specific scoring error INC-D's
    // readback identified. Q12 mandated the first; D5 decided the third.
    expect(GAP_REASONS.has('llm_bridge_unavailable')).toBe(true);
    expect(GAP_REASONS.has('llm_no_focus_areas')).toBe(true);
    expect(NOT_APPLICABLE_REASONS.has('no_verifiable_findings')).toBe(true);
    // And the one that would silently cap every clean scan at 899 if inverted.
    expect(GAP_REASONS.has('no_verifiable_findings')).toBe(false);
  });

  it('REQ-SB-SEC-032 — the suppressed-to-nothing verdict is a GAP, never not-applicable', () => {
    // The whole point of the fourth terminal state is that the empty finding list
    // is a FILTERING artefact. Classifying it not-applicable would restore the
    // clean-verdict conflation inside the scorer: the analyzer produced results,
    // shipped none, and the score would be untouched.
    expect(GAP_REASONS.has('llm_all_findings_filtered')).toBe(true);
    expect(NOT_APPLICABLE_REASONS.has('llm_all_findings_filtered')).toBe(false);
    expect(skipReasonUnionMembers()).toContain('llm_all_findings_filtered');
  });

  it('INC-N — a review that read nothing, and one that cited files that do not exist, are GAPS', () => {
    // Pinned explicitly rather than left to the generic checks, because
    // not-applicable is the one classification either state must never receive:
    // both are facts about OUR transport and OUR analyzer's output, never about
    // the target's contents, and scoring them not-applicable would price a
    // confabulation exactly as it prices a clean repository.
    expect(GAP_REASONS.has('llm_no_files_read')).toBe(true);
    expect(NOT_APPLICABLE_REASONS.has('llm_no_files_read')).toBe(false);
    expect(GAP_REASONS.has('llm_all_paths_fabricated')).toBe(true);
    expect(NOT_APPLICABLE_REASONS.has('llm_all_paths_fabricated')).toBe(false);
    // And that the union parser really sees them — a member the parser misses is
    // a member the generic completeness checks above silently stop covering.
    expect(skipReasonUnionMembers()).toContain('llm_no_files_read');
    expect(skipReasonUnionMembers()).toContain('llm_all_paths_fabricated');
  });
});
