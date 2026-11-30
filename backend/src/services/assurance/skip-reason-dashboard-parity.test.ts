/**
 * INC-F — THE CROSS-SURFACE `skipReason` PARITY GATE.
 *
 * ── What this closes ─────────────────────────────────────────────────────────
 * INC-F retyped the dashboard's label table to
 * `Record<NonNullable<ScannerResult['skipReason']>, SkipReasonLabel>`, which
 * makes two failures compile errors: a union member with no label, and a label
 * for a non-member. That is the strongest available guard AND IT IS NOT ENOUGH,
 * because `dashboard/` cannot see `backend/`.
 *
 * `backend/` and `dashboard/` are separate npm projects with no workspace, no
 * shared package and no path mapping (CR-04, recorded in the header of
 * `services/reports/coverage-state.ts`). A relative import across them was
 * rejected with evidence: `docker-compose.yml` builds the dashboard with
 * `context: ./dashboard`, so `backend/` is not in that build context and such an
 * import would type-check locally and then fail `docker compose build dashboard`.
 * The dashboard therefore carries a MIRROR of the union, and the mirror is what
 * `tsc` enforces against.
 *
 * KNOWN WEAKENING, STATED PLAINLY: a member added to the BACKEND union and
 * forgotten in the mirror is caught HERE, by vitest, and not by
 * `cd dashboard && npx tsc --noEmit`. Only the dashboard half of the contract is
 * compiler-enforced. Closing that last gap requires a real shared package (an
 * npm workspace), which is recorded as a residual increment rather than smuggled
 * into this one.
 *
 * ── The four declarations this gate holds together ───────────────────────────
 *   1. `backend/src/types/index.ts`                       — the closed union
 *   2. `quality-score.ts` GAP_REASONS / NOT_APPLICABLE_REASONS — the classification
 *   3. `dashboard/src/types/skip-reason.ts` + `page.tsx`  — mirror + per-reason kind
 *   4. `backend/openapi.yaml`                             — the published enum
 *
 * (1)-vs-(2) is already covered by `skip-reason-table-completeness.test.ts`
 * (INC-D) and is not duplicated here. This file covers (1)-vs-(3), (1)-vs-(4),
 * and (2)-vs-(3) — the last being the one that matters most to an operator: a
 * label reading "Not Applicable" on a reason the scorer treats as a coverage gap
 * is the exact defect INC-F exists to remove, and it would be invisible to every
 * type in the system.
 *
 * The union is read with the SAME parser INC-D wrote, moved to
 * `tests/helpers/skip-reason-union.ts` rather than reimplemented. Its two
 * historical bugs (comments-before-bounds; `[a-z0-9_]` not `[a-z_]`) are
 * documented there — the second is why a count of 38 was circulated for a
 * 39-member union during INC-F planning.
 *
 * No git, no network, no running stack. Runs on a depth-1 CI clone.
 */
import { describe, it, expect } from 'vitest';
import { existsSync } from 'node:fs';

import { GAP_REASONS, NOT_APPLICABLE_REASONS } from './quality-score.js';
import {
  DASHBOARD_MIRROR_FILE,
  DASHBOARD_PAGE_FILE,
  dashboardLabelKinds,
  dashboardMirrorMembers,
  openapiSkipReasonEnum,
  skipReasonUnionMembers,
} from '../../../tests/helpers/skip-reason-union.js';

/**
 * Non-vacuity floor. Deliberately BELOW the current count (39) so that adding a
 * legitimate member does not fail this guard, but far enough above zero that a
 * parser which silently matched nothing cannot slip through. Mirrors the shape
 * of INC-D's guard in `skip-reason-table-completeness.test.ts`.
 */
const MIN_PLAUSIBLE_MEMBERS = 35;

const sorted = (xs: Iterable<string>) => [...xs].sort();
const missing = (from: Iterable<string>, present: Set<string>) =>
  sorted([...from].filter((x) => !present.has(x)));

// ─── (1) vs (4): the published enum ───────────────────────────────────────────
//
// openapi.yaml is hand-maintained by design (INC-F), so nothing generates this
// enum and nothing but this test would notice it going stale.

describe('INC-F — the OpenAPI SkipReason enum matches the union', () => {
  const members = skipReasonUnionMembers();
  const published = openapiSkipReasonEnum();

  it('both declarations were actually parsed (non-vacuity guard)', () => {
    expect(members.length).toBeGreaterThanOrEqual(MIN_PLAUSIBLE_MEMBERS);
    expect(published.length).toBeGreaterThanOrEqual(MIN_PLAUSIBLE_MEMBERS);
    // Anchored on members from three different eras of the vocabulary, one of
    // them containing a DIGIT — the character class that caused the 38-vs-39
    // miscount. A single rename cannot defeat this.
    expect(published).toContain('no_target_url');
    expect(published).toContain('no_k8s_manifests');
    expect(published).toContain('no_verifiable_findings');
  });

  it('the enum lists no value that is absent from the union', () => {
    const known = new Set(members);
    expect(
      missing(published, known),
      'These values are published in backend/openapi.yaml but are not members of '
      + "ScannerResult['skipReason']. The spec is hand-maintained: either the union "
      + 'member was renamed or removed, or the enum entry never matched anything.',
    ).toEqual([]);
  });

  it('the enum omits no member of the union', () => {
    const publishedSet = new Set(published);
    expect(
      missing(members, publishedSet),
      'These skipReason members are served by the API but are not documented in '
      + 'backend/openapi.yaml. Add each to the SkipReason enum.',
    ).toEqual([]);
  });

  it('the enum has no duplicates', () => {
    expect(published.length).toBe(new Set(published).size);
  });
});

// ─── (1)/(2) vs (3): the dashboard ────────────────────────────────────────────
//
// SKIP LOUDLY only if the whole dashboard package is absent — never for an
// individual missing file, which is a failure and not an environment difference.
// Same policy as the REQ-SB-067 census in reports/coverage-state.test.ts.

const dashboardPresent = existsSync(DASHBOARD_MIRROR_FILE) && existsSync(DASHBOARD_PAGE_FILE);
if (!dashboardPresent) {
  // eslint-disable-next-line no-console
  console.warn(
    '\n' + '='.repeat(78)
    + '\nINC-F SKIP-REASON DASHBOARD PARITY SKIPPED\n'
    + `Reason: ${DASHBOARD_MIRROR_FILE} or ${DASHBOARD_PAGE_FILE} does not exist in this checkout.\n`
    + 'The dashboard mirror of the skipReason union is therefore UNVERIFIED, and a\n'
    + 'reason added to the backend could render to an operator with no label.\n'
    + '='.repeat(78) + '\n',
  );
}

describe.skipIf(!dashboardPresent)('INC-F — the dashboard mirror matches the union', () => {
  const members = skipReasonUnionMembers();
  const mirror = dashboardMirrorMembers();

  it('both declarations were actually parsed (non-vacuity guard)', () => {
    expect(members.length).toBeGreaterThanOrEqual(MIN_PLAUSIBLE_MEMBERS);
    expect(mirror.length).toBeGreaterThanOrEqual(MIN_PLAUSIBLE_MEMBERS);
    expect(mirror).toContain('no_k8s_manifests');
  });

  it('the mirror omits no member of the union', () => {
    const mirrored = new Set(mirror);
    expect(
      missing(members, mirrored),
      'These skipReason members exist in backend/src/types/index.ts but not in '
      + 'dashboard/src/types/skip-reason.ts. The dashboard cannot import the backend '
      + 'union (separate npm projects; the backend is not in the dashboard Docker '
      + 'build context), so the mirror is what `tsc` enforces the label table '
      + 'against — a member missing here renders to an operator with no label.',
    ).toEqual([]);
  });

  it('the mirror declares nothing that is absent from the union', () => {
    const known = new Set(members);
    expect(
      missing(mirror, known),
      'These values are declared in the dashboard mirror but are not members of the '
      + 'backend union — dead vocabulary that reads as supported behaviour. This is '
      + 'the `language_mismatch` defect (a label for a reason that never existed), '
      + 'which INC-F removed.',
    ).toEqual([]);
  });
});

describe.skipIf(!dashboardPresent)('INC-F — every reason is labelled, exactly once', () => {
  const members = skipReasonUnionMembers();
  const kinds = dashboardLabelKinds();

  it('the label table was actually parsed (non-vacuity guard)', () => {
    expect(kinds.size).toBeGreaterThanOrEqual(MIN_PLAUSIBLE_MEMBERS);
  });

  it('every union member has a label', () => {
    const labelled = new Set(kinds.keys());
    expect(
      missing(members, labelled),
      'These skipReason members have no entry in SKIP_REASON_LABELS, so they would '
      + 'render to an operator as a title-cased token with no explanation.',
    ).toEqual([]);
  });

  it('no label exists for a non-member', () => {
    const known = new Set(members);
    expect(
      missing(kinds.keys(), known),
      'These SKIP_REASON_LABELS entries are not members of the union. `tsc` should '
      + 'have caught this via the Record key type — if it did not, the Record has '
      + 'been widened back to `string` and the whole lever is disarmed.',
    ).toEqual([]);
  });
});

describe.skipIf(!dashboardPresent)("INC-F — each label's kind matches the scorer's classification", () => {
  const kinds = dashboardLabelKinds();

  it('no reason the scorer treats as a GAP is labelled "not applicable"', () => {
    // The operator-visible half of the defect. A gap ceilings the quality score;
    // captioning it "Not Applicable" tells the reader nothing was missed while
    // the number beside it has already been reduced for exactly that omission.
    const mislabelled = sorted(
      [...kinds.entries()]
        .filter(([reason, kind]) => GAP_REASONS.has(reason) && kind !== 'gap')
        .map(([reason]) => reason),
    );
    expect(
      mislabelled,
      'These reasons are in GAP_REASONS but their dashboard label declares '
      + "kind: 'not_applicable'. The UI would tell the operator nothing was missed "
      + 'while the score has already been ceilinged for the omission.',
    ).toEqual([]);
  });

  it('no reason the scorer treats as NOT APPLICABLE is labelled a gap', () => {
    // The inverse is not merely cosmetic either: it manufactures alarm about
    // coverage that was never missing, which trains operators to ignore the
    // coverage signal — the failure mode the classification table exists to
    // prevent.
    const mislabelled = sorted(
      [...kinds.entries()]
        .filter(([reason, kind]) => NOT_APPLICABLE_REASONS.has(reason) && kind !== 'not_applicable')
        .map(([reason]) => reason),
    );
    expect(
      mislabelled,
      'These reasons are in NOT_APPLICABLE_REASONS but their dashboard label '
      + "declares kind: 'gap'.",
    ).toEqual([]);
  });

  it('the three INC-D members are labelled as that increment decided', () => {
    // Pinned explicitly rather than left to the generic checks above, matching
    // the shape of INC-D's own pin. Getting `no_verifiable_findings` backwards
    // is the specific error that would caption every spotless scan as degraded.
    expect(kinds.get('llm_bridge_unavailable')).toBe('gap');
    expect(kinds.get('llm_no_focus_areas')).toBe('gap');
    expect(kinds.get('no_verifiable_findings')).toBe('not_applicable');
  });

  it('REQ-SB-SEC-032 — the suppressed-to-nothing verdict is labelled a gap', () => {
    // Labelling it "Not Applicable" would tell the operator nothing was missed on
    // a stage that produced findings and shipped none of them.
    expect(kinds.get('llm_all_findings_filtered')).toBe('gap');
  });

  it('INC-N — both refusal verdicts are labelled gaps, and both are labelled at all', () => {
    // "Not Applicable" on either would tell the operator nothing was missed on a
    // scan that reviewed nothing it can show them — a review that opened no file
    // (`llm_no_files_read`) or one whose every citation named a file that does not
    // exist (`llm_all_paths_fabricated`). Pinned explicitly rather than left to
    // the generic checks: these two are adjacent enough that a future edit could
    // plausibly collapse or mis-kind one of them.
    expect(kinds.get('llm_no_files_read')).toBe('gap');
    expect(kinds.get('llm_all_paths_fabricated')).toBe('gap');
  });
});

// ─── REQ-SB-065 / REQ-SB-026 — the PDF surface (added 2026-08-14, wave 5) ─────
//
// The wave-4 adversarial pass found the one surface no test read: the exported
// PDF labelled EVERY skipped scanner `N/A` — the exact "gap presented as an
// inapplicability" string REQ-SB-065 forbids — while this suite pinned the same
// classification everywhere else. The fix injects the PAGE's parity-pinned
// classifier into the PDF (`classifySkip`), with a fail-closed default of
// 'gap'. These arms hold that shape the same way this file holds the label
// table: by reading the shipped source, comments stripped.
import path from 'node:path';
import { readFileSync } from 'node:fs';

const PDF_LIB_FILE = path.join(
  path.dirname(DASHBOARD_PAGE_FILE), '..', '..', '..', 'lib', 'generate-scan-pdf.ts',
);

describe('REQ-SB-065 — the PDF does not label a coverage gap N/A', () => {
  const strip = (s: string): string =>
    s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
  const pdfSrc = strip(readFileSync(PDF_LIB_FILE, 'utf8'));
  const pageSrc = strip(readFileSync(DASHBOARD_PAGE_FILE, 'utf8'));

  it('the unconditional skipped→N/A mapping is gone from the PDF lib', () => {
    // The pre-fix shape, byte-for-byte as it shipped (two sites). If either
    // returns, a gap skip renders as an inapplicability again.
    expect(pdfSrc).not.toMatch(/'skipped'\s*\?\s*'N\/A'/);
  });

  it('both PDF outcome sites consult classifySkip before N/A', () => {
    const sites = pdfSrc.match(/classifySkip\(result\)\s*===\s*'not_applicable'\s*\?\s*'N\/A'\s*:\s*'GAP'/g) ?? [];
    expect(sites.length, 'expected the outcome-cell guard at both rendering sites').toBe(2);
  });

  it('the classifier default FAILS CLOSED to gap', () => {
    // A default of 'not_applicable' would silently restore the defect for any
    // caller that omits the argument.
    expect(pdfSrc).toMatch(/classifySkip:\s*\(r:\s*ScannerResult\)\s*=>\s*'gap'\s*\|\s*'not_applicable'\s*=\s*\(\)\s*=>\s*'gap'/);
  });

  it('the page injects its own parity-pinned classifier — the PDF holds no second table', () => {
    expect(pageSrc).toMatch(/generateComprehensivePDF\(\s*scan,\s*allFindings,\s*attestation,\s*\(r\)\s*=>\s*labelFor\(r\.skipReason\)\.kind\s*===\s*'gap'/);
    // And the lib must not grow its own copy of the classification vocabulary.
    expect(pdfSrc).not.toMatch(/SKIP_REASON_LABELS|GAP_REASONS|NOT_APPLICABLE_REASONS/);
  });

  it('negative control — the detector recognises the pre-fix shape', () => {
    // Without this, a regex typo above passes forever on an empty match.
    const preFix = "result.status === 'skipped' ? 'N/A' : 'ERROR'";
    expect(strip(preFix)).toMatch(/'skipped'\s*\?\s*'N\/A'/);
  });
});
