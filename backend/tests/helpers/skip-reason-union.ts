/**
 * Declaration-text parsers for the `skipReason` vocabulary.
 *
 * ── Why this file exists, and why it is not two files ────────────────────────
 * The vocabulary is declared FOUR times across two npm projects and one YAML
 * spec, and no two of them are the same language:
 *
 *   1. `backend/src/types/index.ts`            — the closed TypeScript union
 *   2. `backend/src/services/assurance/quality-score.ts`
 *                                              — GAP_REASONS / NOT_APPLICABLE_REASONS
 *   3. `dashboard/src/types/skip-reason.ts`    — the dashboard mirror (INC-F)
 *      + `dashboard/src/app/scans/[id]/page.tsx` — the per-reason `kind`
 *   4. `backend/openapi.yaml`                  — the published enum
 *
 * (2) is real exported runtime data and needs no parser. (1), (3) and (4) are
 * compile-time or document text with no runtime representation, so they are
 * read as SOURCE. `skipReasonUnionMembers` below was moved here VERBATIM from
 * `skip-reason-table-completeness.test.ts` (INC-D) rather than reimplemented:
 * writing a second parser for the same declaration is how two guards start
 * disagreeing about what they are guarding.
 *
 * ── Two bugs this parser already survived. Do not reintroduce either. ────────
 * (a) ORDER IS LOAD-BEARING: comments are stripped BEFORE the declaration
 *     bounds are located. INC-D's first draft sliced to the first `;` after
 *     `skipReason?:`; the JSDoc on `file_inventory_truncated` reads "...hit its
 *     limit; files beyond it were never inventoried", and that semicolon
 *     truncated the union at member 5 of 39.
 * (b) DIGITS ARE IN THE ALPHABET: the member pattern is `[a-z0-9_]`, not
 *     `[a-z_]`. A `[a-z_]` extraction silently drops `no_k8s_manifests`, which
 *     is exactly how a count of 38 was circulated for a 39-member union during
 *     INC-F planning — and 35 during INC-D's.
 *
 * Every parser here fails LOUDLY when it cannot find its subject, and every
 * caller pairs it with a non-vacuity assertion. A completeness test that can
 * pass over an empty set is the defect class this repository has recorded
 * repeatedly.
 *
 * No git, no network. Runs on a depth-1 CI clone.
 *
 * Located under `tests/` so the production `tsconfig.json` (which excludes
 * `tests`) does not compile a test-only disk reader into `dist/`, while
 * `tsconfig.test.json` (`include: ["src/**\/*", "tests/**\/*"]`) still
 * type-checks it. Neither vitest config collects it as a suite: the unit config
 * matches only `src/**\/*.test.ts`, the integration config only
 * `tests/integration/**\/*.itest.ts`.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

/** From `backend/tests/helpers/`, two levels up is `backend/`. */
const BACKEND_ROOT = path.resolve(__dirname, '../..');
const REPO_ROOT = path.resolve(BACKEND_ROOT, '..');

export const TYPES_FILE = path.join(BACKEND_ROOT, 'src', 'types', 'index.ts');
export const OPENAPI_FILE = path.join(BACKEND_ROOT, 'openapi.yaml');
export const DASHBOARD_MIRROR_FILE = path.join(
  REPO_ROOT, 'dashboard', 'src', 'types', 'skip-reason.ts',
);
export const DASHBOARD_PAGE_FILE = path.join(
  REPO_ROOT, 'dashboard', 'src', 'app', 'scans', '[id]', 'page.tsx',
);

/** Strip block and line comments. See bug (a) in the header: do this FIRST. */
function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

/**
 * Extract the `skipReason` union members from `backend/src/types/index.ts`.
 *
 * Deliberately brittle in a SAFE direction: if the declaration is reformatted
 * such that this parser stops finding it, it throws rather than silently
 * returning an empty set.
 *
 * Moved verbatim from `skip-reason-table-completeness.test.ts` (INC-D).
 */
export function skipReasonUnionMembers(): string[] {
  const raw = readFileSync(TYPES_FILE, 'utf8');

  // STRIP COMMENTS FIRST, THEN find the declaration bounds — see bug (a).
  // Comments are also stripped because they legitimately QUOTE other reason
  // names (e.g. "Deliberately not `no_matching_files`"); counting those would
  // assert against a phantom vocabulary.
  const src = stripComments(raw);

  const start = src.indexOf('skipReason?:');
  if (start === -1) throw new Error('could not locate `skipReason?:` in types/index.ts');
  const end = src.indexOf(';', start);
  if (end === -1) throw new Error('could not locate the end of the skipReason declaration');

  const matches = src.slice(start, end).match(/'[a-z0-9_]+'/g) ?? [];
  return [...new Set(matches.map((m) => m.slice(1, -1)))];
}

/**
 * Extract the mirrored union from `dashboard/src/types/skip-reason.ts`.
 *
 * Same comments-first discipline: that file's own header quotes reason names in
 * prose (`no_applicable_files`, `unreported`) which are NOT members.
 */
export function dashboardMirrorMembers(): string[] {
  const src = stripComments(readFileSync(DASHBOARD_MIRROR_FILE, 'utf8'));

  const start = src.indexOf('export type SkipReason =');
  if (start === -1) {
    throw new Error('could not locate `export type SkipReason =` in the dashboard mirror');
  }
  const end = src.indexOf(';', start);
  if (end === -1) throw new Error('could not locate the end of the dashboard SkipReason union');

  const matches = src.slice(start, end).match(/'[a-z0-9_]+'/g) ?? [];
  return [...new Set(matches.map((m) => m.slice(1, -1)))];
}

/**
 * Extract `reason -> kind` from `SKIP_REASON_LABELS` in the scan-detail page.
 *
 * The block is located FIRST and comments stripped SECOND, so the `//` markers
 * separating the GAP and NOT-APPLICABLE sections inside it cannot confuse the
 * bounds, and `//` sequences elsewhere in a 2000-line TSX file are never seen.
 */
export function dashboardLabelKinds(): Map<string, 'gap' | 'not_applicable'> {
  const raw = readFileSync(DASHBOARD_PAGE_FILE, 'utf8');

  const start = raw.indexOf('const SKIP_REASON_LABELS');
  if (start === -1) {
    throw new Error('could not locate `const SKIP_REASON_LABELS` in the scan-detail page');
  }
  const end = raw.indexOf('\n};', start);
  if (end === -1) throw new Error('could not locate the end of the SKIP_REASON_LABELS literal');

  const block = stripComments(raw.slice(start, end));

  const kinds = new Map<string, 'gap' | 'not_applicable'>();
  const entry = /([a-z0-9_]+):\s*\{([^}]*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = entry.exec(block)) !== null) {
    const kind = /kind:\s*'(gap|not_applicable)'/.exec(m[2]);
    if (!kind) {
      throw new Error(
        `SKIP_REASON_LABELS entry '${m[1]}' has no \`kind\`. Every label must state `
        + 'whether its reason is a coverage GAP or NOT APPLICABLE — the icon and tone '
        + 'derive from it, and the parity test pins it against quality-score.ts.',
      );
    }
    kinds.set(m[1], kind[1] as 'gap' | 'not_applicable');
  }
  return kinds;
}

/**
 * Extract the `SkipReason` enum from the hand-maintained `backend/openapi.yaml`.
 *
 * Anchored on the schema name and terminated at the first line that is not an
 * enum item, so a later schema's values cannot leak in.
 */
export function openapiSkipReasonEnum(): string[] {
  const lines = readFileSync(OPENAPI_FILE, 'utf8').split('\n');

  const schemaAt = lines.findIndex((l) => /^\s{4}SkipReason:\s*$/.test(l));
  if (schemaAt === -1) throw new Error('could not locate the `SkipReason:` schema in openapi.yaml');

  const enumAt = lines.findIndex((l, i) => i > schemaAt && /^\s{6}enum:\s*$/.test(l));
  if (enumAt === -1) throw new Error('could not locate the `enum:` key of the SkipReason schema');

  const values: string[] = [];
  for (let i = enumAt + 1; i < lines.length; i++) {
    const item = /^\s{8}- ([a-z0-9_]+)\s*$/.exec(lines[i]);
    if (!item) break;
    values.push(item[1]);
  }
  return values;
}
