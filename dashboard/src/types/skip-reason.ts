/**
 * INC-F — the dashboard's MIRROR of the backend `skipReason` union.
 *
 * ── Why a mirror and not an import ───────────────────────────────────────────
 * `backend/` and `dashboard/` are separate npm projects. There is no workspace
 * (the repo-root `package.json` declares none), no shared package, and no
 * tsconfig path mapping out of `dashboard/`. This is the same constraint CR-04
 * recorded for coverage classification — see the header of
 * `backend/src/services/reports/coverage-state.ts`:
 *
 *   "backend/ and dashboard/ are separate npm projects with no workspace and no
 *    shared package, so a literal shared module across both is not currently
 *    possible. The resolution is: backend classifies and serves; dashboard
 *    renders and derives nothing."
 *
 * A relative import (`../../../../backend/src/types/index.js`) was considered
 * and REJECTED with evidence, not by taste: `docker-compose.yml` builds this
 * package with `context: ./dashboard`, and `dashboard/Dockerfile` does
 * `COPY . .` inside that context. `backend/` is not in the build context, so
 * such an import type-checks on a developer laptop and then fails
 * `docker compose build dashboard`. A green AC and a broken image is strictly
 * worse than a mirror.
 *
 * ── What keeps the mirror honest ─────────────────────────────────────────────
 * `backend/src/services/assurance/skip-reason-dashboard-parity.test.ts` asserts
 * set-equality between THIS declaration, the backend union in
 * `backend/src/types/index.ts`, the two classification tables in
 * `quality-score.ts`, the `kind` recorded against each label in
 * `dashboard/src/app/scans/[id]/page.tsx`, and the `skipReason` enum in
 * `backend/openapi.yaml`. Drift in any direction is a red test naming both
 * sides.
 *
 * KNOWN WEAKENING, stated rather than hidden: a member added to the BACKEND
 * union and forgotten here fails `cd backend && npx vitest run`, NOT
 * `cd dashboard && npx tsc --noEmit`. Only the dashboard half of the contract
 * is compiler-enforced. Closing that last gap needs a real shared package
 * (an npm workspace), which is recorded as a residual increment.
 *
 * DO NOT edit this list without editing `backend/src/types/index.ts` in the
 * same commit.
 */

/**
 * Mirror of `ScannerResult['skipReason']` in `backend/src/types/index.ts`.
 * Declared in the same order as the backend union so the two read as a diff.
 */
export type SkipReason =
  | 'no_target_url'
  | 'no_container_image'
  | 'no_api_spec'
  | 'empty_api_spec'
  | 'unreadable_api_spec'
  | 'file_inventory_truncated'
  | 'file_inventory_failed'
  | 'no_matching_files'
  | 'no_test_config'
  | 'coverage_threshold'
  | 'no_postman_collection'
  | 'no_pact_contracts'
  | 'binary_not_found'
  | 'target_unreachable'
  | 'no_python_project'
  | 'no_java_project'
  | 'no_c_project'
  | 'no_rust_project'
  | 'no_ci_config'
  | 'no_k8s_manifests'
  | 'no_policy_dir'
  | 'tool_not_installed'
  | 'no_git_repo'
  | 'no_web_endpoints'
  | 'no_llm_integration'
  | 'no_property_tests'
  | 'no_package_manifest'
  | 'no_mock_files'
  | 'no_config_files'
  | 'no_llm_api_key'
  | 'llm_transport_misconfigured'
  | 'llm_not_opted_in'
  | 'llm_budget_exhausted'
  | 'llm_threatmodel_incomplete'
  | 'llm_vote_quorum_failed'
  | 'llm_patch_generation_failed'
  | 'llm_stage_error'
  | 'llm_bridge_unavailable'
  | 'llm_no_focus_areas'
  | 'llm_all_findings_filtered'
  | 'llm_output_unparseable'
  | 'llm_output_truncated'
  | 'llm_no_files_read'
  | 'llm_all_paths_fabricated'
  | 'no_verifiable_findings'
  | 'not_in_profile'
  | 'no_scanner_templates'
  | 'vacuous_success'
  | 'analysis_incomplete'
  | 'tool_unavailable_offline'
  | 'repo_code_not_opted_in'
  | 'repo_code_isolation_unavailable';

/**
 * Whether a skip left coverage MISSING or merely reflects the target's own
 * contents. Mirrors the two exported tables in
 * `backend/src/services/assurance/quality-score.ts`, whose dividing question is
 * stated there as: "WAS THERE SOMETHING WE COULD HAVE SCANNED AND DIDN'T?"
 *
 *   not_applicable — the scanner looked and the thing it scans is genuinely
 *                    absent. Nothing went uncovered. No score penalty.
 *   gap            — a failure or a missing configuration. Something scannable
 *                    existed (or might have) and we did not scan it. This
 *                    ceilings the quality score.
 *
 * The UI must never describe a `gap` as "not applicable"; that is the exact
 * defect INC-F exists to remove, and the parity test pins every reason's `kind`
 * against the backend table so prose cannot drift back into it.
 */
export type SkipKind = 'gap' | 'not_applicable';

/**
 * The group key used for a skip that reported NO reason at all.
 *
 * Deliberately NOT a `SkipReason`: it is not part of the wire vocabulary, so it
 * must not occupy a slot in the exhaustive label table. The backend already has
 * a name for this state — `classifyScannerEntry` in `quality-score.ts` returns
 * `{ classification: 'ambiguous', reason: 'unreported' }` — and it counts it as
 * a coverage GAP. This constant reuses that name so both surfaces say the same
 * word for the same fact.
 *
 * It replaces the former `no_applicable_files` fallback, which labelled a
 * silent skip "No files matching the scanner criteria were found" — telling the
 * operator "nothing to scan" about a scan the scorer had already penalised.
 */
export const UNREPORTED_SKIP_REASON = 'unreported';
