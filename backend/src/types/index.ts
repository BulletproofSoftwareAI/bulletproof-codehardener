// Common types used across the application

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ScanStatus = 'pending' | 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export type FindingStatus = 'open' | 'fixed' | 'ignored' | 'false_positive' | 'deferred';

export type Exploitability = 'confirmed' | 'likely' | 'theoretical' | 'unlikely';
export type DataflowMatchType = 'confirmed' | 'sanitized' | 'no_match';

export type QualityLevel = 'excellent' | 'good' | 'moderate' | 'poor' | 'critical' | 'unknown';

export interface PaginationParams {
  page: number;
  limit: number;
}

export interface PaginatedResult<T> {
  data: T[];
  meta: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface User {
  id: string;
  email: string;
  name: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface Project {
  id: string;
  userId: string;
  name: string;
  description: string | null;
  repositoryUrl: string | null;
  defaultBranch: string;
  lastScanId: string | null;
  lastScanAt: Date | null;
  lastScore: number | null;
  targetUrl: string | null;
  containerImage: string | null;
  openapiSpecPath: string | null;
  authConfigured: boolean;
  registryCredentialsId: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface Scan {
  id: string;
  projectId: string;
  userId: string;
  status: ScanStatus;
  profile: string;
  branch: string | null;
  commitSha: string | null;
  score: number | null;
  qualityLevel: QualityLevel | null;
  findingsCount: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  };
  scannersRun: string[];
  duration: number | null;
  startedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface Finding {
  id: string;
  scanId: string;
  projectId: string;
  scanner: string;
  ruleId: string;
  severity: Severity;
  status: FindingStatus;
  title: string;
  titleSimple: string | null;
  description: string;
  descriptionSimple: string | null;
  filePath: string | null;
  lineNumber: number | null;
  columnNumber: number | null;
  codeSnippet: string | null;
  cweId: string | null;
  owaspCategory: string | null;
  fixAvailable: boolean;
  fixDescription: string | null;
  metadata: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
}

export interface Attestation {
  id: string;
  scanId: string;
  attestationType: string;
  subjectName: string | null;
  subjectDigest: string | null;
  predicate: Record<string, unknown> | null;
  predicateType: string | null;
  signature: string | null;
  signatureAlgorithm: string | null;
  certificate: string | null;
  certificateChain: string | null;
  rekorLogId: string | null;
  rekorLogIndex: number | null;
  transparencyLogUrl: string | null;
  attestationJson: Record<string, unknown> | null;
  createdAt: Date;
}

export interface Policy {
  id: string;
  userId: string;
  name: string;
  description: string | null;
  isDefault: boolean;
  rules: PolicyRule[];
  createdAt: Date;
  updatedAt: Date;
}

export interface PolicyRule {
  severity: Severity;
  action: 'block' | 'warn' | 'ignore';
  maxAllowed: number | null;
  categories?: string[];
  scanners?: string[];
}

export interface ApiKey {
  id: string;
  userId: string;
  name: string;
  keyPrefix: string;
  keyHash: string;
  scopes: string[];
  lastUsedAt: Date | null;
  expiresAt: Date | null;
  createdAt: Date;
}

export interface Webhook {
  id: string;
  userId: string;
  url: string;
  secret: string;
  events: string[];
  isActive: boolean;
  lastTriggeredAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

// Scanner types

/** Structured audit evidence returned by each scanner for regulatory compliance */
/**
 * One thing a scanner did NOT examine or report in this scan because of a default the product, a
 * shipped configuration file or the tool itself applies without the user asking for it: a skipped
 * directory, a file-size limit, a cap on the number of results kept, a switched-off rule, history
 * that was not read.
 *
 * The rule (owner's ruling, 2026-11-14, "nothing hidden"): a default exclusion may stay only if every
 * scan result shows what was left out, by which rule, and why. A scanner that applies one lists it
 * here on every run it applies to. Build entries with the helpers in services/scanners/left-out.ts.
 *
 * This is for input or results that were never turned into findings. A FINDING that a default rule
 * sets aside is still emitted, marked with `metadata.defaultExclusion` (left-out.ts,
 * `withDefaultExclusion`), and stored dismissed with that rule as its reason.
 */
export interface LeftOutByDefault {
  /** Stable id, `<scanner>.<rule>` in kebab case: `trivy.secret-allow-tests`, `ruff.result-cap`. */
  rule: string;
  /** What is left out, in words a reader can check against the repository. */
  what: string;
  /** Why the default exists. */
  why: string;
  /**
   * Where the rule lives, so that it can be found and changed: a shipped file and key
   * (`scanner-configs/gitleaks.toml [allowlist] paths`), an argument the adapter passes
   * (`--exclude-dir=vendor`), the tool's own default (`trivy built-in allow rule "tests"`), or
   * the pipeline.
   */
  source: string;
  /**
   * How many items the rule left out in THIS scan, measured. `null` when it cannot be measured
   * (the tool does not report it and it cannot be derived from the target): `what` then says so.
   * `0` is a measurement ("the rule applied and matched nothing") and is still listed.
   */
  count: number | null;
  /**
   * Whether `count` is the whole effect of the rule in this scan. Absent: `exact`. Set it whenever
   * `what` qualifies the number: a stored entry with a number, no kind and a `what` that says
   * "lower bound", "at least this many", "cut at its limit", "may be more" or "not counted" is read
   * as not counted (`reports/left-out-rows.ts`, the one reader), never as an exact number.
   * Ignored when `count` is null.
   */
  countKind?: LeftOutCountKind;
  /** What `count` counts: `files`, `findings`, `commits`, `rules`, `packages`, ... */
  unit: string;
  /** Up to LEFT_OUT_MAX_EXAMPLES of them (target-relative paths, rule ids, ...), sorted. */
  examples?: string[];
}

/**
 * What a measured `LeftOutByDefault.count` claims:
 *  - `exact`: the rule left out exactly `count` of `unit` in this scan.
 *  - `lower-bound`: at least `count`; the counting stopped short (a file listing cut at its limit,
 *    files too large or unreadable to search).
 *  - `partial`: at least `count`; the count is of one part of what the rule leaves out, and the
 *    other part, named in `what`, is not counted at all (vendor/ under a listing that never enters
 *    dependency directories).
 *  - `upper-bound`: at most `count`; the count is of what the rule can set aside (the fingerprints
 *    an ignore file lists), not of what it set aside in this scan.
 */
export type LeftOutCountKind = 'exact' | 'lower-bound' | 'partial' | 'upper-bound';

export interface ScanEvidence {
  /**
   * What this scanner left out of this scan by a default (see LeftOutByDefault). Absent: the
   * scanner declares no default exclusion for this run. Read from a run that produced a result:
   * a completed one, or a partial one (`skipped` with `skipReason: 'analysis_incomplete'`, whose
   * findings are kept); not from a run that did not happen or failed (`rowProducedResult`,
   * reports/left-out-rows.ts).
   */
  leftOut?: LeftOutByDefault[];
  /**
   * Number of files this scanner MEASURED itself. NEVER inferred, NEVER a
   * "would have analyzed" estimate (BRD Appendix Z.1 / REQ-SB-067). Absent means
   * "not measured" and MUST serialize as absent, never as 0.
   * Only meaningful when `coverageSource === 'scanner'`.
   */
  filesAnalyzed?: number;
  /**
   * Provenance of `filesAnalyzed`. `'scanner'` = the scanner reported its own
   * measured count. Absent = unknown provenance (every row written before
   * REQ-SB-067 landed, where a count may have been inferred from the file
   * inventory) and MUST be treated as NOT MEASURED by every consumer.
   * Stamped in exactly one place: `applyFileInventoryCounts` in pipeline.ts.
   */
  coverageSource?: 'scanner';
  /**
   * REQ-SB-051 — the READ LOG ITSELF: the distinct scan-target-relative paths whose
   * content the analyzer actually read, not merely how many there were.
   *
   * `filesAnalyzed` answers "how much was reviewed". It cannot answer the question
   * REQ-SB-051 asks — "was the Dockerfile reached, on every shard?" — and the row's
   * acceptance criterion is written against the read log, not against its cardinality.
   * That is why this field exists: a count makes per-artifact reachability
   * UNASSERTABLE, which is the whole defect.
   *
   * ── INVARIANTS ────────────────────────────────────────────────────────────
   *  - Sorted by UTF-16 code unit, deduplicated, and passed through
   *    `sanitizeScanPath` (CISO C11) by `toEvidenceReadLog` before it is set.
   *    Entries are therefore SANITIZED FORMS, not raw filenames: a path is
   *    matched against this list by sanitizing the probe, never by unescaping an
   *    entry. `sanitizeScanPath` is injective but NOT idempotent — applying it a
   *    second time corrupts every backslash, so nothing downstream may re-apply it.
   *  - BOUNDED. At most `READ_LOG_MAX_PATHS` entries and `READ_LOG_MAX_CHARS`
   *    total characters (scan-target-files.ts), because this is attacker-authored
   *    data on its way into a JSONB column.
   *  - **TRUNCATION IS RECORDED, NEVER SILENT**, and this is the rule that records
   *    it: `filesAnalyzed` is always the TRUE cardinality of the read log, so
   *
   *        filesReadLog.length < filesAnalyzed   ⟺   the list was cut
   *
   *    A consumer that reads the list without reading the count is reading a
   *    prefix as if it were the whole. The emitting analyzer additionally names
   *    the cut in its operator-facing `scanScope` prose.
   *  - COHERENT WITH `filesAnalyzed`. `applyFileInventoryCounts` (pipeline.ts) is
   *    the one place coverage provenance is stamped, and it strips this field
   *    wherever it strips `filesAnalyzed`. A `not_measured` analyzer must never
   *    carry a path list asserting reads its own count declines to claim.
   *
   * ── HANDLING ──────────────────────────────────────────────────────────────
   * Scan-target-derived, attacker-authored (CISO C11), exactly like
   * `FileInventory.paths`. Never log these at `info`; never place one in a prompt
   * or a report without the sink's own escaping (`escapeMarkdownField` for
   * markdown) ON TOP of the sanitization already applied here. It is deliberately
   * NOT served by `scans.controller.ts`, which whitelists the evidence keys it
   * forwards — this is persisted audit evidence, not a REST field.
   */
  filesReadLog?: string[];
  /** Number of rules, patterns, or checks evaluated */
  rulesEvaluated?: number;
  /** List of specific check categories performed */
  checksPerformed?: string[];
  /** Description of what was scanned (scope) */
  scanScope?: string;
  /** Tool version used for this scan */
  toolVersion?: string;
  /** Detection method used (e.g., 'library' vs 'regex-fallback') */
  detectionMethod?: string;
  /**
   * REQ-SB-SEC-033 (INC-E). Which transport actually carried this analyzer's
   * work off-host, as OBSERVED — never as configured and never as inferred.
   *
   * ABSENT means NOT RECORDED, and every consumer must read it that way. It is
   * absent for the ~70 conventional scanners, which execute in-container and
   * have no transport to name; writing `'local'` for them would be a value
   * nobody measured, which is the exact defect class INC-D and INC-E exist to
   * remove. `'mixed'` is reachable only when one stage used both transports
   * within a single scan.
   *
   * Populated today by `llm-verifier` alone — it is the sole `bridgeComplete`
   * consumer (see the `llm_bridge_unavailable` note on `skipReason` below). The
   * other four LLM stages route through `runBoundedAgent`, which is bridge-
   * unaware, so they legitimately record nothing until INC-Q wires the bridge.
   */
  transport?: 'bridge' | 'api' | 'mixed';
  /**
   * NFR-SB-O001. The model id an analyzer invocation ACTUALLY RAN ON, as reported
   * back by the transport — never the model that was requested, and never
   * `env.LLM_*_MODEL`.
   *
   * ABSENT means NOT RECORDED, and every consumer must read it that way. Filling it
   * from configuration would restate the request as if it were an observation, which
   * is precisely the defect class NFR-SB-O001 exists to remove: a log line that says
   * "this ran on X" when all anyone knows is "we asked for X". The `evidence.transport`
   * field above draws the same line for the same reason.
   *
   * It sits on `ScanEvidence` rather than on `ScannerResult` because it is a
   * MEASUREMENT of the invocation — a peer of `toolVersion` and `transport` — where
   * `ScannerResult`'s own fields are control flow (`success`, `skipped`, `skipReason`).
   *
   * It is deliberately NOT `configuration`. `configuration` is free-text prose about
   * what was asked for; four stages write `model: ${env.LLM_*_MODEL}` into it, and
   * pipeline.ts used to regex that string back out and log it as the observed model.
   * That is the false record this field replaces — do not parse `configuration` again.
   *
   * Populated today by `llm-verifier`'s direct-API branch alone, which is the only
   * transport in the tree that echoes a model id back (`api.anthropic.com` returns
   * `model` on the response body). The bridge returns bare text and the runner's `claude`
   * CLI picks the model, so nothing is recorded there; the four `runBoundedAgent`
   * stages record nothing because `AgentResult` carries no model.
   *
   * More than one distinct id — not expected, since a stage requests one model per
   * batch — is recorded as all of them, sorted and comma-joined, rather than collapsed
   * to one that would name a model half the calls did not use.
   */
  modelUsed?: string;
  /** Configuration or ruleset applied */
  configuration?: string;
  /** Targets analyzed (e.g., packages, images, endpoints) */
  targetsAnalyzed?: string[];
  /** SBOM package list (populated by Syft scanner) */
  sbomPackages?: Array<{ name: string; version: string; type: string; language: string; license: string }>;
  /** Whether DAST scanner ran with authentication context */
  authenticationStatus?: 'authenticated' | 'unauthenticated' | 'auth-available-not-supported';
}

export interface ScannerResult {
  scanner: string;
  success: boolean;
  findings: NormalizedFinding[];
  duration: number;
  error?: string;
  rawOutput?: string;
  /** True when scanner had nothing to scan (no config, no target, no matching files) */
  skipped?: boolean;
  /** Machine-readable reason for skipping */
  skipReason?: 'no_target_url' | 'no_container_image' | 'no_api_spec' |
               // REQ-SB-SEC-073 — a spec file that EXISTS but is unusable is a
               // different operator action from having no spec at all, and both
               // were previously reported as a skip with no reason at all.
               /** Spec file found on disk but zero-length. */
               'empty_api_spec' |
               /** Spec file found on disk but unreadable (permissions, dangling symlink). */
               'unreadable_api_spec' |
               // REQ-SB-SEC-074 — file-coverage gaps, reported by the pipeline's
               // own `file-inventory` entry rather than by any scanner.
               /** The file walk hit its limit; files beyond it were never inventoried. */
               'file_inventory_truncated' |
               /** The file walk threw; no file can be shown to have been covered. */
               'file_inventory_failed' |
               'no_matching_files' | 'no_test_config' | 'coverage_threshold' |
               'no_postman_collection' | 'no_pact_contracts' | 'binary_not_found' |
               'target_unreachable' | 'no_python_project' | 'no_java_project' |
               'no_c_project' | 'no_rust_project' | 'no_ci_config' |
               'no_k8s_manifests' | 'no_policy_dir' | 'tool_not_installed' |
               'no_git_repo' | 'no_web_endpoints' | 'no_llm_integration' |
               'no_property_tests' | 'no_package_manifest' | 'no_mock_files' |
               'no_config_files' | 'no_llm_api_key' |
               /**
                * The AI transport configuration contradicts itself, so NO transport was
                * used and the stage did not run: both transports are configured and
                * `LLM_TRANSPORT` does not choose, or `LLM_TRANSPORT` names one that is
                * not configured (services/scanners/llm-transport.ts). Distinct from
                * `no_llm_api_key` (nothing configured: the shipped default) because the
                * remedy is different, and because silently picking one transport here
                * would change what leaves the machine and whose account is billed.
                */
               'llm_transport_misconfigured' |
               'llm_not_opted_in' |
               'llm_budget_exhausted' | 'llm_threatmodel_incomplete' |
               // G-5 — the LLM post-processing stages (llm-triage, llm-patch) used to
               // `continue` past an errored agent, yielding a quiet partial result plus a
               // logger.warn. Mission law: every skip must be LOUD and must degrade the
               // verdict, so a degraded stage now reports itself in this same vocabulary
               // instead of inventing a parallel one.
               /** llm-triage could not obtain the configured N votes for >=1 finding. */
               'llm_vote_quorum_failed' |
               /** llm-patch's generation agent errored for >=1 finding (distinct from <patch_diff>NONE). */
               'llm_patch_generation_failed' |
               /** An LLM stage threw and returned a partial result. */
               'llm_stage_error' |
               // INC-D — three states that were previously reported as "we looked and
               // found nothing". Every one of them means "we did not look".
               //
               // Operator decision Q12 (docs/operator-decisions-2026-08-07.md) mandates
               // `llm_bridge_unavailable`: `llm_stage_error` conflates a TRANSPORT OUTAGE
               // with a STAGE BUG, and an anonymous error sends the operator to debug the
               // wrong thing — the same attribution failure fixed in grype and scancode on
               // 2026-08-07.
               /**
                * The LLM transport (the `claude -p` bridge) was unreachable or returned a
                * transport-level failure. DISTINCT from `llm_stage_error`, which means the
                * stage itself broke. REACHABILITY: today this is reachable only on the
                * `llm-verifier` path — it is the sole `bridgeComplete` consumer. The other
                * four assurance stages route through `runBoundedAgent`, which hard-requires
                * ANTHROPIC_API_KEY (llm-agent.ts) and has no bridge awareness, so for them
                * this member becomes reachable only once INC-Q wires the bridge. The branch
                * is wired in all five stages now so INC-Q need not revisit five files.
                */
               'llm_bridge_unavailable' |
               /**
                * llm-vuln-scan could not determine a single focus area, so NO code region
                * was reviewed. NOT `llm_threatmodel_incomplete`: recon can return zero areas
                * while the stored threat model is complete and current (e.g. empty sections
                * 3 and 4), and blaming the threat model would send the operator to
                * regenerate a model that is fine. NOT `llm_stage_error`: nothing errored.
                * REACHABILITY: unreachable in the shipped stack today — with the key pinned
                * empty, recon THROWS (NoApiKeyError propagates through runBoundedAgent)
                * rather than returning zero areas, so control never arrives at this branch.
                * Reachable in unit tests with an injected agent, and in production post-INC-Q.
                */
               'llm_no_focus_areas' |
               /**
                * REQ-SB-SEC-032 — the SUPPRESSED-TO-NOTHING verdict, and the FOURTH
                * terminal state of llm-vuln-scan alongside REQ-SB-012's three (clean,
                * did-not-look, errored).
                *
                * The review ran, the model returned N WELL-FORMED findings, and the
                * output filter in `toNormalizedFindings` discarded EVERY ONE of them
                * (off-allowlist category). Before this member the stage returned
                * `success:true` with `findings:[]` and no skip at all — byte-identical
                * on the wire to an explicit clean verdict, so nothing downstream could
                * tell "we looked and found nothing" from "we found things and threw
                * every one away". Replays the reference implementation's recorded gap
                * (`scripts/llm-scan-local.py:269-272`).
                *
                * NOT `llm_stage_error`: nothing errored, and pointing the operator at
                * the transport or the stage would send them to debug the wrong thing —
                * the fix is the allowlist (or the model's category vocabulary), which
                * is a different action entirely. NOT `no_matching_files`: the unit here
                * is findings, not files, and that member is NOT_APPLICABLE, which is
                * the one classification this state must never receive.
                *
                * A `category=none` placeholder is the model's EXPLICIT clean signal and
                * is dropped earlier, in `parseFindings`, so it never reaches the counter
                * and never trips this state. That is what keeps state (a) distinct.
                */
               'llm_all_findings_filtered' |
               /**
                * REQ-SB-012 — the UNREADABLE verdict, and llm-vuln-scan's FIFTH
                * terminal state (clean, did-not-look, errored, suppressed-to-nothing,
                * and now unreadable).
                *
                * A focus-area agent returned SUCCESSFULLY and its output carried no
                * usable verdict: every `<finding>` block malformed, or a helpful prose
                * reply with no block at all (REQ-SB-046), or an empty string. The
                * parser dropped all of it and the stage returned `findings: []` with
                * no skip — the exact degradation REQ-SB-012 forbids, "a transport or
                * analysis failure MUST NEVER degrade to an empty finding set presented
                * as a result".
                *
                * The line between this and a CLEAN verdict is the model's explicit
                * `category=none` sentinel, and nothing else. Zero findings plus a
                * sentinel is clean; zero findings without one is this.
                *
                * NOT `llm_stage_error`: nothing errored — the transport worked, the
                * model answered, the ANSWER was unreadable — and sending the operator
                * to debug transport or database health is the wrong action. The right
                * action is the output contract: the prompt, or the parser.
                * NOT `llm_all_findings_filtered`: that state knows exactly what it
                * threw away (N well-formed findings, categories in the drop log) and
                * is fixed by widening the allowlist. Here the verdict is INDETERMINATE
                * — which is why it takes precedence over that state when both hold.
                * `success: true`, like `llm_no_focus_areas`: nothing threw, and the
                * loudness comes from `skipped` plus GAP_REASONS membership.
                */
               'llm_output_unparseable' |
               /**
                * REQ-SB-SEC-026 — the host response hit the bridge's OUTPUT BYTE CAP
                * and was discarded, so this analyzer produced nothing.
                *
                * WHY A MEMBER AND NOT A REUSE, stated before the vocabulary grows
                * (adding one costs five synchronized declarations and two parity
                * gates, so the bar is that no existing member says this):
                *
                *   NOT `llm_bridge_unavailable`. That member's own skipHint says
                *   "check the bridge is running and reachable". On this state the
                *   bridge IS running, IS reachable, and did precisely what it was
                *   built to do — it refused to hand back half an answer. The
                *   remediation runs the other way (raise
                *   CLAUDE_BRIDGE_MAX_OUTPUT_BYTES, or narrow what the stage asks
                *   for), so the transport-outage code sends the operator to fix a
                *   healthy component. That misdirection is the same attribution
                *   failure operator decision Q12 minted `llm_bridge_unavailable`
                *   itself to remove.
                *
                *   NOT `llm_output_unparseable`. There the model ANSWERED and the
                *   answer could not be read. Here there is no answer to read: the
                *   bytes never crossed the boundary. Conflating them would point
                *   the operator at the prompt or the parser, neither of which is
                *   at fault.
                *
                *   NOT `llm_stage_error`. Nothing in the stage broke.
                *
                * Sibling of `file_inventory_truncated`, and the parallel is exact:
                * both say "a cap fired and the material beyond it was never
                * examined". One is the FILE cap, this is the OUTPUT cap.
                *
                * `success: false`, like `llm_bridge_unavailable` — the call did
                * fail — so `classifyCoverage` short-circuits on the errored branch;
                * the GAP_REASONS entry is defence-in-depth plus intent, exactly as
                * that member's own note explains.
                */
               'llm_output_truncated' |
               /**
                * INC-N — the FAIL-CLOSED verdict, and llm-vuln-scan's SIXTH terminal
                * state: the review produced candidate findings while its agents read
                * NOT ONE FILE, so nothing it said is sourced.
                *
                * This is not a hypothetical. On the runner (bridge) transport, which was
                * the shipped default through 0.2.1, the model is given NO TOOLS
                * (llm-agent.ts `filesRead: []`, unconditionally) while the review
                * prompt instructs it to "read the source in your focus area". Two
                * recorded proof scans complied by INVENTING a source tree: 34 and 36
                * findings against a read log of length ZERO, at paths absent from the
                * fixture — citing BOTH `src/config/index.js` AND `src/config/index.ts`,
                * which no reader can see — and finding nothing at the one real file the
                * acceptance suite targets. Ten fabricated CRITICALs were persisted.
                *
                * Operator ruling 2026-08-17: FAIL CLOSED ON AN EMPTY READ LOG. The
                * alternative — letting the model genuinely read on that transport —
                * would break the REQ-SB-073 disclosure (CLAUDE.md: "the model reads no
                * files and no file contents leave the container on it") and require
                * re-consenting every user. ACCEPTED CONSEQUENCE: llm-vuln-scan yields
                * nothing on the keyless bridge default until the transport question is
                * revisited as its own scoped increment.
                *
                * WHY A MEMBER AND NOT A REUSE, stated before the vocabulary grows
                * (one member costs five synchronized declarations and two parity
                * gates, so the bar is that no existing member says this):
                *
                *   NOT `llm_stage_error`. Nothing errored. The transport worked, the
                *   agents completed, the model answered. Sending the operator to check
                *   transport or database health is the wrong action entirely.
                *
                *   NOT `llm_output_unparseable`. The answer parsed FINE — well-formed
                *   `<finding>` blocks with every field present. The defect is that they
                *   are UNSOURCED, not unreadable. That state is INDETERMINATE ("we
                *   cannot tell what the model found"); this one is determinate and
                *   FALSE ("the model cannot have found anything, because it read
                *   nothing"). Their remedies differ too: that one points at the prompt
                *   or the parser, this one at the transport.
                *
                *   NOT `llm_bridge_unavailable`. The bridge is running, reachable, and
                *   returned a complete answer. Remediation runs the OTHER WAY — supply
                *   an API key so the container-side agent loop with real file tools is
                *   used — so the outage code misdirects, which is the same attribution
                *   failure operator decision Q12 minted that member to remove.
                *
                *   NOT `llm_no_focus_areas`. Focus areas WERE determined and agents DID
                *   run over them. What failed is downstream of both.
                *
                *   NOT `no_matching_files`. That member is NOT_APPLICABLE — the one
                *   classification this state must never receive. Nothing about the
                *   TARGET'S CONTENTS caused this; our transport did.
                *
                * `success: true`, like `llm_no_focus_areas` and `llm_output_unparseable`:
                * nothing threw, and the loudness comes from `skipped` plus GAP_REASONS
                * membership rather than from `success`.
                */
               'llm_no_files_read' |
               /**
                * INC-N ROUND 2 — the ALL-FABRICATED verdict, and llm-vuln-scan's
                * SEVENTH terminal state: the review produced well-formed findings
                * and EVERY ONE of them was anchored at a file the scan target does
                * not contain, so the entire result set was discarded as unsourced.
                *
                * The state the first INC-N fix left open, found by security review.
                * The path-existence check dropped and TALLIED such findings, but
                * nothing read that tally as a terminal state — so a run whose every
                * finding was fabricated returned `success: true` with no `skipped`
                * and `findings: []`, which `classifyScannerEntry` counts as COVERED.
                * N findings produced and discarded, reported as a clean verdict:
                * the pre-INC-D defect exactly, and on that path WORSE than before
                * the drop existed, because the fabrications were at least visible.
                *
                * Reachable whenever the fail-closed guard passes and the review
                * then confabulates — recon reads one file, the review agents invent
                * the rest — which is the residual `llm_no_files_read` records about
                * itself. The existence oracle is the only control there, and this
                * member is what makes its verdict legible.
                *
                * WHY A MEMBER AND NOT A REUSE, stated before the vocabulary grows
                * (one member costs five synchronized declarations and two parity
                * gates, so the bar is that no existing member says this):
                *
                *   NOT `llm_all_findings_filtered`. THE TEMPTING REUSE, and the one
                *   that must be refused most explicitly, because both states are
                *   "the review produced findings and shipped none". That member's
                *   own documentation scopes it to the CATEGORY ALLOWLIST — "the
                *   output filter discarded every one of them (unrecognised
                *   category)" — its counter is `FindingLossTally.count`, and its
                *   remedy is "widen the allowlist in llm-vuln-scan.ts". Every one
                *   of those three is false here: a different counter
                *   (`fabricatedPaths`), a different cause (the model cited files
                *   that do not exist), and an opposite remedy (widening the
                *   allowlist would only admit more inventions; the transport is
                *   what needs fixing). Reusing it would also contradict the
                *   attribution argument this file already makes for
                *   `fabricatedPaths` being a separate counter from `count`.
                *
                *   NOT `llm_output_unparseable`. The output parsed FINE — complete
                *   `<finding>` blocks with every field present. That state is
                *   INDETERMINATE ("we cannot tell what the model found"); this one
                *   is determinate ("we know exactly what it produced, and none of
                *   it is about this code"). It also outranks this one for that
                *   reason, per §12.14's unknown-must-not-outscore-a-known rule.
                *
                *   NOT `llm_no_files_read`. That state's predicate is an EMPTY read
                *   log — the analyzer opened nothing at all. Here the analyzer DID
                *   read; what it then reported was about files it never opened.
                *   Sibling states, different measurements, and the operator
                *   diagnostic differs: one says "the transport has no tools", the
                *   other says "the transport has tools and the output ignored them".
                *
                *   NOT `llm_stage_error`. Nothing errored. The transport worked, the
                *   agents completed, the model answered.
                *
                *   NOT `no_matching_files`. That member is NOT_APPLICABLE — the one
                *   classification this state must never receive. Nothing about the
                *   TARGET'S CONTENTS caused this; the analyzer's own output did.
                *
                * `success: true`, like its siblings: nothing threw, and the loudness
                * comes from `skipped` plus GAP_REASONS membership.
                */
               'llm_all_paths_fabricated' |
               /**
                * llm-verifier had no confirmed/likely open findings to verify. This is
                * determined by the TARGET'S OWN STATE — nothing went unverified — so it is
                * classified NOT_APPLICABLE, not a gap. Deliberately not `no_matching_files`:
                * the verifier's unit is findings, not files, and reusing that member renders
                * a nonsense string in the dashboard and the Skipped Scanners appendix.
                */
               'no_verifiable_findings' |
               /**
                * REQ-SB-031 — the analyzer was never dispatched because the SCAN PROFILE
                * this scan ran under does not list it.
                *
                * This is the only member in the vocabulary that is reported by the
                * PIPELINE about a scanner that was never invoked, rather than by a
                * scanner about itself. It is the same device REQ-SB-SEC-074 used for
                * `file_inventory_*`: a synthetic `ScannerResult` in the ordinary
                * vocabulary, so it lands in `scanners_executed`, is read back by
                * `toCoverageEntries`, and inherits every read path without a call-site
                * change.
                *
                * The DEFECT it closes: `PROFILE_SCANNERS.standard` lists 12 of the 69
                * fleet analyzers, and the other 57 were previously not mentioned
                * anywhere in the scan record. `assessCoverage` therefore reported
                * "Full coverage: 12 analyzer(s) ran, 0 coverage gaps" and a clean
                * standard scan scored 1000 / excellent — the live `fa535798` shape.
                * Absence of a row was indistinguishable from a row that ran clean.
                *
                * The PROFILE IS NAMED in the accompanying `skipHint` ("not in the
                * 'standard' profile"), not in this enum member: the reason is closed
                * machine vocabulary shared by five declarations, and minting
                * `not_in_profile_standard`, `not_in_profile_quick`, … would make the
                * union open-ended and unmirrorable. `skipHint` is already the
                * per-instance half of this pair, is persisted by `toExecutedEntry`,
                * and is what the dashboard renders (`result.skipHint || meta.hint`).
                *
                * Classified as a GAP, never as not-applicable — see the entry in
                * `GAP_REASONS` for the argument, and for why its gap is pinned to the
                * `supporting` tier instead of the excluded scanner's own tier.
                */
               'not_in_profile' |
               // REQ-SB-075 / REQ-SB-078 — two states this vocabulary could not
               // express, both of which previously arrived as a clean scan.
               /**
                * REQ-SB-075 — `nuclei` resolved NO template root that holds at least one
                * template, so it had no rules to evaluate.
                *
                * The defect: `existsSync('/nuclei-templates')` is *true* for a directory
                * containing only `.gitkeep`, so the scanner passed `-t /nuclei-templates/`,
                * contributed zero templates, and reported a clean DAST scan. A
                * template-less nuclei is not a clean scan — it is a scan that asked no
                * questions.
                *
                * Reported by the scanner about itself, before it runs the tool.
                */
               'no_scanner_templates' |
               /**
                * REQ-SB-078 (ruling Q35) — the analyzer reported `success: true` with zero
                * findings while emitting an output frame that carries no information about
                * whether it ran at all (`''`, `'{}'`, `'[]'`, `'""'`, `'null'`).
                *
                * Reported by the PIPELINE about a scanner, in the same device REQ-SB-031
                * and `file_inventory_*` use — see `non-vacuity-gate.ts`. The record shape
                * is operator ruling Q29's: `success: false` + `skipped: true` + this
                * reason, so the result degrades the verdict instead of inflating it.
                *
                * A GAP, and unambiguously so: we do not know that anything was scanned.
                * That is strictly worse than knowing something was not, which is why it
                * must never be read as a clean result with an unusual label.
                */
               'vacuous_success' |
               /**
                * The tool ran and reported that it could not analyse part of the target
                * (for gosec: package-load / type-check errors, so its SSA taint rules
                * were skipped there). The findings it did produce are kept; the result
                * is a GAP, because "these findings" is not "everything it checks".
                */
               'analysis_incomplete' |
               /**
                * The tool is fetched at scan time (`npx --yes`) and the package registry
                * was unreachable, so it never ran. A GAP: offline is a supported mode,
                * and "could not fetch the analyzer" is not "nothing to report".
                */
               'tool_unavailable_offline' |
               /**
                * The scanner runs code from the scanned repository (an install
                * script, a test suite, a build) and the operator has not set
                * CODEHARDENER_RUN_REPO_CODE=1 (repo-code.ts). A GAP: the analyzer
                * did not run, by the operator's default, not because nothing was there.
                */
               'repo_code_not_opted_in' |
               /**
                * The operator set CODEHARDENER_RUN_REPO_CODE=1, but repository code
                * runs only in the repo-runner container and that is not configured,
                * not running, unhealthy or busy (repo-code-isolation.ts). It never
                * runs in the scanner instead. A GAP: the analyzer did not run.
                */
               'repo_code_isolation_unavailable';
  /** Human-readable hint for resolving the skip (shown in dashboard) */
  skipHint?: string;
  /** Structured audit evidence for compliance reporting */
  evidence?: ScanEvidence;
}

/**
 * One entry from a scan's `scanners_executed` array — the PERSISTED projection of
 * a {@link ScannerResult}.
 *
 * Structurally a subset of the object built by `toExecutedEntry` in
 * services/queue/scan.queue.ts, so that array can be passed straight through
 * to `calculateQualityScore` without any adaptation at the call site.
 *
 * ── WHY IT LIVES HERE AND NOT IN `quality-score.ts` (Q35 item (c), 2026-08-17) ──
 * It was declared in `services/assurance/quality-score.ts` until now, and FOUR
 * independent authors wrote `import { type ScannerCoverageEntry } from
 * '../types/index.js'` against a barrel that never exported it — three TS2305
 * errors plus a fourth in a file its own author committed hours earlier. Commit
 * `b15ff506` repointed all four at the declaration and recorded the durable fix as
 * deliberately deferred: four authors reaching for a type in the barrel is not four
 * coincidences, it is evidence the type is in the wrong place. This is that move.
 *
 * It also eliminates a latent cycle rather than hiding it. The alternative was to
 * re-export from this barrel, which compiles only because both edges HAPPEN to be
 * type-only and TypeScript erases them; `quality-score.ts` imports `createLogger`
 * and `reports/coverage-state.js` at RUNTIME, so the day someone wrote `export {`
 * instead of `export type {`, this barrel would drag the logger and the reports
 * layer into every consumer. Declared here, the edge runs the other way — the
 * direction all 669 other lines of this leaf already observe.
 *
 * `quality-score.ts` re-exports it so its existing consumers are unaffected.
 */
export interface ScannerCoverageEntry {
  scanner: string;
  success: boolean;
  skipped?: boolean;
  skipReason?: string | null;
  error?: string | null;
  /**
   * REQ-SB-061. The scanner's own audit evidence, carried through so the scorer can
   * see HOW MUCH was covered and not merely WHETHER the analyzer ran.
   *
   * Without this the hard-fail rule has nothing to key on: `scanners_executed`
   * already persisted the count, but this interface stopped at the run/skip flags,
   * so an analyzer that succeeded, did not skip, reported no error and read ZERO
   * files was indistinguishable from one that read the whole repository.
   *
   * Optional and read STRICTLY through `quality-score.ts`'s `classifyMeasuredFiles`
   * (REQ-SB-067's classifier): an absent evidence object, an absent count, or a
   * count with no `coverageSource: 'scanner'` provenance all mean NOT MEASURED,
   * which is not the same fact as zero and must never be scored as one
   * (NFR-SB-C005).
   */
  evidence?: { filesAnalyzed?: number | null; coverageSource?: string } | null;
}

/** Auto-detected project context from file globs (populated by detectProjectContext) */
export interface DetectedProjectContext {
  openapi: string[];
  postmanCollections: string[];
  pactContracts: string[];
  dockerComposeFile: string | null;
  dockerfile: string | null;
  /** Detected framework (e.g., 'express', 'django', 'spring-boot') — for future target URL suggestions */
  detectedFramework: string | null;
  /** Suggested dev server port parsed from Procfile/package.json scripts — informational only */
  suggestedDevPort: number | null;
}

export interface NormalizedFinding {
  ruleId: string;
  severity: Severity;
  title: string;
  description: string;
  filePath: string | null;
  lineNumber: number | null;
  columnNumber: number | null;
  codeSnippet: string | null;
  cweId: string | null;
  owaspCategory: string | null;
  fixAvailable: boolean;
  fixDescription: string | null;
  metadata: Record<string, unknown>;
}

/**
 * REQ-SB-052 — ONE LINK OF A MULTI-FILE CITATION CHAIN.
 *
 * `CROSS_ARTIFACT_DIRECTIVE` (`llm-vuln-scan.ts`) instructs the model: "When a
 * finding spans multiple files, cite EVERY file:line in the chain and state what
 * each contributes." Before this type existed there was nowhere for that answer
 * to go — `RawFinding` carries ONE `file`/`line`, so a five-file chain collapsed
 * to its first anchor and the rest survived only as prose inside `description`,
 * truncated at `MAX_FIELD_CHARS`. The row's stated failure mode ("a single-file
 * report at `auth.ts:31` … MUST NOT pass") was therefore the ONLY mode the
 * persistence layer could express.
 *
 * `contribution` is not decoration. It is the second half of what the directive
 * asks for and the half a reader needs: `docker-compose.yml:14` means nothing
 * without "publishes the listener with no auth env var set".
 */
export interface FindingCitationAnchor {
  /** Target-relative path. Sanitized by the producer — never absolute, never `..`. */
  file: string;
  /** 1-based line, or null when the model cited a file without one. */
  line: number | null;
  /** What this link contributes to the chain, in the model's own words. */
  contribution: string | null;
}

/**
 * REQ-SB-052 — THE FOUR MODEL ANCHORS, as one shape.
 *
 * "Anchor" here means a MODEL-PRODUCED SPECIFIC: something only the analyzer that
 * read the code could have said. The defect this closes is that all four were
 * either never persisted or never read back, while generic per-CWE boilerplate
 * (`translator/plain-language.ts` `CWE_EXPLANATIONS`) was rendered in their place
 * and rendered FIRST.
 *
 * Every consumer (SARIF, markdown, the REST payload the dashboard reads) MUST
 * source these from `readModelAnchors` in `services/reports/finding-anchors.ts`
 * rather than re-deriving them, so three surfaces cannot disagree about what the
 * model actually said.
 */
export interface FindingModelAnchors {
  /** A1 — the model's own analysis prose (`findings.description`). */
  narrative: string | null;
  /** A2 — every `file:line` in the chain BEYOND the primary location. */
  citationChain: FindingCitationAnchor[];
  /** A3 — entry→sink steps the model spelled out. */
  dataflowSteps: string[];
  /** A4 — the model's concrete attack narrative and confidence reasoning. */
  evidence: string[];
  /**
   * The canned per-CWE paragraph, kept but DEMOTED. Non-null only when it is
   * genuinely boilerplate (i.e. it differs from the model's own description);
   * when the translator had no CWE mapping it echoes the description back, and
   * echoing it a second time as "generic" would be a lie.
   */
  genericCweProse: string | null;
  /** True when at least one anchor survived — lets a consumer skip empty sections. */
  hasModelAnchors: boolean;
}

// Dashboard summary
export interface DashboardSummary {
  qualityScore: number;
  scoreTrend: 'up' | 'down' | 'stable';
  projectCount: number;
  openFindings: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  scansThisMonth: number;
  scanLimit: number | null;
  recentScans: Scan[];
  recentProjects: Project[];
  criticalFindings: Finding[];
}

// ============================================================================
// LLM Assurance Scanners (defending-code-reference-harness integration)
// Row shapes for migration 020 tables. DB access is raw parameterized `sql`
// (no Drizzle pgTable layer); these interfaces describe the result rows.
// ============================================================================

/** A single threat parsed from THREAT_MODEL.md section 4 (harness schema.md contract). */
export interface ParsedThreat {
  id: string;
  title: string;
  actor: string;
  surface: string;
  /** Section-2 asset(s) this threat compromises. */
  asset: string;
  impact: 'low' | 'medium' | 'high' | 'critical' | 'existential';
  likelihood: 'very_rare' | 'rare' | 'possible' | 'likely' | 'almost_certain';
  status: 'unmitigated' | 'partially_mitigated' | 'mitigated' | 'risk_accepted';
  /** Current mitigations, or "none". */
  controls: string;
  /** CVE/issue/commit ids instantiating this threat; may be empty. */
  evidence: string;
}

/** Row shape for the threat_models table. */
export interface ThreatModelRow {
  id: string;
  projectId: string;
  /** THREAT_MODEL.md markdown (harness schema.md contract) */
  content: string;
  /** Parsed section 4 threats (stored as a JSON string in threats_json) */
  threats: ParsedThreat[];
  /** Staleness-detection hash of the file inventory */
  sourceInventoryHash: string;
  modelUsed: string;
  generatedAt: Date;
  updatedAt: Date;
}

/** Row shape for the candidate_patches table. */
export interface CandidatePatchRow {
  id: string;
  findingId: string;
  scanId: string;
  /** Unified diff (rendered only inside fenced ```diff blocks) */
  patchDiff: string;
  rationale: string;
  /** LLM self-assessment (build / exploit-path-closed / tests / bypass) — unverified */
  validationNotes: string;
  modelUsed: string;
  status: 'proposed' | 'accepted' | 'rejected';
  createdAt: Date;
}
