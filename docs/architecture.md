# Architecture

## System Overview

Code Hardener is a security assurance platform for AI-first developers. It provides automated security scanning, vulnerability management, finding enrichment, cryptographic attestation, and compliance reporting through a unified API, MCP protocol, and web dashboard.

The platform integrates 69 unique security tools (71 SCANNER_MAP entries including 2 aliases) into a single "Assurance Layer" that requires zero configuration -- it auto-detects languages, selects appropriate scanners, enriches findings with code analysis, and produces a quality score (0-1000).

## Service Architecture

| Service | Role | Internal Port | Default External Port |
|---------|------|---------------|----------------------|
| `postgres` | PostgreSQL 16 -- single instance, 3 databases | 5432 | 5432 |
| `redis` | BullMQ job queue + cache (Redis 7) | 6379 | 6379 |
| `backend` | Express API server + MCP SSE endpoint | 4000 | 4000 |
| `scanner` | BullMQ worker -- executes the scan pipeline (69 analyzers registered; Grype, Checkov, Newman, BackstopJS, Pa11y, Dockle, Poutine, LicenseFinder and cdxgen are installed only in the scanner-extended image, Playwright in neither) | - | - |
| `dashboard` | Next.js 16 web UI (App Router) | 3000 | 3001 |
| `n8n` | Workflow automation, optional (starts scans on Git events, post-scan steps); scans nothing itself | 5678 | 5678 |
| `defectdojo` | Vulnerability management UI (optional, profile-gated) | 8080 | 8083 |
| `migrate` | One-shot container: applies new database changes; backend and scanner wait for it | - | - |
| `init` | One-shot container: imports n8n workflows | - | - |
| `repo-runner` | Runs repository code steps the scanner sends it (optional, profile `repo-code`) | - | - |
| `repo-egress` | HTTP proxy: the repo-runner's only way out, to package indexes and `REPO_CODE_EGRESS_ALLOW` (optional, profile `repo-code`) | - | - |
| `llm-runner` | Claude Code CLI + `claude -p` bridge for the AI stages (optional, profile `llm-runner`) | - | - |
| `llm-runner-init` | One-shot: makes the runner's secrets volume writable by its uid (profile `llm-runner`) | - | - |

The core services communicate over a shared `codehardener` Docker bridge network. The optional runner services are not on it: `llm-runner` is on `llm_runner` (shared only with `scanner`), `repo-runner` and `repo-egress` are on the internal `repo_code` network (shared with `scanner`; `repo-egress` also on `repo_egress`), and `llm-runner-init` has no network. The scanner container has no exposed ports -- it connects to PostgreSQL and Redis directly and processes jobs from the BullMQ queue.

**Key architectural split**: The backend queues scan jobs via `addScanJob()`. The scanner container runs the actual pipeline via `runScanPipeline()`. Rebuilding `backend` alone does NOT update pipeline logic -- you must rebuild `scanner`.

## Databases

Single PostgreSQL 16 instance hosts three databases:

| Database | Owner | Purpose |
|----------|-------|---------|
| `codehardener` | Application | 42 tables -- core application data |
| `defectdojo` | DefectDojo | Managed by DefectDojo migrations |
| `n8n` | n8n | Managed by n8n |

### Core Tables (codehardener database)

| Table | Purpose |
|-------|---------|
| `users` | User accounts |
| `oauth_accounts` | OAuth provider links (GitHub, GitLab) |
| `projects` | Scan targets with DAST context (target_url, container_image, etc.) |
| `scans` | Scan executions with scores, profiles, code analysis summaries |
| `findings` | Security findings with enrichment data (exploitability, reachability, dataflow) |
| `finding_suppressions` | Project-level auto-suppression rules |
| `attestations` | Cryptographic scan attestations (Ed25519; Sigstore if cosign signing succeeds) |
| `api_keys` | API authentication keys |
| `policies` | Security policy definitions |
| `policy_rules` | Ordered rules within policies |
| `webhooks` | Webhook configurations |
| `webhook_deliveries` | Webhook delivery logs |
| `reports` | Generated compliance reports |
| `badges` | Embeddable quality score badges |
| `integrations` | Third-party integration configs |
| `teams` | Team organizations |
| `team_members` | Team membership |
| `team_invites` | Pending team invitations |
| `notifications` | User notifications |
| `notification_preferences` | Per-user notification settings |
| `subscriptions` | Billing subscriptions |
| `invoices` | Billing invoices |
| `payment_methods` | Stored payment methods |
| `audit_log` | Defined for a security audit trail; nothing writes to it |
| `refresh_tokens` | JWT refresh tokens |
| `code_analysis_results` | Cached CA module output |
| `brd_analysis_results` | BRD analysis output |
| `generated_test_cases` | Test generator output |
| `github_connections` | GitHub app connections |
| `github_oauth_states` | OAuth CSRF state tokens |
| `github_repositories` | Synced GitHub repositories |
| `github_webhook_events` | GitHub webhook event log |
| `registry_credentials` | Encrypted container registry credentials |
| `oauth_audit_log` | OAuth operation audit trail |
| `applied_migrations` | Which files of `postgres/migrations/` this database has (`scripts/migrate.sh`) |
| `schema_migrations` | Older version list, no longer used |
| `threat_models` | Per-project LLM threat models (migration 023) |
| `candidate_patches` | Proposed LLM patch suggestions (migration 023) |
| `consent_events` | LLM-analysis consent ledger: who set it, when, against which disclosure (migration 027) |
| `sso_configurations` | SAML IdP settings per team (migration 019) |
| `sso_sessions` | SAML auth flow state (migration 019) |
| `processing_records` | GDPR Article 30 records of processing activities (migration 019) |
| `saml_assertion_replay` | Single-use SAML assertion IDs (migration 024) |

**Migrations**: `postgres/migrations/` contains migrations 002-019 and 023-031 (there is no 020-022; 007 consolidated earlier migrations). `init.sql` holds the schema of a new install and records which of them it contains. `scripts/migrate.sh` (Compose service `migrate`, Helm schema Job) runs each file that is not recorded in `applied_migrations`, once, in one transaction.

**Conventions**: All string columns use TEXT (not VARCHAR) for findings/scan data. No Drizzle ORM schema -- raw SQL via tagged templates. Mixed `db.execute(sql\`...\`)` and `pool.query()` patterns.

## Scan Pipeline

The scan pipeline runs inside the scanner container. The full execution flow:

```
prepareScanTarget        Clone/pull repository into /scan-target
        |
collectFileInventory     Count and categorize all files (audit evidence)
        |
runCodeAnalysis          CA-001 languages, CA-002 frameworks, CA-003 endpoints,
        |                CA-004 auth patterns, CA-005 dataflows
        |
detectProjectContext     Auto-detect OpenAPI specs, Postman collections, Pact contracts,
        |                Dockerfiles, CI configs
        |
checkTargetHealth        Verify targetUrl is reachable (for DAST scanners)
        |
augmentScannersWithContext  Add DAST/API scanners based on detected context
        |
runScanners              Execute scanners in parallel batches (default: 5 concurrent)
        |                └─ llm-threatmodel (if deep/full profile + transport + opt-in)
        |                └─ llm-vuln-scan (if deep/full profile + transport + opt-in)
        |
enrichFindings           Reachability + dataflow + exploitability enrichment
        |
insertFindings           Store findings with deduplication (3-layer)
        |
applySuppressions        Framework-aware + project-level suppression rules
        |
llm-triage               N-vote verify, dedupe, FP exclusion, recalibration (any profile; transport + opt-in)
        |
LLM verification         Claude Haiku exploit verification (any profile; transport + opt-in, non-fatal)
        |
calculateQualityScore    Compute raw + adjusted scores with bonuses
        |
createAttestation        Sign with the local Ed25519 key (cosign is tried first; it does not succeed in the shipped images)
        |
importToDefectDojo       Push results to DefectDojo (if enabled, non-fatal)
        |
llm-patch                Generate candidate patch suggestions, last (any profile; transport + opt-in)
```

llm-triage and LLM verification change finding status and severity, so they run before the score and the attestation; llm-patch changes neither, so it runs last (`backend/src/services/queue/scan.queue.ts`). All three run on any profile when an LLM transport is chosen and configured (`llmVerifyEnabled`) and the project opted in; only llm-threatmodel and llm-vuln-scan are profile members (`deep` and `full`).

### n8n Delegation

When `N8N_ENABLED=true`, the worker first attempts to delegate the scan to n8n via webhook. If n8n is unavailable, it falls back to the local pipeline. In the shipped compose files `N8N_ENABLED` is passed only to the `backend` service; the scan worker (the `scanner` service, `backend/src/worker.ts`) does not receive it, so scans run in the local pipeline. `N8N_ENABLED` is parsed with `z.coerce.boolean()` (`backend/src/config/env.ts`), so any non-empty value, including `false`, reads as on. The shipped scan orchestrator refuses a delegated scan, so the worker then runs it in its local pipeline. n8n calls the backend via `/internal/*` routes authenticated with `X-Internal-API-Key`; its scan workflows start queue scans with `POST /internal/scans`, which the scanner service runs like any other.

### LLM Assurance Layer (defending-code-reference-harness integration)

Four-stage static analysis using Claude (llm-threatmodel and llm-vuln-scan in the `deep` and `full` scan profiles; llm-triage and llm-patch on any profile), run when the project has `llm_analysis_enabled=true` (default false; protects source code privacy) AND the operator has chosen an LLM transport with `LLM_TRANSPORT` and configured it. Neither is configured or chosen by default (`docs/AI-TRANSPORTS.md`): route A is an operator-set `ANTHROPIC_API_KEY`; route B is the optional `llm-runner` container, which runs the `claude -p` bridge on the operator's own Claude sign-in:

**Stages:**

1. **llm-threatmodel** (`runScanners` phase): Generates or refreshes a persistent per-project threat model (THREAT_MODEL.md, 8-section harness contract). Staleness detected via file inventory hash. Context-seeded from code-analysis results (CA-001 through CA-005). Emits info-level findings for unmitigated critical/high threats. Zero API calls on stale check (reuses cached model).

2. **llm-vuln-scan** (`runScanners` phase): Threat-model-scoped static review. Extracts focus areas from threat model (capped at `LLM_SCAN_MAX_FOCUS_AREAS`, default 8), fans out Sonnet agent-loop calls per focus area (concurrency 3), parses `<finding>` XML output. Light deduplication on file:line+category. Confidence-pass second-opinion scoring via Haiku (skippable). Falls back to quick recon mode if threat model unavailable.

3. **llm-triage** (after `applySuppressions`, before the score): N-vote verification (default 3 independent Haiku votes per finding, majority verdict). Cross-scanner deduplication (collapses Semgrep + llm-vuln-scan on the same sink; richer finding retained). Test-file FP exclusion via content patterns. Threat-model recalibration (findings on unmitigated surfaces rank up; deprioritized surfaces rank down). Triaged findings bypass the single-shot `llm-verifier` call.

4. **llm-patch** (last, after `createAttestation` and the DefectDojo import): Generates candidate patch diffs for verified/confirmed findings (Sonnet agent loop, `LLM_PATCH_MAX_FINDINGS` default 5). Stored as `proposed` patches in `candidate_patches` table; never auto-applied. Includes rationale and validation notes (build/exploit-path-closed/tests/bypass checklist). Exposed via `GET /api/v1/findings/:id/patches`.

**Security & Cost Controls:**

- **Gating**: All stages require the project-level `llm_analysis_enabled` opt-in. Without it no stage runs, on either transport.
- **Transport, and what it transmits** (REQ-SB-073): one rule, `decideLlmTransport` in `llm-transport.ts`, chooses the transport for every stage: a transport is used only when `LLM_TRANSPORT` (`api-key` or `runner`) names it and it is configured; with `LLM_TRANSPORT` empty nothing is used even if a key or runner URL is present, and with the chosen one not configured the stages skip (`llm_transport_misconfigured`); there is no fallback to the other. On the runner transport the scanner calls the `claude` CLI in the `llm-runner` container over `CLAUDE_BRIDGE_URL` (`llm-agent.ts`). That path is **single-shot with no file tools**, so no file contents leave the container — only prompt metadata (file paths, line numbers, CWE ids, scanner titles/descriptions, code-analysis summary), and egress occurs under the host operator's Claude credentials. With `ANTHROPIC_API_KEY` as the transport, the container-side tool loop **does** transmit the file contents it reads to `api.anthropic.com`. With neither configured the stages skip (`no_llm_api_key`) and transmit nothing.
- **Path confinement**: llm-agent.ts tools (`read_file`, `list_files`, `grep`) are path-confined to scan target directory; symlink/`..` escape attempts rejected; realpath validation. These exist on the direct-API transport; the bridge transport offers no tools at all.
- **Secret redaction**: Tool output (all three tools) passes regex redactor for AWS keys, private-key blocks, bearer/API tokens before inclusion in prompts.
- **Untrusted framing**: Scan-target content delimited in prompts as untrusted data; system instructions in separate `system` parameter; no instruction-following in user blocks.
- **Markdown injection safety**: LLM-sourced fields in reports (threat model, patch metadata, validation notes) escape via `escapeMarkdownField()` helper; patch diffs render in fenced blocks with embedded-fence neutralization.
- **Token budget**: Per-scan aggregate `LLM_SCAN_MAX_TOTAL_TOKENS` (default 2000000) shared across all stages; exhaustion → remaining stages skip with `skipReason: 'llm_budget_exhausted'`. The threat-model stage is reserved a bounded slice via `LLM_THREATMODEL_MAX_TOKENS` (default 150000) so it cannot drain the shared pool and starve later stages; an incomplete threat-model run persists nothing and skips with `llm_threatmodel_incomplete` rather than caching narration.
- **Patches never auto-applied**: Patch `status` (`proposed`/`accepted`/`rejected`) is metadata only; no code path exists to apply patches server-side.

**Configuration environment variables** (all optional, safe defaults):
- `LLM_SCAN_MODEL` (Sonnet for vuln-scan + patches)
- `LLM_THREATMODEL_MODEL` (Haiku for threat model)
- `LLM_SCAN_MAX_FOCUS_AREAS`, `LLM_SCAN_MAX_TOKENS_PER_AREA`, `LLM_SCAN_CONFIDENCE_PASS` (confidence scoring)
- `LLM_TRIAGE_MAX_FINDINGS`, `LLM_TRIAGE_VOTES` (voting)
- `LLM_PATCH_MAX_FINDINGS` (patch generation)
- `LLM_SCAN_MAX_TOTAL_TOKENS` (aggregate circuit-breaker, default 2000000)
- `LLM_THREATMODEL_MAX_TOKENS` (per-stage reservation for threat-model generation, default 150000)

**Database tables** (migration 023):
- `threat_models`: Per-project persistent threat models (id, project_id, content, threats_json parsed from section 4, source_inventory_hash for staleness, model_used, timestamps).
- `candidate_patches`: Proposed fixes (id, finding_id, scan_id, patch_diff, rationale, validation_notes, model_used, status: proposed|accepted|rejected, created_at).

**Premium/Enterprise feature**: Positioned as part of Code Hardener's Premium and Enterprise tiers (requires an operator-configured transport: `ANTHROPIC_API_KEY` or the optional `llm-runner` bridge container).

## Scanners

### Scanner Registry

69 unique scanners registered in `SCANNER_MAP` (71 entries with 2 aliases: `semgrep` -> `opengrep`, `eslint` -> `eslint-security`).

| Category | Scanners | Count |
|----------|----------|-------|
| **SAST** | Opengrep, Bandit (Python), Gosec (Go), ESLint Security (JS/TS), PMD (multi-language) | 5 |
| **DAST** | Nuclei, OWASP ZAP, sqlmap (SQL injection testing), dalfox (XSS scanning), ffuf (web fuzzing) | 5 |
| **SCA / Container** | Trivy, Grype, Dockle, Hadolint (Dockerfile linting) | 4 |
| **Secrets** | Gitleaks | 1 |
| **IaC** | Checkov | 1 |
| **Load Testing** | Locust, Artillery | 2 |
| **API Testing** | Newman, Pact, RESTler, Schemathesis, Keploy | 5 |
| **Browser / Visual** | Playwright, BackstopJS, Pa11y, axe-core (WCAG accessibility), lychee (link checking) | 5 |
| **Supply Chain** | Syft (SBOM), Cosign, Socket (supply chain attack detection) | 3 |
| **Mutation Testing** | Stryker (JS/TS), mutmut (Python), pitest (Java) | 3 |
| **Test Runners** | Jest (JS/TS), pytest (Python), c8 (code coverage) | 3 |
| **Property-Based Testing** | fast-check (JS/TS), Hypothesis (Python) | 2 |
| **AI Code Quality** | DeepEval, package-validator (hallucinated packages), Giskard (LLM vulnerability testing) | 3 |
| **Threat Modeling** | STRIDE threat model analyzer | 1 |
| **LLM Assurance** | llm-threatmodel (persistent per-project threat model), llm-vuln-scan (threat-model-scoped static vulnerability review) | 2 |
| **Code Quality** | Knip (dead code), Oxlint (fast linter), jscpd (copy-paste), Ruff (Python), PHPStan, typos, Vale (prose), libyear (dependency freshness) | 8 |
| **CI/CD Security** | Actionlint (GitHub Actions), Poutine (pipeline security), OpenSSF Scorecard, Kubeconform (K8s validation), KubeLinter (K8s security) | 5 |
| **SCA / Compliance** | cargo-audit (Rust), Spectral (OpenAPI linting), dotenv-linter, license-finder, cdxgen (CycloneDX SBOM), ScanCode (license snippets) | 6 |
| **Fuzz Testing** | AFL++ | 1 |
| **Chaos** | Toxiproxy (chaos config) | 1 |
| **Policy** | OPA, Conftest | 2 |
| **Test Generation** | selenium-gen (Selenium test generator) | 1 |

**Removed scanners**: detect-secrets (redundant with Gitleaks), garak (minimal value), pip-audit (redundant with Trivy+Grype), k6 (AGPL-3.0 license incompatible), and, in v2, in-toto, Allure, WireMock, Falco, Flyway and Gatling.

### Scan Profiles

`PROFILE_SCANNERS` (`backend/src/services/scanners/pipeline.ts`) defines 19 profiles. `POST /api/v1/scans` accepts every one of them, plus `auto`; its list is built from `PROFILE_SCANNERS` (`REQUESTABLE_PROFILES`), so the two cannot drift. Before 0.2.4 the endpoint rejected `ai-code-quality`, `database`, `chaos`, `pr`, `pre-commit`, `compliance`, `usability` and `unit-test` with 422, although MCP and the dashboard's scan form offered them.

| Profile | Scanners | Use Case |
|---------|----------|----------|
| `quick` | 2 | Fast feedback (~30s) -- gitleaks, trivy |
| `standard` | 12 | Regular development (~2-5 min) |
| `comprehensive` | 59 | Releases/audits (~10-15 min) |
| `security` | 22 | Security-focused scan |
| `api` | 7 | API testing focused |
| `performance` | 2 | Load testing -- locust, artillery |
| `frontend` | 7 | Browser, accessibility, visual testing |
| `supply-chain` | 12 | SBOM, attestation, license, container |
| `ai-security` | 9 | AI/LLM-specific security risks |
| `ai-code-quality` | 26 | Purpose-built for AI-generated codebases |
| `database` | 2 | Database/migration security |
| `chaos` | 3 | Chaos/resilience testing |
| `pr` | 7 | Pull request checks |
| `pre-commit` | 6 | Pre-commit checks |
| `compliance` | 16 | SBOM, license, policy, CI/CD and container compliance |
| `usability` | 7 | Accessibility, visual and link checking |
| `unit-test` | 8 | Unit, coverage, mutation and property-based testing |
| `deep` | 61 | `comprehensive` + llm-threatmodel + llm-vuln-scan |
| `full` | 69 | All unique scanners (aliases excluded) |

Additionally, the `auto` profile auto-detects languages via `detectLanguages()` and selects appropriate scanners, falling back to `standard` if detection fails.

### DAST Context & Scanner Maximization

Projects can configure DAST context to unlock scanners that would otherwise skip:

| Context Field | Unlocks | Storage |
|---------------|---------|---------|
| `target_url` | ZAP, Nuclei, Pa11y (on DAST profiles) | projects.target_url |
| `container_image` | Dockle (container hardening) | projects.container_image |
| `openapi_spec_path` | Spectral, Schemathesis, RESTler (on DAST profiles) | projects.openapi_spec_path |
| `auth_config` | Authenticated DAST scanning | projects.auth_config (encrypted JSONB) |
| `registry_credentials` | Private registry image pulling | registry_credentials table (encrypted) |

The `buildScanContext()` helper (`services/scan-context.ts`) fetches and decrypts project context for all scan entry points. The `augmentScannersWithContext()` function adds relevant scanners to profiles based on detected context. Scanners that skip due to missing context return structured `skipReason`/`skipHint` fields visible in the Scanner Coverage UI.

## Finding Enrichment Pipeline

Post-scan intelligence layer that reduces false positives. Runs after scanner execution but before score calculation:

```
1. Code Analysis (CA-001 through CA-005)
   |  Languages, frameworks, endpoints, auth patterns, dataflows
   |
2. Framework-Aware Suppressions
   |  Auto-suppress known FPs (e.g., Django ORM -> SQL injection, React JSX -> XSS)
   |
3. Reachability Filtering
   |  File-level import graph tracing from HTTP/CLI entry points
   |  Tags findings as reachable/unreachable
   |
4. Dataflow Cross-Reference
   |  Matches findings against CA-005 dataflow sinks (line proximity = 5)
   |  Auto-suppresses findings where sanitization is confirmed
   |
5. Exploitability Scoring
   |  Classifies each finding: confirmed / likely / theoretical / unlikely
   |  Matrix: reachable + dataflow + auth + external accessibility
   |
6. LLM Verification (Premium)
   |  Claude Haiku adversarial exploit path analysis
   |  Only for confirmed/likely findings, max 10 per scan
   |  Requires one transport: ANTHROPIC_API_KEY, or the llm-runner bridge (CLAUDE_BRIDGE_URL)
```

### Exploitability Matrix

| Classification | Criteria |
|----------------|----------|
| **confirmed** | Reachable + unsanitized dataflow + externally accessible + no auth |
| **likely** | Reachable + unsanitized + auth-protected, OR reachable + no dataflow + external + no auth |
| **theoretical** | Reachable but sanitized, OR reachable with no dataflow match |
| **unlikely** | Unreachable, OR sanitized + behind auth |

### Finding Deduplication

Three-layer dedup prevents duplicate findings:

1. **In-memory Set** in `scan.queue.ts` -- same `scanner:ruleId:title:filePath:lineNumber` within a scan
2. **DB unique index** `idx_findings_unique_per_scan` -- constraint violation catch
3. **Prior status carry-forward** -- batch-fetch dismissed findings from previous scans of the same branch via `batchGetPriorDismissedStatuses()` (single query, not N+1)

## Quality Score System

**Base score**: 1000 points

### Penalty Calculation

Uses square-root scaling: `penalty = weight * sqrt(count)`, capped per severity.

| Severity | Weight | Cap | Example: 1 finding | Example: 10 findings |
|----------|--------|-----|--------------------|-----------------------|
| Critical | 200 | 450 | -200 pts | -632 (capped at -450) |
| High | 60 | 300 | -60 pts | -190 pts |
| Medium | 18 | 250 | -18 pts | -57 pts |
| Low | 4 | 150 | -4 pts | -13 pts |
| Info | 1 | 20 | -1 pts | -3 pts |

### Severity Ceilings

Hard caps regardless of bonuses:

- Any **critical** finding -> max score 600 ("Moderate")
- Any **high** finding -> max score 800 ("Good")

### Quality Bonuses (12 bonuses, 280 points max)

| Bonus | Points | Condition |
|-------|--------|-----------|
| SBOM Generated | 25 | Syft ran successfully |
| Signed Attestation | 30 | Sigstore/Ed25519 signing succeeded and the coverage assessment was evaluated with 0 gaps (REQ-SB-029) |
| Clean Secrets Scan | 20 | Gitleaks ran with 0 findings |
| Clean IaC Scan | 15 | Checkov ran with 0 findings |
| Supply Chain Verified | 25 | Cosign or in-toto ran successfully |
| Defense in Depth | 10 | Project has used 2+ scan profiles historically |
| Strong Mutation Score | 30 | Mutation testing score >= 70% |
| All Packages Verified | 25 | package-validator ran with 0 findings |
| Clean License Scan | 20 | ScanCode ran with 0 findings |
| No Confirmed Exploits | 25 | All enriched findings are theoretical/unlikely |
| All Tests Passing | 30 | Jest/pytest ran with 0 failures |
| High Test Coverage | 25 | Test coverage >= 80% across all runners |

**Total**: 280 possible bonus points

### Quality Levels

| Range | Level |
|-------|-------|
| 900-1000 | Excellent |
| 750-899 | Good |
| 500-749 | Moderate |
| 250-499 | Poor |
| 0-249 | Critical |

### Dual Scoring

Each scan produces two scores:

- **score** (adjusted): Based on open findings only (after suppressions). Displayed in dashboard.
- **score_raw**: Based on all findings regardless of status. Used for diagnostics.

The `findings_count` JSONB stores both: top-level counts are open-only (for dashboard), `.raw` nested object contains all findings (for diagnostics).

## Attestation

Cryptographic attestation follows the in-toto attestation format:

1. **Sigstore** (tried first): `cosign sign-blob`. It does not succeed in the shipped images: the backend image has no
   `cosign`, and the scanner image's `cosign` (v3.1.4) rejects the arguments it is given (it requires `--bundle`).
2. **Ed25519** (what signs every attestation in the shipped stack): a local key pair generated at
   `$SIGNING_KEYS_DIR/attestation-signing.pem`

Attestations are stored in the `attestations` table (the predicate in `attestation_json`) with optional signature,
certificate, and Rekor log ID. The predicate's `type` is its version; every stored version is still read and verified
as itself (`predicateVersion`, `backend/src/services/assurance/attestation.ts`):

| Version | Written by | Carries |
|---------|------------|---------|
| `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v1` | before 0.2.0 | scan metadata with a flat `scannersUsed` list, findings summary, score, quality level |
| `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v2` | 0.2.0, 0.2.1 | v1 without `scannersUsed`, plus `analyzers` (executed / notExecuted / excluded), `coverage`, `transport`, `consent` |
| `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3` | 0.2.2 and later | everything v2 carries, plus `leftOut` |

`leftOut` (v3) is what the scan left out by default, emitted on every v3 predicate:

- `recorded`: `false` when the scan's stored result has no `_finding_intake` row (stored before 0.2.2, or imported):
  the list is then empty because nothing was recorded, not because nothing was left out.
- `entries`: one per stored `evidence.leftOut` entry, `{ scanner, rule, count, countKind, unit, source }`, where
  `scanner` is the analyzer or the pipeline stage (`_file_inventory`, `_finding_intake`), `count` is `null` when not
  counted, and `countKind` says what a number claims: `exact`; `lower-bound` (at least this many: the counting stopped
  short, e.g. a file listing cut at its limit); `partial` (at least this many: the count is of one part of what the
  rule leaves out, and the scan's `what` names the part not counted, e.g. files under `vendor/`); `upper-bound` (at most
  this many: the count is of what the rule can set aside, e.g. the fingerprints a `.gitleaksignore` lists). `null` when
  `count` is. Sorted by `scanner`, then `rule` (then `unit`, `source`, `count`, `countKind`). Example:
  `{ "scanner": "_file_inventory", "rule": "file-inventory.skip-dir-node-modules", "count": 19034, "countKind": "exact", "unit": "files", "source": "backend/src/services/scanners/file-walk.ts DEFAULT_EXCLUDED_DIRS, ..." }`.
  `what`, `why` and `examples` are not signed (`examples` and `what` carry scan-target text, and the two texts would
  roughly double the predicate); they are served for the same scan by `GET /scans/:id` and in the reports.
- `malformedDropped`: stored entries dropped as malformed, per scanner.
- `dismissedByDefaultRule`: findings stored dismissed that a default rule set aside (marked `metadata.defaultExclusion`,
  whatever their reason: one carried forward from an earlier scan's dismissal counts too; or, without the mark, with
  an `[Auto] Default exclusion` reason), per scanner and rule, read when the attestation is built; `null` when that
  read failed.

The entries are read from the stored results by the same reader as the scan API and the reports
(`backend/src/services/reports/left-out-rows.ts`), by its rules: a result is read when its run produced one (completed,
or partial: skipped as `analysis_incomplete`, its findings kept), not when it was skipped for another reason or failed;
an entry with a count that is not `null` or a non-negative integer is malformed (dropped and counted in
`malformedDropped`); a number stored without `countKind` whose `what` says it is not the whole effect ("lower bound",
"not counted", ...) is read as not counted.

Local Ed25519 signing payload: v1 signs `id:scanId:subjectDigest` (the predicate is not bound); v2 and v3 append
`sha256(canonicalJson(predicate))`, so every field of the predicate, `leftOut` included, is bound. The subject digest
is computed the same way for every version (`scanId`, `projectId`, findings, score, timestamp).

Verification (`GET /api/v1/attestations/:id/verify`) checks a local Ed25519 signature against this server's own key (the
key pair under `$SIGNING_KEYS_DIR`), not against the public key stored in the attestation's row: that key sits in the
same row as the predicate, so anyone able to write the database could otherwise re-sign a rewritten predicate with a
key of their own (before 0.2.2 such a forgery verified). An attestation whose stored key is not this server's key is
reported as "Signed by a key this server does not hold" and is not valid: after the key pair is replaced, attestations
signed with the old key no longer verify on this server. A server with no key verifies nothing; verifying never
creates a key.

Signing an unsigned attestation later (`POST /api/v1/attestations/:id/resign`, and `POST /api/v1/attestations` when it
finds an unsigned attestation for the scan) never signs the stored predicate. The API builds the attestation again from
the scan's stored data with the builder `POST /api/v1/attestations` uses, and compares the stored predicate with it,
section by section. If any section differs (the row was changed in the database, the scan's findings or score changed
since, or the row was written by an earlier version: a v1 or v2 predicate), nothing is signed or written and the call
returns 409 naming the sections; there is then no signed attestation for that scan, and a new scan gets one. If none
differs, the built attestation is signed and stored under the same id, with its own subject digest and timestamp
(`created_at` becomes the time of signing). Five fields are not compared, because they record when and where an
attestation was built and cannot be derived again: `scanMetadata.startTime` and `endTime` (the worker stamps its own
clock; the API uses the scan's `started_at` and `completed_at`), `consent.observedAt`, and
`transport.bridgeUrlConfigured` and `apiKeyConfigured`. The stored values of those fields are never signed: the signed
predicate carries the values the API derives at signing. For `coverage` the stored predicate may carry either the scan's
stored assessment (`scans.coverage_assessment`, what the worker attests) or the one recomputed from
`scans.scanners_executed` (what `POST /api/v1/attestations` attests); any other value differs.

The scan worker signs the attestation of every completed scan; the API verifies it. Both must therefore hold the same
key pair. In `docker-compose.yml` and `docker-compose.prod.yml` they share the `signing_keys` volume: the `backend`
service (the API) mounts it at `/data/keys` (`SIGNING_KEYS_DIR=/data/keys`) and the `scanner` service (the worker)
mounts it at `/app/keys`, where it looks when `SIGNING_KEYS_DIR` is unset. Both images run as uid 1001, and whichever
service needs the key first creates it (the other then reads it; creation does not overwrite). Before 0.2.2 the
worker's `/app/keys` was not a volume: it signed with a key of its own that was replaced whenever its container was
recreated. Attestations signed with such a key are reported as "Signed by a key this server does not hold". The Helm
chart (from 0.2.4) gives both pods one key: a Secret, `<release>-codehardener-attestation-signing-key`, generated with
an Ed25519 key on install and kept on upgrade and uninstall, mounted read-only at `/etc/codehardener/signing-keys`
(`SIGNING_KEYS_DIR`) in the backend and scanner pods; `attestation.signingKey.existingSecret` uses a Secret of your
own instead. Before 0.2.4 each pod made its own key, so worker-signed attestations did not verify on the API. The worker container therefore holds the server's signing key; a scanner tool tricked into running code inside
that container could read it (repository code itself runs in the `repo-runner`, which does not mount it).

## MCP Protocol

Two transport modes for AI coding assistant integration:

| Mode | Transport | Auth | Use Case |
|------|-----------|------|----------|
| **stdio** | Direct process | Single-user (default context) | Local dev with Claude Code |
| **SSE** | `GET /mcp/sse` + `POST /mcp/rpc` | JWT (API keys are refused, 403) | Cursor, remote agents, multi-user |

MCP tools: `codehardener_scan`, `codehardener_status`, `codehardener_findings`, plus report generation and project management tools.

## Dashboard

Next.js 16 App Router with 26 pages and 17 reusable components.

### Pages

| Route | Purpose |
|-------|---------|
| `/` | Dashboard overview with quality scores and recent scans |
| `/projects`, `/projects/new`, `/projects/[id]` | Project CRUD with DAST context configuration |
| `/scans`, `/scans/new`, `/scans/[id]` | Scan management and detail views with Scanner Coverage UI |
| `/findings`, `/findings/[id]` | Finding browser with exploitability badges and enrichment data |
| `/reports`, `/reports/[id]` | Compliance report generation and viewing |
| `/attestations`, `/attestations/new`, `/attestations/[id]` | Attestation management |
| `/policies`, `/policies/new`, `/policies/new-draft`, `/policies/[id]` | Security policy configuration |
| `/tests` | Test generation and results |
| `/settings` | General settings |
| `/settings/api-keys` | API key management |
| `/settings/billing` | Subscription management |
| `/settings/integrations` | Third-party integrations |
| `/settings/notifications` | Notification preferences |
| `/settings/team` | Team management |
| `/login` | Authentication |

### Components

`DashboardLayout`, `Sidebar`, `Header`, `Logo`, `StatsCard`, `ScoreGauge`, `SeverityBadge`, `StatusBadge`, `ExploitabilityBadge`, `Pagination`, `EmptyState`, `ErrorBoundary`, `Providers`, `AttestedLeftOut`, `LeftOutByDefault`, `OpenFindingsCard`, `ProjectScoreVerdict`

### Tech Stack

- React Query hooks defined in `useApi.ts` (514 lines)
- Dev mode auth (`NEXT_PUBLIC_DEV_MODE=true` at build time only): the dashboard sends `X-User-Id: dev@codehardener.local`, which the backend honours only with `CODEHARDENER_DEV_HEADER_AUTH=1` outside production; otherwise the dashboard signs in with a JWT
- The API address is read at start (`DASHBOARD_API_URL`, `dashboard/src/lib/api-url.ts`) and reaches the browser as `<html data-api-url>`; other `NEXT_PUBLIC_*` env vars must be build args, not runtime env

## Backend API

Express server with 27 route modules:

`health`, `auth`, `sso`, `projects`, `scans`, `findings`, `reports`, `attestations`, `policies`, `api-keys`, `webhooks`, `notifications`, `integrations`, `team`, `billing`, `badges`, `tools`, `tests`, `test-generator`, `github`, `mcp`, `dashboard`, `prompts`, `gdpr`, `suppressions`, `registry-credentials`, `n8n-hooks`

### Internal API

| Endpoint | Purpose | Auth |
|----------|---------|------|
| `POST /internal/scanners/execute` | Run a specific scanner | X-Internal-API-Key |
| `POST /internal/findings/import` | Bulk import findings | X-Internal-API-Key |
| `POST /internal/policies/evaluate` | Evaluate policies | X-Internal-API-Key |
| `POST /internal/attestations/create` | Create attestation | X-Internal-API-Key |
| `GET /internal/projects/:id/config` | Get project config | X-Internal-API-Key |

## DefectDojo Integration

When `DEFECTDOJO_ENABLED=true`:

- Projects sync to DefectDojo products
- Scan results import as engagements with scan artifacts
- 8 scanners have native DD parsers: Trivy, Bandit, Gitleaks, ZAP, Nuclei, Grype, Checkov, ESLint
- Remaining scanners use Generic Findings Import format

## Policy Engine

Policies contain ordered rules evaluated against scan findings:

| Rule Type | Description | Actions |
|-----------|-------------|---------|
| `severity_threshold` | Max allowed findings per severity | block, warn, ignore |
| `no_secrets` | Block on hardcoded secrets (CWE-798) | block, warn, ignore |
| `max_total_findings` | Cap on total finding count | block, warn, ignore |
| `cwe_blocklist` | Block specific CWE IDs | block, warn, ignore |
| `scanner_required` | Require specific scanner in scan | block, warn, ignore |

## Finding Statuses

| Status | Meaning |
|--------|---------|
| `open` | Active finding requiring attention |
| `fixed` | Remediated by developer |
| `ignored` | Manually dismissed |
| `false_positive` | Confirmed not a real issue (manual or auto-suppressed) |
| `deferred` | Acknowledged but accepted for now |

## Code Analysis Modules

Used for finding enrichment (not standalone scanning):

| Module | Purpose |
|--------|---------|
| CA-001 | Language detection |
| CA-002 | Framework detection |
| CA-003 | Endpoint extraction |
| CA-004 | Authentication pattern detection |
| CA-005 | Dataflow analysis (sources, sinks, sanitization) |

Modules CA-006 through CA-010 exist; CA-006 through CA-008 are skipped during scan enrichment because existing scanners cover their domain (sensitive data -> Gitleaks, dependencies -> Trivy/Grype, infrastructure -> Checkov).

## Worker Configuration

| Setting | Default | Description |
|---------|---------|-------------|
| `SCANNER_TIMEOUT_MS` | 720000 (12 min; `docker-compose.prod.yml` sets 300000, 5 min) | Per-scanner execution timeout |
| `SCANNER_MAX_CONCURRENT` | 5 | Parallel scanner batch size |
| Worker concurrency | 1 | BullMQ concurrent job processing (one scan at a time; see README "Scans run one at a time") |
| Rate limit | 10/min | BullMQ rate limiter |
| Job retries | 3 | Exponential backoff (5s base) |
| Job priority | 1 (quick), 2 (standard), 3 (other) | BullMQ priority queue |
