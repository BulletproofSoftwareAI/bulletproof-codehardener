# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Code Hardener is a security assurance platform for AI-first developers. The platform consists of a **backend** (Node.js/TypeScript), a **dashboard** (Next.js), a **scanner Docker image** (69 analyzers), and supporting infrastructure (PostgreSQL, Redis, BullMQ, n8n).

**Product Vision**: Security-as-a-service for developers using AI coding assistants (Cursor, GitHub Copilot, Claude Code) who lack traditional security expertise. The platform integrates 69 analyzers (`PROFILE_SCANNERS.full`) into a unified "Assurance Layer."

## Repository Structure

```
backend/               # Node.js/TypeScript API server (Express, Drizzle ORM, BullMQ)
  src/
    config/            # Environment config (env.ts)
    controllers/       # Route handlers
    db/                # Database client
    routes/            # Express routes
    services/
      assurance/       # Quality score (0-1000), attestation (Sigstore/Ed25519)
      scanners/        # 69 analyzer implementations (SCANNER_MAP) + pipeline orchestrator
      queue/           # BullMQ scan job processing (scan.queue.ts)
      translator/      # Plain-language finding translation
      test-generator/  # Code analysis modules (CA-001 through CA-010)
      defectdojo/      # DefectDojo integration
      mcp/             # MCP server for Claude/Cursor
      reports/         # PDF/compliance report generation
    types/             # Shared TypeScript types (index.ts)
    utils/             # Logger, helpers
dashboard/             # Next.js 16 (App Router) dashboard
  src/
    app/               # Page routes (/, /projects, /findings, /scans, /reports, /settings)
    components/        # Reusable UI components
    types/             # Dashboard TypeScript types
    lib/               # Utilities
backend/Dockerfile.scanner  # Scanner Docker image (targets scanner, scanner-extended)
postgres/
  init.sql             # Fresh deployment schema
  migrations/          # Incremental SQL migrations (002-031; no 020-022)
docker-compose.yml     # Local dev stack
```

## Key Architectural Concepts

### The Assurance Layer
Core abstraction providing a single interface (prompt, MCP server, skill, or REST API) for security scanning:
- Zero-configuration language detection and scanner selection
- Plain-language finding translation (converts CVE/CWE jargon to human-readable explanations)
- Cryptographic attestation via Sigstore (Cosign, Fulcio, Rekor) with Ed25519 fallback
- Quality score (0-1000) with sqrt penalty scaling and 12 security bonuses

### Integrated Tool Stack (69 analyzers)
- **SAST**: Bandit, Gosec, ESLint Security, PMD, Opengrep, Semgrep
- **DAST**: OWASP ZAP, Nuclei
- **SCA/Container**: Trivy, Grype
- **Secrets**: Gitleaks CLI
- **IaC**: Checkov
- **Load Testing**: Locust, Artillery Core
- **API Testing**: Newman, Pact, RESTler, Keploy, Schemathesis
- **Browser/Visual**: Playwright, BackstopJS, Pa11y, axe-core
- **DAST/Fuzzing**: sqlmap, dalfox, ffuf
- **Property Testing**: fast-check, Hypothesis
- **Coverage**: c8
- **Link Checking**: lychee
- **Supply Chain**: Syft (SBOM), Cosign/Sigstore, package-validator, ScanCode, Socket.dev
- **Mutation Testing**: Stryker, mutmut, pitest
- **Test Runners**: Jest, pytest
- **AI Code Quality** (`ai-code-quality` profile): package-validator (hallucinated packages), DeepEval, knip (dead code), jscpd (duplication), oxlint, ruff, typos, libyear, plus the mutation, property and test-runner tools above
- **Threat Modeling**: STRIDE threat model analyzer
- **Policy/Reporting**: OPA, DefectDojo, Giskard

### LLM Assurance Scanners (defending-code-reference-harness integration)
Four-stage static analysis powered by Claude, gating on opt-in per-project privacy and API key configuration:
- **llm-threatmodel**: Generates/refreshes persistent per-project threat models with THREAT_MODEL.md format (8-section contract). Staleness-detected via file inventory hash. Seeds context from CA-001 through CA-010 code-analysis results. Threat-model info-level findings surface unmitigated critical/high threats in reports.
- **llm-vuln-scan**: Threat-model-scoped static review with focus-area fan-out (Sonnet) + confidence-pass re-ranking (Haiku). Parses `<finding>` XML output, maps to standard Finding schema with CWE categories and metadata. Fallback recon mode if threat model unavailable.
- **llm-triage**: N-vote verification (default 3 independent Haiku votes per finding, majority verdict). Cross-scanner deduplication, test-file FP exclusion, threat-model recalibration. Finds that dispatch to triage bypass the single-shot llm-verifier.
- **llm-patch**: Generates candidate patch diffs for verified findings (Sonnet agent loop). Stored as `proposed` patches, never auto-applied, rendered in reports with unverified disclaimer. Includes rationale + validation notes (build/exploit-path-closed/tests/bypass checklist).

**Configuration**: All four stages are gated by the per-project `llm_analysis_enabled` boolean (defaults false) — no opt-in, no stage runs, on any transport. `llm-threatmodel` and `llm-vuln-scan` are registered in the `deep` and `full` scan profiles only (not `quick`, `standard`, `comprehensive`); `llm-triage`, LLM verification and `llm-patch` run after the pipeline for a scan of any profile when `llmVerifyEnabled` and the project has opted in.

**What is transmitted, and where** (REQ-SB-073 — this text must match the transport in `llm-agent.ts`: `runViaBridge` and `runBoundedAgent`):
- **No transport is configured by default (0.2.2).** The operator chooses one; `docs/AI-TRANSPORTS.md` is the operator guide. One rule decides for every stage (`decideLlmTransport`, `backend/src/services/scanners/llm-transport.ts`): a transport is used ONLY when `LLM_TRANSPORT` (`api-key` | `runner`) names it AND it is configured. `LLM_TRANSPORT` unset means the AI stages are off whatever credentials are present (Compose also passes a key exported in the operator's shell, so presence is not a choice); a credential or runner URL with no choice, or a chosen transport that is not configured, is a fail-closed skip (`llm_transport_misconfigured`) that names the setting, with no fallback to the other. `llmVerifyEnabled` (`config/env.ts`) is the same answer as a boolean.
- **Runner (bridge) transport — opt-in, self-hosted installs only.** The optional `llm-runner` compose service (profile `llm-runner`, `llm-runner/Dockerfile`) runs the pinned, unmodified Claude Code CLI behind `scripts/claude-bridge.mjs`; the scanner reaches it over `CLAUDE_BRIDGE_URL=http://llm-runner:7010` on a network only those two services join. The operator's own sign-in (`CLAUDE_CODE_OAUTH_TOKEN`, from `claude setup-token`) is given to that service alone. This path is **single-shot and given no file tools**, so the model reads no files and **no file contents leave the container on it**. What is transmitted is the prompt: instructions plus metadata — file paths, line numbers, CWE ids, scanner titles and descriptions, and the CA-001–CA-010 code-analysis summary. Egress still reaches Anthropic, under the *host operator's* Claude credentials rather than a product API key. Token counts on this path are **measured, not estimated** (INC-J): the bridge runs `--output-format stream-json` and charges the `usage.input_tokens`/`output_tokens` the CLI's own result frame reports, with `usageEstimated: false`. The chars/4 estimate survives only as a **labelled fallback** (`usageEstimated: true`) for a call that failed before any result frame, a usage block the bridge could not read, or a bridge predating INC-J — never as a silent zero, which would leave the budget ceiling nominally present and actually absent.
- **Direct-API transport — the operator's own `ANTHROPIC_API_KEY`, passed through to `backend` and `scanner` as set.** The bounded agent loop then runs container-side with path-confined `read_file`/`list_files`/`grep`, and the file contents the model reads **are** transmitted to `api.anthropic.com` under that key. Secret redaction applies to tool output.
- **Neither configured** (the default): every stage reports a structured `no_llm_api_key` skip before doing anything else, and transmits nothing.

This says "no file *contents*", not "nothing derived from source" — scanner descriptions can quote fragments of the cited line, and the code-analysis summary carries identifiers and dataflow source→sink locations.

**Environment variables** (all optional, safe defaults):
- `LLM_SCAN_MODEL` (default: `claude-sonnet-4-5-20250929`)
- `LLM_THREATMODEL_MODEL` (default: `claude-haiku-4-5-20251001`)
- `LLM_SCAN_MAX_FOCUS_AREAS` (default: 8)
- `LLM_SCAN_MAX_TOKENS_PER_AREA` (default: 8000)
- `LLM_SCAN_CONFIDENCE_PASS` (default: true)
- `LLM_TRIAGE_MAX_FINDINGS` (default: 20)
- `LLM_TRIAGE_VOTES` (default: 3)
- `LLM_PATCH_MAX_FINDINGS` (default: 5)
- `LLM_GREP_TIMEOUT_MS` (default: 2000 — hard, cancellable wall-clock budget for one `grep` tool call. The scan loop runs in a `worker_threads` Worker so `worker.terminate()` can interrupt a hot LLM-supplied regex; this is what bounds worst-case work regardless of pattern shape. Expiry returns an error to the model, never a silent empty match set.)
- `LLM_SCAN_MAX_TOTAL_TOKENS` (default: 2000000 — per-scan aggregate circuit-breaker across all stages)
- `LLM_THREATMODEL_MAX_TOKENS` (default: 150000 — per-stage reservation so threat-model generation can't drain the shared budget and starve vuln-scan/triage/patch)
- `LLM_TRIAGE_MAX_WALL_MS`, `LLM_VERIFY_MAX_WALL_MS`, `LLM_PATCH_MAX_WALL_MS` (default: 720000 each — STAGE-level wall clock for the three post-pipeline stages, which run after `runScanPipeline` returns and so were never covered by its `SCANNER_TIMEOUT_MS` race. The bridge/request timeouts bound one CALL; a stage fans out over N findings, so triage's unbounded worst case was `LLM_TRIAGE_MAX_FINDINGS × LLM_TRIAGE_VOTES × 180s`. Defaulted to `SCANNER_TIMEOUT_MS`'s value per operator ruling Q8: these stages are analyzers and get the per-analyzer wall clock. Expiry is a loud skip — an `llm_stage_error` entry in `scanners_executed` carrying the real elapsed ms — never a silent truncation. The race ABANDONS the stage rather than cancelling it: none of the three entry points takes an `AbortSignal`.)
- `LLM_QUOTA_COOLDOWN_MS` (default: 300000 — the process-scoped quota latch's fallback horizon when a 429 retry ladder exhausts and the provider sent no `retry-after`. While latched, EVERY LLM dispatch point — the two pipeline stages via `runBoundedAgent`'s entry check, the three queue stages via their pre-dispatch checks — records a loud `llm_budget_exhausted` skip and spawns nothing, so a shut quota costs (replicas × 4) requests per cooldown instead of (jobs × stages × 4). The horizon only extends, is clamped to 24h, and clears by time alone: no reset path exists. Bridge-side 429s deliberately do NOT latch — those are the host runner shedding load (SEC-024), not provider quota.)

**Security model**: Path-confined read-only tools (`read_file`, `list_files`, `grep`), secret redaction on tool output, untrusted data framing in prompts, markdown injection escaping in reports, no auto-patch application, patches lifecycle (`proposed`/`accepted`/`rejected`) is metadata-only. Premium/Enterprise feature positioning.

### Finding Enrichment Pipeline
Post-scan intelligence layer that reduces false positives:
1. **Code Analysis** — Runs CA modules (languages, frameworks, endpoints, auth, dataflows) on scan target
2. **Framework-Aware Suppressions** — Auto-suppresses known FPs based on framework defaults (Django ORM, React JSX, etc.)
3. **Reachability Filtering** — Tags findings as reachable/unreachable from entry points
4. **Dataflow Cross-Reference** — Matches findings against CA-005 dataflow sinks, auto-suppresses sanitized paths
5. **Exploitability Scoring** — Classifies as confirmed/likely/theoretical/unlikely
6. **LLM Verification** (Premium) — Haiku-powered adversarial exploit verification for confirmed/likely findings

### Quality Score System
- Base score: 1000
- Penalties: sqrt(count) * weight, capped per severity (critical=450, high=300, medium=250, low=150)
- Severity ceilings: any critical → max 600, any high → max 800
- 12 bonuses (280 pts total): SBOM, attestation, clean secrets/IaC, supply chain, defense-in-depth, mutation score, package validation, clean licenses, no confirmed exploits, all tests passing, high test coverage

### Scan Pipeline Flow
```
prepareScanTarget → collectFileInventory → runCodeAnalysis → detectProjectContext → checkTargetHealth → augmentScannersWithContext → runScanners (llm-threatmodel pre-pass → chunked scanners incl. llm-vuln-scan) → enrichFinding (per finding) → INSERT findings → applySuppressions → llm-triage → LLM verification → calculateQualityScore → createScanAttestation → DefectDojo import → llm-patch
```

**Key change (LLM Assurance integration)**: Triage now runs *before* quality score and attestation (reorders per adversarial-review finding A1/F1). This ensures the attestation attests to the final, triaged set of findings, not the pre-triage snapshot.

### DAST Context & Scanner Maximization
Projects can configure DAST context (target URL, container image, OpenAPI spec, auth config, registry credentials) to unlock ~20 scanners that were previously always-skipped. The `buildScanContext()` helper (in `services/scan-context.ts`) fetches and decrypts this context for all scan entry points.

Scanners that skip due to missing context return structured `skipReason`/`skipHint` fields visible in the Scanner Coverage UI. The `augmentScannersWithContext()` function automatically adds relevant scanners (ZAP, Nuclei, Spectral, etc.) based on detected context.

## Development

### Local Docker Stack
```bash
docker compose up -d              # postgres=5432, redis=6379, backend=4000, dashboard=3001, n8n=5678
docker compose build backend      # Rebuild backend
docker compose build dashboard    # Rebuild dashboard (NEXT_PUBLIC_* must be build args)
docker compose restart backend    # Restart after rebuild
```

### Database
```bash
docker compose run --rm migrate   # Apply new migrations (also runs at every `docker compose up`)
```
A new migration is a file in `postgres/migrations/` (one transaction, no `CONCURRENTLY`), the
same change in `postgres/init.sql` plus its file name in the list at the end of that file, and
copies in `helm/codehardener/files/` (`backend/src/helm-schema-copy.test.ts` names the commands).
Never edit a released migration's statements: a recorded file does not run again.

### Testing
```bash
cd backend && npx vitest run      # Unit tests (mocked DB) - fast
cd backend && npm run test:db     # Integration tests against a real PostgreSQL
cd backend && npx tsc --noEmit    # Type check
```

`npm run test:db` (`backend/tests/integration/*.itest.ts`, `vitest.integration.config.ts`)
starts a throwaway PostgreSQL via `@testcontainers/postgresql`, fills it with
`scripts/migrate.sh`, as an install does, and executes the SSO SQL against the real
schema. It exists because the unit suite mocks `db/client.js` — the mock *is* the database,
so SQL naming a column that does not exist still passes (that is how `sso_sessions.updated_at`
shipped missing under 641 green unit tests). It never touches a running stack: the container
is created per run, on a random port, and destroyed at teardown.

Requires Docker. Without it the suite skips **loudly** with a banner naming the reason and
exits 0; set `INTEGRATION_DB_REQUIRED=1` to make an unavailable database a hard failure.

### Key Conventions
- Backend uses strict TypeScript (`noUnusedLocals`, `noUnusedParameters`)
- Scanner files export `async function runXxx(_jobData: ScanJobData): Promise<ScannerResult>`
- Scanners registered in `SCANNER_MAP` and `PROFILE_SCANNERS` in pipeline.ts
- Use TEXT not VARCHAR for findings/scan data columns
- Dashboard dev mode (`NEXT_PUBLIC_DEV_MODE=true` build arg; hostname no longer matters) sends `X-User-Id: dev@codehardener.local`; the backend accepts it only with `CODEHARDENER_DEV_HEADER_AUTH=1` and `NODE_ENV` not production (docker-compose.yml runs production, so never there). Otherwise sign in (JWT) or use an API key
- The dashboard's API address is read at start (`DASHBOARD_API_URL`); NEXT_PUBLIC_* env vars must be build args, not runtime env

## Pricing Model

- **Free**: 3 projects, 200 scans/month
- **Pro**: $19/month - 10 projects, unlimited scans
- **Team**: $39/dev/month - SSO, Slack, custom policies
- **Enterprise**: Custom - self-hosted, FedRAMP, SLA, LLM verification
