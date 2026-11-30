# bulletproof-codehardener: Technical Briefing and Architecture Overview

### 1. Platform Introduction and Core Value Proposition
**bulletproof-codehardener** is a centralized security assurance layer architected specifically for the AI-first development lifecycle. It provides a unified orchestration fabric that allows both human operators and AI coding agents to scan, score, and harden complex codebases with zero manual configuration.

**Key Capabilities:**
*   **Multi-tool Scanning:** Orchestrates a comprehensive suite of security, quality, and supply-chain tools, normalizing disparate outputs into a singular, enriched finding schema.
*   **Quality Scoring:** Generates a deterministic security score (0-1000) based on rigorous mathematics to provide an objective metric of project posture.
*   **Hardening and Fix Guidance:** Provides plain-language risk analysis and actionable remediation guidance, including automated, LLM-generated candidate patches.
*   **Attestation and SBOM Generation:** Produces cryptographic in-toto attestations and CycloneDX Software Bill of Materials (SBOM) for verified supply-chain provenance.
*   **Agent-Native MCP Integration:** Exposes all platform capabilities via the Model Context Protocol (MCP), enabling deep integration with AI agents like Claude Code, Cursor, and GitHub Copilot.

**Integrated Tooling:**
The platform integrates **69 analyzers** (71 `SCANNER_MAP` entries, including the aliases `semgrep` and `eslint`) into a "zero configuration" layer. Most wrap one open-source tool; a few are built in, and some need the opt-in scanner-extended image. By automatically detecting languages and frameworks, it selects the optimal analysis suite for any given repository without requiring per-project setup.

### 2. Service Architecture and Data Management
The platform is deployed as a suite of Docker containers. The core services share the `codehardener` bridge network; the optional `llm-runner` and `repo-runner` / `repo-egress` services sit on their own networks (`llm_runner`, `repo_code`, `repo_egress`) that only the scanner joins.

**Core Services:**
| Service | Role | Internal Port | Default External Port |
| :--- | :--- | :--- | :--- |
| **backend** | Express API server and MCP SSE endpoint | 4000 | 4000 |
| **scanner** | BullMQ worker executing tool pipelines | — | — (Zero Ingress) |
| **dashboard** | Next.js 16 (App Router) web interface, built locally | 3000 | 3001 |
| **postgres** | Primary relational datastore (PostgreSQL 16) | 5432 | 5432 |
| **redis** | Job queuing (BullMQ) and state caching | 6379 | 6379 |
| **init** | One-shot migration and workflow importer | — | — |
| **n8n** | Workflow automation (starts by default; scan delegation is off) | 5678 | 5678 |
| **defectdojo (opt)** | Vulnerability management analytics (profile `defectdojo`) | 8080 | 8083 |
| **llm-runner (opt)** | Claude Code CLI for the subscription AI route (profile `llm-runner`) | — | — |
| **repo-runner, repo-egress (opt)** | Isolated runner for steps that execute repository code (profile `repo-code`) | — | — |

**Database Schema:**
The PostgreSQL instance hosts three distinct databases:
1.  **codehardener:** The primary application database featuring 42 tables (including `projects`, `scans`, `findings`, `attestations`, and `policies`).
2.  **defectdojo:** Managed by the optional DefectDojo analytics service.
3.  **n8n:** Managed by the optional n8n automation engine.

**Architectural Integrity & Migrations:** 
A critical component of the deployment is the **init container**, which applies every file in `postgres/migrations/` (002-019 and 023-031) before application services start. Migrations 002-018 are already part of `init.sql` and are expected to report as failed on a fresh install; 019 and later add schema beyond it.

**Network Logic:**
The architecture maintains a strict separation of concerns. The **backend** manages job queuing via `addScanJob()`, while the **scanner worker** executes the `runScanPipeline()`. From a security perspective, the **scanner worker maintains a zero-ingress posture**: it has no exposed ports and only makes outbound connections (Redis, Postgres, the optional `llm-runner` and `repo-runner`, and the network access its tools need, such as cloning and DAST). Nothing can connect in to the environment where untrusted code is analyzed.

### 3. The Multi-Stage Scan Pipeline
The platform utilizes a complex execution flow to identify, verify, and remediate vulnerabilities.

**Orchestration Logic:**
If `N8N_ENABLED` is active in the scanner worker, it attempts to delegate the scan to n8n via a secured webhook, and falls back to the local scanner pipeline if n8n is unreachable. The shipped compose files pass `N8N_ENABLED` only to the backend, so the worker runs every scan in the local pipeline.

**The LLM Assurance Layer:**
The platform runs a four-stage analysis process using Anthropic Claude models. Stages 1 and 2 are members of the `deep` and `full` profiles; stages 3 and 4 run after a scan of any profile once AI is enabled:
1.  **llm-threatmodel (Haiku):** Generates a persistent per-project threat model. This stage is **context-seeded by Code Analysis (CA) modules CA-001 through CA-005**, providing the LLM with ground-truth data on language, framework, and dataflow.
2.  **llm-vuln-scan (Sonnet):** Conducts a threat-model-scoped review, fanning out agent calls to identify vulnerabilities within identified focus areas.
3.  **llm-triage (Haiku):** Performs N-vote verification (default 3 votes) to confirm findings and eliminate false positives.
4.  **llm-patch (Sonnet):** Generates candidate patch diffs, rationales, and validation notes for verified findings.

**Security and Cost Controls:**
*   **Token Budget & Circuit Breakers:** The platform enforces a per-scan aggregate limit of **2,000,000 tokens**. The `llm-threatmodel` stage is specifically reserved a slice of 150,000 tokens to prevent starvation of later stages.
*   **Gating:** Off by default. Requires an AI transport chosen with `LLM_TRANSPORT` (`api-key` with `ANTHROPIC_API_KEY`, or `runner` with `CLAUDE_BRIDGE_URL` pointing at the optional `llm-runner` container) and explicit project-level `llm_analysis_enabled` opt-in. A key alone enables nothing.
*   **Path Confinement:** On the API-key route, agent tools are strictly confined to the scan target directory using `realpath` validation.
*   **Secret Redaction:** All tool outputs pass through a regex redactor to strip credentials before being processed by LLMs.

### 4. Scanner Registry and Profiles
The registry provides access to 69 analyzers across multiple domains.

**Scanner Categories:**
| Category | Representative Tools |
| :--- | :--- |
| **SAST** | Opengrep, Bandit, Gosec, ESLint Security, PMD |
| **DAST** | Nuclei, OWASP ZAP |
| **SCA / Container** | Trivy, Grype, Dockle |
| **Secrets** | Gitleaks |
| **IaC** | Checkov |
| **Load Testing** | Locust, Artillery |
| **Supply Chain** | Syft, Cosign, cdxgen (attestations use the in-toto statement format) |
| **API Testing** | RESTler, Schemathesis, Newman, Pact |

**Scan Profiles:**
The profiles `POST /api/v1/scans` accepts:

| Profile | Use Case | Analyzers |
| :--- | :--- | :--- |
| **auto** | Detects the languages and picks the analyzers | varies |
| **quick** | Fast feedback (~30s): Trivy and Gitleaks | 2 |
| **standard** | Balanced default for daily development (~2-5 min) | 12 |
| **comprehensive** | Full assessment for releases/audits (~10-15 min) | 59 |
| **deep** | Comprehensive plus the LLM threat model and vulnerability scan | 61 |
| **full** | Every analyzer | 69 |
| **security** | Focused on vulnerabilities | 22 |
| **api** | API testing (Newman, Pact, RESTler, Nuclei, Schemathesis, Keploy, Spectral) | 7 |
| **performance** | Load testing (Locust, Artillery) | 2 |
| **frontend** | Browser, visual and accessibility testing | 7 |
| **supply-chain** | SBOM, provenance and license analysis | 12 |
| **ai-security** | AI-specific risks, including hallucinated packages | 9 |

**DAST Context:**
Specific project fields unlock specialized scanners: `target_url` enables ZAP and Nuclei (ZAP joins the `api` profile only this way); `container_image` enables Dockle; `openapi_spec_path` enables Spectral and RESTler.

### 5. Finding Enrichment and Quality Scoring
The post-scan intelligence layer transforms raw data into actionable intelligence.

**Exploitability Matrix:**
| Classification | Criteria |
| :--- | :--- |
| **Confirmed** | Reachable + confirmed unsanitized dataflow + externally accessible + no authentication |
| **Likely** | Reachable + confirmed dataflow otherwise (e.g. behind authentication), or no dataflow match but externally accessible without authentication |
| **Theoretical** | Reachable but sanitized, or no dataflow match and not openly accessible |
| **Unlikely** | Unreachable, or sanitized and behind authentication |

**Deduplication Strategy:**
Findings are filtered via an in-memory set, a database unique index (`idx_findings_unique_per_scan`), and a prior status carry-forward mechanism to ensure remediation efforts are not duplicated.

**Scoring Mathematics:**
The platform uses a 1000-point base with **square-root scaling** penalties: `penalty = weight * sqrt(count)`.
*   **Critical Findings:** Weight 200 (Cap 450). Any open critical caps the total score at **600**.
*   **High Findings:** Weight 60 (Cap 300). Any open high caps the total score at **800**.
*   **Dual Scoring:** For diagnostic purposes, the platform tracks both **Score** (adjusted for open findings and suppressions) and **Score_Raw** (all findings regardless of status).

**Quality Bonuses (280 Points Max):**
Twelve bonuses are available, including **SBOM Generated** (+25), **Signed Attestation** (+30), **All Tests Passing** (+30), and **High Test Coverage** (+25).

### 6. Interaction Interfaces: API, MCP, and Dashboard
**REST API:**
Base URL: `http://localhost:4000/api/v1`.
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| **POST** | `/api/v1/scans` | Initiate a scan job |
| **GET** | `/api/v1/scans/:id` | Retrieve scan summary and score |
| **GET** | `/api/v1/findings/:id/patches` | Retrieve LLM-generated fixes |
| **POST** | `/api/v1/findings/bulk-status` | Update multiple findings at once |

**Model Context Protocol (MCP):**
The platform exposes **21 MCP tools** and supports **stdio** for local development (e.g., Claude Code) and **SSE** for remote agents (authenticated with a JWT; API keys are refused on the MCP routes).
*   **Core Tools:** Basic functions like `codehardener_scan` and `codehardener_findings`.
*   **Orchestrated Tools:** These handle complex, multi-step sequences in a single agent call, such as `codehardener_scan_project` (Project Creation + Scan + Finding Retrieval).

**Dashboard UI:**
A Next.js 16 interface for human operators, featuring a **Scanner Coverage UI**, Exploitability Badges, and score trends.

### 7. Deployment and Administration
**Prerequisites:**
*   **Hardware:** Minimum 6GB of free RAM.
*   **Software:** Docker with Docker Compose v2 and git. Node.js 20 or later only to build or run parts outside Docker (the images use Node 22).

**Configuration:**
Mandatory variables in `.env` include `DB_PASSWORD` (use 16+ random characters; the length is not checked), `JWT_SECRET` (use 32+ random characters; the length is not checked, and production refuses an empty one), `INTERNAL_API_KEY`, `N8N_API_KEY`, `N8N_PASSWORD`, `DD_SECRET_KEY` and `DD_AES_KEY`.

**Health and Diagnostics:**
*   **Liveness:** `GET /health` (200 OK if the process is up; no `/api/v1` prefix).
*   **Readiness:** `GET /ready` (Verifies DB connectivity: 200 `healthy`, or 503 `degraded` when the database is down).

**Maintenance:**
The PostgreSQL volume requires regular backups: it holds scans, findings, attestations and generated reports. Keep the `signing_keys` volume too, or earlier attestations can no longer be verified against their key.