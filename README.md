# Code Hardener

Security assurance platform for AI-first developers. Integrates open-source security, quality and testing tools as 69 analyzers behind a single interface that AI coding agents (Claude Code, Cursor, GitHub Copilot) can call through MCP.

![bulletproof-codehardener — overview](docs/media/infographic.png)

> **On the numbers:** 69 analyzers, the set the `full` profile runs and every scan reports a row for (`PROFILE_SCANNERS.full` in `backend/src/services/scanners/pipeline.ts`; `SCANNER_MAP` has 71 entries including the aliases `semgrep` and `eslint`). Most wrap one open-source tool; a few are built in (for example `package-validator`, `threatmodel`, `llm-threatmodel`, `llm-vuln-scan`). Some need the opt-in scanner-extended image (below). The MCP server exposes 21 tools.

> 📚 Full documentation in [`docs/`](docs/) · 🎬 System overview: [briefing](media/system-overview.md) · [deck](media/bulletproof-codehardener-deck.pdf) · [video](media/system-overview.mp4) (still describes 0.2.2).

## Quick Start

```bash
# 1. Clone and configure
git clone https://github.com/BulletproofSoftwareAI/bulletproof-codehardener.git
cd bulletproof-codehardener
cp .env.example .env
# Edit .env — at minimum set DB_PASSWORD, JWT_SECRET, INTERNAL_API_KEY, N8N_API_KEY,
# N8N_PASSWORD, DD_SECRET_KEY and DD_AES_KEY (docker compose refuses to start until each
# is set, the DD_* two even with DefectDojo off; e.g. `openssl rand -hex 32` for the secrets). n8n issues its API key only once it is running, so for the first start
# put any placeholder in N8N_API_KEY; then open http://localhost:5678, create the owner
# account n8n asks for on first load (N8N_USER / N8N_PASSWORD are not a sign-in on
# current n8n), create a key in n8n (Settings → n8n API),
# replace the placeholder, then RECREATE both containers so they read the new value:
# `docker compose up -d backend n8n`. (`docker compose restart` keeps the old environment;
# compose reads .env only when it creates a container.) Until then n8n calls fail to authenticate.

# 2. Start all services (pulls the published images from ghcr.io/bulletproofsoftwareai)
docker compose up -d

# 3. Verify
./scripts/verify-e2e.sh
```

**What you need.** Docker with Compose v2 and git. `verify-e2e.sh` also needs bash, curl
and jq. The first `docker compose up -d` pulls the published backend, scanner and dashboard images
(`ghcr.io/bulletproofsoftwareai/codehardener-backend`, `codehardener-scanner` and
`codehardener-dashboard`, tag `0.5.0`, linux/amd64 and linux/arm64; the scanner is about
12 GB unpacked). The dashboard image exists from 0.5.0 on; for an older `CH_VERSION` Compose
builds it. `CH_VERSION` and `CH_IMAGE_REGISTRY` in `.env` select another release or a
mirror. To build everything from source instead, run `docker compose build` first.
Measured on 2026-11-16 on an empty Docker store (arm64, 12 CPUs): backend 2 min (523 MB),
dashboard 2 min (309 MB), scanner 32 min (12.1 GB); with the build cache the Docker store
held 58 GB after a from-source start, so allow 70 GB of disk for that path.

**The dashboard reads the API address when it starts.** By default that is
`http://localhost:<BACKEND_PORT>/api/v1`. If you open the dashboard from another computer,
set `DASHBOARD_API_URL` in `.env` to the address the browser can reach (and `BIND_ADDR` and
`CORS_ORIGIN` to match), and run `docker compose up -d`. An address that is not usable stops the dashboard with the
reason in its log. If the dashboard image cannot be pulled, Compose builds it from
`dashboard/` (about 2 minutes). If you would rather not run it, start every other service by name
(`docker compose up -d postgres redis migrate backend scanner n8n init`) and use the CLI (`cli/`), the REST API
(`http://localhost:4000/api/v1`) or the MCP server instead.

**What a fresh install logs.** `docker compose logs migrate` ends with
`migrate: database is up to date`. The n8n workflow import in `docker compose logs init`
fails on the n8n version the compose file pulls today (2.47.7 answers
401 to the user and password the import sends), so no workflow is imported. To import
one yourself, send it to n8n's API with your key and without the two fields that API
refuses: `jq 'del(.active,.tags)' n8n-workflows/<file>.json | curl -s -X POST
http://localhost:5678/api/v1/workflows -H "X-N8N-API-KEY: <key>" -H "Content-Type:
application/json" -d @-`. Scans run without n8n. `init` then waits up to 5 minutes for
DefectDojo, which is not started by default, and exits 0.

### First sign-in and first scan

There is no default account. Create one in the dashboard (http://localhost:3001/login,
"Sign up") or through the API. Sign-in and registration together are limited to 10
requests per 15 minutes.

```bash
API=http://localhost:4000/api/v1
TOKEN=$(curl -s -X POST $API/auth/register -H "Content-Type: application/json" \
  -d '{"email":"you@example.com","password":"<your password>","name":"You"}' \
  | jq -r .data.tokens.accessToken)

# A repository on this machine: put it under LOCAL_CODE_DIR (default ~/Code). The
# scanner sees that directory read-only at /host-code, so ~/Code/my-app is
# file:///host-code/my-app. Create ~/Code before the first `docker compose up -d`;
# if it is missing, Docker creates it, owned by root.
# `consent` is required: it is your answer on sending this project to the optional
# AI stages ("denied" keeps them off for the project).
PROJECT=$(curl -s -X POST $API/projects -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"my-app","repositoryUrl":"file:///host-code/my-app","defaultBranch":"main","consent":"denied"}' \
  | jq -r .data.id)
SCAN=$(curl -s -X POST $API/scans -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"projectId\":\"$PROJECT\",\"profile\":\"standard\"}" | jq -r .data.id)

# When .data.status is "completed": the signed attestation, and its verification
curl -s $API/scans/$SCAN -H "Authorization: Bearer $TOKEN" | jq .data.status
ATT=$(curl -s $API/scans/$SCAN/attestation -H "Authorization: Bearer $TOKEN" | jq -r .data.id)
curl -s $API/attestations/$ATT/verify -H "Authorization: Bearer $TOKEN" | jq .data
```

Services will be available at:
- **Backend API**: http://localhost:4000
- **Dashboard**: http://localhost:3001
- **n8n Workflows**: http://localhost:5678
- **DefectDojo**: http://localhost:8083 (only with `docker compose --profile defectdojo up -d`)
- **MCP SSE**: http://localhost:4000/mcp/sse

All ports bind to `127.0.0.1` by default (`BIND_ADDR`) and each can be moved with its
`*_PORT` variable in `.env` (`DB_PORT`, `REDIS_PORT`, `BACKEND_PORT`, `DASHBOARD_PORT`,
`N8N_PORT`, `DEFECTDOJO_PORT`).

## Optional: LLM-assisted scanning

The `deep` and `full` profiles include the LLM threat model and vulnerability scan
(`llm-threatmodel`, `llm-vuln-scan`); LLM triage, LLM finding verification and
`llm-patch` run after a scan of any profile once AI is enabled. They are
**off by default** at two levels:

1. Each project must opt in (`llm_analysis_enabled`, default `false`).
2. A transport must be configured, and none is on a fresh install. You choose one
   and supply your own credential:

   - **Route A, API key.** Set `ANTHROPIC_API_KEY` and `LLM_TRANSPORT=api-key` in `.env` and run
     `docker compose up -d`.
     The key is passed to `backend` and `scanner` as you set it.
   - **Route B, your own Claude subscription (self-hosted installs only).** Run
     `claude setup-token`, put the token it prints in `CLAUDE_CODE_OAUTH_TOKEN` and
     set `CLAUDE_BRIDGE_URL=http://llm-runner:7010` and `LLM_TRANSPORT=runner` in `.env`, then run
     `docker compose --profile llm-runner up -d --build`. This starts `llm-runner`,
     an optional container holding the pinned, unmodified Claude Code CLI. Your
     sign-in is given to that container only. Do not use this route for a hosted or
     multi-tenant service; read the terms section of the guide first.

`LLM_TRANSPORT` is the switch. Until you set it no AI stage runs, even if a key or a
runner URL is present (Compose also passes variables exported in your shell, so a key
can be present without your having put it in `.env`). A stage that finds a credential
but no choice skips and says which setting to set.

**Docker Compose only in 0.5.0.** The AI stages are wired in `docker-compose.yml`.
Helm / Kubernetes installs (the chart is experimental, see "Known issues in this release")
have no AI stages in this release, and neither does `docker-compose.prod.yml`.

Full guide, including what leaves your machine, how to check it works, and what has
and has not been verified: [`docs/AI-TRANSPORTS.md`](docs/AI-TRANSPORTS.md). What is
and is not transmitted is also stated in [SECURITY.md §8.3–8.4](SECURITY.md); accepted
residual risks are recorded in
[`docs/security/residual-risks/`](docs/security/residual-risks/README.md).

## MCP Setup

### Claude Code (stdio — recommended for local use)

Add to your Claude Code MCP config:

```json
{
  "mcpServers": {
    "codehardener": {
      "command": "node",
      "args": ["./backend/dist/mcp-server.js"],
      "cwd": "/path/to/codehardener",
      "env": {
        "DB_HOST": "localhost",
        "REDIS_HOST": "localhost"
      }
    }
  }
}
```

### Cursor

Add to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "codehardener": {
      "url": "http://localhost:4000/mcp/sse",
      "transport": "sse",
      "headers": { "Authorization": "Bearer <accessToken>" }
    }
  }
}
```

## Available MCP Tools

### Scanning
| Tool | Description |
|------|-------------|
| `codehardener_scan_project` | One-shot: create project, scan, return findings |
| `codehardener_scan` | Run a scan on a specific path |
| `codehardener_scan_file` | Scan a single file (SAST for its file type) |
| `codehardener_scan_diff` | Scan a git diff against the base branch for new issues |
| `codehardener_status` | Check scan status |

### Results
| Tool | Description |
|------|-------------|
| `codehardener_findings` | Get findings from a scan |
| `codehardener_get_findings` | Query findings via DefectDojo |
| `codehardener_fix` | Get fix suggestions for a finding |
| `codehardener_dismiss` | Dismiss a finding |
| `codehardener_compare` | Compare findings between two scans |
| `codehardener_get_report` | Scan report as Markdown, SARIF or JSON |
| `codehardener_auto_fix` | Generate a fix patch (unified diff) for one finding |
| `codehardener_bulk_fix` | Fix suggestions for all open findings in a scan, by file |

### Risk & Compliance
| Tool | Description |
|------|-------------|
| `codehardener_score` | Get project security score (0-1000) |
| `codehardener_get_quality_score` | Quality score and finding breakdown for a project |
| `codehardener_get_trends` | Historical scan data and trends |
| `codehardener_attestation` | Get the signed (Ed25519) in-toto attestation for a scan |
| `codehardener_sbom` | Generate SBOM |
| `codehardener_history` | Scan history for a project |

### Automation
| Tool | Description |
|------|-------------|
| `codehardener_run_tests` | Trigger test execution via n8n |
| `codehardener_workflow_status` | Check n8n workflow execution status |

## Scan Profiles

- **quick** — Trivy + Gitleaks (~30s)
- **standard** — 12 scanners including SCA and IaC (~2-5 min)
- **comprehensive** — 59 scanners (~10-15 min)
- **security** — 22 scanners focused on vulnerabilities
- **api** — 7 scanners: Newman, Pact, RESTler, Nuclei, Schemathesis, Keploy, Spectral
- **full** — all 69 analyzers
- **deep** — Comprehensive + LLM threat-model + LLM vulnerability scan (+ triage and patches; requires project opt-in and an AI transport, see above)

`POST /api/v1/scans` also accepts `auto`, `performance`, `frontend`, `supply-chain` and
`ai-security`.

`deep` and `full` clone the whole history of the scanned branch, so gitleaks reads every
commit. The other profiles clone one commit, and their gitleaks result says that earlier
commits were not read. On every profile only the scanned branch is fetched.

## What a scan leaves out

Scanners and the pipeline have defaults: paths they skip, caps on the number of results
kept, rules a tool switches off, allow comments. None of them is silent. Every scan
result lists what was left out by default, by which rule, why, and how many files or
results it was, counted in that scan:

- per scanner in `evidence.leftOut` (scan API, Scanner Coverage in the dashboard);
- for the pipeline's own steps in `pipelineLeftOut`;
- in the "Left out by default" section of the Markdown, PDF, SARIF and GitLab SAST reports.

A finding that a default rule sets aside (an allowlisted path, an allow comment such as
`# nosec`) is kept as a dismissed finding with the reason
`[Auto] Default exclusion <rule>: <why> (<source>)`. It does not count as open.
The signed attestation (predicate `https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`) carries the list:
rule, count and source. The explanatory texts are on the scan.

## Architecture

```
AI Agents (Claude Code, Cursor)
    | MCP Protocol (stdio / SSE)
    v
Code Hardener MCP Server + Backend API (Express)
    | queues scans (BullMQ)         \--- optional: n8n workflows
    v                                    (test execution, post-scan, issues)
Scanner Worker (69 analyzers)
    |                           |
    v                           v
Postgres (3 DBs)           DefectDojo (optional
+ Redis (queue/cache)      analytics UI)
```

See [docs/architecture.md](docs/architecture.md) for details.

### Scans run one at a time

Every scan checks out its repository into the scanner's one working directory,
`/scan-target`, so the scan worker processes **one scan job at a time** (BullMQ
`concurrency: 1` in `backend/src/services/queue/scan.queue.ts`, and a process-wide lock
around the whole job, `scan-target-lock.ts`). Before 0.2.0 it took up to 5 jobs at
once, and two scans that overlapped emptied and re-cloned that directory under each other:
one failed with "Failed to clone ... (branch X)", or the other scored another
repository's files (`scan.queue.shared-checkout.test.ts` reproduces the failed clone with
real git).

The cost is throughput: scans queue, and N scans submitted together take about N times as
long as one before the last finishes. Each scan still runs its own tools in parallel
(`SCANNER_MAX_CONCURRENT`, 5 by default). The lock does not reach across containers: run
**one scanner container per `scan_targets` volume** (do not `docker compose up --scale
scanner=N`). Separate pods with their own filesystem, as in the Helm chart, each hold
their own checkout and their own lock.

A scanner timeout (`SCANNER_TIMEOUT_MS`) ends the job and releases the lock, but does not stop
the tool that timed out: it can keep running on `/scan-target` while the next job clones
into it. Its result is discarded and the timeout is shown as an errored gap, so no wrong
verdict results, but the next scan's tools share the directory with it until it exits.
`docker-compose.prod.yml` sets 300000 ms, below the 600000 ms exec bound of trivy and grype.

## Integrated Tools (selection)

**SAST**: Opengrep, Bandit, Gosec, ESLint Security, PMD
**DAST**: Nuclei, OWASP ZAP
**SCA**: Trivy, Grype†
**Secrets**: Gitleaks
**IaC**: Checkov†
**Load Testing**: Locust, Artillery
**API Testing**: Newman†, Pact, RESTler
**Browser/Visual**: Playwright, BackstopJS†, Pa11y†
**Supply Chain**: Syft, Cosign (attestations use the in-toto statement format)
**Policy/Reporting**: OPA, Conftest

† Only in the opt-in **scanner-extended** image (see below). So are Dockle, Poutine,
cdxgen and LicenseFinder, which are outside this short list. dalfox is in the default
image again since 2026-11-05.

## Scanner images: default and opt-in scanner-extended

`backend/Dockerfile.scanner` builds two images:

| Image | Build target | How to run it | Release rule (`image-risk`) |
|---|---|---|---|
| **scanner** (default) | `scanner`, the last stage | `docker compose up -d` | **passes**: image-risk exits 0 (0 blocking, 0 accepted) on an image built from this tree, measured 2026-11-13 with the trivy DB of 2026-11-13T07:00Z. With the DB of 2026-12-31 the published 0.4.0 image does not pass. 0.2.0 as released did not pass: 12 HIGH findings, all golang.org/x/net v0.60.0 CVE-2026-78661, fixed by the v0.62.0 floor in `backend/scanner-go-tools/floors.txt`. See [docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md) |
| **scanner-extended** (opt-in) | `scanner-extended` | `docker compose -f docker-compose.yml -f docker-compose.scanner-extended.yml up -d scanner` (pulls `ghcr.io/bulletproofsoftwareai/codehardener-scanner-extended`; add `--build` to build it) | **does not pass** (16 HIGH findings on the image built from this tree, measured 2026-11-13; many more with the DB of 2026-12-31). Its remaining HIGH/CRITICAL findings are listed in [docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md) |

The extended image is the default image plus the tools that carry HIGH/CRITICAL advisories
with no compatible fix today: grype, dockle, poutine, newman, cdxgen (with its
atom jars), backstopjs, pa11y, pa11y-ci, checkov, LicenseFinder, and pip. The pytest,
mutmut and hypothesis scanners use pip to install the scan target's Python dependencies, into a virtual
environment in the repo-runner step that runs the tests. LicenseFinder does the same for a
Python project (also one that declares its dependencies only in `pyproject.toml` or
`setup.py`, or keeps them in a subdirectory), into an empty virtual environment in the step
that lists them, and lists what was installed there. libyear does not: its
Python leg reads the versions the project pins (requirements files, `pyproject.toml`,
`Pipfile`, and the Pipfile, Poetry, uv and PDM lockfiles) and asks
`https://pypi.org/pypi/<name>/json` when each was released. It installs and runs nothing, so
it runs on the default image and without `CODEHARDENER_RUN_REPO_CODE`. A dependency with no
pinned version, one installed from a URL or a path, and every dependency when pypi.org
cannot be reached are reported as not checked, never as fresh.

On the default image, every scanner that needs one of those tools **skips loudly**. The
skip reason is `tool_not_installed`, and the hint says "Requires the scanner-extended
image". It is counted as a coverage gap in the quality score; it is never reported as a
clean result. A scanner that would not apply anyway keeps its own skip reason, for
example pa11y with no target URL. Every scan profile still runs on the default image.
Of the 19 scan profiles (the 17 in `PROFILE_SCANNERS` plus `full` and `deep`), **7 run fully on
the default image**: `quick`, `performance`, `ai-security`, `database`, `chaos`, `pr` and
`pre-commit`. The other **12** include at least one extended-only scanner, so on the default
image they report it as a gap and their score is held at the gap cap: `standard` (grype,
checkov), `comprehensive`, `security`, `api` (newman), `frontend` and `usability` (backstop,
pa11y), `supply-chain`, `compliance`, `full`, `deep`, and `ai-code-quality` / `unit-test`.
The last two gap only through pytest, mutmut and hypothesis (pip), so only on targets
that declare Python dependencies.

A scanner run that **started but could not analyse part of the target** is also a gap, not a
clean result. For example, gosec reports package-load or type-check errors, which means its
taint rules did not run there. Such a run reports `analysis_incomplete`. The findings it did
produce are kept, and the hint gives the error count. bandit, PMD and checkov parse
errors are reported the same way. A tool the scanner fetches with `npx` at scan time (knip, and
c8's `npx jest`) reports `tool_unavailable_offline` when the registry is unreachable. The
Playwright scanner reports a gap in every mode, the target-URL smoke test included: the
image ships no Playwright browser, because Playwright's builds need glibc and the image is
Alpine. With no browser directory it reports `tool_not_installed` before running anything.
With a browser directory that cannot launch it also reports `tool_not_installed`, and a
smoke run that returns no result reports `analysis_incomplete`; neither produces findings.
Where a browser is supplied, it runs the image's pinned `@playwright/test`, never an `npx`
download. The smoke test passes the target URL to the browser as a process argument, never
through a shell, and accepts only an `http(s)` URL.

A report a scanner reads back must come from that run. Each run writes its tool's report
to a new private temporary directory, which is removed afterwards. A report already inside
the scanned repository (Stryker's `reports/mutation/mutation.json`, pitest's
`mutations.xml`, BackstopJS's `jsonReport.json`) is moved aside before the tool runs;
mutmut runs in a private copy of the project in which a committed `mutants/` or
`.mutmut-cache` is removed first. Coverage files committed in the repository are not read. A tool that wrote no
report is reported as an error, not as a clean result.

**The security model for scanning an untrusted repository.** The security boundary is
three things, and only these three:

1. **Repository code does not run by default.** Every step that executes the scanned
   repository's own code is off unless the operator sets `CODEHARDENER_RUN_REPO_CODE=1`.
   Each such scanner then reports a visible skip (`repo_code_not_opted_in`), which is a
   coverage gap in the quality score, never a clean result (list below).
2. **The scanner container.** As measured on the 0.2.0 scanner image and compose
   files: it runs as the non-root user `scanner` (uid 1001, gid 65533), with tini
   (`/sbin/tini -s`) as its entrypoint and Docker's init in front of it (`init: true`).
   `deploy.resources.limits` caps it at 2400 processes and threads, 2 CPUs and 4 GiB of
   memory. It is on the compose network `codehardener`, an ordinary bridge network that
   is not `internal`: the container can reach the internet, and the hosts the adapters
   contact by default are listed, as measured, in the egress section below. The operator's `/configs`
   is mounted read-only (in `docker-compose.yml` also `/host-code` and the LLM bridge's
   token and HMAC key); `/app`, the application, is not writable by the `scanner` user;
   `/scan-target`, `/scan-results` and `/tmp` are writable. The compose files set no
   `cap_drop`, no `no-new-privileges` and no read-only root filesystem for this service.
3. **With the opt-in, repository code runs in the `repo-runner` container and nowhere
   else** (since 0.2.2; "Where repository code runs" below). That container holds no
   secret, shares no volume with another service except its own key volume, and is on an
   internal network whose only way out is a proxy with an allow-list. When it is not
   running, the steps are skipped (`repo_code_isolation_unavailable`); they do not run in
   the scanner.

The spawn chokepoint described below is a **guardrail** inside the scanner's Node.js
process. It catches developer mistakes; it is not part of the boundary. It is also the one
place that sends a repository-code step to the `repo-runner`, so a step cannot start in the
scanner by another path without failing the static test that forbids process starts
outside the chokepoint.

**Scanners that run the scanned repository's own code are off by default.** These
scanners execute code from the repository they scan (in the `repo-runner` container when
the operator opts in):

- `npm install` and its lifecycle scripts, then the test suite: jest, c8, stryker,
  fast-check, knip (which also loads the repository's config files as code);
- `pip install` of the repository, then its tests: pytest (and its `conftest.py`),
  hypothesis, mutmut;
- libyear's npm leg (`npm install` of the dependencies the repository's `package.json`
  names, in a private directory; off by default since 0.2.0, see below);
- builds: pitest (Maven/Gradle), AFL++ (CMake/Makefile, then the binary it built), and the
  package managers cdxgen and LicenseFinder run;
- configs and scripts that are code: artillery's processor, the locustfile, a
  `backstop.json`'s scripts, Playwright tests, phpstan's bootstrap files, a Postman
  collection's scripts (newman), conftest's Rego, a repository `.checkov.yaml` (which can load
  Python checks) and a repository `.pa11yci` (whose `runners` and `reporters` pa11y-ci loads
  with `require()`);
- code generated from the repository: RESTler's fuzzer runs the Python grammar RESTler
  compiles from the repository's API spec.

The list, with what each one runs, is `REPO_CODE_SCANNERS` in
`backend/src/services/scanners/repo-code.ts`. Unless the operator sets
**`CODEHARDENER_RUN_REPO_CODE=1`** (exactly `1`), each of them reports
`skipped: runs repository code; opt-in with CODEHARDENER_RUN_REPO_CODE=1` (skip reason
`repo_code_not_opted_in`). That is a coverage gap in the quality score, never a clean
result. checkov and pa11y run as before when the repository has no `.checkov.yaml` or
`.pa11yci`. With the setting on and the `repo-runner` not running, each reports
`skipped: repository code runs only in the repo-runner, which is not available`
(`repo_code_isolation_unavailable`), also a gap.

**Other tools would load repository code through a config file or a policy. They run so
that they do not**, in every mode unless noted:

- jscpd: a repository `.jscpd.json` (or the `jscpd` key of `package.json`) names a store,
  reporters and listeners, which jscpd loads with `require()`, and a `../` in a name loads
  any file of the repository. jscpd runs from a private directory with an empty `--config`
  of its own and the target as a path argument, so no repository config is read.
- libyear's npm leg is no longer one of these: since 0.2.0 it runs **only with the
  opt-in** (it is in the list above). Three independent checks in a row found a dependency
  spec the leg misread: `git@host:path`, a hidden directory, a bare `e.tgz`, an
  `npm:x@file:` alias and a relative path out of the directory were "0 packages checked"
  and clean, and a repository `package-lock.json` with `link` entries made npm link `/app`
  into the private `node_modules` and copy `/app/package.json` into its lockfile. Without
  the opt-in no npm process starts and no private directory is made: the result is `NOT
  checked: npm leg (the dependencies in package.json): skipped: runs repository code;
  opt-in with CODEHARDENER_RUN_REPO_CODE=1` (`repo_code_not_opted_in`, a gap), and on a
  target that also has Python manifests the Python leg is named the same way. With the
  opt-in, npm runs in a private directory holding one `package.json` that libyear writes
  from the repository's registry dependencies only (no scripts, workspaces or other field,
  and never the repository's `package-lock.json` or `npm-shrinkwrap.json`), with two
  empty private config files (user and global), `--ignore-scripts` and
  `--git=/bin/false`, so the repository's `.npmrc` is not read. Dependency specs are
  classified default-deny: only a semver version, range or dist-tag, or
  `npm:<name>@<version, range or tag>`, is checked. Every other spec (`file:`, `link:`,
  paths of any form, hidden directories and bare `.tgz`/`.tar` names included, git URLs
  and `user@host:path`, `github:`-style and `owner/repo` shorthands, URLs, `workspace:`,
  an `npm:` alias of any of these), a dependency npm could not install, and every
  dependency left when the leg fails are reported by name as not checked
  (`analysis_incomplete`). A registry dependency counts as checked only when npm installed
  it. Measured on the 0.2.0 scanner image with the real adapter, on the independent
  check's nine fixtures (each spec form above, the `link` lockfile with a relative and an
  absolute path, a symlinked `package.json`, and two mixed manifests), each with no network
  and on Docker's bridge network: without the opt-in all nine were `repo_code_not_opted_in`
  with no npm process and no private directory; with it all nine were `analysis_incomplete`
  naming what was not checked, nothing in the private `node_modules` resolved outside the
  private directory, the private directory never held the repository's lockfile, and no
  repository code wrote its marker. With the registry reachable, a manifest with `lodash`,
  an `npm:express@^4` alias, 17 dependencies of the other forms, a `workspaces` field and a
  `file:` override gave "2 packages checked, 1 outdated" and named those 19; the `link` lockfile fixture, whose other registry dependency
  is not published, gave "0 packages checked" and named both (npm installs all or nothing).
- OPA: `opa test` evaluates the repository's Rego, whose `http.send` reached a host the
  policy chose. `opa check` and `opa test` run with OPA's own capabilities plus
  `allow_net: []`, so every host is refused for `http.send` and `net.lookup_ip_addr`. A
  policy test that mocks `http.send` with `with` still runs.
- ESLint (eslint-security) runs through ESLint's API with no config file looked up or
  loaded, so the repository cannot name a plugin. Its runner lives in a private directory
  under `/tmp`, so a bare `require('eslint')` would find a `node_modules` left in `/tmp`
  before the image's copy: ESLint and its plugins are loaded by absolute path from
  `/opt/scanner-tools/node_modules`, and the runner refuses a module that resolves anywhere
  else. poutine gets an empty `--config` of its
  own, so a repository `.poutine.yml` cannot `include` Rego rules, and no release check.
- Without the opt-in only (with it, the repository's own file is used): oxlint gets an empty
  configuration of its own (`-c <file> --disable-nested-config`), because a `.oxlintrc.json`
  can name JavaScript plugins that oxlint runs; vale gets the default style and `--no-global`,
  because a `.vale.ini` `Transform` names an XSLT stylesheet that vale runs through xsltproc,
  and EXSLT can write any file the scanner user can (measured: a repository stylesheet wrote
  a file in `/tmp` from the default image).
- spectral uses its own ruleset (a repository ruleset can load JavaScript functions) and a
  `$ref` resolver that fetches nothing remote. giskard runs `python3 -I`.

**The spawn chokepoint is a guardrail, not a security boundary.** Every source file under
`backend/src/services/scanners/` is declared in `repo-code-classes.ts` as gated,
neutralised, reviewed-safe (it reads the repository only as data, or not at all) or a
helper, and the declaration lists the exact programs the file starts (129 files: 23 gated, 8
neutralised, 44 reviewed-safe, 54 helpers; 7 more spawning files outside `scanners/`
are declared in `NON_SCANNER_SPAWNERS`). The backend's own files start processes through
`backend/src/services/scanners/spawn/chokepoint.ts`: an adapter calls `startTool`,
`startToolSync`, `startToolThread` or `startQueueWorker` (repo-runner steps:
`startSandboxed`) with its adapter id, the program,
the arguments and the options. The chokepoint catches developer mistakes: an adapter
starting a program its declaration does not list, a shell or interpreter outside a gated
adapter, a program from the target or a writable directory, a gated tool without the
opt-in, a neutralised tool without its neutralisation. It runs in the same Node.js process
as the code it checks, so **it does not contain code that is already running inside the
scanner process** (a compromised dependency, or JavaScript that some parser evaluated):
such code can reach around it in the ways listed under "Known limits" below.

- **Static rule** (`spawn/chokepoint.static.test.ts`). It reads every regular `.ts`, `.js`,
  `.mjs` and `.cjs` file under `backend/src` (test files and `__fixtures__` excepted, as in
  the tsconfig; a symlinked file is not read), and every script outside `src` that a
  Dockerfile copies into an image. It fails when any file other than the chokepoint names
  a primitive that starts a process or evaluates code (`child_process`, `worker_threads`,
  `cluster`, `vm`, `process.binding`, `process.dlopen`, `getBuiltinModule`, `eval`, the
  `Function`, `AsyncFunction` and `GeneratorFunction` constructors, bullmq's `Worker`) as an
  identifier, a member, an element-access key or a string, including a string joined from
  literal pieces. It also fails on a direct `require()` or `import()` whose argument is not
  a literal, on an import of anything from the chokepoint other than its public functions,
  and on a process-spawning package in `backend/package.json`. It does not see every form
  (see the limits). `repo-code-classes.test.ts` checks that each declaration lists exactly
  the programs its file passes to the chokepoint.
- **Runtime allowlist**, checked on every call in production, not only in tests. A call
  is refused when:
  - the adapter id is not declared, or the nearest caller on the JavaScript stack is not a
    file with the adapter's name;
  - the program is not one of the adapter's declared programs;
  - the program is a relative path, or resolves, after symlinks, under the scan target or
    a directory the scanner user can write (`/scan-target`, `/tmp`, the OS temp directory,
    `/var/tmp`, `/dev/shm`). Bare names are looked up on the worker's PATH as it was at
    start (absolute entries outside those directories), and that PATH is the one the tool
    gets;
  - a shell, interpreter, package manager or build tool is started by a file that is not
    gated, or a gated file starts anything without the opt-in, except its reviewed-safe
    programs and its reviewed neutralised leg (checkov's default run, pa11y's single-URL
    run); libyear's npm is an opt-in-only leg, refused without the opt-in and checked for
    its neutralisation with it;
  - the options carry `shell` (an own key, a spread or a prototype), an unknown key, or no
    environment; a loader or config variable (`BASH_ENV`, `ENV`, `LD_PRELOAD`,
    `LD_LIBRARY_PATH`, `NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`, `GIT_CONFIG_GLOBAL`,
    `GIT_CONFIG_SYSTEM`, `GIT_CONFIG`, `GIT_DIR` and git's other path variables, ...)
    points at the target, a writable directory or a relative path; or an `npm_config_*`
    variable is set;
  - an interpreter is given a script under the target (Python must run with `-I`);
  - a neutralised tool runs without its neutralisation (its private config, the target as
    a path argument, ...). libyear's npm (with the opt-in) and checkov's default run accept only their
    adapter's own arguments, each at most once, so a later `--ignore-scripts=false`, a
    joined `--config-file=` or `--directory=`, a second `-d` or an abbreviation is refused;
  - a reviewed tool gets an argument that runs a program or loads a configuration: tar
    `-I`, `-F`, `--use-compress-program`, `--to-command`, `--checkpoint-action` and the
    other script options; find `-exec`, `-ok` and `-delete`; curl a config file or a
    `scheme://` URL to any host but the loopback one; docker any subcommand but `run` (only
    with `--rm`, `--init`, `--cap-drop ALL`, `no-new-privileges`, a pid limit, read-only
    mounts and a reviewed scanner image), `ps`, `kill` and `inspect` of its own containers,
    `info` and `version`; `timeout` any program the same checks would refuse on its own;
  - git gets a `-c` key, before or after the subcommand, that runs a program or loads a
    configuration (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.pager`,
    `diff.external`, `protocol.ext.allow`, `protocol.file.allow`, every `alias.*`,
    `filter.*`, `include.*`, `url.*`, `pager.*` and `submodule.*` key, and every key ending
    in `command`, `helper`, `driver`, `textconv`, `program`, `hook`, `editor`, `pager`,
    `proxy`, ...; an empty `credential.helper`, which turns the helpers off, is allowed; the
    same rule applies to `GIT_CONFIG_KEY_n`); a subcommand option that runs a program
    (`rebase -x`/`--exec`, `grep -O`/`--open-files-in-pager`, `difftool`/`mergetool`
    `-x`/`--extcmd`, `--upload-pack`, `--receive-pack`, also abbreviated, as git accepts);
    or `--config`, `--template`, `ext::` and the like. The chokepoint then appends
    `core.hooksPath=/dev/null`, an empty `core.fsmonitor` and `protocol.ext.allow=never`
    after the caller's global options, and git applies the last value of a key.
  - Every start, of git or of any other tool (a tool may run git itself), also carries
    git settings in its environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n`,
    `GIT_CONFIG_VALUE_n`), which outrank every configuration file. One part is a fixed list
    (hooks directory, fsmonitor, attributes file, gpg programs, pager, editor, ssh command,
    proxy, credential helper). The other is read from the scan target, and from every
    checkout nested in it, before the scan starts: each program the target's own git
    configuration names under a name of its choosing gets a value that does not run it.
    Content filters (`filter.<name>.clean`, `.smudge`, `.process`) become empty and not
    required, and `diff.<driver>.textconv` becomes `cat`; a tool's own `git status` or
    `git diff` then reads the same as on a checkout without them. `diff.<driver>.command`
    and `diff.external` become `false`: no value leaves an external diff's output
    unchanged, so a tool's own `git diff` on such a checkout fails instead of running the
    program. Hooks declared in the configuration (`hook.<name>.command`, git 2.54 and
    later, which `core.hooksPath` does not reach) are disabled, and a `pager.<command>`
    is set to "do not page". The two programs these values name are given by absolute path
    (`/bin/cat`, `/bin/false`). A target is not scanned when its git configuration cannot
    be read, when it holds more than 200 checkouts, when a directory in it cannot be listed
    (a submodule under it could not be read), or when a checkout in it is owned by another
    user than the scanner's (git then hides its configuration from the scanner but not
    from a tool that trusts the directory itself). One visible effect: with a content
    filter switched off, a git-lfs checkout whose files were copied in (stale index) shows
    its large files as modified to a tool that asks `git status`.
    Not read: a git directory stored under a name other than `.git` (a bare repository
    inside the target, or a target that is itself one). None is needed: every tool start
    carries `safe.bareRepository=explicit`, so a git that a tool runs from inside such a
    directory stops with "cannot use bare repository" and runs none of its programs
    (measured, git 2.52.1 and 2.54.0). A target that is itself a bare repository is
    therefore not read as a git checkout by any tool (gitleaks reads its files with
    `--no-git`). `merge.<driver>.driver` is not switched off: it runs only under a git
    merge, which neither the product nor a shipped tool runs (measured).

  ZAP's `zap.sh` and its packaged Python scan scripts are accepted only when their real
  path is inside a ZAP install under `ZAP_TOOLS_DIR`; llm-agent's grep worker is named, not
  given as a path, and the chokepoint resolves its file. A refused call throws a
  `ToolRefusedError` (`tool_error: refused to start ...`). The chokepoint records each
  refusal with the scan and the scanner that were running (an async-context scope that the
  pipeline sets for each scanner). The pipeline reports every refusal recorded while a
  scanner ran, whatever id it carries (the adapter's, a helper's such as `file-walk`, or
  `(lockdown)`), as that scanner's `tool_error`, also when the scanner caught the error; a
  refusal recorded after its scanner returned is applied to that scanner's result, and one
  recorded in the pipeline's own steps (or with no scope) becomes a failed
  `spawn-chokepoint` entry. A refusal never leaves a scan with `success: true` and no gap.
  The declarations and the rules are deep-frozen copies taken when the module loads, on
  objects with no prototype, so a key added to `Object.prototype` declares nothing.
- **Process-wide lockdown.** Outside the test runner, loading the chokepoint replaces the
  process-starting functions of `child_process` and `ChildProcess.prototype.spawn`,
  `worker_threads.Worker`, `cluster.fork`, the `vm` functions, `process.binding` and
  `process.dlopen` with guards that refuse. The guards let through the chokepoint's own
  starts, the calls of four reviewed dependencies (stripe, detect-libc, thread-stream,
  pino), admitted only when the calling file's real path is inside that package's real
  path in the application's own `node_modules`, and native addons inside that
  `node_modules`.

**Known limits of the guardrail**, one per class. Each needs code that is already running
in the scanner process, or an adapter change in a form the rules do not parse:

- Code that runs before the chokepoint module first loads is not covered by the lockdown.
- The caller is identified from the JavaScript stack, which code in the process can
  rewrite (`Error.prepareStackTrace`), and by the file's name, wherever that file is.
- Time of check and time of use: the argument array is read again after the check (a
  `Proxy` can change it), and the program's path is checked and then resolved again by
  the exec (a symlink swapped in between wins a race).
- Interpreter code given with `-c` or `-e` is checked against a short list of primitives;
  other forms pass (python's `from os import system`, node's `module.constructor._load`,
  a joined `--import=`).
- curl's loopback rule reads `scheme://` URLs only; a host without a scheme, or `--url=`,
  is not checked.
- The static rule misses evasion forms (a `require` held in another variable,
  `module.require`, `require.call`, `createRequire` under another name, `Reflect.get` on
  `process`, a computed key on a module object, ...: an independent check found 19 of 24
  forms that it does not catch) and does not read symlinked source files.
- `eval` and the `Function` constructors are denied by the static rule only; the worker
  does not run with `--disallow-code-generation-from-strings`.

Found by an independent check on the previous release (VERDICT-19), and not fixed: each
needs code already running in the scanner process.

- `HOME` or `XDG_CONFIG_HOME` passed to a tool and pointing at a writable directory is not
  refused, so git reads a `.gitconfig` (or `git/config`) there that can set `diff.external`.
- Clustered short git options (`clone -qc key=value`, `clone -qu <program>`) are not split,
  so the `-c` key rule and the `-u`/`--upload-pack` rule do not see them.
- `BASH_ENV`, `GIT_CONFIG_GLOBAL` and the other loader variables given as a relative name
  without a slash, or through `/proc/self/cwd` or `/proc/<pid>/cwd`, are not resolved before
  the writable-directory check.
- `new ChildProcess()._handle.spawn()`, the native handle under the guarded
  `ChildProcess.prototype.spawn`, is not guarded.
- The chokepoint's checks call built-in prototype methods (`Array.prototype.includes`, ...);
  code that replaces one changes their answers (only `Object.prototype` keys are defended).
- `module._compile` with a chosen file name (one inside a reviewed dependency's package)
  makes its code pass the stack-based caller check as that dependency's.
- A refusal recorded after the scan's result is written (a start fired by a timer after the
  pipeline settled) is reported by no scan.
- `GIT_SEQUENCE_EDITOR` is not checked (it ran a repository file and an `sh -c` command);
  `EDITOR`, `VISUAL` and `PAGER` are refused only when a word of the value is a path into
  the target or a writable directory or contains a `/` (so `sh -c '...'` passes), and an
  editor or pager variable not on the list is not checked (`GIT_EDITOR` and `GIT_PAGER` are
  refused).

`repo-code.test.ts` runs every gated and neutralised scanner without the opt-in and checks
what it started, from where, and with which config: libyear starts no npm process and makes
no private directory (and, in a test with the opt-in, npm's private directory holds only the
`package.json` libyear writes), giskard's Python has neither `""` nor the target on `sys.path`,
OPA's capabilities allow no host. `backend/tests/repo-code-markers/` holds a fixture per
gated and neutralised scanner that plants code writing a marker; `sh run-markers.sh <image>
0` runs each one in a scanner image. What the chokepoint cannot see is a tool that loads its
input as code on its own (a config file it searches for, a plugin it resolves): that is the
per-tool review recorded in `repo-code-classes.ts`, and the marker fixtures check it for the
tools listed. The guardrail was checked with mutants, each applied alone to a clean clone
of this release and run against the full backend suite: an independent check's 27 mutants
of the gates and neutralisations (27 of 27 fail a test); its 22 of the rule before the
chokepoint, re-anchored to it (22 of 22); its 7 aimed at starts an earlier release's
chokepoint let through (5 of 7; the two that survive are known limits below:
`module.require` with base64-built names reaching `new ChildProcess().spawn`, which the
static rule does not see and which the lockdown refuses only outside the test runner, and
python's `from os import system` in giskard's `-c` code); its 10 aimed at starts the
previous release's chokepoint let through (2 of 10; the eight that survive are known limits
below: `HOME` and `XDG_CONFIG_HOME` for git, `clone -qc` and `clone -qu`,
`GIT_SEQUENCE_EDITOR`, a relative `BASH_ENV`, `GIT_CONFIG_GLOBAL` through `/proc/self/cwd`,
and `new ChildProcess()._handle.spawn()`); 18 of our own aimed at the previous release's
changes (18 of 18); and 13 of our own aimed at libyear's npm leg (13 of 13). Each kill is
by a test that does not measure time. The six of the independent check's mutants that ran
a repository file at run time before the chokepoint existed were run on the previous
release's code outside the test runner, in `node:22` and in the scanner image: in all 12
runs the start was refused, nothing wrote its marker, and the pipeline reported trivy as
failed with the refusal as its `tool_error`. (In the scanner image, trivy itself returned
`success: true` in all 6, having caught the refusal; the release before it reported such a
scan as clean when the refusal was recorded under another id, which is fixed above.)

**Where repository code runs (since 0.2.2).** Setting `CODEHARDENER_RUN_REPO_CODE=1` runs
untrusted code from the scanned repository in a separate container, `repo-runner`, never in
the scanner. To use it with `docker-compose.yml`:

```bash
# in .env
CODEHARDENER_RUN_REPO_CODE=1
# then
docker compose --profile repo-code up -d --build
```

That starts two more services. `repo-runner` is the scanner image with another command: a
small agent that accepts one scan's session at a time from the scanner, receives a copy of
the scan target, starts each step as an unprivileged user that is new for every scan, and
sends back what the step wrote. `repo-egress` is its only way out: a proxy that forwards to
the package indexes (npm, PyPI, Maven Central, Gradle, RubyGems, Packagist, Go, crates.io)
on port 443 and to the hosts you list in `REPO_CODE_EGRESS_ALLOW`, and answers 403 for
everything else, naming the host in its log. The limits are `REPO_CODE_MEMORY`,
`REPO_CODE_CPUS`, `REPO_CODE_PIDS_LIMIT`, `REPO_CODE_WORKSPACE_SIZE` and
`REPO_CODE_TMP_SIZE` (`.env.example`).

Before 0.2.2 this code ran inside the scanner as the scanner's own user. It could read the
scanner's secrets from `/proc`, reach the database, Redis, the backend and the AI runner,
write the scan's results, and leave a process or a file that changed a later scan. In the
runner it has none of those to reach; its processes are killed and its files removed when
the scan's session ends, and the next scan gets another user. `CHANGELOG.md` (0.2.2) has
the measured before/after table and `docs/security/repo-code-isolation.md` the design.

What it does not do. It is a container, not a virtual machine: a kernel or runtime
vulnerability is out of scope. Repository code can still talk to the allowed package
indexes and send them what it likes, the repository's own contents included. It can use the
runner's limits to the full and make its own scan's steps fail. And what those steps report
(test results, coverage, mutation scores) is the repository's own word. A tool that needs a
host you have not allowed, or that ignores `HTTP_PROXY`/`HTTPS_PROXY`, fails to connect;
the proxy log shows the host. Scanners that target a URL from inside a repository-code step
(artillery, locust, newman, Playwright, backstop, RESTler) reach it only if you allow it.

`docker-compose.prod.yml` and the Helm chart have no `repo-runner` in 0.5.0. There the
setting (`scanner.runRepoCode: true` in Helm) leads to the skip above, not to a run.

**The scanner container has a process cap.** `docker-compose.yml` and
`docker-compose.prod.yml` give the scanner service `init: true` and
`deploy.resources.limits.pids: ${SCANNER_PIDS_LIMIT:-2400}`, which counts processes and
threads. (Not a top-level `pids_limit`: next to the service's `deploy` limits, Compose
rejects the file with "can't set distinct values on 'pids_limit' and
'deploy.resources.limits.pids'". `compose-render.test.ts` runs `docker compose config` on
both files and on the scanner-extended override.) A fork
storm, from repository code under the opt-in or from a runaway tool, then fails with
`EAGAIN` inside the scanner container instead of exhausting the Docker host's process
table and taking other containers down with it. Measured in the scanner image with
`pids.peak` of the container's cgroup, every scanner of the `full` profile, 5 at a time,
on this repository: in the previous round one scan peaked at 172 by default and 183 with
the opt-in, and five such scans at once (the scan worker then ran up to 5 jobs; it now runs
one, see "Scans run one at a time") at 546 and 596;
an independent check measured 158 and 654 by default, and on the image after it 161 and 705.
Two releases ago, by default, in two measurements: one scan peaked at 167 and 156, five at
once at 593 and 625. On the 0.2.0 image, by default: one scan peaked at 142, five at
once at 609. 2400 is 3.4x the largest of these (705). A fork storm in a container capped at 64 got `EAGAIN` 1,713
times while other containers on the same host stayed healthy. Raise `SCANNER_PIDS_LIMIT` in
`.env` if scans fail with `EAGAIN`. Helm cannot set this per pod: Kubernetes has no
pod-level pid field. It is the kubelet's `podPidsLimit` (or `--pod-max-pids`), set per node
by the cluster operator (see `scanner` in `helm/codehardener/values.yaml`).

**Every tool runs in a home of its own, with an allow-listed environment.** With the
opt-in set, that includes the repository's own code that the scanners above run. Each run
gets a new directory (mode 0700) as `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`,
`XDG_DATA_HOME`, `XDG_STATE_HOME` and `TMPDIR`. It is created before the run and deleted
after it, so no later run reads what an earlier run's tool wrote into its home (nuclei's
`~/.config/nuclei/config.yaml`, an npm or pip cache, packages in `~/.local`). That holds
for tools that end when their run ends, and for the home only: `/tmp`, `/var/tmp` and
`/dev/shm` are shared by every run in the container and are not emptied between scans.
(Repository code is not among those tools since 0.2.2: its home is created in the
`repo-runner` and removed there.) A tool's environment is `PATH`, `LANG`, `LANGUAGE`, `LC_*`, `TZ`, the
scanner image's own tool settings (`NODE_ENV`, `NODE_PATH`, `NODE_VERSION`, `PLAYWRIGHT_*`,
`PUPPETEER_*`, `CHROMIUM_PATH`, `CHROMEDRIVER_*`, `GOTOOLCHAIN`, `YARN_VERSION`, each by exact
name), the run's home, `CODEHARDENER_RUN_TAG`, and the variables its adapter names for it.
For example, socket gets `SOCKET_API_KEY`, and the docker CLI and trivy's and grype's image
scans get `DOCKER_HOST`, `DOCKER_CONFIG` and the other docker client settings. Proxy
variables pass only when the operator sets `CODEHARDENER_TOOL_PROXY=1`, also when an
adapter names one. Some names are never passed, even when an adapter names one:
- the worker's own secrets and service settings: `DATABASE_URL`, `JWT_SECRET`,
  `INTERNAL_API_KEY`, `ENCRYPTION_KEY`, the GitHub, DefectDojo, Stripe, Redis, Postgres, n8n
  and Claude/Anthropic settings, and `PDCP_*`/`ENABLE_CLOUD_UPLOAD`;
- any name that looks like a token, secret, key or password (`*_TOKEN`, `*_SECRET*`,
  `*_KEY`, `*_PASSWORD`), and the `AWS_*`, `GH_*`, `GITHUB_*` and `NPM_*` families
  (`SOCKET_API_KEY`, for socket, is the one named exception; socket runs no repository code);
- the variables that change how a runtime loads code: `NODE_OPTIONS`, `LD_*`, `DYLD_*`.

**git never reuses a checkout.** Every scan empties `/scan-target` and clones the
repository again. Repository code that ran in an earlier scan could have written
`.git/hooks/*` or `.git/config` (`core.fsmonitor`, `core.hooksPath`). Before this change, the
next scan of the same repository updated the checkout in place and ran such a hook, with
the clone's `Authorization` header in its environment. Every git call the scanner makes also
carries `-c core.hooksPath=/dev/null -c core.fsmonitor=`, so no hook or fsmonitor command
runs. The clone credential goes only to the calls that talk to the remote (the clone and
the fetch for a pinned commit), never to the local checkout, clean and rev-parse calls.

In the scanner images the `scanner` user, which runs the repository's code, owns only
`/scan-target`, `/scan-results`, `/app/scan-results` and `/app/keys`. Its home, the worker's
code and dependencies in `/app`, and every tool binary are root-owned, and the image build
fails if that stops being true. Before this, that user owned all of `/app` (the worker's
compiled code, its `node_modules`, ZAP and PMD) and the `lychee` and `typos` binaries on
`PATH`. trivy's and grype's vulnerability databases are baked read-only into
`/opt/codehardener-db` and are never updated at scan time. trivy runs with
`--skip-db-update`, and its evidence names the date of the database it used. grype keeps
its own age check, so **grype fails loudly once its database is more than 5 days old
(`max-allowed-built-age: 120h`): rebuild the scanner-extended image at least that often.**
opengrep's rules are baked in the same way, into `/opt/codehardener-rules/rules`: 425 rule files
of GitLab's sast-rules v2.10.2 (C#, Go, Java, JavaScript/TypeScript, Kotlin, Objective-C,
Python, Scala, Swift), pinned by commit and SHA-256 and licensed MIT, Apache-2.0 or LGPL-3.0
(see [NOTICE](NOTICE)). They are fewer than semgrep's registry packs, which earlier versions
downloaded on every scan, and they change only when the image is rebuilt with a newer pin;
add your own in `/configs/semgrep-rules.yml`. Before each scan the adapter compares every file
in that folder with the manifest written at build time (number of files and rules, SHA-256): a
missing, empty, partial or altered set fails the scan. So does a scan for which semgrep does not
list every baked rule as loaded; custom rules are not counted as baked ones. semgrep itself is pinned to one version, and its
dependencies by hash (`backend/scanner-requirements/semgrep.txt`); other Python tools in the
image share the same site-packages, and some of them are still installed unpinned.
Caches no longer carry over between runs, so npm, pip, Go and Maven downloads are repeated
by every scan that needs them, where the network allows. semgrep's version check is off,
both in the opengrep scanner and in the image's HEALTHCHECK: with an empty home it would
run on every start, and it waited 117 s when semgrep.dev was unreachable.

**Measured** in the scanner images:

- The worker's environment held 13 sentinel secrets, plus `ENABLE_CLOUD_UPLOAD`,
  `HTTPS_PROXY` and `XDG_CONFIG_HOME`. With the opt-in set, a repository's npm `postinstall`
  (run by the jest adapter) and its pytest `conftest.py` saw none of them: 0 of the 13 sentinel values, and
  a `HOME` of their own. In the previous image, each saw all 13 and the worker's own home.
- In the egress catcher (every address routes to a logger), with the opt-in set, the
  repository's `postinstall` wrote nuclei's config file into its run's home. That home is
  deleted when the run ends, so the next default nuclei scan in the same container sent
  nothing to another host. Files left in the shared scratch areas are not deleted. In an
  independent check, an opt-in artillery processor that started no process left
  `/tmp/node_modules/eslint` and `eslint-plugin-security`. On the previous image the next
  default eslint-security run loaded both (4 markers), and the next
  default nuclei scan loaded 9,861 templates and sent 8
  packets to www.rdap.net. On this image: 0 markers, 0
  packets, 9,860 templates. A wider plant left, in each of `/tmp`,
  `/var/tmp` and `/dev/shm`, a `node_modules` copy of every one of the image's
  1,124 Node packages, Python modules named `json`, `yaml`, `re`, `typing`,
  `sitecustomize` and `usercustomize`, ESLint, oxlint, vale, jscpd, spectral, semgrep and npm
  config files that name code to run, and a `.git` whose `core.fsmonitor` and hooks write a
  marker. Then every default-profile adapter and every reviewed-safe and neutralised adapter
  of each image ran in default mode, followed by a default nuclei scan: 0 markers and no `xmark` file in both images, and the default nuclei scan after them loaded 9,860 templates and contacted nothing but the target
  (3 markers: ESLint and both plugins loaded from `/tmp/node_modules` on the previous image). That is what was measured, not a proof that no
  tool reads anything from those directories. That does not hold for a process that
  outlives its run. In the independent check's escapee fixtures, a `postinstall`
  starts a process that clears its environment (`env -i`), makes itself non-dumpable,
  hops pids, or just stays. The next default nuclei scan then connected to www.rdap.net
  (4 packets) for all but the last on the previous image. On this image:
  - **by default** (jest, pytest, stryker, c8, knip, fast-check, hypothesis, mutmut,
    artillery, locust and AFL++ all reported the skip), 0 packets to any other host for all
    five, with 9,860 templates loaded. The same held with the escapee started through a
    repository `.jscpd.json` or `.npmrc`, which the previous image ran by default (4 packets
    each). That is what was measured, not a proof that no other path exists;
  - **with `CODEHARDENER_RUN_REPO_CODE=1`**, the `env -i` and the non-dumpable escapee
    still leaked 4 packets each, and the pid hoppers and the plain one gave 0. That was
    measured when repository code ran in the scanner. Since 0.2.2 it runs in the
    `repo-runner`, where an escapee cannot write into the scanner's homes at all.

  The jest adapter's own `npm install`, when it runs, still looks up and connects to
  registry.npmjs.org.
- nuclei's config was planted in a writable worker home (`include-templates:`, `workflows:`,
  `proxy:`) or in `XDG_CONFIG_HOME`, or `PDCP_API_KEY` and `ENABLE_CLOUD_UPLOAD` were set for
  the worker. In each case a default nuclei scan sent 0 packets to any other host. The
  previous image sent 4 each to www.rdap.net. With `proxy:`, it sent 11,852, routing the
  whole scan through the proxy. With `PDCP_API_KEY`, it sent 14, uploading to
  api.projectdiscovery.io.
- The pinned store against an IP and a hostname target sent 0 packets to any other host.
- An idle scanner container for 100 s, HEALTHCHECK on: healthy, 0 packets. The previous
  image's HEALTHCHECK looked up semgrep.dev 16 times and opened 8 TLS connections to it, and
  its probe timed out, so the container was not healthy in that time.
- Paths the `scanner` user can write, other than its per-run homes: 15,386 in the previous
  image (the worker's compiled code and `node_modules` among them). In this one, only
  `/scan-target`, `/scan-results`, `/app/scan-results` and `/app/keys`, plus the shared
  scratch areas `/tmp`, `/var/tmp`, `/dev/shm` and `/dev/mqueue`.
- 13 adapters ran with no network on a small fixture: trivy, grype, opengrep, bandit, ruff,
  eslint-security, gitleaks, checkov, hadolint, syft, kube-linter, typos and lychee. None
  lost its baked data. Twelve gave the same results as on the previous images. trivy gave 38
  findings, where the previous images' trivy failed: its database was a day old, so it tried
  to update it.
- checkov in the scanner-extended image, on a repository with no `.checkov.yaml`: the
  previous image looked up and connected to api0.prismacloud.io and pypi.org (15 events in
  the catcher). This one runs it with `--skip-download` and
  `CKV_SKIP_PACKAGE_UPDATE_CHECK=true`: 0 events, the same 10 findings.

What this does not cover:

- Until 0.2.2, with `CODEHARDENER_RUN_REPO_CODE=1`, a process the repository's code
  started could outlive its run inside the scanner. Since 0.2.2 that code runs in the
  `repo-runner`, where every process of the scan's user is killed when its session ends
  (measured: none left, and the runner's `/tmp` and `/scan-target` empty). The rest of this
  item describes the scanner's own sweep, which still applies to the tools that run in the
  scanner, and what it missed when repository code ran there. The end-of-run sweep kills every process that still carries the run's tag, and
  the members of their process groups. It repeats until three passes in a row find
  nothing, so a process that keeps forking a successor is caught (measured: 0 of 40 such
  hoppers survived, against 11 and 10 of 40 in two runs with the previous sweep). Since
  0.2.1 it also chases a hopper by the last pid the kernel handed out, because listing
  `/proc` is too slow once a few hundred processes are visible. It misses a process that
  cleared its environment or made itself non-dumpable once no tagged process is left in its
  group. It needs an init that reaps orphans, as the image's tini does: in a container with
  no init, 10 of 10 hoppers survived. A survivor can write into a later run's home (nuclei's
  config, measured above), create one of the timestamped report paths under the shared
  `/tmp`, `/var/tmp`, `/dev/shm` or `/dev/mqueue` first (allure, artillery, locust, newman,
  restler, the Playwright results, ZAP's auth context), and read later runs' environments.
  By default the scanners listed above skip, and the neutralised tools run with the
  neutralisations listed above, which keep them from loading the repository's code and
  configuration in the ways that were found. That is measured, not proven: a marker fixture
  per gated and neutralised scanner wrote 0 markers by default in the default and
  scanner-extended images, and the escapee and leftover fixtures above sent 0 packets. It
  covers the ways tested and the scanners as classified in `repo-code-classes.ts`, not
  every way a tool can read its input.
- **What the adapters contact, by default (measured).** In the egress catcher, every
  default-profile adapter and every reviewed-safe and neutralised adapter, one step each
  (33 in the default image: trivy, gitleaks, opengrep, syft, package-validator, oxlint, ruff,
  actionlint, jscpd, typos, gosec, kube-linter, kubeconform, schemathesis, spectral, lychee,
  vale, eslint-security, opa, giskard, bandit, hadolint, deepeval, threatmodel, keploy,
  selenium-gen, dotenv-linter, libyear, scorecard, pmd, scancode, cosign, socket; and in the
  scanner-extended image checkov, grype, poutine, cargo-audit and dockle, with trivy,
  kube-linter, spectral, vale, opa and libyear again), on a fixture whose `pom.xml` names its
  own Maven repository, whose `.tf` files use remote modules (a git, an HTTP and a registry
  source), whose `kustomization.yaml` names a remote resource, whose OpenAPI spec has a
  remote `$ref`, whose `package.json` names a URL and a GitHub dependency, whose
  `package-lock.json` resolves from a host of its own, whose `.npmrc` and `.yarnrc.yml` name
  registries and whose `requirements.txt` names an index. pmd found no Java file in that
  fixture and skipped; run again on a Java fixture whose `pom.xml` names its own repository,
  it reported 3 findings and contacted nothing. cosign skipped (no container image was
  configured), so what it contacts for an image was not measured. What was seen:
  - **trivy fetches the remote terraform modules the repository names** (DNS lookups and a
    TLS connection to each of the three module hosts). trivy has no switch that stops this
    short of turning its terraform scanning off. **This is a request from inside the
    scanner's network to a host and path the scanned repository chose (server-side request
    forgery)**: a module source can name an internal address the scanner can reach. Run the
    scanner on a network from which it cannot reach what a scanned repository must not
    reach. Everything else trivy contacted before
    (the Maven repository the `pom.xml` named, repo.maven.apache.org, mirror.gcr.io,
    check.trivy.dev) it no longer contacts: it runs with `--offline-scan
    --skip-check-update --skip-version-check --disable-telemetry`.
  - opengrep contacted semgrep.dev and metrics.semgrep.dev up to 0.2.3 (its rule registry).
    Since then it uses only the rules baked into the image, with metrics off, and it
    completes on a network without internet.
  - kubeconform contacts raw.githubusercontent.com (the schemas it validates against; offline
    it reports `tool_unavailable_offline`).
  - syft contacts toolbox-data.anchore.io.
  - package-validator looks up the packages the repository declares on registry.npmjs.org and
    pypi.org, by design: that is the check.
  - **socket contacts registry.npmjs.org** (DNS lookups and a TLS connection). The shipped
    socket CLI as measured (1.1.158; 0.2.2 ships 1.14.0, not re-measured) has no offline
    flag or variable (`socket --help`, `socket --help-full`), so this is disclosed, not stopped.
  - Every other adapter in the list contacted nothing. kube-linter (which built the
    kustomization and contacted its remote host before) and schemathesis (which fetched the
    remote `$ref` before) now contact nothing: see their entries above.

  Also by design, and not seen in this fixture: lychee requests the links in the
  repository's docs (the fixture's one link was a private address, which lychee is told to
  skip; `LYCHEE_EXCLUDE_HOSTS=host1,host2` names further hosts, with their subdomains, that
  it must not request, and the result then says how many links that setting left
  unchecked), and with the opt-in jest's `npm install` and pip fetch the dependencies the
  repository declares, and libyear's npm leg (off by default since 0.2.0; the
  previous release's leg contacted registry.npmjs.org and a URL dependency's host by default)
  installs the repository's registry dependencies from registry.npmjs.org; a URL dependency
  is no longer fetched, as it is not a registry spec. That is what was measured on these fixtures, not a list of every host
  a tool can be made to contact.
- The scanned repository's own configuration files (`.gitleaks.toml`, `pytest.ini`,
  `jest.config.js`, `.semgrepignore`) still apply to its own scan, and the operator's
  `/configs` mount is read where documented.
- `/app/keys`: the worker's attestation signing key. In `docker-compose.yml` and
  `docker-compose.prod.yml` it is the `signing_keys` volume, shared with the backend (which
  mounts it at `/data/keys`), so the API can verify what the worker signs. That directory
  belongs to the `scanner` user. Until 0.2.2 repository code run with
  `CODEHARDENER_RUN_REPO_CODE=1` could read the key there. Since 0.2.2 that code runs in
  the `repo-runner`, which does not have the scanner's `/app/keys`. A scanner tool that is
  tricked into running code inside the scanner container could still read it.

A finding needs a real result, and a clean result needs a real run. An entry with no
identifying fields (dalfox's `{}` placeholder, a jscpd duplicate with no file names, a
schemathesis failure with no check code) never becomes a finding. A report file's
existence is not taken as proof that the tool ran: the adapter reads the tool's own
evidence (dalfox's `Finish Scan!` line, schemathesis's tested-operation count, the pairs
BackstopJS actually compared, jscpd's source count, ffuf's request and error counts,
sqlmap's connection messages). ffuf first asks the server for a few made-up paths. Results with
both the status and the size of that answer are counted as left out (the scan result lists up
to 20 of them), so a server that gives every path one answer is not reported as thousands of hidden
endpoints, and a 401 or 403 page is still reported. The run is reported as incomplete if those answers
differ in size, are HTTP 429 or 5xx, or all have a status ffuf does not report (such as 400 or 308;
404 and 410 are the normal case). Not noticed: a server that starts to answer 429, 502 or 503 later in the run, because
ffuf's report does not show those answers.
spectral runs with the built-in OpenAPI ruleset (`spectral:oas`, recommended), which the scanner supplies;
repository rulesets are not loaded. The scanners write no config into the scanned tree:
vale's default config and spectral's ruleset come from a private temporary directory,
and a committed `.vale.ini` symlink is never followed. license_finder's package-manager
logs go to a private temporary directory too, not to `./lf_logs`, so a committed `lf_logs`
symlink is not written through. spectral follows a `$ref` only to a file whose real path
is inside the scan target: it never fetches a remote (`http`/`https`) ref, and it does not
read a file that a `../` path, an absolute path or a symlink places outside the target. A
ref it refused makes the result `analysis_incomplete` and names the ref, because the part
of the spec it points to was not linted. When a target URL is configured, the
pipeline probes it once (with `node:http`, so a target on a port that `fetch` refuses,
such as 6667, is still reached); if it does not answer, the scanners that test only that URL
(zap, nuclei, dalfox, ffuf, sqlmap, axe-core, pa11y, RESTler) report `target_unreachable`
without running. An API spec path, configured or found in the repository, must resolve
(following symlinks) inside the scan target, or the scanner refuses to run. Kubernetes
manifests are found by a file walk in the backend, not by the image's busybox `grep`,
which rejects `--include`. kube-linter is handed each Helm chart directory and every other
YAML file, never a directory: in a directory it builds any kustomization it finds, and
kustomize fetches the remote resources and bases a `kustomization.yaml` names. So a
kustomization's own file is not linted and its patches are not applied; the resources it
lists are linted as they are on disk. For kube-linter each YAML file is read whole (up to 32 MiB, and
128 MiB across all files), so a manifest after a long comment header is found. There is no
limit on the number of manifests. At most 50,000 YAML documents are parsed per scan. A file
past any of these limits makes the result `analysis_incomplete`, naming the limit and the
files. kubeconform validates against schemas it downloads, so offline
it reports `tool_unavailable_offline` with nothing validated. nuclei needs templates. The
scanner image ships a pinned projectdiscovery/nuclei-templates release (v10.5.1, 14,104 YAML
files, checked against its SHA-256; image label `org.codehardener.nuclei-templates.version`)
at `/opt/nuclei-templates`, readable by the `scanner` user. A default scan also runs the
first-party ruleset `scanner-configs/nuclei-custom/ai-code-checks.yaml` (mounted at
`/configs`), but only when its content has the SHA-256 of the shipped file, and from a copy
in the scan's own temp directory. **Operator templates are off by default.** That covers
`./nuclei-templates` (its mount in `docker-compose.yml` is commented out),
`NUCLEI_TEMPLATES_DIR`, and any other file in `/configs/nuclei-custom`. None of them is
loaded, and when one holds something, the result's hint names it and says it was not
loaded. `NUCLEI_OPERATOR_TEMPLATES=1` (exactly `1`) loads them; what that means is below.
With no readable template, nuclei reports `no_scanner_templates` and does not run, rather
than a clean scan that asked nothing. nuclei runs with `-duc`, so
it never installs or updates templates on its own (without it, a networked run installs the
newest, unpinned release into `~/nuclei-templates`), and `~/nuclei-templates` is not read.
**By default nuclei skips the templates tagged `fuzz`, `dos` and `intrusive`** and the
templates that would contact anything but the target (below): 9,860 templates from the
pinned store load for an http target. It uses a 5 s request timeout, so that a run fits inside its 300 s limit.
Measured in the scanner image, offline, against loopback servers, before the off-target
exclusion (10,350 templates then): about 97 s against a node server and 205-218 s against a
Python stdlib server, which leaves some requests unanswered (at nuclei's default 10 s
timeout that server took about 375 s). Set `NUCLEI_FULL_TEMPLATES=1` on the scanner
container to add the `fuzz`, `dos` and `intrusive` templates (10,476 load for an http
target; the off-target exclusion still applies). A slower real target can still reach the
300 s limit; that is reported as an error, never as clean.
The scan evidence states which selection ran. jscpd is 5.4.2 (the Rust engine; see
CHANGELOG, 0.2.2). schemathesis tests a running API, so without a target URL it reports
`no_target_url`; the spec's security-definition check still runs. schemathesis fetches a
remote `$ref` itself and has no option that stops it, so a spec with a `$ref` that names a
URL, or a file whose real path is outside the scan target (followed through the local files
it references, at most 50), is not fuzzed: the result is `analysis_incomplete`, naming the
references, and the security-definition check still runs. A spec that cannot be parsed is
not fuzzed either.

**What leaves the scanner container (nuclei).** A default scan runs only the pinned store
and the first-party ruleset. It contacts the target and nothing else. For a hostname target
it also looks up that one name, through the container's own resolver. Five settings enforce
this:

- **Templates in the pinned store that are not provably on-target are excluded** (`-et`).
  When the image is built, `backend/src/services/scanners/nuclei-scope.ts` reads every
  `.yaml` and `.json` file in the pinned store (the extensions nuclei loads). It keeps a
  template only when every address the template uses is the target: `{{BaseURL}}` or
  `{{RootURL}}` with a path, `{{Hostname}}`/`{{Host}}` (also on another port), or a
  relative path. For raw requests, the `@Host:` line and an absolute request line must be
  the target, and redirects may only be followed on the same host.
  These rules are written for, and checked against, the pinned v10.5.1 store. It has, for
  example, no `constants:` block and no redirect value but `true`/`false`. They are not a
  general filter for arbitrary templates. This excludes 2,865 of the 14,104 templates in
  v10.5.1. The list also names 2 of the store's 4 `.json` data files, which are not
  templates. Among the excluded templates are self-contained templates and workflows,
  templates that name another host, and the one template that calls nuclei's `public_ip()`
  helper (checkip.amazonaws.com). Examples: `rdap-whois` sends the target's name to
  www.rdap.net, and `azure-domain-tenant` sends it to login.microsoftonline.com. The list
  is `/opt/nuclei-templates.off-target.txt`.
- **No template follows a redirect** (`-dr`), whatever its `redirects:` says, so a target
  that redirects to another host causes no request to that host.
- **The dns, whois, javascript, code and headless protocols are excluded** (`-ept`). They
  query resolvers or WHOIS servers, or run code or a browser that can reach any host.
  ssl, network and websocket templates in the store run only when their address is the
  target. file templates read local files only.
- **DNS goes only to the container's resolver.** nuclei's built-in resolver list (8.8.8.8,
  8.8.4.4, 1.1.1.1, 1.0.0.1) is replaced by the nameservers in `/etc/resolv.conf` (`-r`,
  `-sr`). If no nameserver is found there, or the image's list is missing or empty, nuclei
  is not run, and the scan says why.
- **No templates are fetched** (`-duc`), and **Interactsh is off** (`-ni`).

**Measured** in a network namespace where every address routes to a logger. A default scan
ran with every operator template from the egress tests present in the `/nuclei-templates`
mount and in `NUCLEI_TEMPLATES_DIR`, and one more beside the first-party ruleset in
`/configs/nuclei-custom`. These included `rdap-whois` as `.json`, behind a symlink, under
a name with a newline or a space, with `constants:` overriding `{{RootURL}}`, and with
`redirects: yes` against a target that redirects off-host. The logger saw no connection or
DNS lookup to any other host, and the result's hint said the operator templates were not
loaded. The same held for 53 template files and links in varied names and layouts, and for
13 placeholder overrides (`variables:`, `constants:`, a flow `set()`), each pointed at a
second loopback address: no request reached it. Default scans of a hostname target and an
IP target connected only to the target's address, plus the hostname's lookups at the
container's resolver. A copy of a pinned-store template that sets `redirects: true`
(`aem-cms`, run with `NUCLEI_OPERATOR_TEMPLATES=1`, because the store's own copy is
excluded) sent nothing to the host a redirecting target pointed at. A default scan of the
pinned store against that target sent nothing there either, with `-dr` and also with
`NUCLEI_REDIRECTS=1`: the store's templates that may follow a redirect to another host are
already excluded, so for the store `-dr` is a second layer. The scan evidence states the
exclusions in force.

Four opt-ins widen this. Each takes exactly `1`, and the evidence says which ran:

- **`NUCLEI_OPERATOR_TEMPLATES=1` runs operator templates as written. There is no egress
  guarantee for them.** Nothing classifies them: a template can name any host, or redefine
  `{{BaseURL}}`, and what operator templates contact is the operator's responsibility.
  `-dr`, `-ept`, `-r`/`-sr`, `-duc` and `-ni` still apply, and the result's hint names the
  operator roots that ran. Measured: an on-target operator template runs and reports, and
  the off-target test templates above, run the same way, do reach the address they name.
- **`NUCLEI_REDIRECTS=1`** lets templates follow redirects as they ask (no `-dr`).
  Measured with an operator template set to `redirects: yes`, and with the `aem-cms` copy
  above: each followed the redirect to the other host.
- **`NUCLEI_OFF_TARGET=1`** runs the off-target templates and protocols, with nuclei's own
  public resolvers. Measured on the same hostname target:
  - 163 DNS lookups went straight to 8.8.8.8, 8.8.4.4, 1.1.1.1 and 1.0.0.1, and 160 of
    them named the target. 120 were `<selector>._domainkey.<target>` DKIM lookups.
  - HTTPS requests went to www.rdap.net and login.microsoftonline.com, from templates
    that put the target's name in the request.
- **`NUCLEI_INTERACTSH=1`** turns out-of-band testing on. nuclei registers with a public
  Interactsh server run by a third party. It contacted `oast.fun`, `oast.live`, `oast.me`,
  `oast.online`, `oast.pro` and `oast.site`. Of its 12 lookups of those names, 10 went to
  the public resolvers above and 2 to the container's resolver. Its out-of-band payloads
  make the target call that server, so details of a private target leave your network.

None of this covers the `nuclei` service in `docker-compose.extended.yml` (profiles
`security`, `dast`, `all`). It runs the upstream `projectdiscovery/nuclei:latest` image with
`-update-templates`, outside the scanner, so none of the limits above apply to it.

kubeconform's schema downloads are described above.

All four images (scanner, scanner-extended, backend, dashboard) run **Node 22.23.5 LTS** on
Alpine 3.23, pinned by digest. The previous base, Node 20, reached end-of-life on 2026-04-30.

Opt in only after reading the extended image's section of
[docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md). To go back, run
`docker compose up -d --build scanner` without the override file.

## Known issues in this release

- **The Helm chart is experimental: it was run on one small cluster only.** The chart was
  installed on a single-node k3s v1.36.5 cluster on 2026-11-13, its first run on any cluster. That run found four
  defects that stopped a default install (no application secrets, no DNS for the scanner,
  PostgreSQL and Redis images that no longer exist, no database schema); all four are fixed
  in 0.2.1 (see CHANGELOG). With the fixes, a default install into an empty namespace
  (overriding only the three application image names, `scanner.runtimeClassName` and
  `n8n.enabled`) brought up the backend, dashboard, scanner, PostgreSQL and Redis, the
  schema Job created the 38 tables, and quick and full scans of a public repository
  completed with no failed scanner (full: 22 scanners ran) in the scanner pod as the chart
  configures it: read-only root filesystem, uid/gid 1001, all capabilities dropped, the
  init container's chown, and the network policies enforced. A second `helm upgrade` left
  the schema, the stored scans and the generated secrets unchanged. **Not tested:** the
  `gvisor` runtime class (the test set `scanner.runtimeClassName: ""`), the Ingress (no
  ingress controller was installed, so the dashboard was not opened in a browser), n8n
  (disabled), an external PostgreSQL or Redis, and more than one node. The number of scanner
  pods is `scanner.replicaCount`; the chart does not scale them by load.
  - The bundled PostgreSQL and Redis are one instance each, without replication or
    backups. Use `externalDatabase.*` / `externalRedis.*` for anything that must survive
    the loss of a node.
  - The schema Job runs after the new pods are created, so during an upgrade they can
    answer with errors until it has finished. Its database upgrade was tested against
    PostgreSQL, but not in a cluster.
  - The dashboard's server-side `/api` proxy reaches the backend through a Service named
    `backend` (`dashboard.backendAlias`), because the proxy target is fixed when the
    dashboard image is built. Measured on k3s: the proxy answered 500 without it and 200
    with it. The browser's own API calls go to `dashboard.apiUrl`, which the pod reads when it
    starts; through the Ingress this is untested.
- **cargo-audit has no arm64 build**, so it errors on arm64 images.
- **A dismissal is not carried along by a merge.** It applies to the branch it was made on.
  After a merge, or on a new branch, the finding is open until it is dismissed there too.
  A dismissal in a scan that did not store its branch (MCP scans up to 0.4.0) is not carried
  at all: [Administration Guide, 6.5](docs/ADMIN-GUIDE.md#65-dismissals-and-branches).
- **The schema step shows the database password in its own process list** when it gets
  `DATABASE_URL`, as the Helm Job does: `psql` takes a URL only as an argument. Root on the
  node can read it while the step runs. The Compose service uses the `DB_*` variables, which
  do not show there.
- **Results that your own n8n workflow posts to `/internal/findings/import` are stored with less than a
  queue scan.** They get the project's own suppression rules, the duplicate count and the per-scanner
  rows, but no plain-language translation, enrichment, framework notes, cross-scanner deduplication,
  AI triage or attestation. The shipped scan workflows do not use that route: they start a queue scan.
- **The n8n test case runner cannot run scanners.** `n8n-workflows/test-case-runner.json` asks the
  backend to run them, which has no scanner programs and no copy of the code.
- **The n8n scan workflows have not been run in n8n.** Their code, expressions and connections are tested
  against the backend's routes; the n8n nodes themselves are not.

## Development

```bash
# Backend dev server
cd backend && npm run dev

# Run tests
cd backend && npm test

# Type checking
cd backend && npm run typecheck

# MCP server (dev)
cd backend && npm run mcp-dev
```

Some tests need tools outside Node and skip, with a banner naming what is missing, when
those are absent. `backend/src/integrations-auth-header.test.ts` runs the GitHub Action's
and the GitLab template's shell scripts, which call `jq` and `curl`; without `bash`, `sh`,
`curl` or `jq` on PATH (the `node:22-bookworm` image has no `jq`) those two runs are skipped
and the rest of the file runs. Set `INTEGRATIONS_SHELL_REQUIRED=1` to make that a failure.
`compose-render.test.ts` likewise needs `docker compose` (`COMPOSE_RENDER_REQUIRED=1`).

## Make Targets

```bash
make up              # Start core services
make down            # Stop all services
make logs            # View logs
make mcp-start       # Run MCP server (stdio)
make mcp-test        # Test MCP tools
make workflows-import # Import n8n workflows
make scan-demo       # Full end-to-end demo
make verify          # Run E2E verification
make status          # Show service status
```

## Configuration

See [.env.example](.env.example) for all configuration options.

Key variables:
- `DB_PASSWORD` — Database password (required)
- `JWT_SECRET` — JWT signing key (required)
- `DEFECTDOJO_ENABLED` — Enable DefectDojo integration
- `N8N_ENABLED` — Enable n8n workflow delegation
- `INTERNAL_API_KEY` — Key for n8n-to-backend communication

## Versioning and upgrades

Releases follow semver. `backend/package.json` is the single version source; the CLI,
dashboard, SDKs, Helm chart and MCP server report the same version
(`backend/src/version-consistency.test.ts` enforces this). Every release has an entry in
[CHANGELOG.md](CHANGELOG.md) that lists any action you must take.

To upgrade a Docker Compose install:

```bash
git pull                                  # or check out the release tag
docker compose pull backend scanner dashboard   # published images for the CH_VERSION in docker-compose.yml / .env
# only with DASHBOARD_DEV_MODE=true or your own dashboard build arguments, instead of pulling it:
#   docker compose build dashboard
docker compose up -d                            # also applies new database changes
```

Database changes need no hand work. At every start the one-shot `migrate` service
(`scripts/migrate.sh`) runs the files in `postgres/migrations/` that this database does not
have yet and records each in the table `applied_migrations`. On a database from before this
table existed it first records the changes it finds already there; those do not run again.

Each file runs in one transaction. If one fails, nothing of that file is kept, no later one
runs, and `backend` and `scanner` are not started. `docker compose logs migrate` names the
file, the error and what to do; then run `docker compose up -d` again. Make a backup before an
upgrade ([commands](docs/ADMIN-GUIDE.md#81-database-backup), [restore](docs/ADMIN-GUIDE.md#82-database-recovery)):
there is no automatic way back to an older schema.

On Helm, `helm upgrade` runs the same script in the schema Job.

With an external database whose user is neither superuser nor allowed to bypass row level
security, `010b_row_level_security.sql` is skipped and the log says so: the application
does not set the user id those policies need, and such a user would see no data.

## Documentation

- [Architecture](docs/architecture.md)
- [MCP Tools Reference](docs/mcp-tools.md)
- [n8n Workflows](docs/n8n-workflows.md)
- [Deployment Guide](docs/deployment.md)
- [API Reference](docs/API-REFERENCE.md)

## License

Apache-2.0 — see [LICENSE](LICENSE).
