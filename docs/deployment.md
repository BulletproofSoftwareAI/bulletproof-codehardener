# Deployment Guide

## Prerequisites

- Docker and Docker Compose v2
- 4GB RAM minimum (8GB recommended for full stack)
- Node.js 20+ (for local MCP development)

## Docker Compose Deployment

### 1. Configure

```bash
cp .env.example .env
```

Required settings (`docker compose` does not start until each has a value):
- `DB_PASSWORD` — the Postgres password every service uses
- `JWT_SECRET` — Random string, 32+ characters (Compose has a default for this one, but it is a published placeholder the backend refuses, so the backend does not start without your value)
- `INTERNAL_API_KEY` — Generate with `openssl rand -hex 32`
- `N8N_PASSWORD`, `DD_SECRET_KEY`, `DD_AES_KEY` — Generate each with `openssl rand -hex 32` (the `DD_*` two are required even with DefectDojo off)
- `N8N_API_KEY` — any placeholder for the first start; see the README Quick Start

### 2. Start

```bash
docker compose up -d
```

This starts 8 services:
- postgres, redis — Data layer
- backend — API + MCP SSE
- scanner — Worker with security tools
- dashboard — Web UI on http://localhost:3001
- n8n — Workflow automation
- migrate — Runs once at every start and applies new database changes; backend and scanner wait for it
- init — Runs once to try the n8n workflow import

DefectDojo is not among them: it is a profile (`docker compose --profile defectdojo up -d`).

### 3. Verify

```bash
./scripts/verify-e2e.sh
```

Or check individual services:
```bash
curl http://localhost:4000/health
curl http://localhost:5678/healthz
curl http://localhost:8083/api/v2/
```

### 4. First-time setup

1. **DefectDojo**: Log in at http://localhost:8083 with the admin account DefectDojo creates. `docker-compose.yml` passes it no admin password (`DD_ADMIN_PASSWORD` in `.env.example` is not used by it).
2. **DefectDojo API key**: Generate at DefectDojo > API v2 > Token, then set `DEFECTDOJO_API_KEY` in `.env`.
3. **n8n**: Open http://localhost:5678 and create the owner account n8n asks for on first load (`N8N_USER` / `N8N_PASSWORD` from `.env` are not a sign-in on current n8n). Workflows are not pre-imported on the n8n version pulled today (2.47.7): the `init` import is answered 401. The README Quick Start ("What a fresh install logs") has the command that imports a file with your n8n API key.

## Service Configuration

### Optional services

The dashboard starts with the core services; it is not a profile. The optional
profiles are `defectdojo`, `llm-runner` and `repo-code`:

```bash
# Include DefectDojo
docker compose --profile defectdojo up -d
```

### DefectDojo

To disable DefectDojo (reduces resource usage), leave the value empty (in 0.4.0 any non-empty value, `false` included, turns it on):
```env
DEFECTDOJO_ENABLED=
```
`docker-compose.yml` replaces an empty value with its default `false`, which also reads as on; with that file, set the backend's `DEFECTDOJO_ENABLED` to `""` in it instead.

### n8n

In the shipped `docker-compose.yml` the scan worker (`scanner` service) does not receive `N8N_ENABLED`, so scans run in the local pipeline whatever it is set to. Elsewhere, to disable n8n (the worker then runs scans in its local pipeline), leave the value empty (in 0.4.0 any non-empty value, `false` included, turns it on):
```env
N8N_ENABLED=
```

## Environment Variables

`docker-compose.yml` passes the backend only the variables named in its `environment:` block. `JWT_ACCESS_EXPIRES_IN`, `JWT_REFRESH_EXPIRES_IN` and the `GITHUB_*` variables below are not among them, so setting those in `.env` has no effect with that file.

### Core
| Variable | Default | Description |
|----------|---------|-------------|
| `DB_HOST` | postgres | Database host |
| `DB_PORT` | 5432 | Database port |
| `DB_USER` | codehardener | Database user |
| `DB_PASSWORD` | — | Database password (required) |
| `DB_NAME` | codehardener | Database name |
| `REDIS_HOST` | redis | Redis host |
| `REDIS_PORT` | 6379 | Redis port |
| `BACKEND_PORT` | 4000 | Host port the API is published on (the backend listens on `PORT`, 4000) |
| `NODE_ENV` | development (backend default); `docker-compose.yml` and `docker-compose.prod.yml` set production | Environment |
| `LOG_LEVEL` | info | Log level |

### Authentication
| Variable | Default | Description |
|----------|---------|-------------|
| `JWT_SECRET` | — | JWT signing key (required) |
| `JWT_ACCESS_EXPIRES_IN` | 15m | Access token TTL |
| `JWT_REFRESH_EXPIRES_IN` | 7d | Refresh token TTL |

### Integrations
| Variable | Default | Description |
|----------|---------|-------------|
| `DEFECTDOJO_ENABLED` | empty (off); `docker-compose.yml` passes `false`, which reads as on | Enable DefectDojo |
| `DEFECTDOJO_URL` | http://defectdojo:8080 | DefectDojo URL |
| `DEFECTDOJO_API_KEY` | — | DefectDojo API token |
| `N8N_ENABLED` | empty (off); `docker-compose.yml` passes `false` to the backend, which reads as on, and nothing to the scanner | Enable n8n delegation |
| `N8N_URL` | http://n8n:5678 | n8n URL |
| `N8N_WEBHOOK_BASE` | http://n8n:5678/webhook | n8n webhook base |
| `INTERNAL_API_KEY` | — | n8n ↔ backend auth (required) |

### GitHub
| Variable | Default | Description |
|----------|---------|-------------|
| `GITHUB_CLIENT_ID` | — | OAuth app client ID |
| `GITHUB_CLIENT_SECRET` | — | OAuth app secret |
| `GITHUB_TOKEN_ENCRYPTION_KEY` | — | AES key for token storage |

## Runner OS User — required for any non-single-tenant deployment

**`REQ-SB-SEC-022`.** A **dedicated non-operator OS user MUST be used for the runner in any
deployment where a scan target is not operator-owned.** On a single-tenant developer workstation it
is strongly recommended; omission there is recorded as accepted residual risk with an operator
signature (`docs/security/residual-risks/REQ-SB-SEC-022.md`, signed 2026-08-11).

> **0.2.2.** The product's bridge now runs in the `llm-runner` container
> (`docs/AI-TRANSPORTS.md`), as a dedicated non-root user with no source mount, no scan
> volume and none of the operator's home directory. The text below was written for the
> earlier host process, which is now legacy and unsupported; it still applies to anyone
> who runs `scripts/claude-bridge.mjs` directly on a host.

### Why it is a MUST rather than a preference

The `claude-bridge` host process spawns `claude -p` **as the invoking user, with that user's
credentials**, driven by text assembled from scan targets. Code execution inside that child reaches
everything the account reaches — `~/.ssh`, the login keychain, the Claude credentials, and every
repository on the machine.

This is not hypothetical for this codebase. **CR-03 was confirmed by execution, twice**: a scan
target containing only `.claude/settings.json` with a `hooks.SessionStart` entry ran a host command
as the operator, with no tool call and no model involvement.

The bridge's controls — refusal to run as root or under `sudo`, a per-call `mkdtemp` cwd that is
never scan-derived, `--safe-mode`, `--setting-sources user`, `--tools ''`, `--disallowedTools`, an
empty MCP config, loopback bind, bearer token plus HMAC — are all **prevention**. None of them
**contains** a failure. Which OS user the process runs as is what sets the blast radius if
prevention fails, and a dedicated user is the only control here that bounds it.

### The acceptance lapses if any of these become true

1. A scan target that is **not operator-owned** — a client repository, an open-source project, or
   anything a third party can write to.
2. **A second human** using the instance. "Single-tenant" is load-bearing.
3. Any **hosted or multi-user** deployment.
4. A **confirmed bypass** of any CR-03 control.

### What adopting it costs

A separate Claude authentication (the subscription is tied to a user account), a second `~/.claude`,
launchd running as that user, and file-permission plumbing for the bridge token, the HMAC key and
the audit path. Note `REQ-SB-SEC-021` measured that `CLAUDE_CONFIG_DIR` isolation is **not** a
substitute: it yields a clean config surface but loses OAuth.

## Resource Requirements

| Service | CPU | RAM | Disk |
|---------|-----|-----|------|
| postgres | 0.5 | 512MB | 1GB+ |
| redis | 0.1 | 128MB | — |
| backend | 0.5 | 256MB | — |
| scanner | 2.0 | 1GB | 2GB (tools) |
| n8n | 0.5 | 512MB | — |
| defectdojo | 1.0 | 1GB | 500MB |

Total minimum: ~4 cores, 4GB RAM.

## Volumes

| Volume | Purpose |
|--------|---------|
| `postgres_data` | Database files |
| `redis_data` | Redis persistence |
| `n8n_data` | n8n workflows and credentials |
| `scan_results` | Scanner output artifacts |

## Troubleshooting

### Backend and scanner do not start: `migrate` failed
`docker compose logs migrate` names the migration and the error. Nothing of that migration was kept. Correct the cause and run `docker compose up -d` again; it continues with the same file.

### Init container fails
Check logs: `docker compose logs init`
Compose starts `init` only once `migrate` has succeeded, and `init` does not retry (`restart: "no"`). After fixing the cause shown in the log, run `docker compose restart init`.

### n8n workflows not imported
`make workflows-import` sends n8n's basic-auth user and password, which current n8n answers with 401. Import each file with your n8n API key instead:
`jq 'del(.active,.tags)' n8n-workflows/<file>.json | curl -s -X POST http://localhost:5678/api/v1/workflows -H "X-N8N-API-KEY: <key>" -H "Content-Type: application/json" -d @-`

### DefectDojo slow to start
DefectDojo takes 2-3 minutes on first boot (migrations). Check: `docker compose logs defectdojo`

### Scanner container large
The scanner image is 12.1 GB and took 32 minutes to build from an empty Docker store (measured 2026-11-16, arm64); with its build cache the Docker store held 58 GB after the first start. Build once and cache: `docker compose build scanner`
