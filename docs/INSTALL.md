# Installation

Code Hardener runs as a set of Docker containers orchestrated by Docker Compose.
The backend API and MCP server are TypeScript (Node 22 in the images); the dashboard is
Next.js.

## Prerequisites

- **Docker** and **Docker Compose v2** (`docker compose`, not the legacy
  `docker-compose`).
- **Node.js ≥ 20** — only needed if you want to run the backend, MCP server, or
  SDKs directly outside Docker.
- Roughly 6 GB of free RAM for the full stack (the scanner image bundles many
  tools).

## Quick start (Docker Compose)

```bash
# 1. Clone and configure
git clone https://github.com/BulletproofSoftwareAI/bulletproof-codehardener.git
cd bulletproof-codehardener
cp .env.example .env
# Edit .env — at minimum set strong values for DB_PASSWORD and JWT_SECRET, and set
# INTERNAL_API_KEY, N8N_API_KEY, N8N_PASSWORD, DD_SECRET_KEY and DD_AES_KEY
# (docker compose does not start without them).

# 2. Start the core services (pulls the published backend and scanner images,
#    builds the dashboard locally)
docker compose up -d

# 3. Verify
./scripts/verify-e2e.sh
```

**The dashboard is built on your machine.** Its image is not published: the backend
URL it calls (`NEXT_PUBLIC_API_URL`, from your `BACKEND_PORT`) is fixed when the image
is built. Since 0.2.3 it is built with Next.js 16.5.0, which carries the fix for the
critical React advisory [GHSA-xqc2-xf4c-x3h3](https://github.com/advisories/GHSA-xqc2-xf4c-x3h3).
`docker compose up -d` builds it from `dashboard/` (about 2 minutes). If you would
rather not build or run it, start every other service by name
(`docker compose up -d postgres redis backend scanner n8n init`) and use the CLI (`cli/`), the REST API
(`http://localhost:4000/api/v1`) or the MCP server instead.

### Published images

`docker compose up -d` pulls these from GitHub Container Registry (linux/amd64 and
linux/arm64) instead of building them:

| Image | Used by |
|-------|---------|
| `ghcr.io/bulletproofsoftwareai/codehardener-backend:0.2.3` | `backend` |
| `ghcr.io/bulletproofsoftwareai/codehardener-scanner:0.2.3` | `scanner`, `repo-runner`, `repo-egress` |
| `ghcr.io/bulletproofsoftwareai/codehardener-scanner-extended:0.2.3` | `scanner` and `repo-runner` with the opt-in `docker-compose.scanner-extended.yml` |

The scanner images are large (about 12 GB unpacked), so the first pull takes a while.
`CH_VERSION` (default `0.2.3`) and `CH_IMAGE_REGISTRY` (default
`ghcr.io/bulletproofsoftwareai`) in `.env` select another release or a mirror. To build
every image from source instead, run `docker compose build` (or `docker compose up -d
--build`); the scanner takes about 30 minutes.

### Compose stacks

| File | Use |
|------|-----|
| `docker-compose.yml` | Core stack (backend, scanner worker, Postgres, Redis, and optional n8n / DefectDojo). |
| `docker-compose.extended.yml` | Adds extended services. Layer with `-f`. |
| `docker-compose.prod.yml` | Production overrides (behind your reverse proxy: TLS termination, one trusted hop; example in [ADMIN-GUIDE.md §5.3](ADMIN-GUIDE.md#53-reverse-proxy-configuration-nginx)). |

To run an extended stack:

```bash
docker compose -f docker-compose.yml -f docker-compose.extended.yml up -d
```

The repository also ships a `Makefile` with convenience targets:

```bash
make up        # start core services
make down      # stop all services
make logs      # tail logs
make status    # show service status
make verify    # run the E2E verification script
```

## Default service endpoints

After `docker compose up -d`, the following are available on the host (ports come
from `.env`):

| Service | Default URL | Env var |
|---------|-------------|---------|
| Backend API | `http://localhost:4000/api/v1` | `BACKEND_PORT` |
| MCP over SSE | `http://localhost:4000/mcp/sse` | — |
| n8n (optional) | `http://localhost:5678` | `N8N_PORT` |
| DefectDojo (optional) | `http://localhost:8083` | `DEFECTDOJO_PORT` |
| Dashboard (built locally) | `http://localhost:3001` | `DASHBOARD_PORT` |

## Required configuration

All configuration is via environment variables. Start from `.env.example`. The
variables you **must** change before any real use:

| Variable | Purpose |
|----------|---------|
| `DB_PASSWORD` | Postgres password (Compose passes it to Postgres as `POSTGRES_PASSWORD`; a `POSTGRES_PASSWORD` in `.env` is ignored). Not length-checked: use 16+ random characters. In production the published placeholders are refused. |
| `JWT_SECRET` | JWT signing key. Not length-checked: use 32+ random characters. In production the published placeholders and an empty value are refused. |
| `INTERNAL_API_KEY` | Shared key for n8n → backend calls. |

Optional integrations are toggled by `DEFECTDOJO_ENABLED` and `N8N_ENABLED` (off only
when empty, e.g. `N8N_ENABLED=`: in 0.2.3 any non-empty value, `false` included, turns
it on, and `docker-compose.yml` turns an empty value into `false`; see
[deployment.md](deployment.md)), each with their own URL / credential / secret variables (see `.env.example` for
the full list, including DefectDojo `DD_*` and n8n `N8N_*` settings and OAuth
credentials for connecting GitHub repositories; there is no Google SSO).

## Running the backend directly (development)

```bash
cd backend
npm install
npm run dev        # API on http://localhost:4000 (tsx watch)
npm run build      # compile TypeScript to dist/
npm test           # vitest
npm run typecheck  # tsc --noEmit
```

## Running the MCP server (stdio)

```bash
cd backend
npm run build
npm run mcp-server     # node dist/mcp-server.js
# or for development:
npm run mcp-dev        # tsx src/mcp-server.ts
```

See [HOW-TO-USE.md](HOW-TO-USE.md) for wiring the MCP server into Claude Code and
Cursor.

## SDK installation

```bash
# Node.js
cd sdks/node && npm install && npm run build   # npm test: builds, then node --test

# Python
cd sdks/python && pip install -e .             # tests: python3 -m unittest discover -s tests

# Go
cd sdks/go && go build ./...                    # tests: go test ./...
```

Each SDK sends its API key as `Authorization: ApiKey <key>` (the backend answers `401` to a key sent as `Bearer`).

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
