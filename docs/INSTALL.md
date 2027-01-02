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

# 2. Start the core services (pulls the published images)
docker compose up -d

# 3. Verify
./scripts/verify-e2e.sh
```

**The dashboard reads the API address when it starts.** By default that is
`http://localhost:<BACKEND_PORT>/api/v1`. If you open the dashboard from another computer,
set `DASHBOARD_API_URL` in `.env` to the address the browser can reach (and `BIND_ADDR` and
`CORS_ORIGIN` to match), and run `docker compose up -d`. An address that is not usable stops the dashboard with the
reason in its log. If the dashboard image cannot be pulled, Compose builds it from
`dashboard/` (about 2 minutes). If you would rather not run it, start every other service by name
(`docker compose up -d postgres redis migrate backend scanner n8n init`) and use the CLI (`cli/`), the REST API
(`http://localhost:4000/api/v1`) or the MCP server instead.

### Published images

`docker compose up -d` pulls these from GitHub Container Registry (linux/amd64 and
linux/arm64) instead of building them:

| Image | Used by |
|-------|---------|
| `ghcr.io/bulletproofsoftwareai/codehardener-backend:0.5.0` | `backend` |
| `ghcr.io/bulletproofsoftwareai/codehardener-dashboard:0.5.0` (new in 0.5.0) | `dashboard` |
| `ghcr.io/bulletproofsoftwareai/codehardener-scanner:0.5.0` | `scanner`, `repo-runner`, `repo-egress` |
| `ghcr.io/bulletproofsoftwareai/codehardener-scanner-extended:0.5.0` | `scanner` and `repo-runner` with the opt-in `docker-compose.scanner-extended.yml` |

The scanner images are large (about 12 GB unpacked), so the first pull takes a while.
`CH_VERSION` (default `0.5.0`) and `CH_IMAGE_REGISTRY` (default
`ghcr.io/bulletproofsoftwareai`) in `.env` select another release or a mirror. To build
every image from source instead, run `docker compose build` (or `docker compose up -d
--build`); the scanner takes about 30 minutes.

### Check the signature of an image

From 0.5.0 on, the release workflow scans every image before it is published, for both platforms, and signs it with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) without a stored key: the certificate names the
workflow and the tag that made the image. **Images up to 0.4.0 were published without this scan and without a
signature,** so the commands below fail for them.

```bash
VERSION=0.5.0
IMAGE=codehardener-backend      # or codehardener-dashboard, codehardener-scanner, codehardener-scanner-extended
SIGNER="https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/.github/workflows/release-images.yml@refs/tags/v$VERSION"
ISSUER=https://token.actions.githubusercontent.com

# 1. The signature. It must end without an error.
cosign verify "ghcr.io/bulletproofsoftwareai/$IMAGE:$VERSION" \
  --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER"

# 2. The digest. Both lines must show the same sha256 value.
curl -fsSL "https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/releases/download/v$VERSION/$IMAGE.image-digest.txt"
docker buildx imagetools inspect "ghcr.io/bulletproofsoftwareai/$IMAGE:$VERSION" --format '{{.Manifest.Digest}}'

# 3. The list of packages in the image (SBOM, SPDX), signed the same way. Each platform has its own (needs jq).
for ARCH in amd64 arm64; do
  DIGEST=$(docker buildx imagetools inspect --raw "ghcr.io/bulletproofsoftwareai/$IMAGE:$VERSION" |
    jq -r --arg arch "$ARCH" '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest')
  cosign verify-attestation "ghcr.io/bulletproofsoftwareai/$IMAGE@$DIGEST" --type spdxjson \
    --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" > /dev/null
done
```

The release page has, for each image, the digest (`<image>.image-digest.txt`), the SBOM of each platform
(`<image>-<version>.linux-<amd64|arm64>.spdx.json`) and their checksums (`<image>.SHA256SUMS`). To check the files you
downloaded: `sha256sum -c <image>.SHA256SUMS`.

**For maintainers.** `.github/workflows/release-images.yml` builds, scans, signs and publishes these images when a
version tag is pushed. Before you tag, do a dry run on the branch or commit to release; it builds and scans
everything and publishes nothing:
`gh workflow run release-images.yml --ref <branch>` (a run started by hand is a dry run unless you add
`-f dry_run=false`, which works on the version tag only).
A HIGH or CRITICAL finding in one image on one platform stops the release of all images, in application packages also
when no fix exists. Only operating-system packages without a fix are reported and do not stop it. Update or remove
the package. If that is not possible, an exception is an entry in `.github/image-scan-acceptances.json`: one
advisory in one package of one image, with the reason, an end date at most 90 days later, and who confirmed it and
when (`confirmed_by`, `confirmed_on`). This is a record: the program cannot check who wrote it, and whoever can merge
to `main` can add an entry. An operating system past its end of life stops the release too.

The version tag of every image is set first, and `latest` moves only when all are set. A registry error can leave some
tags set and others not. Each tagged image is scanned and signed; run the release again to complete it.

**Never start this workflow from the tags v0.2.2 to v0.4.0,** and do not run their old runs again. These tags still
carry the old workflow: it would publish unscanned, unsigned images and move `latest` back to them.

A package that is new on GitHub Container Registry is private after its
first publish, and then nobody else can pull it. Once, after the first release with
`codehardener-dashboard`: open the organization's Packages page, the package, Package settings,
Change visibility, Public. Then check it without being signed in:
`docker logout ghcr.io && docker pull ghcr.io/bulletproofsoftwareai/codehardener-dashboard:<version>`.
Until it is public, Compose reports the failed pull and builds the dashboard instead.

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
| Dashboard | `http://localhost:3001` | `DASHBOARD_PORT` |

## Required configuration

All configuration is via environment variables. Start from `.env.example`. The
variables you **must** change before any real use:

| Variable | Purpose |
|----------|---------|
| `DB_PASSWORD` | Postgres password (Compose passes it to Postgres as `POSTGRES_PASSWORD`; a `POSTGRES_PASSWORD` in `.env` is ignored). Not length-checked: use 16+ random characters. In production the published placeholders are refused. |
| `JWT_SECRET` | JWT signing key. Not length-checked: use 32+ random characters. In production the published placeholders and an empty value are refused. |
| `INTERNAL_API_KEY` | Shared key for n8n → backend calls. |

Optional integrations are toggled by `DEFECTDOJO_ENABLED` and `N8N_ENABLED` (off only
when empty, e.g. `N8N_ENABLED=`: in 0.5.0 any non-empty value, `false` included, turns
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
