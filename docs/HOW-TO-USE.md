# How to use Code Hardener

There are three ways to drive Code Hardener: the **REST API**, the **MCP server**
(for AI agents), and the **dashboard UI**. All three sit on top of the same
backend.

## 1. REST API

The API is served under `/api/v1`. Authenticate with a JWT from `/api/v1/auth`
(`Authorization: Bearer <accessToken>`) or with an API key
(`Authorization: ApiKey <key>`). Create the key in the dashboard (Settings → API
Keys) or with `POST /api/v1/api-keys` while signed in. A key reaches only the
endpoints its permissions cover (docs/API-REFERENCE.md, "API Keys"); the
examples below need `projects:write`, `scans:write`, `scans:read`,
`findings:read`, `reports:read` and `attestations:read`. Put the key in
`CODEHARDENER_API_KEY`.

The `X-User-Id` header login is for local development only: the backend honours
it only when started with `CODEHARDENER_DEV_HEADER_AUTH=1` and `NODE_ENV` not
`production` (the shipped `docker-compose.yml` runs `NODE_ENV=production`, so
never there).

### Create a project

```bash
curl -X POST http://localhost:4000/api/v1/projects \
  -H 'Content-Type: application/json' \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY" \
  -d '{"name":"my-app","repositoryUrl":"https://github.com/org/my-app","consent":"denied"}'
# -> { "success": true, "data": { "id": "<projectId>", ... } }
```

`consent` is required (`granted` or `denied`): your answer on sending the project to
the optional AI stages.

### Start a scan

```bash
curl -X POST http://localhost:4000/api/v1/scans \
  -H 'Content-Type: application/json' \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY" \
  -d '{"projectId":"<projectId>","repositoryUrl":"https://github.com/org/my-app","scanType":"standard","branch":"main"}'
# -> { "success": true, "data": { "id": "<scanId>", "status": "queued", ... } }
```

`scanType` accepts `auto`, `quick`, `standard`, `comprehensive`, `security`, `api`,
`performance`, `frontend`, `supply-chain`, `ai-security`, `full` or `deep`. `standard` is the recommended
default for source trees.

### Poll scan status

```bash
curl http://localhost:4000/api/v1/scans/<scanId> \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY"
# data.status transitions: pending -> queued -> running -> completed (or failed / cancelled)
# data.score, data.findingsCount populate on completion
```

### Retrieve findings (paginated)

```bash
curl 'http://localhost:4000/api/v1/scans/<scanId>/findings?status=all&page=1&limit=200' \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY"
```

Each finding includes `severity`, `title`, `description`, `filePath`,
`lineNumber`, `scanner`, `ruleId`, `cwe`, `owaspCategory`, `fixAvailable`, and
`fixDescription`.

### Reports, attestation, SBOM

```bash
# Markdown / SARIF / GitLab SAST report (format=markdown|sarif|gitlab-sast)
curl 'http://localhost:4000/api/v1/scans/<scanId>/report?format=markdown' \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY" -o report.md
curl 'http://localhost:4000/api/v1/scans/<scanId>/report?format=sarif' \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY" -o report.sarif.json

# In-toto attestation for a completed scan
curl http://localhost:4000/api/v1/scans/<scanId>/attestation \
  -H "Authorization: ApiKey $CODEHARDENER_API_KEY"
```

The response's `predicate` is the signed statement. From 0.2.2 (`predicateType`
`https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`) it includes `leftOut`: each default rule that left
something out of the scan, with how much (`count`, `null` when not counted), what that
number claims (`countKind`: `exact`, `lower-bound`, `partial` or `upper-bound`) and where
the rule lives (`source`). See `docs/architecture.md`, "Attestation".

### Selected endpoints

| Method & path | Description |
|---------------|-------------|
| `GET /api/v1/projects` | List projects |
| `POST /api/v1/projects` | Create a project |
| `GET /api/v1/projects/:id` | Get a project |
| `GET /api/v1/projects/:id/stats` | Project statistics |
| `DELETE /api/v1/projects/:id` | Delete a project |
| `POST /api/v1/scans` | Start a scan |
| `GET /api/v1/scans` | List scans |
| `GET /api/v1/scans/:id` | Scan status / summary |
| `POST /api/v1/scans/:id/cancel` | Cancel a running scan |
| `POST /api/v1/scans/:id/retry` | Retry a scan |
| `GET /api/v1/scans/:id/findings` | Findings for a scan |
| `GET /api/v1/scans/:id/report` | Report (`format=markdown\|sarif\|gitlab-sast`) |
| `GET /api/v1/scans/:id/attestation` | In-toto attestation |
| `GET /api/v1/findings/:id` | A single finding |
| `GET /api/v1/findings/:id/patches` | Suggested patches |
| `POST /api/v1/findings/bulk-status` | Bulk-update finding status |
| `GET /api/v1/attestations/:id/verify` | Verify an attestation |
| `GET /health` | Liveness (no `/api/v1` prefix) |
| `GET /ready` | Readiness (checks DB; no `/api/v1` prefix) |

The full contract is defined in `backend/openapi.yaml`.

## 2. MCP (AI agents)

The MCP server exposes the platform's capabilities as tools an agent can call.

### Claude Code (stdio — recommended for local use)

```json
{
  "mcpServers": {
    "codehardener": {
      "command": "node",
      "args": ["./backend/dist/mcp-server.js"],
      "cwd": "/path/to/bulletproof-codehardener",
      "env": { "DB_HOST": "localhost", "REDIS_HOST": "localhost" }
    }
  }
}
```

### Cursor (SSE)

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

Every `/mcp` route requires sign-in. Use a JWT from `POST /api/v1/auth/login` (it expires
after `JWT_ACCESS_EXPIRES_IN`, 15m by default); API keys are refused on `/mcp` (403).

### Available MCP tools

The tool set is assembled in `backend/src/services/mcp/server.ts`
(`getMcpToolDefinitions`). There are 21 tools in total.

**Core tools** (defined in `MCP_TOOLS`):

| Tool | Description |
|------|-------------|
| `codehardener_scan` | Run a security scan on the current project or a path |
| `codehardener_status` | Status of a running or completed scan |
| `codehardener_findings` | Findings from a completed scan |
| `codehardener_fix` | Fix suggestions for a specific finding |
| `codehardener_score` | Security score and risk assessment for a project |
| `codehardener_attestation` | Signed (Ed25519) in-toto attestation for a scan |
| `codehardener_sbom` | Generate a CycloneDX SBOM for a project |
| `codehardener_compare` | Diff findings between two scans |
| `codehardener_dismiss` | Dismiss a finding (false positive / accepted risk) |
| `codehardener_history` | Scan history and score trend for a project |
| `codehardener_get_report` | Structured report (markdown / SARIF / JSON) |

**Orchestrated / targeted tools** (in `backend/src/services/mcp/tools/`):

| Tool | Description |
|------|-------------|
| `codehardener_scan_project` | One-shot: create project, scan, return findings |
| `codehardener_scan_file` | Scan a single file |
| `codehardener_scan_diff` | Scan a diff / changed set |
| `codehardener_auto_fix` | Apply an automated fix for a finding |
| `codehardener_bulk_fix` | Apply automated fixes across findings |
| `codehardener_get_findings` | Query findings (DefectDojo or local DB) |
| `codehardener_get_quality_score` | Quality/risk score |
| `codehardener_get_trends` | Historical scan trends |
| `codehardener_run_tests` | Trigger test execution via n8n |
| `codehardener_workflow_status` | Check an n8n workflow execution |

## 3. Dashboard UI

The Next.js dashboard (`dashboard/`) provides projects, scans, findings, and
score views over the same API. Run it with `cd dashboard && npm run dev` (port
3001) or deploy it behind your reverse proxy.

## Typical agent workflow

1. `codehardener_scan_project` (or `POST /projects` + `POST /scans`) to scan.
2. `codehardener_status` / `GET /scans/:id` until `completed`.
3. `codehardener_findings` to read the results, filtered by severity.
4. `codehardener_fix` / `codehardener_auto_fix` to remediate.
5. Re-scan and confirm the score improves and criticals/highs reach zero.
6. `codehardener_attestation` for supply-chain provenance.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
