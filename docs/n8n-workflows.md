# n8n Workflows

Code Hardener ships with 4 pre-built n8n workflow templates. The init container tries to import them on first boot, and `make workflows-import` does the same, but both send n8n's basic-auth user and password, which current n8n answers with 401, so no workflow is imported; use the command under Manual Import.

## Workflows

### 1. Scan Orchestrator (`scan-orchestrator.json`)

**This workflow cannot scan code.** It asks the backend to run each scanner (`/internal/scanners/execute`), and the backend has no scanner programs and no copy of the code. Leave `N8N_ENABLED` unset on the scan worker.

The scan worker calls it when it has `N8N_ENABLED` set. In the shipped `docker-compose.yml` the scan worker (`scanner` service) does not receive `N8N_ENABLED`, so scans run in the local pipeline and this workflow is not called.

**Trigger**: Webhook `POST /webhook/scan-orchestrator`

**Flow**:
1. Receive scan request (scanId, projectId, profile, scanners)
2. GET project config from `/internal/projects/:id/config`
3. Resolve scanners from profile
4. Execute scanners in parallel batches (5 at a time)
5. Aggregate results
6. POST findings to `/internal/findings/import`
7. Respond with `status: completed` and the import result

**Input payload**:
```json
{
  "scanId": "uuid",
  "projectId": "uuid",
  "userId": "uuid",
  "profile": "standard",
  "scanners": ["trivy", "gitleaks", "opengrep"],
  "branch": "main"
}
```

### 2. Post-Scan Processor (`post-scan-processor.json`)

Runs after scan completion to handle policy evaluation, attestation, and notifications.

**Trigger**: Webhook `POST /webhook/post-scan`

**Flow**:
1. Receive scan completion notification
2. POST to `/internal/policies/evaluate` — evaluate all active policies
3. If blocked: respond `status: blocked` with the violations, skip attestation
4. If passed: POST to `/internal/attestations/create`

### 3. Test Case Runner (`test-case-runner.json`)

Executes generated test cases and aggregates results.

**Trigger**: Webhook `POST /webhook/test-runner`

**Flow**:
1. Receive test execution request
2. Immediately respond with execution ID
3. Fetch test cases for project
4. Execute each test case
5. Aggregate results

**Input payload**:
```json
{
  "projectId": "uuid",
  "testType": "all"
}
```

`testType` defaults to `all`. The backend's `codehardener_run_tests` tool also sends `targetUrl`, which the workflow does not read.

### 4. GitHub Issue Creator (`github-issue-creator.json`)

Creates GitHub issues from critical/high severity findings.

**Trigger**: Webhook `POST /webhook/create-issues`

**Flow**:
1. Receive findings array
2. Filter to critical and high severity only
3. Format issue body with finding details
4. Create GitHub issue via API (if GitHub integration configured)
5. Return created issue URLs

## Templates (`n8n-templates/`)

`pr-open-scan.json`, `git-push-scan.json` and `branch-create-scan.json` are examples of how a Git event becomes a call to the backend. They do not check out or scan the code, for the same reason as the scan orchestrator, and they store no findings. To scan a branch, start a scan in Code Hardener.

## Customization

All workflows are stored as JSON in `n8n-workflows/`. To customize:

1. Edit the JSON file directly, or
2. Access n8n UI at http://localhost:5678 (create the owner account n8n asks for on first load; `N8N_USER` / `N8N_PASSWORD` from `.env` are not a sign-in on current n8n)
3. Modify workflows visually
4. Export updated workflows (n8n runs in its container and names each file by workflow ID): `docker compose exec n8n n8n export:workflow --all --separate --output=/tmp/export/`, then `docker compose cp n8n:/tmp/export/. n8n-workflows/`

## Manual Import

`make workflows-import` sends n8n's basic-auth user and password, which current n8n answers with 401. Import each file with your n8n API key, without the `active` and `tags` fields the API refuses:

```bash
jq 'del(.active,.tags)' n8n-workflows/<file>.json | curl -s -X POST http://localhost:5678/api/v1/workflows -H "X-N8N-API-KEY: <key>" -H "Content-Type: application/json" -d @-
```

## Backend Fallback

When `N8N_ENABLED` is empty (in 0.4.0 any non-empty value, `false` included, turns it on) or n8n is unreachable, the backend falls back to its local BullMQ worker for scan execution. In the shipped `docker-compose.yml` the scan worker (`scanner` service) does not receive `N8N_ENABLED`, so scans always run locally there. The n8n integration is additive — the system works without it.
