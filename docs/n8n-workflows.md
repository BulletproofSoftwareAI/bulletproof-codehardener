# n8n Workflows

Code Hardener ships with 4 n8n workflows in `n8n-workflows/` and 3 templates in `n8n-templates/`. The init container tries to import them on first boot, and `make workflows-import` does the same, but both send n8n's basic-auth user and password, which current n8n answers with 401, so no workflow is imported; use the command under Manual Import.

## Workflows

### 1. Scan Orchestrator (`scan-orchestrator.json`)

Starts a scan, waits until it is finished and answers with its result. It does not scan anything itself: it puts a scan on the same queue as the dashboard and the API do. The scanner service checks out the code, runs the profile and stores the findings with translation, enrichment, triage, score and attestation.

**Trigger**: Webhook `POST /webhook/scan-orchestrator`, with the header of your own Header Auth credential

**Flow**:
1. POST to `/internal/scans`, which queues the scan
2. Wait 15 seconds, GET `/internal/scans/:id`, and repeat until `finished` is true, for at most 2 hours
3. Respond with the scan's `status`, `score`, `qualityLevel`, `coverage` and `findings` (counts per severity)

`status` can be `failed`, with the reason in `error`. After 2 hours the answer has `finished: false`; the scan goes on. While the backend answers 429 (too many requests), 500, 502, 503 or 504, the workflow keeps waiting; any other error answer ends it with an error. So does an error answer to the last read after 2 hours, instead of `finished: false`. A caller or proxy with a shorter time limit gets no answer, and the scan goes on too.

**Input payload** (`projectId` or `repository`, the rest is optional):
```json
{
  "projectId": "uuid",
  "branch": "main",
  "commitSha": "40-character hash",
  "profile": "standard",
  "scanners": ["trivy", "gitleaks", "opengrep"]
}
```

Leave `N8N_ENABLED` unset on the scan worker. With it set, the worker sends each scan it takes to this workflow before it scans; the workflow refuses a request with a `scanId`, because that scan is on the queue already, and the worker then runs the scan itself.

**Set it up**: create two Header Auth credentials in n8n and select them in the nodes, as the note on the canvas says, then activate the workflow.

| Credential | Header name | Value |
|---|---|---|
| Code Hardener internal API | `X-Internal-API-Key` | `INTERNAL_API_KEY` from `.env` |
| Code Hardener orchestrator webhook | your choice | your choice; callers send it |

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

## Versions and limits of the scan workflows

- The templates need an n8n whose Crypto node has version 2. Checked in the published packages: n8n 2.47.7 has it, 1.123.0 does not. Other versions were not checked.
- `POST /internal/scans` has the limits of `POST /api/v1/scans`: 10 starts a minute from one address (HTTP 429; n8n is one address for all its workflows), and the monthly scan limit of the project owner's plan (HTTP 403).
- A branch name is taken if git takes it as a branch name (`git check-ref-format --branch`) and it has at most 1024 characters. Code Hardener stores 100 characters of it: a longer name is shown cut, ending in `~` and 12 characters of its hash. The scan uses the whole name, but **Retry** on such a scan fails, because only the cut name is stored: start a new scan.
- A start that is refused is not tried again. The execution in n8n fails with the backend's reason, and GitHub shows the delivery as failed: watch for these, because that code was not scanned.

## Templates (`n8n-templates/`)

Each template starts a scan from a GitHub webhook, on the same queue as any other scan. GitHub gets the scan's id at once; the result is in Code Hardener.

| File | GitHub event | Scans | Profile |
|---|---|---|---|
| `pr-open-scan.json` | Pull requests: opened, reopened, updated | the pull request's newest commit | `pr` |
| `git-push-scan.json` | Pushes to a branch | the pushed commit | `standard` |
| `branch-create-scan.json` | Branch or tag creation: branches only | the newest commit on the branch | `quick` |

**Set it up**:
1. Create a project in Code Hardener with the repository's address. The template finds the project by that address; https and ssh forms both match. With two projects for one repository the scan is refused: replace `repository` with `projectId` in the template's **Read Event** node.
2. Import the file (see Manual Import) and create the credentials: **Code Hardener internal API** as above, and a Crypto credential **Code Hardener GitHub webhook** whose HMAC secret is a long random value. Select them in the nodes and activate the workflow.
3. In GitHub, add a webhook with the workflow's production URL, content type `application/json`, the same secret, and the one event of the table. GitHub must be able to reach n8n.

**What they do not do**:
- A request that is not JSON (`application/json`) is refused, also with a valid signature.
- A pull request from a fork is not scanned: its branch is not in the project's repository.
- They do not report back to GitHub; no check or comment appears on the pull request.
- With both the push and the branch template active, a new branch is scanned twice.
- The signature shows that the sender knows the secret. It does not stop a recorded request from being sent again, which starts one more scan. It is compared with an ordinary text comparison, not a constant-time one.
- Everybody who can open a pull request from a branch or push to the repository can start scans.

They have not been run in n8n: the tests run their code, expressions and connections against the backend's routes, without n8n.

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

An import adds a workflow and replaces none: delete the old one of the same name first, because two active workflows cannot share a webhook path.

## Backend Fallback

When `N8N_ENABLED` is empty (in 0.4.0 any non-empty value, `false` included, turns it on) or n8n is unreachable, the backend falls back to its local BullMQ worker for scan execution. In the shipped `docker-compose.yml` the scan worker (`scanner` service) does not receive `N8N_ENABLED`, so scans always run locally there. The n8n integration is additive — the system works without it.
