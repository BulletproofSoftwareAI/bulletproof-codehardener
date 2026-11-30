# MCP Tools Reference

The MCP JSON-RPC endpoint (`POST /mcp/rpc`) and the stdio server expose all 21 tools below: 11 base tools and 10 high-level orchestrated tools. The REST endpoints `GET /api/v1/mcp/tools` and `POST /api/v1/mcp/execute` expose only the 11 base tools.

## Base Tools (11)

### codehardener_scan

Run a security scan on the current project or specified path.

```json
{
  "path": ".",
  "profile": "standard",
  "scanners": ["trivy", "gitleaks"],
  "consent": "granted"
}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| path | string | no | Path to scan (defaults to `.`) |
| profile | string | no | `quick`, `standard`, `comprehensive`, `security`, `api`, `performance`, `frontend`, `supply-chain`, `ai-security`, `ai-code-quality`, `database`, `chaos`, `pr`, `pre-commit`, `compliance`, `usability`, `unit-test`, `full` (default: `standard`) |
| scanners | string[] | no | Specific scanners to run |
| consent | string | when creating a project | `granted` or `denied`. Required when no project exists yet for this path (the call creates one); omitting it returns `CONSENT_REQUIRED`. Ignored for an existing project. |

Returns: `{ message, scanId, status: "queued", estimatedTime }`.

### codehardener_status

Get scan status.

```json
{ "scanId": "uuid" }
```

Returns: `{ scanId, status, score, qualityLevel, coverage, findingsCount, openActionable, openInformational, startedAt, completedAt }` (plus `notice` when coverage capped the score).

### codehardener_findings

Get findings from a completed scan with plain-language translations.

```json
{ "scanId": "uuid", "severity": "high", "limit": 20 }
```

### codehardener_fix

Get fix suggestions for a specific finding.

```json
{ "findingId": "uuid" }
```

Returns: `{ findingId, title, severity, riskExplanation, actionRequired, fixDescription, filePath, lineNumber, codeSnippet }`.

### codehardener_score

Get project security score (0-1000) with quality badge.

```json
{ "projectId": "uuid" }
```

Returns: `{ projectName, score, qualityLevel, badge, findings: { critical, high, medium, low, info, total }, coverage, lastScanAt, recommendation }`.

### codehardener_attestation

Get the signed (Ed25519) in-toto attestation for a completed scan.

```json
{ "scanId": "uuid" }
```

### codehardener_sbom

Generate SBOM for a project.

```json
{ "projectId": "uuid", "format": "cyclonedx-json" }
```

### codehardener_compare

Compare findings between two scans.

```json
{ "baseScanId": "uuid", "headScanId": "uuid" }
```

Returns: `{ summary: { introduced, resolved, unchanged }, trend: "improving"|"degrading"|"stable" }`.

### codehardener_dismiss

Dismiss a finding.

```json
{ "findingId": "uuid", "reason": "false_positive", "comment": "Not applicable" }
```

### codehardener_history

Get scan history and score trend.

```json
{ "projectId": "uuid", "limit": 10 }
```

### codehardener_get_report

Get a structured report for a completed scan: markdown (AI-readable, with file:line locations and fix guidance), SARIF (IDE/CI standard) or raw JSON findings.

```json
{ "scanId": "uuid", "format": "markdown", "minSeverity": "high" }
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| scanId | string | yes | ID of the completed scan |
| format | string | no | `markdown` (default), `sarif`, `json` |
| minSeverity | string | no | `critical`, `high`, `medium`, `low`, `info` (default: all) |

Returns: `{ format, scanId, content }` for markdown and SARIF (markdown also carries a `hint`); `{ format: "json", scanId, findings }` for JSON.

---

## High-Level Orchestrated Tools (10)

### codehardener_scan_project

One-shot tool: creates the project if needed, runs scan, polls for completion, returns findings summary. Best for agents that want results in a single call.

```json
{
  "path": "https://github.com/org/repo",
  "name": "my-project",
  "profile": "standard",
  "waitForResults": true,
  "consent": "granted"
}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| path | string | no | Path or repository URL to scan (defaults to `.`) |
| name | string | no | Project name (derived from `path` if omitted) |
| profile | string | no | `quick`, `standard`, `comprehensive` (default: `standard`) |
| waitForResults | boolean | no | Wait for completion (default: true, max 5 min) |
| consent | string | when creating a project | `granted` or `denied`. Required when no project matches this path or name; omitting it returns `CONSENT_REQUIRED`. |

### codehardener_scan_file

Scan a single file for security issues. Scanners are auto-selected from the file extension unless given. Waits up to 60 seconds for results.

```json
{ "filePath": "/abs/path/to/app.py", "projectId": "uuid" }
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| filePath | string | yes | Absolute path to the file to scan |
| projectId | string | no | Project ID (defaults to your most recently updated project) |
| scanners | string[] | no | Specific scanners to run |
| consent | string | when creating a project | `granted` or `denied`. Required only when no `projectId` is given and you have no projects yet. |

Returns: `{ status: "completed", scanId, filePath, scannersUsed, score, findingsCount, duration, findings, hint }`, or `status: "failed"` / `"timeout"` with a `message`.

### codehardener_scan_diff

Scan a git diff and report only findings in changed lines. Suited to pre-commit or PR review. Waits up to 90 seconds for results.

```json
{ "projectId": "uuid", "baseBranch": "main" }
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| projectId | string | no | Project ID (defaults to your most recently updated project; errors if you have none) |
| baseBranch | string | no | Base branch to diff against (default: `main`) |
| diff | string | no | Raw unified diff content (alternative to `baseBranch`) |
| scanners | string[] | no | Specific scanners to run |

Returns: `{ status: "completed", scanId, baseBranch, scannersUsed, score, findingsCount, duration, findings, verdict }`, or `status: "failed"` / `"timeout"` with a `message`.

### codehardener_auto_fix

Generate a fix for a specific finding from the built-in fix template library (keyed by CWE).

```json
{ "findingId": "uuid", "style": "both" }
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| findingId | string | yes | ID of the finding |
| style | string | no | `patch`, `instruction`, `both` (default: `both`) |

Returns: `{ findingId, fixAvailable: true, severity, filePath, lineNumber, codeSnippet, cwe, instruction?, patch? }`, or `{ findingId, fixAvailable: false, message, finding }` when no template matches.

### codehardener_bulk_fix

Generate fix suggestions for the open findings of a scan, grouped by file, critical first.

```json
{ "scanId": "uuid", "maxFindings": 20, "minSeverity": "medium" }
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| scanId | string | yes | ID of the scan |
| maxFindings | number | no | Maximum findings to process (default: 20, capped at 50) |
| minSeverity | string | no | `critical`, `high`, `medium`, `low` (default: `medium`) |

Returns: `{ scanId, totalFindings, fixableCount, fileCount, byFile, hint }`.

### codehardener_get_findings

Query findings via DefectDojo (if enabled) or local DB.

```json
{
  "projectId": "uuid",
  "severity": "high",
  "status": "open",
  "limit": 25
}
```

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| projectId | string | no | Filter by project ID |
| severity | string | no | `critical`, `high`, `medium`, `low`, `info` |
| status | string | no | `open`, `fixed`, `ignored`, `false_positive`, `deferred` (default: `open`) |
| limit | number | no | Max findings to return (default: 25) |

### codehardener_get_quality_score

Get the quality score from DefectDojo metrics or local finding counts.

```json
{ "projectId": "uuid" }
```

Returns: `{ source: "defectdojo"|"local", projectName, score, qualityLevel, coverage, findings: { critical, high, medium, low, info, total } }` (plus `notice` when coverage capped the score).

### codehardener_get_trends

Historical scan data with trend calculation.

```json
{ "projectId": "uuid", "days": 30 }
```

`days` is the look-back window (default: 30).

### codehardener_run_tests

Trigger test execution via n8n workflow.

```json
{
  "projectId": "uuid",
  "testType": "security",
  "targetUrl": "https://staging.example.com"
}
```

`projectId` is required; `testType` is `security`, `api`, `performance` or `all` (default: `all`).

### codehardener_workflow_status

Check n8n workflow execution status.

```json
{ "executionId": "123" }
```
