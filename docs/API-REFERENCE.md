# Code Hardener API Reference

**Version:** 0.5.0
**Base URL:** `http://localhost:4000/api/v1` (self-hosted; replace `http://localhost:4000` with your backend's address). Health routes (`/health`, `/ready`, `/live`) sit at the root, without `/api/v1`.
**Last Updated:** November 2026

---

## Table of Contents

1. [Authentication](#authentication)
2. [Common Response Formats](#common-response-formats)
3. [Endpoints](#endpoints)
   - [Health](#health)
   - [Authentication](#authentication-endpoints)
   - [Projects](#projects)
   - [Scans](#scans)
   - [Findings](#findings)
   - [Attestations](#attestations)
   - [API Keys](#api-keys)
   - [Policies](#policies)
   - [Webhooks](#webhooks)
   - [Reports](#reports)
   - [Badges](#badges)
   - [Other Endpoint Groups](#other-endpoint-groups)
4. [Error Codes](#error-codes)
5. [Rate Limits](#rate-limits)
6. [SDK Examples](#sdk-examples)

---

## Authentication

The API supports two authentication methods:

### JWT Bearer Token

```bash
Authorization: Bearer <access_token>
```

Obtain tokens via the `/auth/login` or `/auth/register` endpoints.

### API Key

```bash
Authorization: ApiKey ah_<8 hex>_<48 hex>
```

Create API keys via the dashboard or `/api-keys` endpoint. A key is shown once, at creation; afterwards only its
10-character prefix (`ah_` and 7 hex characters) is shown. Keys are stored as argon2id hashes.

Use the `ApiKey` scheme for a key. `Bearer` is the JWT scheme: a key sent as `Bearer <key>` is checked as a JWT and
answers `401` (backend/src/middleware/auth.api-key-bearer.test.ts). The SDKs in `sdks/` (Node, Python, Go), the CLI,
the GitHub Action (`integrations/github-action/action.yml`) and the platform stubs in `integrations/platform-stubs/`
(GitLab CI, Netlify, Vercel, Replit) send `Authorization: ApiKey <key>` (backend/src/integrations-auth-header.test.ts).
The Action and the GitLab template need a key with `scans:write`, `scans:read` and `reports:read`; the Netlify,
Vercel and Replit stubs need `scans:write` and `scans:read`. Each also needs the id of the project to scan, since
`POST /scans` requires `projectId` (422 without it): the Action's `project-id` input, the GitLab template's
`CODEHARDENER_PROJECT_ID` variable, the Netlify `projectId` input or `CODEHARDENER_PROJECT_ID`, the Vercel
`CODEHARDENER_PROJECT_ID`, and the Replit `context.projectId`. The backend clones the project's own repository URL.

**Using with conductor-dev.** The conductor-dev plugin (from 1.2.12) calls this REST API at
`http://localhost:4000` with the key in `CODEHARDENER_API_KEY`. Give that key `projects:read`,
`projects:write`, `scans:read`, `scans:write`, `findings:read`, `reports:read` and `reports:write`.

**A key reaches only the routes its permissions cover** (backend/src/middleware/api-key-permissions.ts). Every
other route answers `403` to an API key, whatever permissions it holds: `"This endpoint is not available to API
keys"`, or `"API key lacks the required permission: <permission>"` when the route is mapped but the key lacks it.
JWT sessions are not restricted this way.

| Permission | Routes (under `/api/v1`) |
|------------|--------------------------|
| `projects:read` | `GET /projects`, `GET /projects/:id`, `GET /projects/:id/stats` |
| `projects:write` | `POST /projects`, `PATCH /projects/:id`, `PUT /projects/:id/auth-config`, `DELETE /projects/:id/auth-config` |
| `projects:delete` | `DELETE /projects/:id` |
| `scans:read` | `GET /scans`, `GET /scans/:id`, `GET /scans/:id/dispositions` |
| `scans:write` | `POST /scans`, `POST /scans/:id/cancel`, `POST /scans/:id/retry` |
| `findings:read` | `GET /findings`, `GET /findings/stats`, `GET /findings/top`, `GET /findings/:id`, `GET /findings/:id/patches`, `GET /scans/:id/findings` |
| `findings:write` | `PATCH /findings/:id`, `PATCH /findings/:id/status`, `POST /findings/bulk-status` |
| `attestations:read` | `GET /attestations`, `GET /attestations/:id`, `GET /attestations/:id/verify`, `GET /attestations/:id/bundle`, `GET /scans/:id/attestation` |
| `attestations:write` | `POST /attestations`, `POST /attestations/:id/resign` |
| `policies:read` | `GET /policies`, `GET /policies/:id` |
| `policies:write` | `POST /policies`, `PATCH /policies/:id` |
| `policies:delete` | `DELETE /policies/:id` |
| `webhooks:read` | `GET /webhooks/events`, `GET /webhooks`, `GET /webhooks/:id`, `GET /webhooks/:id/deliveries` |
| `webhooks:write` | `POST /webhooks`, `PATCH /webhooks/:id`, `POST /webhooks/:id/regenerate-secret`, `POST /webhooks/:id/test`, `POST /webhooks/:id/deliveries/:deliveryId/retry` |
| `webhooks:delete` | `DELETE /webhooks/:id` |
| `reports:read` | `GET /reports`, `GET /reports/:id`, `GET /reports/:id/download`, `GET /scans/:id/report` |
| `reports:write` | `POST /reports`, `DELETE /reports/:id` |
| `badges:read` | `GET /badges`, `GET /badges/:id`, `GET /badges/:id/preview` |
| `dashboard:read` | `GET /dashboard/summary` |
| `attestations:delete`, `admin` | none (accepted when a key is created; they grant no route) |

Never reachable with an API key: every `/api-keys` route (a key cannot create, list, change, regenerate or delete
keys), `/auth`, `/team`, `/billing`, `/sso`, `/gdpr`, `/integrations`, `/github`, `/registry-credentials`,
`/notifications`, `/dashboard` (except `GET /dashboard/summary`), `/tools`, `/prompts`, `/tests`, `/test-generator`, `/suppressions`, `/mcp` and
`/api/v1/mcp`, `POST /scans/recalculate-scores`, and badge changes (there is no `badges:write`). Paths are matched
exactly as listed (a different letter case or a doubled slash is refused, not widened); the query string is
ignored and `HEAD` counts as `GET`.

---

## Common Response Formats

### Success Response

Every response carries `success`. The payload is in `data`:

```json
{
  "success": true,
  "data": { ... }
}
```

Paged lists come in two shapes. Projects, scans, findings, attestations and reports put the items in `data` and the
paging in a top-level `meta`:

```json
{
  "success": true,
  "data": [ ... ],
  "meta": {
    "page": 1,
    "limit": 20,
    "total": 100,
    "totalPages": 5
  }
}
```

Policies, webhooks, API keys and badges nest both inside `data`:

```json
{
  "success": true,
  "data": {
    "data": [ ... ],
    "pagination": {
      "page": 1,
      "limit": 20,
      "total": 100,
      "totalPages": 5
    }
  }
}
```

### Error Response

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Validation failed",
    "details": [
      {
        "code": "invalid_format",
        "path": ["email"],
        "message": "Invalid email format"
      }
    ]
  }
}
```

For `VALIDATION_ERROR`, `details` is the list of Zod validation issues (`code`, `path`, `message`).

---

## Endpoints

---

## Health

### Get Health Status

Check API health and readiness.

```
GET /health
```

**Response:**

```json
{
  "success": true,
  "data": {
    "status": "healthy",
    "timestamp": "2025-12-23T10:00:00.000Z"
  }
}
```

### Get Readiness Status

Check if all dependencies are ready.

```
GET /ready
```

**Response:**

```json
{
  "success": true,
  "data": {
    "status": "healthy",
    "version": "0.5.0",
    "uptime": 3600.5,
    "timestamp": "2025-12-23T10:00:00.000Z",
    "checks": {
      "database": "connected"
    },
    "responseTime": "2.31ms"
  }
}
```

When the database is not connected the route answers `503` with error code `SERVICE_DEGRADED`.

---

## Authentication Endpoints

### Register User

Create a new user account.

```
POST /api/v1/auth/register
```

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| email | string | Yes | Valid email address |
| password | string | Yes | Minimum 8 characters |
| name | string | No | User's display name (1-100 chars) |

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "securepassword123",
    "name": "John Doe"
  }'
```

**Response (201):**

```json
{
  "success": true,
  "data": {
    "user": {
      "id": "uuid",
      "email": "user@example.com",
      "name": "John Doe",
      "createdAt": "2025-12-23T10:00:00.000Z"
    },
    "tokens": {
      "accessToken": "eyJhbGci...",
      "refreshToken": "eyJhbGci...",
      "expiresIn": 900
    }
  }
}
```

---

### Login

Authenticate and receive tokens.

```
POST /api/v1/auth/login
```

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| email | string | Yes | Registered email |
| password | string | Yes | Account password |

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "securepassword123"
  }'
```

**Response (200):**

```json
{
  "success": true,
  "data": {
    "user": {
      "id": "uuid",
      "email": "user@example.com",
      "name": "John Doe",
      "createdAt": "2025-12-23T10:00:00.000Z"
    },
    "tokens": {
      "accessToken": "eyJhbGci...",
      "refreshToken": "eyJhbGci...",
      "expiresIn": 900
    }
  }
}
```

---

### Refresh Token

Get new access token using refresh token.

```
POST /api/v1/auth/refresh
```

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| refreshToken | string | Yes | Valid refresh token |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "tokens": {
      "accessToken": "eyJhbGci...",
      "refreshToken": "eyJhbGci...",
      "expiresIn": 900
    }
  }
}
```

---

### Change Password

Change password for authenticated user.

```
POST /api/v1/auth/change-password
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| currentPassword | string | Yes | Current password |
| newPassword | string | Yes | New password (min 8 chars) |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "message": "Password changed successfully"
  }
}
```

---

### Get Current User

Get authenticated user's profile.

```
GET /api/v1/auth/me
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "user": {
      "id": "uuid",
      "email": "user@example.com",
      "name": "John Doe",
      "createdAt": "2025-12-23T10:00:00.000Z"
    }
  }
}
```

---

### Logout

Invalidate current tokens.

```
POST /api/v1/auth/logout
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "message": "Logged out successfully"
  }
}
```

---

## Projects

### List Projects

Get all projects for the authenticated user.

```
GET /api/v1/projects
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |

**Example:**

```bash
curl -X GET "http://localhost:4000/api/v1/projects?page=1&limit=10" \
  -H "Authorization: Bearer <token>"
```

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "name": "My Project",
      "description": "Project description",
      "repositoryUrl": "https://github.com/user/repo",
      "defaultBranch": "main",
      "createdAt": "2025-12-23T10:00:00.000Z",
      "updatedAt": "2025-12-23T10:00:00.000Z",
      "scanCount": 5,
      "openFindings": 3,
      "lastScanAt": "2025-12-23T09:00:00.000Z",
      "lastScore": 850,
      "lastQualityLevel": "good"
    }
  ],
  "meta": {
    "page": 1,
    "limit": 10,
    "total": 25,
    "totalPages": 3
  }
}
```

Each project carries the same fields as [Get Project](#get-project).

---

### Create Project

Create a new project.

```
POST /api/v1/projects
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | Yes | Project name (1-100 chars) |
| consent | string | Yes | LLM egress-consent decision: `granted` or `denied`. No default; omitting it answers `400 CONSENT_REQUIRED`. |
| description | string | No | Description (max 500 chars) |
| repositoryUrl | string | No | Git repository URL |
| defaultBranch | string | No | Default branch (default `main`) |
| targetUrl | string | No | Target URL for DAST scans |
| containerImage | string | No | Container image to scan (max 500 chars) |
| openapiSpecPath | string | No | OpenAPI spec path or URL (max 500 chars) |

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/projects \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My API Project",
    "description": "Backend API for mobile app",
    "repositoryUrl": "https://github.com/user/api",
    "consent": "denied"
  }'
```

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "My API Project",
    "description": "Backend API for mobile app",
    "repositoryUrl": "https://github.com/user/api",
    "defaultBranch": "main",
    "llmAnalysisConsent": "denied",
    "pythonTestExtras": null,
    "pytestTimeoutSeconds": null,
    "scanCount": 0,
    "openFindings": 0,
    "createdAt": "2025-12-23T10:00:00.000Z",
    "updatedAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Get Project

Get a specific project by ID.

```
GET /api/v1/projects/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "My Project",
    "description": "Project description",
    "repositoryUrl": "https://github.com/user/repo",
    "repositoryProvider": null,
    "defaultBranch": "main",
    "lastScanId": "uuid",
    "lastScanAt": "2025-12-23T09:00:00.000Z",
    "lastScore": 850,
    "lastQualityLevel": "good",
    "lastScoreCoverage": { ... },
    "lastScoreNotice": null,
    "targetUrl": null,
    "containerImage": null,
    "openapiSpecPath": null,
    "pythonTestExtras": ["docs"],
    "pytestTimeoutSeconds": 900,
    "authConfigured": false,
    "registryCredentialsId": null,
    "llmAnalysisConsent": "granted",
    "scanCount": 10,
    "openFindings": 5,
    "createdAt": "2025-12-23T10:00:00.000Z",
    "updatedAt": "2025-12-23T10:00:00.000Z",
    "recentScans": [
      { "id": "uuid", "status": "completed", "score": 850, "createdAt": "2025-12-23T09:00:00.000Z" }
    ]
  }
}
```

`lastScore` is `null` and `lastQualityLevel` is `"unknown"` for a project with no completed scan. `recentScans` holds
the five most recent scans.

---

### Update Project

Update a project's details.

```
PATCH /api/v1/projects/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | No | Project name (1-100 chars) |
| description | string | No | Description (max 500 chars) |
| repositoryUrl | string | No | Git repository URL |
| defaultBranch | string | No | Default branch |
| targetUrl | string | No | Target URL for DAST scans (null to remove) |
| containerImage | string | No | Container image to scan, max 500 chars (null to remove) |
| openapiSpecPath | string | No | OpenAPI spec path or URL, max 500 chars (null to remove) |
| pythonTestExtras | string[] | No | Extras a Python test run (pytest, mutmut, hypothesis) installs besides `test`, `tests`, `testing`, `dev`. At most 8 names, each a PEP 508 name of 1-64 characters (letters, digits, and `.` `_` `-` inside). `null` or `[]` restores the default (none). |
| pytestTimeoutSeconds | integer | No | pytest's step limit in whole seconds, 60-1800. `null` restores the default (600). |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "Updated Project",
    "description": "Updated description",
    "repositoryUrl": "https://github.com/user/repo",
    "pythonTestExtras": ["docs"],
    "pytestTimeoutSeconds": 900,
    "updatedAt": "2025-12-23T11:00:00.000Z"
  }
}
```

The response carries the full project, as in [Get Project](#get-project).

---

### Delete Project

Delete a project and all associated data.

```
DELETE /api/v1/projects/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (204):** No content

---

## Scans

### List Scans

Get all scans for the authenticated user.

```
GET /api/v1/scans
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |
| projectId | uuid | - | Filter by project |
| status | string | - | Filter: pending, queued, running, completed, failed, cancelled |

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "projectId": "uuid",
      "projectName": "My Project",
      "status": "completed",
      "scanType": "standard",
      "score": 850,
      "qualityLevel": "good",
      "createdAt": "2025-12-23T10:00:00.000Z",
      "startedAt": "2025-12-23T10:00:05.000Z",
      "completedAt": "2025-12-23T10:05:00.000Z",
      "findingsCount": {
        "critical": 0,
        "high": 2,
        "medium": 5,
        "low": 3,
        "info": 2
      },
      "openActionable": 10,
      "openInformational": 2
    }
  ],
  "meta": {
    "page": 1,
    "limit": 20,
    "total": 50,
    "totalPages": 3
  }
}
```

---

### Create Scan

Start a new security scan.

```
POST /api/v1/scans
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| projectId | uuid | Yes | Project to scan |
| scanType | string | No | Scan profile (alias: `profile`; default `standard`) |
| branch | string | No | Git branch to scan |
| commitSha | string | No | Commit to scan, 7-40 hex characters (alias: `commit`) |
| scanners | string[] | No | Specific scanners to run |
| targetUrlOverride | string | No | DAST target URL for this scan only |
| containerImageOverride | string | No | Container image for this scan only |
| openapiSpecOverride | string | No | OpenAPI spec for this scan only |
| options | object | No | `depth` (`shallow`/`full`), `excludePatterns` (string[]), `failThreshold`, `timeout`, `parallel` |

**Scan Profiles:** `auto`, `quick`, `standard`, `comprehensive`, `security`, `api`, `performance`, `frontend`,
`supply-chain`, `ai-security`, `ai-code-quality`, `database`, `chaos`, `pr`, `pre-commit`, `compliance`,
`usability`, `unit-test`, `full`, `deep`. Any other value answers `422 VALIDATION_ERROR`.

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/scans \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "projectId": "uuid",
    "scanType": "standard",
    "options": {
      "excludePatterns": ["node_modules", "vendor"]
    }
  }'
```

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "projectId": "uuid",
    "status": "queued",
    "scanType": "standard",
    "branch": "main",
    "triggeredBy": "api",
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Get Scan

Get scan details and results.

```
GET /api/v1/scans/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "projectId": "uuid",
    "projectName": "My Project",
    "status": "completed",
    "scanType": "standard",
    "score": 850,
    "qualityLevel": "good",
    "coverage": { ... },
    "findingsCount": {
      "critical": 2,
      "high": 5,
      "medium": 10,
      "low": 8,
      "info": 3
    },
    "openActionable": 25,
    "openInformational": 3,
    "toolsExecuted": 15,
    "duration": 295000,
    "branch": "main",
    "commit": null,
    "errorMessage": null,
    "filesScanned": [ ... ],
    "scannerResults": [ ... ],
    "createdAt": "2025-12-23T10:00:00.000Z",
    "startedAt": "2025-12-23T10:00:05.000Z",
    "completedAt": "2025-12-23T10:05:00.000Z"
  }
}
```

---

### Cancel Scan

Cancel a pending, queued or running scan.

```
POST /api/v1/scans/:id/cancel
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "projectId": "uuid",
    "status": "cancelled",
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

The response carries the full scan, as in [Get Scan](#get-scan).

---

## Findings

### List Findings

Get security findings across projects.

```
GET /api/v1/findings
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 50 | Items per page (max 200) |
| projectId | uuid | - | Filter by project |
| scanId | uuid | - | Filter by scan |
| severity | string | - | Filter: critical, high, medium, low, info |
| status | string | - | Filter: open, fixed, ignored, false_positive, deferred |
| search | string | - | Search in title/description |

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "scanId": "uuid",
      "title": "SQL Injection Vulnerability",
      "description": "User input is concatenated into SQL query...",
      "severity": "critical",
      "status": "open",
      "filePath": "src/api/users.ts",
      "lineNumber": 42,
      "scanner": "opengrep",
      "cwe": "CWE-89",
      "cve": null,
      "remediation": "Use parameterized queries instead...",
      "project": {
        "id": "uuid",
        "name": "My Project"
      },
      "createdAt": "2025-12-23T10:00:00.000Z"
    }
  ],
  "meta": {
    "page": 1,
    "limit": 50,
    "total": 100,
    "totalPages": 2
  },
  "summary": {
    "critical": 1,
    "high": 10,
    "medium": 40,
    "low": 39,
    "info": 10,
    "total": 100
  }
}
```

---

### Get Finding

Get a specific finding with full details.

```
GET /api/v1/findings/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "scanId": "uuid",
    "projectId": "uuid",
    "projectName": "My Project",
    "title": "SQL Injection Vulnerability",
    "description": "User input is concatenated into SQL query without proper sanitization.",
    "severity": "critical",
    "status": "open",
    "filePath": "src/api/users.ts",
    "lineNumber": 42,
    "columnNumber": 15,
    "codeSnippet": "const query = `SELECT * FROM users WHERE id = ${userId}`",
    "cwe": "CWE-89",
    "ruleId": "javascript.express.security.audit.db-sqli",
    "scanner": "opengrep",
    "fixAvailable": true,
    "fixDescription": "Use parameterized queries: db.query('SELECT * FROM users WHERE id = $1', [userId])",
    "references": [],
    "metadata": { ... },
    "dismissedAt": null,
    "dismissedReason": null,
    "dismissedComment": null,
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Update Finding

Update finding status, with an optional reason and comment.

```
PATCH /api/v1/findings/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| status | string | No | Status: open, fixed, ignored, false_positive, deferred |
| reason | string | No | Reason for dismissal (max 500 chars) |
| comment | string | No | Comment about the finding (max 2000 chars) |

`reason` and `comment` are recorded only when `status` is a dismissed status (fixed, ignored, false_positive, deferred).

**Response (200):**

The updated finding row, as stored (snake_case column names).

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "status": "deferred",
    "dismissed_at": "2025-12-23T11:00:00.000Z",
    "dismissed_reason": "Scheduled for next sprint",
    "dismissed_comment": "Investigating with security team"
  }
}
```

---

### Bulk Update Findings

Update multiple findings at once.

```
POST /api/v1/findings/bulk-status
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| ids | array | Yes | Array of finding UUIDs |
| status | string | Yes | New status for all findings (open, fixed, ignored, false_positive, deferred) |
| reason | string | No | Reason for dismissal (max 500 chars) |
| comment | string | No | Comment (max 2000 chars) |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "updated": 15
  }
}
```

---

### Get Finding Patches

Get candidate patch suggestions for a specific finding (LLM-generated patches from deep/full profiles).

```
GET /api/v1/findings/:id/patches
```

**Headers:** `Authorization: Bearer <token>`

**URL Parameters:**

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| id | uuid | Yes | Finding ID (must be a valid UUID) |

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "findingId": "uuid",
      "scanId": "uuid",
      "patchDiff": "--- a/src/api/users.ts\n+++ b/src/api/users.ts\n@@ -10,7 +10,7 @@...",
      "rationale": "Use parameterized queries to prevent SQL injection. The original code concatenates user input directly into the SQL string.",
      "validationNotes": "Build: verified with `npm run build`. Exploit path: original SQL injection vector now sanitized via parameterized binding. Tests: unit tests pass; no test regressions. Bypass checks: binding is cryptographically enforced by the ORM layer.",
      "modelUsed": "claude-sonnet-4-5-20250929",
      "status": "proposed",
      "createdAt": "2025-12-23T10:00:00.000Z"
    }
  ]
}
```

**Response (404):**

Finding not found or not owned by you. A finding that exists but has no patches answers `200` with `"data": []`.

```json
{
  "success": false,
  "error": {
    "code": "NOT_FOUND",
    "message": "Finding not found"
  }
}
```

**Response (422):**

Invalid UUID format for finding ID.

```json
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Validation failed",
    "details": [
      {
        "code": "invalid_format",
        "path": ["id"],
        "message": "Invalid GUID"
      }
    ]
  }
}
```

**Security Notes:**
- Requires authentication; findings are scoped to user's projects (cross-tenant requests return 404)
- Patches are LLM-generated suggestions in `proposed` status by default; status lifecycle (`proposed`/`accepted`/`rejected`) is metadata only — server has no code-path to auto-apply patches
- Patch content is rendered in reports and responses inside fenced markdown blocks with embedded-fence neutralization

---

## Attestations

### List Attestations

Get cryptographic attestations.

```
GET /api/v1/attestations
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |
| scanId | uuid | - | Filter by scan |

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "scanId": "uuid",
      "projectId": "uuid",
      "projectName": "My Project",
      "score": 850,
      "attestationType": "in-toto",
      "predicateType": "https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3",
      "subjectName": "my-project",
      "subjectDigest": "abc123...",
      "predicate": { ... },
      "signature": "***SIGNED***",
      "signatureAlgorithm": "ed25519-local",
      "hasCertificate": true,
      "rekorLogId": null,
      "isSigned": true,
      "isVerifiable": true,
      "createdAt": "2025-12-23T10:00:00.000Z"
    }
  ],
  "meta": {
    "page": 1,
    "limit": 20,
    "total": 10,
    "totalPages": 1
  }
}
```

---

### Create Attestation

Create a signed attestation for a completed scan. The attestation is generated from the scan; the request names only
the scan.

```
POST /api/v1/attestations
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| scanId | uuid | Yes | Completed scan to attest |

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "scanId": "uuid",
    "isSigned": true,
    "signatureAlgorithm": "ed25519-local",
    "rekorLogId": null,
    "transparencyLogUrl": null,
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

If the scan already has a signed attestation the route answers `200` with
`{"id": "uuid", "message": "Attestation already exists for this scan"}` in `data`.

---

### Get Attestation

Get attestation with full content.

```
GET /api/v1/attestations/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "scanId": "uuid",
    "projectId": "uuid",
    "projectName": "My Project",
    "score": 850,
    "attestationType": "in-toto",
    "predicateType": "https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3",
    "subjectName": "my-project",
    "subjectDigest": "abc123...",
    "predicate": { ... },
    "signature": "***SIGNED***",
    "signatureAlgorithm": "ed25519-local",
    "hasCertificate": true,
    "rekorLogId": null,
    "rekorLogIndex": null,
    "transparencyLogUrl": null,
    "signedAt": "2025-12-23T10:00:00.000Z",
    "createdAt": "2025-12-23T10:00:00.000Z",
    "isSigned": true,
    "isVerifiable": true
  }
}
```

---

### Verify Attestation

Verify attestation integrity.

```
GET /api/v1/attestations/:id/verify
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "valid": true,
    "message": "Signature verified successfully",
    "error": null,
    "unsigned": false,
    "canVerify": true,
    "signatureAlgorithm": "ed25519-local",
    "rekorLogId": null,
    "transparencyLogUrl": null
  }
}
```

An attestation without a signature and certificate answers `200` with `"valid": false`, `"unsigned": true` and
`"canVerify": false`.

---

## API Keys

Every route in this section needs a signed-in session (`Authorization: Bearer <token>`, a JWT). An API key gets
`403` on all of them, so a key can never mint, widen, regenerate or delete keys.

### List API Keys

Get all API keys for the user.

```
GET /api/v1/api-keys
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |
| isActive | boolean | - | Filter by active status |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": "uuid",
        "name": "CI/CD Pipeline",
        "keyPrefix": "ah_a1b2c3d",
        "permissions": ["scans:write", "findings:read"],
        "isActive": true,
        "lastUsedAt": "2025-12-23T09:00:00.000Z",
        "expiresAt": null,
        "createdAt": "2025-12-23T08:00:00.000Z"
      }
    ],
    "pagination": {
      "page": 1,
      "limit": 20,
      "total": 3,
      "totalPages": 1
    }
  }
}
```

---

### Get Available Permissions

Get list of available API key permissions.

```
GET /api/v1/api-keys/permissions
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "permissions": [
      "projects:read",
      "projects:write",
      "projects:delete",
      "scans:read",
      "scans:write",
      "findings:read",
      "findings:write",
      "attestations:read",
      "attestations:write",
      "attestations:delete",
      "policies:read",
      "policies:write",
      "policies:delete",
      "webhooks:read",
      "webhooks:write",
      "webhooks:delete",
      "reports:read",
      "reports:write",
      "badges:read",
      "dashboard:read",
      "admin"
    ]
  }
}
```

---

### Create API Key

Create a new API key.

```
POST /api/v1/api-keys
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | Yes | Key name (1-100 chars) |
| permissions | array | Yes | Array of permission strings |
| expiresAt | datetime | No | Expiration date (ISO 8601) |

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/api-keys \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "CI/CD Pipeline",
    "permissions": ["scans:write", "findings:read"],
    "expiresAt": "2026-12-31T23:59:59.000Z"
  }'
```

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "CI/CD Pipeline",
    "key": "ah_a1b2c3d4_<48 hex characters>",
    "keyPrefix": "ah_a1b2c3d",
    "permissions": ["scans:write", "findings:read"],
    "expiresAt": "2026-12-31T23:59:59.000Z",
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

**Important:** The full `key` is only shown once at creation. Store it securely.

---

### Update API Key

Update API key settings.

`isActive: false` revokes the key (it then gets 401); `POST /api-keys/:id/regenerate` replaces the secret under the
same id and returns the new key once (the old one gets 401). Both returned 500 before migration
`028_api_keys_updated_at.sql` added the `api_keys.updated_at` column they write.

```
PATCH /api/v1/api-keys/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | No | Key name (1-100 chars) |
| permissions | array | No | Updated permissions |
| isActive | boolean | No | Enable/disable key |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "Updated Name",
    "permissions": ["scans:write", "findings:read", "reports:read"],
    "isActive": true,
    "updatedAt": "2025-12-23T11:00:00.000Z"
  }
}
```

---

### Delete API Key

Permanently delete an API key.

```
DELETE /api/v1/api-keys/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):** `{ "success": true, "data": { "message": "API key deleted successfully" } }`

---

## Policies

### List Policies

Get security policies.

```
GET /api/v1/policies
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |

**Response (200):**

Policy rows are returned as stored (snake_case column names).

```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": "uuid",
        "user_id": "uuid",
        "name": "Block Critical Vulnerabilities",
        "description": "Block deployment if critical vulnerabilities found",
        "policy_type": "json",
        "severity_threshold": "critical",
        "auto_fail": true,
        "is_default": true,
        "rule_count": "3",
        "created_at": "2025-12-23T10:00:00.000Z",
        "updated_at": "2025-12-23T10:00:00.000Z"
      }
    ],
    "pagination": {
      "page": 1,
      "limit": 20,
      "total": 5,
      "totalPages": 1
    }
  }
}
```

---

### Create Policy

Create a security policy with rules.

```
POST /api/v1/policies
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | Yes | Policy name (1-255 chars) |
| description | string | No | Description (max 1000 chars) |
| policyType | string | No | `yaml`, `rego` or `json` (default: `json`) |
| severityThreshold | string | No | `critical`, `high`, `medium` or `low` (default: `high`) |
| autoFail | boolean | No | Fail automatically when the policy is violated (default: false) |
| isDefault | boolean | No | Make this the default policy (default: false; clears any other default) |
| rules | array | No | Array of policy rules |

**Rule Object:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| ruleType | string | Yes | Rule type |
| condition | object | Yes | Rule condition |
| action | string | No | Action: block, warn, ignore (default: warn) |
| message | string | No | Message shown when the rule matches |

**Example:**

```bash
curl -X POST http://localhost:4000/api/v1/policies \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Block Critical Vulnerabilities",
    "description": "Block if critical findings exist",
    "severityThreshold": "critical",
    "autoFail": true,
    "rules": [
      {
        "ruleType": "severity",
        "condition": {"findings.critical": {"$eq": 0}},
        "action": "block",
        "message": "No critical findings allowed"
      }
    ]
  }'
```

**Response (201):**

The created policy row (snake_case). Rules are stored separately; read them with [Get Policy](#get-policy).

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "user_id": "uuid",
    "name": "Block Critical Vulnerabilities",
    "description": "Block if critical findings exist",
    "policy_type": "json",
    "severity_threshold": "critical",
    "auto_fail": true,
    "is_default": false,
    "policy_content": "[{\"ruleType\":\"severity\", ...}]",
    "created_at": "2025-12-23T10:00:00.000Z",
    "updated_at": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Get Policy

Get policy with all rules.

```
GET /api/v1/policies/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "Block Critical Vulnerabilities",
    "description": "Block if critical findings exist",
    "policy_type": "json",
    "severity_threshold": "critical",
    "auto_fail": true,
    "is_default": false,
    "rules": [...],
    "created_at": "2025-12-23T10:00:00.000Z",
    "updated_at": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Update Policy

Update policy and rules.

```
PATCH /api/v1/policies/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | No | Policy name |
| description | string | No | Description |
| severityThreshold | string | No | `critical`, `high`, `medium` or `low` |
| autoFail | boolean | No | Fail automatically when the policy is violated |
| isDefault | boolean | No | Make this the default policy |
| rules | array | No | Updated rules (replaces all) |

**Response (200):** Updated policy row (snake_case, without rules)

---

### Delete Policy

Delete a policy.

```
DELETE /api/v1/policies/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (204):** No content

---

## Webhooks

### List Webhooks

Get configured webhooks.

```
GET /api/v1/webhooks
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |
| projectId | uuid | - | Filter by project |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": "uuid",
        "name": "Slack Notifications",
        "url": "https://hooks.slack.com/...",
        "events": ["scan.completed", "finding.created"],
        "projectId": null,
        "projectName": null,
        "isActive": true,
        "lastDeliveryAt": "2025-12-23T10:00:01.000Z",
        "lastDeliverySuccess": true,
        "createdAt": "2025-12-23T10:00:00.000Z"
      }
    ],
    "pagination": {
      "page": 1,
      "limit": 20,
      "total": 2,
      "totalPages": 1
    }
  }
}
```

---

### Create Webhook

Create a new webhook.

```
POST /api/v1/webhooks
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | Yes | Webhook name (1-100 chars) |
| url | string | Yes | Endpoint URL |
| events | array | Yes | Events to subscribe to |
| projectId | uuid | No | Limit to specific project |
| headers | object | No | Custom HTTP headers |

**Available Events:**

- `scan.started`
- `scan.completed`
- `scan.failed`
- `finding.created`
- `finding.resolved`
- `attestation.created`
- `policy.violation`
- `project.created`
- `project.deleted`

Any other event name answers `400`.

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "Slack Notifications",
    "url": "https://hooks.slack.com/...",
    "secret": "whsec_a1b2c3...",
    "events": ["scan.completed", "finding.created"],
    "projectId": null,
    "isActive": true,
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Get Webhook

Get webhook details.

```
GET /api/v1/webhooks/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "name": "Slack Notifications",
    "url": "https://hooks.slack.com/...",
    "secret": "whsec_a1b2c3...",
    "events": ["scan.completed", "finding.created"],
    "headers": {},
    "projectId": null,
    "projectName": null,
    "isActive": true,
    "createdAt": "2025-12-23T10:00:00.000Z",
    "updatedAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Update Webhook

Update webhook settings.

```
PATCH /api/v1/webhooks/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | No | Webhook name |
| url | string | No | Endpoint URL |
| events | array | No | Updated events |
| headers | object | No | Custom headers |
| isActive | boolean | No | Enable/disable |

**Response (200):** Updated webhook object

---

### Delete Webhook

Delete a webhook.

```
DELETE /api/v1/webhooks/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):** `{ "success": true, "data": { "message": "Webhook deleted successfully" } }`

---

### Get Webhook Deliveries

Get delivery history for a webhook.

```
GET /api/v1/webhooks/:id/deliveries
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": "uuid",
        "event": "scan.completed",
        "responseStatus": 200,
        "success": true,
        "attempts": 1,
        "createdAt": "2025-12-23T10:00:00.000Z",
        "deliveredAt": "2025-12-23T10:00:01.000Z"
      }
    ],
    "pagination": {...}
  }
}
```

---

### Retry Webhook Delivery

Retry a failed delivery. Retrying a successful delivery answers `400`.

```
POST /api/v1/webhooks/:id/deliveries/:deliveryId/retry
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "message": "Delivery retry queued"
  }
}
```

---

## Reports

### List Reports

Get generated reports.

```
GET /api/v1/reports
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page (max 100) |

**Response (200):**

```json
{
  "success": true,
  "data": [
    {
      "id": "uuid",
      "title": "Q4 Security Report",
      "description": null,
      "reportType": "security_summary",
      "format": "pdf",
      "status": "completed",
      "fileUrl": "/reports/1766484000000-report.pdf",
      "fileSize": 245760,
      "projectId": "uuid",
      "projectName": "My Project",
      "scanId": null,
      "generatedAt": "2025-12-23T10:02:00.000Z",
      "expiresAt": null,
      "createdAt": "2025-12-23T10:00:00.000Z"
    }
  ],
  "meta": {...}
}
```

---

### Create Report

Generate a new report. The report is generated during the request.

```
POST /api/v1/reports
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| title | string | Yes | Report title (1-255 chars) |
| reportType | string | Yes | Type: security_summary, compliance, vulnerability, executive, scan_detail |
| format | string | No | Format: pdf, html, json, csv, markdown, sarif, gitlab-sast (default: pdf) |
| description | string | No | Description (max 1000 chars) |
| projectId | uuid | No | Project to report on |
| scanId | uuid | No | Scan to report on |

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "title": "Q4 Security Report",
    "description": null,
    "reportType": "security_summary",
    "format": "pdf",
    "status": "completed",
    "fileUrl": "/reports/1766484000000-report.pdf",
    "fileSize": 245760,
    "projectId": "uuid",
    "projectName": null,
    "scanId": null,
    "generatedAt": "2025-12-23T10:00:00.000Z",
    "expiresAt": null,
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Get Report

Get report details.

```
GET /api/v1/reports/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "title": "Q4 Security Report",
    "description": null,
    "reportType": "scan_detail",
    "format": "pdf",
    "status": "completed",
    "fileUrl": "/reports/1766484000000-report.pdf",
    "fileSize": 245760,
    "projectId": "uuid",
    "projectName": "My Project",
    "scanId": "uuid",
    "generatedAt": "2025-12-23T10:02:00.000Z",
    "expiresAt": null,
    "createdAt": "2025-12-23T10:00:00.000Z",
    "findingsSummary": {
      "total": "28",
      "critical": "2",
      "high": "5",
      "medium": "10",
      "low": "8",
      "info": "3"
    }
  }
}
```

`findingsSummary` is present only when the report has a `scanId`.

---

### Download Report

Download generated report file.

```
GET /api/v1/reports/:id/download
```

**Headers:** `Authorization: Bearer <token>`

**Response:** Binary file with appropriate Content-Type header

---

### Delete Report

Delete a report.

```
DELETE /api/v1/reports/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (204):** No content

---

## Badges

### Public Badge

Get embeddable badge SVG (no authentication required).

```
GET /api/v1/badges/public/:token
```

**Response:** SVG image

**Example (Markdown):**

```markdown
![Security Score](http://localhost:4000/api/v1/badges/public/abc123)
```

---

### List Badges

Get configured badges.

```
GET /api/v1/badges
```

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| page | integer | 1 | Page number |
| limit | integer | 20 | Items per page |
| projectId | uuid | - | Filter by project |

**Response (200):**

```json
{
  "success": true,
  "data": {
    "data": [
      {
        "id": "uuid",
        "projectId": "uuid",
        "projectName": "My Project",
        "type": "security-score",
        "style": "flat",
        "label": "security",
        "token": "abc123...",
        "isPublic": true,
        "url": "http://localhost:4000/api/v1/badges/public/abc123",
        "createdAt": "2025-12-23T10:00:00.000Z"
      }
    ],
    "pagination": {...}
  }
}
```

`url` is built from the backend's `API_BASE_URL` setting (default `http://localhost:4000`).

---

### Create Badge

Create a new badge.

```
POST /api/v1/badges
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| projectId | uuid | Yes | Associated project |
| type | string | Yes | Type: security-score, scan-status, findings-count, last-scan |
| style | string | No | Style: flat, flat-square, plastic, for-the-badge (default: flat) |
| label | string | No | Custom label (max 50 chars) |
| config | object | No | Badge-specific configuration |

**Badge Types:**

| Type | Description |
|------|-------------|
| security-score | Percentage of the project's findings with status `fixed` (100% when there are none) |
| scan-status | Latest scan status |
| findings-count | Open findings of severity low and above (info findings are not counted) |
| last-scan | Time since last scan |

Any other type renders as "unknown".

**Response (201):**

```json
{
  "success": true,
  "data": {
    "id": "uuid",
    "projectId": "uuid",
    "type": "security-score",
    "style": "flat",
    "token": "abc123...",
    "url": "http://localhost:4000/api/v1/badges/public/abc123",
    "createdAt": "2025-12-23T10:00:00.000Z"
  }
}
```

---

### Update Badge

Update badge settings.

```
PATCH /api/v1/badges/:id
```

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| label | string | No | Custom label |
| style | string | No | Badge style |
| config | object | No | Configuration |
| isPublic | boolean | No | Public visibility |

**Response (200):** Updated badge object

---

### Delete Badge

Delete a badge.

```
DELETE /api/v1/badges/:id
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):** `{ "success": true, "data": { "message": "Badge deleted successfully" } }`

---

### Regenerate Badge Token

Generate new token (invalidates old URL).

```
POST /api/v1/badges/:id/regenerate-token
```

**Headers:** `Authorization: Bearer <token>`

**Response (200):**

```json
{
  "success": true,
  "data": {
    "token": "newtoken123...",
    "url": "http://localhost:4000/api/v1/badges/public/newtoken123"
  }
}
```

---

## Other Endpoint Groups

These routes exist but are not documented in detail here. Paths are under `/api/v1` unless shown otherwise.

- `GET /live` (no prefix): liveness probe, answers plain `OK`
- `PATCH /auth/me`: update your own name or email
- Projects: `GET /projects/:id/stats`, `PUT` and `DELETE /projects/:id/auth-config`
- Scans: `POST /scans/:id/retry`, `GET /scans/:id/findings`, `/scans/:id/attestation`, `/scans/:id/dispositions`, `/scans/:id/report`, `POST /scans/recalculate-scores`
- Findings: `GET /findings/stats`, `GET /findings/top`, `PATCH /findings/:id/status`
- Attestations: `POST /attestations/:id/resign`, `GET /attestations/:id/bundle`
- API keys: `GET /api-keys/:id`, `POST /api-keys/:id/regenerate`
- Webhooks: `GET /webhooks/events`, `POST /webhooks/:id/regenerate-secret`, `POST /webhooks/:id/test`
- Badges: `GET /badges/:id`, `GET /badges/:id/preview`
- `/dashboard`: summary, trend, scanners and activity
- `/mcp` (`GET /tools`, `POST /execute`, `GET /stream`), and the MCP transport at `/mcp` with no prefix (`GET /sse`, `POST /rpc`); see [mcp-tools.md](mcp-tools.md)
- `/notifications`: notification settings and history
- `/integrations`: third-party integrations
- `/team`: team members and invitations
- `/billing`: plans and subscriptions (public `/billing/plans` and `/billing/webhook`)
- `/tools`: tool catalogue (mostly public)
- `/prompts`: prompt analysis
- `/test-generator`: test case generation and execution
- `/tests`: test runs
- `/github`: GitHub OAuth, connections and webhook receiver
- `/sso`: single sign-on (mounted only when SSO is enabled)
- `/gdpr`: data export, erasure and processing records
- `/suppressions`: finding suppressions
- `/registry-credentials`: container registry credentials
- `/internal` (no `/api/v1` prefix): n8n workflow hooks, internal authentication only. `POST /internal/scans` starts a scan and `GET /internal/scans/:id` reads its state; see [n8n-workflows.md](n8n-workflows.md)

---

## Error Codes

| Code | HTTP Status | Description |
|------|-------------|-------------|
| VALIDATION_ERROR | 422 | Invalid request body or parameters |
| CONSENT_REQUIRED | 400 | Project creation without a `consent` decision |
| UNAUTHORIZED | 401 | Missing or invalid authentication |
| FORBIDDEN | 403 | Insufficient permissions |
| NOT_FOUND | 404 | Resource not found |
| CONFLICT | 409 | Resource already exists |
| RATE_LIMIT_EXCEEDED | 429 | Too many requests |
| INTERNAL_ERROR | 500 | Server error |

---

## Rate Limits

| Endpoint Category | Limit | Window |
|-------------------|-------|--------|
| Authentication (`POST /auth/login`, `POST /auth/register`) | 10 requests | 15 minutes |
| All routes except `/health`, `/live`, `/ready` | 100 requests | 1 minute |
| Scan submission (`POST /scans`, `POST /scans/:id/retry`) | 10 scans | 1 minute |
| Prompt analysis (the six `POST /prompts/...` endpoints) | 100 requests | 1 hour |
| Test generator (`POST /test-generator/analyze-code`, `/analyze-brd` (the file upload), `/generate`, `/execute`, counted together) | 20 requests | 1 hour |

Limits count per client address. The 100-per-minute limit exempts only `127.0.0.1`, `::1` and `::ffff:127.0.0.1`
(and the three health paths); private and Docker-network addresses are counted like any other. The client address
is the TCP peer unless `TRUST_PROXY` names the reverse proxy in front of the backend (a hop count, or its
addresses / CIDR ranges); then it is the address that proxy reports, and an `X-Forwarded-For` the client wrote
itself does not change it. `docker-compose.yml` trusts no proxy (clients reach the published port directly);
`docker-compose.prod.yml` trusts one hop (your reverse proxy: TLS termination, one trusted hop). Failed API-key
attempts count toward the 100 per minute like any request. Badges have no limit of their own.

Rate limit headers (IETF draft 6):

```
RateLimit-Policy: 100;w=60
RateLimit-Limit: 100
RateLimit-Remaining: 95
RateLimit-Reset: 42
```

---

## SDK Examples

### cURL

```bash
# Authenticate
TOKEN=$(curl -s -X POST http://localhost:4000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"password"}' | jq -r '.data.tokens.accessToken')

# Create project
curl -X POST http://localhost:4000/api/v1/projects \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"My Project","consent":"denied"}'
```

### JavaScript/TypeScript

```typescript
const API_BASE = 'http://localhost:4000/api/v1';

async function createScan(projectId: string, scanType: string) {
  const response = await fetch(`${API_BASE}/scans`, {
    method: 'POST',
    headers: {
      'Authorization': `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ projectId, scanType }),
  });
  return response.json();
}
```

### Python

```python
import requests

API_BASE = "http://localhost:4000/api/v1"

def list_findings(token: str, project_id: str = None):
    headers = {"Authorization": f"Bearer {token}"}
    params = {"projectId": project_id} if project_id else {}
    response = requests.get(f"{API_BASE}/findings", headers=headers, params=params)
    return response.json()
```

---

## Changelog

| Version | Date | Changes |
|---------|------|---------|
| 0.2.2 | November 2026 | Reference aligned with the 0.2.2 backend; project test-run settings `pythonTestExtras` and `pytestTimeoutSeconds` |
| 1.0.0 | December 2025 | Initial API release |

---

**End of API Reference**
