# Code Hardener Security Assessment & Threat Model

## CISO Security Review - December 2025

This document outlines the security architecture, threat model, and security best practices for the Code Hardener platform.

---

## 1. Executive Security Summary

Code Hardener is a security scanning platform that processes untrusted code. This creates unique security challenges:

1. **We handle potentially malicious code** - Users upload code that may contain malware
2. **We store security findings** - Sensitive vulnerability information requires protection
3. **We provide compliance attestations** - Integrity of attestations is critical
4. **We have multi-tenant data** - Strict isolation between users is required

### Security Classification

| Data Type | Classification | Protection Level |
|-----------|---------------|------------------|
| User credentials | Confidential | Highest |
| API keys | Confidential | Highest |
| Security findings | Sensitive | High |
| Uploaded code | Sensitive | High |
| Attestations | Public (signed) | Integrity-critical |
| Scan metadata | Internal | Standard |

---

## 2. Threat Model (STRIDE Analysis)

Every Mitigation cell and every "Controls Implemented" line below states what the code in this release does. A control this section used to claim that the code does not have is listed under **Not implemented** in its subsection: nothing on those lines is in place.

### 2.1 Spoofing

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Account takeover via credential stuffing | Medium | High | Login and registration are rate-limited (10 attempts per 15 minutes per client address); passwords are stored as bcrypt hashes (cost factor 12). No account lockout. |
| API key theft | Medium | High | Keys are stored only as argon2id hashes; after creation only the key's 10-character prefix is shown. A key reaches only the routes mapped to a permission it holds and never the API-key routes, so a stolen key cannot mint or widen keys (§7.1). Rotation (`POST /api/v1/api-keys/:id/regenerate`), deactivation (`PATCH`, `isActive: false`) and deletion work. |
| JWT token forgery | Low | Critical | Tokens are signed with `JWT_SECRET`; a production start refuses every `JWT_SECRET` placeholder the repository publishes (the env.ts default and both `.env.example` values) and an empty or whitespace-only `JWT_SECRET`; there is no length or strength check. Access tokens expire after 15 minutes by default, refresh tokens after 7 days; `POST /api/v1/auth/refresh` issues new ones. |
| Session hijacking | Low | High | No cookies are used: the dashboard keeps the access and refresh tokens in `localStorage`, where any script running on its origin can read them. The backend sends `Strict-Transport-Security` (helmet's default, 180 days) but serves plain HTTP; TLS is the deployment's job (the shipped compose files terminate no TLS; your reverse proxy terminates TLS and redirects HTTP to HTTPS). |

**Controls Implemented:**
- Passwords hashed with bcrypt (cost factor 12)
- API keys stored as argon2id hashes; only the prefix is shown after creation. A presented key is looked up by the same prefix it was stored under and verified with argon2 against every active, unexpired key with that prefix; any failure is a 401 (before 0.2.0 no key could authenticate: the lookup used 8 characters of a 10-character prefix, and the check used bcrypt on argon2 hashes)
- API-key permissions are enforced, fail-closed: a request authenticated by an API key reaches only a route mapped to a permission the key holds (`backend/src/middleware/api-key-permissions.ts`; table in docs/API-REFERENCE.md); every other route, every `/api-keys` route included, answers 403 to a key. JWT sessions are not restricted this way. (Before this release the permissions were stored and never checked.)
- The `X-User-Id` header login (development only) is honoured only when the backend runs with `CODEHARDENER_DEV_HEADER_AUTH=1` and `NODE_ENV` other than `production`; with `NODE_ENV=production` and that flag the backend refuses to start. Both compose files run the backend with `NODE_ENV=production`. (Before 0.2.0 `NODE_ENV=development` alone enabled it, and `docker-compose.yml` ran the backend in development, so anyone who could reach port 4000 could log in as, and create, any user.)
- Access tokens expire in 15 minutes by default (`JWT_ACCESS_EXPIRES_IN`), refresh tokens in 7 days (`JWT_REFRESH_EXPIRES_IN`)
- Login and registration rate limit: 10 attempts per 15 minutes per client address (the TCP peer, or with `TRUST_PROXY` the address the trusted proxy reports; §2.5)

**Not implemented:**
- Account lockout
- `Secure; HttpOnly; SameSite=Strict` cookies (no cookie is set)

### 2.2 Tampering

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Scan result manipulation | Low | Critical | Each attestation records a SHA-256 digest of the scan's findings, score and timestamp as they were when it was signed. Verifying an attestation checks its signature over the stored attestation; it does not compare the digest with the findings as they are now. No audit log, and a scan's results are not written in one transaction. |
| Attestation forgery | Low | Critical | Attestations are signed with a local Ed25519 key (generated on first use under `SIGNING_KEYS_DIR`, default `/app/keys`). Sigstore (`cosign sign-blob`) is tried first but cannot succeed in the shipped images: the backend image has no `cosign`, and the scanner image's `cosign` (v3.1.4) rejects the arguments it is given (it requires `--bundle`). So every attestation is `ed25519-local`. |
| Code modification during scan | Low | High | Not prevented. `/scan-target` is a read-write volume (`scan_targets:/scan-target`, not `:ro`, in both compose files), owned and writable by the scanner user, which clones the target into it. No checksum of the target's files is taken: the attestation digest covers the findings and score, not the target. Recorded: the commit sha that was checked out (`scans.commit_sha`); none for pre-staged contents. |
| Database tampering | Low | Critical | Not mitigated by the database. Row-level security policies exist (migration `010b_row_level_security.sql`, with `FORCE` on six tables), but the backend connects as `codehardener`, which in `docker-compose.yml` is the PostgreSQL image's superuser and so bypasses every policy, and no request handler sets the `app.user_id` the policies read (`withRLS` has no caller). The `audit_log` table exists; nothing writes to it. |

**Controls Implemented:**
- A few multi-statement writes run in one transaction (project creation, consent changes, threat-model storage); most writes, a scan's findings among them, do not
- Attestations include a SHA-256 hash of the scan's findings, score and timestamp

**Not implemented:**
- All database writes in transactions
- Audit logging for critical operations (`audit_log` is never written; GitHub OAuth token events are written to `oauth_audit_log`)
- Uploaded files stored with a SHA-256 checksum (no uploaded file is hashed)
- Sigstore signing (see Attestation forgery)

### 2.3 Repudiation

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| User denies triggering scan | Medium | Medium | Not mitigated: a scan row records its project, trigger type and time, not the user or API key that started it; the request log carries no user id. |
| Disputed attestation validity | Medium | High | Attestations carry their creation timestamp inside the signed digest and are signed (Ed25519, §2.2). |
| API key usage disputes | Low | Medium | Only a key's last use time is recorded (`api_keys.last_used_at`); `last_used_ip` is never written and there is no per-use record. |

**Controls Implemented:**
- Each HTTP request is logged to the backend's standard output with time, method, path, status, duration, client address, user agent and request id (no user id)
- Attestations include their creation timestamp, covered by the signature
- An API key's last use time

**Not implemented:**
- Logging the user id with each API call
- Immutable audit log table (`audit_log` is never written, and the database role the backend uses can update and delete its rows)
- Per-use API-key logging

### 2.4 Information Disclosure

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Cross-tenant data leakage | Low | Critical | Application query filtering only: request handlers scope what they read and write to the authenticated user (`user_id` = the caller, or ownership of the project). This is per query, in code; row-level security is not in effect (§2.2). |
| Secrets in uploaded code | High | High | Partial: gitleaks findings are stored with the secret masked; other scanners' findings keep the code snippet the scanner reported. Scanner error text, evidence prose, LLM tool output and LLM patches go through the secret redactor. The cloned repository is not deleted after the scan: it stays in the `scan_targets` volume until the next scan of a project with a repository URL empties the directory before cloning. |
| Error message information leakage | Medium | Low | Partial: with `NODE_ENV=production`, which both compose files set, an unexpected error returns "Internal server error"; a backend started with `NODE_ENV=development` returns the error's own message. Application errors and validation errors return their message and details in every mode. The full error goes to the log. |
| Scanner output leakage | Low | Medium | Partial: scanner error text and evidence prose are redacted before they are stored, report fields are Markdown-escaped, and LLM output is sanitised before it is stored; finding code snippets are not redacted (row above). |

**Controls Implemented:**
- Queries filtered by the authenticated user in the request handlers (per query, in code; not enforced by the database)
- Secret masking in gitleaks findings; secret redaction of scanner errors, evidence prose and LLM tool output, rationale and patches
- Unexpected errors return a generic message when `NODE_ENV=production`

**Not implemented:**
- PostgreSQL row-level security in effect (the policies exist and are bypassed, §2.2)
- Uploaded code deleted within 24 hours or after the scan (the clone stays until the next scan of a project with a repository URL)
- Redaction of every finding's snippet (only gitleaks masks its secret)
- Generic messages for application errors (their messages are returned as written)

### 2.5 Denial of Service

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Resource exhaustion via large uploads | Medium | High | Request bodies are limited to 10 MB (JSON and form bodies), and the one file upload (a requirements document for the test generator) to 10 MB. The example nginx config allows 50 MB; it is not part of the compose files. Scanned code is cloned (`git clone --depth 1`) with no size limit. Each scanner run has a timeout (row 4). |
| Scan queue flooding | Medium | Medium | `POST /api/v1/scans` is limited to 10 per minute per client address and by the plan's monthly quota (free plan 200 scans a month; paid plans unlimited); the worker starts at most 10 jobs a minute and runs one at a time. No queue depth limit. |
| Zip bomb attacks | Medium | High | Not mitigated: the backend has no decompression limit. Its one decompression, of an uploaded `.docx` for the test generator, has no output limit; scanned code is cloned, not extracted, and a scanner's handling of archives in a repository is not limited by the product. |
| CPU exhaustion via complex code | Medium | High | Each scanner run is raced against `SCANNER_TIMEOUT_MS`: 720000 ms (12 minutes) by default and in `docker-compose.yml`, 300000 ms (5 minutes) in `docker-compose.prod.yml`. The scanner container is limited to 2 CPUs, 4 GiB of memory and 2400 processes and threads. |

**Controls Implemented:**
- Request body limit: 10 MB; the test generator's file upload: 10 MB
- API rate limit: 100 requests per minute per client address (`RATE_LIMIT_MAX_REQUESTS`, `RATE_LIMIT_WINDOW_MS`). Exempt: only `127.0.0.1`, `::1`, `::ffff:127.0.0.1` and the health paths (until 0.2.0 any address containing `172.` or `192.168.` was exempt). The client address is the TCP peer unless `TRUST_PROXY` names the reverse proxy in front (a hop count or addresses; default none, `docker-compose.prod.yml` one hop), and then the address that proxy reports; a client-written `X-Forwarded-For` does not change it. With `docker-compose.yml`, host clients reach the published port through Docker's gateway and share its address. Failed API-key attempts are counted (each costs one argon2id verification per stored key sharing the presented prefix)
- `POST /api/v1/scans`: 10 per minute per client address; monthly scan quota per plan
- Per-scanner timeout `SCANNER_TIMEOUT_MS`: 12 minutes by default and in `docker-compose.yml`, 5 minutes in `docker-compose.prod.yml`
- Scanner container limits (compose `deploy.resources.limits`): 4 GiB of memory, 2 CPUs, 2400 processes and threads

**Not implemented:**
- A 50 MB upload limit (the backend's limit is 10 MB; 50 MB is the example nginx config's)
- 10 scans per hour (the limit is 10 per minute)
- Queue depth limits
- A zip extraction limit (500 MB uncompressed), or any decompression limit

### 2.6 Elevation of Privilege

| Threat | Likelihood | Impact | Mitigation |
|--------|------------|--------|------------|
| Scanner escape | Low | Critical | Repository code off by default and, with the opt-in, in the `repo-runner` container, not the scanner; scanner container as non-root user (see §3.2; it has outbound network access) |
| SQL injection | Low | Critical | Values reach PostgreSQL as parameters (drizzle `sql` templates, `pg` `$n` placeholders). Three handlers build the text of a WHERE or SET clause in code (API keys, badges, the OAuth audit log), from fixed column fragments with `$n` placeholders; one report query inlines a severity list with `sql.raw`, taken from a fixed list. No request value is concatenated into SQL text. |
| Code execution via uploaded code | Medium | Critical | Steps that run the scanned repository's own code are off by default (`CODEHARDENER_RUN_REPO_CODE=1` enables them). Every process start goes through one chokepoint, which refuses a shell, interpreter or package manager outside such a step and refuses `shell: true`: a guardrail, not a boundary (README, "Known limits of the guardrail"). With the opt-in, the repository's code runs only in the separate `repo-runner` container (no secrets, internal network, allow-listed egress; §3.2), or is skipped when that container is not running. |
| Admin role escalation | Low | Critical | Team roles exist (owner, admin, member, viewer). Only an owner or admin can invite; nobody but the owner can grant or set a role equal to or above their own; the owner's role cannot be changed and the owner cannot be removed. SSO configuration (off unless `SSO_ENABLED`) requires the team role `admin`. |

**Controls Implemented:**
- All scanners run in the scanner container (non-root user `scanner`); see §3.2 for what it does and does not restrict
- Steps that run the scanned repository's own code are off by default (`CODEHARDENER_RUN_REPO_CODE=1` to enable), and with it run only in the `repo-runner` container (§3.2)
- SQL values passed as parameters; the SQL text built in code uses only fixed fragments (SQL injection row)
- The backend's own code names no `eval` or `Function` constructor: outside the spawn chokepoint, a static rule in the test suite fails on any process-starting or code-evaluating primitive
- Team role checks (Admin role escalation row)
- An API key cannot exceed its permissions or reach the API-key routes (§2.1, §7.1)

**Not implemented:**
- "No admin features": team roles, including `admin`, exist
- "User input never interpreted as executable code": with `CODEHARDENER_RUN_REPO_CODE=1` the scanned repository's own code runs (its install scripts, tests and build), in the `repo-runner` container (§3.2)

---

## 3. Security Architecture

### 3.1 Network Security

```
                    INTERNET
                        |
                        v
              +------------------+
              |   Load Balancer  |  <- TLS termination
              |    (nginx)       |  <- Rate limiting
              +--------+---------+
                       |
              +------+------+
              |             |
              v             v
         +---------+   +---------+
         |Dashboard|   | Backend |
         |  :3001  |   |  :4000  |
         +---------+   +----+----+
                            |
                    +----------------+----------------+
                    |                |                |
                    v                v                v
              +----------+    +----------+    +----------+
              | Scanner  |    | Scanner  |    | Scanner  |
              |Container |    |Container |    |Container |
              |(outbound)|    |(outbound)|    |(outbound)|
              +----------+    +----------+    +----------+
                                     |
                                     v
                              +----------+
                              |PostgreSQL|
                              |  :5432   |
                              +----------+
```

The scanner containers are on the `codehardener` network, a bridge network that is not
`internal`: they have outbound network access. In `docker-compose.yml` the scanner is also on
`llm_runner` (shared only with `llm-runner`, not `internal`) and `repo_code` (`internal`, shared
only with `repo-runner` and `repo-egress`); `docker-compose.prod.yml` gives it `codehardener`
alone. Measured: the scanner image on an ordinary Docker bridge network reached
registry.npmjs.org (libyear's npm leg, with the opt-in, checked two registry packages); §3.2.
No shipped compose file gives the scanner service `network_mode: none` or only internal networks.

### 3.2 Container Security

**Running a scanned repository's code: the security model.** Every step that executes the
scanned repository's own code is off by default, behind `CODEHARDENER_RUN_REPO_CODE=1`,
with a visible skip (`repo_code_not_opted_in`: a coverage gap, never a clean result). With
the opt-in, such a step starts in a separate container, `repo-runner` (compose profile
`repo-code`), and nowhere else: the spawn chokepoint
(`backend/src/services/scanners/spawn/chokepoint.ts`) replaces the start with a call to the
runner, and when the runner is not available the step is skipped
(`repo_code_isolation_unavailable`, also a gap). The boundary for that code is the
`repo-runner` container:

- no secret in its environment (it refuses to start if a variable named like one is set)
  and no volume shared with another service except its own key volume, which the scanner
  mounts read-only;
- one network, `repo_code`, which is `internal` and has three members: the scanner, the
  runner and `repo-egress`, a proxy that forwards only to package indexes on port 443 and
  to the hosts in `REPO_CODE_EGRESS_ALLOW`;
- read-only root filesystem, `no-new-privileges`, all capabilities dropped except the six
  its agent needs to start a step as another user and clean up after it (SETUID, SETGID,
  KILL, CHOWN, DAC_OVERRIDE, FOWNER); the step itself runs as an unprivileged uid
  (20000-20999, a new one per scan) with none of them;
- `/scan-target` and `/tmp` are tmpfs in the runner, with size limits, and are emptied
  when the scan's session ends, after every process of that uid is killed;
- limits on memory, CPUs and processes of its own.

The scanner copies the scan target in and copies back only what the step wrote, as plain
files and directories under the paths it expects; what comes back is data from untrusted
code and is parsed as such. A test result or coverage figure that repository code produced
is whatever that code chose to report: the boundary protects the scanner, the other
services and other scans, not the truth of a hostile repository's own test output.

It is not available with `docker-compose.prod.yml` or the Helm chart in 0.5.0: there the
steps report the skip. The chokepoint remains a guardrail against developer mistakes in the
scanner's Node.js process, and scanners that are not meant to run repository code still run
in the scanner container; README.md ("The security model for scanning an untrusted
repository") lists the guardrail's known limits. Design, options considered and limits:
`docs/security/repo-code-isolation.md`.

**The scanner container as shipped** (measured from the rendered compose files and the
scanner image; FU20 evidence `logs/boundary20-*.log`):
- user `scanner` (uid 1001, gid 65533), image entrypoint `/sbin/tini -s --`, and `init: true`;
- `deploy.resources.limits`: 2400 processes and threads, 2 CPUs, 4 GiB of memory;
- network `codehardener`, a bridge network that is not `internal`: the container has
  outbound network access (in `docker-compose.yml` it is also on `llm_runner` and the
  `internal` `repo_code`);
- `/configs` read-only (the dev compose file also mounts `/host-code`, the bridge token
  and HMAC key, and the repo-runner channel key read-only); `/scan-target`, `/scan-results` and `/tmp` writable; `/app` not
  writable by the `scanner` user;
- no `cap_drop`, no `no-new-privileges`, no read-only root filesystem and no
  `network_mode: none` on the scanner service, and no Docker socket mounted into it.

**Per-tool containers** (`container-isolation.ts`, used only where the backend can reach a
Docker daemon) are started with `--rm --init`, memory, CPU and pid limits,
`no-new-privileges`, `--cap-drop ALL`, the source mounted read-only, `--network none` for
the categories that need no network and a read-only root where the profile sets it; the
chokepoint refuses a `docker run` without `--rm`, `--init`, `--cap-drop ALL`,
`no-new-privileges` or a pid limit.

**Recommended hardening, NOT applied by the shipped compose files** (none of the four
compose files sets any of these on the scanner service):
```yaml
# recommended hardening -- NOT in the shipped compose files
security_opt:
  - no-new-privileges:true
cap_drop:
  - ALL
read_only: true
network_mode: none
tmpfs:
  - /tmp:size=100m,mode=1777
```

### 3.3 Database Security

- Row-level security policies exist (`postgres/migrations/010b_row_level_security.sql`: `FORCE ROW LEVEL SECURITY` on six tables, policies comparing `user_id` with `current_app_user_id()`, which reads the `app.user_id` setting) but are **not in effect**: the backend connects as `codehardener`, which in `docker-compose.yml` is the PostgreSQL image's superuser and bypasses every policy, and no request handler sets `app.user_id` (`withRLS` has no caller; §2.2).
- There are no separate `app_user` / `app_readonly` roles; the backend uses one role for everything.
- Tenant isolation is the request handlers' per-query filtering by the authenticated user (§2.4).
- Stored third-party credentials (registry passwords, GitHub tokens) are encrypted with AES-256-GCM (`GITHUB_TOKEN_ENCRYPTION_KEY`, or `CREDENTIAL_ENCRYPTION_KEY` for registry credentials); passwords and API keys are stored as hashes (§8.2).

---

## 4. Security Requirements by Component

### 4.1 Backend API

| Requirement | Implementation | Status |
|-------------|---------------|--------|
| HTTPS only | Redirect HTTP to HTTPS | Required |
| Input validation | Zod schemas on all endpoints | Required |
| Output encoding | JSON.stringify, no raw HTML | Required |
| Authentication | JWT with secure settings | Required |
| Authorization | User ID check on all queries | Required |
| Rate limiting | Express rate-limit middleware | Required |
| Logging | Structured JSON logs, no secrets | Required |
| Error handling | Unexpected errors: "Internal server error" with `NODE_ENV=production` (both compose files), the error's own message otherwise; application and validation errors return their own message and details; the full error is logged | Partial (§2.4) |
| SQL injection prevention | Values passed as parameters; three handlers build WHERE/SET text from fixed fragments with `$n` placeholders and one report query inlines a fixed severity list with `sql.raw`, so not "parameterized queries only" (§2.6) | Shipped |
| CORS | Strict origin whitelist | Required |

### 4.2 Frontend (Dashboard)

| Requirement | Implementation | Status |
|-------------|---------------|--------|
| CSP headers | Strict Content-Security-Policy | Required |
| XSS prevention | React's default escaping | Required |
| CSRF protection | No cookies are set: every request carries the token in the `Authorization` header, which a cross-site page cannot make the browser add (there are no SameSite cookies) | Shipped |
| Secure storage | The access and refresh tokens are kept in `localStorage` (`dashboard/src/contexts/AuthContext.tsx`), readable by any script on the dashboard's origin | Not implemented |
| Dependency audit | npm audit in CI | Required |
| Subresource integrity | SRI hashes for CDN resources | Required |

### 4.3 Scanner Execution

| Requirement | Implementation | Status |
|-------------|---------------|--------|
| Repository code | Off by default; `CODEHARDENER_RUN_REPO_CODE=1` runs it in the `repo-runner` container only (`docker-compose.yml`, profile `repo-code`); a visible skip otherwise | Shipped |
| Process isolation | The scanner container, non-root user `scanner`; per-tool containers where a Docker daemon is reachable | Shipped |
| Network isolation | `--network none` for per-tool containers that need no network; the scanner container has outbound access (§3.2) | Not applied to the scanner container |
| Filesystem isolation | Read-only root, tmpfs for writes | Not applied to the scanner container (§3.2) |
| Resource limits | 2400 processes and threads, 2 CPUs, 4 GiB (compose); per-scanner time limits | Shipped |
| Output sanitization | Strip ANSI, limit size | Required |
| No secrets in output | Redact detected secrets | Required |

---

## 5. Security Headers

**Required HTTP headers for all responses:**

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self' https://api.codehardener.dev
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 0
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

---

## 6. Authentication Security

### 6.1 Password Requirements

Registration and password change require at least 8 characters (`backend/src/routes/auth.routes.ts`, `registerSchema` and `changePasswordSchema`). There is no maximum length, no character-class rule and no breached-password check. Passwords are stored as bcrypt hashes, cost factor 12.

### 6.2 JWT Configuration

Tokens are signed with `JWT_SECRET` using jsonwebtoken's default for a shared secret (HS256); no `issuer` or `audience` claim is set or checked, and verification does not pin the algorithm (`backend/src/services/auth.service.ts`, `generateTokens` / `verifyToken`). Access tokens expire after 15 minutes (`JWT_ACCESS_EXPIRES_IN`, default `15m`), refresh tokens after 7 days (`JWT_REFRESH_EXPIRES_IN`, default `7d`; `backend/src/config/env.ts`). The secret's length is not checked; with `NODE_ENV=production` the published placeholders are refused (`PUBLISHED_PLACEHOLDERS` in `backend/src/config/env.ts`), and so is an empty or whitespace-only secret (`jwtSecretIsBlank`).

### 6.3 Account Security

| Feature | Implementation |
|---------|---------------|
| Account lockout | Not implemented. Login is rate-limited to 10 attempts per 15 minutes per client address |
| Password reset | Not implemented (no reset route); a signed-in user can change the password (`POST /api/v1/auth/change-password`) |
| Email verification | Not implemented: `users.email_verified` is never checked |
| Session invalidation | Not implemented: `POST /api/v1/auth/logout` only acknowledges; tokens stay valid until they expire |

---

## 7. API Security

### 7.1 API Key Security

- Format `ah_<8 hex key id>_<48 hex secret>` (`backend/src/services/api-key.ts`); presented as `Authorization: ApiKey <key>`.
- Stored: the first 10 characters (`key_prefix`) and an argon2id hash of the whole key; the key itself is returned once, at creation or regeneration.
- Lookup by prefix, then argon2 verification against every active, unexpired row with that prefix; any failure is 401.
- Permissions: a key reaches only routes mapped to a permission it holds (`backend/src/middleware/api-key-permissions.ts`, table in docs/API-REFERENCE.md); unmapped routes, and every `/api-keys` route, answer 403 to a key. Keys are created, regenerated, changed and deleted only from a signed-in (JWT) session.
- Use is recorded only as `api_keys.last_used_at`.

### 7.2 Rate Limits

| Endpoint | Limit | Window |
|----------|-------|--------|
| Authentication (`POST /auth/login`, `POST /auth/register`) | 10 requests | 15 minutes |
| All routes except `/health`, `/live`, `/ready` | 100 requests (`RATE_LIMIT_MAX_REQUESTS`) | 1 minute (`RATE_LIMIT_WINDOW_MS`) |
| Scan submission (`POST /scans`, `POST /scans/:id/retry`) | 10 scans | 1 minute |
| Prompt analysis (the `POST /prompts/...` endpoints) | 100 requests | 1 hour |
| Test generator (analyze-code, analyze-brd upload, generate, execute, counted together) | 20 requests | 1 hour |

Per client address (`backend/src/middleware/rateLimiter.ts`). Only `127.0.0.1`, `::1` and `::ffff:127.0.0.1` are exempt from the 100-per-minute limit. The client address follows `TRUST_PROXY` (§2.5). Badges have no limit of their own.

---

## 8. Data Protection

### 8.1 Data Retention

| Data Type | Retention | Deletion Method |
|-----------|-----------|-----------------|
| Cloned repository (scan target) | Until the next scan of a project with a repository URL | The directory is emptied before the next clone; no time limit, no secure delete |
| Scan results (scans, findings, attestations) | No time limit | Deleted with their project (`DELETE /api/v1/projects/:id`) or by account erasure (`DELETE /api/v1/gdpr/erase`); no soft delete |
| Audit logs | `audit_log` is never written; `oauth_audit_log` is never pruned (its cleanup function has no caller) | None |
| User accounts | Until erasure | `DELETE /api/v1/gdpr/erase`, immediate, no grace period: projects, API keys, team memberships, OAuth accounts, notifications and SSO sessions are deleted and the user row is anonymised, not deleted |
| API keys | Until deleted | `DELETE /api/v1/api-keys/:id` removes the row immediately; deactivation (`isActive: false`) keeps it |

### 8.2 Encryption

| Data | At Rest | In Transit |
|------|---------|------------|
| Passwords | bcrypt hash (cost 12) | TLS is the deployment's: the backend serves plain HTTP |
| API keys | argon2id hash | as above |
| Registry credentials, GitHub tokens | AES-256-GCM | as above |
| Uploaded files, cloned code | Not encrypted (not implemented) | as above |
| Database | Not encrypted by the product (not implemented) | The compose files connect over the compose network without TLS |

### 8.3 LLM Assurance Egress (REQ-SB-073)

The four LLM assurance stages (`llm-threatmodel`, `llm-vuln-scan`, `llm-triage`,
`llm-patch`) and LLM finding verification (`llm-verifier`) are the only components that
send scan-derived data to a third party (`GATED_STAGES` in
`backend/src/services/consent/consent-gate.ts`).
They run **only** when the project sets `llm_analysis_enabled` (default false) —
that flag gates every transport, not just one.

| Transport | Selected when | What is transmitted | Destination / account |
|-----------|---------------|---------------------|-----------------------|
| **Runner (bridge)** | `LLM_TRANSPORT=runner`, `CLAUDE_BRIDGE_URL` set and the `llm-runner` service running | Prompt only: instructions, file paths, line numbers, CWE ids, scanner titles/descriptions, code-analysis summary. **No file contents** — the path is single-shot and is given no file tools, so the model reads nothing. | Anthropic, via the `claude` CLI in the operator-hosted `llm-runner` container, under the **host operator's Claude credentials** — not a product API key |
| **Direct API** | `LLM_TRANSPORT=api-key` and `ANTHROPIC_API_KEY` set | The above, **plus the contents of files the model reads** through the path-confined `read_file`/`list_files`/`grep` tool loop | `api.anthropic.com`, under that key |
| **Neither** (the default) | nothing configured, nothing chosen | Nothing — every stage reports a `no_llm_api_key` skip | — |
| **Not chosen, or contradictory** | a key or runner URL is present but `LLM_TRANSPORT` is empty; or `LLM_TRANSPORT` names a transport that is not configured | Nothing — every stage reports an `llm_transport_misconfigured` skip. A credential that is merely present is never used, and there is no fallback from one transport to the other. | — |

No transport is configured on a fresh install: `docker-compose.yml` passes
`ANTHROPIC_API_KEY`, `CLAUDE_BRIDGE_URL` and `LLM_TRANSPORT` through with empty defaults,
and the `llm-runner` service starts only under its own compose profile. Compose
fills those variables from the operator's shell as well as from the `.env` file, so
a key exported for another tool can reach `backend` and `scanner` unasked; it is not
used, because a transport is used only when `LLM_TRANSPORT` names it. The
choice is made by one function (`decideLlmTransport`,
`backend/src/services/scanners/llm-transport.ts`) that every stage calls. Operator
guide: `docs/AI-TRANSPORTS.md`.

**Where the operator's Claude sign-in lives (runner transport).** The product
supplies no credential. The operator generates their own with `claude setup-token`
and sets `CLAUDE_CODE_OAUTH_TOKEN`; the compose file declares that variable on the
`llm-runner` service only. `backend`, `scanner`, the database and every other
service do not receive it; the bridge does not read it, log it or write it to its
audit file, and passes its environment to the CLI unchanged (it no longer blanks
any credential variable, so no CLI sign-in method is restricted). It is visible in
the operator's own `.env` file and in the `llm-runner` container's environment to anyone
with Docker access on that host. The runner publishes no host port, sits on a
network whose only other member is `scanner`, and authenticates every request
(bearer token; HMAC signature and single-use nonce on completion requests). This
transport is for an install the operator hosts for their own use; it is not for a
hosted or multi-tenant service.

**Repository code and the scanner's secrets (closed in 0.2.2).** Before 0.2.2,
with `CODEHARDENER_RUN_REPO_CODE=1` the scanned repository's own code ran as the scanner's
user in the scanner container. Spawned tools got an allow-listed environment
(`tool-env.ts`), but code running as the same uid could read the scanner process's
environment through `/proc/<pid>/environ` (`ANTHROPIC_API_KEY`, the database and Redis
URLs with their passwords, `JWT_SECRET`, `INTERNAL_API_KEY`), the runner's bearer token
and HMAC key files, and the attestation signing key in `/app/keys`; it could connect to
PostgreSQL, Redis, the backend and `llm-runner`; and it could write the scan's results
and leave processes and files for later scans.

Repository code now starts only in the `repo-runner` container (§3.2, "Running a scanned
repository's code"), which holds none of those secrets, mounts none of those volumes and
is on none of those networks. If that container is not running, the steps are skipped
(`repo_code_isolation_unavailable`, a coverage gap); they never run in the scanner. The
before/after measurement is in `CHANGELOG.md` (0.2.2) and the design, with what it does
not protect against, in `docs/security/repo-code-isolation.md`. The operator's Claude
sign-in token was never reachable this way: it exists only in the `llm-runner` container.

Scope note, stated precisely: "no file contents" is not "nothing derived from
source". Scanner-authored descriptions can quote fragments of the cited line, and
the code-analysis summary carries identifiers and dataflow source→sink locations.

Supporting controls: secret redaction on tool output (direct-API transport);
untrusted-data framing of all scan-target content in prompts; markdown-injection
escaping of LLM-sourced fields in reports; candidate patches stored as `proposed`
and never auto-applied.

**Transcript residency, stated precisely (REQ-SB-SEC-035).** The bridge records an
append-only metadata-only audit log (`0600`, one JSON object per request, no prompt
or response bodies), runs the CLI with `--no-session-persistence`, and refuses the
session-reuse flags (`-c/--continue`, `-r/--resume` are in `FORBIDDEN_FLAGS`), so
**no scan-derived transcript is written by this product**. An earlier revision of
this section drew a stronger conclusion from that — it asserted, absolutely, that
nothing of the kind was retained anywhere under the host `$HOME`. That over-claimed:
these are properties of how we invoke a CLI installed on a machine we do not own,
not guarantees about the machine. Host-side
logging, shell history, or any other tool using the same credentials can retain the
same content, and anything already transmitted is retained by Anthropic under the
account named above, beyond this product's reach. A transcript containing your
source-derived content **may** persist on the host; what this product controls is
that it does not put one there.

This section must match the transport implemented in
`backend/src/services/scanners/llm-agent.ts` (`runViaBridge` and the transport choice in
`runBoundedAgent`); the pairing is pinned by
`llm-disclosure.test.ts`.

### 8.4 The four consent disclosures (REQ-SB-SEC-035)

RULING SB-CISO-001 Part 5: "a consent gate that misdescribes the flow is not
consent." The consent control shown at project creation states four things, and
they are the same four this document states above:

1. **Where it goes** — Anthropic, over the one transport the operator configured
   (none by default): via the `claude` CLI in the `llm-runner` container on the
   runner (bridge) transport (prompt only, no file contents), or `api.anthropic.com`
   directly on the `ANTHROPIC_API_KEY` transport (prompt **plus** the contents of
   every file the model reads).
2. **Whose account it goes under** — on the runner (bridge) transport, egress occurs
   under the **host operator's own Claude credentials**, not a Code Hardener product
   API key (on the API transport, under the operator's own key);
   billed, logged and retained against that account, under terms Code Hardener does
   not negotiate or see.
3. **What may be left behind** — see "Transcript residency" above.
4. **That redaction is best-effort and does not cover what the model reads** —
   secret redaction applies to tool output on the direct-API transport only, never
   to content the model reads directly, and it is pattern-based: a credential it
   does not recognise is transmitted unredacted.

The rendered text lives in `backend/src/services/consent/consent-disclosures.ts`
and is mirrored byte-identically in `dashboard/src/lib/consent-disclosures.ts`.
`consent-disclosures.test.ts` pins the two copies equal and pins this section
against them.

---

## 9. Incident Response

### 9.1 Security Incident Classification

| Severity | Description | Response Time |
|----------|-------------|---------------|
| Critical | Data breach, system compromise | Immediate |
| High | Attempted breach, vulnerability exploited | 4 hours |
| Medium | Security misconfiguration, failed attack | 24 hours |
| Low | Security warning, policy violation | 72 hours |

### 9.2 Incident Response Contacts

```
Security Team: report privately via GitHub Security Advisories —
  https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/security/advisories/new
Emergency: [To be defined]
Bug Bounty: [To be defined]
```

---

## 10. Security Testing Requirements

### 10.1 Pre-Deployment Checklist

- [ ] All dependencies scanned with `npm audit`
- [ ] SAST scan with Semgrep passes
- [ ] Secrets scan with Gitleaks passes
- [ ] Container scan with Trivy passes
- [ ] Security headers verified
- [ ] Authentication flow tested
- [ ] Rate limiting verified
- [ ] Input validation tested
- [ ] SQL injection testing completed
- [ ] XSS testing completed

### 10.2 Continuous Security Testing

| Test Type | Frequency | Tool |
|-----------|-----------|------|
| Dependency scan | Every build | npm audit |
| SAST | Every build | Semgrep |
| Secrets scan | Every build | Gitleaks |
| Container scan | Every build | Trivy |
| DAST | Weekly | OWASP ZAP |
| Penetration test | Quarterly | External firm |

### 10.3 Accepted development-only dependency advisories

Measured 2026-11-05 on the 0.2.0 lockfiles. `npm audit --omit=dev` reports 0 high and 0 critical
in `backend`, `dashboard` and `cli`. With development dependencies, `backend` and `dashboard` report 0 high
and 0 critical; `cli` reports 2 critical, both in its test runner and accepted until a fix is eligible:

| Package (cli, development only) | Installed | Advisories | Fix | Eligible under the 14-day cooldown |
|---|---|---|---|---|
| `tinypool` (via `vitest`) | 1.1.1 | GHSA-5gmw-xhrv-c9v3, GHSA-85c8-ppgw-ccpr (critical) | only through `vitest` 5.1.0, a semver-major upgrade (published 2026-11-02) | 2026-11-16 |
| `vitest` | 3.2.7 | critical through `tinypool`; its `@vitest/mocker` 3.2.7 adds GHSA-82fw-gwwq-j7x9 and GHSA-qxg6-89mg-rqv8 (moderate) | the same `vitest` 5.1.0 | 2026-11-16 |

Neither is in the published `cli` package's runtime dependencies; they run only when the cli's own tests
run. The non-major development fixes (`@grpc/grpc-js`, `brace-expansion`, `source-map-js`, `undici`,
`vite`) were taken in the lockfiles on 2026-11-05 (CHANGELOG).

---

### 10.4 Published container images

From 0.5.0 on, `.github/workflows/release-images.yml` does this for every image it publishes, on linux/amd64 and linux/arm64:

- It scans the image with trivy before any of it is pushed. A HIGH or CRITICAL finding stops the release of all images, in application packages also when no fix exists (`scripts/check-image-scan.mjs`). Only findings in operating-system packages without a fix are printed in the run and do not stop it. An operating system past its end of life stops the release.
- An exception is one entry per advisory, package and image in `.github/image-scan-acceptances.json`, with a reason, an end date at most 90 days later, and who confirmed it and when (`confirmed_by`, `confirmed_on`). An expired or incomplete entry stops the release. This is a record: the program cannot check who wrote it, and whoever can merge to `main` can add an entry.
- It signs the digest with cosign (keyless, GitHub's identity for the workflow and the tag), attests to the digest of each platform its SBOM, and verifies all of them before it sets a tag. It sets the version tag of every image first, and moves `latest` only when all are set. A registry error can leave some tags set and others not; each tagged image is scanned and signed, and running the release again completes it.
- `backend/src/release-images-workflow.test.ts` compares the workflow's actions, the options of the scan, and the commands that it knows to build, push, sign, verify or judge an image with a fixed list, and runs the gate, signing and tag scripts with stand-ins for the tools. It fails if one of these changes or if such a script ignores a failure. It does not contact a registry or Sigstore, and a tool it does not know can get past it: changes to the workflow still need a review.

**Images up to 0.4.0 were published without this scan and without a signature.** They do not get one later; use 0.5.0 or newer. How to check an image: [Installation guide](docs/INSTALL.md#check-the-signature-of-an-image). What the scan does not see: [docs/SECURITY-ACCEPTED-RISK.md](docs/SECURITY-ACCEPTED-RISK.md).

---

## 11. Compliance Alignment

### 11.1 SOC 2 Type II Preparation

What the code does for each control, not a SOC 2 claim (no audit has been performed).

| Control | Code Hardener Implementation |
|---------|---------------------------|
| CC6.1 Logical Access | Sign-in by JWT (§6.2) or by an API key that reaches only the routes its permissions map to (§7.1). Team roles (owner, admin, member, viewer) govern team membership and SSO configuration only (`team.controller.ts`, `sso.routes.ts`, §2.6); projects, scans and findings belong to a user, whatever their role. **Not implemented:** role-based access to projects, scans or findings. |
| CC6.2 Authentication | Partial: passwords of at least 8 characters with no other rule, stored as bcrypt cost 12 (§6.1); no account lockout (§6.3). **Not implemented:** MFA. |
| CC6.3 Authorization | Partial: each request handler scopes its queries to the authenticated user (§2.4); the row-level security policies are not in effect (§3.3). |
| CC7.2 Monitoring | **Not implemented:** audit logging (`audit_log` is never written, §2.3). What exists: one stdout log line per HTTP request, without the user id (§2.3), and `oauth_audit_log` rows for GitHub OAuth events (never pruned, §8.1). |
| CC8.1 Change Management | **Not implemented** by the product: how a deployment is changed is the operator's. The source is kept in git and CI runs the tests on push and pull request (`.github/workflows/ci.yml`). |

### 11.2 GDPR Considerations

Routes in `backend/src/routes/gdpr.routes.ts`, logic in `backend/src/services/gdpr/data-subject.service.ts`.
All three need a signed-in user (JWT); an API key answers 403 on them, since no key permission maps
to them (§7.1).

| Requirement | Implementation |
|-------------|---------------|
| Right of access and data portability (Art. 15, 20) | `GET /api/v1/gdpr/export` returns a JSON attachment with the user record, their projects, scans, findings, attestations, API keys (prefix, permissions and dates; never the hash) and processing records (`exportUserData`). |
| Right to erasure (Art. 17) | `DELETE /api/v1/gdpr/erase` with the header `X-Confirm-Erasure: DELETE-ALL-MY-DATA` deletes the user's API keys, team memberships, OAuth accounts, notifications, SSO sessions and projects (their scans and findings go with them by `ON DELETE CASCADE`, `postgres/init.sql`), and anonymises the user row instead of deleting it (`eraseUserData`). |
| Records of processing (Art. 30) | `GET /api/v1/gdpr/processing-records` returns the user's `processing_records` rows; an export and an erasure each add one (`logProcessingActivity`). |

Data minimisation and privacy by design are not claimed: no review of what is collected has been done.

---

## 12. Security TODOs for Implementation

`[x]` = done in the code; `[ ]` = not done or only partly done (what exists is said).

### P0 - Must Have for MVP

- [x] Implement bcrypt password hashing (cost 12) (`backend/src/services/auth.service.ts`, §6.1)
- [ ] Implement JWT authentication with secure config. Partial: JWT sign-in works; the algorithm is not
  pinned, no `issuer` / `audience` is set or checked, and the secret's length is not checked (an empty
  secret is refused in production) (§6.2)
- [x] Add rate limiting middleware (`backend/src/middleware/rateLimiter.ts`, §7.2)
- [ ] Set all security headers. Partial: the backend sends helmet's defaults (`backend/src/app.ts`,
  helmet 7), which differ from §5 (for example `X-Frame-Options: SAMEORIGIN`, HSTS without `preload`,
  no `Permissions-Policy`); the dashboard app sets none (`dashboard/next.config.js`). The repository
  ships no reverse-proxy configuration: headers beyond these (`Referrer-Policy`, `Permissions-Policy`,
  a CSP) are for your reverse proxy (TLS termination, one trusted hop) to add
- [ ] Implement parameterized queries only. Partial: values are parameters; three handlers build
  WHERE/SET text from fixed fragments and one report query uses `sql.raw` with a fixed list (§2.6)
- [ ] Add user_id filtering to all queries. Partial: per request handler, in code (§2.4); not enforced
  by the database (row-level security not in effect, §3.3)
- [ ] Configure scanner containers with no network (recommended hardening, NOT applied by the
  shipped compose files: the scanner is on the `codehardener` bridge network with outbound
  access, §3.2)
- [ ] Implement audit logging (`audit_log` is never written, §2.3)
- [ ] Validate all inputs with Zod. Partial: some handlers validate with zod schemas (for example
  `backend/src/routes/auth.routes.ts`), others with hand-written checks (for example
  `backend/src/controllers/api-keys.controller.ts`, `team.controller.ts`)
- [x] Implement CORS whitelist (`CORS_ORIGIN`, `backend/src/app.ts`; with `NODE_ENV=development` any
  loopback origin is also accepted)

### P1 - Should Have

- [ ] Add HaveIBeenPwned password check (no breached-password check, §6.1)
- [ ] Implement account lockout (§6.3)
- [x] Add API key hashing and rotation (argon2id hashes; `POST /api/v1/api-keys/:id/regenerate`
  replaces the key and the old one stops working, §7.1)
- [ ] Implement file upload scanning (no malware scanning of submitted content)
- [ ] Add content security policy. Partial: the backend's responses carry helmet's default CSP; the
  dashboard's pages carry none (neither the app nor the production nginx config sets one)
- [ ] Implement secrets redaction in findings. Partial: gitleaks findings are stored with the secret
  masked, and scanner error text, evidence prose, LLM tool output and LLM patches are redacted; other
  scanners' findings keep the code snippet the scanner reported (§2.4)

### P2 - Phase 2

- [ ] Add MFA support
- [ ] Implement Sigstore attestations. The code tries `cosign sign-blob` first, but it cannot succeed in
  the shipped images, so every attestation is signed `ed25519-local` (§2.2)
- [ ] Add database encryption at rest (only third-party credentials are encrypted, AES-256-GCM, §8.2)
- [ ] Implement SOC 2 audit logging
- [ ] Add penetration testing program (none is documented in this repository)
- [ ] Implement bug bounty program (§9.2: "To be defined")

---

---

## 13. Local Docker MVP Security Controls

**§13.1, §13.3 and §13.4 are recommended hardening, NOT applied by the shipped compose
files.** None of `docker-compose.yml`, `docker-compose.prod.yml`,
`docker-compose.extended.yml` and `docker-compose.scanner-extended.yml` sets `cap_drop`,
`read_only`, `no-new-privileges`, an `internal` network or a tmpfs scan volume on the
`scanner` service or the application services; the scanner's outbound network is
`codehardener`, an ordinary bridge that is not `internal` (§3.2 lists what the scanner
container does have). The exceptions are the opt-in isolation services in
`docker-compose.yml`: `repo-runner`, `repo-egress` and `llm-runner` drop all capabilities
(`repo-runner` adds back six), run read-only with `no-new-privileges`, and `repo-runner`
uses tmpfs for `/scan-target` and `/tmp` on the `internal` network `repo_code`. An operator who wants these controls adds them to an
override file and checks that the scanners still run.

### 13.1 Docker Compose Security (recommended hardening, NOT applied by the shipped compose files)

```yaml
# recommended hardening -- NOT in the shipped docker-compose.yml
version: '3.8'

services:
  backend-api:
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    read_only: true
    tmpfs:
      - /tmp:size=100m
    environment:
      - NODE_ENV=production
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:4000/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  user-dashboard:
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    read_only: true

  postgres:
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - SETUID
      - SETGID
    volumes:
      - postgres_data:/var/lib/postgresql/data:rw
```

### 13.2 Environment Variable Security

**Secrets the compose files require from `.env` (never commit it):** `JWT_SECRET`, `INTERNAL_API_KEY`,
`N8N_API_KEY` and `DB_PASSWORD` (neither compose file renders without them; `docker-compose.yml` defaulted
`DB_PASSWORD` to a published development value until 0.2.0's 2026-11-04 entry). `docker-compose.yml` also
requires `N8N_PASSWORD`, `DD_SECRET_KEY` and `DD_AES_KEY` (it published defaults for them until the
2026-11-05 entry), the last two even with the `defectdojo` profile off. `docker-compose.extended.yml` requires
`DD_DB_PASSWORD` (the password of its bundled DefectDojo database, a fixed word until 0.2.2) whenever it is
layered on, profile or not, and still sets fixed credentials for its SonarQube and Pact broker containers. Optional integrations
(GitHub OAuth, Stripe, DefectDojo, the Claude bridge) read their own variables; the full list is
`backend/src/config/env.ts` and docs/ADMIN-GUIDE.md.

**Validation on startup** (`backend/src/config/env.ts`; the process exits with status 1):
- any variable that fails its schema (for example a non-numeric port, or `TRUST_PROXY` that is not `0`, a hop
  count or a list of addresses / CIDR ranges; `true` is refused);
- with `NODE_ENV=production`: a credential still set to a placeholder the repository publishes
  (`PUBLISHED_PLACEHOLDERS`: the env.ts defaults, the `docker-compose.yml` defaults and the values in `.env.example`
  and `backend/.env.example`, matched exactly): `JWT_SECRET` (3 values), `INTERNAL_API_KEY` (1), and the database
  password (2), checked as `DB_PASSWORD` when it is set, or as the password inside `DATABASE_URL` when that is set
  (`DB_PASSWORD` is then unused). An unset `DB_PASSWORD` is not refused (no shipped deployment leaves it unset; the
  scanner image is run without a database for single scans);
- with `NODE_ENV=production`: an empty or whitespace-only `JWT_SECRET`;
- with `NODE_ENV=production`: `CODEHARDENER_DEV_HEADER_AUTH=1`.

There is **no length or strength check** on any secret: use 32 or more random characters (`openssl rand -hex 32`).

### 13.3 Network Isolation (recommended hardening, NOT applied by the shipped compose files)

`docker-compose.prod.yml` defines one network, `codehardener`, which is not `internal`.
`docker-compose.yml` also defines `llm_runner` (scanner and llm-runner), `repo_code`
(`internal`: scanner, repo-runner, repo-egress) and `repo_egress` (repo-egress alone); the
application services and the scanner's outbound traffic stay on `codehardener`.

```yaml
# recommended hardening -- NOT in the shipped compose files
networks:
  frontend:
    driver: bridge
  backend:
    driver: bridge
    internal: true  # No external access
  database:
    driver: bridge
    internal: true  # No external access
```

### 13.4 Volume Security (recommended hardening, NOT applied by the shipped compose files)

The shipped compose files have no `scan_uploads` volume and no tmpfs volume (only the
opt-in `repo-runner` mounts tmpfs, at `/scan-target` and `/tmp`).

```yaml
# recommended hardening -- NOT in the shipped compose files
volumes:
  postgres_data:
    driver: local
  scan_uploads:
    driver: local
    driver_opts:
      type: tmpfs
      device: tmpfs
      o: size=500m,uid=1000
```

---

## 14. Pre-Deployment Security Verification

Run these commands before any deployment:

```bash
# 1. Secrets scan
docker run --rm -v $(pwd):/path zricethezav/gitleaks:latest detect --source /path

# 2. Dependency audit
npm audit --production

# 3. SAST scan
docker run --rm -v $(pwd):/src returntocorp/semgrep semgrep scan --config auto /src

# 4. Container scan
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy image ghcr.io/bulletproofsoftwareai/codehardener-backend:0.5.0

# 5. Check for hardcoded secrets in built images
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy image --security-checks secret ghcr.io/bulletproofsoftwareai/codehardener-backend:0.5.0
```

---

## Document History

- Created: 2025-12-23
- Updated: 2025-12-23 - Added Docker MVP security controls
- Author: CISO Security Review
- Classification: Internal
- Next Review: Before MVP launch
